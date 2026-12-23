"""LLM 访问 —— 用 Protocol 隔离框架，用缓存保证可复现。

第一性：全系统只有三处用 LLM（L3 判定 / L4 生成 / L6 补丁），
但它们分布在三个不同的层里。如果每层各自接一次框架，
换模型、加缓存、做成本熔断就要改三个地方。

所以这里定义唯一入口。三个设计决定：

1. **用 Protocol 而不是基类**
   → core 不依赖 LangChain。没装 langchain 也能开发和单测 L0/L1/L2/L5/L7，
     装了才有 L3/L4/L6。这让"跑起来"的门槛降到最低。

2. **缓存 key 必须含模型 ID 与 prompt hash**
   → 否则换模型后会命中旧缓存。架构文档把这条列为风险项，
     这里用代码落实：key 在 CachedLLM 内部构造，调用方无法绕过。

3. **提供 ScriptedLLM**
   → 让 L3/L4/L6 的测试不联网、不花钱、结果确定。
     这是这三个层<b>能被单测</b>的前提，否则每次测试都是真金白银。
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import threading
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, TypeVar, runtime_checkable

from pydantic import BaseModel, ValidationError

from .config import Config
from .errors import BudgetExceeded, LLMError
from .metrics import COST

T = TypeVar("T", bound=BaseModel)

# 三档客户端共享一个缓存文件；合并和替换须在同一临界区完成。
_CACHE_WRITE_LOCK = threading.Lock()


@runtime_checkable
class LLMClient(Protocol):
    """LLM 客户端契约。

    只有两个方法。刻意不做更细的抽象——
    多一个方法，就多一个适配不同厂商时要实现的空壳。
    """

    model_id: str

    def complete(self, prompt: str, *, system: str = "") -> str:
        """自由文本补全。仅在不需要结构化输出时使用。"""
        ...

    def complete_structured(
        self,
        prompt: str,
        schema: type[T],
        *,
        system: str = "",
        cache_system: bool = False,
    ) -> T:
        """结构化输出。

        ``cache_system``：在 system 上打 prompt cache 断点。
        L3 判定时 system 完全稳定、每条 finding 重复发送，
        开启后这部分按 ~0.1x 计价。
        """
        ...


@dataclass(frozen=True, slots=True)
class LLMBinding:
    """「客户端 + 它缺席的原因」绑成一个不可变值。

    第一性：这两件事必须一起流转。只交出 ``client``，接收方分不清 ``None``
    是"没配 key"还是"模型名写错"；只用两个并列参数（``llm`` + ``llm_reason``），
    L3 的入口就会多一个参数、撞上"层入口参数不宜超过 4 个"的架构守卫。
    绑成一个值，跨层传递时也不可能只带一半。

    与 L4/L6 的 ``Services(llm=…, llm_unavailable_reason=…)`` 是同一个形状，
    只是 L3 的入口不能收一个依赖大礼包（那会把整层的依赖面撑开）。
    """

    client: LLMClient | None = None
    #: ``client`` 为 None 时为什么缺席（见 ``unavailable_reason``）；
    #: 有客户端时恒为空串。
    reason: str = ""

    @property
    def available(self) -> bool:
        return self.client is not None


def as_binding(llm: LLMClient | LLMBinding | None) -> LLMBinding:
    """把裸客户端 / 空值 / 绑定统一成 ``LLMBinding``。

    第一性：老调用点（测试、langgraph 共享进来的 ``l3_llm``）传的是裸客户端，
    新调用点传的是绑定。在入口统一归一，而不是要求每个调用点都改写 ——
    契约变宽容易，把几十个调用点改一致很难，而漏改一处是静默的。
    """
    if isinstance(llm, LLMBinding):
        return llm
    return LLMBinding(client=llm)


# ============================================================ 缓存装饰


class CachedLLM:
    """给任意 LLMClient 加内容寻址缓存。

    第一性：缓存解决两个不同的问题——
    ① 重跑时不再重复调用（省钱、更快）；
    ② <b>让结果可复现</b>。赛题要求稳定复现，
       而模型即使 temperature=0 也可能因版本更新而行为变化。
       缓存把"这次的结果"钉死。
    """

    def __init__(
        self,
        inner: LLMClient,
        cache: dict[str, str] | None = None,
        *,
        cache_path: str | None = None,
        temperature: float = 0.0,
    ) -> None:
        self.inner = inner
        self.model_id = inner.model_id
        self.temperature = temperature
        self._mem = cache if cache is not None else {}
        self._path = cache_path
        self.hits = 0
        self.misses = 0
        if cache_path:
            self._load()

    # ---------------------------------------------------------- 缓存 key

    def cache_key(self, prompt: str, schema_name: str, system: str) -> str:
        """key 的构成是<b>刻意</b>的：模型 + prompt + schema + 温度。

        少任何一项都会出问题：
          缺模型 ID → 换模型后命中旧缓存
          缺 schema → 同一 prompt 输出到不同模型时串味
          缺温度   → 改了温度却拿到旧结果
        """
        blob = json.dumps(
            {
                "model": self.model_id,
                "prompt": prompt,
                "schema": schema_name,
                "system": system,
                "temperature": self.temperature,
            },
            sort_keys=True,
            ensure_ascii=False,
        )
        return hashlib.sha256(blob.encode("utf-8")).hexdigest()

    # ---------------------------------------------------------- 调用

    def complete(self, prompt: str, *, system: str = "") -> str:
        key = self.cache_key(prompt, "_text", system)
        if key in self._mem:
            self.hits += 1
            return self._mem[key]
        self.misses += 1
        _guard_budget()
        out = self.inner.complete(prompt, system=system)
        self._remember(key, out)
        return out

    def complete_structured(
        self,
        prompt: str,
        schema: type[T],
        *,
        system: str = "",
        cache_system: bool = False,
    ) -> T:
        key = self.cache_key(prompt, schema.__name__, system)
        if key in self._mem:
            self.hits += 1
            # 缓存里存的是 JSON，读回来重新校验——
            # 保证即使是缓存命中，也走一遍 schema 校验。
            return schema.model_validate_json(self._mem[key])

        self.misses += 1
        _guard_budget()
        out = self.inner.complete_structured(
            prompt, schema, system=system, cache_system=cache_system
        )
        self._remember(key, out.model_dump_json())
        return out

    # ---------------------------------------------------------- 持久化

    def _remember(self, key: str, value: str) -> None:
        self._mem[key] = value
        if self._path:
            self._flush()

    def _load(self) -> None:
        self._mem.update(self._read_cache())

    def _read_cache(self) -> dict[str, str]:
        if not self._path:
            return {}
        try:
            with Path(self._path).open(encoding="utf-8") as fh:
                data = json.load(fh)
        except (FileNotFoundError, json.JSONDecodeError):
            # 缓存损坏不该让跑批起不来——丢掉重算即可，代价只是慢一点。
            return {}
        if not isinstance(data, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in data.items()
        ):
            return {}
        return data

    def _flush(self) -> None:
        if not self._path:
            return
        path = Path(self._path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with _CACHE_WRITE_LOCK:
            data = self._read_cache()
            data.update(self._mem)
            fd, temporary = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    json.dump(data, fh, ensure_ascii=False)
                    fh.flush()
                    os.fsync(fh.fileno())
                Path(temporary).replace(path)
            finally:
                Path(temporary).unlink(missing_ok=True)

    @property
    def hit_rate(self) -> float:
        """缓存命中率。跑批结束后应当看看它——
        命中率接近 0 说明缓存 key 里混进了每次都变的字段。"""
        total = self.hits + self.misses
        return self.hits / total if total else 0.0


# ============================================================ 测试替身


class ScriptedLLM:
    """按 prompt 内容返回预置响应的假客户端。

    第一性：L3/L4/L6 是最贵的三层。如果测试必须真调模型，
    结果就是"跑不起测试 → 不写测试 → 每改一次都靠手工验证"。
    ScriptedLLM 把这三层变成可单测的普通代码。

    用法::

        fake = ScriptedLLM(responses={"OHOS-SA-001": '{"decision":"keep",...}'})
    """

    def __init__(
        self,
        responses: dict[str, str] | None = None,
        default: str | None = None,
        model_id: str = "scripted-test-model",
    ) -> None:
        self.responses = responses or {}
        self.default = default
        self.model_id = model_id
        self.calls: list[str] = []

    def _match(self, prompt: str) -> str:
        self.calls.append(prompt)
        for needle, response in self.responses.items():
            if needle in prompt:
                return response
        if self.default is not None:
            return self.default
        raise LLMError(
            f"ScriptedLLM 没有匹配到任何响应，prompt 前 200 字：{prompt[:200]}"
        )

    def complete(self, prompt: str, *, system: str = "") -> str:  # noqa: ARG002 - LLMClient 契约
        return self._match(prompt)

    def complete_structured(
        self,
        prompt: str,
        schema: type[T],
        *,
        system: str = "",  # noqa: ARG002 - LLMClient 契约
        cache_system: bool = False,  # noqa: ARG002 - LLMClient 契约
    ) -> T:
        raw = self._match(prompt)
        try:
            return schema.model_validate_json(raw)
        except Exception as e:
            raise LLMError(f"ScriptedLLM 的响应不符合 {schema.__name__}：{e}") from e


# ============================================================ LangChain 适配


#: 这些模型<b>不接受</b> temperature / top_p / top_k —— 传了直接 400。
#:
#: 第一性：架构文档原写"全部节点 temperature=0 保证可复现"，
#: 但这条在新模型上已经不成立：采样参数被整个移除了。
#: 可复现性改由<b>缓存 + prompt hash + 固定模型 ID</b> 保证（见 CachedLLM），
#: 这比 temperature=0 更强 —— 前者只降低随机性，后者把结果钉死。
NO_SAMPLING_PARAMS: frozenset[str] = frozenset(
    {
        "claude-opus-5",
        "claude-opus-4-8",
        "claude-opus-4-7",
        "claude-sonnet-5",
        "claude-fable-5",
        "claude-mythos-5",
    }
)

#: 这些模型的<b>思考模式不接受强制 tool_choice</b> —— 传了直接 400。
#:
#: 第一性：``with_structured_output`` 在多数 provider 上就是
#: "bind_tools + 把 tool_choice 钉死到那个工具"。而思考类模型自己决定
#: 怎么用工具，不允许被钉死，于是**结构化输出这条路整个走不通**——
#: 症状不是"输出格式不对"，是请求期 400，连第一步都过不去。
#: 本机实测报错原文：``Thinking mode does not support this tool_choice``。
#:
#: 本表<b>只登记实测过的模型</b>，不按厂商文档外推。理由是不对称：
#: 漏登记一个模型，它照原路走、要么成功要么原地报错（可诊断）；
#: 多登记一个本来支持 tool_choice 的模型，就把它的结构化输出从
#: "provider 侧 schema 约束"降级成"prompt 里写 schema + 解析文本"，
#: 这是**静默**的能力下降，报告里看不出来。
#:
#: 由此附带一条关于 Claude 系模型的核对结论（**来自 Anthropic 官方模型
#: 迁移参考，非本机实测**——本机 ANTHROPIC_API_KEY 为空，无凭据可验）：
#: 其迁移说明写明强制 tool_choice 与 thinking 并存的要求<b>只在 Amazon
#: Bedrock 上存在</b>（需 thinking 关闭），Claude API 与 Vertex AI 不要求。
#: 所以 NO_SAMPLING_PARAMS 里的那些模型<b>不</b>属于本表：两张表描述的是
#: 两条互不相干的能力轴（收不收采样参数 / 收不收强制 tool_choice），
#: 成员不同，不能合并。这一条是**文档结论而非实测**，如将来有 Anthropic
#: 凭据，应当像 deepseek-reasoner 一样实地验一次再决定要不要扩表。
NO_TOOL_CHOICE: frozenset[str] = frozenset({"deepseek-reasoner", "deepseek-v4-pro"})


def _capability_key(model_id: str) -> str:
    """把 ``provider:model`` 归一成裸模型名，供上面两张能力表匹配。

    第一性：档位配置里写的是 ``deepseek:deepseek-reasoner``（见
    docs/ENVIRONMENT.md §2 的 ``OHOS_AUDIT__LLM__STRONG``），而能力表按
    模型名登记。少了这步归一，``accepts_sampling_params`` 对带前缀的
    ``anthropic:claude-opus-5`` 会<b>恒为真</b>——表在，但永远匹配不上，
    表现和"这张表不存在"完全一样。
    """
    if ":" in model_id:
        return model_id.split(":", 1)[1].strip().lower()
    return model_id.strip().lower()


def accepts_sampling_params(model_id: str) -> bool:
    """该模型是否接受 temperature 等采样参数。"""
    return _capability_key(model_id) not in NO_SAMPLING_PARAMS


def accepts_tool_choice(model_id: str) -> bool:
    """该模型是否接受强制 tool_choice（即能否走 ``with_structured_output``）。"""
    return _capability_key(model_id) not in NO_TOOL_CHOICE


#: provider → "单次调用墙钟上限"的参数名。各家 SDK 叫法不同，传错名字在
#: pydantic 层就是构造期 ``ValidationError``。表外的 provider 不传，理由见
#: ``LangChainLLM._apply_call_limits``。与 ``NO_SAMPLING_PARAMS`` 一样，
#: 这是<b>实测/查文档得出</b>的能力表，路由换 provider 时要跟着更新。
_CALL_TIMEOUT_KWARG: dict[str, str] = {
    "openai": "request_timeout",
    "azure_openai": "request_timeout",
    "deepseek": "request_timeout",
    "anthropic": "default_request_timeout",
    "google_genai": "timeout",
    "google_vertexai": "timeout",
    "mistralai": "timeout",
}

#: 超时类异常的判定关键词。命中异常类名或异常文案都算——provider SDK 有的
#: 用专门的类型（``APITimeoutError`` / ``ReadTimeout``），有的只把
#: "timed out" 写进消息里。
_TIMEOUT_HINTS = ("timeout", "timed out", "time out")


def _is_timeout(exc: BaseException) -> bool:
    if isinstance(exc, TimeoutError):
        return True
    haystack = f"{type(exc).__name__} {exc}".lower()
    return any(hint in haystack for hint in _TIMEOUT_HINTS)


class LangChainLLM:
    """LangChain / LangGraph 环境下的真实实现。

    第一性：<b>延迟导入</b>。core 的其余部分（含测试）不依赖 langchain，
    只有真正要调模型时才需要它。这让项目的可运行门槛降到最低。
    """

    def __init__(
        self,
        model_id: str,
        *,
        temperature: float = 0.0,
        timeout_s: float | None = None,
        max_retries: int | None = None,
        **kwargs: Any,
    ) -> None:
        try:
            from langchain.chat_models import init_chat_model  # noqa: PLC0415
        except ImportError as e:
            raise LLMError(
                "需要 langchain 才能使用 LangChainLLM。\n"
                "  安装：pip install 'ohos-audit[llm]'\n"
                "  或者：pip install langchain langchain-anthropic\n"
                "  提示：L0/L1/L2/L5/L7 不需要 LLM，可以先不装。"
            ) from e

        self.model_id = model_id
        self.timeout_s = timeout_s
        # DeepSeek's current Flash model defaults to thinking mode, which
        # rejects the forced tool choice used for schema-constrained output.
        # The fast tier uses non-thinking mode for lower latency and reliable
        # provider-side structured output; Pro stays in thinking mode.
        if _capability_key(model_id) == "deepseek-flash" and "extra_body" not in kwargs:
            kwargs["extra_body"] = {"thinking": {"type": "disabled"}}
        if not accepts_sampling_params(model_id):
            # 静默丢弃而不是报错：调用方不必知道每个模型的参数支持情况
            kwargs.pop("temperature", None)
            temperature = None  # type: ignore[assignment]
        self._apply_call_limits(kwargs, timeout_s=timeout_s, max_retries=max_retries)
        self._model = (
            init_chat_model(model_id, **kwargs)
            if temperature is None
            else init_chat_model(model_id, temperature=temperature, **kwargs)
        )

    def _apply_call_limits(
        self,
        kwargs: dict[str, Any],
        *,
        timeout_s: float | None,
        max_retries: int | None,
    ) -> None:
        """把"单次调用的墙钟上限/重试次数"翻成 provider 认的参数名。

        第一性：各家 SDK 的参数名不一样，传错名字在 pydantic 层就是构造期
        ``ValidationError``——一个安全设置写错反而让整层起不来。所以查表，
        而不是赌一个通用名。

        表外的 provider 一律**不传**（连重试次数也不动）：这与
        ``accepts_sampling_params`` 的处置一致——调用方不必知道每个 provider
        的参数支持情况，宁可少一道保险，也不误炸构造。代价是这类 provider
        没有调用上限，所以表要跟着路由一起维护。
        """
        if timeout_s is None:
            return
        name = _CALL_TIMEOUT_KWARG.get(provider_of(self.model_id))
        if name is None:
            return
        # ``setdefault``：调用方显式传进来的参数优先，本方法只补缺省。
        kwargs.setdefault(name, timeout_s)
        kwargs.setdefault("max_retries", 0 if max_retries is None else max_retries)

    def _invoke(self, call: Callable[[], Any]) -> Any:
        """调用 provider，并把<b>超时</b>换成具名的 ``LLMError``。

        第一性：超时和别的调用失败不是一回事——前者"等一等/调大上限就好"，
        后者"要改配置或改代码"。而 provider SDK 抛的是各自的异常类型
        （``openai.APITimeoutError`` 之类），下游按 ``LLMError`` 分流时
        认不出来，会掉进"未预期异常"那一桶，降级文案就指错了方向。

        只翻译超时，其余原样抛出：改动面越小越好，别的异常路径都已经有
        各自的处置。
        """
        try:
            return call()
        except Exception as e:
            if _is_timeout(e):
                raise LLMError(
                    f"模型调用超时：{self.model_id}"
                    f"（上限 {self.timeout_s}s，{type(e).__name__}）"
                ) from e
            raise

    def complete(self, prompt: str, *, system: str = "") -> str:
        resp = self._invoke(lambda: self._model.invoke(_as_messages(prompt, system)))
        _track(self.model_id, resp)
        return str(resp.content)

    def complete_structured(
        self,
        prompt: str,
        schema: type[T],
        *,
        system: str = "",
        cache_system: bool = False,
    ) -> T:
        """结构化输出。

        两条路，按模型能力分流（见 NO_TOOL_CHOICE）：

        - 支持强制 tool_choice 的模型走 ``with_structured_output``：
          schema 由 provider 侧约束，是<b>更强</b>的一条路，不动。
        - 思考模式不接受强制 tool_choice 的模型走 ``_via_prompt``：
          schema 写进 prompt、解析返回文本。这条路弱一档（靠模型守约），
          但它把那类模型从"请求期 400、整层跑不起来"变成"能跑"。

        两条路都要记账：``_track`` 需要**原始响应**（``usage_metadata`` 挂在
        它上面，``parsed`` 那个 Pydantic 模型没有），所以 tool_choice 这条路
        用 ``include_raw=True`` 把 raw 一并取回。
        """
        msgs = _as_messages(prompt, system, cache_system=cache_system)
        if not accepts_tool_choice(self.model_id):
            return self._via_prompt(msgs, schema)
        chain = self._model.with_structured_output(schema, include_raw=True)
        out = self._invoke(lambda: chain.invoke(msgs))
        _track(self.model_id, out["raw"])
        if out.get("parsing_error") is not None:
            error = out["parsing_error"]
            raise LLMError(f"模型响应不符合 {schema.__name__}：{error}") from error
        # Some providers return no tool call: parsed=None and parsing_error=None.
        # Keep it as a typed model error so a single response cannot abort L3.
        if out.get("parsed") is None:
            raise LLMError(f"模型响应缺少 {schema.__name__} 结构化结果")
        try:
            return schema.model_validate(out["parsed"])
        except ValidationError as error:
            raise LLMError(f"模型响应不符合 {schema.__name__}：{error}") from error

    def _via_prompt(self, msgs: list[dict[str, Any]], schema: type[T]) -> T:
        """把 schema 写进 prompt，再从返回文本里解析出结构化结果。"""
        instruction = STRUCTURED_OUTPUT_INSTRUCTION.format(
            schema=json.dumps(
                schema.model_json_schema(), ensure_ascii=False, indent=2, sort_keys=True
            )
        )
        # 追加到<b>最后一条 user 消息</b>而不是新起一条：连续两条 user 消息
        # 在部分 provider 上是未定义行为，而 prompt 我们自己在 _as_messages
        # 里组装，最后一条必然是字符串内容的 user 消息。
        last = {"role": "user", "content": f"{msgs[-1]['content']}\n\n{instruction}"}
        resp = self._invoke(lambda: self._model.invoke([*msgs[:-1], last]))
        _track(self.model_id, resp)
        text = _content_text(getattr(resp, "content", ""))
        data = _extract_json(text)
        # DeepSeek sometimes echoes this JSON Schema control key beside an
        # otherwise complete answer. It is not a field of the requested model.
        if (isinstance(data, dict) and data.get("additionalProperties") is False
                and "additionalProperties" not in schema.model_fields
                and set(schema.model_fields).issubset(data)):
            data = {key: value for key, value in data.items()
                    if key != "additionalProperties"}
        try:
            return schema.model_validate(data)
        except ValidationError as e:
            raise LLMError(
                f"{self.model_id} 返回的 JSON 不符合 {schema.__name__}：{e}\n"
                f"  原文前 200 字：{text[:200]}"
            ) from e


#: 回退路的指令模板。刻意明说"不要围栏"——模型仍然时常加上，
#: 所以 _extract_json 也必须容错，两边都做才不是"赌模型听话"。
STRUCTURED_OUTPUT_INSTRUCTION = """请只输出一个 JSON 对象，不要解释、不要 Markdown 代码围栏。
它必须严格满足下面的 JSON Schema（字段名与类型一致，不要增删字段）：
{schema}"""


def _content_text(content: Any) -> str:
    """把模型返回的 content 归一成纯文本。

    Anthropic 风格是多块列表（含 thinking 块），OpenAI 风格是裸字符串。
    只拼 text 块：把 thinking 块也拼进来会污染后面的 JSON 抽取。
    """
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for block in content:
            if isinstance(block, str):
                parts.append(block)
            elif isinstance(block, dict) and "text" in block:
                parts.append(str(block["text"]))
            elif (text := getattr(block, "text", None)) is not None:
                parts.append(str(text))
        return "\n".join(parts)
    return str(content)


def _extract_json(text: str) -> Any:
    """从模型返回的文本里取出那个 JSON 对象。

    第一性：回退路唯一的失败模式是"模型在 JSON 外面多写了东西"——
    代码围栏最常见，前后加一句解释次之。所以这里做的是**定位**而不是
    严格解析：剥掉围栏、取首 ``{`` 到末 ``}``，再交给 json.loads 判对错。
    定位失败必须抛错而不是返回空 dict —— 返回空 dict 会变成
    "字段全缺、pydantic 报一堆 required"，把"模型没按格式答"读成
    "schema 定义有问题"。
    """
    body = text.strip()
    if body.startswith("```"):
        # 去掉首行围栏（``` 或 ```json）与结尾围栏
        first_newline = body.find("\n")
        body = body[first_newline + 1 :] if first_newline != -1 else ""
        if body.rstrip().endswith("```"):
            body = body.rstrip()[:-3]
    start, end = body.find("{"), body.rfind("}")
    if start == -1 or end <= start:
        raise LLMError(
            f"模型返回的文本里找不到 JSON 对象。原文前 200 字：{text[:200]}"
        )
    try:
        return json.loads(body[start : end + 1])
    except json.JSONDecodeError as e:
        raise LLMError(f"模型返回的 JSON 解析失败：{e}\n  原文前 200 字：{text[:200]}") from e


def _as_messages(
    prompt: str, system: str, *, cache_system: bool = False
) -> list[dict[str, Any]]:
    """组装消息。

    第一性：system 在 L3 里<b>逐条 finding 重复发送且完全不变</b>，
    是最理想的缓存前缀。打上 ``cache_control`` 后这部分按 ~0.1x 计价。
    注意断点必须落在<b>最后一个稳定块</b>上——可变内容要放在它之后，
    否则前缀每变一次缓存就整体失效。
    """
    msgs: list[dict[str, Any]] = []
    if system:
        block: dict[str, Any] = {"type": "text", "text": system}
        if cache_system:
            block["cache_control"] = {"type": "ephemeral"}
        msgs.append({"role": "system", "content": [block]})
    msgs.append({"role": "user", "content": prompt})
    return msgs


def _track(model_id: str, response: Any) -> None:
    """把 token 用量记进全局成本追踪器。"""
    usage = getattr(response, "usage_metadata", None)
    if not isinstance(usage, dict):
        return
    total = int(usage.get("total_tokens", 0))
    if total:
        COST.add(model_id, total, output_tokens=int(usage.get("output_tokens", 0)) or None)


def _guard_budget() -> None:
    """调用前检查全局预算。"""
    _, spent = COST.snapshot()
    limit = _BUDGET_LIMIT[0]
    if limit is not None and spent >= limit:
        raise BudgetExceeded(
            f"LLM 成本已达 ${spent:.2f}，超过上限 ${limit:.2f}。\n"
            f"  这是熔断，不是故障。检查是否出现了 prompt 循环。\n"
            f"  确需继续可提高 llm.max_cost_usd。"
        )


#: 预算上限的模块级存放点，由 build_llm 设置。
#: 做成模块级是为了让 _guard_budget 能在没有 ctx 的地方被调用。
_BUDGET_LIMIT: list[float | None] = [None]


# ============================================================ 工厂


#: provider → 该 provider 读取的凭据环境变量（任一命中即可）。
#:
#: 第一性：``init_chat_model`` 的多数 provider 是**懒连接** —— 构造时不校验凭据，
#: 等 ``invoke`` 才报错。实测 ``ChatDeepSeek``：完全缺 key 时构造期就抛，
#: 但 key **无效**时一路构造成功，直到调用才失败。
#:
#: 这在 L3 上会放大成真问题：``l3_triage/main.py`` 的判定是
#: ``[judge(ctx, p, llm) for p in packages]``，逐条没有兜底，坏凭据会炸到
#: 调用期。流水线层虽有 ``pipeline_stage_crashed`` 兜住整批，但那是**崩溃降级**，
#: 与设计承诺的"没有模型可用 ⇒ 全 uncertain 离线降级"在报告里语义不同。
#: 所以在这里就把"明显没配凭据"挡住，让 ``build_llm_or_none`` 能按设计返回 None。
_CREDENTIAL_ENV: dict[str, tuple[str, ...]] = {
    "deepseek": ("DEEPSEEK_API_KEY",),
    # 只列 ANTHROPIC_API_KEY —— 这是实测结论，不是照抄 SDK 文档。
    #
    # 底层 ``anthropic`` SDK 确实认 ``ANTHROPIC_AUTH_TOKEN``（sdk 0.125.0 的
    # ``_client.py`` 会读它），但 **langchain-anthropic 1.7.5 到不了那一步**：
    # 它在 ``chat_models.py`` 构造客户端时**总是**显式传
    # ``api_key=self.anthropic_api_key.get_secret_value()``，该字段缺省是
    # ``SecretStr("")``，于是 SDK 收到的是 ``api_key=""`` 而非 ``None``。
    # SDK 的 ``has_explicit_credential`` 判据是 ``api_key is not None``，
    # 一旦为真就**完全不读凭据环境变量**（实测：``anthropic.Anthropic()``
    # 拿到 ``auth_token``，``anthropic.Anthropic(api_key="")`` 拿到
    # ``auth_token=None``）。结果是调用期抛
    # "Could not resolve authentication method" 的 TypeError。
    # 全包 grep ``ANTHROPIC_AUTH_TOKEN`` 在 langchain_anthropic 下零命中，
    # ``lc_secrets`` 也只映射 ``anthropic_api_key -> ANTHROPIC_API_KEY``。
    #
    # 所以把 AUTH_TOKEN 算作"配了凭据"是**误放行**：预检通过、构造成功、
    # 首次判定才炸。而这正是本表存在的理由——让 ``build_llm_or_none`` 返回
    # None 走设计内的离线降级，而不是让 L3 整层被 ``pipeline_stage_crashed``
    # 兜住（报告上只剩一个计数，看不出第二级漏斗整层没跑）。
    "anthropic": ("ANTHROPIC_API_KEY",),
    "openai": ("OPENAI_API_KEY",),
    "azure_openai": ("AZURE_OPENAI_API_KEY",),
    "google_genai": ("GOOGLE_API_KEY", "GEMINI_API_KEY"),
    "google_vertexai": ("GOOGLE_APPLICATION_CREDENTIALS",),
    "mistralai": ("MISTRAL_API_KEY",),
    "groq": ("GROQ_API_KEY",),
    "cohere": ("COHERE_API_KEY",),
    "ollama": (),  # 本地推理，不需要凭据
}

#: provider → 自定义端点的环境变量。设了它就不强求 key：
#: provider 自己也是这个语义（``ChatDeepSeek`` 的报错原文是
#: "If using default api base, DEEPSEEK_API_KEY must be set"）。
#:
#: **anthropic 不在此列**，同样是实测结论：``ChatAnthropic`` 恒传显式
#: ``api_key``（见上），所以``ANTHROPIC_BASE_URL`` 单独设着并不能提供任何
#: 凭据——SDK 的 ``_validate_headers`` 在每个请求上都会因为拿不到
#: api_key / auth_token / ``X-Api-Key`` / ``Authorization`` 而抛
#: "Could not resolve authentication method"。走 LangSmith 网关也一样：
#: ``_uses_gateway`` 认的是 ``lsv2_`` 前缀的 api key，base-url 与 key 是
#: 两个各自独立的变量，key 仍然必须有。
#: 留在这里的后果和 AUTH_TOKEN 完全相同——本机 Claude Code 自己导出的
#: ``ANTHROPIC_BASE_URL`` 会把预检重新点亮成一盏绿灯。
_BASE_URL_ENV: dict[str, tuple[str, ...]] = {
    "deepseek": ("DEEPSEEK_API_BASE", "DEEPSEEK_BASE_URL"),
    "openai": ("OPENAI_BASE_URL", "OPENAI_API_BASE"),
}


def provider_of(model_id: str) -> str:
    """从模型 ID 解析 provider 名。

    支持 ``init_chat_model`` 的 ``"provider:model"`` 前缀形式；没有前缀时
    只对几个能可靠辨认的模型名做推断，认不出就返回空串（调用方据此跳过检查，
    而不是误判成"没凭据"）。
    """
    if ":" in model_id:
        return model_id.split(":", 1)[0].strip().lower()
    low = model_id.lower()
    if low.startswith(("claude-", "claude3", "claude-3")):
        return "anthropic"
    if low.startswith(("gpt-", "o1-", "o3-", "o4-", "chatgpt")):
        return "openai"
    if low.startswith("deepseek"):
        return "deepseek"
    if low.startswith(("gemini-", "models/gemini")):
        return "google_genai"
    if low.startswith(("mistral", "open-mistral", "codestral")):
        return "mistralai"
    return ""


def missing_credentials(model_id: str, *, explicit_key: bool) -> str:
    """返回缺失凭据的说明；凭据看起来齐备（或不适用）时返回空串。

    ``explicit_key`` 为真表示调用方在 kwargs 里直接给了 ``api_key``，
    此时不做环境变量检查。
    """
    if explicit_key:
        return ""
    provider = provider_of(model_id)
    if not provider:
        return ""  # 认不出 provider 就不猜，交给 provider 自己报错
    keys = _CREDENTIAL_ENV.get(provider)
    if keys is None:
        return ""  # 未知 provider：不阻断
    if not keys:
        return ""  # ollama 这类本地 provider
    if any(os.environ.get(k, "").strip() for k in keys):
        return ""
    if any(os.environ.get(b, "").strip() for b in _BASE_URL_ENV.get(provider, ())):
        return ""  # 自定义端点，key 可省
    return f"{provider} 未配置凭据：{' / '.join(keys)} 均为空"


#: LLM 不可得的**成因类别**。
#:
#: 第一性：这是本项目"降级必须具名"在 LLM 接入点上的落地。此前三处注入点
#: （``graph/pipeline.py`` 的 L4/L6、``l3_triage/main.py`` 的 L3）都是
#: ``except Exception: llm = None``，于是**没配 key / 没装 langchain / 模型名
#: 写错 / 配额或网络失败**这四种完全不同的故障，在产物里长得一模一样，
#: 都退化成一句 ``model_id: "none"``。而它们的**修法完全不同**：一个是配
#: 凭据，一个是装依赖，一个是改配置里的模型名，一个是等额度或查网络。
#: 分不出类别，"LLM 没接上"就永远只能靠人去翻日志猜。
#:
#: 命名与 ``core.degradation`` 里的 ``FALLBACK_*`` 一致：这里是**细类**，
#: 降级账本用一条 ``llm_unavailable`` 收口，细类进 ``error`` 字段。
LLM_REASON_NO_CREDENTIALS = "no_credentials"
LLM_REASON_LANGCHAIN = "langchain_missing"
LLM_REASON_MODEL = "model_unavailable"
LLM_REASON_TIER = "tier_invalid"
LLM_REASON_BUDGET = "budget_exceeded"
LLM_REASON_QUOTA = "quota_exhausted"
LLM_REASON_NETWORK = "network_error"
LLM_REASON_UNKNOWN = "unknown"

#: 余额/配额类错误的关键词。provider 之间的报错文案不统一，只能best-effort。
_QUOTA_HINTS = (
    "insufficient", "quota", "rate limit", "rate_limit", "429",
    "exceeded your current", "billing", "balance",
)
#: 网络类错误的关键词。与配额分开：前者等一等就好，后者要改配置。
_NETWORK_HINTS = (
    "connection", "timed out", "timeout", "unreachable", "dns",
    "proxy", "ssl", "certificate",
)
#: 模型名/端点错的关键词。
_MODEL_HINTS = (
    "unrecognized model", "unknown model", "model not found",
    "model_not_found", "invalid model", "no such model",
)


def unavailable_reason(exc: BaseException) -> str:
    """把构造/调用 LLM 的失败归一成一条**自带类别**的原因串。

    返回形如 ``"no_credentials: anthropic 未配置凭据：ANTHROPIC_API_KEY 均为空"``
    的字符串：冒号前是稳定的类别码（见上面的 ``LLM_REASON_*``），冒号后是
    原始信息的一行摘要。冒号前的类别码让报告与测试可以**按类别断言**，
    冒号后的摘要则保留了"到底是哪个 provider、哪条变量"这类定位信息。

    可靠性分层（刻意写在函数里，免得后来者以为它全能）：
      · 前三类（没 key / 没装 langchain / 档位非法）是**我们自己的代码**
        抛的，文案由本包控制，判定是可靠的；
      · 模型名错、配额、网络三类来自 provider SDK，只能按关键词 best-effort。
        判错的代价只是"原因描述得不够准"，不会影响主流程的任何判定——
        所以这里不做更重的推断（例如去 import 各家 SDK 的异常类型）。
    """
    if isinstance(exc, BudgetExceeded):
        return f"{LLM_REASON_BUDGET}: {_one_line(exc)}"
    if isinstance(exc, ImportError):
        return f"{LLM_REASON_LANGCHAIN}: {_one_line(exc)}"
    message = str(exc)
    if isinstance(exc, LLMError):
        # 本包自己抛的三类，按文案可靠区分（文案就在本文件里，改一处即可）。
        if "需要 langchain" in message:
            return f"{LLM_REASON_LANGCHAIN}: {_one_line(exc)}"
        if "未配置凭据" in message:
            return f"{LLM_REASON_NO_CREDENTIALS}: {_one_line(exc)}"
        if "未知的模型档位" in message:
            return f"{LLM_REASON_TIER}: {_one_line(exc)}"
    low = message.lower()
    if any(hint in low for hint in _QUOTA_HINTS):
        return f"{LLM_REASON_QUOTA}: {_one_line(exc)}"
    if any(hint in low for hint in _NETWORK_HINTS):
        return f"{LLM_REASON_NETWORK}: {_one_line(exc)}"
    if any(hint in low for hint in _MODEL_HINTS):
        return f"{LLM_REASON_MODEL}: {_one_line(exc)}"
    return f"{LLM_REASON_UNKNOWN}: {_one_line(exc)}"


def _one_line(exc: BaseException) -> str:
    """异常信息折成一行 —— 降级账本的 ``error`` 是给人读的一行话，不是栈。"""
    return " ".join(str(exc).split())


def build_llm(cfg: Config, tier: str = "balanced", **kwargs: Any) -> LLMClient:
    """按档位构造带缓存的客户端。

    档位与用途的对应（来自架构文档的模型路由表）：

    ==========  ================================================
    ``fast``     L3 判定、L5 commit 分类——量大、任务标准化
    ``balanced`` L4 通道 A 的 harness 生成、L6 补丁生成
    ``strong``   L4 通道 B 的 PoC 生成与修复迭代——最难、直接决定交付质量
    ==========  ================================================
    """
    if tier not in {"fast", "balanced", "strong"}:
        raise LLMError(f"未知的模型档位：{tier}（可选 fast / balanced / strong）")

    model_id = getattr(cfg.llm, tier)
    _BUDGET_LIMIT[0] = cfg.llm.max_cost_usd

    # 构造期凭据预检：把"明显没配凭据"挡在这里，语义见 _CREDENTIAL_ENV 的注释。
    # 放到 LangChainLLM 之前，是为了让 LangChainLLM 保持"只负责适配"的单一职责。
    reason = missing_credentials(model_id, explicit_key="api_key" in kwargs)
    if reason:
        raise LLMError(
            f"模型 {model_id} 不可用：{reason}。\n"
            "  这属于配置问题，不是调用失败——L3 会据此走「全 uncertain」离线降级。"
        )

    # 与 Workspace.cache 保持同一套派生规则，避免"配了缓存却永远不命中"
    cache_path = str(Path(cfg.paths.data_root) / ".cache" / "llm_cache.json")
    inner = LangChainLLM(
        model_id,
        temperature=cfg.llm.temperature,
        timeout_s=cfg.llm.timeout_s,
        max_retries=cfg.llm.max_retries,
        **kwargs,
    )
    return CachedLLM(
        inner, cache_path=cache_path, temperature=cfg.llm.temperature
    )
