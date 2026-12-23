"""L0-b：taint spec 的 LLM 自动推断。

第一性：L0-a 的范围纪律（只覆盖 Top-10 仓库）意味着剩下 90+ 仓库
没有规则覆盖。这部分只能靠自动推断——人工梳理千级 SA 接口不可扩展。

<b>本模块可失败。</b>它关掉之后整条流水线仍须能跑通（L0-a 保底）。
"可失败"落到代码上有三件具体的事，缺任何一件都只是口号：

  ① 每个接口的推断独立 try —— 一条失败不带走同批的其余条；
  ② 结果缓存 —— 千级接口不缓存，重跑成本不可接受；
  ③ 任何异常都变成 ``Degradation`` 回到调用方，<b>不向外抛</b>。

## 产出三种规则，不是两种

除了 source / sink，这里还会合成 ``PatternSpec``。理由：推断最有价值的
输出不是"这个接口是 source"，而是 ``expected_sanitizer``——<b>该用什么校验</b>。
把它丢掉，等于花一次 LLM 调用只换来半个结果。而 ``required_guard``
正是承载它的字段，它只存在于 PatternSpec 上。
"""

from __future__ import annotations

from collections import defaultdict

from pydantic import BaseModel, ConfigDict, Field

from ohos_audit.core import (
    FALLBACK_L0B_VAGUE,
    IMPACT_L0B_VAGUE,
    BudgetExceeded,
    CallMatch,
    GuardedOp,
    GuardScope,
    LLMClient,
    PatternSpec,
    SinkSpec,
    SourceSpec,
    StepContext,
    instrument,
)

from .schema import ExtractedInterface

#: prompt 版本。它必须进缓存 key——改了 prompt 却命中旧缓存，
#: 会让人以为"新 prompt 效果一样"，而实际上根本没跑过新 prompt。
#:
#: v2：把 source_kind / sink_kind 的含义写死成"调用名"。v1 只写了字段名，
#: 模型有一半概率填成类别词（ipc / napi），而那个词会被当成 API 名
#: 写进规则——规则挂空，且闸门①拦不住它（"ipc" 这种短词几乎必然
#: 作为子串出现在某个注释或文件名里）。这是实测发现的，不是推测。
PROMPT_VERSION = "v2"

PROMPT_TEMPLATE = """给定这个接口的签名与实现，判断：

1. 它的入参是否来自不可信调用方（source）？
2. 它执行的操作是否属于特权操作（sink）？
3. 如果是，正确的 sanitizer 是什么？

接口声明：
{idl}

stub 实现：
{stub}

同模块的历史安全修复 diff（作为风格参照）：
{diff}

输出 JSON：{{is_source, source_kind, is_sink, sink_kind,
            expected_sanitizer: [调用名], cwe, confidence}}

字段要求：
· source_kind / sink_kind 填**代码里真实出现的那个调用名**，
  例如 ReadString、napi_get_value_string_utf8、memcpy、WriteFile。
  不要填类别词（ipc / napi / net / config / memory 之类）——
  类别词不是 API，做成规则会永远匹配不到调用点。
· expected_sanitizer 同样填调用名；没有就给空列表 []。
"""

SYSTEM_PROMPT = (
    "你是 OpenHarmony 系统安全审计专家。只依据给出的接口签名与调用证据判断，"
    "不确定就降低 confidence，不要臆造代码里没有出现的 API 名。"
)

#: 缓存 key 里含工具链版本的做法在这里对应"模型 + prompt 版本"。


class Inference(BaseModel):
    """LLM 结构化输出。

    <b>刻意不继承 core.Base</b>：``Base`` 是 ``extra="forbid"`` 的产物契约，
    而这是<b>模型输出</b>——多一个键就整条作废是不可接受的失败模式，
    它会把一次可用的推断变成一次异常。产物契约要严，模型输出的边界要宽。
    """

    model_config = ConfigDict(extra="ignore")

    is_source: bool = False
    source_kind: str = ""
    is_sink: bool = False
    sink_kind: str = ""
    expected_sanitizer: list[str] = Field(default_factory=list)
    cwe: str = ""
    confidence: float = 0.0


@instrument("L0", "infer_specs", sample_memory=False)
def infer_specs(
    ctx: StepContext, interfaces: list[ExtractedInterface], llm: LLMClient
) -> list[SourceSpec | SinkSpec | PatternSpec]:
    """对一个模块的全部接口批量推断 spec。

    返回**已通过结构检查**的候选规则；它们仍须过 ``admit`` 的三条闸门
    才能进规则库。这里不做准入——推断与准入是两件事，
    混在一起会让"推断失败"和"规则不合格"无法区分。

    完成判据：至少一条 CVE 由 L0-b <b>独立</b>覆盖（否则它没有增量价值）。
    """
    out: list[SourceSpec | SinkSpec | PatternSpec] = []
    # 按 (repo, 类) 分组：同模块的接口共享同一份上下文，
    # 分组后连续处理，缓存与人工排查都更方便。分组内按方法名排序。
    groups: dict[tuple[str, str], list[ExtractedInterface]] = defaultdict(list)
    for iface in interfaces:
        groups[(iface.repo, iface.class_name)].append(iface)

    for key in sorted(groups):
        for iface in sorted(groups[key], key=lambda i: (i.method_name, i.code or -1)):
            prompt = build_prompt(iface)
            try:
                candidate = _infer_one(ctx, iface, prompt, llm)
            except BudgetExceeded as e:
                # 预算耗尽不是错误，是"只能做到这里"。记降级后<b>停止</b>，
                # 不继续调用——继续只会每次都抛，把日志刷满。
                ctx.degradations.record(
                    repo=iface.repo,
                    error=f"L0-b 推断预算耗尽：{e}",
                    fallback="l0b_budget_exhausted",
                    impact="其余接口未做推断，规则覆盖范围停留在已完成的批次",
                )
                return out
            except Exception as e:  # noqa: BLE001 - 单条失败不得带走整批
                ctx.degradations.record(
                    repo=iface.repo,
                    error=f"{iface.class_name}::{iface.method_name} 推断失败："
                    f"{type(e).__name__}: {e}",
                    fallback="l0b_infer_failed",
                    impact="该接口没有生成的规则，其余接口不受影响",
                )
                continue
            out.extend(candidate)
    return out


def build_prompt(iface: ExtractedInterface, diff: str = "") -> str:
    """组装单条推断 prompt。

    ``idl`` 段填的是从提取结果重建的<b>签名</b>，不是 .idl 原文——
    到了这一步原文已经不在内存里，而且重建出的签名更紧凑、更稳定
    （同一接口在两次运行里必然得到同一个 prompt，缓存才有意义）。
    """
    signature = f"{iface.class_name}::{iface.method_name}(" + ", ".join(iface.params) + ")"
    calls = "\n".join(f"  {name}()" for name in iface.body_calls) or "  （无调用证据）"
    return PROMPT_TEMPLATE.format(
        idl=f"[{iface.entry_type.value}] {iface.stub_file}\n{signature}",
        stub=f"分支体内调用了：\n{calls}",
        diff=diff or "（无）",
    )


def cache_key(iface: ExtractedInterface, llm: LLMClient) -> str:
    """推断结果的缓存 key。

    四项都不可省：接口内容（变了就该重算）、prompt 版本、模型 ID、
    以及入口类型（同一方法名挂在不同入口下是不同的规则）。
    """
    return "|".join(
        [
            f"prompt={PROMPT_VERSION}",
            f"model={llm.model_id}",
            f"entry={iface.entry_type.value}",
            f"iface={iface.repo}/{iface.class_name}/{iface.method_name}",
            f"params={','.join(iface.params)}",
            f"calls={','.join(iface.body_calls)}",
        ]
    )


# ============================================================ 内部


def _infer_one(
    ctx: StepContext,
    iface: ExtractedInterface,
    prompt: str,
    llm: LLMClient,
) -> list[SourceSpec | SinkSpec | PatternSpec]:
    """单个接口的推断，带缓存。

    缓存命中时既不调模型、也不重新构造——产物里的对象是从
    JSON 反序列化回来的，因此两次运行得到<b>逐字段相同</b>的结果，
    即使模型本身已经变了。
    """
    key = ctx.store.key(kind="l0b_infer", raw=cache_key(iface, llm))

    def compute() -> Inference:
        return llm.complete_structured(prompt, Inference, system=SYSTEM_PROMPT)

    memo = ctx.store.memoize(
        kind="l0b_inference", key=key, model=Inference, compute=compute
    )
    return _to_specs(ctx, iface, result=memo.value)


#: 类别词 —— 模型的 ``source_kind`` / ``sink_kind`` 若填了这些，等于没填。
#:
#: 为什么要专门拦：它们是合法标识符，所以闸门①（符号存在性）拦不住——
#: ``"ipc"`` 几乎必然作为子串出现在某个注释或文件名里，于是"存在性检查通过"。
#: 而规则做成之后永远匹配不到调用点：它进了规则库、算进了覆盖率，
#: 却一条都报不出来。这正是本项目最不能接受的那种失败。
_GENERIC_KINDS = frozenset(
    {
        "ipc", "napi", "net", "network", "config", "configuration",
        "parcel", "parcelable", "system", "privileged", "memory", "input",
        "source", "sink", "unknown", "none", "null", "n/a", "other",
    }
)


def _usable_kind(raw: str) -> str:
    """把模型给的 kind 收成一个能当 API 名用的字符串；不可用返回空串。

    两道判定，都是"宁可作废也不挂空"：
      · 不是合法标识符（含空格、含标点、是句子）→ 作废；
      · 是类别词 → 作废。
    """
    text = (raw or "").strip()
    if not text or text.lower() in _GENERIC_KINDS:
        return ""
    if not _is_identifier(text):
        return ""
    return text


def _is_identifier(text: str) -> bool:
    """``ReadString`` / ``napi_get_value_string_utf8`` / ``A::B`` 都算。"""
    parts = text.split("::")
    return all(
        p and (p[0].isalpha() or p[0] == "_") and all(c.isalnum() or c == "_" for c in p)
        for p in parts
    )


def _to_specs(
    ctx: StepContext, iface: ExtractedInterface, *, result: Inference
) -> list[SourceSpec | SinkSpec | PatternSpec]:
    """把一次推断转成规则对象。三种产出彼此独立，可以同时产出。"""
    out: list[SourceSpec | SinkSpec | PatternSpec] = []
    stem = f"{iface.repo.upper()}_{iface.class_name}_{iface.method_name}".replace(
        "::", "_"
    )
    cwe = _clean_cwe(result.cwe)
    guards = [g for g in result.expected_sanitizer if g.strip()]

    source_kind = _usable_kind(result.source_kind)
    sink_kind = _usable_kind(result.sink_kind)

    # 模型说"是 source"但填的是类别词 → 这条推断作废。记降级而不是静默丢弃：
    # 这类失败说明 prompt 需要修，而静默丢弃会让"L0-b 这次没产出"变成
    # 一个查不出原因的现象。
    for role, raw, usable in (
        ("source", result.source_kind, source_kind),
        ("sink", result.sink_kind, sink_kind),
    ):
        claimed = result.is_source if role == "source" else result.is_sink
        if claimed and raw.strip() and not usable:
            ctx.degradations.record(
                repo=iface.repo,
                error=f"{iface.class_name}::{iface.method_name} 的 {role}_kind "
                f"不是可用的调用名：{raw.strip()!r}",
                fallback=FALLBACK_L0B_VAGUE,
                impact=IMPACT_L0B_VAGUE,
            )

    # receiver_type 留空而不是填 iface.class_name：L0-a 的词表里
    # 这一栏是「API 所属的接收者类型」（如 MessageParcel*），推导不出来
    # 就留空。填成被审计的 SA 类名是<b>一个错的断言</b>——
    # 它会让下游去这个类下面找一个根本不存在的同名方法。
    if result.is_source and source_kind:
        out.append(
            SourceSpec(
                id=f"L0B_SRC_{stem}",
                match=CallMatch(receiver_type="", method=source_kind),
                entry_type=iface.entry_type,
                cwe_relevance=[cwe] if cwe else [],
                provenance="L0-b",
            )
        )

    if result.is_sink and sink_kind:
        out.append(
            SinkSpec(
                id=f"L0B_SINK_{stem}",
                match=CallMatch(receiver_type="", method=sink_kind),
                cwe_relevance=[cwe] if cwe else [],
                provenance="L0-b",
            )
        )

    # 只有"是 sink 且给出了 sanitizer"才合成 PatternSpec：
    # 没有 sanitizer 就没有 required_guard，那样合成出来的规则<b>必然挂空</b>
    # （任何分支都会被判成缺校验）。挂空规则比没有规则更糟——
    # 它会被算进覆盖率。
    if result.is_sink and sink_kind and guards:
        out.append(
            PatternSpec(
                id=f"L0B_{stem}",
                semantics=(
                    f"接口 {iface.class_name}::{iface.method_name} 在 "
                    f"{iface.entry_type.value} 入口执行了 {sink_kind}，"
                    f"但缺少 {', '.join(guards)} 校验"
                ),
                cwe=cwe or "CWE-284",
                sensitive_ops=[
                    GuardedOp(
                        description=sink_kind,
                        match=CallMatch(receiver_type="", method=sink_kind),
                    )
                ],
                required_guard=guards,
                guard_scope=GuardScope(),
                provenance="L0-b",
            )
        )
    return out


def _clean_cwe(raw: str) -> str:
    """只接受 ``CWE-<数字>`` 形态。

    第一性：CWE 编号会进覆盖矩阵。让一个模型编出来的字符串进去，
    矩阵里就会多一行永远补不上、也永远说不清是什么的"CWE"。
    宁可留空——留空的后果只是这一条不贡献覆盖信息。
    """
    text = (raw or "").strip().upper().replace(" ", "")
    if not text.startswith("CWE-"):
        return ""
    digits = text[4:]
    return f"CWE-{digits}" if digits.isdigit() else ""
