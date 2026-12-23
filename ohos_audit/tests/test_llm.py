"""LLM 访问层的测试。

这些测试全部<b>不联网、不花钱</b>——这正是 core 把 LLM 做成 Protocol
的目的：L3/L4/L6 是最贵的三层，如果测试必须真调模型，
结果就是"跑不起测试 → 不写测试 → 每改一次都靠手工验证"。
"""

from __future__ import annotations

import pytest
from pydantic import BaseModel

from ohos_audit.core import (
    COST,
    BudgetExceeded,
    CachedLLM,
    LLMError,
    ScriptedLLM,
    TriageVerdict,
)
from ohos_audit.core import llm as llm_module

VERDICT_JSON = (
    '{"finding_id":"f1","decision":"keep","confidence":0.9,'
    '"reasoning":"a.cpp:42 处无校验","preconditions":[],"suggested_cwe":"CWE-862"}'
)


@pytest.fixture(autouse=True)
def _reset_budget():
    """每个测试前后重置全局预算，避免相互污染。"""
    llm_module._BUDGET_LIMIT[0] = None
    COST.reset()
    yield
    llm_module._BUDGET_LIMIT[0] = None
    COST.reset()


# ============================================================ ScriptedLLM


def test_scripted_structured_output() -> None:
    fake = ScriptedLLM(responses={"CWE-862": VERDICT_JSON})
    out = fake.complete_structured("分析 CWE-862 这条路径", TriageVerdict)
    assert out.decision == "keep"
    assert out.confidence == 0.9


def test_scripted_raises_when_unmatched() -> None:
    """没匹配到就报错，不要返回一个假的默认值。

    第一性：测试替身静默返回默认值，会让"忘了配响应"变成
    "测试通过但什么也没验证"。
    """
    fake = ScriptedLLM(responses={"needle": "{}"})
    with pytest.raises(LLMError, match="没有匹配到"):
        fake.complete("完全无关的 prompt")


def test_scripted_rejects_malformed_response() -> None:
    fake = ScriptedLLM(default='{"decision":"keep"}')  # 缺必填字段
    with pytest.raises(LLMError, match="不符合"):
        fake.complete_structured("x", TriageVerdict)


def test_scripted_records_calls() -> None:
    fake = ScriptedLLM(default=VERDICT_JSON)
    fake.complete_structured("a", TriageVerdict)
    fake.complete_structured("b", TriageVerdict)
    assert len(fake.calls) == 2


# ============================================================ 缓存


def test_cache_hit_avoids_second_call() -> None:
    fake = ScriptedLLM(default=VERDICT_JSON)
    llm = CachedLLM(fake)

    llm.complete_structured("同一个 prompt", TriageVerdict)
    llm.complete_structured("同一个 prompt", TriageVerdict)

    assert len(fake.calls) == 1, "第二次应命中缓存"
    assert llm.hits == 1 and llm.misses == 1
    assert llm.hit_rate == 0.5


def test_cache_key_includes_model_id() -> None:
    """★ 架构文档风险项：缓存 key 不含模型版本 → 换模型后命中旧缓存。

    这里用代码把这个风险堵死。
    """
    a = CachedLLM(ScriptedLLM(default="x", model_id="model-a"))
    b = CachedLLM(ScriptedLLM(default="x", model_id="model-b"))
    assert a.cache_key("p", "S", "") != b.cache_key("p", "S", "")


def test_cache_key_includes_temperature() -> None:
    fake = ScriptedLLM(default="x")
    cold = CachedLLM(fake, temperature=0.0)
    hot = CachedLLM(fake, temperature=0.7)
    assert cold.cache_key("p", "S", "") != hot.cache_key("p", "S", "")


def test_cache_key_includes_schema_name() -> None:
    llm = CachedLLM(ScriptedLLM(default="x"))
    assert llm.cache_key("p", "TriageVerdict", "") != llm.cache_key("p", "PoCResult", "")


def test_cache_key_includes_system_prompt() -> None:
    llm = CachedLLM(ScriptedLLM(default="x"))
    assert llm.cache_key("p", "S", "sys-a") != llm.cache_key("p", "S", "sys-b")


def test_cache_survives_reload(tmp_path) -> None:
    """缓存落盘后，换一个进程也应当命中。

    第一性：赛题要求稳定复现。缓存把"这次的结果"钉死，
    即使模型版本更新导致行为变化，重跑也能得到同一份结果。
    """
    path = str(tmp_path / "llm_cache.json")

    fake1 = ScriptedLLM(default=VERDICT_JSON)
    CachedLLM(fake1, cache_path=path).complete_structured("p", TriageVerdict)
    assert len(fake1.calls) == 1

    fake2 = ScriptedLLM(default=VERDICT_JSON)
    out = CachedLLM(fake2, cache_path=path).complete_structured("p", TriageVerdict)

    assert fake2.calls == [], "第二次不应触达真实客户端"
    assert out.decision == "keep"


def test_corrupt_cache_does_not_crash(tmp_path) -> None:
    """缓存损坏不该让跑批起不来——丢掉重算即可，代价只是慢一点。"""
    path = tmp_path / "llm_cache.json"
    path.write_text("{ not valid json", encoding="utf-8")

    fake = ScriptedLLM(default=VERDICT_JSON)
    llm = CachedLLM(fake, cache_path=str(path))
    assert llm.complete_structured("p", TriageVerdict).decision == "keep"


def test_cached_output_is_revalidated() -> None:
    """缓存命中也要走一遍 schema 校验。

    第一性：缓存里存的可能是旧版本 schema 写的 JSON。
    直接返回 dict 会让契约漂移潜伏到很远的地方才爆。
    """
    fake = ScriptedLLM(default=VERDICT_JSON)
    llm = CachedLLM(fake)
    llm.complete_structured("p", TriageVerdict)

    # 手动塞一条缺字段的缓存
    key = llm.cache_key("p", "TriageVerdict", "")
    llm._mem[key] = '{"finding_id":"x"}'  # noqa: SLF001 - 测试内部行为

    with pytest.raises(Exception):  # noqa: B017 - pydantic ValidationError
        llm.complete_structured("p", TriageVerdict)


# ============================================================ 预算熔断


def test_budget_exceeded_blocks_call() -> None:
    """长跑批必须有成本上限。

    第一性：一次跑飞的 prompt 循环就能烧掉整个赛季的预算，
    而这类问题在账单出来之前完全不可见。
    """
    llm_module._BUDGET_LIMIT[0] = 1.0
    COST.add("claude-opus-5", 1_000_000)  # 花掉 $15

    fake = ScriptedLLM(default=VERDICT_JSON)
    llm = CachedLLM(fake)
    with pytest.raises(BudgetExceeded, match="熔断"):
        llm.complete_structured("p", TriageVerdict)
    assert fake.calls == [], "熔断后不应真的调用"


def test_cache_hit_bypasses_budget_check() -> None:
    """命中缓存不花钱，因此不该被预算挡住。

    第一性：预算熔断的目的是防止继续<b>花钱</b>。
    把免费的缓存命中一起挡掉，只会让已经在预算内的重跑无法完成。
    """
    fake = ScriptedLLM(default=VERDICT_JSON)
    llm = CachedLLM(fake)
    llm.complete_structured("p", TriageVerdict)  # 先填充缓存

    llm_module._BUDGET_LIMIT[0] = 0.0
    COST.add("claude-opus-5", 1_000_000)

    assert llm.complete_structured("p", TriageVerdict).decision == "keep"


def test_llm_client_protocol_is_satisfied() -> None:
    """ScriptedLLM 与 LangChainLLM 都必须满足 LLMClient 协议。"""
    from ohos_audit.core import LLMClient

    assert isinstance(ScriptedLLM(), LLMClient)


# ============================================================ 模型能力分流
#
# 背景：channel A/B 的第一步都是 complete_structured（生成 harness / PoC）。
# 而 ``with_structured_output`` 在支持 tools 的 provider 上就是"bind_tools +
# 把 tool_choice 钉死"，思考类模型不接受钉死 —— 请求期 400，连第一步都过不去。
# L4 在默认档位（strong=deepseek-reasoner）下就是这样整层跑不起来的。
#
# 下面这些测试**不联网、不需要 key**：直接绕过 __init__ 注入替身模型。


class _FakeResponse:
    """只带 content 的最小响应对象。"""

    def __init__(self, content: object) -> None:
        self.content = content


class _FakeChatModel:
    """只实现 LangChainLLM 实际用到的那两个方法的替身。

    ``allow_structured`` 为假时，``with_structured_output`` 直接断言失败 ——
    这正是"回退被撤掉"的形态：代码一旦又走回强制 tool_choice，测试就红。
    """

    def __init__(
        self, *, text: str = "", structured: object | None = None,
        allow_structured: bool = False,
    ) -> None:
        self.text = text
        self.structured = structured
        self.allow_structured = allow_structured
        self.structured_calls: list[object] = []
        self.structured_invokes: list[object] = []
        self.text_invokes: list[object] = []

    def with_structured_output(self, schema: object, **kwargs: object) -> object:
        assert self.allow_structured, (
            f"{schema} 走了强制 tool_choice —— 该模型不支持，实机上这一步是 400"
        )
        self.structured_calls.append(schema)
        model = self
        # 调用方用 ``include_raw=True`` 取原始响应做 token 记账（``_track`` 要的
        # ``usage_metadata`` 挂在 raw 上，解析后的 Pydantic 对象没有）。替身要
        # 照着这个形状回，否则测的就不是真代码走的那条路。
        include_raw = bool(kwargs.get("include_raw"))

        class _Chain:
            """真实现是 Runnable，调用点是 ``chain.invoke``，形状要对上。"""

            def invoke(self, messages: object) -> object:
                model.structured_invokes.append(messages)
                if include_raw:
                    return {
                        "raw": _FakeResponse(""),
                        "parsed": model.structured,
                        "parsing_error": None,
                    }
                return model.structured

        return _Chain()

    def invoke(self, messages: object) -> _FakeResponse:
        self.text_invokes.append(messages)
        return _FakeResponse(self.text)


def _langchain_llm(model_id: str, model: object) -> llm_module.LangChainLLM:
    """绕过 __init__ 造一个 LangChainLLM —— 不构造真客户端、不读凭据。"""
    llm = llm_module.LangChainLLM.__new__(llm_module.LangChainLLM)
    llm.model_id = model_id
    llm._model = model  # noqa: SLF001 - 替身注入
    return llm


def test_no_tool_choice_model_falls_back_to_prompt() -> None:
    """不支持 tool_choice 的模型必须退化到"schema 写进 prompt + 解析文本"。

    这条是端到端的：回退拆掉就红（替身的 with_structured_output 会断言失败）。
    """
    model = _FakeChatModel(
        allow_structured=False,
        text=f"好的，结果如下：\n```json\n{VERDICT_JSON}\n```",
    )
    llm = _langchain_llm("deepseek:deepseek-reasoner", model)

    out = llm.complete_structured("判定这条 finding", TriageVerdict)

    assert out.decision == "keep"
    assert out.confidence == 0.9
    assert model.structured_calls == [], "不支持 tool_choice 的模型不该走这条路"
    assert len(model.text_invokes) == 1
    sent = model.text_invokes[0][-1]["content"]
    assert "decision" in sent and "properties" in sent, "schema 必须真的写进 prompt"


def test_tool_choice_model_keeps_original_path() -> None:
    """支持 tool_choice 的模型仍走 provider 侧 schema 约束。

    反向断言：谁把 claude 系塞进 NO_TOOL_CHOICE，这条就红。
    """
    verdict = TriageVerdict.model_validate_json(VERDICT_JSON)
    model = _FakeChatModel(allow_structured=True, structured=verdict, text="不该被读到")
    llm = _langchain_llm("claude-opus-5", model)

    assert llm.complete_structured("p", TriageVerdict).decision == "keep"
    assert model.structured_calls == [TriageVerdict]
    assert model.structured_invokes, "原路径应当调用结构化链"
    assert model.text_invokes == [], "支持 tool_choice 的模型不该走文本回退"


def test_fallback_parses_plain_json_without_fence() -> None:
    """模型不围栏、纯 JSON 时同样要能解析。"""
    model = _FakeChatModel(allow_structured=False, text=VERDICT_JSON)
    llm = _langchain_llm("deepseek:deepseek-reasoner", model)
    assert llm.complete_structured("p", TriageVerdict).finding_id == "f1"


def test_fallback_without_json_raises_named_error() -> None:
    """拿不到 JSON 必须抛具名错误，**不能**返回空 dict。

    第一性：返回空 dict 会让 pydantic 报一堆 required 缺失，
    把"模型没按格式答"读成"schema 定义有问题"，排查方向直接被带偏。
    """
    model = _FakeChatModel(allow_structured=False, text="我觉得这条 finding 没问题。")
    llm = _langchain_llm("deepseek:deepseek-reasoner", model)
    with pytest.raises(LLMError, match="找不到 JSON"):
        llm.complete_structured("p", TriageVerdict)


def test_capability_tables_match_prefixed_model_ids() -> None:
    """档位配置写的是 ``provider:model``，能力表必须能匹配到。

    第一性：表按裸模型名登记，配置里带前缀。少一步归一，
    ``accepts_sampling_params("anthropic:claude-opus-5")`` 会恒为真 ——
    表在，但等于不存在，而且失败方式是静默的（参数没被丢弃 → 400）。
    """
    from ohos_audit.core import accepts_sampling_params, accepts_tool_choice

    assert accepts_sampling_params("anthropic:claude-opus-5") is False
    assert accepts_tool_choice("deepseek:deepseek-reasoner") is False
    # 同一 provider 的另一个模型不受牵连：两张表按模型名匹配，不按厂商。
    assert accepts_tool_choice("deepseek:deepseek-chat") is True
    assert accepts_sampling_params("deepseek:deepseek-chat") is True

@pytest.mark.parametrize("payload", ["[]", "null", '"text"', '{"key": 123}'])
def test_invalid_cache_shape_is_discarded(tmp_path, payload) -> None:
    path = tmp_path / "cache.json"
    path.write_text(payload, encoding="utf-8")
    client = CachedLLM(ScriptedLLM(default="ok"), cache_path=str(path))
    assert client._mem == {}
    assert client.complete("p") == "ok"


def test_cache_creates_parent_and_preserves_other_clients(tmp_path) -> None:
    path = str(tmp_path / "new" / "cache.json")
    first = CachedLLM(ScriptedLLM(default="first"), cache_path=path)
    second = CachedLLM(ScriptedLLM(default="second"), cache_path=path)
    assert first.complete("a") == "first"
    assert second.complete("b") == "second"
    reloaded = CachedLLM(ScriptedLLM(), cache_path=path)
    assert reloaded.complete("a") == "first"
    assert reloaded.complete("b") == "second"


def test_structured_calls_record_usage_even_on_parse_failure() -> None:
    from types import SimpleNamespace

    class Answer(BaseModel):
        value: str

    class Model:
        def with_structured_output(self, schema, *, include_raw):
            assert schema is Answer
            assert include_raw
            return self

        def invoke(self, _messages):
            return response

    client = object.__new__(llm_module.LangChainLLM)
    client.model_id = "test-model"
    client._model = Model()
    response = {
        "raw": SimpleNamespace(usage_metadata={"total_tokens": 100, "output_tokens": 20}),
        "parsed": Answer(value="ok"),
        "parsing_error": None,
    }
    assert client.complete_structured("p", Answer).value == "ok"
    assert COST.snapshot()[0] == 100
    response["parsed"] = None
    response["parsing_error"] = ValueError("invalid response")
    with pytest.raises(LLMError, match="invalid response"):
        client.complete_structured("p", Answer)
    assert COST.snapshot()[0] == 200

    response["parsing_error"] = None
    with pytest.raises(LLMError, match="缺少 Answer 结构化结果"):
        client.complete_structured("p", Answer)
    assert COST.snapshot()[0] == 300


def test_zero_budget_blocks_first_uncached_call() -> None:
    llm_module._BUDGET_LIMIT[0] = 0.0
    fake = ScriptedLLM(default="ok")
    with pytest.raises(BudgetExceeded):
        CachedLLM(fake).complete("p")
    assert fake.calls == []


# ============================================================ 模型缺席具名化（M1）


def test_unavailable_reason_names_our_own_failures() -> None:
    """本包自己抛的三类按文案可靠区分（文案就在 llm.py 里，改一处即可）。"""
    from ohos_audit.core import unavailable_reason

    assert unavailable_reason(
        LLMError("模型 x 不可用：anthropic 未配置凭据：ANTHROPIC_API_KEY 均为空。")
    ).startswith("no_credentials:")
    assert unavailable_reason(
        LLMError("需要 langchain 才能使用 LangChainLLM。")
    ).startswith("langchain_missing:")
    assert unavailable_reason(
        LLMError("未知的模型档位：turbo（可选 fast / balanced / strong）")
    ).startswith("tier_invalid:")
    # langchain 没装时其实是 ImportError 从 ``LangChainLLM.__init__`` 里冒出来
    assert unavailable_reason(
        ImportError("No module named 'langchain_openai'")
    ).startswith("langchain_missing:")


def test_unavailable_reason_classifies_provider_text() -> None:
    """provider 的报错文案不统一，只能 best-effort 归类 —— 但四类要分得开。"""
    from ohos_audit.core import unavailable_reason

    assert unavailable_reason(
        Exception("Error code: 429 - rate limit exceeded")
    ).startswith("quota_exhausted:")
    assert unavailable_reason(
        Exception("Connection timed out while contacting provider")
    ).startswith("network_error:")
    assert unavailable_reason(
        Exception("Unrecognized model 'gpt-x'")
    ).startswith("model_unavailable:")
    assert unavailable_reason(Exception("完全没见过的报错")).startswith("unknown:")


def test_unavailable_reason_budget_exceeded() -> None:
    from ohos_audit.core import unavailable_reason

    assert unavailable_reason(BudgetExceeded("本轮超预算")).startswith("budget_exceeded:")


def test_unavailable_reason_folds_to_one_line() -> None:
    from ohos_audit.core import unavailable_reason

    reason = unavailable_reason(LLMError("第一行\n  第二行\t还有制表符"))
    assert "\n" not in reason and "\t" not in reason


def test_build_llm_failure_is_nameable() -> None:
    """真实构造失败的异常必须能被 ``unavailable_reason`` 归成具名类别。"""
    from ohos_audit.core import Config, build_llm, unavailable_reason

    with pytest.raises(LLMError) as exc:
        build_llm(Config(), "not-a-tier")
    assert unavailable_reason(exc.value).startswith("tier_invalid:")


def test_current_deepseek_thinking_models_use_json_prompt_path() -> None:
    from ohos_audit.core.llm import accepts_tool_choice
    assert accepts_tool_choice("deepseek:deepseek-flash")
    assert not accepts_tool_choice("deepseek:deepseek-v4-pro")


def test_prompt_structured_output_ignores_complete_schema_echo() -> None:
    """Provider 的额外 schema 控制键不能使完整 PoC 草案丢失。"""
    from types import SimpleNamespace

    class Answer(BaseModel):
        model_config = {"extra": "forbid"}
        source: str
        build_script: str

    class Model:
        def invoke(self, _messages):
            return SimpleNamespace(
                content='{"source":"int main(){}","build_script":"make",'
                        '"additionalProperties":false}',
                usage_metadata=None,
            )

    client = llm_module.LangChainLLM.__new__(llm_module.LangChainLLM)
    client.model_id = "deepseek-pro"
    client._model = Model()
    result = client._via_prompt([{"role": "user", "content": "draft"}], Answer)
    assert result.source == "int main(){}"
    assert result.build_script == "make"


# ============================================================ 单次调用的墙钟上限


def _limits_client(model_id: str) -> llm_module.LangChainLLM:
    """只带 model_id 的实例，用来单独验 ``_apply_call_limits``。"""
    client = llm_module.LangChainLLM.__new__(llm_module.LangChainLLM)
    client.model_id = model_id
    return client


@pytest.mark.parametrize(
    ("model_id", "expected"),
    [
        ("openai:kimi-k2.7-code", "request_timeout"),
        ("deepseek:deepseek-chat", "request_timeout"),
        ("anthropic:claude-opus-5", "default_request_timeout"),
        ("google_genai:gemini-2.5-pro", "timeout"),
    ],
)
def test_call_timeout_maps_to_the_provider_parameter_name(model_id, expected) -> None:
    """timeout 必须翻成各家 SDK 认的参数名。

    第一性：传错名字在 pydantic 层是**构造期** ``ValidationError`` ——
    一个"给调用加保险"的设置写错，代价是整层起不来。
    """
    kwargs: dict = {}
    _limits_client(model_id)._apply_call_limits(kwargs, timeout_s=360.0, max_retries=0)
    assert kwargs == {expected: 360.0, "max_retries": 0}


def test_provider_without_a_known_kwarg_gets_no_call_limit() -> None:
    """表外的 provider 一律不传：宁可少一道保险，也不误炸构造。

    与 ``accepts_sampling_params`` 同一处置。反向断言：谁把
    ``request_timeout`` 当成通用名硬塞，这条就红。
    """
    kwargs: dict = {}
    _limits_client("ollama:llama3")._apply_call_limits(
        kwargs, timeout_s=360.0, max_retries=0
    )
    assert kwargs == {}


def test_explicit_call_limits_win_over_the_default() -> None:
    """调用方显式传进来的参数优先，本方法只补缺省。"""
    kwargs: dict = {"request_timeout": 30, "max_retries": 5}
    _limits_client("openai:kimi-k3")._apply_call_limits(
        kwargs, timeout_s=360.0, max_retries=0
    )
    assert kwargs == {"request_timeout": 30, "max_retries": 5}


def test_no_timeout_configured_leaves_the_client_alone() -> None:
    """``timeout_s=None`` 是"不设上限"，不是"设成 0"。"""
    kwargs: dict = {}
    _limits_client("openai:kimi-k3")._apply_call_limits(
        kwargs, timeout_s=None, max_retries=0
    )
    assert kwargs == {}


@pytest.mark.parametrize(
    "exc",
    [
        TimeoutError("timed out"),
        type("ReadTimeout", (OSError,), {})("连接超时"),   # 类名里带 timeout
        RuntimeError("HTTPSConnectionPool: Read timed out."),  # 只有文案带
    ],
)
def test_timeout_detection_covers_types_and_messages(exc) -> None:
    """provider SDK 有的抛专门类型、有的只把 "timed out" 写进消息。两种都要认。"""
    assert llm_module._is_timeout(exc)


def test_non_timeout_is_not_mistaken_for_a_timeout() -> None:
    """配额不足、模型名错都不该被认成超时——它们的修法完全不同。"""
    assert not llm_module._is_timeout(ValueError("配额不足"))
    assert not llm_module._is_timeout(RuntimeError("unrecognized model: kimi-x"))


def test_provider_timeout_becomes_a_named_llm_error() -> None:
    """超时要变成 ``LLMError``。

    第一性：L4 按 ``LLMError`` 把"模型侧失败"与"编译失败"分成两条路
    （``_MODEL_SIDE_FAILURE``）。provider 原样抛的异常认不出来，会掉进
    "未预期异常"那一桶，降级文案就从"模型不可用"偏到"仓库头文件"。
    """
    class _Slow:
        def invoke(self, _messages):
            raise TimeoutError("Read timed out.")

    client = _langchain_llm("openai:kimi-k2.7-code", _Slow())
    client.timeout_s = 360.0
    with pytest.raises(LLMError, match="模型调用超时"):
        client.complete("p")


def test_structured_timeout_becomes_a_named_llm_error() -> None:
    """结构化那条路也要翻译——L4 的 harness 生成走的正是它。"""
    class _Chain:
        def invoke(self, _messages):
            raise TimeoutError("request timed out")

    class _Model:
        def with_structured_output(self, _schema, include_raw=False):  # noqa: ARG002 - 名字要留住，调用方按关键字传
            return _Chain()

    client = _langchain_llm("openai:kimi-k2.7-code", _Model())
    client.timeout_s = 360.0
    with pytest.raises(LLMError, match="模型调用超时"):
        client.complete_structured("p", TriageVerdict)


def test_non_timeout_failures_are_not_renamed() -> None:
    """只翻译超时：别的异常原样抛出，改动面越小越好。"""
    class _Broken:
        def invoke(self, _messages):
            raise ValueError("配额不足")

    client = _langchain_llm("openai:kimi-k2.7-code", _Broken())
    client.timeout_s = 360.0
    with pytest.raises(ValueError, match="配额不足"):
        client.complete("p")


def test_build_llm_forwards_the_call_limits(monkeypatch) -> None:
    """配置里的 ``timeout_s`` / ``max_retries`` 必须真的走到客户端构造上。

    反向断言：谁把这两项读进 Config 却没往下传，这条就红——它们会退化成
    "配置里写着 360，实际还是 SDK 默认的 600×3"。
    """
    from ohos_audit.core import Config, build_llm

    seen: dict = {}

    class _Spy:
        def __init__(self, model_id, **kwargs):
            self.model_id = model_id  # CachedLLM 会读它
            seen["model_id"] = model_id
            seen.update(kwargs)

    monkeypatch.setattr(llm_module, "LangChainLLM", _Spy)
    monkeypatch.setattr(llm_module, "missing_credentials", lambda *_, **__: "")
    cfg = Config()
    cfg.llm.timeout_s = 360.0
    cfg.llm.max_retries = 0

    build_llm(cfg, "fast")

    assert seen["timeout_s"] == 360.0
    assert seen["max_retries"] == 0
    assert seen["temperature"] == cfg.llm.temperature
