"""L3 测试。

全部不联网、不花钱 —— ScriptedLLM 让本层变成可单测的普通代码。
"""

from __future__ import annotations

import json

import pytest

from ohos_audit.core import (
    BudgetExceeded,
    FALLBACK_CONTEXT_MISSING,
    FALLBACK_LLM_UNAVAILABLE,
    Channel,
    ContextBundle,
    Decision,
    Finding,
    LLMBinding,
    LLMError,
    Loc,
    PoCResult,
    PoCStatus,
    RuleStats,
    ScriptedLLM,
    Severity,
    StepContext,
    SuppressionTable,
    TriageVerdict,
    Workspace,
)
from ohos_audit.l3_triage import context as ctx_mod
from ohos_audit.l3_triage import review_queue
from ohos_audit.l3_triage.backfill import backfill
from ohos_audit.l3_triage.judge import judge
from ohos_audit.l3_triage.main import build_llm_or_none, build_llm_with_reason, run
from ohos_audit.l3_triage.schema import JudgeOutput, Verdicts
from ohos_audit.l3_triage.suppress import TABLE_KIND, apply_suppression, load_table
from ohos_audit.l3_triage.thresholds import apply_thresholds, classify, has_citation

VERDICT_JSON = json.dumps(
    {
        "confidence": 0.9,
        "reasoning": "softbus_client_stub.cpp:42 处无 CheckPermission",
        "blocking_evidence": None,
        "preconditions": ["调用方能拿到 SA 句柄"],
        "suggested_cwe": "CWE-862",
    }
)


def make_finding(**kw) -> Finding:
    base = dict(
        finding_id="f1", repo="communication_dsoftbus", query_id="OHOS-SA-001",
        cwe="CWE-862", source=Loc(file="a.cpp", line=10),
        sink=Loc(file="a.cpp", line=42), severity=Severity.HIGH,
    )
    return Finding(**{**base, **kw})


def make_bundle(finding_id: str = "f1") -> ContextBundle:
    return ContextBundle(
        finding_id=finding_id,
        source=Loc(file="a.cpp", line=10),
        sink=Loc(file="a.cpp", line=42),
        path_funcs=["void Decode() {\n  memcpy(x, y, len);\n}"],
    )


# ---------------------------------------------------------------- 第一级


def test_suppression_drops_disabled() -> None:
    from ohos_audit.core import SuppressionTable

    table = SuppressionTable(disable=["OHOS-SA-001"])
    kept, outcome = apply_suppression(None, [make_finding()], table)
    assert kept == []
    assert outcome.disabled == 1 and outcome.reduction == 1.0


def test_suppression_demotes_to_seed() -> None:
    from ohos_audit.core import SuppressionTable

    table = SuppressionTable(demote_to_seed=["OHOS-SA-001"])
    kept, outcome = apply_suppression(None, [make_finding()], table)
    assert kept == [] and outcome.demoted == 1


def test_suppression_counts_incomplete_paths() -> None:
    """★ 广度档产出的断路径仍然保留，但必须计数上报。"""
    from ohos_audit.core import SuppressionTable

    kept, outcome = apply_suppression(
        None, [make_finding(path_complete=False, tier="breadth")],
        SuppressionTable(),
    )
    assert len(kept) == 1
    assert outcome.incomplete_path == 1


def test_suppression_passes_unknown_queries() -> None:
    from ohos_audit.core import SuppressionTable

    kept, outcome = apply_suppression(None, [make_finding()], SuppressionTable())
    assert len(kept) == 1 and outcome.survived == 1


def test_suppression_loads_l7_publication_from_previous_run(ctx) -> None:
    table = SuppressionTable(disable=["weak-query"], generated_at="now")
    ref = ctx.store.put_json(table, TABLE_KIND)
    ctx.store.publish_latest(ref, TABLE_KIND)
    later_ws = Workspace.create(ctx.workspace.root, run_id="later-run")
    later = StepContext.create(ctx.cfg, ctx.run, later_ws)

    assert load_table(later) == table


def test_rule_stats_require_min_samples() -> None:
    """样本量不足不给结论 —— 3 个样本算出的"精度 100%"没有意义。"""
    few = RuleStats(tp=3, fp=0).compute()
    assert few.insufficient_data and few.measured_precision is None
    many = RuleStats(tp=197, fp=8).compute()
    assert not many.insufficient_data
    assert many.measured_precision == pytest.approx(197 / 205)


# ---------------------------------------------------------------- 阈值


@pytest.mark.parametrize(
    ("conf", "expected"),
    [(0.9, Decision.KEEP), (0.7, Decision.KEEP), (0.5, Decision.UNCERTAIN),
     (0.3, Decision.DROP), (0.1, Decision.DROP)],
)
def test_classify(conf: float, expected: Decision, cfg) -> None:
    assert classify(conf, cfg) is expected


def test_decision_comes_from_thresholds_not_the_model() -> None:
    """★ 模型只报置信度，keep/drop 由阈值算。

    否则调阈值这件事没有意义 —— 模型的自报分类会覆盖它。
    """
    out = JudgeOutput(confidence=0.95, reasoning="a.cpp:1 处无校验")
    from ohos_audit.core import Config

    assert apply_thresholds("f1", out, Config()).decision is Decision.KEEP


def test_missing_citation_downgrades_to_uncertain() -> None:
    """★ 防幻觉：模型断言"这里有一处校验"但给不出行号。

    这类幻觉会把真漏洞判成安全，而且理由看起来充分。
    """
    out = JudgeOutput(confidence=0.95, reasoning="这里有一处长度校验，是安全的")
    from ohos_audit.core import Config

    assert apply_thresholds("f1", out, Config()).decision is Decision.UNCERTAIN


def test_truncated_context_downgrades() -> None:
    out = JudgeOutput(confidence=0.95, reasoning="a.cpp:1 处无校验")
    from ohos_audit.core import Config

    v = apply_thresholds("f1", out, Config(), truncated=True)
    assert v.decision is Decision.UNCERTAIN


def test_has_citation() -> None:
    assert has_citation("见 softbus_client_stub.cpp:42")
    assert has_citation("a/b-c.cpp:42:9")
    assert not has_citation("在入口处有权限校验")


# ---------------------------------------------------------------- SA operation_level 剪枝


def _verdict(level: str, *, conf: float = 0.5, reason: str = "a.cpp:42 处校验",
             truncated: bool = False) -> TriageVerdict:
    """SA 结构性告警走 operation_level 兜底 —— 这是 bluetooth 88/35 分叉的核心。"""
    out = JudgeOutput(confidence=conf, reasoning=reason, operation_level=level)
    from ohos_audit.core import Config

    return apply_thresholds("f1", out, Config(), truncated=truncated)


def test_high_privilege_low_confidence_needs_review() -> None:
    """High impact without caller proof remains available for review."""
    v = _verdict("high_privilege", conf=0.3)
    assert v.decision is Decision.UNCERTAIN


def test_high_privilege_with_proof_is_kept() -> None:
    v = _verdict("high_privilege", conf=0.9)
    assert v.decision is Decision.KEEP


def test_high_privilege_explicit_blocking_guard_is_dropped() -> None:
    from ohos_audit.core import Config
    out = JudgeOutput(
        confidence=0.15,
        reasoning="service.cpp:32 calls OperatePermissionCheck before dispatch",
        blocking_evidence="service.cpp:32 checks caller permission",
        operation_level="high_privilege",
    )
    verdict = apply_thresholds("guarded", out, Config())
    assert verdict.decision is Decision.DROP


def test_callback_dropped_even_when_confidence_high() -> None:
    """☆ 回调型（On*/Callback/Observer）即使 confidence=0.95 也压掉 ——
    对应 bluetooth 那 35 条 callback 低风险，不该占 keep 名额。"""
    v = _verdict("callback", conf=0.95)
    assert v.decision is Decision.DROP


def test_low_risk_dropped_even_when_confidence_high() -> None:
    v = _verdict("low_risk", conf=0.95)
    assert v.decision is Decision.DROP


def test_high_privilege_without_citation_downgrades() -> None:
    """☆ 高特权若给不出 file:line（防幻觉）→ 不 keep，转人工。"""
    v = _verdict("high_privilege", conf=0.9, reason="入口处有系统级权限校验")
    assert v.decision is Decision.UNCERTAIN


def test_high_privilege_truncated_downgrades() -> None:
    """☆ 高特权若上下文被截断 → uncertain，不武断 keep。"""
    v = _verdict("high_privilege", conf=0.95, truncated=True)
    assert v.decision is Decision.UNCERTAIN


def test_callback_truncated_downgrades() -> None:
    """☆ 回调型若被截断 → uncertain，而非直接 drop。"""
    v = _verdict("callback", truncated=True)
    assert v.decision is Decision.UNCERTAIN


def test_unknown_level_uses_pure_confidence() -> None:
    """☆ unknown 不进入特判，退化回纯阈值分类。"""
    from ohos_audit.core import Config

    hi = JudgeOutput(confidence=0.9, operation_level="unknown", reasoning="a.cpp:1")
    lo = JudgeOutput(confidence=0.1, operation_level="unknown", reasoning="a.cpp:1")
    mid = JudgeOutput(confidence=0.5, operation_level="unknown", reasoning="a.cpp:1")
    assert apply_thresholds("f1", hi, Config()).decision is Decision.KEEP
    assert apply_thresholds("f1", lo, Config()).decision is Decision.DROP
    assert apply_thresholds("f1", mid, Config()).decision is Decision.UNCERTAIN


def test_ipc_datapath_ignores_operation_level() -> None:
    """☆ IPC 数据流不传 operation_level（judge 里未附带），走纯阈值。"""
    from ohos_audit.core import Config

    out = JudgeOutput(confidence=0.5, reasoning="a.cpp:42")
    v = apply_thresholds("f1", out, Config())
    assert v.decision is Decision.UNCERTAIN


# ---------------------------------------------------------------- Prompt


def test_prompt_renders_full_path(cfg) -> None:
    finding = make_finding()
    package = ctx_mod.build_prompt(finding, make_bundle(), "IPC 缺权限校验", cfg)
    assert "a.cpp:10" in package.user and "a.cpp:42" in package.user
    assert "IPC 缺权限校验" in package.user
    assert not package.truncated


def test_prompt_flags_incomplete_path(cfg) -> None:
    finding = make_finding(
        query_id="cpp/ohos/parcel-unchecked-dereference",
        path_complete=False, tier="breadth",
    )
    package = ctx_mod.build_prompt(finding, make_bundle(), "x", cfg)
    assert "跨过程路径可能不完整" in package.user


def test_prompt_marks_truncation(cfg) -> None:
    """★ 超预算时标记而不是截断 —— 截断会让判定质量静默崩坏。"""
    cfg.l3.max_context_tokens = 10
    package = ctx_mod.build_prompt(make_finding(), make_bundle(), "x", cfg)
    assert package.truncated is True
    assert "memcpy" in package.user  # 源码没有被切掉


def test_prompt_marks_truncation_without_cutting_source(cfg) -> None:
    cfg.l3.max_context_tokens = 1
    bundle = make_bundle()
    package = ctx_mod.build_prompt(make_finding(), bundle, "x", cfg)
    assert bundle.path_funcs[0] in package.user


# ---------------------------------------------------------------- SA 结构化模式


def _sa_finding(**kw) -> Finding:
    base = dict(
        finding_id="sa1", repo="ability_ability_runtime",
        query_id="cpp/ohos/sa-relay-without-caller-check", cwe="CWE-287",
        source=Loc(file="ability_manager_stub.cpp", line=104),
        sink=Loc(file="ability_manager_stub.cpp", line=442), severity=Severity.HIGH,
    )
    return Finding(**{**base, **kw})


def test_sa_prompt_uses_structural_template(cfg) -> None:
    """★ SA 结构性告警必须走 SA 模板，不再问 source→sink。"""
    pkg = ctx_mod.build_prompt(_sa_finding(), make_bundle(), "SA 中继未校验", cfg)
    assert "服务型" in pkg.user and "回调型" in pkg.user
    assert "深层" in pkg.user
    # 不出现 IPC 模板的"恶意输入能否真的从 source 到达 sink"
    assert "能否真的从 source 到达 sink" not in pkg.user
    # system 也不同
    assert "Stub 类缺权限校验" in pkg.system


def test_sa_prompt_preserves_locations(cfg) -> None:
    pkg = ctx_mod.build_prompt(_sa_finding(), make_bundle(), "SA 中继", cfg)
    assert "ability_manager_stub.cpp:104" in pkg.user
    assert "ability_manager_stub.cpp:442" in pkg.user


def test_ipc_prompt_keeps_dataflow_template(cfg) -> None:
    """IPC 仍是数据流模板，不被 SA 模式误伤。"""
    finding = make_finding(query_id="cpp/ohos/parcel-unchecked-dereference")
    pkg = ctx_mod.build_prompt(finding, make_bundle(), "IPC 反序列化", cfg)
    assert "source 到达 sink" in pkg.user
    assert "服务型" not in pkg.user


# ---------------------------------------------------------------- 第二级


def test_judge_with_scripted_llm(ctx) -> None:
    llm = ScriptedLLM(responses={"softbus_client_stub": VERDICT_JSON},
                      default=VERDICT_JSON)
    package = ctx_mod.build_prompt(make_finding(), make_bundle(), "x", ctx.cfg)
    verdict = judge(ctx, package, llm)
    assert verdict.decision is Decision.KEEP
    assert verdict.suggested_cwe == "CWE-862"
    assert verdict.confirmed_by_execution is False


def test_judge_without_llm_is_uncertain(ctx) -> None:
    """★ 不判定的东西不该被当成通过。"""
    package = ctx_mod.build_prompt(make_finding(), make_bundle(), "x", ctx.cfg)
    verdict = judge(ctx, package, None)
    assert verdict.decision is Decision.UNCERTAIN


def test_judge_enables_prompt_cache(ctx) -> None:
    """★ system 在数百条判定间完全不变，是最理想的缓存前缀。"""
    seen: dict[str, bool] = {}

    class Spy(ScriptedLLM):
        def complete_structured(self, prompt, schema, *, system="", cache_system=False):
            seen["cache"] = cache_system
            return super().complete_structured(
                prompt, schema, system=system, cache_system=cache_system
            )

    package = ctx_mod.build_prompt(make_finding(), make_bundle(), "x", ctx.cfg)
    judge(ctx, package, Spy(default=VERDICT_JSON))
    assert seen["cache"] is True


# ---------------------------------------------------------------- 回边与队列


def test_backfill_promotes_verified_to_keep() -> None:
    """★ 能跑通的 PoC 是最强证据：即使之前被剪掉也要翻回来。"""
    verdicts = [
        TriageVerdict(finding_id="f1", decision=Decision.DROP, confidence=0.1,
                      reasoning="a.cpp:1 看起来有校验"),
        TriageVerdict(finding_id="f2", decision=Decision.KEEP, confidence=0.8,
                      reasoning="b.cpp:2 无校验"),
    ]
    results = [
        PoCResult(finding_id="f1", channel=Channel.B_DIFFERENTIAL,
                  status=PoCStatus.VERIFIED),
    ]
    out = backfill(verdicts, results)
    assert out[0].confirmed_by_execution is True
    assert out[0].decision is Decision.KEEP
    assert out[1].confirmed_by_execution is False


def test_backfill_ignores_unverified() -> None:
    v = [TriageVerdict(finding_id="f1", decision=Decision.KEEP, confidence=0.8,
                       reasoning="x")]
    r = [PoCResult(finding_id="f1", channel=Channel.A_FUZZING,
                   status=PoCStatus.GIVE_UP)]
    assert backfill(v, r)[0].confirmed_by_execution is False


def test_review_queue_collects_only_uncertain() -> None:
    verdicts = [
        TriageVerdict(finding_id="a", decision=Decision.KEEP, confidence=0.9,
                      reasoning="x"),
        TriageVerdict(finding_id="b", decision=Decision.UNCERTAIN, confidence=0.5,
                      reasoning="y"),
        TriageVerdict(finding_id="c", decision=Decision.DROP, confidence=0.1,
                      reasoning="z"),
    ]
    assert [v.finding_id for v in review_queue.collect(verdicts)] == ["b"]


def test_review_queue_renders_markdown() -> None:
    verdicts = [
        TriageVerdict(finding_id="b", decision=Decision.UNCERTAIN, confidence=0.5,
                      reasoning="拿不准", suggested_cwe="CWE-862"),
    ]
    text = review_queue.render(verdicts)
    assert "`b`" in text and "CWE-862" in text


def test_review_queue_empty() -> None:
    assert "（空）" in review_queue.render([])


# ---------------------------------------------------------------- 端到端


def test_main_run_without_llm(ctx) -> None:
    """无模型时仍要产出结构合法结果，全部落 uncertain。"""
    result = run(ctx, [make_finding()], bundles={"f1": make_bundle()})
    assert result.layer == "L3"
    assert result.metrics.extra["in"] == 1.0
    assert result.metrics.extra["uncertain"] == 1.0
    assert "verdicts" in result.artifacts


def test_main_run_with_llm(ctx) -> None:
    llm = ScriptedLLM(default=VERDICT_JSON)
    result = run(
        ctx, [make_finding()], bundles={"f1": make_bundle()}, llm=llm
    )
    assert result.metrics.extra["keep"] == 1.0


def test_budget_exhaustion_keeps_completed_verdicts(ctx) -> None:
    class StopAfterOne:
        model_id = "test-budget"

        def __init__(self) -> None:
            self.calls = 0

        def complete_structured(self, user, schema, **kwargs):  # noqa: ANN001, ANN201, ARG002
            self.calls += 1
            if self.calls > 1:
                raise BudgetExceeded("budget reached")
            return JudgeOutput.model_validate_json(VERDICT_JSON)

    findings = [make_finding(), make_finding(finding_id="f2")]
    bundles = {f.finding_id: make_bundle(f.finding_id) for f in findings}
    result = run(ctx, findings, bundles=bundles, llm=StopAfterOne())
    saved = ctx.store.get_json(result.artifacts["verdicts"], Verdicts)
    assert len(saved.items) == 1
    assert any(d.fallback == "llm_budget_exhausted" for d in result.degradations)
    version = json.loads(ctx.store.get_text(result.artifacts["model_version"]))
    assert version["judged_count"] == 1
    assert version["unjudged_count"] == 1


def test_malformed_model_response_keeps_other_verdicts(ctx) -> None:
    class BadThenGood:
        model_id = "test-malformed-response"

        def __init__(self) -> None:
            self.calls = 0

        def complete_structured(self, user, schema, **kwargs):  # noqa: ANN001, ANN201, ARG002
            self.calls += 1
            if self.calls == 1:
                raise LLMError("missing structured result")
            return JudgeOutput.model_validate_json(VERDICT_JSON)

    findings = [make_finding(), make_finding(finding_id="f2")]
    bundles = {f.finding_id: make_bundle(f.finding_id) for f in findings}
    result = run(ctx, findings, bundles=bundles, llm=BadThenGood())
    saved = ctx.store.get_json(result.artifacts["verdicts"], Verdicts)
    assert len(saved.items) == 2
    assert saved.items[0].decision == Decision.UNCERTAIN
    assert saved.items[0].judged is False
    assert saved.items[1].judged is True
    assert any(d.fallback == "llm_response_invalid" for d in result.degradations)



def test_provider_credit_exhaustion_preserves_all_candidates(ctx) -> None:
    class CreditError(Exception):
        status_code = 402

    class NoCredit:
        model_id = "test-no-credit"
        calls = 0

        def complete_structured(self, user, schema, **kwargs):  # noqa: ANN001, ANN201, ARG002
            self.calls += 1
            raise CreditError("insufficient balance")

    findings = [make_finding(), make_finding(finding_id="f2")]
    bundles = {f.finding_id: make_bundle(f.finding_id) for f in findings}
    llm = NoCredit()
    result = run(ctx, findings, bundles=bundles, llm=llm)
    saved = ctx.store.get_json(result.artifacts["verdicts"], Verdicts)
    assert llm.calls == 1
    assert len(saved.items) == 2
    assert all(v.decision == Decision.UNCERTAIN and not v.judged for v in saved.items)
    assert any(d.fallback == "llm_provider_credit_exhausted" for d in result.degradations)


def test_main_run_persists_prompts_for_offline_review(ctx) -> None:
    """★ prompt 落盘供人工审阅 —— 一次都不用调模型就能发现上下文缺漏。"""
    result = run(ctx, [make_finding()], bundles={"f1": make_bundle()})
    assert "prompts" in result.artifacts


# ---------------------------------------------------------------- 模型版本记录（L3-10）


def test_run_records_model_version_when_offline(ctx) -> None:
    """★ L3-10：离线（未接模型）也要如实记录 model_id = "none"，不能省略。"""
    result = run(ctx, [make_finding()], bundles={"f1": make_bundle()})
    payload = json.loads(ctx.store.get_text(result.artifacts["model_version"]))
    assert payload["model_id"] == "none", (
        "离线时模型版本没记录 'none' —— 复现时无法解释这批判定是离线判的"
    )


def test_run_records_real_model_id_when_llm_present(ctx) -> None:
    """★ L3-10：接了模型必须记录真实 model_id，复现才可审计。
    ``ScriptedLLM`` 的 model_id 默认是 "scripted-test-model"。
    """
    llm = ScriptedLLM(default=VERDICT_JSON)
    result = run(
        ctx, [make_finding()], bundles={"f1": make_bundle()}, llm=llm
    )
    payload = json.loads(ctx.store.get_text(result.artifacts["model_version"]))
    assert payload["model_id"] == llm.model_id, (
        "模型版本未记录真实 model_id —— 换模型后无法判断哪批判定是哪个模型判的"
        "（§L3 风险表：可复现性）"
    )


# ---------------------------------------------------------------- 凭据预检


#: 预检读的全部环境变量。测试自己清干净，不依赖机器上配了什么。
_CREDENTIAL_VARS = (
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "ANTHROPIC_BASE_URL",
    "DEEPSEEK_API_KEY",
    "DEEPSEEK_API_BASE",
    "DEEPSEEK_BASE_URL",
)


def test_anthropic_auth_token_alone_is_not_credentials(ctx, monkeypatch) -> None:
    """★ 只有 ``ANTHROPIC_AUTH_TOKEN`` 时必须判成"没凭据"，不是"配了"。

    第一性：底层 ``anthropic`` SDK 认 AUTH_TOKEN，但 langchain-anthropic
    到不了那一步——它**总是**显式传 ``api_key=``（缺省 ``SecretStr("")``），
    而 SDK 的判定是 ``api_key is not None`` ⇒ 显式传了就不再读任何凭据
    环境变量。所以"只配了 AUTH_TOKEN"这条路径**注定**在第一次判定时抛
    ``TypeError``：预检放行、构造成功、L3 整层被 ``pipeline_stage_crashed``
    兜住，报告上只剩一个计数，看不出第二级漏斗整层没跑。

    这里只留 AUTH_TOKEN，断言拿到的是 ``None``（设计内的离线降级），
    而不是一个一调用就抛的客户端。
    """
    for var in _CREDENTIAL_VARS:
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("ANTHROPIC_AUTH_TOKEN", "sk-ant-oat01-fake-for-test")

    assert build_llm_or_none(ctx) is None, (
        "只配 ANTHROPIC_AUTH_TOKEN 时预检放行了 —— 该客户端一调用就抛，"
        "L3 会整层崩而不是走离线降级"
    )


def test_anthropic_base_url_alone_is_not_credentials(ctx, monkeypatch) -> None:
    """★ 同上，``ANTHROPIC_BASE_URL`` 单独设着也不是凭据。

    这条不是重复：base-url 走的是另一条逃生口（``_BASE_URL_ENV``），
    而**本机 Claude Code 自己就会导出 ANTHROPIC_BASE_URL** —— 只堵
    AUTH_TOKEN 而不堵这条，预检会被重新点亮成一盏绿灯。
    """
    for var in _CREDENTIAL_VARS:
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "https://gw.example.invalid")

    assert build_llm_or_none(ctx) is None


def test_anthropic_api_key_is_still_credentials(ctx, monkeypatch) -> None:
    """反向：真配了 ``ANTHROPIC_API_KEY`` 就**必须**放行。

    堵误放行不能顺手把真凭据也堵掉——那会把"有模型可用"变成"永远离线"，
    是同一个缺陷的镜像面。
    """
    for var in _CREDENTIAL_VARS:
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-api03-fake-for-test")
    ctx.cfg.llm.fast = "anthropic:claude-sonnet-4-5"

    client = build_llm_or_none(ctx)
    assert client is not None, "配了 ANTHROPIC_API_KEY 却被判成没凭据"
    assert client.model_id == ctx.cfg.llm.fast


# ---------------------------------------------------------------- 模型缺席具名化（M1）


def test_run_without_llm_records_named_whole_layer_degradation(ctx) -> None:
    """★ 没有模型时，本层要记一条**整层**具名降级，而不是 N 条同形 uncertain。

    第一性：无模型时 ``judge`` 逐条返回 uncertain，那 N 条与"模型判过、结论
    仍不确定"的 N 条在产物里同形；不记这条整层降级，下游只能读到"判过了、
    都悬而未决"，把"这一层根本没判"读成了一个剪枝结论。
    """
    result = run(ctx, [make_finding()], bundles={"f1": make_bundle()})
    named = [d for d in result.degradations if d.fallback == FALLBACK_LLM_UNAVAILABLE]
    assert len(named) == 1, "无模型时整层降级没记（或记了不止一条）"
    assert named[0].layer == "L3"
    assert "未提供原因" in named[0].error


def test_run_records_llm_reason_in_artifact_and_ledger(ctx) -> None:
    """★ 原因要同时进 ``l3_model_version`` 与本层降级账本 —— 四种故障可分辨。"""
    result = run(
        ctx, [make_finding()], bundles={"f1": make_bundle()},
        llm=LLMBinding(reason="no_credentials: anthropic 未配置凭据"),
    )
    payload = json.loads(ctx.store.get_text(result.artifacts["model_version"]))
    assert payload["model_id"] == "none"
    assert payload["judged"] is False
    assert payload["reason"] == "no_credentials: anthropic 未配置凭据"
    named = [d for d in result.degradations if d.fallback == FALLBACK_LLM_UNAVAILABLE]
    assert any("no_credentials" in d.error for d in named)


def test_run_with_llm_marks_judged_and_records_no_llm_degradation(ctx) -> None:
    """接了模型时不得误报整层降级，且 ``judged`` 必须为真。"""
    llm = ScriptedLLM(default=VERDICT_JSON)
    result = run(ctx, [make_finding()], bundles={"f1": make_bundle()}, llm=llm)
    payload = json.loads(ctx.store.get_text(result.artifacts["model_version"]))
    assert payload["judged"] is True
    assert "reason" not in payload
    assert not [
        d for d in result.degradations if d.fallback == FALLBACK_LLM_UNAVAILABLE
    ]


# ---------------------------------------------------------------- 上下文缺席具名化


def test_run_records_named_degradation_when_no_bundle_at_all(ctx) -> None:
    """★ 编排层压根没传包时，必须记一条具名降级，而不是静默渲染成 ``(无)``。

    第一性：``build_prompt`` 对缺包兜底成空包，prompt 的 [相关源码] 段渲染成
    ``(无)``；模型照 system prompt 第一句"推理必须落到具体代码行"给出 drop 与
    低 confidence 时，产物里这条与"看过代码判为误报"逐字段同形。实测
    2026-10-12 三份 run 的 61/61、60/60、64/64 条 prompt 都是这个形状。
    """
    result = run(ctx, [make_finding()], bundles={})
    named = [d for d in result.degradations if d.fallback == FALLBACK_CONTEXT_MISSING]
    assert len(named) == 1, "缺上下文时没记降级（或记了不止一条）"
    assert named[0].layer == "L3"
    assert named[0].stage == "context"
    assert "1 / 1" in named[0].error and "未建包 1" in named[0].error
    assert result.metrics.extra["no_source_context"] == 1.0


def test_run_separates_missing_bundle_from_empty_bundle(ctx) -> None:
    """★ 两种成因修法不同，必须在 ``error`` 里分开：没建包 ≠ 建了包但提不出函数体。"""
    empty = ContextBundle(
        finding_id="f1",
        source=Loc(file="a.cpp", line=10),
        sink=Loc(file="a.cpp", line=42),
        path_funcs=[],
    )
    result = run(ctx, [make_finding()], bundles={"f1": empty})
    named = [d for d in result.degradations if d.fallback == FALLBACK_CONTEXT_MISSING]
    assert len(named) == 1
    assert "未建包 0" in named[0].error and "无函数体 1" in named[0].error


def test_run_records_no_context_degradation_when_bundle_has_bodies(ctx) -> None:
    """有函数体时不得误报 —— 否则这条降级会因为恒真而失去分辨力。"""
    result = run(ctx, [make_finding()], bundles={"f1": make_bundle()})
    assert not [
        d for d in result.degradations if d.fallback == FALLBACK_CONTEXT_MISSING
    ]
    assert result.metrics.extra["no_source_context"] == 0.0


def test_run_ignores_anchor_when_counting_missing_context(ctx) -> None:
    """差分锚点不进模型，不该被算进"无源码可判"。

    第一性：``_anchor_verdict`` 强制 keep、``judged=False``，它压根不需要上下文
    （它的证据是 ``fix_hunk``）。把它算进去会让这条降级在**任何**含锚点的 run 上
    恒真，报出一个永远非零的数字 —— 那等于没有这条降级。
    """
    anchor = make_finding(finding_id="a1", tier="diff")
    result = run(ctx, [anchor], bundles={})
    assert not [
        d for d in result.degradations if d.fallback == FALLBACK_CONTEXT_MISSING
    ]
    assert result.metrics.extra["no_source_context"] == 0.0
    assert result.metrics.extra["anchored"] == 1.0


def test_build_llm_with_reason_names_missing_credentials(ctx, monkeypatch) -> None:
    """构造失败必须带回**具名类别**，而不是一个裸 None。"""
    for var in _CREDENTIAL_VARS:
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("ANTHROPIC_AUTH_TOKEN", "sk-ant-oat01-fake-for-test")

    binding = build_llm_with_reason(ctx)
    assert binding.client is None
    assert binding.reason.startswith("no_credentials:"), binding.reason


def test_missing_source_cannot_be_dropped_by_model(ctx) -> None:
    class DropModel:
        model_id = "test-drop"

        def __init__(self) -> None:
            self.calls = 0

        def complete_structured(self, *args, **kwargs):  # noqa: ANN002, ANN003, ANN201, ARG002
            self.calls += 1
            raise AssertionError("model must not judge without source")

    model = DropModel()
    result = run(ctx, [make_finding()], bundles={}, llm=model)
    verdict = ctx.store.get_json(result.artifacts["verdicts"], Verdicts).items[0]
    assert verdict.decision is Decision.UNCERTAIN
    assert verdict.judged is False
    assert model.calls == 0
    version = json.loads(ctx.store.get_text(result.artifacts["model_version"]))
    assert version["judged_count"] == 0
    assert version["unjudged_count"] == 1


def test_l3_budget_judges_executable_memory_finding_first(ctx) -> None:
    class OneCall:
        model_id = "one-call"

        def __init__(self) -> None:
            self.calls = []

        def complete_structured(self, user, schema, **kwargs):  # noqa: ANN001, ANN201, ARG002
            self.calls.append(user)
            if len(self.calls) > 1:
                raise BudgetExceeded("one call only")
            return JudgeOutput.model_validate_json(VERDICT_JSON)

    auth = make_finding(finding_id="auth", cwe="CWE-862")
    memory = make_finding(
        finding_id="memory", cwe="CWE-476",
        sink=Loc(file="memory.cpp", line=42, func="Parse"),
    )
    bundles = {"auth": make_bundle("auth"), "memory": make_bundle("memory")}
    result = run(ctx, [auth, memory], bundles=bundles, llm=OneCall())
    verdicts = ctx.store.get_json(result.artifacts["verdicts"], Verdicts).items
    assert [verdict.finding_id for verdict in verdicts] == ["memory"]


def test_source_only_prompt_includes_extracted_callers(ctx) -> None:
    from ohos_audit.l3_triage.context import build_prompt
    finding = Finding(
        finding_id="caller-evidence", repo="third_party_mksh", cwe="CWE-476",
        query_id="cpp/ohos/unguarded-pointer-helper-call",
        source=Loc(file="eval.c", line=10, func="inner"),
        sink=Loc(file="eval.c", line=10, func="inner"),
        path_complete=False,
    )
    bundle = ContextBundle(
        finding_id=finding.finding_id, source=finding.source, sink=finding.sink,
        path_funcs=["// ── eval.c:10 inner\nvoid inner(char *p) { *p = 1; }"],
        neighbors=["// ── eval.c:20 outer\nvoid outer(char *p) { inner(p); }"],
    )
    prompt = build_prompt(finding, bundle, "nullable parameter", ctx.cfg)
    assert "void outer(char *p)" in prompt.user
    assert "缺调用方证据" in prompt.user
    assert "不得把“确信是误报”的把握度填成高 confidence" in prompt.user


def test_targeted_lexical_drop_stays_uncertain_for_poc_attempt():
    from ohos_audit.l3_triage.main import preserve_exploratory_candidate
    finding = make_finding(query_id="cpp/ohos/requested-permissions-without-caller-check",
                           cwe="CWE-281", tier="lexical", path_complete=False)
    verdict = TriageVerdict(finding_id=finding.finding_id, decision=Decision.DROP,
                            confidence=0.2, reasoning="入口范围尚未证明", judged=True)
    updated = preserve_exploratory_candidate(finding, verdict)
    assert updated.decision is Decision.UNCERTAIN
    assert updated.confidence == 0.2 and updated.judged
    assert preserve_exploratory_candidate(make_finding(), verdict) is verdict
