"""L5 主入口。"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from ohos_audit.core import (
    Evidence,
    Finding,
    Grounding,
    ImpactRow,
    LLMClient,
    PoCResult,
    SecurityTarget,
    StepContext,
    StepMetrics,
    StepResult,
    TriageVerdict,
    make_result,
)

from . import nvd
from .classify import classify
from .cve_map import build_map, lookup
from .cwe_arbiter import arbitrate
from .schema import (
    CommitCandidate,
    CommitMatch,
    CommitMatchReport,
    GroundingReport,
    SnapshotRecord,
)
from .targeted_scan import run_targeted_scan

#: NVD 这一级来源的四种失效形态。分开命名是因为后果不同：
#: 没配置 = 覆盖率受限；打不开 = 数据源坏了；没有摘要 = 不可逐位复现；
#: 查询失败 / 冲突 = 单条退回本地来源。
FALLBACK_NVD_ABSENT = "nvd_not_configured"
FALLBACK_NVD_UNAVAILABLE = "nvd_unavailable"
FALLBACK_NVD_UNPINNED = "nvd_unpinned"
FALLBACK_NVD_QUERY_FAILED = "nvd_query_failed"
FALLBACK_NVD_CONFLICT = "nvd_cwe_conflict"

IMPACT_NVD_ABSENT = (
    "未接入 NVD 结构化来源，CWE 只能来自 CodeQL query tag 与 L3 建议；"
    "官方公告不含 CWE 字段（实测 225 条中 0 条），故已接地到 CVE 的那批 finding "
    "拿不到权威分类，CWE 覆盖率受限"
)
IMPACT_NVD_UNAVAILABLE = (
    "NVD 库已配置但无法打开，本次 CWE 退回本地来源；"
    "报告不得据本次结果判断 CWE 分类能力的上限"
)

LAYER = "L5"
STAGE = "ground"


@dataclass(frozen=True)
class GroundingInputs:
    """Prepared upstream evidence consumed by the L5 batch entry point."""

    poc_results: list[PoCResult] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    verdicts: list[TriageVerdict] = field(default_factory=list)
    targets: list[SecurityTarget] = field(default_factory=list)
    commit_reports: list[CommitMatchReport] = field(default_factory=list)
    snapshots: list[SnapshotRecord] = field(default_factory=list)
    impact_by_cve: dict[str, list[ImpactRow]] = field(default_factory=dict)
    llm: LLMClient | None = None


def run(
    ctx: StepContext, inputs: GroundingInputs | list[PoCResult]
) -> StepResult:
    """Ground PoC findings using only auditable advisory and Git evidence.

    The list form remains backward compatible with the original pipeline
    signature.  Rich callers pass :class:`GroundingInputs`; missing evidence is
    reported as a degradation and never converted into a guessed CVE.
    """
    if isinstance(inputs, list):
        inputs = GroundingInputs(poc_results=inputs)
    started = time.perf_counter()
    artifacts: dict[str, str] = {}

    with ctx.step_scope(LAYER, STAGE):
        groundings = _ground(ctx, inputs)
        if groundings:
            artifacts["groundings"] = ctx.store.put_json(
                GroundingReport(items=groundings), "l5_groundings"
            )
        if inputs.targets:
            scan = run_targeted_scan(ctx, inputs.targets, inputs.snapshots)
            artifacts.update(scan.artifacts)

    return make_result(
        ctx,
        layer=LAYER,
        stage=STAGE,
        artifacts=artifacts,
        metrics=StepMetrics(
            wall_time_s=round(time.perf_counter() - started, 3),
            peak_rss_mb=0.0,
            extra={
                "poc_results": float(len(inputs.poc_results)),
                "groundings": float(len(groundings)),
                "grounded_cves": float(sum(item.cve_id is not None for item in groundings)),
                "human_review": float(
                    sum(item.needs_human_review for item in groundings)
                ),
                "targeted_scan_targets": float(len(inputs.targets)),
            },
        ),
    )


def _nvd_session(ctx: StepContext):
    """按配置打开 NVD 库。**打不开与没启用要分开报**。

    没配 = 部署选择，不合规但也不算错；配了却打不开 = 数据源坏了，必须看得见。
    两者都不抛给调用方——CWE 还有 query tag 与 L3 建议两级兜底，
    L5 不该因为一个辅助来源打不开就整层失败。
    """
    path = (ctx.cfg.l5.nvd_db or "").strip()
    if not path:
        ctx.degradations.record(
            error="未配置 NVD 数据库（l5.nvd_db）",
            fallback=FALLBACK_NVD_ABSENT,
            impact=IMPACT_NVD_ABSENT,
        )
        return None
    try:
        conn = nvd.open_db(path)
    except nvd.NvdUnavailable as e:
        ctx.degradations.record(
            error=str(e),
            fallback=FALLBACK_NVD_UNAVAILABLE,
            impact=IMPACT_NVD_UNAVAILABLE,
        )
        return None

    info = nvd.provenance(conn)
    if not info.pinned:
        # 库能打开，但说不清对应哪一份上游数据。仍可用，只是"可复现"这一条不成立。
        ctx.degradations.record(
            error=f"NVD 库没有可核验的 feed 摘要：{path}",
            fallback=FALLBACK_NVD_UNPINNED,
            impact="CWE 来源无法追溯到确定的 NVD feed 版本，"
            "本次结果不具备逐位复现性",
        )
    return conn


def _nvd_cwe(ctx: StepContext, conn, cve_id: str | None, finding: Finding) -> str | None:
    """查这条 CVE 在 NVD 里的 CWE。拿不准就返回 None（不猜）。"""
    if conn is None or not cve_id:
        return None
    try:
        info = nvd.lookup_weakness(conn, cve_id)
    except Exception as e:  # noqa: BLE001 - 单条查询失败不该中断整批
        ctx.degradations.record(
            repo=finding.repo,
            error=f"{cve_id}: NVD 查询失败（{type(e).__name__}: {e}）",
            fallback=FALLBACK_NVD_QUERY_FAILED,
            impact="该条 finding 退回本地 CWE 来源（query tag / L3 建议）",
        )
        return None

    if info.ambiguous:
        # 连权威来源自己都给了不止一个 CWE——挑一个等于把不确定伪装成确定。
        ctx.degradations.record(
            repo=finding.repo,
            error=f"{cve_id}: NVD 给出多个 CWE {list(info.cwe_ids)}",
            fallback=FALLBACK_NVD_CONFLICT,
            impact="CWE 来源本身不唯一，本条不采用 NVD 的判定，退回本地来源",
        )
        return None
    return info.cwe_ids[0] if info.cwe_ids else None


def _ground(ctx: StepContext, inputs: GroundingInputs) -> list[Grounding]:
    """开一次 NVD 库，跑完关掉。

    连接开在批次这一层而不是每条 finding 上：一个 28 万条的库反复开关
    是纯浪费，而"打开失败"这种事每批只该报一次。"""
    conn = _nvd_session(ctx)
    try:
        return _ground_with(ctx, inputs, conn)
    finally:
        if conn is not None:
            conn.close()


def _ground_with(
    ctx: StepContext, inputs: GroundingInputs, nvd_conn
) -> list[Grounding]:
    findings = {item.finding_id: item for item in inputs.findings}
    verdicts = {item.finding_id: item for item in inputs.verdicts}
    matches = {
        item.finding_id: item
        for report in inputs.commit_reports
        for item in report.matches
    }
    target_map = build_map(inputs.targets)
    targets = {
        (item.cve_id, item.repo.casefold()): item for item in inputs.targets
    }
    output: list[Grounding] = []

    for poc in sorted(inputs.poc_results, key=lambda item: item.finding_id):
        finding = findings.get(poc.finding_id)
        if finding is None:
            ctx.degradations.record(
                error=f"{poc.finding_id}: 缺少对应 Finding",
                fallback="grounding_unknown",
                impact="无法取得仓库、query CWE 与源码位置；该 PoC 不分配 CVE",
            )
            output.append(Grounding(finding_id=poc.finding_id))
            continue

        candidate, ambiguous = _accepted_candidate(
            ctx,
            matches.get(poc.finding_id),
            inputs.llm,
            finding_id=poc.finding_id,
            repo=finding.repo,
        )
        cve_id: str | None = None
        evidence = Evidence()
        advisory_cwe: str | None = None
        impact: list[ImpactRow] = []
        if candidate is not None:
            cve_id, evidence = lookup(candidate.commit, target_map)
            evidence = evidence.model_copy(
                update={"matched_feature": candidate.matched_feature}
            )
        target = targets.get((cve_id, finding.repo.casefold())) if cve_id else None
        if cve_id is not None and target is None:
            ctx.degradations.record(
                error=(
                    f"{poc.finding_id}: 修复提交映射到 {cve_id}，但公告仓库与 "
                    f"finding 仓库 {finding.repo} 不一致"
                ),
                fallback="grounding_ambiguous",
                impact="跨仓提交证据不能用于分配 CVE；结果转人工复核",
                repo=finding.repo,
            )
            cve_id = None
            evidence = Evidence()
            ambiguous = True
        if target is not None:
            # 只有真出自公告正文的才当公告值传下去。NVD 填的那些走下面
            # 独立的 ``nvd_cwe`` 参数——否则仲裁会把它们记成 advisory，
            # 既谎报来源，又让 "nvd" 这一级在真实语料上永远走不到。
            advisory_cwe = target.cwe if target.cwe_source != "nvd" else None
            evidence = evidence.model_copy(
                update={
                    "advisory_url": target.fix_urls[0] if target.fix_urls else None
                }
            )
            impact = inputs.impact_by_cve.get(cve_id or "", [])

        verdict = verdicts.get(poc.finding_id)
        grounded = arbitrate(
            finding.cwe,
            verdict.suggested_cwe if verdict else "",
            advisory_cwe,
            nvd_cwe=_nvd_cwe(ctx, nvd_conn, cve_id, finding),
            finding_id=poc.finding_id,
        )
        output.append(
            grounded.model_copy(
                update={
                    "cve_id": cve_id,
                    "evidence": evidence,
                    "impact_matrix": impact,
                    "needs_human_review": grounded.needs_human_review or ambiguous,
                }
            )
        )
    return output


def _accepted_candidate(
    ctx: StepContext,
    match: CommitMatch | None,
    llm: LLMClient | None,
    *,
    finding_id: str,
    repo: str,
) -> tuple[CommitCandidate | None, bool]:
    if match is None:
        ctx.degradations.record(
            error=f"{finding_id}: 缺少提交匹配报告",
            fallback="grounding_unknown",
            impact="没有 Git 历史候选证据；不分配 CVE",
            repo=repo,
        )
        return None, False
    if match.status != "matched":
        ctx.degradations.record(
            error=f"{finding_id}: 提交匹配状态为 {match.status}: {match.detail}",
            fallback="grounding_unknown",
            impact="没有可用的 Git 历史候选证据；不分配 CVE",
            repo=repo,
        )
        return None, False
    candidates = list(match.candidates)
    if llm is not None and any(item.is_security_fix is None for item in candidates):
        decided = [item for item in candidates if item.is_security_fix is not None]
        undecided = [item for item in candidates if item.is_security_fix is None]
        candidates = [*decided, *classify(ctx, undecided, llm)]
    accepted = [item for item in candidates if item.is_security_fix is True]
    if len(accepted) == 1:
        return accepted[0], False
    if len(accepted) > 1:
        ctx.degradations.record(
            error=f"{match.finding_id}: 多个候选被判定为安全修复",
            fallback="grounding_ambiguous",
            impact="无法唯一确定修复提交；不分配 CVE，转人工复核",
            repo=match.repo,
        )
        return None, True
    if candidates:
        ctx.degradations.record(
            error=f"{match.finding_id}: 没有唯一确认的安全修复候选",
            fallback="grounding_unknown",
            impact="候选仍为拒绝或未知状态；不分配 CVE",
            repo=match.repo,
        )
    return None, any(item.is_security_fix is None for item in candidates)
