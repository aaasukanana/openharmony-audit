"""L2 主入口。"""

from __future__ import annotations

from ohos_audit.core import (
    FALLBACK_BUILD_NONE,
    FALLBACK_JS_ENGINE_UNAVAILABLE,
    FALLBACK_PRECISION_NO_EXTRACTION,
    FALLBACK_SUPPRESSION_LITERATURE,
    IMPACT_BUILD_NONE,
    IMPACT_JS_ENGINE_UNAVAILABLE,
    IMPACT_PRECISION_NO_EXTRACTION,
    IMPACT_SUPPRESSION_LITERATURE,
    CommandRunner,
    DegradationLog,
    Finding,
    HeuristicLeads,
    StepContext,
    StepMetrics,
    StepResult,
    is_kernel_repo,
    make_result,
)

from . import database as database_mod
from .database import create_database
from .diffanchor import anchor_findings
from .filter import apply_filter, enforce_finding_budget
from .kernel import analyze_kernel
from .leads import lead_artifacts, targeted_findings
from .querypack import default_catalog
from .runner import analyze
from .schema import (
    AnalysisInputs,
    DiffAnchorRoot,
    DiffAnchorRoots,
    Findings,
    QuerySpec,
)

LAYER = "L2"
STAGE = "dataflow"


# ============================================================ 批 / 单元 切分
#
# L2 的一次 ``run`` 里混着两种粒度的动作：
#   · 批级：选 query 集、记"名单来自文献而非实测"、语言覆盖闸门、总量截断
#   · 仓级：建库、跑 query、单仓失败隔离
# fan-out 时只有仓级能并行——批级动作在每个单元里各跑一遍，会让
# "未收到实测抑制表"这类降级按仓库数重复记，报告里的降级条数与顺序版
# 对不上，而那种偏差不会报错。所以把两种粒度显式切开：
# ``open_batch`` / ``close_batch`` 只由唯一的批节点调用一次，
# ``analyze_repo`` 是可并行的纯单元。


def open_batch(
    inputs: AnalysisInputs, log: DegradationLog
) -> list[QuerySpec]:
    """批级前置：按抑制表确定本轮启用的 query 集。

    没有实测抑制表时退回文献黑名单，并记一条具名降级 —— 这本身没问题
    （L2 必须能独立跑），但"被关掉的 query 是文献上的低精度规则"与
    "是本仓库实测结论"是两句话，报告里不能混为一谈。
    """
    if inputs.suppression_table is None:
        log.record(
            error="未收到 L7 实测抑制表，query 过滤退回文献经验黑名单",
            fallback=FALLBACK_SUPPRESSION_LITERATURE,
            impact=IMPACT_SUPPRESSION_LITERATURE,
            stage="query_filter",
        )
    return apply_filter(default_catalog(inputs.language), inputs.suppression_table)


def l1_already_built_this_db(
    inputs: AnalysisInputs, repo: str, source_root: str
) -> bool:
    """本轮 L1 是否已经为 ``(repo, 这份源码)`` 建好了广度档库。

    第一性：见 ``AnalysisInputs.breadth_databases``。L1 与 L2 的广度档是
    **同一条命令、同一个目录**，所以 L2 再建一遍是纯粹的重做——实测代价是
    整条流水线最贵的一步翻倍（269.8s + 319.6s）。

    三个必须同时成立的条件：

    1. 键在 ``breadth_databases`` 里 —— 即 L1 本轮真的建成过一个广度档库；
    2. 值等于本次要用的 ``source_root`` —— ``db_path`` 里没有源码这一维，
       所以"同一份代码"这件事只能靠这个字段证明；
    3. 本次语言是 C++ —— L1 的 ``compdb.build_breadth`` 硬编码
       ``--language=cpp``，它的库对 javascript 前端没有意义。

    返回 True 只是"允许复用"，不是"已经复用了"：``create_database`` 还会
    打开库元数据核对 ``finalised`` 与 ``sourceLocationPrefix``，核不上就
    照常重建。**误判的方向必须是"多建一次"**，因为反方向的误判是拿一个
    证明不了的东西当分析依据。
    """
    if inputs.language != "cpp" or not source_root:
        return False
    return inputs.breadth_databases.get(repo) == source_root


def analyze_repo(
    ctx: StepContext,
    repo: str,
    inputs: AnalysisInputs,
    catalog: list[QuerySpec],
    log: DegradationLog,
    kernel_runner: CommandRunner | None = None,
) -> tuple[list[Finding], bool]:
    """单仓分析。返回 ``(findings, 是否完成 CodeQL 分析)``。

    单仓失败不中断整批：标记后降级到广度档再试一次。

    内核/驱动仓走 ``kernel.analyze_kernel``（smatch + Coccinelle），
    不走 CodeQL —— 见 ``core.is_kernel_repo`` 的说明。``kernel_runner``
    只为测试注入；生产默认在 ``analyze_kernel`` 内部构造 ``SubprocessRunner``。

    返回的布尔量对应顺序版里的 ``analyzed`` 计数：内核仓与建库失败的仓
    都不计入 —— 语言覆盖闸门要区分"跑了但没跑成"与"真的干净"。
    """
    commit = inputs.commits.get(repo, "HEAD")
    src = inputs.source_roots.get(repo, "")

    if is_kernel_repo(repo):
        # 内核仓的 Finding 与 CodeQL 同构，所以只换"由谁产出"，
        # 下游 L3/L4/L7 一行不用改。缺工具时 analyze_kernel 自己记
        # kernel_tool_missing，这里不重复记。
        return (
            analyze_kernel(ctx, repo, kernel_runner, source_root=src, log=log),
            False,
        )

    analysis = create_database(
        ctx, repo, commit, "precision",
        source_root=src, build_command=inputs.build_commands.get(repo),
        language=inputs.language, reuse_existing=inputs.reuse_databases,
    )

    if not analysis.ok:
        # 降级码按失败原因分：精度档"建出了一个空库"与"这个仓压根建不了"
        # 是两件事，前者是本工具的构建命令有问题，后者是环境事实。
        # 都记成 build_mode_none 的话，报告里看不出区别，而修复方向完全不同。
        empty_db = analysis.error_class == database_mod.EMPTY_DB_ERROR_CLASS
        log.record(
            error=analysis.error[-400:],
            fallback=(
                FALLBACK_PRECISION_NO_EXTRACTION if empty_db else FALLBACK_BUILD_NONE
            ),
            impact=(
                IMPACT_PRECISION_NO_EXTRACTION if empty_db else IMPACT_BUILD_NONE
            ),
            repo=repo,
            stage="codeql_database_create",
        )
        analysis = create_database(
            ctx, repo, commit, "breadth",
            source_root=src, language=inputs.language,
            reuse_existing=(
                inputs.reuse_databases
                or l1_already_built_this_db(inputs, repo, src)
            ),
        )
        if not analysis.ok:
            return [], False

    # 上面那条 ``not analysis.ok`` 已经挡住了失败结果，这里再断言一次是
    # **有意的冗余**：``db_path`` 为 None 时下游会把 ``Path("")`` 当成 cwd
    # （见 ``RepoAnalysis.db_path`` 的注释）。哪天有人重构掉那条 early-return，
    # 这里要炸在调用点，而不是让它悄悄变成"对当前目录操作"。
    if analysis.db_path is None:
        raise ValueError(
            f"{repo}@{commit}: 建库报告 ok={analysis.ok} 但没有 db_path —— "
            "拒绝在空路径上继续（空串会被 Path() 解析成 cwd）"
        )

    try:
        found = analyze(ctx, analysis.db_path, catalog,
                        repo=repo, tier=analysis.tier,
                        language=inputs.language,
                        source_root=inputs.source_roots.get(repo) or None)
    except Exception as e:  # 单仓失败隔离：不能让一个仓拖垮整批
        log.record(
            error=f"{type(e).__name__}: {e}",
            fallback=FALLBACK_BUILD_NONE,
            impact=IMPACT_BUILD_NONE,
            repo=repo,
            stage="codeql_analyze",
        )
        return [], False
    return found, True


def close_batch(
    inputs: AnalysisInputs,
    analyzed: int,
    log: DegradationLog,
) -> None:
    """批级后置：语言覆盖闸门。

    声明了非 C++ 语言却一个仓都没分析成 —— 与"该语言代码干净"必须分开。
    这一步是唯一能挡住"已覆盖 ArkTS 仓 N 个"假声明的闸门。
    """
    if inputs.language != "cpp" and inputs.repos and analyzed == 0:
        log.record(
            error=f"声明语言 {inputs.language}，但 {len(inputs.repos)} 个仓无一完成分析",
            fallback=FALLBACK_JS_ENGINE_UNAVAILABLE,
            impact=IMPACT_JS_ENGINE_UNAVAILABLE,
            stage="language_coverage",
        )


def run(
    ctx: StepContext,
    inputs: AnalysisInputs,
    kernel_runner: CommandRunner | None = None,
) -> StepResult:
    """逐仓建库并分析（批版）。"""
    findings: list[Finding] = []
    artifacts: dict[str, str] = {}
    analyzed = 0  # 成功建库并跑完 query 的仓数（不分语言）

    with ctx.step_scope(LAYER, STAGE) as log:
        catalog = open_batch(inputs, log)
        for repo in inputs.repos:
            found, ok = analyze_repo(ctx, repo, inputs, catalog, log, kernel_runner)
            findings.extend(found)
            analyzed += int(ok)
        close_batch(inputs, analyzed, log)
        if ctx.cfg.l2.max_findings is not None and len(findings) > ctx.cfg.l2.max_findings:
            log.record(fallback="finding_budget_exceeded", error=f"候选 {len(findings)} 超过上限 {ctx.cfg.l2.max_findings}",
                       impact="部分规则候选被预算截断；历史 CVE 召回不能据截断后的零命中下结论")
        leads_output, lead_counts = lead_artifacts(ctx, inputs)
        artifacts.update(leads_output)
        lexical = targeted_findings(
            ctx.store.get_json(leads_output["heuristic_leads"], HeuristicLeads)
        )
        findings.extend(lexical)

    # 差分锚点拿到之后**再补回**被总量截断挤掉的部分：它是"这一轮要复现哪一个
    # 已知 CVE"的显式指定，被 CodeQL 的十万条告警挤掉的话，这个功能会
    # **一声不响地变成空操作**——报告里既没有 finding 也没有降级，与"这个仓
    # 干净"完全同形。代价是总量可能略超 ``max_findings``，这是有意的。
    anchored: list[Finding] = []
    anchored_roots: list[DiffAnchorRoot] = []
    for spec in inputs.diff_anchors:
        for found in anchor_findings(spec):
            anchored.append(found)
            anchored_roots.append(
                DiffAnchorRoot(
                    finding_id=found.finding_id, repo=spec.repo,
                    vuln_root=spec.vuln_root, fixed_root=spec.fixed_root,
                )
            )
    findings.extend(anchored)

    from .inventory import save_all_findings

    if findings:
        artifacts["findings_all"] = save_all_findings(ctx, findings)
    kept = enforce_finding_budget(findings, ctx.cfg.l2.max_findings)
    if anchored:
        kept_ids = {f.finding_id for f in kept}
        kept.extend(f for f in anchored if f.finding_id not in kept_ids)
    if kept:
        artifacts["findings_raw"] = ctx.store.put_json(
            Findings(items=kept), "l2_findings"
        )

    # 锚点 finding → 它那两份快照。下游（L4 的差分、L6 的补丁复跑）按
    # ``finding_id`` 取，而不是拿 ``(repo, cve)`` 反推——反推要重走一遍
    # 差分，两处算出的行号一旦漂开就会取到另一条 finding 的快照，
    # 而那种错在产物上完全看不出来（见 ``schema.DiffAnchorRoot``）。
    if anchored_roots:
        artifacts["diff_anchor_roots"] = ctx.store.put_json(
            DiffAnchorRoots(items=anchored_roots), "l2_diff_anchor_roots"
        )

    return make_result(
        ctx,
        layer=LAYER,
        stage=STAGE,
        artifacts=artifacts,
        metrics=StepMetrics(
            wall_time_s=0.0,
            peak_rss_mb=0.0,
            extra={
                **lead_counts,
                "with_path": float(sum(bool(f.path) for f in kept)),
                "complete_paths": float(sum(f.path_complete for f in kept)),
                "repos": float(len(inputs.repos)),
                "findings_total": float(len(findings)),
                "findings": float(len(kept)),
                "incomplete_path": float(sum(not f.path_complete for f in kept)),
                #: 这批是**复现已知 CVE**，不是分析发现。单独计数而不是并进
                #: ``findings`` 一个数里：混在一起会让"召回率"把抄来的答案
                #: 算成自己的产出，而那种偏差不会报错。
                "diff_anchored": float(len(anchored)),
                "lexical_targeted": float(len(lexical)),
            },
        ),
    )
