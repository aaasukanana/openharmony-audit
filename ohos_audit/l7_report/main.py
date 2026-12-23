"""L7 主入口。"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from ohos_audit.core import (
    FALLBACK_COVERAGE_MATRIX_MISMATCH,
    FALLBACK_SUPPRESSION_UNAVAILABLE,
    IMPACT_COVERAGE_MATRIX_MISMATCH,
    IMPACT_SUPPRESSION_UNAVAILABLE,
    HoldoutLedger,
    RuleStats,
    SnapshotRecord,
    StepContext,
    StepMetrics,
    StepResult,
    make_result,
)

from .benchmark import build_benchmark
from .benchmark_eval import evaluate_queries
from .coverage import assert_matrices_consistent, build_coverage, to_gaps
from .metrics import aggregate
from .report import generate_report, generate_sarif, serialize_sarif
from .schema import (
    BenchmarkSet,
    CalibrationSearchResult,
    CoverageGaps,
    CoverageMatrix,
    EvalReport,
)
from .search import build_suppression_table, search
from .selfcheck import build as build_selfcheck
from .split import consume_holdout, exposed_calibration_cves, split_samples

LAYER = "L7"
STAGE = "report"
HOLDOUT_LEDGER_KIND = "l7_holdout_ledger"
FALLBACK_HOLDOUT_EXHAUSTED = "holdout_already_consumed"
FALLBACK_HOLDOUT_LEAKAGE = "holdout_leakage_blocked"


def run(ctx: StepContext, **payload) -> StepResult:
    """执行本层。

    顺序建议：
      DONE(step-1): 基准集构造（复用 L5 公告目标 + fix^/fix 快照对）
      DONE(step-2): 校准集/留出集按 CWE 分层切分（<b>不能省</b>）
      DONE(step-3): 可注入评测器的阈值搜索 + 抑制表产出（回交 L3）
      DONE(step-5): 覆盖矩阵 + 缺口清单（回边给 L0）
      DONE(step-5): 性能计量汇总
      DONE(step-6): Markdown/SARIF 报告生成 + 覆盖率自检

    产出：交付件 4（报告）+ 交付件 5（性能）
    """
    with ctx.step_scope(LAYER, STAGE):
        targets = list(payload.get("security_targets", []))
        snapshots = [
            item
            if isinstance(item, SnapshotRecord)
            else SnapshotRecord.model_validate(item)
            for item in payload.get("snapshots", [])
        ]
        samples = build_benchmark(ctx, targets, snapshots)
        calibration, split = split_samples(
            samples,
            ratio=float(payload.get("calibration_ratio", 0.7)),
            seed=int(payload.get("split_seed", 0)),
        )
        prior_ledger = payload.get("prior_holdout_ledger")
        if prior_ledger is None:
            ledger = HoldoutLedger()
        elif isinstance(prior_ledger, HoldoutLedger):
            ledger = prior_ledger
        else:
            ledger = HoldoutLedger.model_validate(prior_ledger)
        split = split.model_copy(update={"holdout_run_count": ledger.run_count})
        leaked_cves = exposed_calibration_cves(split, ledger)
        holdout_cves = set(split.holdout_cves)
        holdout = [sample for sample in samples if sample.cve_id in holdout_cves]
        if samples and not holdout:
            ctx.degradations.record(
                error="基准集只有一个 CVE，无法建立独立留出集",
                fallback="benchmark_holdout_empty",
                impact="本批次只能开发校准流程，不能产出可信的最终泛化指标",
            )
        artifacts = {
            "benchmark_samples": ctx.store.put_json(
                BenchmarkSet(items=samples), "benchmark_samples"
            ),
            "benchmark_calibration": ctx.store.put_json(
                BenchmarkSet(items=calibration), "benchmark_calibration"
            ),
            "benchmark_holdout": ctx.store.put_json(
                BenchmarkSet(items=holdout), "benchmark_holdout"
            ),
        }
        trials = 0
        evaluate = payload.get("evaluate_calibration")
        if leaked_cves:
            ctx.degradations.record(
                error=(
                    "已暴露的留出集 CVE 被重新放入校准集："
                    + ", ".join(leaked_cves)
                )[:400],
                fallback=FALLBACK_HOLDOUT_LEAKAGE,
                impact="禁止阈值搜索与留出评测；需开启新的独立基准血缘，而非复用 --prior-run",
                stage="calibration_search",
            )
        elif evaluate is not None and calibration:
            if not callable(evaluate):
                raise TypeError("evaluate_calibration 必须是可调用对象")
            try:
                best_cfg, best, reports = search(
                    evaluate,
                    ctx.cfg,
                    calibration,
                    keep_grid=payload.get("keep_grid") or (0.5, 0.6, 0.7, 0.8, 0.9),
                    drop_grid=payload.get("drop_grid") or (0.1, 0.2, 0.3, 0.4),
                )
            except Exception as exc:
                ctx.degradations.record(
                    error=f"{type(exc).__name__}: {exc}"[:400],
                    fallback="calibration_evaluation_failed",
                    impact="L3 阈值搜索未产出；保留默认阈值，且不得宣称其为实测最优",
                    stage="calibration_search",
                )
            else:
                search_result = CalibrationSearchResult(
                    best_config_hash=best_cfg.stable_hash(),
                    best_keep_threshold=best_cfg.l3.keep_threshold,
                    best_drop_threshold=best_cfg.l3.drop_threshold,
                    best=best,
                    trials=reports,
                )
                artifacts["calibration_search"] = ctx.store.put_json(
                    search_result, "calibration_search"
                )
                trials = len(reports)
                if holdout:
                    # 留出集只在最优阈值确定后运行一次；即使评测器中途失败，
                    # 样本也已经暴露给评测流程，运行次数必须照实记为 1。
                    try:
                        split, ledger = consume_holdout(split, ledger, ctx.cfg)
                    except AssertionError as exc:
                        ctx.degradations.record(
                            error=str(exc)[:400],
                            fallback=FALLBACK_HOLDOUT_EXHAUSTED,
                            impact="留出集不会再次交给评测器；沿用既有最终验收记录",
                            stage="holdout_evaluation",
                        )
                    else:
                        # 先落账本、再把样本交给外部评测器。即使进程在模型调用
                        # 中被杀，下一轮的 ``--prior-run`` 仍能从 artifact 目录
                        # 看见这次暴露，不能因没有 StepResult 就把次数清零。
                        ctx.store.put_json(ledger, HOLDOUT_LEDGER_KIND)
                        try:
                            holdout_report = evaluate(best_cfg, list(holdout))
                            if not isinstance(holdout_report, EvalReport):
                                raise TypeError(
                                    "evaluate_calibration 的留出评测必须返回 EvalReport，"
                                    f"实际为 {type(holdout_report).__name__}"
                                )
                        except Exception as exc:
                            ctx.degradations.record(
                                error=f"{type(exc).__name__}: {exc}"[:400],
                                fallback="holdout_evaluation_failed",
                                impact="留出集已经消耗但未产出可信指标；不得回退到校准集指标",
                                stage="holdout_evaluation",
                            )
                        else:
                            holdout_report = holdout_report.model_copy(
                                update={
                                    "keep_threshold": best_cfg.l3.keep_threshold,
                                    "drop_threshold": best_cfg.l3.drop_threshold,
                                    "config_hash": best_cfg.stable_hash(),
                                    "split": "holdout",
                                }
                            )
                            artifacts["holdout_evaluation"] = ctx.store.put_json(
                                holdout_report, "holdout_evaluation"
                            )
        elif calibration:
            ctx.degradations.record(
                error="已有校准样本，但未注入 evaluate_calibration",
                fallback="calibration_not_run",
                impact="已安全保留留出集，但本次没有搜索 L3 阈值；不得把默认阈值称为实测最优",
            )

        artifacts["benchmark_split"] = ctx.store.put_json(
            split, "benchmark_split"
        )
        artifacts["holdout_ledger"] = ctx.store.put_json(
            ledger, HOLDOUT_LEDGER_KIND
        )

        queries = payload.get("queries")
        if queries is None:
            queries = []
            ctx.degradations.record(
                error="未收到 L2 本轮启用的查询目录",
                fallback="coverage_query_catalog_missing",
                impact="覆盖矩阵无法证明 has_query；规则、基准和真实命中列仍可用",
            )
        base_rows = payload.get("coverage_rows")
        coverage_rows = build_coverage(
            ctx,
            base_rows=base_rows,
            patterns=payload.get("patterns"),
            sources=payload.get("sources"),
            sinks=payload.get("sinks"),
            queries=queries,
            benchmark=samples,
            findings=payload.get("findings", []),
        )
        # 两份矩阵的一致性只有在这里才可核对：L0 行（base_rows）与本轮 L7 行
        # 同时在手。不一致不抛——报告要继续出，但必须留下具名降级，
        # 否则"规则覆盖率"会以两个互相矛盾的数悄然进入交付件。
        if base_rows is not None:
            try:
                assert_matrices_consistent(base_rows, coverage_rows)
            except AssertionError as exc:
                ctx.degradations.record(
                    error=str(exc)[:400],
                    fallback=FALLBACK_COVERAGE_MATRIX_MISMATCH,
                    impact=IMPACT_COVERAGE_MATRIX_MISMATCH,
                    stage="coverage_matrix",
                )
        coverage_gaps = to_gaps(
            coverage_rows,
            head=int(payload.get("coverage_gap_count", 10)),
            cfg=ctx.cfg,
        )
        artifacts["coverage_matrix"] = ctx.store.put_json(
            CoverageMatrix(rows=coverage_rows), "l7_coverage_matrix"
        )
        artifacts["coverage_gaps"] = ctx.store.put_json(
            CoverageGaps(items=coverage_gaps), "l7_coverage_gaps"
        )
        ctx.store.publish_latest(artifacts["coverage_gaps"], "l7_coverage_gaps")

        # 抑制表的<b>唯一生产者</b>。三条来源，按可信度排序：
        #   1. 调用方直接给的 query_stats（单测/复算）
        #   2. 注入的评测 runner 现测（真实路径：逐 query 在样本上跑）
        #   3. 都没有 —— 记具名降级。绝不产出一张"看起来测过了"的空表。
        query_stats = payload.get("query_stats")
        eval_runner = payload.get("suppression_eval_runner")
        evaluation_failed = False
        if query_stats is None and eval_runner is not None and samples and queries:
            try:
                query_stats = evaluate_queries(ctx, samples, queries, eval_runner)
            except Exception as exc:
                evaluation_failed = True
                ctx.degradations.record(
                    error=f"{type(exc).__name__}: {exc}"[:400],
                    fallback="suppression_evaluation_failed",
                    impact="本轮不发布抑制表，L2 下一轮继续使用既有回边或文献兜底",
                    stage="suppression_table",
                )
        if query_stats is None and not evaluation_failed:
            ctx.degradations.record(
                error="没有可用的逐 query 实测统计（未注入 suppression_eval_runner）",
                fallback=FALLBACK_SUPPRESSION_UNAVAILABLE,
                impact=IMPACT_SUPPRESSION_UNAVAILABLE,
                stage="suppression_table",
            )
        if query_stats is not None:
            table = build_suppression_table(
                _query_stats(query_stats),
                float(payload.get("suppression_precision_threshold", 0.5)),
                str(payload.get("generated_at") or datetime.now(UTC).isoformat()),
                demote_threshold=float(
                    payload.get(
                        "suppression_demote_threshold", ctx.cfg.l3.drop_threshold
                    )
                ),
            )
            artifacts["suppression_table"] = ctx.store.put_json(
                table, "l3_suppression_table"
            )
            # 发布跨轮指针：下一次运行（甚至独立跑的 L3）据此取回。
            # 不发布，读侧的 ``latest.ref`` 就永远不存在——这正是本条的根因 b。
            ctx.store.publish_latest(
                artifacts["suppression_table"], "l3_suppression_table"
            )

        # 最后汇总，确保本次 L7 在汇总前产生的埋点也进入交付件。
        # aggregate 自身不带 @instrument，避免把报告生成开销递归计入自己。
        performance = aggregate(
            ctx, bottleneck_count=int(payload.get("bottleneck_count", 5))
        )
        artifacts["performance_summary"] = ctx.store.put_json(
            performance, "performance_summary"
        )

        degradations = list(payload.get("degradations", [])) + list(
            ctx.degradations.items
        )
        report_payload = {
            **payload,
            "degradations": degradations,
            "coverage_rows": coverage_rows,
            "performance": performance,
        }
        selfcheck = build_selfcheck(degradations, ctx.cfg, report_payload)
        artifacts["coverage_selfcheck"] = ctx.store.put_json(
            selfcheck, "l7_coverage_selfcheck"
        )
        markdown = generate_report(ctx, **report_payload)
        sarif = generate_sarif(ctx, **report_payload)
        artifacts["report_markdown"] = ctx.store.put_bytes(
            markdown.encode("utf-8"), "l7_report", suffix=".md"
        )
        artifacts["report_sarif"] = ctx.store.put_bytes(
            serialize_sarif(sarif).encode("utf-8"),
            "l7_report",
            suffix=".sarif",
        )
        # 交付件按固定名另存一份到 reports/：内容寻址的产物是给程序按 ref 取的，
        # 而交付件 4/5 是给人（和赛题）按名字收走的。只写 store 的话，
        # 一次跑完的交付目录里只有一张 reports/ 为空——报告等于没有交付。
        ctx.store.export(
            artifacts["report_markdown"], ctx.workspace.reports / "audit-report.md"
        )
        ctx.store.export(
            artifacts["report_sarif"], ctx.workspace.reports / "results.sarif"
        )

        positives = sum(sample.is_positive for sample in samples)
        return make_result(
            ctx,
            layer=LAYER,
            stage=STAGE,
            artifacts=artifacts,
            metrics=StepMetrics(
                wall_time_s=0.0,
                peak_rss_mb=0.0,
                extra={
                    "samples": len(samples),
                    "positive": positives,
                    "negative": len(samples) - positives,
                    "cwes": len({sample.cwe for sample in samples if sample.cwe}),
                    "calibration_samples": len(calibration),
                    "holdout_samples": len(holdout),
                    "holdout_runs": split.holdout_run_count,
                    "threshold_trials": trials,
                    "coverage_cwes": len(coverage_rows),
                    "coverage_gaps": len(coverage_gaps),
                    "performance_records": performance.records,
                    "report_findings": len(payload.get("findings", [])),
                    "selfcheck_degradations": selfcheck.degradations_total,
                },
            ),
        )


def _query_stats(raw: Any) -> dict[str, RuleStats | dict[str, Any]]:
    if not isinstance(raw, dict):
        raise TypeError("query_stats 必须是 query_id 到 RuleStats 的映射")
    return raw
