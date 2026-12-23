"""L7 的测试。"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from ohos_audit.core import (
    FALLBACK_COVERAGE_MATRIX_MISMATCH,
    FALLBACK_LLM_UNAVAILABLE,
    BenchmarkSplit,
    Channel,
    Config,
    CoverageRow,
    Decision,
    DifferentialVerdict,
    DualVersionRate,
    Evidence,
    Finding,
    Grounding,
    HarnessDifferential,
    HoldoutLedger,
    Loc,
    PatchResult,
    PoCResult,
    PoCStatus,
    PrecisionCoverage,
    RuleStats,
    SecurityTarget,
    Severity,
    Signature,
    SignatureCheck,
    SnapshotRecord,
    StepMetrics,
    SuppressionTable,
    TargetPlan,
    TriageVerdict,
    VerificationResult,
)
from ohos_audit.l7_report.benchmark import build_benchmark, select_diverse_samples
from ohos_audit.l7_report.coverage import (
    CWE_TOP_25_2025,
    assert_matrices_consistent,
    build_coverage,
    to_gaps,
)
from ohos_audit.l7_report.main import run
from ohos_audit.l7_report.metrics import aggregate, record_l1_baseline
from ohos_audit.l7_report.report import generate_report, generate_sarif
from ohos_audit.l7_report.schema import (
    BenchmarkSample,
    BenchmarkSet,
    CalibrationSearchResult,
    CoverageGaps,
    CoverageMatrix,
    CoverageSelfCheck,
    EvalReport,
    PerformanceSummary,
)
from ohos_audit.l7_report.scoring import compute_metrics, is_better, weighted_score
from ohos_audit.l7_report.search import build_suppression_table, grid, search
from ohos_audit.l7_report.selfcheck import DESIGN_DECISIONS, build, render
from ohos_audit.l7_report.split import (
    assert_holdout_not_exhausted,
    assert_no_leakage,
    consume_holdout,
    exposed_calibration_cves,
    split_samples,
)

# ---------------------------------------------------------------- 评分


def test_weighted_score_penalizes_false_positives() -> None:
    """★ F1 把精确率与召回率当对称的，而赛题里误报是负向扣分。

    同样召回 0.9：误报率高的那个必须得分更低。
    """
    cfg = Config()
    clean = weighted_score(0.9, 0.0, cfg)
    noisy = weighted_score(0.9, 0.3, cfg)
    assert clean > noisy


def test_is_better_uses_weighted_score() -> None:
    a = EvalReport(weighted_score=0.8)
    b = EvalReport(weighted_score=0.6)
    assert is_better(a, b)
    assert not is_better(b, a)


def test_compute_metrics_uses_real_negative_denominator() -> None:
    report = compute_metrics(tp=8, fp=2, fn=2, tn=18, cfg=Config())
    assert report.recall == pytest.approx(0.8)
    assert report.precision == pytest.approx(0.8)
    assert report.fp_rate == pytest.approx(0.1)
    assert report.weighted_score == pytest.approx(0.7)
    assert report.samples_positive == 10
    assert report.samples_negative == 20


def test_compute_metrics_rejects_negative_counts() -> None:
    with pytest.raises(ValueError, match="不能为负"):
        compute_metrics(tp=1, fp=-1, fn=0, cfg=Config())


# ---------------------------------------------------------------- 搜索


def test_grid_excludes_invalid_threshold_pairs() -> None:
    """★ drop >= keep 会让 uncertain 区间为空，必须排除。"""
    combos = grid((0.5, 0.7), (0.3, 0.8))
    assert (0.7, 0.3) in combos
    assert (0.5, 0.3) in combos
    assert (0.7, 0.8) not in combos  # drop > keep
    assert (0.5, 0.5) not in combos  # drop == keep


def test_search_is_reproducible_and_does_not_mutate_base_config() -> None:
    base = Config()

    def evaluate(cfg: Config, calibration: list) -> EvalReport:
        assert calibration == ["sample"]
        return EvalReport(
            precision=cfg.l3.keep_threshold,
            recall=1.0 - abs(cfg.l3.drop_threshold - 0.2),
            fp_rate=abs(cfg.l3.drop_threshold - 0.2),
            # 搜索器会从 recall/FPR 重新计算，防止评测器误传目标值。
            weighted_score=-999.0,
        )

    best_cfg, best, trials = search(
        evaluate,
        base,
        ["sample"],
        keep_grid=(0.6, 0.8),
        drop_grid=(0.1, 0.2),
    )
    assert (best_cfg.l3.keep_threshold, best_cfg.l3.drop_threshold) == (0.8, 0.2)
    assert (best.keep_threshold, best.drop_threshold) == (0.8, 0.2)
    assert len(trials) == 4
    assert (base.l3.keep_threshold, base.l3.drop_threshold) == (0.7, 0.3)


def test_suppression_table_keeps_insufficient_data() -> None:
    table = build_suppression_table(
        {
            "low": RuleStats(tp=1, fp=9, min_samples=10),
            "few": RuleStats(tp=1, fp=0, min_samples=10),
            "high": RuleStats(tp=9, fp=1, min_samples=10),
        },
        threshold=0.5,
        generated_at="2026-09-30T00:00:00Z",
    )
    assert table.disable == ["low"]
    assert table.keep["few"].insufficient_data is True
    assert table.keep["high"].measured_precision == pytest.approx(0.9)


# ---------------------------------------------------------------- 性能汇总


def test_performance_aggregate_groups_layers_and_ranks_stages(ctx) -> None:
    ctx.recorder.write(
        StepMetrics(
            wall_time_s=2.0,
            cpu_time_s=1.5,
            peak_rss_mb=128.0,
            llm_tokens=10,
            llm_cost_usd=0.01,
        ),
        layer="L2",
        stage="database",
    )
    ctx.recorder.write(
        StepMetrics(wall_time_s=3.0, cpu_time_s=2.0, peak_rss_mb=256.0),
        layer="L2",
        stage="query",
    )
    ctx.recorder.write(
        StepMetrics(
            wall_time_s=1.0,
            cpu_time_s=0.5,
            peak_rss_mb=192.0,
            llm_tokens=20,
            llm_cost_usd=0.02,
        ),
        layer="L3",
        stage="judge",
    )

    summary = aggregate(ctx, bottleneck_count=2)

    assert summary.records == 3
    assert summary.total_wall_s == 6.0
    assert summary.total_cpu_s == 4.0
    assert summary.peak_rss_mb == 256.0
    assert summary.memory_measurements_available is True
    assert summary.by_layer["L2"].invocations == 2
    assert summary.by_layer["L2"].wall_time_s == 5.0
    assert [(item.layer, item.stage) for item in summary.bottlenecks] == [
        ("L2", "query"),
        ("L2", "database"),
    ]
    assert summary.llm.tokens == 30
    assert summary.llm.cost_usd == pytest.approx(0.03)
    assert "overlap" in summary.wall_time_semantics


def test_performance_aggregate_is_empty_safe_and_baseline_is_auditable(ctx) -> None:
    assert aggregate(ctx) == PerformanceSummary()

    record_l1_baseline(ctx, iterations=4)
    rows = ctx.recorder.read_all()
    assert len(rows) == 1
    assert rows[0]["layer"] == "L1"
    assert rows[0]["stage"] == "instrumentation_baseline"
    assert rows[0]["baseline"] == "uninstrumented_loop"
    assert rows[0]["extra"]["iterations"] == 4.0


def test_performance_baseline_rejects_negative_iterations(ctx) -> None:
    with pytest.raises(ValueError, match="不能为负"):
        record_l1_baseline(ctx, iterations=-1)


# ---------------------------------------------------------------- 覆盖矩阵


def test_coverage_enriches_l0_rows_with_queries_benchmark_and_findings(ctx) -> None:
    rows = build_coverage(
        ctx,
        base_rows=[
            CoverageRow(cwe="CWE-787", has_rule=True),
            CoverageRow(cwe="CWE-862", gap_priority=3.0),
        ],
        queries=[{"cwe": "CWE-862"}],
        benchmark=[
            {"cwe": "CWE-787", "is_positive": True},
            {"cwe": "CWE-787", "is_positive": False},
        ],
        findings=[{"cwe": "CWE-862"}, {"cwe": "CWE-999"}],
    )

    by_cwe = {row.cwe: row for row in rows}
    assert by_cwe["CWE-787"].has_rule is True
    assert by_cwe["CWE-787"].bench_hits == 1
    assert by_cwe["CWE-862"].has_query is True
    assert by_cwe["CWE-862"].real_hits == 1
    assert by_cwe["CWE-999"].real_hits == 1
    gaps = to_gaps(rows, head=1, cfg=ctx.cfg)
    assert [gap.cwe for gap in gaps] == ["CWE-862"]
    assert gaps[0].suggested_source == "L0-a"


def test_coverage_without_l0_rows_is_complete_but_claims_no_rules(ctx) -> None:
    rows = build_coverage(ctx, queries=[{"cwe": "CWE-787"}])
    by_cwe = {row.cwe: row for row in rows}

    assert all(f"CWE-{number}" in by_cwe for number in CWE_TOP_25_2025)
    assert not any(row.has_rule for row in rows)
    assert by_cwe["CWE-787"].has_query is True


def test_coverage_rejects_duplicate_cwe_rows(ctx) -> None:
    with pytest.raises(ValueError, match="重复 CWE"):
        build_coverage(
            ctx,
            base_rows=[CoverageRow(cwe="CWE-787"), CoverageRow(cwe="CWE-787")],
        )


# ---------------------------------------------------------------- 数据泄漏


def test_leakage_is_detected() -> None:
    """★ 数据泄漏：指标虚高，且不会以任何形式报错。

    所以必须用一条测试把它锁死。
    """
    bad = BenchmarkSplit(
        calibration_cves=["CVE-1", "CVE-2"], holdout_cves=["CVE-2", "CVE-3"]
    )
    with pytest.raises(AssertionError, match="重叠"):
        assert_no_leakage(bad)


def test_disjoint_split_passes() -> None:
    good = BenchmarkSplit(calibration_cves=["CVE-1"], holdout_cves=["CVE-2"])
    assert_no_leakage(good)


def test_leakage_check_catches_duplicate_cves() -> None:
    """重复 CVE 会让样本数与 CVE 列表对不上 —— 与泄漏一样不会自己报错。"""
    bad = BenchmarkSplit(
        calibration_cves=["CVE-1", "CVE-1"],
        holdout_cves=["CVE-2"],
        calibration_samples=2,
        holdout_samples=2,
        calibration_by_cwe={"CWE-787": 2},
        holdout_by_cwe={"CWE-787": 2},
    )
    with pytest.raises(AssertionError, match="重复"):
        assert_no_leakage(bad)


def test_leakage_check_catches_count_mismatch() -> None:
    """★ 计数与样本数对不上时，报告里的样本量是错的，而交集检查看不出来。"""
    bad = BenchmarkSplit(
        calibration_cves=["CVE-1"],
        holdout_cves=["CVE-2"],
        calibration_samples=5,
        holdout_samples=2,
        calibration_by_cwe={"CWE-787": 2},  # 2 ≠ 5
        holdout_by_cwe={"CWE-787": 2},
    )
    with pytest.raises(AssertionError, match="计数之和"):
        assert_no_leakage(bad)


def test_leakage_check_catches_samples_without_cves() -> None:
    bad = BenchmarkSplit(
        calibration_cves=[],
        holdout_cves=["CVE-2"],
        calibration_samples=3,
        # 计数与样本数一致，才轮得到"有计数、无 CVE"这一条 —— 否则先被
        # 计数不变式拦下，测的就不是本条了。
        calibration_by_cwe={"CWE-787": 3},
        holdout_samples=2,
        holdout_by_cwe={"CWE-787": 2},
    )
    with pytest.raises(AssertionError, match="自相矛盾"):
        assert_no_leakage(bad)


def test_holdout_cannot_run_twice() -> None:
    """★ 留出集跑第二次就不再是留出集了。"""
    cfg = Config()
    assert_holdout_not_exhausted(BenchmarkSplit(holdout_run_count=1), cfg)
    with pytest.raises(AssertionError, match="失去意义"):
        assert_holdout_not_exhausted(BenchmarkSplit(holdout_run_count=2), cfg)


def test_split_is_stratified_and_keeps_pairs_together(ctx, tmp_path: Path) -> None:
    targets, snapshots = _benchmark_input(tmp_path, count=9)
    samples = build_benchmark(ctx, targets, snapshots)
    calibration, split = split_samples(samples, ratio=2 / 3, seed=17)
    holdout = [s for s in samples if s.cve_id in set(split.holdout_cves)]

    assert set(split.calibration_by_cwe) == {"CWE-287", "CWE-787", "CWE-862"}
    assert set(split.holdout_by_cwe) == {"CWE-287", "CWE-787", "CWE-862"}
    assert split.calibration_samples == len(calibration) == 12
    assert split.holdout_samples == len(holdout) == 6
    for cve in {sample.cve_id for sample in samples}:
        sides = {sample.is_positive for sample in samples if sample.cve_id == cve}
        assert sides == {False, True}
        assert (cve in split.calibration_cves) != (cve in split.holdout_cves)

    again, again_split = split_samples(samples, ratio=2 / 3, seed=17)
    assert again == calibration
    assert again_split == split


def test_split_rejects_incomplete_pairs(ctx, tmp_path: Path) -> None:
    targets, snapshots = _benchmark_input(tmp_path, count=1)
    samples = build_benchmark(ctx, targets, snapshots)
    with pytest.raises(ValueError, match="正负样本对"):
        split_samples(samples[:1])


# ---------------------------------------------------------------- 诚实性


def test_design_decisions_are_declared() -> None:
    """★ 主动放弃项必须在报告里显式披露。

    第一性：把"主动放弃"和"没做到"分开陈述——
    前者是设计决定，后者是缺陷。含混不清的披露反而损可信度。
    """
    assert any("内核态" in d for d in DESIGN_DECISIONS)
    assert any("三方库" in d for d in DESIGN_DECISIONS)


def _report_finding() -> Finding:
    return Finding(
        finding_id="F-REPORT",
        repo="communication_ipc",
        query_id="ohos/ipc-length",
        cwe="CWE-787",
        severity=Severity.HIGH,
        source=Loc(file="src/service.cpp", line=10, func="Read", code="int n = ReadInt32();"),
        sink=Loc(file="src/service.cpp", line=20, func="Copy", code="memcpy(dst, src, n);"),
        path=[
            Loc(file="src/service.cpp", line=10, func="Read"),
            Loc(file="src/service.cpp", line=20, func="Copy"),
        ],
    )


def test_selfcheck_is_structured_and_renders_design_decisions(ctx) -> None:
    check = build(
        [
            {
                "layer": "L2",
                "stage": "query",
                "error": "query unavailable",
                "fallback": "lexical",
                "impact": "cross-function flow unavailable",
                "repo": "communication_ipc",
            }
        ],
        ctx.cfg,
        {
            "coverage_rows": [CoverageRow(cwe="CWE-787", has_rule=True)],
            "verdicts": [
                TriageVerdict(
                    finding_id="F-REPORT",
                    decision=Decision.UNCERTAIN,
                    confidence=0.5,
                    reasoning="offline",
                )
            ],
            "poc_results": [],
            "patch_results": [],
        },
    )
    assert check.degradations_by_fallback == {"lexical": 1}
    assert check.degraded_repos == ["communication_ipc"]
    assert check.uncovered_cwes == ["CWE-787"]
    assert check.uncertain_findings == ["F-REPORT"]
    text = render([], ctx.cfg, {})
    assert "主动范围决定" in text
    assert "内核态漏洞只检测" in text


def test_selfcheck_reports_the_two_l1_criteria(ctx) -> None:
    """★ §L1 判据 1/3 的实测值要进自检章节，且区分"没达标"与"这次没有数"。

    判据写在文档里、只算在测试里的那一种不算判据。这两个数由编排层算出来
    随 payload 进来，报告必须把它们连同达线结论一起印出来。
    """
    check = build(
        [],
        ctx.cfg,
        {
            "precision_coverage": PrecisionCoverage(
                requested=["a", "b", "c", "d"],
                achieved=["a", "b", "c"],
                rate=0.75,
                target=0.8,
                meets_target=False,
                note="精度档仅达成 3/4 个仓库，低于判据 80%",
            ),
            "dual_version_rate": DualVersionRate(
                attempted=10,
                succeeded=9,
                rate=0.9,
                target=0.9,
                meets_target=True,
                note="双版本构建成功 9/10 对，达到判据 90%",
            ),
        },
    )
    assert check.precision_coverage.rate == 0.75
    assert check.dual_version_rate.meets_target is True

    text = render([], ctx.cfg, {
        "precision_coverage": check.precision_coverage,
        "dual_version_rate": check.dual_version_rate,
    })
    assert "§L1 判据 1" in text and "75%" in text and "未达标" in text
    assert "§L1 判据 3" in text and "90%" in text and "达标" in text
    assert "3/4 个仓" in text


def test_selfcheck_distinguishes_absent_criteria_from_a_perfect_score(ctx) -> None:
    """没有这个数 ≠ 100%。渲染成同一句话，诚实披露就变成了粉饰。"""
    text = render([], ctx.cfg, {})
    criteria = text.split("### 验收判据")[1].split("### 主动范围决定")[0]
    assert criteria.count("本次没有这个数") == 2, "两条判据都该报'没有这个数'"
    # 没有算出来的数，就不许出现任何达线结论——"达标/未达标"都要求先有一个率。
    assert "—— 达标" not in criteria and "—— **未达标**" not in criteria


#: 与 ``graph/pipeline.py`` 的 ``WIRE_STAGE`` 同值。**故意硬编码**：
#: L7 侧不许按 ``stage`` 反推接线条数（见 selfcheck.build），所以这个字符串
#: 在 L7 的契约里没有地位——它只是用来构造"看着像接线"的降级记录。
_WIRE_STAGE = "wire_payload"


def _degradation(layer: str, *, stage: str, fallback: str, repo: str | None) -> dict:
    return {
        "layer": layer,
        "stage": stage,
        "repo": repo,
        "error": "上游产物缺失",
        "fallback": fallback,
        "impact": "下游拿到空输入",
    }


def _wiring_and_layer_degradations() -> list[dict]:
    """4 条接线 + 10 条层业务，同 §0.4 事故那一轮的实测条数。"""
    return [
        _degradation(f"L{index}", stage=_WIRE_STAGE,
                     fallback="wire_artifact_missing", repo=None)
        for index in range(4)
    ] + [
        _degradation("L2", stage="query", fallback="lexical",
                     repo="communication_ipc")
        for _ in range(10)
    ]


def test_report_markdown_forwards_the_wiring_layer_split(ctx) -> None:
    """★ 交付 Markdown 的降级口径必须与 JSON 产物一致。

    接线降级没有归属层，条数只有编排层数得准（``self._wiring``）。渲染报告时
    不转发这个数，缺省 0 会把接线降级**静默**算进"各层"：同一轮里
    ``l7_coverage_selfcheck`` 与 manifest 都是 `接线 4 / 各层 10`，而交付给
    人的 ``reports/audit-report.md`` 写 `接线 0 / 各层 14`——两份东西在同一份
    交付里、口径不同，且没有任何一处报错。

    **回退（删掉 ``wiring_degradations_total`` 的转发）本用例即红。**
    """
    degradations = _wiring_and_layer_degradations()
    check = build(degradations, ctx.cfg, {"wiring_degradations_total": 4})
    markdown = generate_report(
        ctx, degradations=degradations, wiring_degradations_total=4
    )

    assert check.degradations_wiring == 4
    assert check.degradations_layers == 10
    # 绝对值断言：报告里印的就是编排层给的那个拆分，不是 report.py 自己算的。
    assert "（接线 4 / 各层 10）" in markdown
    # 交付件与 JSON 产物用的是同一个口径。只断言"两边都出现接线"是不够的——
    # 两个数各错各的也满足那种弱断言。
    assert (
        f"（接线 {check.degradations_wiring} / 各层 {check.degradations_layers}）"
        in markdown
    )


def test_report_markdown_does_not_infer_wiring_from_the_stage(ctx) -> None:
    """反向：独立运行 L7（没有人注入总数）时，接线必须是 0，不许按 stage 猜。

    "报告里接线是 0"有两种来源——真的没有接线降级，和"忘了转发"。
    区分它们的唯一办法是：注入值缺失时显式理解为"独立运行 L7"。所以这里
    故意喂进 ``stage="wire_payload"`` 的记录，仍然要求报 0；把修法改成
    "从 stage 反推"本用例即红。
    """
    degradations = _wiring_and_layer_degradations()[:4]
    check = build(degradations, ctx.cfg, {})
    markdown = generate_report(ctx, degradations=degradations)

    assert check.degradations_wiring == 0
    assert check.degradations_layers == 4
    assert "（接线 0 / 各层 4）" in markdown


def test_report_only_prints_cve_with_evidence_and_includes_patch(ctx) -> None:
    finding = _report_finding()
    markdown = generate_report(
        ctx,
        findings=[finding],
        groundings=[
            Grounding(
                finding_id=finding.finding_id,
                cve_id="CVE-2026-1234",
                evidence=Evidence(commit_hash="a" * 40, matched_feature="bounds"),
                cwe=finding.cwe,
            )
        ],
        patch_results=[
            PatchResult(
                finding_id=finding.finding_id,
                status="verified",
                patch="diff --git a/src/service.cpp b/src/service.cpp\n",
                line_count=1,
                attempts=1,
                verification=VerificationResult(ok=True, detail="PoC no longer triggers"),
            )
        ],
        coverage_rows=[CoverageRow(cwe="CWE-787", has_rule=True, has_query=True)],
    )
    assert "CVE-2026-1234" in markdown
    assert "PoC no longer triggers" in markdown
    assert "```diff" in markdown

    unbacked = generate_report(
        ctx,
        findings=[finding],
        groundings=[
            Grounding(finding_id=finding.finding_id, cve_id="CVE-FAKE")
        ],
    )
    assert "CVE-FAKE" not in unbacked
    assert "不输出 CVE 编号" in unbacked


def test_report_prints_the_poc_criteria_not_just_the_status(ctx) -> None:
    """★ 报告必须印出**这条 PoC 是被什么证明的**，不能只印状态。

    第一性：差分升为通道 A 的一级判据之后，判据本身就成了读者判断可信度的
    唯一入口。此前这一节只印 status / channel / stable_runs / poc_dir /
    impact_proof —— 于是三种**完全不同**的情形在报告里长得一模一样：

      · 差分 ``passed``（真被证明）；
      · 差分 ``failed``（被证明不成立）；
      · 差分 ``not_applicable``（没有 fix 快照，**什么都没证明**）。

    最后一种恰恰最容易被读成"通过"。判据升级了却不出现在报告里，
    等于升级只发生在产物里。
    """
    finding = _report_finding()
    markdown = generate_report(
        ctx,
        findings=[finding],
        poc_results=[
            PoCResult(
                finding_id=finding.finding_id,
                cwe=finding.cwe,
                channel=Channel.A_FUZZING,
                status=PoCStatus.UNVERIFIED,
                expected_signature=Signature(
                    error_type="heap-buffer-overflow", func="Copy", line=20
                ),
                harness_differential=HarnessDifferential(
                    verdict=DifferentialVerdict.NOT_APPLICABLE,
                    detail="没有 fix^ / fix 快照对，差分无从进行",
                ),
                signature_check=SignatureCheck(
                    matched=True, tolerance=5, detail="行号在 ±5 内"
                ),
            )
        ],
        coverage_rows=[CoverageRow(cwe="CWE-787", has_rule=True, has_query=True)],
    )

    assert "not_applicable" in markdown, "差分结论没进报告"
    assert "差分判据（通道 A 一级）" in markdown
    # 行容差必须标明是**辅助信号** —— 拿它替差分背书是最容易犯的错
    assert "辅助信号" in markdown
    assert "heap-buffer-overflow" in markdown
    assert "没有 fix^ / fix 快照对" in markdown


def test_report_says_so_when_a_poc_records_no_criterion_at_all(ctx) -> None:
    """★ 一条判据都没有时必须**说出来**，不能留白。

    留白与"有判据且判据成立"在读者眼里没有区别 —— 这正是本项目反复要避免
    的那类错误（让没做到看起来像做到了）。
    """
    finding = _report_finding()
    markdown = generate_report(
        ctx,
        findings=[finding],
        poc_results=[
            PoCResult(
                finding_id=finding.finding_id,
                channel=Channel.A_FUZZING,
                status=PoCStatus.UNVERIFIED,
            )
        ],
        coverage_rows=[CoverageRow(cwe="CWE-787", has_rule=True, has_query=True)],
    )
    assert "未记录任何判据" in markdown
    assert "不得据此认定已验证" in markdown


def test_sarif_carries_the_criterion_too(ctx) -> None:
    """★ 机器可读的那一份也要带判据 —— 否则只有 ``pocStatus``。

    人读的 Markdown 与机器读的 SARIF 不能各说一套：只有 ``pocStatus`` 时，
    "差分 passed" 与 "差分 not_applicable" 在 SARIF 里无法分辨。
    """
    finding = _report_finding()
    sarif = generate_sarif(
        ctx,
        findings=[finding],
        poc_results=[
            PoCResult(
                finding_id=finding.finding_id,
                channel=Channel.A_FUZZING,
                status=PoCStatus.UNVERIFIED,
                harness_differential=HarnessDifferential(
                    verdict=DifferentialVerdict.FAILED,
                ),
                signature_check=SignatureCheck(matched=False),
            )
        ],
    )
    props = sarif["runs"][0]["results"][0]["properties"]
    assert props["pocCriterion"] == {
        "harnessDifferential": "failed",
        "signatureCheckMatched": False,
    }


def test_sarif_contains_flow_and_only_evidence_backed_cve(ctx) -> None:
    finding = _report_finding()
    sarif = generate_sarif(
        ctx,
        findings=[finding],
        verdicts=[
            TriageVerdict(
                finding_id=finding.finding_id,
                decision=Decision.KEEP,
                confidence=0.9,
                reasoning="validated path",
            )
        ],
        groundings=[
            Grounding(
                finding_id=finding.finding_id,
                cve_id="CVE-2026-1234",
                evidence=Evidence(advisory_url="https://example.invalid/advisory"),
            )
        ],
        poc_results=[
            PoCResult(
                finding_id=finding.finding_id,
                channel=Channel.A_FUZZING,
                status=PoCStatus.VERIFIED,
            )
        ],
    )
    assert sarif["version"] == "2.1.0"
    result = sarif["runs"][0]["results"][0]
    assert result["properties"]["cve"] == "CVE-2026-1234"
    assert len(result["codeFlows"][0]["threadFlows"][0]["locations"]) == 2
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "communication_ipc/src/service.cpp"


def _benchmark_input(root: Path, count: int = 30):
    targets: list[SecurityTarget] = []
    snapshots: list[SnapshotRecord] = []
    cwes = ("CWE-787", "CWE-862", "CWE-287")
    for index in range(count):
        cve = f"CVE-2026-{1000 + index}"
        fix = f"{index + 1:040x}"
        vulnerable = f"{index + 1001:040x}"
        repo = f"repo_{index}"
        positive = root / repo / cve / vulnerable
        negative = root / repo / cve / fix
        positive.mkdir(parents=True)
        negative.mkdir(parents=True)
        targets.append(
            SecurityTarget(
                cve_id=cve,
                repo=repo,
                cwe=cwes[index % len(cwes)],
                fix_commit=fix,
            )
        )
        snapshots.append(
            SnapshotRecord(
                cve_id=cve,
                repo=repo,
                source_repo=str(root / repo),
                fix_commit=fix,
                vulnerable_commit=vulnerable,
                snapshot_path=str(positive),
                fixed_snapshot_path=str(negative),
                status="created",
            )
        )
    return targets, snapshots


def test_benchmark_has_enough_samples(ctx, tmp_path: Path) -> None:
    """完成判据：正样本 ≥ 30 例且覆盖主要 CWE 类别。"""
    targets, snapshots = _benchmark_input(tmp_path)
    samples = build_benchmark(ctx, targets, snapshots)
    positives = [sample for sample in samples if sample.is_positive]
    assert len(positives) >= ctx.cfg.l7.min_positive_samples
    assert {sample.cwe for sample in positives} == {"CWE-787", "CWE-862", "CWE-287"}
    assert not ctx.degradations.items


def test_negative_samples_are_free(ctx, tmp_path: Path) -> None:
    """★ 负样本直接复用正样本对应的 fix commit。

    第一性：同一份代码的两个版本，分布完全匹配，零额外标注成本。
    """
    ctx.cfg.l7.min_positive_samples = 1
    targets, snapshots = _benchmark_input(tmp_path, count=1)
    positive, negative = build_benchmark(ctx, targets, snapshots)
    assert positive.is_positive is True
    assert negative.is_positive is False
    assert negative.commit == targets[0].fix_commit
    assert positive.fix_commit == negative.fix_commit
    assert positive.cve_id == negative.cve_id
    assert positive.repo == negative.repo


def test_diverse_selection_round_robins_cwes() -> None:
    targets = [
        SecurityTarget(
            cve_id=f"CVE-2026-{1000 + index}",
            repo=f"repo-{index}",
            cwe="CWE-787" if index < 5 else "CWE-862",
            fix_commit=f"{index + 1:040x}",
        )
        for index in range(7)
    ]
    ordered = select_diverse_samples(targets, min_per_cwe=2)
    assert [item.cwe for item in ordered[:4]] == [
        "CWE-787",
        "CWE-862",
        "CWE-787",
        "CWE-862",
    ]


def test_l7_main_exports_benchmark_artifact(ctx, tmp_path: Path) -> None:
    ctx.cfg.l7.min_positive_samples = 1
    targets, snapshots = _benchmark_input(tmp_path, count=1)
    result = run(ctx, security_targets=targets, snapshots=snapshots)
    benchmark = ctx.store.get_json(result.artifacts["benchmark_samples"], BenchmarkSet)
    performance = ctx.store.get_json(
        result.artifacts["performance_summary"], PerformanceSummary
    )
    coverage = ctx.store.get_json(
        result.artifacts["coverage_matrix"], CoverageMatrix
    )
    gaps = ctx.store.get_json(result.artifacts["coverage_gaps"], CoverageGaps)
    selfcheck = ctx.store.get_json(
        result.artifacts["coverage_selfcheck"], CoverageSelfCheck
    )
    markdown = ctx.store.get_text(result.artifacts["report_markdown"])
    sarif = json.loads(ctx.store.get_text(result.artifacts["report_sarif"]))
    assert len(benchmark.items) == 2
    assert performance.records >= 1
    assert coverage.rows
    assert any(row.cwe == targets[0].cwe and row.bench_hits == 1 for row in coverage.rows)
    assert 0 < len(gaps.items) <= 10
    assert result.metrics.extra["positive"] == 1
    assert result.metrics.extra["negative"] == 1
    assert result.metrics.extra["coverage_cwes"] == len(coverage.rows)
    assert result.metrics.extra["coverage_gaps"] == len(gaps.items)
    assert result.metrics.extra["performance_records"] == performance.records
    assert "OpenHarmony 漏洞审计报告" in markdown
    assert sarif["version"] == "2.1.0"
    assert selfcheck.design_decisions == list(DESIGN_DECISIONS)
    assert result.metrics.extra["report_findings"] == 0


def test_l7_main_exports_split_search_and_suppression(ctx, tmp_path: Path) -> None:
    ctx.cfg.l7.min_positive_samples = 1
    targets, snapshots = _benchmark_input(tmp_path, count=6)
    evaluated_cves: list[list[str]] = []

    def evaluate(cfg: Config, samples: list) -> EvalReport:
        evaluated_cves.append(sorted({item.cve_id for item in samples}))
        return EvalReport(
            samples_positive=sum(item.is_positive for item in samples),
            samples_negative=sum(not item.is_positive for item in samples),
            precision=cfg.l3.keep_threshold,
            recall=1.0 - abs(cfg.l3.drop_threshold - 0.2),
            fp_rate=abs(cfg.l3.drop_threshold - 0.2),
            weighted_score=-999.0,
        )

    result = run(
        ctx,
        security_targets=targets,
        snapshots=snapshots,
        evaluate_calibration=evaluate,
        keep_grid=(0.7, 0.8),
        drop_grid=(0.1, 0.2),
        query_stats={
            "weak-query": {"tp": 1, "fp": 9, "min_samples": 10},
            "strong-query": {"tp": 9, "fp": 1, "min_samples": 10},
        },
        generated_at="2026-09-30T00:00:00Z",
    )

    split = ctx.store.get_json(result.artifacts["benchmark_split"], BenchmarkSplit)
    search_result = ctx.store.get_json(
        result.artifacts["calibration_search"], CalibrationSearchResult
    )
    holdout_report = ctx.store.get_json(
        result.artifacts["holdout_evaluation"], EvalReport
    )
    table = ctx.store.get_json(result.artifacts["suppression_table"], SuppressionTable)
    assert split.calibration_cves
    assert split.holdout_cves
    assert search_result.best_keep_threshold == 0.8
    assert search_result.best_drop_threshold == 0.2
    assert len(search_result.trials) == 4
    assert len(evaluated_cves) == 5
    assert all(cves == split.calibration_cves for cves in evaluated_cves[:4])
    assert evaluated_cves[-1] == split.holdout_cves
    assert holdout_report.split == "holdout"
    assert holdout_report.keep_threshold == search_result.best_keep_threshold
    assert split.holdout_run_count == 1
    assert table.disable == ["weak-query"]
    assert "strong-query" in table.keep
    assert result.metrics.extra["threshold_trials"] == 4
    assert result.metrics.extra["holdout_runs"] == 1
    assert ctx.store.get_text("l3_suppression_table/latest.ref") == result.artifacts[
        "suppression_table"
    ]
    assert ctx.store.get_text("l7_coverage_gaps/latest.ref") == result.artifacts[
        "coverage_gaps"
    ]
    assert (ctx.workspace.reports / "audit-report.md").read_text(encoding="utf-8")
    assert (ctx.workspace.reports / "results.sarif").read_text(encoding="utf-8")


def test_delivered_markdown_and_selfcheck_artifact_share_one_split(
    ctx, tmp_path: Path
) -> None:
    """★ 端到端：交付出去的 ``reports/audit-report.md`` 与 JSON 产物同一个口径。

    上面两条测的是 ``generate_report`` 这一层；这条走真正的交付路径
    （``l7_report.main.run`` → ``reports/audit-report.md``），因为缺陷的形态
    正是"两条路径各写一份、然后慢慢漂开"：编排层把 ``wiring_degradations_total``
    摆进了 payload，``build_selfcheck`` 用上了，而 ``generate_report`` 没转出去。
    只测单层函数的话，这条路仍然可以是坏的。

    **回退（删掉转发）本用例即红。**
    """
    ctx.cfg.l7.min_positive_samples = 1
    targets, snapshots = _benchmark_input(tmp_path, count=6)

    def evaluate(cfg: Config, samples: list) -> EvalReport:
        return EvalReport(
            samples_positive=sum(item.is_positive for item in samples),
            samples_negative=sum(not item.is_positive for item in samples),
            precision=cfg.l3.keep_threshold,
            recall=1.0,
            fp_rate=0.0,
            weighted_score=0.0,
        )

    degradations = _wiring_and_layer_degradations()
    result = run(
        ctx,
        security_targets=targets,
        snapshots=snapshots,
        evaluate_calibration=evaluate,
        keep_grid=(0.7, 0.8),
        drop_grid=(0.1, 0.2),
        generated_at="2026-09-30T00:00:00Z",
        degradations=degradations,
        wiring_degradations_total=4,
    )

    selfcheck = ctx.store.get_json(
        result.artifacts["coverage_selfcheck"], CoverageSelfCheck
    )
    # 接线条数钉死：它是注入的，编不出来。各层条数不钉——``run()`` 自己还会
    # 记降级（本轮多出 2 条），钉死只会让用例随编排层演化而碎；这条要证明的
    # 是"两条路径同一个口径"，不是"层降级恰好是几条"。
    assert selfcheck.degradations_wiring == 4
    assert selfcheck.degradations_total > 4
    markdown = (ctx.workspace.reports / "audit-report.md").read_text(encoding="utf-8")
    assert "（接线 0 /" not in markdown, "接线降级被静默算进了各层"
    assert (
        f"（接线 {selfcheck.degradations_wiring} / 各层 {selfcheck.degradations_layers}）"
        in markdown
    )


def test_holdout_ledger_survives_runs_and_blocks_second_evaluation(
    ctx, tmp_path: Path
) -> None:
    """“只跑一次”必须跨 run 生效，不能每次进程启动都从零计数。"""
    ctx.cfg.l7.min_positive_samples = 1
    targets, snapshots = _benchmark_input(tmp_path, count=6)
    calls: list[list[str]] = []

    def evaluate(cfg: Config, samples: list) -> EvalReport:
        calls.append(sorted({item.cve_id for item in samples}))
        return EvalReport(
            samples_positive=sum(item.is_positive for item in samples),
            samples_negative=sum(not item.is_positive for item in samples),
            precision=cfg.l3.keep_threshold,
            recall=1.0,
            fp_rate=0.0,
            weighted_score=1.0,
        )

    first = run(
        ctx,
        security_targets=targets,
        snapshots=snapshots,
        evaluate_calibration=evaluate,
        keep_grid=(0.7,),
        drop_grid=(0.2,),
    )
    ledger = ctx.store.get_json(
        first.artifacts["holdout_ledger"], HoldoutLedger
    )
    first_split = ctx.store.get_json(
        first.artifacts["benchmark_split"], BenchmarkSplit
    )
    assert ledger.run_count == 1
    assert ledger.evaluated_cves == first_split.holdout_cves
    assert len(calls) == 2  # 一次校准 + 一次最终留出

    calls.clear()
    second = run(
        ctx,
        security_targets=targets,
        snapshots=snapshots,
        evaluate_calibration=evaluate,
        keep_grid=(0.7,),
        drop_grid=(0.2,),
        prior_holdout_ledger=ledger,
    )
    second_ledger = ctx.store.get_json(
        second.artifacts["holdout_ledger"], HoldoutLedger
    )
    second_split = ctx.store.get_json(
        second.artifacts["benchmark_split"], BenchmarkSplit
    )
    assert len(calls) == 1, "第二轮只能重新算校准集，不能再次暴露留出集"
    assert calls[0] == second_split.calibration_cves
    assert "holdout_evaluation" not in second.artifacts
    assert second_ledger == ledger
    assert second_split.holdout_run_count == 1
    assert "holdout_already_consumed" in {
        item.fallback for item in second.degradations
    }


def test_exposed_holdout_cve_cannot_reenter_calibration(ctx, tmp_path: Path) -> None:
    """换 seed 把旧留出样本塞回调参集，是跨运行数据泄漏。"""
    ctx.cfg.l7.min_positive_samples = 1
    targets, snapshots = _benchmark_input(tmp_path, count=6)
    samples = build_benchmark(ctx, targets, snapshots)
    calibration, split = split_samples(samples, ratio=0.7, seed=0)
    exposed = calibration[0].cve_id
    ledger = HoldoutLedger(run_count=1, evaluated_cves=[exposed])
    assert exposed_calibration_cves(split, ledger) == [exposed]

    calls = 0

    def evaluate(_cfg, _samples):
        nonlocal calls
        calls += 1
        return EvalReport()

    result = run(
        ctx,
        security_targets=targets,
        snapshots=snapshots,
        evaluate_calibration=evaluate,
        prior_holdout_ledger=ledger,
    )
    assert calls == 0
    assert "calibration_search" not in result.artifacts
    assert "holdout_leakage_blocked" in {
        item.fallback for item in result.degradations
    }


def test_consume_holdout_updates_ledger_before_external_evaluation() -> None:
    cfg = Config()
    split = BenchmarkSplit(
        calibration_cves=["CVE-CAL"], holdout_cves=["CVE-HOLD"]
    )
    updated_split, ledger = consume_holdout(split, HoldoutLedger(), cfg)
    assert updated_split.holdout_run_count == 1
    assert ledger.run_count == 1
    assert ledger.evaluated_cves == ["CVE-HOLD"]
    with pytest.raises(AssertionError, match="已运行 1 次"):
        consume_holdout(split, ledger, cfg)


def test_adapter_failures_are_named_degradations(ctx, tmp_path: Path) -> None:
    """外部评测失败不能把整份报告打断，更不能伪造零命中统计。"""
    ctx.cfg.l7.min_positive_samples = 1
    targets, snapshots = _benchmark_input(tmp_path, count=2)

    def fail(*_args):
        raise RuntimeError("adapter unavailable")

    result = run(
        ctx,
        security_targets=targets,
        snapshots=snapshots,
        queries=["q.one"],
        evaluate_calibration=fail,
        suppression_eval_runner=fail,
        keep_grid=(0.7,),
        drop_grid=(0.3,),
    )

    fallbacks = {item.fallback for item in result.degradations}
    assert "calibration_evaluation_failed" in fallbacks
    assert "suppression_evaluation_failed" in fallbacks
    assert "suppression_table_unavailable" not in fallbacks
    assert "calibration_search" not in result.artifacts
    assert "suppression_table" not in result.artifacts


def test_missing_fixed_snapshot_is_fail_closed(ctx, tmp_path: Path) -> None:
    ctx.cfg.l7.min_positive_samples = 1
    targets, snapshots = _benchmark_input(tmp_path, count=1)
    snapshots[0] = snapshots[0].model_copy(update={"fixed_snapshot_path": ""})
    assert build_benchmark(ctx, targets, snapshots) == []
    assert {item.fallback for item in ctx.degradations.items} == {
        "benchmark_snapshot_unavailable",
        "benchmark_insufficient_samples",
    }


def test_conflicting_target_labels_are_fail_closed(ctx, tmp_path: Path) -> None:
    ctx.cfg.l7.min_positive_samples = 1
    targets, snapshots = _benchmark_input(tmp_path, count=1)
    targets.append(targets[0].model_copy(update={"fix_commit": "f" * 40}))
    assert build_benchmark(ctx, targets, snapshots) == []
    assert "冲突" in ctx.degradations.items[0].error


# ---------------------------------------------------------------- 逐 query 实测统计


def test_evaluate_queries_counts_tp_on_positive_and_fp_on_negative(ctx) -> None:
    """★ 抑制表的**唯一生产者**。此前 ``query_stats`` 没有任何写入方，
    建表分支从不执行 —— 表写了等于没写，且全程零报错。
    """
    from ohos_audit.l7_report.benchmark_eval import evaluate_queries

    def sample(cve: str, positive: bool) -> BenchmarkSample:
        return BenchmarkSample(
            cve_id=cve, repo="r", is_positive=positive, snapshot_path="/x"
        )

    samples = [
        sample("CVE-1", True),
        sample("CVE-2", True),
        sample("CVE-1", False),
        sample("CVE-2", False),
    ]
    # "always" 每次都命中：2 tp + 2 fp；"only-positive" 只在正样本上命中
    def runner(_ctx, s, query_id: str) -> bool:
        return query_id == "always" or (query_id == "only-positive" and s.is_positive)

    stats = evaluate_queries(ctx, samples, ["always", "only-positive"], runner)

    assert (stats["always"].tp, stats["always"].fp) == (2, 2)
    assert (stats["only-positive"].tp, stats["only-positive"].fp) == (2, 0)
    # 样本量不足由 RuleStats.compute() 自己标，本模块不替它下结论
    assert stats["only-positive"].insufficient_data is True


def test_evaluate_queries_rejects_duplicate_ids(ctx) -> None:
    from ohos_audit.l7_report.benchmark_eval import evaluate_queries

    with pytest.raises(ValueError, match="重复"):
        evaluate_queries(ctx, [], ["a", "a"], lambda *_: False)


def test_no_runner_records_a_named_degradation_instead_of_silence(ctx) -> None:
    """没有实测统计时必须留痕：空表与"规则都很准"在产物上完全同形。"""
    result = run(ctx, findings=[], queries=["q.x"])

    assert "suppression_table" not in result.artifacts
    assert "suppression_table_unavailable" in {
        d.fallback for d in result.degradations
    }


def test_l7_produces_and_publishes_the_suppression_table(ctx) -> None:
    """★ 生产者接上后，表要落盘**并且**发布具名指针。"""
    result = run(ctx, findings=[], queries=["q.x"], query_stats={"q.x": RuleStats(tp=1, fp=9)})

    ref = result.artifacts["suppression_table"]
    table = ctx.store.get_json(ref, SuppressionTable)
    assert table.disable == ["q.x"]
    assert ctx.store.has("l3_suppression_table/latest.ref"), "写侧没发布 latest.ref"
    assert (
        ctx.store.get_published_json("l3_suppression_table", SuppressionTable) == table
    ), "写侧没发布跨轮副本"


def test_demote_threshold_band_splits_disable_from_seed_only() -> None:
    from ohos_audit.l7_report.search import build_suppression_table as build

    table = build(
        {"d": RuleStats(tp=1, fp=9), "s": RuleStats(tp=3, fp=7), "k": RuleStats(tp=9, fp=1)},
        threshold=0.8,
        generated_at="t",
        demote_threshold=0.2,
    )
    assert table.disable == ["d"]
    assert table.demote_to_seed == ["s"]
    assert list(table.keep) == ["k"]


def test_demote_band_defaults_to_the_old_single_threshold_behaviour() -> None:
    """不传 demote_threshold 时，行为与引入该档位之前逐位一致。"""
    from ohos_audit.l7_report.search import build_suppression_table as build

    table = build(
        {"d": RuleStats(tp=1, fp=9), "k": RuleStats(tp=9, fp=1)},
        threshold=0.5,
        generated_at="t",
    )
    assert table.disable == ["d"]
    assert table.demote_to_seed == []


# ---------------------------------------------------------------- 两份矩阵一致性（#21）


def test_matrix_check_passes_on_l7_rows_built_from_l0(ctx) -> None:
    """正常路径：L7 行由 L0 行构造 ⇒ 必然一致。"""
    base = [
        CoverageRow(cwe="CWE-787", has_rule=True),
        CoverageRow(cwe="CWE-862"),
    ]
    rows = build_coverage(ctx, base_rows=base, queries=[{"cwe": "CWE-999"}])
    assert_matrices_consistent(base, rows)  # 不抛即通过


def test_matrix_check_allows_l7_superset(ctx) -> None:
    """L7 允许新增"本轮观测到的 CWE"，那不是不一致。"""
    base = [CoverageRow(cwe="CWE-787", has_rule=True)]
    rows = build_coverage(ctx, base_rows=base, findings=[{"cwe": "CWE-416"}])
    assert {row.cwe for row in rows} > {"CWE-787"}
    assert_matrices_consistent(base, rows)


def test_matrix_check_catches_rule_conflict() -> None:
    """★ 同一 CWE 的 has_rule 两侧打架 —— 报告会出现两个互相矛盾的覆盖率。"""
    with pytest.raises(AssertionError, match="has_rule 两侧不一致"):
        assert_matrices_consistent(
            [CoverageRow(cwe="CWE-787", has_rule=True)],
            [CoverageRow(cwe="CWE-787", has_rule=False)],
        )


def test_matrix_check_catches_dropped_rows() -> None:
    """L7 丢了 L0 有的一行 —— 同样是静默的事实丢失。"""
    with pytest.raises(AssertionError, match="丢失"):
        assert_matrices_consistent(
            [CoverageRow(cwe="CWE-787", has_rule=True)],
            [CoverageRow(cwe="CWE-416", has_rule=True)],
        )


def test_matrix_mismatch_is_recorded_as_a_named_degradation(ctx, monkeypatch) -> None:
    """不一致不抛：报告继续出，但必须留下具名降级，不得静默。"""
    from ohos_audit.l7_report import main as l7_main

    def boom(_l0, _l7) -> None:
        raise AssertionError("同一 CWE 的 has_rule 两侧不一致：CWE-787: L0=True / L7=False")

    monkeypatch.setattr(l7_main, "assert_matrices_consistent", boom)
    result = run(
        ctx,
        findings=[],
        queries=["q.x"],
        coverage_rows=[CoverageRow(cwe="CWE-787", has_rule=True)],
    )

    mismatch = [
        d for d in result.degradations
        if d.fallback == FALLBACK_COVERAGE_MATRIX_MISMATCH
    ]
    assert len(mismatch) == 1
    assert "has_rule" in mismatch[0].error
    # 报告本身照常产出 —— 降级不等于中断
    assert "report_markdown" in result.artifacts


# ---------------------------------------------------------------- 精度档覆盖与模型缺席（M1）


def _breadth_finding(finding_id: str, repo: str) -> Finding:
    return Finding(
        finding_id=finding_id,
        repo=repo,
        query_id="q",
        cwe="CWE-787",
        tier="breadth",
        source=Loc(file="a.cpp", line=1),
        sink=Loc(file="a.cpp", line=2),
    )


def test_report_shows_precision_tier_coverage_from_findings(ctx) -> None:
    """★ 计划进精度档的仓产出 precision finding 的比例要进执行摘要。

    第一性：真实语料上 finding 全部来自广度档（精度档零命中），而报告此前
    只报**产出量**（多少条 finding / 覆盖多少仓），"精度档全灭"看不出来。
    本指标从 finding 的 ``tier`` 反查同一件事：分母是计划进精度档的仓。
    """
    plans = [
        TargetPlan(repo="communication_ipc", priority_score=9.0, precision_tier=True),
        TargetPlan(
            repo="communication_dsoftbus", priority_score=8.0, precision_tier=True
        ),
    ]
    findings = [
        _report_finding(),  # 默认 tier=precision，repo=communication_ipc
        _breadth_finding("F-BREADTH", "communication_dsoftbus"),
    ]
    markdown = generate_report(ctx, findings=findings, target_plans=plans)
    assert "精度档覆盖（findings 口径）：50%" in markdown
    assert "1/2 个仓" in markdown
    # 档位分布也要一眼看出只有一半来自精度档
    assert "分析档位分布" in markdown
    assert "breadth=1" in markdown and "precision=1" in markdown


def test_report_precision_coverage_is_zero_when_all_breadth(ctx) -> None:
    """★ 精度档全军覆没时要显式写 0% 未达标，而不是不出现这个数。"""
    plans = [TargetPlan(repo="r", priority_score=1.0, precision_tier=True)]
    markdown = generate_report(
        ctx, findings=[_breadth_finding("F1", "r")], target_plans=plans
    )
    assert "精度档覆盖（findings 口径）：0%" in markdown
    assert "未达标" in markdown


def test_report_precision_coverage_says_missing_data_not_100(ctx) -> None:
    """★ 没有靶标表也没有 §L1 判据 1 时不编数 —— 写"本次没有这个数"。"""
    markdown = generate_report(ctx, findings=[_report_finding()])
    assert "精度档覆盖（findings 口径）：本次没有这个数" in markdown


def test_report_precision_coverage_falls_back_to_l1_criterion(ctx) -> None:
    """靶标表缺失时退回 §L1 判据 1 的 ``requested`` 当分母（同源字段）。"""
    markdown = generate_report(
        ctx,
        findings=[_report_finding()],
        precision_coverage=PrecisionCoverage(
            requested=["communication_ipc"],
            achieved=[],
            rate=0.0,
            target=0.8,
            meets_target=False,
            note="x",
        ),
    )
    assert "精度档覆盖（findings 口径）：100%" in markdown


def test_report_prints_the_llm_absence_reason(ctx) -> None:
    """★ 模型缺席的**原因**要进执行摘要，而不是只有一个 fallback 计数。

    第一性：四种修法不同的故障（没配 key / 没装 langchain / 模型名错 /
    配额耗尽）在降级账本里 fallback 名相同、只有 ``error`` 不同；执行摘要
    不印 ``error``，"LLM 未接入"就还是一个笼统的计数。
    """
    markdown = generate_report(
        ctx,
        findings=[_report_finding()],
        degradations=[
            {
                "layer": "L3",
                "stage": "judge",
                "repo": None,
                "error": "L3 未接入 LLM（no_credentials: anthropic 未配置凭据）",
                "fallback": FALLBACK_LLM_UNAVAILABLE,
                "impact": "全层判成 uncertain",
            }
        ],
    )
    assert "LLM 未接入" in markdown
    assert "no_credentials" in markdown


def test_report_precision_coverage_when_no_repo_planned_for_precision(ctx) -> None:
    """★「有靶标表、但一张都没计划进精度档」是 0% 的事实，不是"没有这个数"。

    第一性：这两种情形的处置相反 —— 前者是"本轮没打算跑精度档"（可复现、
    要写出来），后者是"分母算不出来"（缺数据）。混成同一句"本次没有这个数"
    会把前者读成数据缺口，掩盖"精度档压根没被安排"这件事。
    """
    plans = [TargetPlan(repo="r", priority_score=1.0, precision_tier=False)]
    markdown = generate_report(
        ctx, findings=[_report_finding()], target_plans=plans
    )
    assert "精度档覆盖（findings 口径）：本次没有这个数" not in markdown
    assert "精度档覆盖（findings 口径）：0%" in markdown
    assert "未达标" in markdown
    assert "L0 未推荐任何精度档仓库" in markdown
