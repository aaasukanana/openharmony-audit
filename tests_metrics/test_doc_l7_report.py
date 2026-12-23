"""L7 报告 / 基准 / 计量 —— 按 ARCHITECTURE_DETAILED.md 的指标断言。

对应文档：
  · §五 L7「(1) 回归基准 —— 赛前调参的唯一依据」（正负样本、划分纪律）
  · §五 L7「(2) 性能计量」
  · §五 L7「(3) 报告生成」（六要素 + SARIF）
  · §五 L7「(4) 覆盖度自检」
  · §五 L7「(5) CWE 覆盖矩阵」
  · §2.3 硬性纪律（未验证 PoC 的显式标记）
"""

from __future__ import annotations

import json

import pytest

from ohos_audit.core import (
    BenchmarkSplit,
    Channel,
    Config,
    CoverageRow,
    Evidence,
    Finding,
    Grounding,
    Loc,
    PoCResult,
    PoCStatus,
    RuleStats,
    SecurityTarget,
    Severity,
    SnapshotRecord,
)
from ohos_audit.l7_report.coverage import CWE_TOP_25_2025, build_coverage, to_gaps
from ohos_audit.l7_report.report import generate_report, generate_sarif
from ohos_audit.l7_report.schema import BenchmarkSample
from ohos_audit.l7_report.scoring import compute_metrics, weighted_score
from ohos_audit.l7_report.selfcheck import build as build_selfcheck
from ohos_audit.l7_report.selfcheck import render as render_selfcheck
from ohos_audit.l7_report.search import build_suppression_table, grid, search
from ohos_audit.l7_report.split import (
    assert_holdout_not_exhausted,
    assert_no_leakage,
    split_samples,
)


def _finding(fid: str = "f-1", cwe: str = "CWE-862") -> Finding:
    return Finding(
        finding_id=fid,
        repo="communication_dsoftbus",
        query_id="cpp/ohos/ipc-missing-permission-check",
        cwe=cwe,
        source=Loc(file="softbus/s.cpp", line=10, func="OnRemoteRequest"),
        sink=Loc(file="softbus/s.cpp", line=20, func="WriteBuffer"),
        severity=Severity.HIGH,
    )


def _verified_poc(fid: str = "f-1") -> PoCResult:
    return PoCResult(
        finding_id=fid,
        channel=Channel.B_DIFFERENTIAL,
        status=PoCStatus.VERIFIED,
        stable_runs=5,
        poc_dir="poc/f-1",
        impact_proof="uid 1000 -> uid 0",
    )


# ------------------------------------------------------------ 基准集（§7(1)）


def _target(cve: str, repo: str, cwe: str, fix: str) -> SecurityTarget:
    return SecurityTarget(
        cve_id=cve, repo=repo, cwe=cwe, fix_commit=fix, description="d"
    )


def _snapshot(cve: str, repo: str, fix: str, tmp) -> SnapshotRecord:
    vuln = tmp / f"{cve}-vuln"
    fixed = tmp / f"{cve}-fixed"
    vuln.mkdir(parents=True, exist_ok=True)
    fixed.mkdir(parents=True, exist_ok=True)
    return SnapshotRecord(
        cve_id=cve,
        repo=repo,
        source_repo=str(tmp),
        fix_commit=fix,
        vulnerable_commit="a" * 40,
        snapshot_path=str(vuln),
        fixed_snapshot_path=str(fixed),
        status="created",
    )


SHA = "b" * 40


def test_doc_l7_benchmark_pairs_fix_parent_with_fix(ctx, tmp_path) -> None:
    """★ 文档 §L7(1)：正样本 = ``fix^``，负样本 = ``fix``，且必须成对出现。"""
    from ohos_audit.l7_report.benchmark import build_benchmark

    target = _target("CVE-2023-0035", "communication_dsoftbus", "CWE-287", SHA)
    samples = build_benchmark(ctx, [target], [_snapshot("CVE-2023-0035", "communication_dsoftbus", SHA, tmp_path)])

    assert len(samples) == 2
    positives = [s for s in samples if s.is_positive]
    negatives = [s for s in samples if not s.is_positive]
    assert len(positives) == 1 and len(negatives) == 1
    assert positives[0].commit == "a" * 40, "正样本必须锚在 fix^ 的提交上"
    assert negatives[0].commit == SHA, "负样本必须锚在 fix 的提交上"


def test_doc_l7_benchmark_rejects_missing_snapshot(ctx) -> None:
    """文档 §L7(1)：快照缺失时不得凭空造样本，必须记降级。"""
    from ohos_audit.l7_report.benchmark import build_benchmark

    target = _target("CVE-2023-0035", "communication_dsoftbus", "CWE-287", SHA)
    samples = build_benchmark(ctx, [target], [])
    assert samples == []
    assert ctx.degradations.items, "缺快照必须留痕，不能静默丢样本"


def test_doc_l7_split_keeps_cve_indivisible() -> None:
    """★ 文档 §L7(1) 划分纪律：同一 CVE 的 fix^/fix **不能**分到两侧（隐蔽泄漏）。"""
    samples: list[BenchmarkSample] = []
    for index in range(4):
        for positive in (True, False):
            samples.append(
                BenchmarkSample(
                    cve_id=f"CVE-2023-{index:04d}",
                    repo="r",
                    cwe=f"CWE-{100 + index}",
                    commit=f"{index}{positive}",
                    is_positive=positive,
                )
            )
    _, split = split_samples(samples, ratio=0.5, seed=0)
    assert_no_leakage(split)
    assert not set(split.calibration_cves) & set(split.holdout_cves)
    # 两侧都非空才有意义
    assert split.calibration_samples and split.holdout_samples


def test_doc_l7_split_rejects_unpaired_cve() -> None:
    """文档 §L7(1)：基准集是正负成对的，落单的 CVE 说明样本构造有问题。"""
    with pytest.raises(ValueError):
        split_samples(
            [
                BenchmarkSample(
                    cve_id="CVE-2023-0001", repo="r", cwe="CWE-1", is_positive=True
                )
            ]
        )


def test_doc_l7_holdout_can_only_be_used_once(cfg) -> None:
    """§L7 重点实现项 3 / 风险表：留出集跑第二次就不再是留出集了。"""
    split = BenchmarkSplit(
        calibration_cves=["CVE-1"],
        holdout_cves=["CVE-2"],
        holdout_run_count=cfg.l7.holdout_max_runs + 1,
    )
    with pytest.raises(AssertionError):
        assert_holdout_not_exhausted(split, cfg)


def test_doc_l7_min_positive_samples_is_30(cfg) -> None:
    """文档 §L7 充分性：「正样本 ≥ 30 例且覆盖主要 CWE 类别」。"""
    assert cfg.l7.min_positive_samples >= 30


# ------------------------------------------------------------ 阈值搜索（§7(1)）


def test_doc_l7_grid_excludes_drop_ge_keep() -> None:
    """★ 文档 §L3(4)：keep/drop 之间是 uncertain 区间；drop >= keep 会让它为空。"""
    combos = grid((0.5, 0.7), (0.3, 0.8))
    assert all(drop < keep for keep, drop in combos)


def test_doc_l7_search_returns_best_and_all_trials(cfg) -> None:
    """文档 §L7 重点实现项 3：阈值搜索是可重复执行的脚本，要留全部 trial。"""
    from ohos_audit.l7_report.schema import EvalReport

    def evaluate(c: Config, calibration: list) -> EvalReport:
        return EvalReport(recall=1.0 - abs(c.l3.drop_threshold - 0.3), fp_rate=0.1)

    best_cfg, best, trials = search(
        evaluate, cfg, ["s"], keep_grid=(0.6, 0.8), drop_grid=(0.2, 0.3)
    )
    assert len(trials) > 1
    assert best_cfg.l3.keep_threshold in (0.6, 0.8)
    assert best.weighted_score is not None


def test_doc_l7_weighted_score_models_false_positive_penalty(cfg) -> None:
    """★ 文档 §L7 重点实现项 4：赛题里误报是负向扣分，F1 不是最优目标。"""
    assert weighted_score(0.9, 0.0, cfg) > weighted_score(0.9, 0.3, cfg)


def test_doc_l7_compute_metrics_uses_negative_denominator(cfg) -> None:
    """文档 §L7(1) 流程：误报率的分母是负样本数，不是正样本数。"""
    report = compute_metrics(tp=8, fp=2, fn=2, tn=18, cfg=cfg)
    assert report.fp_rate == pytest.approx(2 / 20)


# ------------------------------------------------- 抑制表（§L3(0) 第一级）


def test_doc_l7_suppression_disables_low_precision_rules() -> None:
    """文档 §L3(0)：实测精度低于阈值 → disable（确定性、零 token）。"""
    table = build_suppression_table(
        {"cpp/noisy": RuleStats(tp=1, fp=19), "cpp/clean": RuleStats(tp=20, fp=0)},
        threshold=0.5,
        generated_at="2026-10-05T00:00:00Z",
    )
    assert "cpp/noisy" in table.disable
    assert "cpp/clean" in table.keep


def test_doc_l7_suppression_keeps_insufficient_data() -> None:
    """★ 文档 §L3 重点实现项 1：命中 < 10 的规则不给结论，保守保留。"""
    table = build_suppression_table(
        {"cpp/tiny": RuleStats(tp=0, fp=3)}, threshold=0.9,
        generated_at="2026-10-05T00:00:00Z",
    )
    assert "cpp/tiny" not in table.disable
    assert table.keep["cpp/tiny"].insufficient_data is True


# ------------------------------------------------------ 覆盖矩阵（§L0(5)/§L7(5)）


def test_doc_l7_coverage_matrix_covers_top25(ctx) -> None:
    """文档 §L0(5)：CWE 全集的骨架是 MITRE Top 25（2025），逐条要在矩阵里。"""
    rows = build_coverage(ctx, patterns=[], sources=[], sinks=[], queries=[], benchmark=[], findings=[])
    covered = {row.cwe for row in rows}
    missing = [f"CWE-{n}" for n in CWE_TOP_25_2025 if f"CWE-{n}" not in covered]
    assert not missing, f"覆盖矩阵缺 Top 25 条目：{missing}"
    assert len(CWE_TOP_25_2025) == 25


def test_doc_l7_gap_priority_ranks_uncovered_cwes(ctx) -> None:
    """★ 文档 §L0(5)/§L7(5)：缺口按 gap_priority 排序，只处理头部若干条。"""
    rows = [
        CoverageRow(cwe="CWE-999", gap_priority=9.0),
        CoverageRow(cwe="CWE-362", gap_priority=7.0),  # 在 Top 25 内
        CoverageRow(cwe="CWE-888", gap_priority=1.0),
    ]
    gaps = to_gaps(rows, head=2, cfg=ctx.cfg)
    assert [g.cwe for g in gaps] == ["CWE-999", "CWE-362"]
    assert all(g.has_rule is False for g in gaps)
    assert all(g.suggested_source in {"L0-a", "L0-b"} for g in gaps)


def test_doc_l7_gap_head_is_bounded(ctx) -> None:
    """文档 §L0(5) 边界：「只处理头部若干条」，不是把全集都变成工作项。"""
    rows = [CoverageRow(cwe=f"CWE-{900 + i}", gap_priority=float(i)) for i in range(50)]
    assert len(to_gaps(rows, head=10, cfg=ctx.cfg)) == 10


# ------------------------------------------------------------ 报告（§7(3)/§2.3）


def test_doc_l7_report_has_six_required_sections(ctx) -> None:
    """★ 文档 §L7(3)：报告结构四块（执行摘要 / 漏洞明细 / 工具性能 / 覆盖率）。"""
    text = generate_report(ctx, findings=[_finding()], poc_results=[_verified_poc()])
    for heading in ("执行摘要", "漏洞明细", "工具性能", "CWE 覆盖矩阵"):
        assert heading in text, f"报告缺少章节：{heading}"


def test_doc_l7_report_renders_sarif_210(ctx) -> None:
    """文档 §L7(3)：同时输出 SARIF 作为机器可读版本；§L7 参照物指明是 2.1.0。"""
    sarif = generate_sarif(ctx, findings=[_finding()], poc_results=[_verified_poc()])
    assert sarif["version"] == "2.1.0"
    assert "sarif-2.1.0" in sarif["$schema"]
    assert sarif["runs"][0]["tool"]["driver"]["name"]


def test_doc_l7_report_marks_unverified_poc_explicitly(ctx) -> None:
    """★ §2.3 硬性纪律：PoC 必须携带「已验证 / 未验证」的显式标记。"""
    unverified = PoCResult(
        finding_id="f-1", channel=Channel.A_FUZZING, status=PoCStatus.UNVERIFIED
    )
    text = generate_report(ctx, findings=[_finding()], poc_results=[unverified])
    assert "unverified" in text, "未验证 PoC 在报告里没有显式状态标记"
    assert "已验证 PoC：0 条" in text, "未验证的 PoC 不能计入已验证计数"


def test_doc_l7_report_refuses_cve_without_evidence(ctx) -> None:
    """★ 文档 §L5 风险表 / §L7(3)：无证据链的 CVE 编号一律不出现在报告里。"""
    bashful = Grounding(
        finding_id="f-1",
        cve_id="CVE-2023-0035",
        evidence=Evidence(commit_hash="", matched_feature=""),
    )
    text = generate_report(ctx, findings=[_finding()], groundings=[bashful])
    assert "未获得可核验的 CVE 证据" in text


# ---------------------------------------------------- 覆盖自检（§L7(4)）


def test_doc_l7_selfcheck_discloses_kernel_poc_waiver(ctx) -> None:
    """★ 文档 §L4(7)：内核态 PoC 显式放弃，且必须在覆盖率自检章节说明。"""
    selfcheck = build_selfcheck([], ctx.cfg, {"coverage_rows": []})
    rendered = render_selfcheck([], ctx.cfg, {"coverage_rows": []})
    blob = json.dumps(selfcheck.model_dump(mode="json")) + rendered
    assert "内核" in blob, "覆盖率自检没有披露内核态不提供 PoC 这一主动放弃项"
    assert selfcheck.design_decisions


def test_doc_l7_selfcheck_counts_degradations(ctx) -> None:
    """文档 §L7(4)：报告里必须说明哪些仓库/环节被降级。"""
    ctx.degradations.record(
        repo="communication_ipc",
        error="构建失败",
        fallback="build_mode_none",
        impact="精度下降，可能漏报",
    )
    selfcheck = build_selfcheck(list(ctx.degradations.items), ctx.cfg, {})
    assert selfcheck.degradations_total >= 1
