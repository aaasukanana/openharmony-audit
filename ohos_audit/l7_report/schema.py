"""L7 层内部模型。"""

from __future__ import annotations

from pydantic import Field

from ohos_audit.core import (
    Base,
    CoverageGap,
    CoverageRow,
    DualVersionRate,
    PrecisionCoverage,
)


class BenchmarkSample(Base):
    """一条基准样本。

    第一性：正样本 = ``fix^``，负样本 = ``fix``。
    同一份代码的两个版本，<b>分布完全匹配</b>，零额外标注成本——
    这是构造负样本的最优解。
    """

    cve_id: str
    repo: str
    cwe: str = ""
    commit: str = ""
    snapshot_path: str = ""
    is_positive: bool = True
    expected_file: str = ""
    expected_line: int | None = None
    fix_commit: str = ""


class BenchmarkSet(Base):
    """Auditable collection of distribution-matched benchmark pairs."""

    items: list[BenchmarkSample] = Field(default_factory=list)


class EvalReport(Base):
    """评测结果。"""

    samples_positive: int = 0
    samples_negative: int = 0
    true_positives: int = 0
    false_positives: int = 0
    false_negatives: int = 0
    true_negatives: int = 0
    recall: float = 0.0
    precision: float = 0.0
    fp_rate: float = 0.0
    weighted_score: float = 0.0
    keep_threshold: float = 0.0
    drop_threshold: float = 0.0
    config_hash: str = ""
    split: str = "calibration"  # "calibration" | "holdout"
    notes: list[str] = Field(default_factory=list)


class CalibrationSearchResult(Base):
    """Auditable output of the L3 threshold grid search."""

    best_config_hash: str = ""
    best_keep_threshold: float = 0.0
    best_drop_threshold: float = 0.0
    best: EvalReport = Field(default_factory=EvalReport)
    trials: list[EvalReport] = Field(default_factory=list)


class CoverageMatrix(Base):
    """L7 汇入查询、基准与实际命中后的完整 CWE 覆盖矩阵。"""

    rows: list[CoverageRow] = Field(default_factory=list)


class CoverageGaps(Base):
    """按优先级排序、供 L0 后续补齐的有限工作项。"""

    items: list[CoverageGap] = Field(default_factory=list)


class CoverageSelfCheck(Base):
    """Machine-readable honesty section shipped beside the final report."""

    degradations_total: int = 0
    #: 总数的两栏拆分，由编排层注入（接线降级没有归属层，只有它知道）。
    #: 独立运行 L7 时保持 0 —— 那时没有接线，总数本身就是层业务降级。
    degradations_wiring: int = 0
    degradations_layers: int = 0
    degradations_by_layer: dict[str, int] = Field(default_factory=dict)
    degradations_by_fallback: dict[str, int] = Field(default_factory=dict)
    degraded_repos: list[str] = Field(default_factory=list)
    uncovered_cwes: list[str] = Field(default_factory=list)
    uncertain_findings: list[str] = Field(default_factory=list)
    unverified_pocs: list[str] = Field(default_factory=list)
    unverified_patches: list[str] = Field(default_factory=list)
    design_decisions: list[str] = Field(default_factory=list)
    #: §L1 的两条判据实测值。放在自检章节而不是性能章节：它们回答的是
    #: "我们有没有做到"，与"快不快"无关；而且读者应当能在同一节里看到
    #: 判据的达线结论与降级明细，两相对照。
    #: ``None`` = 本次没有这个数（例如一次没有通道 B 的运行），
    #: 与"这个数是 100%"是两件完全不同的事，所以用 None 而不是默认 1.0。
    precision_coverage: PrecisionCoverage | None = None
    dual_version_rate: DualVersionRate | None = None


class PerformanceStats(Base):
    """Aggregated resource use for one layer or one stage."""

    invocations: int = 0
    wall_time_s: float = 0.0
    cpu_time_s: float = 0.0
    peak_rss_mb: float = 0.0
    llm_tokens: int = 0
    llm_cost_usd: float = 0.0


class PerformanceBottleneck(PerformanceStats):
    """A stage ranked by its accumulated wall-clock time."""

    layer: str
    stage: str


class LLMUsage(Base):
    """LLM use observed in the metrics stream."""

    tokens: int = 0
    cost_usd: float = 0.0


class PerformanceSummary(Base):
    """Auditable performance deliverable derived from ``metrics.jsonl``.

    ``total_wall_s`` is the sum of recorded spans, not pipeline elapsed time.
    Instrumented spans may be nested, so the distinction is carried in the
    artifact instead of being hidden in report prose.
    """

    records: int = 0
    by_layer: dict[str, PerformanceStats] = Field(default_factory=dict)
    total_wall_s: float = 0.0
    total_cpu_s: float = 0.0
    peak_rss_mb: float = 0.0
    memory_measurements_available: bool = False
    bottlenecks: list[PerformanceBottleneck] = Field(default_factory=list)
    llm: LLMUsage = Field(default_factory=LLMUsage)
    wall_time_semantics: str = "sum_of_recorded_spans_may_overlap"
