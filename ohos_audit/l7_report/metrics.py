"""性能计量汇总 —— 交付件 5 的数据源。

第一性：埋点在各层执行时就已写入 JSONL，这里只做汇总。
不要在报告阶段重新采集——那时进程状态已经变了。
"""

from __future__ import annotations

import time
from collections.abc import Iterable
from typing import Any

from ohos_audit.core import StepContext, StepMetrics

from .schema import (
    LLMUsage,
    PerformanceBottleneck,
    PerformanceStats,
    PerformanceSummary,
)


def aggregate(ctx: StepContext, *, bottleneck_count: int = 5) -> PerformanceSummary:
    """把 JSONL 汇总成交付件 5 的结构。

    ``total_wall_s`` 是埋点区间之和，不冒充流水线端到端耗时：装饰器可能
    嵌套，区间也可能并发。这个口径会随产物一起落盘，报告生成器不得省略。
    """
    rows = ctx.recorder.read_all()
    by_layer = _group(rows, key_fields=("layer",))
    by_stage = _group(rows, key_fields=("layer", "stage"))

    layer_stats = {key[0]: _stats(items) for key, items in sorted(by_layer.items())}
    stages = [
        PerformanceBottleneck(
            layer=key[0],
            stage=key[1],
            **_stats(items).model_dump(),
        )
        for key, items in by_stage.items()
    ]
    stages.sort(key=lambda item: (-item.wall_time_s, item.layer, item.stage))

    total = _stats(rows)
    return PerformanceSummary(
        records=len(rows),
        by_layer=layer_stats,
        total_wall_s=total.wall_time_s,
        total_cpu_s=total.cpu_time_s,
        peak_rss_mb=total.peak_rss_mb,
        memory_measurements_available=any(
            _number(row.get("peak_rss_mb")) > 0 for row in rows
        ),
        bottlenecks=stages[: max(0, bottleneck_count)],
        llm=LLMUsage(tokens=total.llm_tokens, cost_usd=total.llm_cost_usd),
    )


def record_l1_baseline(ctx: StepContext, *, iterations: int = 10_000) -> None:
    """记录无埋点基线，用于验证埋点本身的开销可忽略。

    第一性：埋点如果显著影响被测系统性能，数据本身就失真了。
    """
    if iterations < 0:
        raise ValueError("iterations 不能为负")
    wall0 = time.perf_counter()
    cpu0 = time.process_time()
    checksum = 0
    for value in range(iterations):
        checksum ^= value
    ctx.recorder.write(
        StepMetrics(
            wall_time_s=round(time.perf_counter() - wall0, 6),
            cpu_time_s=round(time.process_time() - cpu0, 6),
            peak_rss_mb=0.0,
            extra={"iterations": float(iterations), "checksum": float(checksum)},
        ),
        layer="L1",
        stage="instrumentation_baseline",
        fn="record_l1_baseline",
        baseline="uninstrumented_loop",
    )


def _group(
    rows: Iterable[dict[str, Any]], *, key_fields: tuple[str, ...]
) -> dict[tuple[str, ...], list[dict[str, Any]]]:
    grouped: dict[tuple[str, ...], list[dict[str, Any]]] = {}
    for row in rows:
        key = tuple(str(row.get(field) or "UNKNOWN") for field in key_fields)
        grouped.setdefault(key, []).append(row)
    return grouped


def _stats(rows: Iterable[dict[str, Any]]) -> PerformanceStats:
    items = list(rows)
    return PerformanceStats(
        invocations=len(items),
        wall_time_s=_rounded_sum(items, "wall_time_s", 4),
        cpu_time_s=_rounded_sum(items, "cpu_time_s", 4),
        peak_rss_mb=round(
            max((_number(item.get("peak_rss_mb")) for item in items), default=0.0),
            2,
        ),
        llm_tokens=int(sum(_number(item.get("llm_tokens")) for item in items)),
        llm_cost_usd=_rounded_sum(items, "llm_cost_usd", 6),
    )


def _rounded_sum(rows: Iterable[dict[str, Any]], field: str, digits: int) -> float:
    return round(sum(_number(item.get(field)) for item in rows), digits)


def _number(value: Any) -> float:
    if isinstance(value, (int, float)):
        return float(value)
    return 0.0
