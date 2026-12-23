"""CWE 覆盖矩阵与缺口清单。

L0 负责定义权威全集和规则层优先级；L7 只做最终汇总，把查询目录、
基准样本和本次扫描结果补进同一张矩阵。L7 保留一份最小 Top 25
降级清单，但不会凭空声称一份它没有证据的规则覆盖率。
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from ohos_audit.core import Config, CoverageGap, CoverageRow, StepContext, instrument

#: MITRE CWE Top 25（2025）的编号。正常主流水线以 L0 产出的完整矩阵为准；
#: 这份最小保底清单只用于 L7 单独运行或 L0 产物缺失时，确保至少不会漏报
#: 权威 Top 25 的规则缺口。
CWE_TOP_25_2025: tuple[int, ...] = (
    79,
    89,
    352,
    862,
    787,
    22,
    416,
    125,
    78,
    94,
    120,
    434,
    476,
    121,
    502,
    122,
    863,
    20,
    284,
    200,
    306,
    918,
    77,
    639,
    770,
)


@instrument("L7", "build_coverage")
def build_coverage(
    ctx: StepContext,  # noqa: ARG001 - @instrument 从第一个位置参数取得上下文
    *,
    base_rows: Iterable[CoverageRow | dict[str, Any]] | None = None,
    patterns: list | None = None,
    sources: list | None = None,
    sinks: list | None = None,
    queries: Iterable[Any] = (),
    benchmark: Iterable[Any] = (),
    findings: Iterable[Any] = (),
) -> list[CoverageRow]:
    """构造 L7 最终覆盖矩阵。

    ``base_rows`` 通常来自本轮 L0 的 ``coverage_matrix`` 产物，因此保留
    当时真实加载的规则覆盖和 ``gap_priority``。单独运行 L7 时也可传入
    规则对象；若两者都没有，仍生成完整矩阵，但如实把 ``has_rule``
    标为 ``False``。

    ``bench_hits`` 和 ``real_hits`` 是本轮事实，会覆盖基础矩阵中的旧计数；
    ``has_query`` 则与基础值取并集，以兼容外部调用方预先补充的查询元数据。
    """
    query_items = list(queries)
    benchmark_items = list(benchmark)
    finding_items = list(findings)
    query_cwes = _cwes_of(query_items)
    bench_counts = _counts_of(benchmark_items, positive_only=True)
    real_counts = _counts_of(finding_items)

    if base_rows is None:
        rule_cwes = (
            _cwes_of(patterns or [])
            | _cwes_of(sources or [])
            | _cwes_of(sinks or [])
        )
        universe = (
            {f"CWE-{number}" for number in CWE_TOP_25_2025}
            | rule_cwes
            | query_cwes
            | set(bench_counts)
            | set(real_counts)
        )
        rows = [
            CoverageRow(
                cwe=cwe,
                has_rule=cwe in rule_cwes,
                # 保底优先级只表达 Top 25 这一条可独立验证的事实；正常运行
                # 会保留 L0 矩阵中已经综合公告、攻击面的完整优先级。
                gap_priority=(
                    0.0
                    if cwe in rule_cwes
                    else 3.0
                    if _number(cwe)[0] in CWE_TOP_25_2025
                    else 0.0
                ),
            )
            for cwe in universe
        ]
    else:
        rows = [
            item if isinstance(item, CoverageRow) else CoverageRow.model_validate(item)
            for item in base_rows
        ]
        known = {row.cwe for row in rows}
        observed = query_cwes | set(bench_counts) | set(real_counts)
        rows.extend(CoverageRow(cwe=cwe) for cwe in observed - known)
    rows = [
        row.model_copy(
            update={
                "has_query": row.has_query or row.cwe in query_cwes,
                "bench_hits": bench_counts.get(row.cwe, 0),
                "real_hits": real_counts.get(row.cwe, 0),
            }
        )
        for row in rows
    ]

    # 上游产物顺序不应影响内容寻址；同时拒绝重复 CWE，避免报告分母虚高。
    by_cwe: dict[str, CoverageRow] = {}
    for row in rows:
        if row.cwe in by_cwe:
            raise ValueError(f"覆盖矩阵包含重复 CWE: {row.cwe}")
        by_cwe[row.cwe] = row
    return [by_cwe[cwe] for cwe in sorted(by_cwe, key=_number)]


def assert_matrices_consistent(
    l0_rows: Iterable[CoverageRow | dict[str, Any]],
    l7_rows: Iterable[CoverageRow | dict[str, Any]],
) -> None:
    """断言 L0 与 L7 两份覆盖矩阵不互相矛盾 —— 两条不变式，每条都可能失败。

    第一性：L7 的行是<b>从 L0 行构造</b>出来的（``has_rule`` 照抄，
    ``has_query``/``bench_hits``/``real_hits`` 补写），所以二者本该逐格相等。
    但这是一条没人测的隐式契约：L0 与 L7 各自定义了一个 ``CoverageMatrix``
    类，未来任何一侧"顺手重新推导"一遍 ``has_rule``，就会得到两份都自洽、
    却互相打架的覆盖率——不抛异常，报告照发，只有把两份产物摊在一起才看得见。

    两条不变式：
      ① 同一 CWE 的 ``has_rule`` 两侧必须一致（规则覆盖只能有一个真相）；
      ② L7 行集 ⊇ L0 行集（L7 只允许新增"本轮观测到的新 CWE"，不允许丢行）。

    只查这两个方向：L7 比 L0 多出行是合法的（查询目录/基准/真实命中都可能
    引入 L0 当时没有的 CWE），所以不做集合相等。
    """
    l0 = _rule_by_cwe(l0_rows)
    l7 = _rule_by_cwe(l7_rows)

    problems: list[str] = []
    missing = sorted(set(l0) - set(l7), key=_number)
    if missing:
        problems.append(
            f"L7 覆盖矩阵丢失了 L0 已有的 CWE：{missing}"
            "（L7 只能新增 CWE，不能删行）"
        )
    conflict = sorted(
        (cwe for cwe in set(l0) & set(l7) if l0[cwe] != l7[cwe]), key=_number
    )
    if conflict:
        detail = "、".join(
            f"{cwe}: L0={l0[cwe]} / L7={l7[cwe]}" for cwe in conflict
        )
        problems.append(f"同一 CWE 的 has_rule 两侧不一致：{detail}")
    if problems:
        raise AssertionError("；".join(problems))


def _rule_by_cwe(
    rows: Iterable[CoverageRow | dict[str, Any]],
) -> dict[str, bool]:
    return {
        row.cwe: row.has_rule
        for row in (
            item if isinstance(item, CoverageRow) else CoverageRow.model_validate(item)
            for item in rows
        )
    }


def to_gaps(
    rows: list[CoverageRow],
    head: int = 10,
    *,
    cfg: Config | None = None,
) -> list[CoverageGap]:
    """把完整矩阵转成排序后的 L7 → L0 数据回边工作项。"""
    del cfg  # 预留给后续可配置阈值；当前严格沿用产物里的 gap_priority。
    candidates = sorted(
        (row for row in rows if not row.has_rule),
        key=lambda row: (-row.gap_priority, row.cwe),
    )
    gaps: list[CoverageGap] = []
    for row in candidates[: max(0, head)]:
        number = _number(row.cwe)[0]
        high_value = number in CWE_TOP_25_2025 or row.gap_priority > 0
        source = "L0-a" if high_value else "L0-b"
        reason = (
            "属于 CWE Top 25 (2025)"
            if number in CWE_TOP_25_2025
            else f"上游计算的缺口优先级为 {row.gap_priority:g}"
        )
        gaps.append(
            CoverageGap(
                cwe=row.cwe,
                has_rule=False,
                has_query=row.has_query,
                gap_priority=row.gap_priority,
                suggested_source=source,
                rationale=(
                    f"{reason}；当前无规则覆盖；"
                    + ("建议手工补。" if source == "L0-a" else "建议用 L0-b 批量推断。")
                ),
            )
        )
    return gaps


def _value(item: Any, field: str, default: Any = "") -> Any:
    if isinstance(item, dict):
        return item.get(field, default)
    return getattr(item, field, default)


def _cwes_of(items: Iterable[Any]) -> set[str]:
    cwes: set[str] = set()
    for item in items:
        single = _value(item, "cwe")
        if single:
            cwes.add(str(single))
        cwes.update(str(cwe) for cwe in (_value(item, "cwe_relevance", []) or []))
    return cwes


def _counts_of(
    items: Iterable[Any], *, positive_only: bool = False
) -> dict[str, int]:
    counts: dict[str, int] = {}
    for item in items:
        if positive_only and not bool(_value(item, "is_positive", True)):
            continue
        cwe = str(_value(item, "cwe"))
        if cwe:
            counts[cwe] = counts.get(cwe, 0) + 1
    return counts


def _number(cwe: str) -> tuple[int, str]:
    try:
        return int(cwe.split("-", 1)[1]), cwe
    except (IndexError, ValueError):
        return 2**31 - 1, cwe
