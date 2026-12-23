"""逐 query 的实测精度统计 —— 抑制表的<b>唯一生产者</b>。

第一性：``SuppressionTable`` 的整个可信度来自"精度是测出来的，不是抄的"。
但此前这条链是断的：L7 读 ``payload["query_stats"]``，而**没有任何地方写它**，
于是建表分支从不执行，``artifacts["suppression_table"]`` 从不产生，
L3 的 ``load_table`` 永远取到空表——抑制表这条回边在真实运行里三头全断，
且全程零报错。

本模块把"测"这一步显式化：给一组基准样本和一组 query，逐条问
"这个 query 在这条样本上是否命中"。命中记 tp/fp，其余不记。
样本量不足由 ``RuleStats.compute()`` 标 ``insufficient_data``，本模块不替它下结论。

## 为什么 Runner 是注入的

真正的 runner 要对每条样本的 fix^/fix 快照各建一次 CodeQL 库再跑一遍 query
——这正是 L2 的活。但 L7 **不能 import L2**（层间只经 ``core`` 耦合，见架构守卫），
所以 runner 由编排层注入（与 L4 的 ``Services``、L6 的 ``deps`` 同一模式）。
没有 runner 时 L7 记具名降级 ``suppression_table_unavailable``，
绝不产出一张"看起来测过了"的空表。
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import Any

from ohos_audit.core import RuleStats, StepContext

from .schema import BenchmarkSample

#: ``(ctx, sample, query_id) -> 该 query 在这条样本上是否命中``。
#:
#: 只问"是否命中"，不问命中几条：抑制表管的是规则级开关，一条规则在同一样本上
#: 报 1 次还是 10 次不改变它的精度档归属，而逐条计数会让 L2 的产出规模
#: 直接放大到抑制表的统计口径里。
QueryRunner = Callable[[StepContext, BenchmarkSample, str], bool]


def evaluate_queries(
    ctx: StepContext,
    samples: Iterable[BenchmarkSample],
    queries: Iterable[Any],
    runner: QueryRunner,
) -> dict[str, RuleStats]:
    """逐 query 统计 tp/fp，返回 ``query_id -> RuleStats``。

    ``queries`` 只取 ``query_id``（QuerySpec 或裸字符串都行）：本模块刻意
    不依赖 L2 的模型，否则就要 import L2。正样本（fix^）命中记 tp，
    负样本（fix）命中记 fp。

    逐 query 遍历而不是逐样本：样本数远大于 query 数，外层放 query 能让
    runner 实现方按 query 做一次建库/编译复用。
    """
    samples = list(samples)
    ids = [_query_id(item) for item in queries]
    if len(set(ids)) != len(ids):
        raise ValueError(f"query_id 有重复：{sorted(ids)}")

    stats: dict[str, RuleStats] = {}
    for query_id in ids:
        tp = fp = 0
        for sample in samples:
            if not runner(ctx, sample, query_id):
                continue
            if sample.is_positive:
                tp += 1
            else:
                fp += 1
        stats[query_id] = RuleStats(tp=tp, fp=fp).compute()
    return stats


def _query_id(item: Any) -> str:
    query_id = item if isinstance(item, str) else getattr(item, "query_id", None)
    if not query_id and isinstance(item, dict):
        query_id = item.get("query_id")
    if not query_id:
        raise TypeError(f"无法从 {type(item).__name__} 取出 query_id")
    return str(query_id)
