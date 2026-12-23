"""阈值搜索器。

第一性：把"调参"做成一条<b>可重复执行的脚本</b>，而不是手工试。
手工试出来的阈值无法复现，也没法解释为什么是这个值。
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from itertools import product
from typing import Any

from ohos_audit.core import Config, RuleStats, SuppressionTable

from .schema import EvalReport
from .scoring import is_better, weighted_score

#: 搜索空间。三个维度相乘通常是几十到几百组，
#: 每组在校准集上跑一遍——这是可以接受的成本。
DEFAULT_KEEP_GRID = (0.5, 0.6, 0.7, 0.8, 0.9)
DEFAULT_DROP_GRID = (0.1, 0.2, 0.3, 0.4)


def search(
    evaluate: Callable[[Config, list[Any]], EvalReport],
    base_cfg: Config,
    calibration: list[Any],
    *,
    keep_grid: Iterable[float] = DEFAULT_KEEP_GRID,
    drop_grid: Iterable[float] = DEFAULT_DROP_GRID,
) -> tuple[Config, EvalReport, list[EvalReport]]:
    """对每个合法阈值组合运行同一份校准集并返回最优配置。

    每一轮都从 ``base_cfg`` 的序列化值重新验证，避免评测函数对配置的
    意外修改串到下一轮。相同加权分数下依次偏好高精度、高召回、低误报。
    """
    combinations = grid(tuple(keep_grid), tuple(drop_grid))
    if not combinations:
        raise ValueError("阈值搜索空间没有合法的 drop < keep 组合")

    trials: list[EvalReport] = []
    best_cfg: Config | None = None
    best_report: EvalReport | None = None
    base = base_cfg.model_dump(mode="python")

    for keep, drop in combinations:
        raw = {
            **base,
            "l3": {**base["l3"], "keep_threshold": keep, "drop_threshold": drop},
        }
        candidate_cfg = Config.model_validate(raw)
        report = evaluate(candidate_cfg, list(calibration))
        if not isinstance(report, EvalReport):
            raise TypeError(
                f"evaluate 必须返回 EvalReport，实际为 {type(report).__name__}"
            )
        report = report.model_copy(
            update={
                "keep_threshold": keep,
                "drop_threshold": drop,
                "config_hash": candidate_cfg.stable_hash(),
                "split": "calibration",
                "weighted_score": weighted_score(
                    report.recall, report.fp_rate, candidate_cfg
                ),
            }
        )
        trials.append(report)
        if best_report is None or is_better(report, best_report):
            best_cfg, best_report = candidate_cfg, report

    assert best_cfg is not None and best_report is not None
    return best_cfg, best_report, trials


def grid(keep_grid, drop_grid) -> list[tuple[float, float]]:
    """生成合法的 (keep, drop) 组合。

    第一性：drop &gt;= keep 的组合必须排除——它们会让 uncertain 区间为空，
    等价于"模型说的任何中等置信度都直接丢弃"。
    """
    return [(k, d) for k, d in product(keep_grid, drop_grid) if d < k]


def build_suppression_table(
    query_stats: dict[str, RuleStats | dict[str, Any]],
    threshold: float,
    generated_at: str,
    *,
    demote_threshold: float | None = None,
) -> SuppressionTable:
    """按实测精度生成确定性的 L3 抑制表。

    三档（与 ``SuppressionTable`` 的三个字段一一对应）：

      · 实测精度 ``< demote_threshold`` → ``disable``（直接关）
      · ``demote_threshold <= 精度 < threshold`` → ``demote_to_seed``
        （不作 finding，只当上下文种子）
      · 其余 → ``keep``

    样本不足的规则进入 ``keep`` 且保留 ``insufficient_data``，绝不因为
    小样本的偶然低精度被关闭——3 个样本算出的"精度 0%"没有意义。

    第一性：``demote_to_seed`` 这一档此前<b>从不被填</b>，于是 ``disable``
    与 ``keep`` 之间那条"降级使用"的路径在真实运行里不存在，
    ``apply_filter`` 的 ``seed_only`` 分支就成了死代码。中间精度区间
    恰恰是需要降级而不是删除的那部分查询——删了丢召回，留着涨误报。
    """
    if not 0.0 <= threshold <= 1.0:
        raise ValueError(f"抑制阈值必须在 [0, 1] 内，实际为 {threshold}")
    # ``None`` = 不启用降级档，等价于 demote_threshold == threshold（区间为空）。
    # 这是默认值，因为它让"不传该参数"与引入该档位之前的行为逐位一致。
    if demote_threshold is None:
        demote_threshold = threshold
    if not 0.0 <= demote_threshold <= threshold:
        raise ValueError(
            f"降级阈值必须在 [0, {threshold}] 内，实际为 {demote_threshold}"
        )

    disabled: list[str] = []
    demoted: list[str] = []
    kept: dict[str, RuleStats] = {}
    for query_id in sorted(query_stats):
        raw = query_stats[query_id]
        stats = raw if isinstance(raw, RuleStats) else RuleStats.model_validate(raw)
        stats = stats.compute()
        precision = stats.measured_precision
        if not stats.insufficient_data and precision is not None:
            if precision < demote_threshold:
                disabled.append(query_id)
                continue
            if precision < threshold:
                demoted.append(query_id)
                continue
        kept[query_id] = stats

    return SuppressionTable(
        disable=disabled,
        demote_to_seed=demoted,
        keep=kept,
        generated_at=generated_at,
        source_benchmark="L7 calibration split",
    )
