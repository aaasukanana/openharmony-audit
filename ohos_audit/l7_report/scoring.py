"""加权评分函数。

第一性：<b>F1 不是最优目标。</b>
赛题里误报是负向扣分，而 F1 把精确率与召回率当作对称的。
用 F1 选出来的阈值会系统性偏松——报了一堆假的，
扣分比多报几个真的加回来还多。
"""

from __future__ import annotations

from ohos_audit.core import Config

from .schema import EvalReport


def weighted_score(recall: float, fp_rate: float, cfg: Config) -> float:
    """把赛题的误报负分机制显式建模进目标函数。

    >>> from ohos_audit.core import Config
    >>> round(weighted_score(0.9, 0.1, Config()), 2)
    0.8
    """
    return recall - cfg.l7.fp_penalty * fp_rate


def compute_metrics(
    tp: int, fp: int, fn: int, cfg: Config, *, tn: int = 0
) -> EvalReport:
    """算出完整指标，所有空分母均按零处理。

    ``fp_rate`` 使用真正的负样本分母 ``FP / (FP + TN)``，而不是用
    ``1 - precision`` 冒充。调用方若评测了负样本，必须显式传入 ``tn``。
    """
    counts = {"tp": tp, "fp": fp, "fn": fn, "tn": tn}
    if any(value < 0 for value in counts.values()):
        raise ValueError(f"混淆矩阵计数不能为负：{counts}")

    positive = tp + fn
    negative = fp + tn
    recall = tp / positive if positive else 0.0
    precision = tp / (tp + fp) if tp + fp else 0.0
    fp_rate = fp / negative if negative else 0.0
    return EvalReport(
        samples_positive=positive,
        samples_negative=negative,
        true_positives=tp,
        false_positives=fp,
        false_negatives=fn,
        true_negatives=tn,
        recall=recall,
        precision=precision,
        fp_rate=fp_rate,
        weighted_score=weighted_score(recall, fp_rate, cfg),
        config_hash=cfg.stable_hash(),
    )


def is_better(candidate: EvalReport, incumbent: EvalReport) -> bool:
    """候选配置是否优于当前最优。

    第一性：用加权分数比较，而不是 F1 或准确率。
    """
    return (
        candidate.weighted_score,
        candidate.precision,
        candidate.recall,
        -candidate.fp_rate,
    ) > (
        incumbent.weighted_score,
        incumbent.precision,
        incumbent.recall,
        -incumbent.fp_rate,
    )
