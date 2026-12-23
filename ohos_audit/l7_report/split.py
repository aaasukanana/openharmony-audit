"""校准集 / 留出集切分。

第一性：这是最容易被忽略、却决定指标可信度的一步。
基准集与调参集重叠 → 指标虚高 → 实际表现差。
而且它<b>不会报错</b>——所有测试都通过，只是指标是假的。

所以留出集只在最终验收时跑一次，用测试锁死。
"""

from __future__ import annotations

import hashlib
import json
import random
from collections import defaultdict

from ohos_audit.core import BenchmarkSplit, Config, HoldoutLedger

from .schema import BenchmarkSample


def split_samples(
    samples: list[BenchmarkSample], ratio: float = 0.7, seed: int = 0
) -> tuple[list[BenchmarkSample], BenchmarkSplit]:
    """按 CWE 分层、以 CVE 为不可拆分单位切分。

    返回校准样本和完整切分清单；留出样本可用 ``holdout_cves`` 从原始
    列表中筛出。正负样本必须跟随同一个 CVE 一起移动，否则同一漏洞的
    ``fix^`` 会进入校准集而 ``fix`` 进入留出集，形成隐蔽的数据泄漏。
    """
    if not 0.0 < ratio < 1.0:
        raise ValueError(f"切分比例必须在 (0, 1) 内，实际为 {ratio}")
    if not samples:
        return [], BenchmarkSplit(ratio=ratio, seed=seed)

    by_cve: dict[str, list[BenchmarkSample]] = defaultdict(list)
    cwe_by_cve: dict[str, str] = {}
    for sample in samples:
        if not sample.cve_id:
            raise ValueError("基准样本缺少 CVE，无法建立无泄漏切分")
        cwe = sample.cwe or "UNKNOWN"
        previous = cwe_by_cve.setdefault(sample.cve_id, cwe)
        if previous != cwe:
            raise ValueError(
                f"同一 CVE 的 CWE 标签冲突：{sample.cve_id} = {previous}/{cwe}"
            )
        by_cve[sample.cve_id].append(sample)

    for cve, pair in by_cve.items():
        polarities = {sample.is_positive for sample in pair}
        if polarities != {False, True}:
            raise ValueError(f"{cve} 缺少完整的 fix^/fix 正负样本对")

    strata: dict[str, list[str]] = defaultdict(list)
    for cve, cwe in cwe_by_cve.items():
        strata[cwe].append(cve)

    rng = random.Random(seed)
    calibration_cves: set[str] = set()
    holdout_cves: set[str] = set()
    singletons: list[str] = []

    for cwe in sorted(strata):
        cves = sorted(strata[cwe])
        rng.shuffle(cves)
        if len(cves) == 1:
            singletons.extend(cves)
            continue
        calibration_count = round(len(cves) * ratio)
        calibration_count = min(max(calibration_count, 1), len(cves) - 1)
        calibration_cves.update(cves[:calibration_count])
        holdout_cves.update(cves[calibration_count:])

    # 单例 CWE 不可能同时出现在两边；按全局目标分配，避免它们全部偏向一侧。
    rng.shuffle(singletons)
    total_cves = len(by_cve)
    target_calibration = round(total_cves * ratio)
    if total_cves > 1:
        target_calibration = min(max(target_calibration, 1), total_cves - 1)
    needed = min(max(target_calibration - len(calibration_cves), 0), len(singletons))
    calibration_cves.update(singletons[:needed])
    holdout_cves.update(singletons[needed:])

    calibration = [s for s in samples if s.cve_id in calibration_cves]
    holdout = [s for s in samples if s.cve_id in holdout_cves]
    split = BenchmarkSplit(
        calibration_cves=sorted(calibration_cves),
        holdout_cves=sorted(holdout_cves),
        calibration_samples=len(calibration),
        holdout_samples=len(holdout),
        calibration_by_cwe=_counts_by_cwe(calibration),
        holdout_by_cwe=_counts_by_cwe(holdout),
        ratio=ratio,
        seed=seed,
    )
    assert_no_leakage(split)
    return calibration, split


def _counts_by_cwe(samples: list[BenchmarkSample]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for sample in samples:
        key = sample.cwe or "UNKNOWN"
        counts[key] = counts.get(key, 0) + 1
    return dict(sorted(counts.items()))


def assert_no_leakage(split: BenchmarkSplit) -> None:
    """切分必须满足的四条不变式 —— 每一条都<b>可能失败</b>。

    第一性：只查 CVE 交集是不够的。交集为空时，一份"把全部样本都放进
    校准集"的切分也能通过 —— 它没有任何泄漏，却也没有留出集，
    于是最终验收指标是在调参集上算出来的。断言必须能抓住这种情况，
    否则它只是一段永远为真的装饰。

    四条：
      ① 两侧 CVE 不相交（数据泄漏）；
      ② CVE 列表无重复（重复会让 ``calibration_samples`` 与实际不符）；
      ③ 分侧计数之和等于分侧样本数（数字对不上时报告里的样本量是错的）；
      ④ 某侧声称有样本、其 CVE 列表却为空（内部自相矛盾）。
        只有这一个方向：只有 CVE 列表、计数未填的部分构造是合法的，
        反过来（有计数、无 CVE）不可能由任何合法过程产生。

    <b>不</b>在此断言"留出集非空"：单 CVE 基准集在结构上就切不出留出集，
    那是数据集的规模问题，不是切分错误——由 L7 自检章节如实披露，
    而不是让一次合法的切分在这里崩掉。
    """
    overlap = set(split.calibration_cves) & set(split.holdout_cves)
    if overlap:
        raise AssertionError(
            f"校准集与留出集重叠：{sorted(overlap)}\n"
            f"  数据泄漏会让所有指标虚高，且不会以任何形式报错。"
        )

    for side, cves in (
        ("calibration", split.calibration_cves),
        ("holdout", split.holdout_cves),
    ):
        if len(set(cves)) != len(cves):
            raise AssertionError(f"{side} 的 CVE 列表有重复：{sorted(cves)}")

    for side, counts, total in (
        ("calibration", split.calibration_by_cwe, split.calibration_samples),
        ("holdout", split.holdout_by_cwe, split.holdout_samples),
    ):
        if sum(counts.values()) != total:
            raise AssertionError(
                f"{side} 的按 CWE 计数之和 {sum(counts.values())} "
                f"≠ 样本数 {total}；报告里的样本量会与切分不符"
            )

    for side, cves, total in (
        ("calibration", split.calibration_cves, split.calibration_samples),
        ("holdout", split.holdout_cves, split.holdout_samples),
    ):
        if total and not cves:
            raise AssertionError(
                f"{side} 声称有 {total} 个样本，CVE 列表却是空的 —— 切分自相矛盾"
            )


def assert_holdout_not_exhausted(split: BenchmarkSplit, cfg: Config) -> None:
    """留出集跑第二次就不再是留出集了。"""
    if split.holdout_run_count > cfg.l7.holdout_max_runs:
        raise AssertionError(
            f"留出集已运行 {split.holdout_run_count} 次，"
            f"上限 {cfg.l7.holdout_max_runs}。它已经失去意义。"
        )


def split_fingerprint(split: BenchmarkSplit) -> str:
    """返回与列表顺序无关、可跨运行比较的切分身份。"""
    payload = {
        "calibration_cves": sorted(split.calibration_cves),
        "holdout_cves": sorted(split.holdout_cves),
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(raw).hexdigest()


def exposed_calibration_cves(
    split: BenchmarkSplit, ledger: HoldoutLedger
) -> list[str]:
    """找出曾作为留出样本暴露、如今却被放进校准集的 CVE。"""
    return sorted(set(split.calibration_cves) & set(ledger.evaluated_cves))


def consume_holdout(
    split: BenchmarkSplit, ledger: HoldoutLedger, cfg: Config
) -> tuple[BenchmarkSplit, HoldoutLedger]:
    """在调用评测器之前原子地消费一次留出集配额。

    评测器即使抛错，样本也已经暴露，所以调用方必须先执行本函数、再调用
    外部评测器，并持久化返回的账本。
    """
    if ledger.run_count >= cfg.l7.holdout_max_runs:
        raise AssertionError(
            f"留出集已运行 {ledger.run_count} 次，"
            f"上限 {cfg.l7.holdout_max_runs}。它已经失去意义。"
        )
    fingerprint = split_fingerprint(split)
    if fingerprint in ledger.evaluated_split_hashes:
        raise AssertionError("当前留出集切分已经评测过，禁止重复暴露")
    updated_ledger = ledger.model_copy(
        update={
            "run_count": ledger.run_count + 1,
            "evaluated_split_hashes": sorted(
                {*ledger.evaluated_split_hashes, fingerprint}
            ),
            "evaluated_cves": sorted(
                {*ledger.evaluated_cves, *split.holdout_cves}
            ),
        }
    )
    updated_split = split.model_copy(
        update={"holdout_run_count": updated_ledger.run_count}
    )
    assert_holdout_not_exhausted(updated_split, cfg)
    return updated_split, updated_ledger
