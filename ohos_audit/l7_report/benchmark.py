"""正负样本集构造。

第一性：复用 L5 的公告解析 + L1 的快照构建。
负样本（修复后的代码）是<b>免费的</b>——同一份代码的两个版本，
天然构成对照，分布完全匹配。
"""

from __future__ import annotations

import re
from collections import defaultdict
from pathlib import Path

from ohos_audit.core import SecurityTarget, SnapshotRecord, StepContext, instrument

from .schema import BenchmarkSample

_FULL_SHA = re.compile(r"[0-9a-fA-F]{40}")


@instrument("L7", "build_benchmark")
def build_benchmark(
    ctx: StepContext,
    targets: list[SecurityTarget],
    snapshots: list[SnapshotRecord],
) -> list[BenchmarkSample]:
    """从 L5 的 ``fix^``/``fix`` worktree 对构造正负样本集。

    完成判据：正样本 ≥ 30 例且覆盖主要 CWE 类别（建议各 3–5 例）。

    L7 不自己解析 Git 历史：提交边界与 worktree 洁净度已经由 L5 证明。
    这里仍检查路径是否存在，并要求目标与快照的 CVE、仓库、fix commit
    三元组完全一致；任何不一致都 fail closed，不能把别的修复当负样本。
    """
    by_key: dict[tuple[str, str, str], SnapshotRecord] = {}
    ambiguous: set[tuple[str, str, str]] = set()
    for record in snapshots:
        if record.status not in {"created", "reused"}:
            continue
        key = (record.cve_id.upper(), record.repo, record.fix_commit.casefold())
        if key in by_key:
            ambiguous.add(key)
        else:
            by_key[key] = record

    samples: list[BenchmarkSample] = []
    for target in select_diverse_samples(_eligible_targets(ctx, targets)):
        fix = (target.fix_commit or "").casefold()
        key = (target.cve_id.upper(), target.repo, fix)
        record = by_key.get(key)
        if key in ambiguous or record is None:
            _missing_snapshot(ctx, target, "没有唯一、可用且提交一致的 L5 快照记录")
            continue
        vulnerable_path = Path(record.snapshot_path)
        fixed_path = Path(record.fixed_snapshot_path)
        if (
            not record.snapshot_path
            or not record.fixed_snapshot_path
            or not vulnerable_path.is_dir()
            or not fixed_path.is_dir()
        ):
            _missing_snapshot(ctx, target, "fix^ 或 fix worktree 路径不存在")
            continue
        if not record.vulnerable_commit or record.fix_commit.casefold() != fix:
            _missing_snapshot(ctx, target, "快照记录缺少提交锚点或 fix commit 不一致")
            continue

        common = {
            "cve_id": target.cve_id.upper(),
            "repo": target.repo,
            "cwe": target.cwe or "",
            "fix_commit": fix,
        }
        samples.extend(
            [
                BenchmarkSample(
                    **common,
                    commit=record.vulnerable_commit,
                    snapshot_path=str(vulnerable_path),
                    is_positive=True,
                ),
                BenchmarkSample(
                    **common,
                    commit=fix,
                    snapshot_path=str(fixed_path),
                    is_positive=False,
                ),
            ]
        )

    positives = sum(sample.is_positive for sample in samples)
    if positives < ctx.cfg.l7.min_positive_samples:
        ctx.degradations.record(
            error=(
                f"L7 基准正样本仅 {positives} 条，"
                f"低于下限 {ctx.cfg.l7.min_positive_samples}"
            ),
            fallback="benchmark_insufficient_samples",
            impact="基准规模不足，召回率与阈值校准结果不得用于最终验收",
        )
    return samples


def _eligible_targets(
    ctx: StepContext, targets: list[SecurityTarget]
) -> list[SecurityTarget]:
    """Reject incomplete or conflicting benchmark labels before deduplication."""
    grouped: dict[tuple[str, str], list[SecurityTarget]] = defaultdict(list)
    for target in targets:
        grouped[(target.cve_id.upper(), target.repo)].append(target)

    eligible: list[SecurityTarget] = []
    for group in grouped.values():
        exemplar = group[0]
        labels = {
            ((item.cwe or "").upper(), (item.fix_commit or "").casefold())
            for item in group
        }
        if any(not cwe or not _FULL_SHA.fullmatch(fix) for cwe, fix in labels):
            _missing_snapshot(ctx, exemplar, "目标缺少 CWE 或完整 fix commit 标签")
            continue
        if len(labels) != 1:
            _missing_snapshot(ctx, exemplar, "同一 CVE/仓库存在冲突的 CWE 或 fix commit")
            continue
        eligible.append(exemplar)
    return eligible


def select_diverse_samples(
    targets: list[SecurityTarget], min_per_cwe: int = 3
) -> list[SecurityTarget]:
    """按 CWE 类别做配额，保证样本多样性。

    第一性：直接取前 30 条会让样本集中在某几个高频 CWE 上，
    测出来的召回率对低频类型没有意义——而"类型多样性"是独立评分项。
    """
    if min_per_cwe < 1:
        raise ValueError("min_per_cwe 必须至少为 1")

    # 同一 CVE 在同一仓可能因公告重复出现。基准按漏洞边界去重，不能让
    # 重复行给高频 CWE 重复加权。
    unique: dict[tuple[str, str], SecurityTarget] = {}
    for target in sorted(
        targets,
        key=lambda item: (
            item.cwe or "",
            item.cve_id.upper(),
            item.repo,
            item.fix_commit or "",
        ),
    ):
        if not target.cwe or not target.fix_commit:
            continue
        unique.setdefault((target.cve_id.upper(), target.repo), target)

    groups: dict[str, list[SecurityTarget]] = defaultdict(list)
    for target in unique.values():
        groups[target.cwe].append(target)

    ordered: list[SecurityTarget] = []
    offsets = dict.fromkeys(groups, 0)

    # 第一轮先给每个 CWE 配额，确保调用方截取前 N 条时仍保持多样性。
    for _ in range(min_per_cwe):
        for cwe in sorted(groups):
            index = offsets[cwe]
            if index < len(groups[cwe]):
                ordered.append(groups[cwe][index])
                offsets[cwe] += 1

    # 再按 CWE 轮转追加余量，避免高频类型一次性挤占后续位置。
    while any(offsets[cwe] < len(groups[cwe]) for cwe in groups):
        for cwe in sorted(groups):
            index = offsets[cwe]
            if index < len(groups[cwe]):
                ordered.append(groups[cwe][index])
                offsets[cwe] += 1
    return ordered


def _missing_snapshot(
    ctx: StepContext, target: SecurityTarget, reason: str
) -> None:
    ctx.degradations.record(
        repo=target.repo,
        error=f"{target.cve_id}: {reason}",
        fallback="benchmark_snapshot_unavailable",
        impact="该 CVE 没有进入 L7 正负基准集；样本覆盖率相应下降",
    )
