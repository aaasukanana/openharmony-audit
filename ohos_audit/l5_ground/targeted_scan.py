"""反向驱动：用公告库驱动定向扫描。

第一性：赛题的计分方式决定了应该<b>反过来用</b>公告库——
  ① 把公告解析成结构化目标表
  ② 用 fix_commit^ 构造易受攻击快照
  ③ 拿 L0/L2 的规则打这些靶标

收益一举四得：锁定 4 个评分项、产出带标注的评估基准、
校验 L0 规则质量、给出扫描优先级。

<b>边界</b>：这不是"只测已知漏洞"。定向扫描保证的是<i>下限</i>，
宽召回扫描仍要覆盖指定范围的全部代码以争取正向加分。
两者是并行关系，不是替代关系。
"""

from __future__ import annotations

from ohos_audit.core import (
    SecurityTarget,
    StepContext,
    StepMetrics,
    StepResult,
    instrument,
    make_result,
)

from .schema import SnapshotRecord, TargetedScanPlan, TargetedScanTarget


@instrument("L5", "targeted_scan")
def run_targeted_scan(
    ctx: StepContext,
    targets: list[SecurityTarget],
    snapshots: list[SnapshotRecord] | None = None,
) -> StepResult:
    """Build the immutable target plan for a later L0/L1/L2 scan pass.

    L5 deliberately does not import or execute another layer.  It proves the
    advisory/fix/snapshot join and emits the exact ``fix^`` checkout that the
    orchestrator must scan.  A target without one unambiguous, successful
    snapshot is retained as ``skipped`` instead of being silently lost.
    """
    records = snapshots or []
    by_key: dict[tuple[str, str], list[SnapshotRecord]] = {}
    for record in records:
        by_key.setdefault((record.cve_id.upper(), record.repo.casefold()), []).append(
            record
        )

    planned: list[TargetedScanTarget] = []
    with ctx.step_scope("L5", "targeted_scan"):
        for target in sorted(targets, key=lambda item: (item.repo, item.cve_id)):
            matches = [
                record
                for record in by_key.get(
                    (target.cve_id.upper(), target.repo.casefold()), []
                )
                if record.status in {"created", "reused"}
                and record.fix_commit.casefold()
                == (target.fix_commit or "").casefold()
            ]
            if len(matches) == 1:
                record = matches[0]
                planned.append(
                    TargetedScanTarget(
                        cve_id=target.cve_id,
                        repo=target.repo,
                        cwe=target.cwe or "",
                        vulnerable_commit=record.vulnerable_commit,
                        fix_commit=record.fix_commit,
                        snapshot_path=record.snapshot_path,
                        status="ready",
                        detail="已验证公告修复提交与 fix^ 快照的一一对应关系",
                    )
                )
                continue

            if not target.fix_commit:
                detail = "公告目标没有可验证的修复提交"
            elif len(matches) > 1:
                detail = "同一公告目标存在多个可用快照，拒绝任选其一"
            else:
                detail = "没有与公告修复提交一致的可用 fix^ 快照"
            planned.append(
                TargetedScanTarget(
                    cve_id=target.cve_id,
                    repo=target.repo,
                    cwe=target.cwe or "",
                    fix_commit=target.fix_commit or "",
                    status="skipped",
                    detail=detail,
                )
            )
            ctx.degradations.record(
                error=f"{target.cve_id}: {detail}",
                fallback="targeted_scan_skipped",
                impact="该已知漏洞未进入定向扫描计划；不得计入规则召回率",
                repo=target.repo,
            )

    plan = TargetedScanPlan(targets=planned)
    ref = ctx.store.put_json(plan, "targeted_scan_plan")
    ready = sum(item.status == "ready" for item in planned)
    return make_result(
        ctx,
        layer="L5",
        stage="targeted_scan",
        artifacts={"targeted_scan_plan": ref},
        metrics=StepMetrics(
            wall_time_s=0.0,
            peak_rss_mb=0.0,
            extra={
                "targets": float(len(planned)),
                "ready": float(ready),
                "skipped": float(len(planned) - ready),
            },
        ),
    )
