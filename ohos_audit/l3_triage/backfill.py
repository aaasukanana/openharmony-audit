"""L4 执行结果回填 —— 数据回边，不是控制流回边。

一个能稳定跑通的 PoC 是最强的去误报证据。

实现上必须是<b>覆盖判定记录</b>，而不是让控制流真的回到 l3_triage 重跑 ——
后者会二次消耗 LLM 调用，而且结果不会更准。
"""

from __future__ import annotations

from ohos_audit.core import Decision, PoCResult, PoCStatus, TriageVerdict


def backfill(
    verdicts: list[TriageVerdict], results: list[PoCResult]
) -> list[TriageVerdict]:
    """把执行成功的 finding 强制提升为已确认。"""
    verified = {r.finding_id for r in results if r.status is PoCStatus.VERIFIED}
    if not verified:
        return verdicts

    out: list[TriageVerdict] = []
    for v in verdicts:
        if v.finding_id in verified:
            v = v.model_copy(
                update={
                    "confirmed_by_execution": True,
                    # 执行成功就是最强证据：即使之前被剪掉也要翻回来
                    "decision": Decision.KEEP,
                }
            )
        out.append(v)
    return out


def is_confirmed(verdict: TriageVerdict) -> bool:
    return verdict.confirmed_by_execution
