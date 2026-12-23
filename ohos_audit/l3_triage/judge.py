"""第二级剪枝：LLM 精判。

只处理第一级存活下来的 finding。调用量应落在数百量级 ——
若仍达数千，说明抑制表没调好，该回 L7 重测规则精度。
"""

from __future__ import annotations

from ohos_audit.core import (
    LLMClient,
    TriageVerdict,
    StepContext,
    instrument,
)

from .schema import JudgeOutput, PromptPackage
from .thresholds import apply_thresholds


def offline_verdict(finding_id: str) -> JudgeOutput:
    """未接模型时的占位输出。

    落 uncertain 而不是 keep —— 不判定的东西不该被当成通过。
    """
    return JudgeOutput(
        confidence=0.5,
        reasoning="未调用模型（离线模式），转人工复核。",
        preconditions=[],
    )


@instrument("L3", "judge", sample_memory=False)
def judge(
    ctx: StepContext,
    package: PromptPackage,
    llm: LLMClient | None,
) -> TriageVerdict:
    """对一条 finding 做语义判定。

    system 打 prompt cache 断点：它在数百条判定之间完全不变，
    是最理想的可复用前缀。
    """
    if llm is None:
        return apply_thresholds(
            package.finding_id, offline_verdict(package.finding_id),
            ctx.cfg, truncated=package.truncated, judged=False,
        )

    out = llm.complete_structured(
        package.user,
        JudgeOutput,
        system=package.system,
        cache_system=ctx.cfg.llm.enable_prompt_cache,
    )
    return apply_thresholds(
        package.finding_id, out, ctx.cfg, truncated=package.truncated, judged=True
    )
