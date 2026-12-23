"""第一级剪枝：规则级抑制（纯查表，零 LLM）。

本层投入产出比最高的一段：不需要模型调用就能吃掉大部分误报，
且完全可复现、不受模型版本漂移影响。
"""

from __future__ import annotations

from ohos_audit.core import (
    FALLBACK_RULES_L0A,
    IMPACT_RULES_L0A,
    Finding,
    StepContext,
    SuppressionTable,
    instrument,
)

from .schema import SuppressionOutcome

TABLE_KIND = "l3_suppression_table"


def load_table(ctx: StepContext) -> SuppressionTable:
    """加载 L7 实测产出的抑制表。

    表不存在时返回<b>空表</b>而不是报错：L3 必须能独立跑通，
    不能因为 L7 还没做就被挡住。但空表意味着无抑制，
    调用方要留意 outcome.reduction 是不是 0——调用点正是据此记
    ``suppression_table_unavailable`` 降级的（见 ``run``）。

    三级回退，逐级收紧，最后一级 fail closed：① 跨轮发布的最新表
    （``get_published_json``）→ ② 同一 workspace 里续跑时的 ``latest.ref``
    指针 → ③ 只写了类型化产物、没写索引的旧 L7 运行，**仅在候选唯一**时采用。
    候选不唯一时必须返回空表而不是挑一个——挑错表会让抑制决策看起来
    有实测依据，而实际上没有。
    """
    published = ctx.store.get_published_json(TABLE_KIND, SuppressionTable)
    if published is not None:
        return published

    # Compatibility for a run resumed after L7 in the same workspace.
    index_ref = f"{TABLE_KIND}/latest.ref"
    if ctx.store.has(index_ref):
        return ctx.store.get_json(
            ctx.store.get_text(index_ref).strip(), SuppressionTable
        )

    # Older L7 runs wrote the typed artifact but not the index.  Recover only
    # when identity is unambiguous; multiple candidates must remain fail closed.
    candidates = list((ctx.workspace.artifacts / TABLE_KIND).glob("*.json"))
    if len(candidates) == 1:
        ref = candidates[0].relative_to(ctx.workspace.artifacts).as_posix()
        return ctx.store.get_json(ref, SuppressionTable)
    return SuppressionTable(source_benchmark="(未生成，使用内置黑名单)")


@instrument("L3", "suppress", sample_memory=False)
def apply_suppression(
    ctx: StepContext | None, findings: list[Finding], table: SuppressionTable
) -> tuple[list[Finding], SuppressionOutcome]:
    """按抑制表过滤。

    三类处理：
      · disable        → 直接丢弃
      · demote_to_seed → 不进 finding 流
      · 其余           → 通过

    所有模型都是 frozen 的，所以统计在最后一次性构造，不逐条累加。
    """
    disabled = demoted = incomplete = 0
    by_query: dict[str, int] = {}
    kept: list[Finding] = []

    for f in findings:
        by_query[f.query_id] = by_query.get(f.query_id, 0) + 1
        if f.query_id in table.disable:
            disabled += 1
        elif f.query_id in table.demote_to_seed:
            demoted += 1
        else:
            if not f.path_complete:
                # 广度档的跨过程路径是断的，写不出能跑的 PoC。
                # 仍保留（可能是真漏洞），但计数上报，让 prompt 里说清楚。
                incomplete += 1
            kept.append(f)

    return kept, SuppressionOutcome(
        total_in=len(findings),
        disabled=disabled,
        demoted=demoted,
        incomplete_path=incomplete,
        survived=len(kept),
        by_query=by_query,
    )


def note_missing_table(ctx: StepContext) -> None:
    ctx.degradations.record(
        error="未找到 L7 实测抑制表",
        fallback=FALLBACK_RULES_L0A,
        impact=IMPACT_RULES_L0A,
        stage="suppression_table",
    )
