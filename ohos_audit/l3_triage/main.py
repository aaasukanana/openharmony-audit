"""L3 主入口。

顺序不可颠倒：先跑零成本的规则级抑制，再组装 prompt（可离线审阅），
最后才调模型。
"""

from __future__ import annotations

import json

from ohos_audit.core import (
    FALLBACK_CONTEXT_MISSING,
    FALLBACK_LLM_UNAVAILABLE,
    IMPACT_CONTEXT_MISSING,
    IMPACT_LLM_UNAVAILABLE,
    BudgetExceeded,
    Channel,
    ContextBundle,
    Decision,
    Finding,
    LLMBinding,
    LLMClient,
    LLMError,
    StepContext,
    StepMetrics,
    StepResult,
    TriageVerdict,
    as_binding,
    dispatch_channel,
    make_result,
)

from . import context as ctx_mod
from . import review_queue
from .judge import judge
from .schema import PromptPackages, Verdicts
from .suppress import apply_suppression, load_table, note_missing_table

LAYER = "L3"
STAGE = "triage"

#: 差分锚点的档名（见 ``core.Finding.tier`` 与 ``l2_dataflow.diffanchor``）。
DIFF_TIER = "diff"


def _anchor_verdict(finding: Finding) -> TriageVerdict:
    """锚点 finding 的占位判定：**保留**，且 ``judged=False``。

    ``judged=False`` 是关键的一半：这条判定没有模型参与，把它写成
    ``judged=True`` 会让 l3_verdicts 里"模型判过、结论是 keep"与"根本没判、
    照单放行"两件事逐字段同形——而报告读到的剪枝率会把后者算成前者。
    置信度给 1.0 不是"很确信"，是"这里没有概率可言"：保留的依据是输入契约，
    不是证据强度。
    """
    return TriageVerdict(
        finding_id=finding.finding_id,
        decision=Decision.KEEP,
        confidence=1.0,
        reasoning=(
            "差分锚点：这是「复现已知 CVE」的显式指定输入（tier=diff），"
            "不是待剪枝的分析假设。它的证据是参考补丁改到哪一行，"
            "而 L3 的判据（污点路径是否成立）对它不适用——"
            "按那套尺子打分恒为 drop，会让整条锚点路线静默失效。"
        ),
        judged=False,
    )


def _semantics() -> dict[str, str]:
    """query_id → 缺陷语义。进 prompt 供模型理解这条规则在找什么。

    从 L2 的目录派生，不手写一遍 —— 手写的 copy 会在查询改 ID 时静默失配，
    而失配的表现只是 prompt 里少了一句说明，看不出来。
    """
    from ohos_audit.l2_dataflow import querypack as qp

    return {
        q.query_id: q.pattern_id
        for q in qp.CUSTOM_QUERIES
        if q.pattern_id
    }


#: OHOS 语义模式的人话描述。键是 L0 的模式 ID。
PATTERN_SEMANTICS: dict[str, str] = {
    "OHOS-SA-001": "IPC 入口所在的整个 Stub 类内不存在任何调用方权限校验",
    "OHOS-SA-002": (
        "IPC 入口把请求分发给该处理函数时，入口与该处理函数两级都没有校验"
        "调用方身份，而该处理函数调用了本 SA 服务接口上的操作"
    ),
    "OHOS-IPC-001": "Parcel 反序列化返回值未判空即解引用",
    "OHOS-IPC-002": "Parcel 长度经别名或跨函数传播到内存长度参数，路径上没有支配使用点的上界检查",
    "OHOS-IPC-003": "已存在的裸指针被隐式包装为 sptr，抬高内嵌引用计数（本规则默认关闭）",
    "OHOS-IPC-004": "从 Parcel 读出的类型标识未校验即向下转型",
    "OHOS-IPC-005": "Parcel 索引经别名或跨函数传播到数组/容器下标，缺少支配使用点的上界检查",
    "OHOS-IPC-006": "Parcel 长度参与算术运算并用于内存长度，需验证回绕是否可能以及有效的前置检查",
    "OHOS-IPC-007": "IPC Stub/Proxy 缺少接口令牌读写校验，需核对入口、对象和辅助函数",
    "OHOS-INPUT-020": "观察者注册集合前缺少按调用方身份统计的数量上限，需核对间接配额",
    "OHOS-AUTH-281": "消息内 token ID 查询敏感权限，局部缺少调用方身份和权限校验，需核对入口及服务层",
    "OHOS-NULL-001": (
        "原始指针参数传播到解引用，路径上缺少支配使用点的非空检查；"
        "只证明数据传播，不证明调用者能传 NULL。必须复核调用方非空契约、外部可达性和其他守卫"
    ),
}


def semantics_for(query_id: str) -> str:
    return PATTERN_SEMANTICS.get(_semantics().get(query_id, ""), "")


_EXPLORATORY_QUERY_IDS = {
    "cpp/ohos/observer-registration-without-quota",
    "cpp/ohos/requested-permissions-without-caller-check",
}


def preserve_exploratory_candidate(finding: Finding, verdict: TriageVerdict) -> TriageVerdict:
    """Missing reachability evidence is uncertainty, not a proved safe path."""
    if (finding.tier == "lexical" and finding.query_id in _EXPLORATORY_QUERY_IDS
            and verdict.decision is Decision.DROP):
        return verdict.model_copy(update={
            "decision": Decision.UNCERTAIN,
            "reasoning": verdict.reasoning + "\n[机制候选] 源码局部模式成立；可达性和影响未证实，进入 PoC 验证。",
        })
    return verdict


def bundle_for(finding: Finding, bundles: dict[str, ContextBundle]) -> ContextBundle:
    """取上下文包；取不到时返回只有两端的空包。

    ★ 这里是**兜底的形状**，不是许可。空包经 ``context.render_source`` 渲染成
    ``(无)``，模型便是在看不到一行代码的情况下被要求逐行推理（见
    ``core.FALLBACK_CONTEXT_MISSING`` 的注释）。所以调用方必须自己数出
    "有多少条 finding 落到了这条兜底上"并记一条降级 —— 本函数只负责让
    prompt 组装不因缺包而抛错，不负责把缺包说成正常。
    """
    if (bundle := bundles.get(finding.finding_id)) is not None:
        return bundle
    return ContextBundle(
        finding_id=finding.finding_id,
        source=finding.source,
        sink=finding.sink,
        path_funcs=[],
    )


def run(
    ctx: StepContext,
    findings: list[Finding],
    *,
    bundles: dict[str, ContextBundle] | None = None,
    llm: LLMClient | LLMBinding | None = None,
) -> StepResult:
    """执行本层。

    抑制表<b>没有</b>额外参数：编排层在开跑前把上一轮 L7 的表引入本轮 store
    并发布 ``latest.ref``（见 ``Pipeline.seed_payload``）。这样"读表"只有
    ``load_table`` 一条路径 —— 独立运行 L3 与编排运行 L3 走的是同一段代码，
    不会有一边是永远跑不到的死分支。

    ``llm`` 收三种形态：裸客户端（测试、langgraph 共享进来的 ``l3_llm``）、
    ``LLMBinding``（客户端 + 它缺席的具名原因）、或 ``None``。用绑定而不是
    两个并列参数（``llm`` + ``llm_reason``），是为了守住"层入口参数不超过 4 个"
    的架构守卫；归一在入口一次完成（``core.as_binding``）。
    """
    binding = as_binding(llm)
    client, reason = binding.client, binding.reason
    bundles = bundles or {}
    artifacts: dict[str, str] = {}

    with ctx.step_scope(LAYER, STAGE) as log:
        if client is None:
            # ★ 整层降级，一条就够 —— 不是"每条 finding 都 uncertain"。
            # 第一性：没有模型时 ``judge`` 走离线分支，逐条返回 uncertain。
            # 那 56 条 uncertain 与"模型判过、结论仍不确定"的 56 条在
            # l3_verdicts 里逐字段同形（除 ``judged``），于是"这一层根本没判定"
            # 被当成"这一层判定完、全都悬而未决"推给 L4，剪枝率为 0 还成了
            # 一个看似跑过的结论。所以这里记<b>一条整层的</b>具名降级，
            # 让下游与报告能一眼分清"判过但不确定"与"根本没判"。
            log.record(
                error=f"L3 未接入 LLM（{reason or '未提供原因'}）",
                fallback=FALLBACK_LLM_UNAVAILABLE,
                impact=IMPACT_LLM_UNAVAILABLE,
                stage="judge",
            )
        table = load_table(ctx)
        if not table.disable and not table.demote_to_seed and not table.keep:
            note_missing_table(ctx)

        kept, outcome = apply_suppression(ctx, findings, table)
        log.record(
            error=f"抑制 {outcome.disabled + outcome.demoted} / {outcome.total_in}",
            fallback="suppression_stats",
            impact=f"进入 LLM 的 finding 从 {outcome.total_in} 降至 {outcome.survived}",
            stage="suppress",
        ) if outcome.disabled or outcome.demoted else None

        # 差分锚点不进模型 —— 它是**复现已知 CVE 的显式指定**，不是待剪枝的
        # 假设。判它该不该留，用的尺子就不是同一把：锚点的证据是那份参考补丁
        # （``Finding.fix_hunk``），而 L3 的提示词给模型看的是污点路径与上下文
        # 包；锚点这一路压根没有污点路径（source == sink），于是模型只能按
        # "有没有可确认的数据流"诚实打低分。实测（2026-10-10，mksh
        # CVE-2025-25218）：58 条全 drop，其中就有那唯一一条 L4 真能验证的
        # 锚点。整条差分锚点路线会**一声不响地变成空操作**——报告里既没有
        # finding 也没有降级，与"这个仓干净"完全同形。这正是本项目最忌讳的
        # 那种失败：真做了的事看起来像没做。
        anchored = [f for f in kept if f.tier == DIFF_TIER]
        uncertain_input = [f for f in kept if f.tier != DIFF_TIER]
        # LLM budget is sequential. Spend it first on memory findings that
        # already have a function anchor and can enter L4's fuzz channel.
        # Stable sorting preserves L2 order among equally executable cases.
        uncertain_input.sort(key=lambda f: (
            0 if dispatch_channel(f.cwe) is Channel.A_FUZZING and f.sink.func
            else 1 if dispatch_channel(f.cwe) is Channel.A_FUZZING else 2,
            0 if (bundle := bundles.get(f.finding_id)) is not None
            and bundle.path_funcs else 1,
        ))

        # ★ 上下文缺席必须自己数出来、自己记降级（与 LLM 缺席那条同构）。
        # 第一性：``build_prompt`` 对缺包**静默兜底**成空包，渲染出 ``(无)``；
        # 而模型照 system prompt 的第一句"推理必须落到具体代码行"给出 drop 与
        # 低 confidence 时，产物里这条记录与"看过代码后判为误报"逐字段同形。
        # 实测（2026-10-12，三份 run）：生产路径上编排层从未把 ``build_context``
        # 的结果传进来，61/61、60/60、64/64 条 prompt 的 [相关源码] 全是 ``(无)``，
        # 而 l3_verdicts 里那 172 条 drop 一句多余的痕迹都没有。
        # 拆两种成因（修法不同）：压根没建包 / 建了包但提不出函数体。
        no_bundle = [f for f in uncertain_input if f.finding_id not in bundles]
        empty_bundle = [
            f
            for f in uncertain_input
            if (b := bundles.get(f.finding_id)) is not None and not b.path_funcs
        ]
        if no_bundle or empty_bundle:
            log.record(
                error=(
                    f"{len(no_bundle) + len(empty_bundle)} / {len(uncertain_input)} "
                    f"条 finding 无源码可判"
                    f"（编排层未建包 {len(no_bundle)}、建了包但无函数体 "
                    f"{len(empty_bundle)}）"
                ),
                fallback=FALLBACK_CONTEXT_MISSING,
                impact=IMPACT_CONTEXT_MISSING,
                stage="context",
            )

        packages = [
            ctx_mod.build_prompt(
                f, bundle_for(f, bundles), semantics_for(f.query_id), ctx.cfg
            )
            for f in uncertain_input
        ]
        verdicts: list[TriageVerdict] = [
            *(_anchor_verdict(f) for f in anchored),
        ]
        for index, package in enumerate(packages):
            finding = uncertain_input[index]
            bundle = bundles.get(finding.finding_id)
            if bundle is None or not bundle.path_funcs:
                # There is no code on which to ground a negative verdict.
                # Keep the candidate available for execution, but do not count
                # this as a model judgment or as a confirmed vulnerability.
                verdicts.append(TriageVerdict(
                    finding_id=finding.finding_id,
                    decision=Decision.UNCERTAIN,
                    confidence=0.0,
                    reasoning="源码函数体缺失，无法依据代码排除或确认；保留供动态验证。",
                    judged=False,
                ))
                continue
            try:
                verdicts.append(preserve_exploratory_candidate(
                    finding, judge(ctx, package, client)
                ))
            except BudgetExceeded as exc:
                remaining = len(packages) - index
                log.record(
                    error=str(exc),
                    fallback="llm_budget_exhausted",
                    impact=(
                        f"已完成 {len(verdicts)} 条判定；余下 {remaining} 条未判定，"
                        "不会进入 L4。已完成的判定仍保存。"
                    ),
                    stage="judge",
                )
                break
            except LLMError as exc:
                # A malformed or missing response belongs to this finding only.
                # Preserve the candidate and the rest of the batch for review.
                log.record(
                    error=f"{finding.finding_id}: {exc}",
                    fallback="llm_response_invalid",
                    impact="该条未经模型有效判定，保留为待核查；其余候选继续判定",
                    stage="judge",
                )
                verdicts.append(TriageVerdict(
                    finding_id=finding.finding_id,
                    decision=Decision.UNCERTAIN,
                    confidence=0.0,
                    reasoning="模型返回无效，未完成语义判定；保留供动态验证。",
                    judged=False,
                ))
            except Exception as exc:
                # Provider quota failures are batch-wide. Repeating the same
                # request for every candidate only burns time and can turn an
                # incomplete run into an apparent zero-finding result.
                if getattr(exc, "status_code", None) != 402:
                    raise
                log.record(
                    error=f"模型服务余额不足（HTTP 402）；余下 {len(packages) - index} 条未判定",
                    fallback="llm_provider_credit_exhausted",
                    impact="余下候选保留为待核查；不能把本轮 PoC 数量视为完整验证结果",
                    stage="judge",
                )
                verdicts.extend(
                    TriageVerdict(
                        finding_id=item.finding_id,
                        decision=Decision.UNCERTAIN,
                        confidence=0.0,
                        reasoning="模型服务余额不足，未完成语义判定；保留供复核。",
                        judged=False,
                    )
                    for item in uncertain_input[index:]
                )
                break


    if verdicts:
        artifacts["verdicts"] = ctx.store.put_json(Verdicts(items=verdicts), "l3_verdicts")
    if packages:
        # prompt 落盘供人工审阅：一次都不用调模型就能发现上下文缺漏
        artifacts["prompts"] = ctx.store.put_json(
            PromptPackages(items=packages), "l3_prompts"
        )

    # L3-10：记录模型版本 —— 重跑/复现校准的前提是知道"这批判定是哪个模型
    # 判的"。没接模型（离线全 uncertain）也如实记 "none"，而不是漏记。
    #
    # ★ 带 ``reason`` 与 ``judged``：只记 ``model_id: none`` 的话，"没配 key /
    # 没装 langchain / 模型名错 / 配额耗尽"四种修法完全不同的故障在这里长得
    # 一模一样，复现者只能去翻日志猜 "none 是什么 none"；而 ``judged`` 让
    # 机器也能把"判过但不确定"与"根本没判"分开（与 judge 里那条整层降级
    # 互为对照）。有模型时 ``reason`` 为空 —— 那时它没有信息量。
    model_version: dict[str, object] = {
        "model_id": client.model_id if client is not None else "none",
        "judged": client is not None,
        "judged_count": sum(v.judged for v in verdicts),
        "unjudged_count": len(kept) - sum(v.judged for v in verdicts),
    }
    if client is None:
        model_version["reason"] = reason or "未提供原因"
    artifacts["model_version"] = ctx.store.put_bytes(
        json.dumps(model_version, ensure_ascii=False).encode("utf-8"),
        "l3_model_version",
        suffix=".json",
    )

    uncertain = review_queue.collect(verdicts)
    if uncertain:
        ref = ctx.store.put_bytes(
            review_queue.render(verdicts).encode("utf-8"), "l3_review_queue", ".md"
        )
        artifacts["review_queue"] = ref

    return make_result(
        ctx,
        layer=LAYER,
        stage=STAGE,
        artifacts=artifacts,
        metrics=StepMetrics(
            wall_time_s=0.0,
            peak_rss_mb=0.0,
            extra={
                "in": float(outcome.total_in),
                "survived": float(outcome.survived),
                "keep": float(sum(v.decision.value == "keep" for v in verdicts)),
                "drop": float(sum(v.decision.value == "drop" for v in verdicts)),
                "uncertain": float(len(uncertain)),
                "incomplete_path": float(outcome.incomplete_path),
                # ★ 无源码可判的条数。与 incomplete_path 并列而不是并进它：
                # 后者说的是"这条 finding 没有跨过程路径"，前者说的是"进模型的
                # 那段 prompt 里一行代码都没有" —— 前者仍可能是误报，后者的
                # 判定整体不可用（见 core.IMPACT_CONTEXT_MISSING）。
                "no_source_context": float(len(no_bundle) + len(empty_bundle)),
                # ★ 照单放行的锚点（没经过模型的 keep）。与 keep 并列而不是
                # 并进它：一个 "keep=1" 既可能是模型判的、也可能是锚点放行的，
                # 而两者对"这一层剪枝了多少"的回答完全不同。
                "anchored": float(len(anchored)),
            },
        ),
    )


def build_llm_with_reason(ctx: StepContext) -> LLMBinding:
    """尽力构造 LLM，**并带回失败原因**（封装成 ``LLMBinding``）。

    第一性：这里返回原因而不是抛错，是为了让"装不上 AI 栈"这条降级既
    **不打死整层**（L3 必须能在没有 LLM 栈的环境里跑通），又**不静默**——
    绑定经 ``run(llm=...)`` 写进 ``l3_model_version`` 与本层的降级账本。
    此前这里 ``except Exception: return None`` 把"没 key / 没装 langchain /
    模型名错 / 配额耗尽"压成同一个 ``None``，报告里只剩一句 ``model_id: none``。
    """
    try:
        from ohos_audit.core import build_llm, unavailable_reason
    except ImportError as e:  # core 自己都 import 不了，等于没有 AI 栈
        return LLMBinding(reason=unavailable_reason(e))
    try:
        return LLMBinding(client=build_llm(ctx.cfg, "fast"))
    except Exception as e:  # noqa: BLE001 - 见下：任何构造失败都转成具名降级
        # 捕宽是刻意的：构造期可能的失败形态遍历不完（provider SDK 各异），
        # 但**每一种**都必须变成一条可读的原因，而不是一个裸 None。
        return LLMBinding(reason=unavailable_reason(e))


def build_llm_or_none(ctx: StepContext) -> LLMClient | None:
    """尽力构造 LLM；装不上 langchain 时返回 None 而不是抛错。

    L3 必须能在没有 LLM 栈的环境里跑通（全判 uncertain），
    否则整个项目的可运行门槛被抬到"能装 AI 框架"。

    ``build_llm_with_reason`` 的薄壳：**契约不变（失败返回 None）**，
    需要原因（写进产物与降级账本）的调用方直接用那个带原因的函数。
    """
    return build_llm_with_reason(ctx).client
