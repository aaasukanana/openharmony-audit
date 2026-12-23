"""降级链 —— precision → breadth → lexical。

第一性：降级影响精度与<b>可验证性</b>（能否出 PoC），
所以每一步都必须留标记并传导到报告。
静默降级 = 虚假的覆盖率声明。

## 链是"档位"不是"开关"

``precision`` 不是"构建成功"、``breadth`` 不是"构建失败"，
它们是<b>三种不同能力的产物</b>：

  · precision —— 真编译，有二进制、有 compdb。只有它够条件产出 PoC。
  · breadth   —— CodeQL 免构建建库（``--build-mode=none``）。
                  能出 finding，但宏重度代码会掉精度，且没有二进制。
  · lexical   —— 连数据库都没有，只剩文本。仅作上下文种子。

所以降级不是"退而求其次"，是<b>换一种能力</b>。
报告里必须说清换成了哪一种——否则下游会把广度的 finding
当成精度档的 finding 去要 PoC。
"""

from __future__ import annotations

from collections.abc import Sequence

from ohos_audit.core import (
    FALLBACK_BUILD_NONE,
    FALLBACK_LEXICAL,
    IMPACT_BUILD_NONE,
    IMPACT_LEXICAL,
    BuildResult,
    Degradation,
)

#: 降级顺序。每一步的"下一步"是确定的，不允许跳级。
CHAIN: tuple[str, ...] = ("precision", "breadth", "lexical")

#: 到了哪些档就不具备产出 PoC 的条件。
#: 写成集合而不是 ``tier != "precision"``：将来若加一档
#: （比如"沙箱内构建"），这里会被强制重新表态，而不是默默继承旧判断。
NO_POC_TIERS: frozenset[str] = frozenset({"breadth", "lexical"})


def next_tier(current: str) -> str | None:
    """返回下一档；已是最后一档则返回 None。"""
    try:
        idx = CHAIN.index(current)
    except ValueError:
        return None
    return CHAIN[idx + 1] if idx + 1 < len(CHAIN) else None


def build_subject(repo: str, commit: str) -> str:
    """"这个仓这次检出落在哪一档" —— L1 构建侧的唯一 subject。

    第一性：降级链一步记一条（precision→breadth、breadth→lexical），链外还有
    一次模型建议的精度档重试。这些是<b>同一件事</b>的若干次尝试，输出时只能留
    最后一条——否则报告里会同时出现"该仓只能走广度档"与
    ``targets_actual.actual_tier == "precision"``。

    带 ``commit`` 不是为了区分档位，是为了让**历史快照构建各自独立**：
    ``run_historical`` 用同一个 repo 建约 225 个 fix^ 快照，只按 repo 起
    subject 的话，225 条降级会在输出里被折叠成最后一条——那不是"同一件事的
    多次尝试"，是 225 件不同的事。

    ``commit`` 取 ``BuildRequest.commit``。判据是它、不是"实际建出来的那个
    提交"：链条里的记录发生在构建成功之前，那时还谈不上实际提交。
    正常路径传的是字面量 ``HEAD``（见 ``l1_build.main._build_repo``），
    所以同一轮里同一个仓的所有构建尝试天然同 subject，而历史快照
    （传真实 hash）天然两两不同——正是想要的分组。
    """
    return f"L1/build/{repo}@{commit}"


def to_degradation(
    *,
    repo: str,
    commit: str,
    from_tier: str,
    to_tier: str,
    error: str,
    prior_failures: Sequence[tuple[str, str]] = (),
) -> Degradation:
    """把一次降级转成类型化记录。

    话术按<b>目标档</b>选：报告读者关心的是"现在拿到了什么能力"，
    而不是"从哪一档掉下来的"。所以 ``to_tier`` 决定措辞。

    未知的目标档按<b>最保守</b>的一档写（词法档的话术）。方向是刻意的：
    把一个真实存在的降级说重了，只是让人多看一眼；
    说轻了，则会让一份不具备 PoC 条件的产物被当成已验证。

    ``subject`` 由 :func:`build_subject` 给出：链条上的每一跳都是
    "这个仓这次检出"那件事的一次尝试，输出时只有最后一条作数。

    ## ``prior_failures``：被取代的记录带走的原因要补回来

    输出只留最后一条（见 :func:`ohos_audit.core.final_degradations`），
    于是"为什么到不了精度档"只写这一跳的直接原因就会丢。这不是假设：
    配了镜像却没有容器运行时的仓，最后一跳写的是"缺可执行文件 codeql"
    ——照着装的后果是白装，真正卡住它的是那个没有运行时的镜像。
    这些原因在别处<b>没有第二个出处</b>：``build_log.attempts`` 里
    每一档的失败原因前端一个都不读。

    所以走到第三档时把前两档的原因一并带上，最终那条自己就是完整的状态。

    只有一条原因时<b>不加档位标签</b>：``from_tier → to_tier`` 这个前缀
    已经点出了是哪一档没成，再加一遍是废话。多条时才需要标签来区分
    哪句属于哪一档。
    """
    if to_tier == "breadth":
        fallback, impact = FALLBACK_BUILD_NONE, IMPACT_BUILD_NONE
    else:
        fallback, impact = FALLBACK_LEXICAL, IMPACT_LEXICAL
    chain = [*prior_failures, (from_tier, error)]
    detail = (
        error
        if len(chain) == 1
        else "；".join(f"{tier} 档未成：{reason}" for tier, reason in chain)
    )
    return Degradation(
        layer="L1",
        stage="build",
        repo=repo,
        error=f"{from_tier} → {to_tier}：{detail}",
        fallback=fallback,
        impact=impact,
        subject=build_subject(repo, commit),
    )


def mark_unverifiable(result: BuildResult, tier: str | None = None) -> BuildResult:
    """给非精度档的结果打上「不具备 PoC 条件」的显式标记。

    幂等：重复调用结果不变。这一点是必需的——同一个 BuildResult 可能
    既从降级链里出来，又从缓存里读回，两条路都要打标记。

    ## ``degraded_to is None`` 的意思是"没有降级"，不是"不知道档位"

    这里曾经写成 ``tier or result.degraded_to or "lexical"``，看起来是
    "拿不到档位就按最保守的处理"，实际后果是把<b>精度档真实构建成功</b>
    的结果改写成 ``degraded_to="lexical"``——于是 ``_build_repo`` 里那句
    ``"precision" if result.poc_capable else "breadth"`` 永远选不到 precision，
    报告里精度档覆盖率恒为 0。

    这个错误之所以危险，是因为它<b>不报错</b>：所有产物都齐全、格式合法、
    降级话术也说得通，只有"这次到底做没做到精度档"这一个数是假的。
    而那个数正是整份报告最该被质疑的地方。

    所以要反过来推：``degraded_to`` 有值 = 确实降过档；为 None = 没降过档。
    每一档的产出各自把话说死（``build_breadth`` 成功时显式写
    ``poc_capable=False``），正是为了让这里的推断有据可依。
    """
    effective = tier if tier is not None else result.degraded_to
    if effective is None or effective not in NO_POC_TIERS:
        return result
    if not result.poc_capable and result.degraded_to == effective:
        return result  # 已经标记过，不重复写
    return result.model_copy(
        update={"poc_capable": False, "degraded_to": effective}
    )
