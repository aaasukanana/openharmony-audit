"""验收判据的<b>可度量形式</b>。

第一性：判据写在文档里、跑在人心里的那一种不算判据。"精度档仓库数 ≥
L0 推荐清单 80%"与"``build_service`` 对 fix^/fix 双版本构建成功率 ≥ 90%"
此前没有任何地方计算过——报告里只能凭印象说一句"基本做到了"。
这里把两条判据各变成一个纯函数加一个落盘产物：输入是各层已经产出的东西，
输出是两个数（达成率、是否达线），于是判据可以被核对，也可以被测。

## 为什么在 core 而不是某一层

判据的**输入**与**消费者**分居三层：

  · 判据 1 —— L1 算（它有靶标表），L7 报告（读者要看到这个数）
  · 判据 3 —— L4 产生样本（只有它手里有 fix^/fix 两份 BuildResult 与判据），
    L7 报告

放在任何一层，另外两层都得跨层 import——而被架构守卫明令禁止
（见 ``tests/test_architecture.py`` 的 ``_KNOWN_CROSS_LAYER``）。
两条判据用的又都是 core 自己的类型（``TargetPlan`` / ``BuildResult``），
所以契约放 core、实现在 core，是唯一不需要欠债的位置。

## 纯函数，不碰 ctx

判据的算法必须能在没有工具链、没有仓库的机器上被测试——否则它又会退化成
"只有在能跑通的环境里才敢相信"的另一种不可测。
"""

from __future__ import annotations

from .schemas import (
    DualVersionRate,
    DualVersionSample,
    PrecisionCoverage,
    TargetPlan,
)

#: §L1 判据 1 的达线值：实际落在精度档的仓库数 / L0 推荐清单 ≥ 80%。
PRECISION_TARGET = 0.8

#: §L1 判据 3 的达线值：fix^/fix 双版本构建成功率 ≥ 90%。
DUAL_VERSION_TARGET = 0.9


def precision_coverage(
    plans: list[TargetPlan], *, target: float = PRECISION_TARGET
) -> PrecisionCoverage:
    """§L1 判据 1：``actual_tier == "precision"`` 的仓 / L0 推荐进精度档的仓。

    判据的分子分母都在 ``TargetPlans`` 里，且是<b>两个不同的字段</b>：
    ``precision_tier`` 是 L0 的建议（分母），``actual_tier`` 是 L1 回填的
    实际（分子）。这正是这两份字段分成两份、不原地覆盖的用途——
    在这里把"承诺"与"做到"对起来。

    L0 一个仓都没推荐时按 0/0 处理：达成率记 1.0（空集上"全部达成"成立），
    但 ``note`` 必须说明这是空集，好让读者知道这个 1.0 不含任何仓库，
    而不是"80% 的仓都建出来了"。
    """
    requested = [p.repo for p in plans if p.precision_tier]
    wanted = set(requested)
    achieved = [p.repo for p in plans if p.actual_tier == "precision" and p.repo in wanted]
    rate = len(achieved) / len(requested) if requested else 1.0
    meets = rate >= target
    if not requested:
        note = "L0 未推荐任何精度档仓库，本条判据在空集上成立（不代表建出过任何仓）"
    elif meets:
        note = f"精度档达成 {len(achieved)}/{len(requested)} 个仓库，达到判据 {target:.0%}"
    else:
        note = (
            f"精度档仅达成 {len(achieved)}/{len(requested)} 个仓库，"
            f"低于判据 {target:.0%}；未达成的仓在报告里不得算作已具备 PoC 条件"
        )
    return PrecisionCoverage(
        requested=sorted(requested),
        achieved=sorted(achieved),
        rate=rate,
        target=target,
        meets_target=meets,
        note=note,
    )


def dual_version_rate(
    samples: list[DualVersionSample], *, target: float = DUAL_VERSION_TARGET
) -> DualVersionRate:
    """§L1 判据 3：fix^/fix 双版本构建成功率。

    **判定不在这里**，在产出样本的那一层（L4 的 ``build_variants``）：
    只有它手里同时有 fix^ 与 fix 两份 ``BuildResult``，能校验
    "两侧都真的建出了二进制、且建的是不同提交的两份代码"。
    这里只做算术与达线判断——把判定再实现一遍，就是两处规则迟早对不上。

    不成功的样本逐条留 ``reason``，不折叠成一个计数：
    "为什么这批样本不能建"才是这一步真正要回答的问题。
    """
    attempted = len(samples)
    succeeded = sum(1 for s in samples if s.ok)
    failures = [
        f"{s.label}：{s.reason or '未说明原因'}" for s in samples if not s.ok
    ]
    rate = succeeded / attempted if attempted else 1.0
    meets = rate >= target
    if not attempted:
        note = "没有双版本样本，本条判据在空集上成立（不代表构建过任何一对）"
    elif meets:
        note = f"双版本构建成功 {succeeded}/{attempted} 对，达到判据 {target:.0%}"
    else:
        note = (
            f"双版本构建仅成功 {succeeded}/{attempted} 对，低于判据 {target:.0%}；"
            f"失败样本不能进差分验证"
        )
    return DualVersionRate(
        attempted=attempted,
        succeeded=succeeded,
        rate=rate,
        target=target,
        meets_target=meets,
        failures=failures,
        note=note,
    )
