"""L1 层内部模型。

跨层契约（BuildRequest / BuildResult / Instrument / ContextBundle）
在 ohos_audit.core.schemas 里。
"""

from __future__ import annotations

from pydantic import Field

from ohos_audit.core import (
    Base,
    BuildResult,
    # 判据 1 的落盘形态定义在 core：它的**消费者**是 L7（报告读者要看到这个数），
    # 本层只是生产者之一。定义留两份的代价是"报告里的数"与"盘上的数"
    # 迟早对不上（见 core.acceptance 的 docstring）。
    PrecisionCoverage,
    TargetPlan,
)


class BuildAttempt(Base):
    """一次构建尝试的记录。用于诊断"这个仓为什么构建不过"。"""

    repo: str
    commit: str
    target: str
    tier: str
    ok: bool
    error_class: str = ""  # 缺依赖 / 缺工具链 / 磁盘满 / 超时
    duration_s: float = 0.0
    log_ref: str | None = None


class CompdbTier(Base):
    """编译数据库的两档。

    第一性：全量真实构建在 150GB+ / 小时级成本下跑不完，
    应作为精度档而非默认路径。所以档位是一等概念，不是降级开关。
    """

    tier: str  # "precision" | "breadth" | "lexical"
    repos: list[str] = Field(default_factory=list)
    precision_note: str = ""


# ============================================================ 产物容器
#
# 与 L0 同样的理由：`ArtifactStore.get_json` 按<b>类名</b>校验产物头部，
# 裸 list 没有类名，落盘后就按契约读不回来。


class BuildResults(Base):
    """本次运行全部仓库的构建结果（repo → BuildResult）。

    用 dict 而不是 list：调用方（L4/L6/L7）问的永远是
    "这个仓的构建结果是什么"，而不是"第 3 个构建结果是什么"。
    用 list 会逼每个调用方自己写一遍查找。
    """

    by_repo: dict[str, BuildResult] = Field(default_factory=dict)


class CompdbIndex(Base):
    """repo → 编译数据库文件路径。

    给 L4 编译 PoC 用。**只收录真正拿到了 compdb 的仓**——
    精度档失败的仓不在这里面，调用方据此就能知道"这个仓编不了 PoC"，
    而不必去猜一个空路径是什么意思。
    """

    by_repo: dict[str, str] = Field(default_factory=dict)


class TargetPlans(Base):
    """回填 ``actual_tier`` 之后的靶标表（L0 的 TargetTable 的 L1 版本）。

    与 L0 的 ``TargetTable`` 形状完全相同，但语义不同：那份是<b>建议</b>，
    这份是<b>实际发生了什么</b>。分成两份而不是原地覆盖，
    是为了让报告能对比"L0 建议的精度档"与"L1 实际做到的精度档"——
    这个差值是评估构建可行性最直接的证据。
    """

    plans: list[TargetPlan] = Field(default_factory=list)


class BuildLog(Base):
    """一次运行的构建侧摘要，进交付报告。"""

    attempts: list[BuildAttempt] = Field(default_factory=list)
    toolchain_version: str = ""
    tiers: list[CompdbTier] = Field(default_factory=list)
    #: §L1 判据 1 的实测值。``run`` 里算得出（它有靶标表），
    #: ``run_historical`` 里为 None（历史快照不参与选靶）。
    coverage: PrecisionCoverage | None = None


class SeedTable(Base):
    """粗筛命中（``coarse.SeedHit``）的落盘形态。

    <b>刻意与 finding 分开落盘。</b>两者若共用一个容器，
    "种子进了 finding 流"这个错误就只差一行代码，
    而它是这类系统最常见的误报来源。分开之后，
    想让种子变成 finding 得先显式改一个类型——那是一道能被看见的坎。
    """

    items: list = Field(default_factory=list)  # list[SeedHit]
    note: str = "粗筛种子仅用于上下文选择与选靶佐证，不构成 finding"
