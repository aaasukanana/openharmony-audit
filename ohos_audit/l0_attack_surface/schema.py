"""L0 层内部模型（不跨层的部分）。

跨层契约在 ohos_audit.core.schemas 里（PatternSpec / SourceSpec /
SinkSpec / TargetPlan）。这里只放本层自己流转的东西。
"""

from __future__ import annotations

from pydantic import Field

from ohos_audit.core import (
    Base,
    CoverageGap,
    CoverageRow,
    EntryType,
    PatternSpec,
    SinkSpec,
    SourceSpec,
)


class ExtractedInterface(Base):
    """从 .idl / *_stub.cpp 提取出的一个 SA 接口。

    第一性：这是 L0-b 推断的输入。提取的完整性直接决定推断的质量——
    漏掉一个分支，对应的权限校验缺失就永远发现不了。
    """

    repo: str
    stub_file: str
    class_name: str  # 如 softbus_client_stub
    method_name: str
    code: int | None = None  # OnRemoteRequest 的 switch case 值
    params: list[str] = Field(default_factory=list)
    body_calls: list[str] = Field(default_factory=list)  # 分支体内调用的方法
    entry_type: EntryType = EntryType.IPC


class RepoScore(Base):
    """仓库分级打分的中间结果。只产出排序，不做精确预测。"""

    repo: str
    cve_density: float = 0.0
    exposure: float = 0.0
    churn: float = 0.0
    priority_score: float = 0.0
    entry_types: list[EntryType] = Field(default_factory=list)


class RuleSet(Base):
    """本层的全部规则产出，供 L2 消费。

    第一性：L2 只认产物不认来源——它不关心某条规则是 L0-a 手工写的
    还是 L0-b 推断的，只关心规则本身。这正是"L0-b 可整体关闭"的前提。
    """

    # 元素类型必须写实，不能留成裸 list：``ArtifactStore.get_json``
    # 是按模型读回并校验的，裸 list 会让它对内容照单全收——
    # 规则库里混进一条形状不对的规则，要到 L2 派发 query 时才炸。
    patterns: list[PatternSpec] = Field(default_factory=list)
    sources: list[SourceSpec] = Field(default_factory=list)
    sinks: list[SinkSpec] = Field(default_factory=list)
    mode: str = "L0-a,L0-b"  # 实际加载的模式，进报告


# ============================================================ 产物容器


class ParserBackend(Base):
    """本次用的解析后端。<b>这是一份证据</b>，不是调试信息。

    报告里"接口提取覆盖了 N 个仓库"这句话的可信度，
    取决于当时用的是 tree-sitter 还是内置扫描器——后者会漏掉
    经宏展开生成的类声明。把后端名落盘，这句话才是可核对的。

    ``scanned_files`` / ``unresolved_stub_files`` 是对降级损失的<b>量化</b>：
    "召回下降"是形容词，报告里没法核对；"扫了 412 个文件，其中 7 个含
    OnRemoteRequest 却零提取"是可数的。后者不为零就意味着有攻击面
    没有进入产物，而不是"这个仓没有攻击面"——两者的区别必须写死在
    产物里，不能靠人去推断。
    """

    backend: str = "scanner"
    tree_sitter_available: bool = False
    fallback_reason: str = ""
    scanned_files: int = 0
    #: 含分派函数却零提取的 stub 文件（相对仓库根）。疑似宏展开类声明被漏。
    unresolved_stub_files: list[str] = Field(default_factory=list)


class InterfaceTable(Base):
    """``ExtractedInterface`` 的列表容器（落盘用，理由同 core.TargetTable）。"""

    items: list[ExtractedInterface] = Field(default_factory=list)
    backend: str = "scanner"


class CoverageMatrix(Base):
    """覆盖矩阵的落盘形态。"""

    rows: list[CoverageRow] = Field(default_factory=list)


class CoverageGaps(Base):
    """缺口工作项的落盘形态。"""

    items: list[CoverageGap] = Field(default_factory=list)


class GapFeedbackItem(Base):
    """一条 L7 实测缺口在本轮的处置结果。"""

    cwe: str
    #: 本轮规则库是否已经有规则覆盖它 —— 也就是"上一轮报的缺口补了没有"。
    covered_now: bool
    gap_priority: float = 0.0
    suggested_source: str = ""


class GapFeedback(Base):
    """L7 → L0 回边的<b>处理结果</b>。

    第一性：``CoverageGap`` 的 docstring 早已写明它是"L7 → L0 的回边载荷"，
    但在本轮之前 L0 从来没有读它——缺口清单产出了、没人消费，
    回边事实上不存在。把"读了、并且对每条给了结论"落成一份产物，
    回边才是可验证的，而不是靠"L0 应该会看"这种假设。

    只统计<b>有规则覆盖与否</b>，不自动改写规则库：这是数据回边，
    不是控制流回边——写成自动补规则会变成"补 → 重扫 → 又发现缺口"
    的无限循环（这正是 ``CoverageGap`` 的 docstring 所警告的）。
    """

    items: list[GapFeedbackItem] = Field(default_factory=list)
    covered: int = 0
    still_open: int = 0


class RuleCandidates(Base):
    """L0-b 推断出但<b>未通过准入</b>的候选规则。

    单列一份产物，是因为这些规则既不能进规则库（没验证过），
    也不能丢（它们是最好的 prompt 改进素材）。丢掉等于把
    "这次推断哪里不行"的证据一起丢了。
    """

    items: list[PatternSpec | SourceSpec | SinkSpec] = Field(default_factory=list)
    reason: str = ""


# ============================================================ 权重


class RankWeights(Base):
    """仓库打分的三信号权重。

    <b>刻意放在本层而不是 core 的 Config 里。</b>这三个数是"本层怎么排序"
    的局部决策，不是全系统共享的配置项——放进 core 会让 core 长出
    一层才懂的语义，而 core 的纪律是「不含任何业务语义」。
    """

    exposure: float = 3.0  # 含攻击面入口是硬信号：没有入口就没有外部可达的漏洞
    cve_density: float = 2.0  # 历史 CVE 密度是"这个仓值得看"的最强证据
    churn: float = 1.0  # 改动频繁是最弱的信号，只在其余两项接近时起作用


class CoverageWeights(Base):
    """覆盖矩阵的缺口优先级权重。

    公式（架构文档给出）：``gap_priority = w1·Top25 + w2·公告频次
    + w3·攻击面 − w4·补齐成本``。四项都取<b>可计算的离散值</b>而非估计值，
    保证同一份规则库永远算出同一个排序。
    """

    top25: float = 4.0  # 权威清单，权重最高
    advisory: float = 2.0  # OHOS 真实发生过的类型
    attack_surface: float = 1.5  # 本仓攻击面能不能触达
    fix_cost: float = 1.0  # 补它的成本，做减项
