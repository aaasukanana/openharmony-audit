"""跨层数据模型 —— 全系统唯一的契约来源。

第一性：八层之间的唯一耦合点就是这些模型。
把它们全部放在一个文件里，是为了让"改契约"的代价<b>可见</b>——
你改一个字段，影响哪几层，在这个文件里一眼能看出来。

分层原则：
  · 跨层的、被两层以上引用的模型 → 本文件
  · 只在单层内部流转的模型       → 该层的 schema.py

约定：
  · 所有模型都是不可变的（frozen），改数据一律用 model_copy(update=...)。
    第一性：可变对象在 fan-out 并发下会产生极难复现的串数据问题。
  · 所有产物在状态里只存 ``ArtifactRef``（字符串路径），不存内容。
    第一性：LangGraph 的 checkpointer 会频繁序列化整个状态，
    塞入 GB 级的 CodeQL 数据库会直接 OOM。
"""

from __future__ import annotations

from collections.abc import Sequence
from enum import StrEnum
from pathlib import Path
from typing import Any, Literal, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field

# ============================================================ 通用基类与别名

#: 产物引用。形如 ``"findings_raw/3f2a1b9c..."``，相对于 run 的 artifact root。
#: 用别名而不是裸 str，是为了让"这个是引用不是内容"在签名里就能读出来。
ArtifactRef = str

_FROZEN = ConfigDict(frozen=True, extra="forbid")


class Base(BaseModel):
    """本项目所有模型的基类。

    ``extra="forbid"`` 是刻意的：上游多写一个字段就报错，
    好过下游静默忽略它然后产出看起来正常但缺了信息的结果。
    """

    model_config = _FROZEN


class Loc(Base):
    """源码位置。污点路径上的每一跳都是它。"""

    file: str
    line: int
    func: str = ""
    code: str = ""  # 该行的源码片段，供 LLM 判定时直接读，省一次回查


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


# ============================================================ 跨层：运行上下文


class RunContext(Base):
    """一次运行中<b>不可变</b>的上下文。

    第一性：把"这次跑的是什么"和"怎么跑"分开——
    前者是 RunContext（进 manifest、进缓存 key），后者是 Config。
    混在一起的结果是缓存 key 里混进了不该影响结果的参数。
    """

    repos: list[str]
    branch: str = "master"
    commit_range: tuple[str, str] | None = None
    targets: list[str] = Field(default_factory=lambda: ["arm64"])
    config_hash: str = ""  # 由 Config.stable_hash() 填充


# ============================================================ 跨层：降级与埋点


class Degradation(Base):
    """降级记录 —— 一等公民，不是日志行。

    第一性：赛题对"误报"和"虚假覆盖率声明"都是负分。
    降级如果是 log，它就到不了报告；到不了报告，覆盖率声明就是假的。
    所以它必须是类型化对象，跟着 artifact 一路传导到 L7。
    """

    layer: str
    stage: str
    error: str
    fallback: str  # "build_mode_none" | "lexical" | "rules_l0a_only" | ...
    impact: str  # 人话描述后果，直接进报告的覆盖率自检章节
    repo: str | None = None
    #: 同一 subject 的多条记录互为<b>同一件事的不同次尝试</b>，只有最后一条有效。
    #:
    #: 第一性：一轮里"这件事"往往要试好几次——L1 的降级链一步一条
    #: （precision→breadth、再 breadth→lexical），链外还有一次模型建议的精度档
    #: 重试。它们全记下来是对的（哪一步断的链是诊断信息），但<b>输出</b>不能这样：
    #: 实测一轮里同一个仓同时出现"没有配置产品名（只能走广度档）"与
    #: ``targets_actual.actual_tier == "precision"``，两句话互相打脸，
    #: 报告读者只会被绕进去。
    #:
    #: 所以 subject 把"同一件事"标出来，由 :func:`ohos_audit.core.final_degradations`
    #: 在<b>输出</b>时只留最后一条。``None`` = 这条记录各自独立，不与任何别的
    #: 记录合并（绝大多数降级如此：缺一个工具就是缺一个工具，重复记的是不同的事）。
    #: 值由知道语义的调用方给，形状是 ``"<层>/<域>/<对象>@<版本>"``，见
    #: :func:`ohos_audit.l1_build.degradation.build_subject`。
    subject: str | None = None
    #: 已被 :meth:`ohos_audit.core.DegradationLog.retract` 撤销：这件事后来做成了。
    #:
    #: 撤销<b>只影响输出</b>，不影响诊断。它不进 ``items``（报告、控制台、总账
    #: 都看不到它），但留在 ``events`` 里并带着这个标记——"第一次为什么没成"
    #: 是排查时最要紧的一句话，而"最终是什么状态"是报告里最要紧的一句话。
    #: 两者不该共用一条记录，也不该为了其中一条而牺牲另一条。
    retracted: bool = False


class StepMetrics(Base):
    """单次步骤的代价。

    字段刻意与交付件 5（工具性能说明）对齐——
    埋点的产出直接就是交付物，不额外写一次。
    """

    wall_time_s: float
    peak_rss_mb: float
    cpu_time_s: float = 0.0
    llm_tokens: int = 0
    llm_cost_usd: float = 0.0
    extra: dict[str, float] = Field(default_factory=dict)


class StepResult(Base):
    """<b>所有层</b>统一的主入口返回类型。

    第一性：统一返回类型 = 统一埋点 = 交付件 5 自动产出。
    每层发明自己的返回结构，最后没人能拼出性能报告。
    """

    layer: str
    stage: str
    artifacts: dict[str, ArtifactRef] = Field(default_factory=dict)
    degradations: list[Degradation] = Field(default_factory=list)
    metrics: StepMetrics


# ============================================================ 外部命令

#: ``describe()`` 单条诊断的字符上限。
#:
#: 第一性：``describe()`` 的输出会原样进 ``Degradation.error``，
#: 而降级记录会进交付报告。编译器/sanitizer 的输出动辄几十万字符，
#: 且**可以完全没有换行**（一条超长的模板报错就是一行）。
#: 不设上限的话，一份 2 MB 的输出会原样塞进报告的那个字段——
#: 报告从"能看"变成"打不开"。取 300 是因为它足够放下
#: 一条完整的编译错误首行，又远比任何报告字段该有的长度小。
_MAX_DESCRIBE_CHARS = 300


class CommandResult(Base):
    """一次外部命令调用的结果。

    第一性：``missing`` 与"跑失败"必须分开记。
    「工具没装」和「工具跑了但退出码非 0」在降级链里是两件不同的事：
    前者说明这台机器不具备该能力，只能换一档；
    后者说明这次输入有问题，换参数重试仍可能成功。
    把两者折成同一个 ``returncode != 0``，降级链就会把「命令写错了」
    误判成「不具备该能力」，于是明明能出精度档的仓被降成广度档。
    """

    argv: tuple[str, ...]
    missing: bool = False  # 可执行文件根本没找到
    returncode: int = 0
    stdout: str = ""
    stderr: str = ""

    @property
    def ok(self) -> bool:
        """工具存在<b>且</b>退出码为 0。

        ``missing`` 一定要单独排除：找不到的可执行文件也会让
        ``returncode`` 停在默认值 0 上，只看退出码会把「没跑」
        读成「跑成功了」——这正是本项目最想避免的静默失效。
        """
        return not self.missing and self.returncode == 0

    def describe(self) -> str:
        """一句话说清这次调用怎么了，直接进降级记录的 ``error`` 字段。

        两处细节都是踩过的坑：

        1. **先 strip 再挑流**。写成 ``self.stderr or self.stdout`` 时，
           一个只含空白的 stderr（编译器退出前打了个换行）是真值，
           于是它胜出、再 strip 成空串，最后报成"（无输出）"——
           而 stdout 里的那条真实诊断被丢掉了。降级记录说"无输出"
           而实际有输出，是报告里最坏的一种谎话：它让人不去查。
        2. **截断到上限**。见 ``_MAX_DESCRIBE_CHARS``。
        """
        if self.missing:
            tool = self.argv[0] if self.argv else "(空 argv)"
            return f"未找到可执行文件：{tool}"
        stream = self.stderr.strip() or self.stdout.strip()
        lines = [ln.strip() for ln in stream.splitlines() if ln.strip()]
        tail = lines[-1] if lines else "(无输出)"
        if len(tail) > _MAX_DESCRIBE_CHARS:
            tail = f"{tail[:_MAX_DESCRIBE_CHARS]}…（已截断，原长 {len(tail)} 字符）"
        return f"退出码 {self.returncode}：{tail}"


@runtime_checkable
class CommandRunner(Protocol):
    """外部命令的<b>契约</b>。

    第一性：这个协议存在的唯一理由是「工具不存在是常态」。
    L0/L1 要在没装 gn/ninja/codeql/semgrep 的机器上照样跑完并出报告，
    所以调用方只依赖这个协议：生产塞 ``SubprocessRunner``，
    测试塞一个按脚本回话的假实现。

    契约里最重要的一条是<b>永不抛异常</b>——它是整条降级链的地基，
    地基自己先炸的话，「降级」就退化成异常传播，
    而异常传播的终点是整批流水线停摆。
    """

    def which(self, name: str) -> str | None:
        """工具在不在 ``PATH`` 上；返回绝对路径，找不到返回 None。"""
        ...

    def run(
        self,
        argv: Sequence[str],
        *,
        cwd: str | Path | None = None,
        timeout: float | None = None,
        env: dict[str, str] | None = None,
    ) -> CommandResult:
        """跑一条命令，把「失败」编码进返回值而不是抛出来。"""
        ...


# ============================================================ L0 攻击面建模


class EntryType(StrEnum):
    """OpenHarmony 的外部攻击面收敛为四类。"""

    IPC = "IPC"  # MessageParcel / IRemoteBroker
    NAPI = "NAPI"  # ArkTS -> C++
    NET = "NET"  # softbus 报文 / socket
    CONFIG = "CONFIG"  # 系统参数 / 配置文件 / getenv


class CallMatch(Base):
    """规则的匹配方式。

    第一性：规则必须用<b>语义模式</b>表达（调用关系、类型关系），
    不能用<b>文本模式</b>表达（函数名字符串）。
    写 ``MessageParcel::ReadString`` 这个名字，OHOS 换个版本就失效；
    写"在 IRemoteBroker 子类中、参数为 MessageParcel& 的方法"才稳定。
    """

    receiver_type: str  # 如 "MessageParcel*"
    method: str
    required_params: int | None = None


class GuardScope(Base):
    """权限校验的<b>存在性判断</b>作用域。

    第一性：两个方向的错误代价严重不对称——
      判"已校验"判宽了 → 漏报（假阴性），丢分但可控
      判"已校验"判窄了 → 海量误报，直接扣分且拖垮 L3/L4 的预算
    所以默认取保守值：宁可多认作"已校验"。
    """

    same_branch: bool = True
    upstream_depth: int = 3  # 调用链上游 N 层
    entry_level: bool = True  # 是否认入口处的校验


class GuardedOp(Base):
    """一个"敏感操作"的判定依据。OHOS-SA-001 的核心难点就在这里。"""

    description: str
    match: CallMatch


class PatternSpec(Base):
    """一条语义缺陷模式 —— 本系统最核心的资产。"""

    id: str  # 如 "OHOS-SA-001"
    semantics: str  # 人话描述缺陷语义
    cwe: str
    query: str | None = None  # CodeQL 源码：L0 只声明，L2 才执行
    #                          第一性：让 L0 保持声明式，不掺可执行逻辑
    sensitive_ops: list[GuardedOp] = Field(default_factory=list)
    required_guard: list[str] = Field(default_factory=list)  # sanitizer 词表
    guard_scope: GuardScope = Field(default_factory=GuardScope)
    provenance: Literal["L0-a", "L0-b"]  # ★ 保底开关的依据

    # 规则自身的回归锚点，由 L5 的公告库填充
    positive_commit: str | None = None  # fix^，必须报
    negative_commit: str | None = None  # fix，必须不报


class SourceSpec(Base):
    """污点源定义。"""

    id: str  # 如 "IPC_READ_STRING"
    match: CallMatch
    entry_type: EntryType
    cwe_relevance: list[str] = Field(default_factory=list)
    provenance: Literal["L0-a", "L0-b"] = "L0-a"


class SinkSpec(Base):
    """危险汇点定义。"""

    id: str
    match: CallMatch
    cwe_relevance: list[str] = Field(default_factory=list)
    provenance: Literal["L0-a", "L0-b"] = "L0-a"


# ============================================================ 验收判据
#
# 两条 §L1 判据的落盘形态。放 core 的理由见 ``core.acceptance`` 的模块
# docstring：判据的输入与消费者分居三层，放任何一层都要跨层 import。


class PrecisionCoverage(Base):
    """§L1 判据 1 的落盘形态：精度档实际达成 / L0 推荐清单。

    分子分母分列，而不是只留一个 ``rate``：报告读者要能顺着
    ``requested``/``achieved`` 两个仓名列表查下去，看是哪几个仓
    没落到精度档。只给比例的话，这个数就只能被相信，不能被核对。
    """

    requested: list[str] = Field(default_factory=list)  # L0 推荐进精度档的仓
    achieved: list[str] = Field(default_factory=list)  # 实际落在精度档的仓
    rate: float = 1.0
    target: float = 0.8
    meets_target: bool = True
    note: str = ""


class DualVersionSample(Base):
    """一次 fix^/fix 双版本构建的结论 —— 判据 3 的样本。

    ``ok`` 由**产出这一对的那一层**判定（``build_variants`` 已经校验过
    两侧都建出了二进制、且建的是不同提交的两份代码），这里只记录结论与
    理由。判定的规则不在这里重写一遍：两份规则迟早会对不上，而对不上的
    表现是"成功率"与"能不能做差分验证"给出相反的答案。
    """

    label: str  # finding_id 或仓库名，用于把失败样本指出来
    ok: bool
    reason: str = ""


class DualVersionSamples(Base):
    """``DualVersionSample`` 的列表容器（落盘用）。"""

    items: list[DualVersionSample] = Field(default_factory=list)


class DualVersionRate(Base):
    """§L1 判据 3 的落盘形态：``build_service`` 对 fix^/fix 的构建成功率。

    ``failures`` 逐条留原因而不是只留计数：这一层的价值在于回答
    "这批样本为什么建不出来"，一个 ``rate=0.4`` 回答不了任何问题。
    """

    attempted: int = 0
    succeeded: int = 0
    rate: float = 1.0
    target: float = 0.9
    meets_target: bool = True
    failures: list[str] = Field(default_factory=list)
    note: str = ""


class TargetPlan(Base):
    """L0 → L1 的接口。

    注意语义：L0 只给<b>建议</b>，不做决定。
    一个仓库再高价值，若 GN 构建跑不通也只能留在广度档——
    L0 不该知道构建细节，L1 不该重新做优先级判断。
    """

    repo: str
    priority_score: float
    precision_tier: bool  # L0 的建议，非决定
    breadth_only: bool = False
    smoke_cves: list[str] = Field(default_factory=list)
    entry_types: list[EntryType] = Field(default_factory=list)
    #                                ↓ L1 回填：实际进了哪一档
    actual_tier: Literal["precision", "breadth", "lexical"] | None = None


class TargetTable(Base):
    """``TargetPlan`` 的列表容器 —— L0 靶标表的落盘形态。

    第一性：裸 ``list`` 不能进 ``put_json``，而逐条落盘会让
    「这一批靶标是一个整体」这件事在产物里消失——L1 消费时
    无从判断读到的是完整表还是半截表。包一层模型还顺带把
    模型名写进自描述头部，反序列化时能校验对不对得上。
    """

    plans: list[TargetPlan] = Field(default_factory=list)


# ============================================================ L1 构建服务


class Instrument(Base):
    """SINK_HIT 探针的插入位置。

    第一性：探针必须插在<b>真实编译出的 sink 实现</b>里。
    PoC-GYM 揭示的头号假成功模式是"mock 掉被调用库而不真正调用"，
    探针若可被 harness 里的桩函数满足，就等于没有防护。
    """

    file: str
    line: int
    symbol: str


class CompileConfig(Base):
    """某个源文件在**它自己的构建系统里**被编译时用的配置。

    第一性：harness 是把目标 ``.c/.cpp`` ``#include`` 进同一个翻译单元来编的，
    所以它必须沿用那份源码在真实构建里的预处理器配置。少了它，任何
    "头文件里按 ``#if HAVE_xxx`` 选系统头"的仓库（mksh 的 ``sh.h`` 是
    ``#if HAVE_TERMIOS_H`` → ``<termios.h>`` / ``<termio.h>``；OHOS 的
    ``config.h`` 同理）都会在 ``-I`` 找得到头文件之后**仍然编不过**，
    而报错是 ``fatal error: 'termio.h' file not found`` 这种看起来像
    "环境缺头文件"的样子——排查方向会被整个带偏。

    ``flags`` 只保留**预处理器/搜索路径**类的开关（``-D``/``-U``/``-I``/
    ``-isystem``/``-include``/``-std=`` …），且相对 ``-I`` 已按
    ``directory`` 解析成绝对路径。理由有两条：

      ① 代码生成类开关（``-O2``/``-fstack-protector-strong``）由 harness
         编译自己定，不由仓库定——harness 的优化级是**被 fuzz 的那份代码**
         的优化级，改它等于换了个被测程序。
      ② 编译器专属开关会直接让另一个编译器报 "unknown argument"
         （实测：GCC 的 ``-malign-data=abi`` 在 ``clang++`` 上是硬错误），
         而这条报错与"harness 写错了"长得一样。allowlist 比 blocklist 稳。

    ``directory`` 是构建时的工作目录，编译方据此解析仓库里的相对路径。
    """

    directory: str = ""
    flags: tuple[str, ...] = ()

    @property
    def macro_flags(self) -> tuple[str, ...]:
        """``flags`` 里**与路径无关**的那部分：``-D`` / ``-U`` / ``-std=``。

        用于把配置搬到**另一棵树**上编译的场景（L4 的差分：同一份 harness
        要编到 fix^ 与 fix 两个快照上）。搜索路径不能跟着搬——compdb 里的
        ``-I`` 指向工作区检出，搬进快照会变成"从另一棵树里搜头文件"，
        混进两个版本的声明而编译照样成功，比编译失败危险得多。

        这是启发式，不是等价变换：两侧快照没有各自的 compdb，只能假设
        "平台宏（``-DHAVE_TERMIOS_H=1`` 这类）在两个相邻提交间不变"。
        假设错了的后果是差分编译失败 ⇒ 判无结论并退回行容差（见
        ``l4_poc.channel_a.differential``），是个**响的**降级，不会伪造通过。
        """
        return tuple(
            flag for flag in self.flags
            if flag.startswith(("-D", "-U", "-std="))
        )


class CompileUnit(Base):
    """同仓里**另一个翻译单元**，连带它自己那份编译配置。

    第一性：``CompileConfig`` 解决的是"这份源码看到的世界"，而它只够编**一个**
    文件。可一个真实的 C/C++ 程序总是多翻译单元的，目标函数引用的东西
    大半不在它自己那个文件里——于是"把目标文件 ``#include`` 进 harness"
    这条路在**头文件没有 include guard** 的仓里是**死路**：

      · 只 include 目标文件 ⇒ 链接期一堆 ``undefined reference``；
      · 顺着报错把每个提供者都 include 进来 ⇒ ``sh.h`` 被第二次展开，
        报 ``redefinition of enumerator``。

    实测（2026-10-10，mksh CVE-2025-25218）：LLM 在这两条路之间来回震荡，
    5 次尝试全部 ``compiled=False``，而**两条路各自都对，缺的是第三条**——
    兄弟文件不该被 ``#include``，该被**单独编译再链接**。这也是真实构建
    系统一直在做的事。

    所以本模型存在：把"这个仓还有哪些翻译单元、各自怎么编"作为数据交给
    编译方，让它能做真实构建做的事。谁提供它见
    ``l1_build.context.compile_units``（数据源是 L1 的 compdb）。

    ``source`` 是**绝对路径**：编译方的工作目录不一定是仓库根，相对路径
    会在"编译这个单元"时解析到别处，而那种错看起来像"这个文件不存在"。
    """

    source: str
    config: CompileConfig = Field(default_factory=CompileConfig)


class BuildRequest(Base):
    """构建请求。

    第一性：``commit`` 可以是<b>任意历史提交</b>，不只是 HEAD。
    L4 通道 B 要构建 fix^/fix，L7 基准集要构建约 225 个历史快照。
    这是本层最容易低估的地方。
    """

    repo: str
    commit: str
    target: str = "arm64"
    tier: Literal["precision", "breadth"] = "precision"
    sanitizers: list[str] = Field(default_factory=list)  # 通道 A: ["address"]
    instrument: list[Instrument] = Field(default_factory=list)  # 通道 B
    patch: str | None = None  # L6：打补丁后重建
    #: 构建哪一份代码。留空时取 ``workspace.repos/<repo>``。
    #:
    #: 第一性：``repo`` 说的是"哪个仓库"，不是"哪一份代码"。历史提交与
    #: L5 物化出的 fix^ 快照必须显式指到这里，否则构建的是工作树当下
    #: 那一份，而结果会被贴上 ``commit`` 的标签。这一条由
    #: ``l1_build.checkout.verify_checkout`` 强制，不靠调用方自觉。
    #:
    #: 与下面 ``companions`` 的分工：这个字段说的是<b>建哪一份代码</b>
    #: （输入，显式指定时优先）；``companions`` 说的是<b>还要看见哪些仓</b>。
    #: 两者都影响最终交给 CodeQL 的 ``--source-root``，合成规则见
    #: ``l1_build.compdb.source_root_for``。
    source_root: str | None = None
    #: 构建环境镜像。给了就在容器内构建，``BuildResult.image_digest``
    #: 记录它解析出的 digest；留空 = 宿主机构建，此时没有可比的环境标识，
    #: 差分验证必须自己拒绝（见 ``l4_poc.channel_b.build_variants``）。
    image: str | None = None
    #: 建库时必须<b>一并放进 source-root</b> 的依赖仓（仓名，不含路径）。
    #:
    #: 第一性：OpenHarmony 的类型定义与使用方分居不同仓库——``MessageParcel``
    #: 定义在 ``communication_ipc``、``sptr`` 在 ``commonlibrary_c_utils``，
    #: 而使用方遍布所有仓。CodeQL 解析不到类型时，相关规则<b>一条都不命中
    #: 而且不报错</b>（实测：同一份代码、同一条 SA-002，单仓库 0 条、
    #: 三仓联合库 14 条）。所以"带哪些依赖仓"是结果的一部分，必须显式声明，
    #: 不能靠约定。
    #:
    #: 空列表 = 不加依赖仓。此时 ``--source-root`` 就是 ``source_root``
    #: （或默认的 ``<data_root>/repos/<repo>``）。
    companions: list[str] = Field(default_factory=list)
    #: 这个仓怎么构建（shell 文本，在仓库根目录里执行）。留空时走
    #: ``l1_build.compdb.build_precision`` 的默认形态
    #: （``./build.sh --product-name <product> --ccache``）。
    #:
    #: 第一性：**构建方式是环境知识，工具推断不出来**。把它写死成
    #: OpenHarmony 的产品级构建，会让所有"自带构建脚本但不算产品"的仓
    #: 永远进不了精度档 —— 而它们进不了的表现是降级成广度档，
    #: 在账本上和一"这个仓本来就编不了"完全一样。默认值取 None
    #: 而不是空串：空串是一个合法的（会失败的）命令，`None` 才是"没给"。
    #: 服务层会回落到 ``cfg.l1.build_scripts[repo]``。
    build_script: str | None = None


class BuildResult(Base):
    status: Literal["ok", "degraded", "failed"]
    binary: str | None = None
    compdb: str | None = None
    degraded_to: str | None = None  # "build_mode_none" | "lexical"
    log_ref: ArtifactRef | None = None
    # 差分验证的正确性锚点：两次构建必须同镜像同参数
    #
    # 只有<b>真的在镜像内构建</b>时才填（`BuildRequest.image` → 容器内跑），
    # 值是运行时解析出的镜像 digest，不是标签。宿主机构建时保持 None：
    # 拿一个自己都证明不了的值当锚点，比留空危险得多。
    image_digest: str | None = None
    #: 本次构建<b>实际</b>用的提交，由 L1 校验完工作树后回填（不是
    #: ``BuildRequest.commit`` 的转抄）。``None`` = 未能证明 —— 没有 git、
    #: 不是仓库、或工作树有未提交修改。
    #:
    #: 第一性：``image_digest`` 证明的是"除被测代码外完全一致"的<b>环境</b>
    #: 那一半，这个字段证明的是<b>代码</b>那一半。少了它，两次发生在同一
    #: 个符号链接目录上的构建会显得"环境一致、参数一致"，而它们构建的
    #: 可能是同一份代码 —— 差分验证于是在零差异上得出差异结论。
    built_commit: str | None = None
    toolchain_fingerprint: str | None = None
    #: 本次建库<b>实际使用的</b> source-root（联合建库时是 staging 目录，
    #: 单仓时就是仓库目录）。
    #:
    #: 第一性：没有这个字段，产物就无法自证"这次建库带上了依赖仓"——
    #: 而"没带上"与"带上了但没有命中"在结果上完全一样（都是 0 条）。
    #: L2 也依赖它决定自己的 ``--source-root``（L1 与 L2 是两个平行的
    #: 建库者，L2 不读 L1 的库，只读这个路径）。
    source_root: str | None = None
    #: 精度档实际执行的构建命令。L2 的精度档需要它（``--command``），
    #: 复用 L1 已经跑过的那一次，而不是再猜一遍。
    build_command: str | None = None
    flags: list[str] = Field(default_factory=list)
    #: 这次构建是否足以支撑 PoC 产出。只有真编译出二进制、有 compdb
    #: 的精度档才算 ``True``；广度档（免构建建库）与词法档都不具备。
    #:
    #: 第一性：这个字段是「本仓进了哪一档」的<b>唯一</b>依据
    #: （见 ``l1_build.degradation.mark_unverifiable`` 与
    #: ``l1_build.main`` 里的 ``"precision" if result.poc_capable else "breadth"``）。
    #: 它一旦填错，报告里的精度档覆盖率就是假的——所有产物都齐全、
    #: 格式合法、话术说得通，只有这一个数是假的。默认取 False 是刻意的：
    #: 忘了显式表态时按「不具备」处理，宁可少报也不虚报。
    poc_capable: bool = False


@runtime_checkable
class BuildService(Protocol):
    """构建服务的<b>契约</b>。

    第一性：L4/L6/L7 只应该依赖这个契约，而不是 L1 的具体实现类。
    否则包依赖方向就反了——上层 import 下层的具体类型，
    换实现（比如从本地构建换成远程构建机）要改三处。

    实现在 ``ohos_audit.l1_build.service.OHOSBuildService``。
    """

    def build(self, req: BuildRequest) -> BuildResult:
        """构建任意 ``(repo, commit, target)`` 组合。

        ``commit`` 可以是任意历史提交，不只是 HEAD——
        L4 通道 B 要构建 fix^/fix，L7 基准集要构建约 225 个历史快照。
        """
        ...


class ContextBundle(Base):
    """给 L3 组装 prompt 用的上下文包。

    第一性：``path_funcs`` 必须是<b>完整函数体</b>，不能是片段。
    这是决定 L3 判定质量的第一因素，比换模型重要得多。
    超 token 预算时的降级方式是"用调用子图聚合"，<b>不是截断</b>。
    """

    finding_id: str
    source: Loc
    sink: Loc
    path_funcs: list[str] = Field(default_factory=list)  # 完整函数体
    neighbors: list[str] = Field(default_factory=list)  # 路径不足时补充
    compdb_entry: str | None = None
    token_estimate: int = 0  # 供 L3 做超限降级决策


# ============================================================ L2 数据流分析


class HeuristicLead(Base):
    """待复核的源码线索；特定机制可转为不完整路径 Finding，仍非已验证漏洞。"""

    lead_id: str
    repo: str
    mechanism: str
    location: Loc
    suggested_cwes: list[str] = Field(default_factory=list)
    rationale: str
    limitations: str = "仅为源码启发式；未证明可达性、运行时行为或漏洞存在"


class HeuristicLeads(Base):
    items: list[HeuristicLead] = Field(default_factory=list)
    files_scanned: int = 0
    issues: list[str] = Field(default_factory=list)
    truncated: bool = False


class Finding(Base):
    """一条原始告警。"""

    finding_id: str  # 位置查询按 sink 定键；路径查询按 source/sink 配对定键，跨次稳定
    repo: str
    query_id: str
    query_kind: Literal["problem", "path-problem", "unknown"] = "unknown"
    cwe: str
    source: Loc
    sink: Loc
    path: list[Loc] = Field(default_factory=list)  # ★ 完整中间路径
    severity: Severity = Severity.MEDIUM
    #                                  ↑ L3 靠 path 取上下文；空了它就判不了

    #: 来自哪一档分析。进 L3 前必须知道这个 ——
    #: <b>广度档（免构建提取）对编译型语言不追踪跨过程数据流</b>，
    #: 它产出的污点路径是不可信的，据此生成的 PoC 基本都会失败。
    #:
    #: ``"diff"``：**不是分析档，是"复现已知 CVE"这一路输入**（见
    #: ``l2_dataflow.diffanchor``）。它单独成一档而不是并进 ``precision``，
    #: 因为下游有多处拿 ``tier == "precision"`` 当"这条是精度档真分析出来的"
    #: 用（如 L7 的精度档覆盖率）。并进 precision 会让那一类指标把
    #: "从补丁抄下来的锚点"算成"工具自己分析出来的"——那正是本项目最忌讳的
    #: 假证据形态，而且**不会报错**。
    tier: Literal["precision", "breadth", "lexical", "diff"] = "precision"

    #: 污点路径是否完整。广度档下常为 False。
    path_complete: bool = True

    #: 差分锚点专属：**修复补丁在这个位置改了什么**（统一的 ``-``/``+`` 行）。
    #: 只有 ``tier == "diff"`` 且有补丁可读时才非空。
    #:
    #: 为什么必须带着它进 L4：差分锚点的定义就是"复现**已知** CVE"，而补丁
    #: 本身写着这个缺陷的**触发前提**——``if (name == NULL) return NULL;``
    #: 直接说明"传 NULL 进来就会崩"。少了这一段，L4 只能看着函数签名猜要喂
    #: 什么，而随机数据几乎必然先撞上别的崩溃点。实测（2026-10-10，mksh
    #: CVE-2025-25218）：模型写了个**很合理**的 harness——把输入拷进非空
    #: 缓冲再调 ``findcom``——于是崩在 ``ktenter`` 的空哈希表上（重命名
    #: ``main`` 后 ``ksh_init`` 没跑，全局表是零值），签名与 sink 对不上，
    #: 5 次尝试全部作废。它缺的不是能力，是那一条前提。
    #:
    #: <b>只有 L4 拿得到它。</b>L6 的活是**写**补丁，把参考补丁喂过去等于让它
    #: 抄答案，产出的"工具生成了修复"就成了假证据——这条边界不能松。
    fix_hunk: str = ""


# ============================================================ L3 剪枝


class Decision(StrEnum):
    KEEP = "keep"
    DROP = "drop"
    UNCERTAIN = "uncertain"


class RuleStats(Base):
    """单条规则的实测统计。

    第一性：样本量太小的规则<b>不给结论</b>，标 insufficient_data 并保守保留。
    用 3 个样本算出来的"精度 100%"是没有意义的。
    """

    tp: int = 0
    fp: int = 0
    measured_precision: float | None = None
    insufficient_data: bool = False
    min_samples: int = 10

    def compute(self) -> RuleStats:
        total = self.tp + self.fp
        if total < self.min_samples:
            return self.model_copy(
                update={"insufficient_data": True, "measured_precision": None}
            )
        return self.model_copy(update={"measured_precision": self.tp / total})


class SuppressionTable(Base):
    """第一级剪枝的依据表。

    第一性：这张表必须由 L7 基准集<b>实测生成</b>，不是抄文献经验值。
    文献数字只能作为起点，OpenHarmony 上的真实精度要自己测。
    """

    disable: list[str] = Field(default_factory=list)  # 精度极低 → 直接关
    demote_to_seed: list[str] = Field(default_factory=list)  # 只作上下文种子
    keep: dict[str, RuleStats] = Field(default_factory=dict)
    generated_at: str = ""
    source_benchmark: str = ""


class TriageVerdict(Base):
    """L3 → L4 的判定结果。"""

    finding_id: str
    decision: Decision
    confidence: float = Field(ge=0.0, le=1.0)
    reasoning: str
    # 第一性：drop 时必须能定位到<b>具体行</b>，否则事后无法审计这条判定
    blocking_evidence: str | None = None
    preconditions: list[str] = Field(default_factory=list)
    suggested_cwe: str = ""
    #: SA 结构性告警的特权级（由 L3 判定回填；IPC 数据流留空）。
    operation_level: str = ""
    #: 这条 uncertain 是**模型判过之后**仍不确定，还是**压根没调用模型**产生的
    #: 占位值。第一性：``uncertain`` 只说了"结论悬"，没说"判定发生过"——
    #: 而这两件事的下游处置相反：前者要转人工复核，后者是整层降级、下游
    #: 本就不该把它当成一次剪枝尝试。此前 ``apply_thresholds`` 收到 ``judged``
    #: 只用它把 decision 压成 uncertain、随即丢弃，于是"判过但不确定"与
    #: "没判"在 l3_verdicts 产物里**逐字段完全相同**，报告读到 56 条 uncertain
    #: 无从分辨它是剪枝结论还是空壳。默认 True 保证既有产物向后兼容。
    judged: bool = True
    #                              ↓ L4 回填（数据回边，非控制流）
    confirmed_by_execution: bool = False


# ============================================================ L4 PoC


class Channel(StrEnum):
    A_FUZZING = "A_fuzzing"
    B_DIFFERENTIAL = "B_differential"


class PoCStatus(StrEnum):
    VERIFIED = "verified"
    CRASH_OBSERVED = "crash_observed"
    UNVERIFIED = "unverified"
    FLAKY = "flaky"
    GIVE_UP = "give_up"


#: 内存与整数类 CWE → 走通道 A。其余（含 CWE 缺失）→ 通道 B。
#: 第一性：分派必须确定性，不得交给 LLM——分派错误会让整类漏洞
#: 静默地走错通道，而且不可复现。
MEMORY_CWES: frozenset[str] = frozenset(
    {
        "CWE-787",  # 越界写
        "CWE-125",  # 越界读
        "CWE-416",  # UAF
        "CWE-476",  # 空指针解引用
        "CWE-190",  # 整数溢出
        "CWE-120",  # 经典缓冲区溢出
        "CWE-122",  # 堆缓冲区溢出
        "CWE-415",  # double free
    }
)


def dispatch_channel(cwe: str | None) -> Channel:
    """由 CWE 确定性映射到验证通道。

    第一性：这是纯函数，不依赖任何状态，因此可以<b>在 L4 动工前就写完并测完</b>。
    CWE 缺失时默认走 B：差分验证对内存类同样有效，而签名比对对语义类完全无效，
    所以 B 是更保守的选择。
    """
    if cwe and cwe in MEMORY_CWES:
        return Channel.A_FUZZING
    return Channel.B_DIFFERENTIAL


class PoCShape(StrEnum):
    """PoC 的<b>形态</b> —— 与通道正交（见 ``ARCHITECTURE_DETAILED.md`` §PoC 形态）。

    第一性：通道说的是"用什么 oracle 判成功"（A 签名 / B 差分），
    形态说的是"在多大的系统里复现"（单元 / 组件 / 整机）。
    同一个漏洞可以走通道 A 而形态是组件级，也可以走通道 B 而形态是单元级。
    把两者混成一个字段，就会出现"通道 A 就等于单元级"这种错误绑定，
    于是组件级 PoC 永远排不进计划，覆盖率也永远只有形态 1 那一档。

    形态 3（整机）只有在真机/镜像可用时才做得到；拿不到时它必须变成
    一条具名降级（``poc_shape_degraded``），而不是悄悄按形态 1 交差。
    """

    UNIT = "unit"  # 形态 1：单元级 harness
    COMPONENT = "component"  # 形态 2：组件级（拉起 SA / 服务）
    SYSTEM = "system"  # 形态 3：整机（真机或完整镜像）


#: 提权类 CWE → 形态 3。这类漏洞的"影响证明"必须是跨权限边界的，
#: 单元级 harness 证明不了提权，只能证明"这个函数有 bug"。
PRIVILEGE_CWES: frozenset[str] = frozenset(
    {
        "CWE-269",  # 权限管理不当
        "CWE-250",  # 不必要的权限执行
        "CWE-862",  # 缺少授权
        "CWE-863",  # 授权不正确
        "CWE-732",  # 关键资源权限分配错误
    }
)

#: 组件级信号：命中这些词说明漏洞在 SA/IPC 边界上，
#: 单元级 harness 复现不了真实的调用者/被调用者关系。
COMPONENT_MARKERS: frozenset[str] = frozenset(
    {
        "ipc",
        "saprofile",
        "samgr",
        "sa_",
        "_sa",
        "systemability",
        "napi",
        "ani_",
        "ipcani",
    }
)


def select_shape(finding: Finding) -> PoCShape:
    """由 finding 的 CWE 与位置确定性地选出 PoC 形态。

    第一性：与 ``dispatch_channel`` 一样是<b>纯函数</b>，不得交给 LLM——
    形态选择决定了要申请多少资源（整机镜像 vs 一次 dlsym），
    让模型决定等于让成本不可预测、且不可复现。

    判定顺序（先窄后宽）：提权类 → 形态 3；命中 IPC/SA 组件信号 → 形态 2；
    其余 → 形态 1。顺序不能反：一条提权漏洞如果又落在 IPC 上，
    形态 3 才是它够得着真实影响证明的地方。

    >>> from ohos_audit.core import Finding, Loc
    >>> f = Finding(finding_id="f", repo="r", query_id="q", cwe="CWE-787",
    ...             source=Loc(file="a", line=1), sink=Loc(file="a", line=2))
    >>> select_shape(f).value
    'unit'
    """
    if finding.cwe and finding.cwe in PRIVILEGE_CWES:
        return PoCShape.SYSTEM
    haystack = " ".join(
        str(part).lower()
        for part in (
            finding.query_id,
            finding.sink.func,
            finding.sink.file,
            finding.source.file,
        )
        if part
    )
    if any(marker in haystack for marker in COMPONENT_MARKERS):
        return PoCShape.COMPONENT
    return PoCShape.UNIT


class Signature(Base):
    """sanitizer 签名三元组。

    行号只作参考（内联与宏展开会导致偏移），比对以
    "函数名 + 错误类型"为主。
    """

    error_type: str
    func: str
    line: int | None = None
    #: 这份签名是否**带符号** —— 即是否从栈帧里拿到了 ``func:line``。
    #:
    #: 第一性：ASan 自己不带符号化器。拿不到外部 llvm-symbolizer 时，栈帧只
    #: 剩 ``#0 0x... (/out/harness+0x...)``，解析结果是一个只有错误类型、
    #: 没有函数名也没有行号的"三缺二"签名。它与"真的解析到了这样一个崩溃"
    #: 在旧模型里长得完全一样（都是 ``func=""``）—— 而"没拿到符号"是
    #: **测量缺口**，"崩在无名处"是**结论**，两者必须分得开。
    symbolized: bool = True
    #: 无符号时崩溃点的指纹：栈帧里的 ``模块+偏移``（如
    #: ``(/out/harness+0x4ce6c1)``）。有符号时为空。
    #:
    #: 它的存在理由只有一个：没有它，**不同的崩溃点在稳定性判据里长得一模
    #: 一样**（都渲染成 ``err||None``），于是 ``poc_stable_runs=5`` 会把
    #: "每次崩在不同地方"读成"五次完全一致"。``模块+偏移`` 对同一个崩溃点是
    #: 稳定的（实测同一二进制两次运行一致），据此仍能区分崩点在不在同一处。
    raw_frame: str = ""


class DifferentialResult(Base):
    """通道 B 的判据结果。

    第一性：语义类漏洞没有 sanitizer 信号（程序正常返回 0），
    所以唯一有效的 oracle 是"补丁前后行为必须不同"。
    """

    differs: bool
    sink_hit: bool
    behavior_vulnerable: str = ""  # 在 fix^ 上应"得手"
    behavior_fixed: str = ""  # 在 fix 上应"被拒"
    detail: str = ""


class SignatureCheck(Base):
    """通道 A 的<b>行容差</b>判据结论。

    第一性：从差分升为通道 A 的一级判据那一刻起，这一步就从"判据"降为
    "辅助信号"——但**没有**被删掉，因为两者证明的根本不是同一件事：

      · 差分证明"这个修复关掉了这个崩溃"（同一份 harness 编两遍，
        重放同一个 crash input，修复版不再崩）；
      · 行容差证明"崩溃点就是 finding 描述的那个 sink"。

    同根因可以有多个可达越界点（真实语料上实测：finding 报 sink 765、
    fuzzer 命中的是 742，两者都是长度字段不对账导致的读越界）。差分对
    这种情形是对的，而 ±5 容差是为内联/宏展开的行号漂移设计的，表达不了
    "同根因、不同点"。反过来，差分<b>不</b>能给 sink 归因背书——
    L6 的 ``patch_targets_sink`` 恰恰要看归因。所以两者必须都在产物里，
    谁也无法覆盖谁。
    """

    matched: bool
    tolerance: int = 0
    detail: str = ""


class DifferentialVerdict(StrEnum):
    """通道 A 的差分结论。三态，缺一不可。"""

    PASSED = "passed"
    FAILED = "failed"
    #: 差分给不出结论（无 fix 快照，或两侧压根编不出可比对的二进制）。
    #: **不是**"通过"：静默退化成通过是本层最该避免的失败。
    NOT_APPLICABLE = "not_applicable"


class HarnessDifferential(Base):
    """通道 A 的差分判据结果：同一份 harness 编两遍，重放同一个 crash input。

    与通道 B 的 ``DifferentialResult`` 刻意分开，不共用模型：

      · 通道 B 比的是**行为**（stdout / 退出码）且带 ``sink_hit`` 探针语义；
      · 通道 A 比的是**同一个输入在两侧崩不崩**，两侧由同一份 harness 源码
        在同一镜像里分别针对 fix^ / fix 快照编译。

    共用一个模型会让 ``sink_hit`` 在一处指"探针亮过"、在另一处指"崩在报出的
    sink 上"——同一个词两个意思，读报告的人无从分辨。
    """

    verdict: DifferentialVerdict
    vuln_snapshot: str = ""
    fixed_snapshot: str = ""
    vuln_crashed: bool = False
    fixed_crashed: bool = False
    #: 修复版也崩时它崩在哪 —— 判不通过的理由要能被复核，不能只有一句话。
    fixed_signature: Signature | None = None
    detail: str = ""


class PoCResult(Base):
    """L4 的产物契约。"""

    finding_id: str
    #: 这条 PoC 证明的是哪一类缺陷。L6 复跑补丁后二进制时要靠它取
    #: ``accepted_errors(cwe)`` —— 一个 CWE 下**合法**的 sanitizer 错误类型
    #: 不止一种（CWE-787 有 heap/stack/global 三种），只拿
    #: ``expected_signature.error_type`` 当判据会把"崩成另一种合法类型"
    #: 读成"没触发"，于是补丁被误判为修好了。
    #: 空串 = 上游没填（老产物）。消费方必须按"未知"处理，不得当作放行。
    cwe: str = ""
    channel: Channel
    #: 形态与通道正交（见 ``PoCShape``）。此前只有 ``channel``，于是
    #: "优先形态 1 的覆盖率"这条资源分配在产物里没有任何位置可记。
    shape: PoCShape = PoCShape.UNIT
    status: PoCStatus
    attempts: int = 0
    poc_dir: ArtifactRef | None = None  # 路径，不是内容
    # 通道 A 判据
    expected_signature: Signature | None = None
    actual_signature: Signature | None = None
    #: 行容差那一半（辅助信号，永远计算并记录）
    signature_check: SignatureCheck | None = None
    #: 差分那一半（一级判据；无 fix 快照时如实记 ``not_applicable``）
    harness_differential: HarnessDifferential | None = None
    # 通道 B 判据
    differential: DifferentialResult | None = None
    stable_runs: int = 0
    # 赛题备注 3/4 排除了纯 DoS，所以影响证明是<b>强制产物</b>
    impact_proof: str | None = None
    product_entry_verified: bool = False
    product_entry_detail: str = ""
    evidence_level: str = ""

    @property
    def is_verified(self) -> bool:
        return self.status is PoCStatus.VERIFIED


# ============================================================ L5 接地


class Evidence(Base):
    """CVE 编号必须携带的证据。

    第一性：LLM 幻觉 CVE 号是这整个方案里最容易翻车的地方，
    直接导致"CVE 获取准确性"硬伤。所以输出层必须能拒绝无证据的编号。
    """

    commit_hash: str | None = None
    advisory_url: str | None = None
    matched_feature: str = ""

    def is_backed(self) -> bool:
        return bool(self.commit_hash or self.advisory_url)


class ImpactRow(Base):
    """分支影响矩阵的一行。"""

    branch: str
    version_range: str = ""
    affected: bool
    basis: str = ""  # 判定依据，如"修复 commit <hash> 已合入"
    # 当前 ref 的完整提交哈希是复现矩阵所必需的；分支随后可能继续移动。
    ref_commit: str = ""
    ref_type: Literal["branch", "tag"] = "branch"


class Grounding(Base):
    """接地结果。"""

    finding_id: str
    cve_id: str | None = None  # None = 新发现漏洞
    evidence: Evidence = Field(default_factory=Evidence)
    cwe: str = ""
    #: CWE 是从哪一级来源得到的。顺序即优先级（见 ``l5_ground.cwe_arbiter``）：
    #: advisory（官方公告）> nvd（NVD 结构化字段）> query_tag（本项目的规则）
    #: > llm（L3 建议）。空 = 未判定。
    cwe_source: Literal["query_tag", "llm", "advisory", "nvd", ""] = ""
    impact_matrix: list[ImpactRow] = Field(default_factory=list)
    needs_human_review: bool = False  # CWE 三级不一致时置位


class SecurityTarget(Base):
    """从安全公告解析出的一条目标。

    第一性：公告字段固定、格式稳定，是<b>全项目投入产出比最高</b>的一段解析。
    同一份数据同时充当：靶标清单、评测基准、规则冒烟测试、扫描优先级依据。
    """

    cve_id: str
    repo: str
    component: str = ""
    # 公告<b>不含</b> CWE 字段，需从描述文本映射（L7 的重点实现项之一）。
    # 实测官方 225 条里字面写出 CWE 的是 0 条，所以这一列的现实来源是 NVD。
    cwe: str | None = None
    #: ``cwe`` 是从哪一级来源得到的。**必须与 ``cwe`` 一起记录**：
    #: 仲裁时公告优先于 NVD（见 ``l5_ground.cwe_arbiter``），若把 NVD 填的值
    #: 当成公告填的传下去，``Grounding.cwe_source`` 会谎报来源，
    #: 而"nvd"这一级在真实语料上会变成永远走不到的死分支。
    #: ``advisory`` = 公告正文里字面写出的编号；``nvd`` = NVD 结构化字段。
    cwe_source: Literal["advisory", "nvd", ""] = ""
    cvss: float | None = None
    affected_versions: list[str] = Field(default_factory=list)
    fix_commit: str | None = None
    description: str = ""
    # 公告中的原始链接（通常为 PR）；不能将 PR 编号直接用于快照构建。
    fix_urls: list[str] = Field(default_factory=list)
    # 相对于公告语料目录的来源路径；文件摘要在 AdvisoryCorpus.file_hashes 中。
    advisory_files: list[str] = Field(default_factory=list)


class SnapshotRecord(Base):
    """Auditable L5 snapshot pair consumed by L6/L7.

    ``snapshot_path`` keeps the original public field name for the vulnerable
    ``fix^`` checkout.  ``fixed_snapshot_path`` is its distribution-matched
    negative sample at ``fix``.  Both paths are detached, clean worktrees and
    both commits are immutable full hashes.
    """

    cve_id: str
    repo: str
    source_repo: str
    fix_commit: str = ""
    vulnerable_commit: str = ""
    parent_count: int = 0
    snapshot_path: str = ""
    fixed_snapshot_path: str = ""
    status: Literal["created", "reused", "skipped", "failed"]
    detail: str = ""


class TargetedScanTarget(Base):
    """One immutable ``fix^`` target handed back to the scan orchestrator."""

    cve_id: str
    repo: str
    cwe: str = ""
    vulnerable_commit: str = ""
    fix_commit: str = ""
    snapshot_path: str = ""
    status: Literal["ready", "skipped"]
    detail: str = ""


class TargetedScanPlan(Base):
    """L5 feedback payload consumed by the next L0/L1/L2 scan pass."""

    targets: list[TargetedScanTarget] = Field(default_factory=list)


# ============================================================ L6 补丁


class PatchFailure(StrEnum):
    """失败分流 —— 两类失败的修复方向完全不同。

    第一性：把它们混成一个"失败"回灌给 LLM，模型会朝错误的方向改。
    """

    COMPILE_FAILED = "compile_failed"  # 补丁写错了
    POC_STILL_TRIGGERS = "poc_still_triggers"  # 补丁没治本
    TOO_LARGE = "too_large"  # 重构式修改，可操作性差
    REGRESSION_FOUND = "regression_found"  # 重扫发现补丁引入新告警
    MAX_ATTEMPTS = "max_attempts"


class VerificationResult(Base):
    ok: bool
    failure: PatchFailure | None = None
    detail: str = ""
    compile_log_ref: ArtifactRef | None = None
    #: 补丁后复跑实际报出的 sanitizer 错误类型（空 = 没有报告）。判据的那一半。
    error_type: str = ""
    #: 行号/函数名比对的结论。**辅助信号**，不参与 ``ok`` 的判定 ——
    #: 打补丁本身会移动行号，拿它决定"补丁有没有修好"会把"没修好但位移"
    #: 的补丁判成通过。留在产物里是为了能复核"崩的还是不是同一处"。
    location_check: SignatureCheck | None = None


class PatchResult(Base):
    finding_id: str
    status: Literal["verified", "unverified", "give_up"]
    patch: str = ""  # git format-patch 格式
    line_count: int = 0
    attempts: int = 0
    #: 落盘这份 patch 里有几个 hunk 头的行数是**按正文重算**过的
    #: （见 ``l6_patch.generate._recount_hunks``）。0 = 模型自己写对了账。
    #:
    #: 第一性：``patch`` 是模型输出的**修订版**。不记下来的话，读产物的人
    #: 会把一份改过账的 diff 当成模型原样给的，于是"模型常写坏 hunk 头"
    #: 这个可改的毛病既看不见也数不出来。
    recounted_hunks: int = 0
    verification: VerificationResult | None = None
    reused_poc: ArtifactRef | None = None  # 复用 L4 的 PoC，不重造
    evidence_level: str = ""  # verified 或 crash_observed；不能混同产品入口证据


# ============================================================ L7 报告与基准


class CoverageRow(Base):
    """CWE 覆盖矩阵的一行。

    第一性：矩阵覆盖<b>全集</b>（为了能回答评委的任何追问），
    而闭环只处理<b>排序后的头部</b>（为了不变成无底洞）。两者用途不同。
    """

    cwe: str
    has_rule: bool = False
    has_query: bool = False
    bench_hits: int = 0
    real_hits: int = 0
    gap_priority: float = 0.0


class CoverageGap(Base):
    """待补的缺口工作项 —— L7 → L0 的回边载荷。

    第一性：这是<b>数据回边</b>，不是控制流回边。
    写成自动控制流会形成"补规则 → 重扫 → 又发现缺口"的无限循环。
    """

    cwe: str
    has_rule: bool
    has_query: bool
    gap_priority: float
    suggested_source: Literal["L0-a", "L0-b"]  # 建议用哪档补齐
    rationale: str = ""


class BenchmarkSplit(Base):
    """基准集的划分。

    第一性：校准集与留出集必须严格不相交，且留出集<b>只在最终验收时跑一次</b>。
    泄漏会让所有指标虚高——这是最隐蔽也最致命的一类错误。
    """

    calibration_cves: list[str] = Field(default_factory=list)
    holdout_cves: list[str] = Field(default_factory=list)
    calibration_samples: int = 0
    holdout_samples: int = 0
    calibration_by_cwe: dict[str, int] = Field(default_factory=dict)
    holdout_by_cwe: dict[str, int] = Field(default_factory=dict)
    ratio: float = 0.7
    seed: int = 0
    holdout_run_count: int = 0


class HoldoutLedger(Base):
    """跨运行持久化的留出集使用账本。

    ``BenchmarkSplit`` 描述某一轮怎样切分；本对象描述一条显式
    ``--prior-run`` 血缘上已经暴露过什么。两者不能合并：没有基准输入的
    中间运行仍必须把历史账本原样传下去，否则隔一轮就能把次数清零。
    """

    run_count: int = 0
    evaluated_split_hashes: list[str] = Field(default_factory=list)
    evaluated_cves: list[str] = Field(default_factory=list)


# ============================================================ 仓库分类


#: 内核 / 驱动仓库的命名前缀。OpenHarmony 的内核相关仓由 kernel/ 与
#: drivers/ 体系命名，与用户态仓在<b>验证手段</b>上分成两套：
#: 内核仓不做 CodeQL 数据流（跨内核态数据流要内核构建库，本工具不建），
#: 也不承诺 PoC（见 ``l4_poc`` 的显式放弃）。把它们在 core 里认出一次，
#: L2 与 L4 用同一份判据，避免两边各自维护前缀表而产生漂移。
KERNEL_REPO_PREFIXES = ("kernel_", "drivers_", "device_", "hdf_", "kernel")


def is_kernel_repo(repo: str) -> bool:
    """该仓库是否属内核/驱动体系。

    第一性：内核仓不是"难一点的目标"，而是<b>换了一套验证手段的目标</b>。
    用用户态的工具链去跑它，产出的每条 finding 都既无法验证又不可复现，
    报告却会照常计入覆盖率。所以识别必须发生在产出 finding <b>之前</b>。

    >>> is_kernel_repo("kernel_linux_5.10")
    True
    >>> is_kernel_repo("drivers_peripheral_display")
    True
    >>> is_kernel_repo("communication_dsoftbus")
    False
    """
    return repo.startswith(KERNEL_REPO_PREFIXES)


# ============================================================ 联合类型


#: 便于在做类型分派的地方统一引用
AnyVerdict = TriageVerdict
AnyPayload = dict[str, Any]
