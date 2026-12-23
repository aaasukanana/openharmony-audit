"""L2 层内部模型。跨层契约在 core.schemas。"""

from __future__ import annotations

from typing import Literal

from pydantic import Field

from ohos_audit.core import Base, Finding, SuppressionTable

#: ``diff`` 不是分析档：它是"从已知 CVE 的修复差分反推靶点"那一路输入的档位
#: （见 ``.diffanchor``）。与 ``core.Finding.tier`` 必须同步 —— 两者是同一批
#: 字面量在不同层的投影，漏一处会让跨层校验在运行时才炸。
Tier = Literal["precision", "breadth", "lexical", "diff"]

#: 分析语言。ArkTS 走 CodeQL 的 javascript 前端（TS/JS 同一个前端），
#: 所以 ``javascript`` 覆盖 .ets/.ts/.js 三种后缀。
#: 不是自由字符串：多一种语言就多一套 query 包与建库参数，
#: 漏配的后果是拿 A 语言的规则去跑 B 语言的库（零命中，且看不出来）。
Language = Literal["cpp", "javascript"]


class Findings(Base):
    """findings 的落盘包装。core 的 artifact store 只接受单个 BaseModel。"""

    items: list[Finding] = Field(default_factory=list)


class AnalysisInputs(Base):
    """本层一次运行的全部输入。

    打包成一个模型而不是散成多个参数：主入口签名要保持稳定，
    每加一个可选参数就多一个版本兼容负担。
    """

    repos: list[str]
    commits: dict[str, str] = Field(default_factory=dict)
    source_roots: dict[str, str] = Field(default_factory=dict)
    build_commands: dict[str, str] = Field(default_factory=dict)
    #: 本轮分析的语言。默认 cpp 保持既有调用点不变；ArkTS/JS 仓必须显式传
    #: ``javascript``，否则会走 C++ 建库参数并产出零命中。
    language: Language = "cpp"
    #: 上一轮 L7 实测的抑制表，由编排层从回边载荷注入。为 None 时退回内置
    #: 文献黑名单，并记 ``suppression_table_literature_only`` 降级——
    #: 两种名单来源的结论强度不同，报告里必须能分开。
    suppression_table: SuppressionTable | None = None
    #: 已建好的库能否直接复用。**默认 False（每次重建）**：常规流水线里同一个
    #: (repo, commit) 只建一次，复用省不下什么，却会让"库是脏的"难以察觉。
    #: 基准评测相反 —— 它跨轮反复扫同一批历史快照，一次全量建库是小时级的，
    #: 而这批库是内容寻址、完全可复现的（见 ``database._db_is_usable``）。
    reuse_databases: bool = False
    #: L1 <b>本轮已经建好</b>的广度档库：``repo → 建它时用的 source-root``。
    #:
    #: 第一性：L1 与 L2 是两个平行的建库者，但在广度档下它们做的是**同一件事**
    #: —— 同一条 ``codeql database create --build-mode=none``、同一个
    #: ``db_path``（键只有 repo/commit/language）。实测（同一台机器、
    #: 同一个 ``communication_ipc``）：L1 建了 **269.8s**，L2 紧接着又把同一个
    #: 目录 ``rmtree`` 掉、一模一样地重建了一遍 **319.6s**。这是整条流水线
    #: 最贵的一步，而它被做了两遍。
    #:
    #: 值里必须带 **L1 建库时用的 source-root**：``db_path`` 不含它，而
    #: "是哪一份源码"正是这个库唯一的内容依据。带了它，L2 就只在两边指的
    #: 确实是同一份代码时才复用；``create_database`` 还会拿它跟库元数据里的
    #: ``sourceLocationPrefix`` 再核一遍，核不上就重建。
    #:
    #: 只放**建成**的广度档库（``status == "ok"`` 且
    #: ``degraded_to == "build_mode_none"``）：建库失败的仓压根没有库可复用，
    #: 放进去只会让 L2 白绕一圈。
    breadth_databases: dict[str, str] = Field(default_factory=dict)
    #: 「复现已知 CVE」的差分锚点。**默认空 = 行为与从前完全一致**：
    #: 只有显式传进来的运行才会多出这批 finding，它们是唯一能带
    #: ``tier="diff"`` 的输入。
    diff_anchors: list[DiffAnchor] = Field(default_factory=list)


class QuerySpec(Base):
    """一条 CodeQL query 的元数据。"""

    #: 必须等于 .ql 文件里的 ``@id``。
    #: SARIF 的 ruleId 取这个值，抑制表也按它配置 —— 不一致就会静默失效。
    query_id: str
    path: str
    cwe: str
    #: 反向指回 L0 的缺陷模式 ID（如 ``OHOS-SA-001``）。
    #: 两者是不同的命名空间：CodeQL 的 id 要遵守 kebab-case 且全局唯一，
    #: L0 的 pattern id 是给人看的短标签。用字段显式关联，不靠命名猜。
    pattern_id: str = ""
    #: 这条规则面向哪种语言。与 ``AnalysisInputs.language`` 不一致的规则
    #: 不得进入本轮 catalog —— 用 C++ 规则跑 JS 库不会报错，只会零命中。
    language: Language = "cpp"
    pack: Literal["custom", "official"] = "custom"
    enabled: bool = True
    role: Literal["finding", "seed_only"] = "finding"
    #: 来自 L7 基准集的实测精度；None 表示尚未测过
    measured_precision: float | None = None
    #: 是否需要跨过程数据流。广度档（免构建提取）不追踪跨过程流，
    #: 这类 query 在广度档的产出不可信。
    needs_interprocedural: bool = True


class DiffAnchor(Base):
    """一条「复现已知 CVE」的差分锚点输入。

    第一性：这不是一条分析规则，而是**已知答案的复现任务**。语料里每个目标
    都有 fix^ 与 fix 两份快照，两者的差别就是补丁；补丁改到哪一行，漏洞点
    就在哪一行。L2 的 CodeQL 目录**看不见**其中一部分（如 CWE-125 全无查询、
    CWE-476 的查询是函数内的），于是那些真漏洞在 L2 产物里恒缺席，L4 再强
    也没有靶子。这一路输入把靶子**直接给出来**，让"验证与补丁"这两层能被
    执行到。详见 ``.diffanchor`` 的模块注释。

    它产出的 ``Finding`` 带 ``tier="diff"`` 与 ``query_id=DIFF_ANCHOR_QUERY_ID``，
    在每份产物里都标着"这是复现，不是发现"。
    """

    repo: str
    #: 这条锚点对应的 CVE 编号。只用于留痕与报告，不参与定位。
    cve: str
    #: 期望的漏洞类别。写进 ``Finding.cwe``，L4 的 sanitizer 期望据此选。
    cwe: str
    #: 漏洞版（fix^）快照根。**锚点行号是这棵树里的行号** —— 不能拿 fix 树
    #: 的行号去用，补丁移动过行。
    vuln_root: str
    #: 修复版（fix）快照根。只用来算差分。
    fixed_root: str
    #: 只在这些后缀的源码文件里找差分。默认不含头文件：补丁落进 ``.h`` 的
    #: 情形（加声明、改宏）极少是漏洞点本身，而头文件里行号漂移更厉害。
    suffixes: tuple[str, ...] = (".c", ".cc", ".cpp", ".cxx")


class DiffAnchorRoot(Base):
    """一条差分锚点 finding 与**它那两份快照**的对应。

    第一性：``DiffAnchor`` 是输入，而下游（L4 的通道 A 差分、L6 的补丁复跑）
    要按 ``finding_id`` 去问"这条 finding 的 fix^/fix 分别在哪棵树"。这个
    对应关系只有算过差分的那一次知道（finding_id 是文件+行号的哈希），
    所以必须由 L2 落进产物，而不是让下游拿 ``(repo, cve)`` 反推——
    反推意味着重新走一遍差分，两处算出的行号一旦漂开，下游就会**安静地
    拿另一条 finding 的快照**去编译。
    """

    finding_id: str
    repo: str
    #: 该 finding 的 fix^（漏洞版）快照根。锚点行号就是这棵树里的。
    vuln_root: str
    #: fix（修复版）快照根。
    fixed_root: str


class DiffAnchorRoots(Base):
    """``DiffAnchorRoot`` 的落盘包装（``store.put_json`` 只收单个模型）。"""

    items: list[DiffAnchorRoot] = Field(default_factory=list)


class QueryCatalog(Base):
    """一轮 L2 <b>实际启用</b>的 query 集（落盘包装）。

    第一性：fan-out 时每个仓库单元都要用同一份 catalog，而 catalog 是
    ``open_batch`` 按抑制表算出来的，不能每个单元各算一遍——那样
    "未收到实测抑制表"这条降级会按仓库数重复记，报告里的降级条数就
    与顺序版对不上了。所以由 dispatch 算一次、落盘成这个容器，
    各单元按 ref 取用。
    """

    items: list[QuerySpec] = Field(default_factory=list)


class RepoAnalysis(Base):
    """单仓分析的中间结果。"""

    repo: str
    commit: str
    tier: Tier
    #: 成功路径才有的 CodeQL 库路径；失败分支（超时 / 缺工具 / 缺输入）
    #: 一律 ``None``。**绝不能用空串当"没有"**：``Path("")`` 求值为
    #: ``Path(".")``，于是 ``Path(db_path).parent`` 变成**进程 cwd**，
    #: 任何拿它做删除/写入的调用方都会打在当前工作目录上，而且
    #: ``shutil.rmtree(..., ignore_errors=True)`` 连最后的报错都吞掉。
    #: 2026-10-08 的一次事故正是这么清空了一整个工作树（225 个文件）——
    #: 触发条件是建库超时后调用方对空 ``db_path`` 取 ``.parent``。
    #: 用 ``None`` 让"拿失败结果的路径去用"**炸在调用点**，而不是变成 cwd。
    db_path: str | None = None
    ok: bool = True
    error: str = ""
    error_class: str = ""  # 缺依赖 / 缺工具链 / 磁盘满 / 超时 / 其他
    finding_count: int = 0
    sarif_ref: str | None = None
    queries: list[str] = Field(default_factory=list)
    interprocedural: bool = True
