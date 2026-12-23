"""Query 目录 —— 通用规则与 OHOS 专属规则。

**通用规则不自己写**：CodeQL 官方对内存安全类 CWE 的覆盖已经很好，
重写一遍只会得到更差的版本。这里做的是**正确引用**它们。

**OHOS 专属规则必须自己写**：官方 `Security/CWE/` 目录下有 CWE-843、416、190，
但**没有 CWE-862、没有 CWE-306**。OpenHarmony 最有价值的权限语义漏洞
（SA 中继攻击 / IPC 分支缺校验）在通用规则里是空白 —— 这正是本项目的差异化所在。

所有官方 query 的路径与 ``@id`` 已对 ``codeql/cpp-queries`` v1.9.1 核实。
"""

from __future__ import annotations

from pathlib import Path

from .schema import QuerySpec

PACK_ROOT = Path(__file__).parent / "querypack"
#: ArkTS/JS 自研规则目录。与 C++ 的 ``querypack/`` 分开，
#: 因为两者的 qlpack 依赖、@id 前缀、可用的库谓词全都不同 ——
#: 混在一个目录里，CodeQL 会拿 C++ 的 qlpack.yml 去解析 JS 查询。
JS_PACK_ROOT = Path(__file__).parent / "querypack_js"

#: 官方查询包（按语言）。pack 名与版本取自各自仓库的 qlpack.yml。
OFFICIAL_PACKS: dict[str, tuple[str, str]] = {
    "cpp": ("codeql/cpp-queries", "codeql/cpp-all"),
    #: ArkTS 由 CodeQL 的 javascript 前端解析（.ets/.ts/.js 同一前端）。
    "javascript": ("codeql/javascript-queries", "codeql/javascript-all"),
}

#: C++ 的包名。历史常量名保留 —— 下面大量 f-string 引用它，
#: 而 C++ 是本项目唯一有完整规则集的语言。JS 侧一律走 ``OFFICIAL_PACKS``。
OFFICIAL_PACK, OFFICIAL_LIB = OFFICIAL_PACKS["cpp"]

# ============================================================ OHOS 专属

CUSTOM_QUERIES: tuple[QuerySpec, ...] = (
    QuerySpec(
        query_id="cpp/ohos/unchecked-pointer-parameter",
        pattern_id="OHOS-NULL-001",
        path=str(PACK_ROOT / "OHOS-NULL-001.ql"),
        cwe="CWE-476",
        needs_interprocedural=True,
    ),
    # CWE-476：指针实参传给要求非空的 C 辅助函数，且前面缺少提前返回的空值检查。
    # mksh CVE-2025-25218 在启用 MKSH_OH_ADAPT 的完整构建库中修复点 2/0。
    QuerySpec(
        query_id="cpp/ohos/unguarded-pointer-helper-call",
        pattern_id="OHOS-NULL-002",
        path=str(PACK_ROOT / "OHOS-NULL-002.ql"),
        cwe="CWE-476",
        needs_interprocedural=False,
    ),
    # LiteOS 用 __syscall(SYS_close, fd) 释放描述符；官方规则只识别 close(fd)。
    # 历史 CVE-2023-47216 的漏洞版/修复版在成功返回路径上呈 1/0。
    QuerySpec(
        query_id="cpp/ohos/descriptor-may-not-be-closed",
        pattern_id="OHOS-FD-772",
        path=str(PACK_ROOT / "OHOS-FD-772.ql"),
        cwe="CWE-772",
        needs_interprocedural=False,
    ),
    QuerySpec(
        query_id="cpp/ohos/ipc-missing-permission-check",
        pattern_id="OHOS-SA-001",
        path=str(PACK_ROOT / "OHOS-SA-001.ql"),
        cwe="CWE-862",
        # 跨过程：需要知道整个 OnRemoteRequest 里有没有校验调用。
        # 广度档（免构建提取）不追踪跨过程，所以本条在广度档不可信。
        needs_interprocedural=True,
    ),
    #: 补 OHOS-SA-001 的**类级盲区**：SA-001 只要类里任意一处有校验就整类放过，
    #: 而真实 Stub 把请求分发给几十个处理函数，校验常常只覆盖一部分。
    #:
    #: 信号是"入口与该处理函数两级都不校验，且该处理函数执行服务接口上的操作"。
    #: 实测（`--rerun`）：漏洞版 v3.0.5-LTS 报 14 条、master 报 0 条，
    #: 且那 14 条按 IPC code 对照 master 的 `memberPermissionMap_`，
    #: 正是上游后来加上权限校验的同一批处理函数。
    QuerySpec(
        query_id="cpp/ohos/sa-relay-without-caller-check",
        pattern_id="OHOS-SA-002",
        path=str(PACK_ROOT / "OHOS-SA-002.ql"),
        cwe="CWE-287",
        needs_interprocedural=True,
    ),
    QuerySpec(
        query_id="cpp/ohos/parcel-unchecked-dereference",
        pattern_id="OHOS-IPC-001",
        path=str(PACK_ROOT / "OHOS-IPC-001.ql"),
        cwe="CWE-476",
        # 函数内数据流，免构建提取也能跑。
        needs_interprocedural=False,
    ),
    QuerySpec(
        query_id="cpp/ohos/parcel-unchecked-length",
        pattern_id="OHOS-IPC-002",
        path=str(PACK_ROOT / "OHOS-IPC-002.ql"),
        #: 787 而不是 190 —— 依据是 query 实际检测什么：只查有没有上界校验，
        #: 不查算术回绕。详见 OHOS-IPC-002.ql 头部那段三方不一致的记录。
        cwe="CWE-787",
        needs_interprocedural=True,
    ),
    #: ⚠️ 默认关闭 —— 修正后**测下来是干净的，但在 618k 行真实代码上零产出**。
    #:
    #: 原先写的理由是「主力命中是 `sptr<T> p = new T(...)`，需要所有权分析」。
    #: 逐条核对真实命中后**推翻了这条诊断**（见 OHOS-IPC-003.ql 的勘误段落）：
    #:
    #:   ① 命中的不是 new，而是**拷贝构造**。`isRefCountedCtor` 只要求"是 sptr<% 的
    #:      构造函数"，于是 `return clientProxy;`（返回 sptr）这类调用点被算了进来 ——
    #:      44 条漏洞版命中全部是这一类，压根没有裸指针。
    #:   ② `not ... NewExpr` 那句是死代码，旁边的 VariableAccess/FieldAccess 已经
    #:      排除了它，所以"排除没生效"的观察为真，但原因不是排除失败。
    #:   ③ 更根本的是**因果链不成立**：sptr 的引用计数内嵌在 RefBase 对象里
    #:      （`refs_->IncStrongRef(this)`），不是 std::shared_ptr 那种独立控制块。
    #:      从裸指针构造 sptr 只对同一个计数 +1，推不出 UAF。CWE 据此改为 911。
    #:
    #: 查询已按"实参真的是裸指针"重写并加了已有持有者的排除，两个库上都是 0 条。
    #:
    #: —— 2026-10-02 补充（四仓联合库实测）────────────────────────────
    #: 加入 ability_ability_runtime 后该规则一次冒出 51 条，全部归因到同一类
    #: **误报**：`ReadParcelable<T>()` 类型探测返回 `T *`（裸指针，见
    #: OHOS-IPC-003.ql 的 `comesFromManagedSource` 注释），但它在内部已
    #: IncStrongRef，`sptr<IRemoteObject> token = data.ReadParcelable<...>()`
    #: 只是对同一个内嵌计数 +1。已新增 `comesFromManagedSource` 谓词排除
    #: ReadParcelable / ReadRemoteObject / IArray::*::Query / GetRefPtr /
    #: GetInstance / iface_cast 这六类"产出已被引用计数管理对象"的生产者
    #: （含经变量中转的情况），实测 51 → 0，fixtures 正样本 `sptr<Widget>(raw)`
    #: 仍命中、14 项 end-to-end 全过。
    #:
    #: 排查结论：<b>OHOS 业务代码用 ReadParcelable/MakeSptr 管理所有权，
    #: "裸 new 对象包 sptr"（`T* raw = new T; sptr<T> sp(raw)`）这一模式
    #: 在真实代码里几乎不存在</b>——唯一出现在通用模板
    #: `ipc_singleton.h` 的 `sptr<T> temp(new T)`，且被 wrapsFreshObject 放过。
    #: 因此修正后虽 0 误报，但也没有真缺陷可报：一条干净却零正样本的规则
    #: 占着模式位没有正收益 —— 继续关闭，理由升级为"OHOS 工程惯例使该
    #: 模式近乎不存在"而非"前提不成立"。
    QuerySpec(
        query_id="cpp/ohos/implicit-sptr-construction",
        pattern_id="OHOS-IPC-003",
        path=str(PACK_ROOT / "OHOS-IPC-003.ql"),
        cwe="CWE-911",
        needs_interprocedural=False,
        enabled=False,
    ),
    QuerySpec(
        query_id="cpp/ohos/parcelable-type-confusion",
        pattern_id="OHOS-IPC-004",
        path=str(PACK_ROOT / "OHOS-IPC-004.ql"),
        cwe="CWE-843",
        needs_interprocedural=False,
    ),
    #: 补 CWE-125（越界读）空档 —— 六条既有规则 + 官方规则都没接住的一族。
    #:
    #: NVD 全量 177 条 OpenHarmony CVE 的 CWE 分布里，CWE-125（越界读）高达 28 条，
    #: 与 UAF(416, 28) 并列主峰，代表 CVE-2023-43756 / CVE-2023-49118 /
    #: CVE-2024-12082 / CVE-2025-21098 等 "out-of-bounds Read causes information leak"。
    #: 官方 cpp-queries 没有 CWE-125 规则（安装的 cpp-all 里搜不到 cwe-125 查询），
    #: 既有六条也都不覆盖越界读 —— 这是实打实的模式位空档。
    #: 与 IPC-002（CWE-787 越界写，管"长度->memcpy"）分工：本规则管"下标->数组访问"。
    QuerySpec(
        query_id="cpp/ohos/parcel-unchecked-index",
        pattern_id="OHOS-IPC-005",
        path=str(PACK_ROOT / "OHOS-IPC-005.ql"),
        cwe="CWE-125",
        needs_interprocedural=True,
    ),
    #: 补 CWE-190（整数溢出）空档 —— IPC-002 明确留下的算术回绕留白。
    #:
    #: IPC-002 头部勘误：hasUpperBoundCheck 只查有没有上界校验，不查算术回绕，
    #: 而 CWE-190 要求长度参与运算时真的溢出回绕，所以 IPC-002 挂 787 不挂 190。
    #: NVD 全量分布里 CWE-190 有 10 条（CVE-2024-21845/21851, CVE-2025-0587/20024 等，
    #: 描述 "heap overflow through integer overflow"），是本规则要补的模式。
    #: 官方 cpp-queries 的 OverflowCalculated 是纯算术回绕，不认"来自 Parcel + 用于分配"，
    #: 且 cpp-queries 查询包当前未安装（见 IPC-005 说明里的环境核查）。
    #: 与 IPC-002 分工：IPC-002 管"长度直接用于 memcpy"（787），本规则管"长度先运算"
    #: （190）。两者 NVD 证据不重叠。
    QuerySpec(
        query_id="cpp/ohos/parcel-unchecked-arithmetic",
        pattern_id="OHOS-IPC-006",
        path=str(PACK_ROOT / "OHOS-IPC-006.ql"),
        cwe="CWE-190",
        needs_interprocedural=False,
    ),
    #: 补 CWE-294（认证绕过 / 重放）空档 —— 全套规则里**没有一个字**
    #: 提到接口令牌，而语料里 CWE-294 的两条 CVE 补丁全是接口令牌。
    #:
    #:   CVE-2023-0035 dsoftbus：33 处 `WriteInterfaceToken(GetDescriptor())`
    #:                            + 4 处 `ReadInterfaceToken()`，横跨 9 个文件。
    #:   CVE-2023-0036 imf：`PlatformCallbackStub::OnRemoteRequest` 开头新增
    #:                      `ReadInterfaceToken()` 与 `GetDescriptor()` 比对。
    #:
    #: SA-001/002 管的是调用方身份（permission / caller uid），接口令牌是
    #: **另一条独立防线**，两者不可互替 —— 这正是本条的差异化所在。
    #:
    #: ⚠️ 本条判据依赖"`data` 的类型能解析成 MessageParcel"。广度档
    #: （`--build-mode=none`）不进 include 路径，`data.ReadInt32()` 被抽成
    #: `<error expr>`，本条**静默零命中**（实测：imf 漏洞/修复两版在广度档
    #: 都是 0 条，喂了 ipc 头 + 编译该 TU 之后变成 1 条 / 0 条）。
    #: 所以标 `needs_interprocedural=True`：非精度档下即使命中，
    #: `path_complete` 也不为真，免得下游把"看不见"当成"干净"。
    #: 真正的修法是给建库喂 include 路径，见 `database.create_database`。
    QuerySpec(
        query_id="cpp/ohos/observer-registration-without-quota",
        pattern_id="OHOS-INPUT-020",
        path=str(PACK_ROOT / "OHOS-INPUT-020.ql"),
        cwe="CWE-20",
        needs_interprocedural=True,
    ),
    QuerySpec(
        query_id="cpp/ohos/requested-permissions-without-caller-check",
        pattern_id="OHOS-AUTH-281",
        path=str(PACK_ROOT / "OHOS-AUTH-281.ql"),
        cwe="CWE-281",
        needs_interprocedural=True,
    ),
    QuerySpec(
        query_id="cpp/ohos/ipc-missing-interface-token",
        pattern_id="OHOS-IPC-007",
        path=str(PACK_ROOT / "OHOS-IPC-007.ql"),
        cwe="CWE-294",
        needs_interprocedural=True,
    ),
)

# ============================================================ 通用规则

#: 官方查询。``cwe`` 留空的项由 query 自带的 ``@tags external/cwe/cwe-NNN``
#: 在运行期填充 —— 那是权威来源，比这里手写的元数据可靠。
OFFICIAL_QUERIES: tuple[QuerySpec, ...] = (
    # --- 空指针 ---
    QuerySpec(
        query_id="cpp/missing-null-test",
        path=f"{OFFICIAL_PACK}:Critical/MissingNullTest.ql",
        cwe="CWE-476",
        pack="official",
        needs_interprocedural=False,
    ),
    QuerySpec(
        query_id="cpp/inconsistent-nullness-testing",
        path=f"{OFFICIAL_PACK}:Critical/InconsistentNullnessTesting.ql",
        cwe="CWE-476",
        pack="official",
        needs_interprocedural=False,
    ),
    # --- 内存生命周期 ---
    QuerySpec(
        query_id="cpp/use-after-free",
        path=f"{OFFICIAL_PACK}:Critical/UseAfterFree.ql",
        cwe="CWE-416",
        pack="official",
    ),
    QuerySpec(
        query_id="cpp/double-free",
        path=f"{OFFICIAL_PACK}:Critical/DoubleFree.ql",
        cwe="CWE-415",
        pack="official",
    ),
    # --- 缓冲区 ---
    QuerySpec(
        query_id="cpp/overrunning-write",
        path=f"{OFFICIAL_PACK}:Security/CWE/CWE-120/OverrunWrite.ql",
        cwe="CWE-787",
        pack="official",
    ),
    # --- 整数 ---
    QuerySpec(
        query_id="cpp/overflow-calculated",
        path=f"{OFFICIAL_PACK}:Critical/OverflowCalculated.ql",
        cwe="CWE-190",
        pack="official",
    ),
    QuerySpec(
        query_id="cpp/uncontrolled-allocation-size",
        path=f"{OFFICIAL_PACK}:Security/CWE/CWE-190/TaintedAllocationSize.ql",
        cwe="CWE-190",
        pack="official",
    ),
    # CWE-22：历史 appspawn 的 bundleName 路径分隔符修复；
    # 官方污染路径查询先作为候选生成器，需用成对提交验证。
    QuerySpec(
        query_id="cpp/path-injection",
        path=f"{OFFICIAL_PACK}:Security/CWE/CWE-022/TaintedPath.ql",
        cwe="CWE-22",
        pack="official",
    ),
    # --- 历史 CVE 的资源生命周期 ---
    # CWE-401：NVD 标注的内存泄漏修复包含 delete/free 路径。
    QuerySpec(
        query_id="cpp/memory-never-freed",
        path=f"{OFFICIAL_PACK}:Critical/MemoryNeverFreed.ql",
        cwe="CWE-401",
        pack="official",
        needs_interprocedural=False,
    ),
    QuerySpec(
        query_id="cpp/memory-may-not-be-freed",
        path=f"{OFFICIAL_PACK}:Critical/MemoryMayNotBeFreed.ql",
        cwe="CWE-401",
        pack="official",
        needs_interprocedural=False,
    ),
    # --- 类型混淆 ---
    QuerySpec(
        query_id="cpp/type-confusion",
        path=f"{OFFICIAL_PACK}:Security/CWE/CWE-843/TypeConfusion.ql",
        cwe="CWE-843",
        pack="official",
    ),
)

# ============================================================ ArkTS / JS 专属

#: ArkTS（OpenHarmony 的 TS 方言）自研规则。
#:
#: 第一性：CodeQL 的 JS 前端能解析 ArkTS 的语法子集，但**不知道
#: OpenHarmony 的 IPC/权限语义**——它不知道 ``@ohos.abilityAccessCtrl``
#: 是权限校验、也不知道 ``IPCAniStub`` 是跨进程入口。所以 OHOS 侧的
#: JS/ArkTS 规则同样必须自己写，与 C++ 侧的 OHOS-SA 系列是同一个理由。
JS_CUSTOM_QUERIES: tuple[QuerySpec, ...] = (
    QuerySpec(
        query_id="javascript/ohos/ani-stub-missing-permission-check",
        pattern_id="OHOS-ANI-001",
        path=str(JS_PACK_ROOT / "OHOS-ANI-001.ql"),
        cwe="CWE-862",
        language="javascript",
        # ANI（ArkTS Native Interface）入口 → 处理函数的两级校验检查，
        # 与 C++ 的 OHOS-SA-001 同构，需要跨过程数据流。
        needs_interprocedural=True,
    ),
)

#: 官方 JS/TS 查询里与 OpenHarmony 相关的子集。只取安全类，不取代码质量类——
#: 质量类在高版本号仓库上噪声极大，与 C++ 侧只引 11 条官方规则同一取舍。
JS_OFFICIAL_QUERIES: tuple[QuerySpec, ...] = (
    QuerySpec(
        query_id="js/code-injection",
        path=f"{OFFICIAL_PACKS['javascript'][0]}:Security/CWE-094/CodeInjection.ql",
        cwe="CWE-94",
        language="javascript",
        pack="official",
    ),
    QuerySpec(
        query_id="js/command-injection",
        path=f"{OFFICIAL_PACKS['javascript'][0]}:Security/CWE-078/CommandInjection.ql",
        cwe="CWE-78",
        language="javascript",
        pack="official",
    ),
    QuerySpec(
        query_id="js/path-injection",
        path=f"{OFFICIAL_PACKS['javascript'][0]}:Security/CWE-022/PathInjection.ql",
        cwe="CWE-22",
        language="javascript",
        pack="official",
    ),
)

#: 官方 suite。需要"跑一遍官方全套"时用它，代价是耗时与噪声都高得多。
SUITES: tuple[str, ...] = (
    f"{OFFICIAL_PACK}:codeql-suites/cpp-security-and-quality.qls",
    f"{OFFICIAL_PACK}:codeql-suites/cpp-code-scanning.qls",
)

# ============================================================ 去误报档位

#: 实测精度极低 —— 直接关闭。
DISABLE: frozenset[str] = frozenset(
    {
        # 宏重度代码上尤其不可靠。OpenHarmony 的 HDF / NAPI 大量使用宏，
        # 这条会命中大量误报。
        "cpp/not-initialised",
        "cpp/missing-check-scanf",
        "cpp/suspicious-pointer-scaling",
    }
)

#: 精度低但召回有价值 —— 降权为上下文种子，不进 finding 流。
DEMOTE_TO_SEED: frozenset[str] = frozenset({"cpp/unbounded-write"})


# ============================================================ 勘误

#: 架构文档里写错的 query ID 与真实 ID 的对照。
#:
#: 第一性：用不存在的 ID 建抑制表，抑制会**静默失效** ——
#: 不报错、不告警，只是那几条本该被关掉的噪声规则照常进入 L3 与 L4，
#: 把预算烧在已知的误报上。这类错误只有对着真实 query 集合核才看得出来。
ID_CORRECTIONS: dict[str, str] = {
    "cpp/uninitialized-local": "cpp/not-initialised",
    "cpp/constant-comparison": "cpp/dead-code-condition",
    "cpp/inconsistent-null-check": "cpp/inconsistent-nullness-testing",
}

#: 文档里带实测精度数字、但 ID 对不上的两条。
#:
#: 那两个数字（0.961 / 0.989）来自 ISSTA 2025 对 258 个嵌入式项目的实测，
#: 挂在 `cpp/constant-comparison` 与 `cpp/inconsistent-null-check` 名下 ——
#: 而这两个 ID 在当前 CodeQL 里不存在。**数字无法直接继承**，
#: 必须由 L7 基准集在真实 ruleId 上重测。
UNVERIFIED_PRECISION: frozenset[str] = frozenset(
    {"cpp/dead-code-condition", "cpp/inconsistent-nullness-testing"}
)


def default_catalog(
    language: str = "cpp", *, include_official: bool = True
) -> list[QuerySpec]:
    """按语言给出默认 query 集。

    cpp：12 条 OHOS 专属（其中一条关闭）+ 11 条官方规则。
    javascript：一条 ArkTS 专属 + 三条官方安全类。

    语言决定用哪一套 —— 拿 C++ 规则去跑 JS 库不会报错，只会零命中，
    而零命中看起来与"代码干净"一模一样。所以这里必须显式分派，
    而不是把两套规则合并后交给 CodeQL 自己挑。
    """
    if language == "javascript":
        custom, official = JS_CUSTOM_QUERIES, JS_OFFICIAL_QUERIES
    else:
        custom, official = CUSTOM_QUERIES, OFFICIAL_QUERIES
    if not include_official:
        return list(custom)
    return [*custom, *official]
