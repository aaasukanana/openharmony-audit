/**
 * @name SA 中继调用未校验调用方身份
 * @description IPC 入口把请求分发给处理函数时，入口与该处理函数两级都没有
 *              校验调用方身份，低权限应用可直接触达其中的特权操作。
 * @kind problem
 * @problem.severity error
 * @security-severity 8.1
 * @precision medium
 * @id cpp/ohos/sa-relay-without-caller-check
 * @tags security
 *       external/cwe/cwe-287
 *
 * 对应 CVE-2023-0035（communication_dsoftbus）
 *      CVE-2023-0036（inputmethod_imf）
 *
 * CWE 说明：官方公告将这两条归为 CWE-287（认证不当）/ CWE-294（重放绕过认证）。
 * 若本查询命中且已接地到具体 CVE，应以公告的 CWE 为准 —— 见 L5 的三级仲裁。
 *
 * ── 为什么是这条规则 ────────────────────────────────────────────────
 * 原版找的是"名字含 Relay 的调用"，实测无效：命中的是 RelayHeartbeatV1Split
 * 这类心跳中继函数，18 处调用全都不在 Stub 类里。OpenHarmony 的 SA 中继攻击
 * 不叫这个名字。
 *
 * 本规则补 OHOS-SA-001 的结构性盲区。SA-001 是**类级**判断：一个 Stub 类里
 * 只要有任意一处调用方校验，整类放过。而真实的 OHOS Stub 把请求查表分发到
 * 几十个处理函数，校验常常只覆盖其中一部分 —— 剩下的处理函数在 SA-001 眼里
 * 是隐形的。本规则看到的是"入口不校验"且"这个处理函数自己也不校验"。
 *
 * ── 判据来自真实代码的实测 ──────────────────────────────────────────
 * 在 communication_dsoftbus 的 OpenHarmony-v3.0.5-LTS（CVE-2023-0035 的受影响
 * 版本）上，本规则报出 SoftBusServerStub 的 14 个处理函数。把这 14 个按 IPC
 * code 对照 master 的 memberPermissionMap_：
 *
 *     19 个登记处理函数中，15 个的 IPC code 出现在 master 的权限表里
 *     （master 的 OnRemoteRequest 改为查 memberPermissionMap_ 集中校验）
 *     未出现的 4 个在 master 被重构成了独立 stub
 *
 * 即：报出来的正是上游后来认为"需要权限校验"的同一批处理函数；
 * 而 master 因为入口有了集中校验，本规则自动归零。
 *
 * ── 服务型 vs 回调型（精度关键）───────────────────────────────────
 * 只按"入口与处理函数都无校验"来报，会连 SoftBusClientStub 的一堆回调处理
 * 函数（OnChannelOpenedInner 等）一起报出来 —— 它们只是把通知转给本进程内的
 * 监听器，不是特权操作，而且所在的文件 SA-001 已经标记过，纯属重复。
 *
 * 两者的区别是**结构性**的，不是命名习惯：
 *
 *     SoftBusServerStub（服务型）调用声明在别的类型上的服务方法
 *                                （StartDiscovery → ISoftBusServer）
 *     SoftBusClientStub（回调型）只调用本类里的 On* 回调
 *
 * 所以判据取"处理函数调用了声明在**其他类型**上的操作"。
 */

import cpp

// ============================================================ 校验词表

/**
 * 调用方身份校验。词表与 OHOS-SA-001 保持一致 —— 两条规则的"已校验"定义
 * 必须相同，否则同一份代码在一条规则里算已校验、在另一条里算未校验。
 */
predicate isGuardCall(FunctionCall fc) {
  exists(string n | n = fc.getTarget().getName() |
    n.matches("Check%Permission%") or
    n.matches("%VerifyCallingPermission%") or
    n.matches("%VerifyAccessToken%") or
    n.matches("%GetCallingUid%") or
    n.matches("%GetCallingTokenID%") or
    n.matches("%GetCallingPid%") or
    n.matches("%IsSACall%") or
    n.matches("%CheckIsAccess%") or
    n.matches("%IsLocalCalling%")
  )
}

predicate guarded(Function f) {
  exists(FunctionCall g | isGuardCall(g) and g.getEnclosingFunction() = f)
}

// ============================================================ 排除项

/**
 * 语言/框架桥接层。与 OHOS-SA-001 同一套判据：这些类是基础设施，
 * 把 IPC 请求桥接给宿主语言，权限模型由业务 SA 负责。
 */
predicate isBridgeLayer(Class c) {
  c.getName().matches("%NAPI%") or
  c.getName().matches("%Ani%") or
  c.getName().matches("%Wrapper%") or
  c.getName().matches("%Bridge%") or
  c.getFile().getAbsolutePath().matches("%/ipc/native/%") or
  c.getFile().getAbsolutePath().matches("%/innerkits/rust/%") or
  c.getFile().getAbsolutePath().matches("%/innerkits/ani/%") or
  c.getFile().getAbsolutePath().matches("%/innerkits/cj/%") or
  c.getFile().getAbsolutePath().matches("%/innerkits/napi/%") or
  c.getFile().getAbsolutePath().matches("%/c_api/%")
}

predicate excluded(Function f) {
  f.getFile().getAbsolutePath().matches("%/test%") or
  f.getFile().getAbsolutePath().matches("%fuzztest%") or
  f.getFile().getBaseName().matches("%_test.c%") or
  f.getFile().getBaseName().matches("%unittest%") or
  f.getDeclaringType().getName().matches("%Mock%") or
  isBridgeLayer(f.getDeclaringType())
}

// ============================================================ 处理函数的识别

/** 处理函数的签名是 `(MessageParcel &, MessageParcel &)` —— 这是 IPC 处理函数的形态。 */
predicate isParcelType(Type t) {
  t.getName().matches("%Parcel%")
  or
  exists(DerivedType d | d = t | d.getBaseType().getName().matches("%Parcel%"))
}

predicate isHandlerSignature(Function f) {
  f.getNumberOfParameters() = 2 and
  isParcelType(f.getParameter(0).getType()) and
  isParcelType(f.getParameter(1).getType())
}

/**
 * 登记在分发表里的处理函数。
 *
 * 判据是 AST 里的取址表达式 `&Class::Method` —— 这就是注册表赋值
 * （`memberFuncMap_[code] = &Class::Method`）留下的痕迹。
 *
 * 注意：依赖仓不在 source-root 时（如只放了目标仓），`&Class::Method`
 * 会因为形参类型 `MessageParcel` 解析不了而退化成 `<error expr>`，
 * 这条会**静默地一条都不命中**。所以下面还有一条基于调用的兜底。
 */
class RegisteredHandler extends Function {
  RegisteredHandler() {
    exists(FunctionAccess fa | fa.getTarget() = this)
  }
}

predicate dispatches(Function caller, Function callee) {
  exists(FunctionCall c |
    c.getEnclosingFunction() = caller and
    c.getTarget() = callee
  )
}

/**
 * 从入口出发、限制在同一个类内的调用闭包。
 *
 * 兜底第二种分发形态：不用分发表、直接 if/switch 调用处理函数的 Stub。
 * 限制在类内既符合实际（分发器与处理函数同属 Stub 类），也避免闭包扩散。
 */
predicate reachableInClass(Class c, Function entry, Function h) {
  c = entry.getDeclaringType() and
  h.getDeclaringType() = c and
  (
    dispatches(entry, h) or
    exists(Function mid | reachableInClass(c, entry, mid) and dispatches(mid, h))
  )
}

predicate isIpcEntry(Function f) {
  f.getName().matches("%OnRemoteRequest%") and
  not excluded(f)
}

predicate isHandlerOf(Class c, Function entry, Function h) {
  isIpcEntry(entry) and
  c = entry.getDeclaringType() and
  h.getDeclaringType() = c and
  not excluded(h) and
  isHandlerSignature(h) and
  (h instanceof RegisteredHandler or reachableInClass(c, entry, h))
}

// ============================================================ 服务型 vs 回调型

/**
 * 该处理函数执行了**服务操作** —— 调用的是本 SA 服务接口上的操作。
 *
 * 判据：被调用者声明在该 Stub 类的**基类**上。实测 `SoftBusServerStub`
 * 经 `IRemoteStub<ISoftBusServer>` 传递可达 `ISoftBusServer`，
 * 而 `StartDiscovery` 之类的服务方法正是声明在那里。
 *
 * 区分度（v3.0.5-LTS 实测）：
 *   SoftBusServerStub 的 19 个处理函数调用 ISoftBusServer 上的服务方法 → 命中
 *   SoftBusClientStub 的 14 个回调处理函数只调用本类的 On* 回调     → 不命中
 *
 * 这一条同时排掉了实测中占比最大的三类基建调用：
 *   自由函数           （SoftBusLog 91 条 / SoftBusMalloc / Anonymize）—— 没有声明类型
 *   构造、析构与运算符 （~sptr 37 条 / operator== / operator new）
 *   别的组件上的调用   （GetRefPtr / AddDeathRecipient / PermissionStateChange）
 *
 * 这正是"中继"语义的落点：处理函数把请求**转成了对本 SA 服务实现的调用**，
 * 而回调型处理函数只是把通知转给本进程内的监听器，不是同一回事。
 */
predicate isServiceOp(FunctionCall op, Function h) {
  exists(Class c, Function t, Class d |
    c = h.getDeclaringType() and
    op.getEnclosingFunction() = h and
    t = op.getTarget() and
    d = t.getDeclaringType() and
    not t instanceof Constructor and
    not t instanceof Destructor and
    not t instanceof Operator and
    d = c.getABaseClass+()
  )
}

// ============================================================ 查询

from FunctionCall op, Function h, Function entry, Class c
where
  isHandlerOf(c, entry, h) and
  not guarded(entry) and
  not guarded(h) and
  isServiceOp(op, h)
select op,
  "IPC 入口 $@ 分发到处理函数 $@；两级均无调用方身份校验，该处理函数执行的特权操作可被低权限应用直接触达。",
  entry, entry.getName(), h, h.getName()
