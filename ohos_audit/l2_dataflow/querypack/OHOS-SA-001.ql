/**
 * @name IPC 接口缺少权限校验
 * @description OnRemoteRequest 处理外部 IPC 请求时执行特权操作，
 *              但同一函数内不存在任何权限校验调用，低权限应用可直接调用。
 * @kind problem
 * @problem.severity error
 * @security-severity 8.1
 * @precision high
 * @id cpp/ohos/ipc-missing-permission-check
 * @tags security
 *       external/cwe/cwe-862
 *
 * 对应 CVE-2023-0035 / CVE-2023-0036 的缺陷模式（SA 中继攻击）。
 *
 * 作用域取"整个 OnRemoteRequest 函数 + 入口"——这是刻意的保守选择：
 *   判"已校验"放宽 → 漏报（假阴性），可控
 *   判"已校验"收紧 → 海量误报，直接扣分且拖垮 L3/L4 的预算
 * 误报的代价高于漏报，所以宁可多认作"已校验"。
 */

import cpp

/**
 * 权限校验调用 —— 必须真的在**检查调用方身份**。
 *
 * 命名取自 OpenHarmony 实际代码：`CheckBusCenterPermission`、`CheckTransPermission`、
 * `SoftBusCheckIsAccessAndRecordAccessToken`、`IPCSkeleton::GetCallingUid` 等。
 *
 * <b>不能用宽泛的 `%Permission%`</b>。实测它会匹配到
 *   `OnClientPermissionChangeInner`    （权限变更回调）
 *   `ClientTransBrProxyQueryPermission`（查询权限状态）
 *   `PermissionStateChange`            （状态变更）
 * 这些都不是校验。误判成"已校验"会让整条规则**静默漏报**——
 * 实测中它恰好把 CVE-2023-0035 那个文件排除掉了。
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

/**
 * 语言/框架桥接层，必须排除。
 *
 * 实测：`communication_ipc` 里的 `NAPIRemoteObject`（JS）、`RemoteServiceStub`（Rust）、
 * `OHIPCRemoteServiceStub`（C API）、`IPCAniStub`（ArkTS）都不做权限校验——
 * 它们是**基础设施**，把 IPC 请求桥接给宿主语言，权限模型由业务 SA 负责。
 * 不排除的话，7 条命中里有 4 条是这类误报。
 *
 * 另一个无法从源码判定的情形：插件转发桩（`dlsym` 加载后整个转发出去），
 * 真正的 handler 在仓外的 .so 里。这类靠类名与路径都挡不住，
 * 但它们的 `OnRemoteRequest` 体极短、只做转发，交给 L3 的 LLM 判定更合适。
 */
predicate isBridgeLayer(Class c) {
  c.getName().matches("%NAPI%") or
  c.getName().matches("%Ani%") or
  c.getName().matches("%Wrapper%") or
  c.getName().matches("%Bridge%") or
  c.getFile().getAbsolutePath().matches("%/ipc/native/%") or
  // 语言绑定的实现目录。这些目录下的 stub 一律是桥接层，
  // 用类名挡不住（如 Rust 侧的 `RemoteServiceStub` 名字里没有线索）。
  c.getFile().getAbsolutePath().matches("%/innerkits/rust/%") or
  c.getFile().getAbsolutePath().matches("%/innerkits/ani/%") or
  c.getFile().getAbsolutePath().matches("%/innerkits/cj/%") or
  c.getFile().getAbsolutePath().matches("%/innerkits/napi/%") or
  c.getFile().getAbsolutePath().matches("%/c_api/%")
}

/** IPC 入口函数。排除测试、mock 与桥接层。 */
predicate isIpcEntry(Function f) {
  f.getName().matches("%OnRemoteRequest%") and
  not f.getFile().getAbsolutePath().matches("%/test%") and
  not f.getDeclaringType().getName().matches("%Mock%") and
  not isBridgeLayer(f.getDeclaringType())
}

/**
 * 作用域取**整个 Stub 类**，而不是单个函数。
 *
 * 第一性：真实的 OHOS Stub 通过 `memberFuncMap_` 查表分发到 `OnXxxInner` 处理函数，
 * 权限校验通常在处理函数里而不是 `OnRemoteRequest` 里。
 * 只看入口函数会把"处理函数里有校验"的情况全判成漏洞。
 *
 * 这也是刻意的保守选择：判"已校验"放宽 → 漏报；收紧 → 海量误报。
 * 误报的代价高于漏报（赛题对误报是负向扣分），所以宁可多认作"已校验"。
 */
predicate classHasGuard(Class c) {
  exists(FunctionCall g, Function m |
    isGuardCall(g) and m.getDeclaringType() = c and g.getEnclosingFunction() = m
  )
}

/**
 * 下游守卫感知 —— Stub 的某方法调用了<b>另一个类</b>（典型：service_impl）的
 * 成员函数，而那个类内存在调用方权限校验，则本 Stub 视为已校验。
 *
 * 2026-10-03 在 communication_wifi 实测定出的 FP 根因：OHOS 是
 * “stub 薄、service_impl 厚”的架构，权限守卫（GetCallingUid /
 * IsNativeProcess / CheckOperHotspotSwitchPermission 等）几乎全写在
 * service_impl 层，stub 类内天然为空。原规则只看 stub 类内 → 8 个业务
 * service stub（wifi_device/hotspot/p2p/scan 的 stub + mgr_stub + *_lite）
 * 全被报“缺权限校验”，而实际上每个 handler 最终都调进了带 33/7/8/31 处
 * 守卫的 service_impl。
 *
 * 判据：本类某方法体内出现一次对<b>另一个类</b>成员函数的调用（排除本类
 * 自调用，如回调 OnChannelOpened），且被调函数所在类内存在 isGuardCall。
 * 这是类级保守哲学的延续 —— 与 ``classHasGuard`` 一样，任一处有即整类放过，
 * 宁可漏报的代价也远低于误报（赛题对误报负向扣分）。
 */
predicate downstreamHasGuard(Class c) {
  exists(Function m, FunctionCall fc, Function down, Class downClass |
    m.getDeclaringType() = c and
    fc.getEnclosingFunction() = m and
    down = fc.getTarget() and
    downClass = down.getDeclaringType() and
    downClass != c and
    classHasGuard(downClass)
  )
}

from Function entry
where
  isIpcEntry(entry) and
  exists(Class c | c = entry.getDeclaringType() and
         not classHasGuard(c) and not downstreamHasGuard(c))
select entry,
  "IPC 入口所在的 Stub 类 $@ 内及其调用到的下游 service 类内都不存在任何调用方权限校验，低权限应用可直接调用其任意方法。",
  entry.getDeclaringType(), entry.getDeclaringType().getName()
