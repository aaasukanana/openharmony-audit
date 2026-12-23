/**
 * @name Parcel 读出的类型标识未校验即向下转型
 * @description 从 Parcel 读出的类型标识未与目标类型比对即做静态转型，
 *              攻击者可构造类型混淆导致内存布局被误解释。
 * @kind problem
 * @problem.severity error
 * @security-severity 7.6
 * @precision low
 * @id cpp/ohos/parcelable-type-confusion
 * @tags security
 *       external/cwe/cwe-843
 *
 * 官方 CodeQL 有 CWE-843 的通用查询（cpp/type-confusion），
 * 但它只看结构体字段偏移兼容性，抓不到「类型标识来自 Parcel」这一模式。
 *
 * ── 2026-10-02 勘误（四仓联合库实测）────────────────────────────────
 * 原查询 `from ... Cast cast` 命中 `ability_manager_stub.cpp:442`：
 * `*abilityStartSetting` 解引用后传给 const 参数，编译器生成 `(const X)*`
 * 转换也被当成"向下转型"报出 —— 那是 const 限定不是类型混淆，是误报。
 * 已改为只认<b>作用在读出的指针变量本身</b>的显式转型（static_cast /
 * C 风格 / reinterpret_cast），并排除解引用后的 const 转换。实测
 * 442 误报消除、fixture 全过。
 *
 * ── 2026-10-03 勘误二（全新仓 communication_bluetooth 实测）─────────
 * 上一版把 OHOS 惯用的 `iface_cast<T>(obj)` 也当作命中目标，实测在
 * bluetooth 上造成 8/8 全部误报。根因：
 *   `iface_cast` 不是不安全转型。它的实现（iremote_broker.h:101-111）是
 *   `BrokerRegistration::NewInstance(descriptor, object)` —— 按<b>接口描述符</b>
 *   在注册表里查实例，类型不匹配时返回 nullptr；最后那个 static_cast 是
 *   对已注册 broker 的转型。它<b>不会</b>把攻击者可控的类型标识当目标类型，
 *   不构成 CWE-843 类型混淆，而且调用方拿到的是安全下转后的智能指针。
 *   所以 iface_cast 一律排除，只认程序员<b>手写</b>的裸显式转型
 *   （static_cast / C 风格 / reinterpret_cast），且要能证明这个转型
 *   的作用对象来自 Parcel 读出、又未经类型判定。
 */

import cpp

/**
 * 从 Parcel 读出对象引用的调用。
 *
 * 真实 API 是 `ReadRemoteObject()`（返回 `sptr<IRemoteObject>`），
 * `ReadParcelable` 在 OpenHarmony 里根本不存在。
 */
predicate isParcelObjectRead(FunctionCall fc) {
  exists(string n | n = fc.getTarget().getName() |
    n in ["ReadRemoteObject", "ReadParcelable", "readParcelable", "ReadStrongBinder"]
  )
}

/** 转型前对该值做过类型/有效性判定。判定的形式是 if 或 switch 直接比较它。 */
predicate isTypeChecked(Variable v) {
  exists(IfStmt cond | cond.getCondition().getAChild*() = v.getAnAccess())
  or
  exists(SwitchStmt sw | sw.getExpr().getAChild*() = v.getAnAccess())
}

/** 排除测试与 mock。 */
predicate inProductionCode(Expr e) {
  not e.getFile().getAbsolutePath().matches("%/test%")
  and not e.getFile().getAbsolutePath().matches("%fuzztest%")
  and not e.getFile().getBaseName().matches("%_test.c%")
  and not e.getFile().getBaseName().matches("%unittest%")
  and not e.getFile().getBaseName().matches("%_fuzzer.c%")
}

/**
 * ★ 只认<b>程序员显式写出的向下转型</b>，排除编译器隐式生成。
 *
 * 实测教训（四仓联合库 ability_manager_stub.cpp:442）：原查询 `from ... Cast cast`
 * 把 `*abilityStartSetting` 解引用后传给 const 参数产生的<b>隐式 const 引用绑定</b>
 * （表现为 `(const X)*`，是编译器生成的 `isCompilerGenerated()` 转换）也算进来 ——
 * 那不是类型混淆，是实打实的误报。
 *
 * 判定一条「Parcel 读出 → 显式强转 → 未经类型判定」链：
 *   ① Parcel 读出的指针赋给了变量 v（经变量中转也要追）
 *   ② 强转点 castPt 是<b>程序员手写</b>的裸显式转型
 *      （static_cast / C 风格 / reinterpret_cast，非编译器生成）。
 *      —— 注意不认 `iface_cast`：它是按 descriptor 经 BrokerRegistration
 *      校验的安全下转（见头部勘误二），不构成类型混淆。
 *   ③ v 从未在 if / switch 里做过类型判定（isTypeChecked）
 */
predicate downcastRead(Expr castPt, Variable v, FunctionCall read) {
  isParcelObjectRead(read) and
  v.getAnAssignedValue() = read and
  not isTypeChecked(v) and
  inProductionCode(castPt) and
  exists(Cast c |
    castPt = c and
    not c.isCompilerGenerated() and
    (c instanceof StaticCast or c instanceof CStyleCast or c instanceof ReinterpretCast) and
    // 向下转型作用在读出的<b>指针变量本身</b>（`static_cast<Widget*>(p)` 的
    // getExpr 是 `p`）。而 `*abilityStartSetting` 解引用后转 const 引用实参
    // 生成的 `(const X)*` 转换，getExpr 是 Pointer/ReferenceDereferenceExpr
    // —— 那是 const 限定不是类型混淆，必须排除（四仓 442 实测误报根因）。
    not c.getExpr() instanceof PointerDereferenceExpr and
    not c.getExpr() instanceof ReferenceDereferenceExpr and
    c.getExpr().getAChild*() = v.getAnAccess()
  )
}

from Variable v, FunctionCall read, Expr castPt, string castName
where
  downcastRead(castPt, v, read) and
  castName = "静态转型 " + castPt.toString()
select castPt,
  "从 Parcel 读出的 $@ 未经类型判定即向下转型（" + castName + "），攻击者可构造 Parcel 造成类型混淆。",
  v, v.getName()
