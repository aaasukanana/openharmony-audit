/**
 * @name Parcel 反序列化返回值未判空即解引用
 * @description MessageParcel::ReadParcelable 等返回的指针未判空即被解引用，
 *              畸形 Parcel 可触发空指针解引用。
 * @kind problem
 * @problem.severity warning
 * @security-severity 7.5
 * @precision high
 * @id cpp/ohos/parcel-unchecked-dereference
 * @tags security
 *       external/cwe/cwe-476
 *
 * 这是六条模式里最简单的一条，用它先验证"Joern 原型 → CodeQL 移植"
 * 这条路走得通，再考虑其余五条。
 */

import cpp

/**
 * 从 Parcel 读出对象引用的调用。
 *
 * <b>真实 API 是 `ReadRemoteObject`，不是 `ReadParcelable`</b>：
 * `MessageParcel` 的签名是 `sptr<IRemoteObject> ReadRemoteObject();`，
 * 返回的是<b>智能指针</b>而不是裸指针。按裸指针模型写的规则在这套 API 上
 * 一条都匹配不到 —— 这是实测查出来的。
 */
predicate isParcelObjectRead(FunctionCall fc) {
  exists(string n | n = fc.getTarget().getName() |
    n in ["ReadRemoteObject", "ReadParcelable", "readParcelable", "ReadStrongBinder"]
  )
}

/**
 * 变量是否被判定过为空。
 *
 * 两种写法都要认：
 *   · 智能指针：`if (value == nullptr)` —— 表现为对 `operator==` / `operator!=` 的调用
 *   · 裸指针：`if (ptr == nullptr)` —— 表现为字面量比较
 *
 * 实测本代码库中 `ReadRemoteObject()` 的返回值<b>全部</b>走了第一种，
 * 没有一处漏检 —— 这正是这条规则在该库上应当保持沉默的原因。
 */
predicate isNullTested(Variable v) {
  exists(FunctionCall eq, VariableAccess acc |
    acc.getTarget() = v and
    eq.getQualifier() = acc and
    eq.getTarget().getName() in ["operator==", "operator!="]
  )
  or
  exists(EqualityOperation eq, VariableAccess acc |
    acc.getTarget() = v and
    eq.getAnOperand() = acc and
    exists(eq.getAnOperand().getValue())
  )
}

/**
 * 裸指针解引用。智能指针走的是重载的 `operator->`，另算（smartDerefOfParcel）。
 *
 * 认三种形态（泛化，2026-10-03 泛化样本补位）：
 *   · 显式 `*p`   —— PointerDereferenceExpr / ReferenceDereferenceExpr
 *   · 成员访问 `p->data` —— FieldAccess（`->` 解引用隐式发生在成员访问里，
 *     真实 OHOS 读字段几乎全走这种形态，旧规则只认显式 `*` 会漏）
 *   · 非 operator 方法调用 `p->Method()` —— MemberFunctionCall
 *     （operator* / operator-> 留给 smartDerefOfParcel，避免与智能指针路径重复命中）
 */
predicate isRawDeref(Expr e, Variable v) {
  // 显式 * 解引用
  (e instanceof PointerDereferenceExpr or e instanceof ReferenceDereferenceExpr) and
  e.getAChild*() = v.getAnAccess()
  or
  // 成员访问 `p->data`（FieldAccess，隐式解引用）
  exists(FieldAccess fa |
    e = fa and
    fa.getQualifier().getAChild*() = v.getAnAccess()
  )
  or
  // 非 operator 的方法调用 `p->Method()`；operator* / operator-> 留给 smartDerefOfParcel。
  // 排除析构函数（`~sptr` / `~T`，名字带 ~）：作用域结束时的析构不是攻击者可控的
  // 解引用，纯安全，会制造大最误报 —— 2026-10-03 实测 bluetooth 上 method-call 分支
  // 命中全是 ~sptr / ~BluetoothGattDevice 这一类析构（22 条无一真解引用）。
  exists(FunctionCall mc |
    e = mc and
    not mc.getTarget().getName() in ["operator*", "operator->"] and
    not mc.getTarget().getName().matches("%~%") and
    mc.getQualifier().getAChild*() = v.getAnAccess()
  )
}

/** NAPI 桥接层 —— 校验模型由 NAPI 承担，Source 不来自服务端解包路径。 */
predicate isNapiBridge(File f) {
  exists(string path | path = f.getAbsolutePath() | path.toLowerCase().matches("%napi%"))
}

/** 排除测试 / mock / NAPI 桥接（泛化后字段/方法解引用会扫到 NAPI 的 ReadMessage 包装，
    这些不是服务端 Stub 解包路径 → 计入误报；与 IPC-005 同判据，2026-10-03 补入）。 */
predicate inProductionCode(Expr e) {
  not e.getFile().getAbsolutePath().matches("%/test%")
  and not e.getFile().getBaseName().matches("%_test.c%")
  and not e.getFile().getBaseName().matches("%unittest%")
  and not e.getFile().getAbsolutePath().matches("%fuzztest%")
  and not e.getFile().getBaseName().matches("%_fuzzer.c%")
  and not isNapiBridge(e.getFile())
}

/**
 * 智能指针（unique_ptr / shared_ptr）持有 Parcel 读出值，随后被解引用。
 *
 * `std::unique_ptr<X> dev(data.ReadParcelable<X>());` 后的取址与箭头解引用
 * 是 operator-star 与 operator-arrow 的<b>成员调用</b>（qualifier 是 dev），不是
 * PointerDereferenceExpr —— 裸指针那套 isRawDeref 认不到，于是漏报。
 * 这是 2026-10-03 在 communication_bluetooth 上实测补进的形态
 * （client_callback:168、client_proxy:353/409 三处真漏）。
 */
predicate smartDerefOfParcel(Expr e, Variable dev, FunctionCall read) {
  isParcelObjectRead(read) and
  not isNullTested(dev) and
  exists(ConstructorCall ctor |
    dev.getAnAssignedValue() = ctor and
    ctor.getAnArgument().getAChild*() = read
  ) and
  exists(FunctionCall mfc |
    e = mfc and
    mfc.getQualifier().getAChild*() = dev.getAnAccess() and
    mfc.getTarget().getName() in ["operator*", "operator->"]
  )
}

from FunctionCall read, Variable v, Expr use
where
  isParcelObjectRead(read) and
  inProductionCode(use) and
  (
    (v.getAnAssignedValue() = read and isRawDeref(use, v) and not isNullTested(v))
    or
    (smartDerefOfParcel(use, v, read))
  )
select use,
  "从 Parcel 读出的 $@ 未判空即被解引用（含智能指针包裹形态），攻击者可构造畸形 Parcel 触发崩溃。",
  v, v.getName()
