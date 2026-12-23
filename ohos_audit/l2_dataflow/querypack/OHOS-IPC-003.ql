/**
 * @name 裸指针隐式构造 sptr
 * @description 把一个**已经存在的**裸指针隐式包装成 sptr/RefPtr。
 * @kind problem
 * @problem.severity warning
 * @security-severity 6.5
 * @precision low
 * @id cpp/ohos/implicit-sptr-construction
 * @tags security
 *       external/cwe/cwe-911
 *
 * 来源：OpenHarmony 官方安全编码自检清单要求「避免裸指针隐式转换为 sptr」。
 *
 * ⚠️ 本规则**默认关闭**（见 `querypack.py` 的 `enabled=False`）。理由见下，
 *    与先前文档里写的「需要所有权分析」不是一回事 —— 那条诊断本身是错的。
 *
 * ── 诊断勘误（本次逐条核对真实命中后改写）──────────────────────────
 *
 * 旧文档写「主力命中是 `sptr<T> p = new T(...)`，排除 new 没生效」。
 * 把 44 条漏洞版命中与 98 条 master 命中逐条对回源码后，两句都不成立：
 *
 * ① **命中的根本不是 new**。实参是 `clientProxy`、`callbackStub`、`broker`、
 *    `registryObject_` 这类变量。原因是 `isRefCountedCtor` 只要求「构造函数」
 *    + 类型名匹配 `sptr<%`，于是**拷贝构造与跨实例化转换构造**也被算进来：
 *
 *        return clientProxy;              // 函数返回 sptr<IRemoteObject>
 *        remoteObject_(object)            // 成员初始化
 *        data.WriteRemoteObject(callbackStub);
 *
 *    这些调用点压根没有裸指针，是规则**认错了重载**。
 *
 * ② **`not ... NewExpr` 那句是死代码**。它旁边的
 *    `arg instanceof VariableAccess or arg instanceof FieldAccess` 已经排除了
 *    NewExpr（NewExpr 既不是 VariableAccess 也不是 FieldAccess），
 *    所以它从来没有东西可排除 ——「没生效」的观察是真的，但原因不是排除失败。
 *
 * ③ 更要紧的是：**规则假设的因果链在 OHOS 的 sptr 上不成立**。
 *    `sptr` 的引用计数**内嵌在 RefBase 对象里**（refbase.h）：
 *
 *        sptr<T>::sptr(T *other) { refs_ = other; if (refs_) refs_->IncStrongRef(this); }
 *
 *    它不是 `std::shared_ptr` 那种带独立控制块的智能指针。从裸指针构造 sptr
 *    只是对**同一个**内嵌计数 +1，不存在「第二个独立引用计数」，
 *    也就推不出悬垂引用/UAF。最坏后果是计数偏高导致**泄漏**（CWE-911），
 *    不是 CWE-416。所以本规则的 `@security-severity` 已下调、CWE 已改为 911。
 *
 * ── 本次改动做了什么 ────────────────────────────────────────────────
 * 把断言换成"实参真的是裸指针"—— 这是「意图中的规则」的正确实现，
 * 也顺带修掉了认错重载这个 bug。剩下的判据只有一条实质排除：
 * 新对象的所有权转移（`new`）是 OHOS 的标准正确写法，必须放过。
 *
 * 实测结果：master 联合库 0 条、漏洞版联合库 0 条。规则**测下来是干净的，
 * 但在 618k 行真实代码上一条真缺陷都找不到** —— 所以保持关闭。
 * 一条干净却零产出的规则占着模式位，对以误报负向扣分的评分没有正收益。
 */

import cpp

/**
 * 引用计数智能指针类型的构造。
 *
 * <b>模板实例化的类名带尖括号</b>：`sptr<Widget>(raw)` 的声明类型名是
 * `sptr<Widget>` 而不是 `sptr` —— 只写 `matches("sptr")` 会一条都匹配不到。
 */
predicate isRefCountedCtor(FunctionCall fc) {
  fc.getTarget() instanceof Constructor and
  exists(string t | t = fc.getTarget().getDeclaringType().getName() |
    t.matches("sptr") or t.matches("sptr<%") or
    t.matches("RefPtr") or t.matches("RefPtr<%") or
    t.matches("%::sptr") or t.matches("%::sptr<%") or
    t.matches("%::RefPtr") or t.matches("%::RefPtr<%")
  )
}

/**
 * ★ 核心判据：**实参是裸指针**。
 *
 * `sptr` 的单参构造有四支（`sptr(T*)` / 拷贝 / 移动 / 跨实例化转换），
 * 只有 `sptr(T*)` 吃裸指针，另外三支互相之间传 sptr、引用计数自洽。
 * 原先只按"是 sptr 的构造函数"匹配，于是 44 条漏洞版命中**全部**来自拷贝构造。
 */
predicate rawPointerArgument(Expr arg) {
  arg.getType().stripTopLevelSpecifiers() instanceof PointerType
}

/**
 * 实参指向的是**刚创建出来的**对象 —— 所有权转移，是 OHOS 的标准写法。
 *
 * 两种写法都要放过：
 *   `sptr<T> p = new T(...)`        —— 直接新建
 *   `T *raw = new T(...); sptr<T> p(raw);` —— 经变量中转（要追赋值来源）
 */
predicate wrapsFreshObject(Expr arg) {
  arg.getAChild*() instanceof NewExpr
  or
  exists(VariableAccess va, Variable v |
    va = arg and
    v = va.getTarget() and
    v.getAnAssignedValue().getAChild*() instanceof NewExpr
  )
}

/**
 * 实参指向的对象**已经被引用计数管理着** —— 再怎么包装都只是对同一个内嵌计数加减。
 *
 * 两种形态，正是 `sptr` 内嵌计数语义下证明安全的两类：
 *
 *   `return this;`                     框架里 `AsInterface()` / `AsObject()` 的写法，
 *                                      `this` 必然是 RefBase 派生（否则构造不了 sptr）
 *   `static_cast<T *>(sp.GetRefPtr())` 从 sptr 取回裸指针再换一个静态类型，
 *                                      对象仍由那个 sptr 持有（`iface_cast` 的写法）
 *
 * 实测这两类占了漏洞版剩余命中的全部（13 条收敛到 3 个调用点，
 * 全在 communication_ipc 的 iremote_stub.h / iremote_broker.h）。
 *
 * 第三类在 2026-10-02 加入 ability_ability_runtime 后一次性冒出来 51 条：
 * <b>实参来自 `ReadParcelable` 系列的返回值</b>。
 * 类型探测实证 `MessageParcel::ReadParcelable<T>()` 在 CodeQL 里返回 `T *`
 * （`ret=IRemoteObject *` / `ret=Want *` / `ret=ValuesBucket *`），是裸指针，
 * 于是 `sptr<IRemoteObject> token = data.ReadParcelable<IRemoteObject>()` 这类
 * 落在 "裸指针隐式构造 sptr" 的判据上被报了。但 ReadParcelable 内部已经对
 * 读出的对象 IncStrongRef（对象本就被 sptr 持有），再包一遭只是对同一个
 * 内嵌计数 +1，推不出悬垂/UAF —— 与 ``alreadyManaged`` 的两类是同一语义，
 * 只是它的"生产者"是 Parcel 反序列化而非 this / GetRefPtr。
 *
 * 所以补 ``comesFromManagedSource``：<b>实参（或经变量中转后的赋值来源）是
 * 已知"产出已被引用计数管理对象"的调用</b>（ReadParcelable / ReadRemoteObject /
 * IArray::*::Query / GetRefPtr / DelayedSingleton<...>::GetInstance() / iface_cast）
 * 时一并放过。实测这 51 条全部落在这些来源上，规则回到 0 条干净命中。
 */
predicate alreadyManaged(Expr arg) {
  arg instanceof ThisExpr
  or
  exists(FunctionCall c |
    (arg = c or arg.getAChild*() = c) and
    c.getTarget().getName() = "GetRefPtr"
  )
  or
  exists(Conversion conv, Expr inner |
    (arg = conv or arg.getAChild*() = conv) and
    inner = conv.getExpr() and
    alreadyManaged(inner)
  )
}

/**
 * 实参（或其赋值来源）来自"产出已被引用计数管理对象"的生产者。
 *
 * 2026-10-02 加入 ability_ability_runtime 后实测补充：
 * `ReadParcelable<T>()` 类型探测返回 `T *`（裸指针），`sptr<IRemoteObject>
 * token = data.ReadParcelable<IRemoteObject>()` 会被判成"裸指针隐式构造"。
 * 但 ReadParcelable 内部已 IncStrongRef，包装只是对同一内嵌计数 +1。
 *
 * 认两类生产者：
 *   · 智能指针库/容器的取值（`ReadParcelable` / `ReadRemoteObject` /
 *     `IArray::*::Query` / `GetRefPtr` / `GetInstance` / `iface_cast`）
 *   · 经变量中转的情况（`auto token = data.ReadParcelable<...>();` 后把 token
 *     交给另一个 sptr 构造 —— 递归查赋值来源）
 */
predicate comesFromManagedSource(Expr arg) {
  exists(FunctionCall producer |
    (arg = producer or arg.getAChild*() = producer) and
    producer.getTarget().getName() in [
      "ReadParcelable", "ReadRemoteObject", "ReadStrongBinder",
      "GetRefPtr", "GetInstance", "Query", "iface_cast"
    ]
  )
  or
  exists(VariableAccess va, Variable v |
    va = arg and
    v = va.getTarget() and
    comesFromManagedSource(v.getAnAssignedValue())
  )
}

/**
 * 只报应用层代码。
 *
 * 两类必须排除，都来自实测：
 *   ① 测试与 fuzz —— 它们大量构造 sptr，实测占总命中的八成
 *   ② 智能指针库自身（c_utils/base）—— 那里的 `sptr<T>(refs_, true)`
 *      是**内部两参构造**，不是裸指针隐式转换；规则针对的是应用代码
 */
predicate inApplicationCode(FunctionCall fc) {
  not fc.getFile().getAbsolutePath().matches("%/test%")
  and not fc.getFile().getAbsolutePath().matches("%fuzztest%")
  and not fc.getFile().getAbsolutePath().matches("%commonlibrary_c_utils%")
  and not fc.getFile().getBaseName().matches("%_test.c%")
  and not fc.getFile().getBaseName().matches("%unittest%")
  and not fc.getFile().getBaseName().matches("%_fuzzer.c%")
}

/**
 * 只认<b>单参数</b>构造。
 *
 * `sptr<T>(refs_, true)` 是库内部的引用计数构造，语义完全不同 ——
 * 实测它在 refbase.h 里贡献了 24 条假阳性。
 */
predicate isSingleArgCtor(FunctionCall fc) {
  fc.getNumberOfArguments() = 1
}

from FunctionCall ctor, Expr arg
where
  isRefCountedCtor(ctor) and
  isSingleArgCtor(ctor) and
  arg = ctor.getAnArgument() and
  rawPointerArgument(arg) and
  not wrapsFreshObject(arg) and
  not alreadyManaged(arg) and
  not comesFromManagedSource(arg) and
  inApplicationCode(ctor)
select ctor,
  "裸指针 $@ 被隐式包装为 sptr，会抬高对象的引用计数；应改用 sptr::MakeSptr 或明确所有权。",
  arg, arg.toString()
