/**
 * @name IPC 接口令牌缺失
 * @description 跨进程接口的两侧都可能漏掉接口令牌：Stub 的 OnRemoteRequest
 *              直接消费 Parcel 数据而不校验 ReadInterfaceToken，或 Proxy 在
 *              SendRequest 之前不写 WriteInterfaceToken。缺了它，任何进程都能
 *              用别的接口的 code 打进来，令牌混淆即跨接口越权（CWE-294）。
 * @kind problem
 * @problem.severity error
 * @security-severity 7.5
 * @precision medium
 * @id cpp/ohos/ipc-missing-interface-token
 * @tags security
 *       external/cwe/cwe-294
 *
 * 对应 CVE-2023-0035（communication_dsoftbus）
 *      CVE-2023-0036（inputmethod_imf）
 *
 * ── 为什么是这条规则 ──────────────────────────────────────────────
 * 语料里 CWE-294（认证绕过 / 重放）两条 CVE 的补丁**全部**是接口令牌：
 *
 *   CVE-2023-0035  dsoftbus：9 个 proxy/stub 文件里新增 33 处
 *                 `if (!data.WriteInterfaceToken(GetDescriptor()))`，
 *                 另有 4 处 ReadInterfaceToken 校验（共 36 处改动）。
 *   CVE-2023-0036  imf：平台回调 Stub 的 OnRemoteRequest 开头新增
 *                 `auto descriptorToken = data.ReadInterfaceToken();
 *                  if (descriptorToken != GetDescriptor()) return ...;`
 *
 * 而本 query 目录里**没有一个字提到 InterfaceToken**（`grep -l` 实测）。
 * OHOS-SA-001/002 管的是"调用方身份"（permission / caller uid），
 * 接口令牌是**另一条独立的防线** —— 这是实打实的模式位空档。
 *
 * ── 为什么两侧一起判 ─────────────────────────────────────────────
 * 令牌是**成对**的：Proxy 侧写、Stub 侧读并比对。两个分支判据不同，
 * 各判各的，命中哪侧就报哪侧 —— 定位到具体那一侧才有修复价值。
 *
 * ── 前提：抽取必须是**有头文件**的那一档 ─────────────────────────
 * 判据建立在"`data` 的类型能解析成 MessageParcel"之上。广度档
 * （`--build-mode=none`，不进 include 路径）下，语料仓
 * `#include "message_parcel.h"` 解析不到（该头在 communication_ipc 仓），
 * 于是 `data.ReadInt32()` 被抽成 `<error expr>`，类型判据落空 ——
 * **本规则静默零命中**。
 *
 * 方向是**安全**的（零命中而非海量误报），但"静默零命中"与"这段代码干净"
 * 在报告里长得一样。所以 querypack.py 里这条 QuerySpec 标了
 * `needs_interprocedural=True`：至少让非精度档下的命中不被当成可信路径。
 * 真正的修法是给建库喂 include 路径（compdb + 依赖桩），见
 * `database.create_database` 的 `build_command` 分支。
 *
 * 实测（inputmethod_imf CVE-2023-0036，两版各建一个库，同一份源码跑两档）：
 *   有头文件档 —— 漏洞版报 1 条（正是被补丁改的
 *   `PlatformCallbackStub::OnRemoteRequest`），修复版报 0 条。
 *   广度档 —— 两版都是 0 条（那一行是 `<error expr>`）。
 */

import cpp

// ============================================================ 排除项

predicate excluded(Location l) {
  l.getFile().getAbsolutePath().matches("%/test%") or
  l.getFile().getAbsolutePath().matches("%fuzztest%") or
  l.getFile().getBaseName().matches("%unittest%") or
  l.getFile().getBaseName().matches("%_test.cpp%") or
  l.getFile().getBaseName().matches("%_test.c%")
}

// ============================================================ Parcel 判据
//
// 按**类型名**判，不按 include 路径判 —— 各仓的头路径不统一
// （communication_ipc / dsoftbus 各有各的 include 布局）。

predicate isParcel(Type t) {
  t.getName().matches("%MessageParcel%") or
  exists(DerivedType d | d = t | d.getBaseType().getName().matches("%MessageParcel%"))
}

predicate isParcelAccess(VariableAccess v) { isParcel(v.getType()) }

// ============================================================ Stub 侧
//
// OnRemoteRequest（含各仓自定的 OnRemoteRequestInner 等变体）从 Parcel 读数据，
// 函数体内却从未读过接口令牌。

/** 该函数从某个 Parcel 对象上读了数据。 */
predicate readsFromParcel(Function f, VariableAccess data) {
  exists(FunctionCall c |
    c.getEnclosingFunction() = f and
    c.getTarget().getName().matches("Read%") and
    data = c.getQualifier() and
    isParcelAccess(data)
  )
}

predicate verifiesInterfaceToken(Function f) {
  exists(FunctionCall v |
    v.getEnclosingFunction() = f and
    v.getTarget().getName() = "ReadInterfaceToken"
  )
}

predicate stubMissesToken(Function f) {
  f.getName().matches("%OnRemoteRequest%") and
  readsFromParcel(f, _) and
  not verifiesInterfaceToken(f)
}

// ============================================================ Proxy 侧
//
// `remote->SendRequest(code, data, reply, option)` 的 data：函数内从未对这个
// Parcel 调过 WriteInterfaceToken。
//
// 已知召回缺口：把写令牌抽成自由函数 `WriteToken(data)` 再调用的写法认不出来
// （只认 `data.WriteInterfaceToken(...)` 这种直接调用）。语料里 dsoftbus 的
// 36 处改动全部是直接调用，所以先按直接调用判。

predicate isSendRequestData(FunctionCall send, VariableAccess data) {
  send.getTarget().getName().matches("%SendRequest%") and
  send.getNumberOfArguments() >= 3 and
  data = send.getArgument(1) and
  isParcelAccess(data)
}

predicate writesInterfaceToken(Variable v) {
  exists(FunctionCall w, VariableAccess q |
    w.getTarget().getName() = "WriteInterfaceToken" and
    q = w.getQualifier() and
    q.getTarget() = v
  )
}

predicate proxyMissesToken(FunctionCall send) {
  exists(VariableAccess data |
    isSendRequestData(send, data) and
    not writesInterfaceToken(data.getTarget())
  )
}

// ============================================================ 查询

from Locatable hit, string side, string what
where
  not excluded(hit.getLocation()) and
  (
    exists(Function f |
      f = hit and
      stubMissesToken(f) and
      side = "Stub" and
      what = "IPC 入口直接消费 Parcel 数据，却从未校验接口令牌"
    )
    or
    exists(FunctionCall send |
      send = hit and
      proxyMissesToken(send) and
      side = "Proxy" and
      what = "跨进程调用在 SendRequest 前从未写入接口令牌"
    )
  )
select hit,
  side + " 侧" + what +
  "（应当 ReadInterfaceToken == GetDescriptor() / 先 WriteInterfaceToken(GetDescriptor())）——" +
  "缺了令牌，任何进程都能拿别的接口的 code 打进来，造成跨接口越权" +
  "（CWE-294，历史 CVE：CVE-2023-0035 / CVE-2023-0036）。"
