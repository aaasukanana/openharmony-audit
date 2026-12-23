/**
 * @name ArkTS ANI Stub 缺少权限校验
 * @description ANI（ArkTS Native Interface）Stub 处理外部请求时执行特权操作，
 *              但处理函数内不存在任何权限校验调用，低权限应用可直接调用。
 * @kind problem
 * @problem.severity error
 * @security-severity 8.1
 * @precision medium
 * @id javascript/ohos/ani-stub-missing-permission-check
 * @tags security
 *       external/cwe/cwe-862
 *
 * 与 C++ 侧 OHOS-SA-001 同构，但作用在 ArkTS（OpenHarmony 的 TS 方言）上。
 *
 * ⚠️ 运行期未实测：本环境没有 CodeQL 的 javascript 查询包
 * （见 L2 的 ``js_engine_unavailable`` 降级与报告的「环境待办」）。
 * 本规则的精度必须由 L7 基准集在装好 JS 包后重测，**不得**据此声称
 * 已覆盖 ArkTS 攻击面。@precision 暂标 medium 正是这个意思。
 *
 * 与 C++ 侧的差异：ArkTS 的权限校验走 ``@ohos.abilityAccessCtrl`` 的
 * ``checkAccessToken`` / ``requestPermissionsFromUser``，命名与 C++ 完全不同，
 * 所以守卫谓词必须另写一份，不能复用 cpp 侧的 ``isGuardCall``。
 */

import javascript

/**
 * ArkTS 侧的权限校验调用。
 *
 * 命名取自 OpenHarmony ArkTS 实际 API：
 *   ``checkAccessToken`` / ``checkAccessTokenSync``（@ohos.abilityAccessCtrl）
 *   ``requestPermissionsFromUser``（向用户申请）
 *   ``verifyAccessToken`` / ``isSACall`` / ``getCallingUid``（系统内建）
 */
predicate isGuardCall(CallExpr c) {
  exists(string n | n = c.getCalleeName() |
    n.matches("%checkAccessToken%") or
    n.matches("%requestPermissionsFromUser%") or
    n.matches("%verifyAccessToken%") or
    n.matches("%isSACall%") or
    n.matches("%getCallingUid%")
  )
}

/** ANI Stub 类：跨进程入口。非 ANI 的普通类不进这条规则。 */
class AniStub extends ClassDefinition {
  AniStub() { this.getName().matches("%AniStub%") }
}

from AniStub stub, Function handler
where
  handler = stub.getAMethod() and
  handler.getName().matches("%onRemoteRequest%") and
  not exists(CallExpr guard |
    guard.getEnclosingFunction() = handler and isGuardCall(guard)
  )
select handler,
  "ANI Stub " + stub.getName() + " 的处理函数 " + handler.getName() +
    " 执行特权操作但未校验调用方权限"
