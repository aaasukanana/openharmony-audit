// SPDX-License-Identifier: MIT
// Upstream copyright and permission notice: CODEQL-LICENSE.txt
// Adapted from codeql cpp/descriptor-may-not-be-closed.
/**
 * @name OpenHarmony descriptor may not be closed
 * @description Failing to close resources in the function that opened them makes it difficult to avoid and detect resource leaks.
 * @kind problem
 * @id cpp/ohos/descriptor-may-not-be-closed
 * @problem.severity warning
 * @security-severity 7.8
 * @tags efficiency
 *       security
 *       external/cwe/cwe-772
 */

import semmle.code.cpp.pointsto.PointsTo
import Negativity

predicate closeCall(FunctionCall fc, Variable v) {
  (fc.getTarget().hasGlobalOrStdName("close") or fc.getTarget().getName() = "lwip_close") and
  v.getAnAccess() = fc.getArgument(0)
  or
  fc.getTarget().getName() = "__syscall" and
  v.getAnAccess() = fc.getArgument(1) and
  exists(MacroInvocation mi |
    mi.getMacroName() = "SYS_close" and mi.getFile() = fc.getFile() and
    mi.getLocation().getStartLine() = fc.getLocation().getStartLine()
  )
  or
  exists(FunctionCall midcall, Function mid, int arg |
    fc.getArgument(arg) = v.getAnAccess() and
    fc.getTarget() = mid and
    midcall.getEnclosingFunction() = mid and
    closeCall(midcall, mid.getParameter(arg))
  )
}

predicate openDefinition(StackVariable v, ControlFlowNode def) {
  exists(Expr expr | exprDefinition(v, def, expr) and allocateDescriptorCall(expr))
}

predicate openReaches(ControlFlowNode def, ControlFlowNode node) {
  openDefinition(_, def) and node = def.getASuccessor()
  or
  exists(StackVariable v, ControlFlowNode mid |
    openDefinition(v, def) and
    openReaches(def, mid) and
    not errorSuccessor(v, mid) and
    not closeCall(mid, v) and
    not assignedToFieldOrGlobal(v, mid) and
    node = mid.getASuccessor()
  )
}

predicate assignedToFieldOrGlobal(StackVariable v, AssignExpr assign) {
  assign.getRValue() = v.getAnAccess() and
  (
    exists(Variable external |
      assign.getLValue().(VariableAccess).getTarget() = external and
      (external instanceof Field or external instanceof GlobalVariable)
    )
    or
    exists(PointerDereferenceExpr deref, Parameter outParam |
      assign.getLValue() = deref and
      deref.getAChild*().(VariableAccess).getTarget() = outParam
    )
  )
}

from StackVariable v, ControlFlowNode def, ReturnStmt ret
where
  openDefinition(v, def) and
  openReaches(def, ret) and
  ret.getExpr().getValue() = "0" and
  not ret.getExpr().getAChild*() = v.getAnAccess()
select ret,
  "Descriptor assigned to '" + v.getName().toString() + "' (line " +
    def.getLocation().getStartLine().toString() + ") may not be closed."
