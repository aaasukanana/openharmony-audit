/**
 * @name Unguarded pointer passed to a null-intolerant C helper
 * @description A pointer parameter reaches a helper that dereferences it without an earlier null return.
 * @kind problem
 * @problem.severity warning
 * @security-severity 6.5
 * @precision medium
 * @id cpp/ohos/unguarded-pointer-helper-call
 * @tags security
 *       external/cwe/cwe-476
 */
import cpp

predicate guarded(Parameter p, Expr use) {
  exists(IfStmt check, EQExpr eq, VariableAccess access, ReturnStmt ret |
    eq = check.getCondition().getAChild*() and
    access = eq.getAnOperand() and access.getTarget() = p and
    eq.getAnOperand().getValue() = "0" and
    ret = check.getThen().getAChild*() and
    check.getLocation().getStartLine() < use.getLocation().getStartLine()
  )
}

from FunctionCall call, Parameter p
where call.getEnclosingFunction() = p.getFunction() and
  p.getUnspecifiedType() instanceof PointerType and
  call.getArgument(0).(VariableAccess).getTarget() = p and
  call.getTarget().getName() = ["hash", "strlen", "strcmp", "strchr", "strstr"] and
  not guarded(p, call)
select call, "Pointer parameter '" + p.getName() + "' reaches a null-intolerant helper without a dominating non-null check."
