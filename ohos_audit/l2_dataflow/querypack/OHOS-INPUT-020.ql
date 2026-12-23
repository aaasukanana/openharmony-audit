/**
 * @name Observer registration lacks a caller quota
 * @description A caller can register observers without a per-caller count or quota check.
 * @kind problem
 * @problem.severity warning
 * @security-severity 6.5
 * @precision medium
 * @id cpp/ohos/observer-registration-without-quota
 * @tags security
 *       external/cwe/cwe-20
 */
import cpp

predicate isObserverRegistration(Function f) {
  (f.getName() = "AddObserver" or f.getName().matches("Register%Observer%")) and
  not f.getFile().getAbsolutePath().matches("%/test/%") and
  not f.getFile().getAbsolutePath().matches("%/tests/%") and
  not f.getFile().getAbsolutePath().matches("%/fuzztest/%")
}

predicate insertsObserver(FunctionCall call, Function f) {
  call.getEnclosingFunction() = f and
  (call.getTarget().getName() = "insert" or call.getTarget().getName() = "emplace") and
  exists(FunctionCall lookup |
    lookup.getEnclosingFunction() = f and
    lookup.getTarget().getName() = "find"
  )
}

predicate hasQuotaGuard(Function f) {
  exists(FunctionCall guard |
    guard.getEnclosingFunction() = f and
    (guard.getTarget().getName().matches("Get%Observer%Size") or
     guard.getTarget().getName().matches("Get%Observer%Count") or
     guard.getTarget().getName().matches("Check%Observer%Limit") or
     guard.getTarget().getName().matches("Check%Observer%Quota"))
  )
}

from Function f, FunctionCall insert
where isObserverRegistration(f) and insertsObserver(insert, f) and
  not hasQuotaGuard(f)
select insert, "Observer registration has no caller quota check; inspect identity-scoped limits and registration input validation."
