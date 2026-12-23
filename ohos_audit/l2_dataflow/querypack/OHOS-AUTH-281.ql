/**
 * @name Sensitive permission request lacks caller authorization
 * @description An IPC handler returns requested permissions for a parcel-supplied token without checking the calling identity or permission.
 * @kind problem
 * @problem.severity error
 * @security-severity 7.5
 * @precision medium
 * @id cpp/ohos/requested-permissions-without-caller-check
 * @tags security
 *       external/cwe/cwe-281
 */
import cpp

predicate isSensitiveRequest(Function f) {
  (f.getName() = "GetReqPermissionsInner" or
   f.getName().matches("GetSensitive%PermissionsInner")) and
  not f.getFile().getAbsolutePath().matches("%/test/%") and
  not f.getFile().getAbsolutePath().matches("%/tests/%") and
  not f.getFile().getAbsolutePath().matches("%/fuzztest/%")
}

predicate readsRequestedToken(Function f) {
  exists(FunctionCall read |
    read.getEnclosingFunction() = f and
    (read.getTarget().getName() = "ReadUint32" or
     read.getTarget().getName() = "ReadInt32"))
}

predicate hasCallerAuthorization(Function f) {
  exists(FunctionCall guard |
    guard.getEnclosingFunction() = f and
    (guard.getTarget().getName() = "IsSystemAppCalling" or
     guard.getTarget().getName() = "IsPrivilegedCalling" or
     guard.getTarget().getName() = "VerifyAccessToken" or
     guard.getTarget().getName().matches("Check%Calling%Permission%"))
  )
}

from Function f, FunctionCall call
where isSensitiveRequest(f) and readsRequestedToken(f) and
  call.getEnclosingFunction() = f and
  call.getTarget().getName() = "GetReqPermissions" and
  not hasCallerAuthorization(f)
select call, "Requested permissions for a parcel-supplied token are returned without a caller identity and authorization check."
