/** Shared Parcel sources, sink arguments and dominating upper-bound guards. */
import cpp
import semmle.code.cpp.dataflow.new.DataFlow
import semmle.code.cpp.dataflow.new.TaintTracking
import semmle.code.cpp.controlflow.Guards

predicate parcelScalar(FunctionCall call) {
  call.getTarget().getName() in ["ReadInt32", "ReadUint32", "ReadInt64", "ReadUint64",
    "ReadInt16", "ReadUint16", "ReadInt8", "ReadUint8"]
}

/** Only length arguments, never arbitrary pointer/value arguments. */
predicate lengthArgument(FunctionCall call, Expr arg) {
  (call.getTarget().getName() in ["memcpy", "memmove", "memset"] and arg = call.getArgument(2))
  or
  (call.getTarget().getName() in ["memcpy_s", "memmove_s", "memset_s"] and arg = call.getArgument(3))
  or
  (call.getTarget().getName() in ["malloc", "calloc", "alloca", "ReadRawData", "ReadBuffer"]
    and arg = call.getArgument(0))
}

predicate fixedSafeCopy(FunctionCall call) {
  call.getTarget().getName() in ["memcpy_s", "memmove_s", "memset_s"] and
  exists(call.getArgument(1).getValue()) and
  not exists(int capacity |
    capacity = call.getArgument(0).getUnconverted().getUnspecifiedType().(ArrayType).getByteSize() and
    call.getArgument(1).getValue().toInt() > capacity
  )
}

/** A bound must hold in the actual use's block, not somewhere in the function. */
predicate upperBoundAt(Expr value, Expr use) {
  exists(GuardCondition guard, Expr bound, int offset,
         VariableAccess access, VariableAccess checked, StackVariable v, SsaDefinition def |
    access = value.getUnconverted() and access.getTarget() = v and
    def.getAUse(v) = access and def.getAUse(v) = checked and
    guard.ensuresLt(checked, bound, offset, use.getBasicBlock(), true) and
    exists(bound.getValue()) and bound.getValue().toInt() > 0
  )
}

predicate production(Expr e) {
  not e.getFile().getAbsolutePath().matches("%/test%") and
  not e.getFile().getAbsolutePath().matches("%fuzztest%") and
  not e.getFile().getBaseName().matches("%unittest%") and
  not e.getFile().getBaseName().matches("%_fuzzer.%")
}

/** A signed upper bound alone does not exclude negative lengths or indices. */
predicate nonNegativeAt(Expr value, Expr use) {
  value.getUnspecifiedType().(IntegralType).isUnsigned()
  or
  exists(GuardCondition guard, Expr bound, int offset,
         VariableAccess access, VariableAccess checked, StackVariable v, SsaDefinition def |
    access = value.getUnconverted() and access.getTarget() = v and
    def.getAUse(v) = access and def.getAUse(v) = checked and
    guard.ensuresLt(checked, bound, offset, use.getBasicBlock(), false) and
    bound.getValue().toInt() + offset >= 0
  )
}

/** Fixed arrays require a bound within their actual element count. */
predicate fixedArrayIndexSafe(ArrayExpr arr) {
  exists(int capacity, GuardCondition guard, Expr bound, int offset,
         VariableAccess access, VariableAccess checked, StackVariable v, SsaDefinition def |
    capacity = arr.getArrayBase().getUnspecifiedType().(ArrayType).getArraySize() and
    access = arr.getArrayOffset().getUnconverted() and access.getTarget() = v and
    def.getAUse(v) = access and def.getAUse(v) = checked and
    guard.ensuresLt(checked, bound, offset, arr.getBasicBlock(), true) and
    bound.getValue().toInt() + offset <= capacity and
    nonNegativeAt(arr.getArrayOffset(), arr)
  )
}

predicate boundedNode(DataFlow::Node node) {
  exists(Expr value | value = node.asExpr() |
    upperBoundAt(value, value) and nonNegativeAt(value, value)
  )
}

/** Identity aliases may inherit a guard; arithmetic transformations may not. */
predicate checkedMemoryLength(FunctionCall call, Expr arg) {
  exists(Expr value, GuardCondition guard, Expr bound, int offset,
         VariableAccess access, VariableAccess checked, StackVariable v, SsaDefinition def |
    access = value.getUnconverted() and access.getTarget() = v and
    def.getAUse(v) = access and def.getAUse(v) = checked and
    DataFlow::localFlow(DataFlow::exprNode(value), DataFlow::exprNode(arg)) and
    guard.ensuresLt(checked, bound, offset, call.getBasicBlock(), true) and
    bound.getValue().toInt() > 0 and nonNegativeAt(value, call) and
    not exists(int capacity |
      call.getTarget().getName() in ["memcpy", "memmove", "memset", "memcpy_s", "memmove_s", "memset_s"] and
      capacity = call.getArgument(0).getUnconverted().getUnspecifiedType().(ArrayType).getByteSize() and
      bound.getValue().toInt() + offset > capacity + 1
    )
  )
}
