/**
 * @name Pointer parameter dereferenced despite an explicit null check
 * @description Review paths where code explicitly treats the parameter as nullable but a dereference remains reachable.
 * @kind path-problem
 * @problem.severity warning
 * @security-severity 6.5
 * @precision medium
 * @id cpp/ohos/unchecked-pointer-parameter
 * @tags security
 *       external/cwe/cwe-476
 */
import cpp
import OhosFlow

predicate nonNullNode(DataFlow::Node node) {
  exists(Expr value, VariableAccess access, VariableAccess checked,
         StackVariable v, SsaDefinition def, GuardCondition guard |
    value = node.asExpr() and access = value.getUnconverted() and access.getTarget() = v and
    def.getAUse(v) = access and def.getAUse(v) = checked and
    guard.ensuresEq(checked, 0, value.getBasicBlock(), false)
  )
}

/** A comparison with NULL/0 is evidence that this function accepts nullable input. */
predicate locallyNullable(Parameter p) {
  exists(EQExpr comparison, VariableAccess access |
    comparison.getEnclosingFunction() = p.getFunction() and
    access = comparison.getAnOperand() and access.getTarget() = p and
    comparison.getAnOperand().getValue() = "0"
  )
  or
  exists(NEExpr comparison, VariableAccess access |
    comparison.getEnclosingFunction() = p.getFunction() and
    access = comparison.getAnOperand() and access.getTarget() = p and
    comparison.getAnOperand().getValue() = "0"
  )
}

module PointerConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) {
    exists(Parameter p |
      source.asParameter() = p and p.getUnspecifiedType() instanceof PointerType and
      locallyNullable(p) and
      exists(p.getFunction().getBlock()) and
      not p.getFile().getAbsolutePath().matches("/usr/%") and
      not p.getFile().getAbsolutePath().matches("%/test%")
    )
  }
  predicate isSink(DataFlow::Node sink) {
    exists(PointerDereferenceExpr deref |
      sink.asExpr() = deref.getOperand() and production(deref)
    )
    or
    exists(PointerFieldAccess field |
      sink.asExpr() = field.getQualifier() and production(field)
    )
    or
    exists(ArrayExpr array |
      sink.asExpr() = array.getArrayBase() and production(array) and
      array.getArrayBase().getUnspecifiedType() instanceof PointerType
    )
  }
  predicate isBarrier(DataFlow::Node node) { nonNullNode(node) }
}
module PointerFlow = DataFlow::Global<PointerConfig>;
import PointerFlow::PathGraph

from PointerFlow::PathNode source, PointerFlow::PathNode sink
where PointerFlow::flowPath(source, sink)
select sink.getNode(), source, sink,
  "Pointer parameter $@ is compared to NULL in this function and reaches a dereference without a dominating guard. " +
  "Review branch order and caller reachability; this is not proof of external exploitability.",
  source.getNode(), "parameter of " + source.getNode().asParameter().getFunction().getQualifiedName()
