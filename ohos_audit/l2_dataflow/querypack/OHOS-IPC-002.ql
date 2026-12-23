/**
 * @name Parcel length flows into an unchecked memory operation
 * @description Tracks aliases and calls of Parcel scalar input into a memory length.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 8.6
 * @precision medium
 * @id cpp/ohos/parcel-unchecked-length
 * @tags security
 *       external/cwe/cwe-787
 */
import cpp
import OhosFlow

module ParcelLengthConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) { parcelScalar(source.asExpr()) }
  predicate isSink(DataFlow::Node sink) {
    exists(FunctionCall call, Expr arg |
      lengthArgument(call, arg) and sink.asExpr() = arg and
      production(call) and not fixedSafeCopy(call) and not checkedMemoryLength(call, arg)
    )
  }
}
module ParcelLengthFlow = TaintTracking::Global<ParcelLengthConfig>;
import ParcelLengthFlow::PathGraph

from ParcelLengthFlow::PathNode source, ParcelLengthFlow::PathNode sink
where ParcelLengthFlow::flowPath(source, sink)
select sink.getNode(), source, sink,
  "Parcel input $@ reaches this memory length without a dominating upper-bound check.",
  source.getNode(), "untrusted scalar"
