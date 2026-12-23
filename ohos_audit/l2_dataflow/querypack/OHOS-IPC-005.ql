/**
 * @name Parcel index flows into an unchecked array access
 * @description Tracks aliases and calls of Parcel scalar input into array or vector indices.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 7.8
 * @precision medium
 * @id cpp/ohos/parcel-unchecked-index
 * @tags security
 *       external/cwe/cwe-125
 */
import cpp
import OhosFlow

module ParcelIndexConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) { parcelScalar(source.asExpr()) }
  predicate isSink(DataFlow::Node sink) {
    exists(ArrayExpr arr | sink.asExpr() = arr.getArrayOffset() and production(arr) and not fixedArrayIndexSafe(arr))
    or
    exists(FunctionCall sub |
      sub.getTarget().getName() = "operator[]" and
      sink.asExpr() = sub.getArgument(0) and production(sub)
    )
  }
}
module ParcelIndexFlow = TaintTracking::Global<ParcelIndexConfig>;
import ParcelIndexFlow::PathGraph

from ParcelIndexFlow::PathNode source, ParcelIndexFlow::PathNode sink
where ParcelIndexFlow::flowPath(source, sink)
select sink.getNode(), source, sink,
  "Parcel input $@ reaches an array or container index without a dominating bound.",
  source.getNode(), "untrusted index"
