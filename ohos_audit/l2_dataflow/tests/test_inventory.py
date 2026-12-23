import json
from types import SimpleNamespace

from ohos_audit.core import Finding, Loc, Severity, Workspace
from ohos_audit.l2_dataflow.filter import enforce_finding_budget
from ohos_audit.l2_dataflow.inventory import save_all_findings


def test_inventory_keeps_candidates_outside_downstream_budget(tmp_path):
    ws = Workspace.create(tmp_path, "run")
    ctx = SimpleNamespace(workspace=ws)
    candidates = [
        Finding(
            finding_id=str(i),
            repo="repo",
            query_id="query",
            cwe="CWE-20",
            source=Loc(file="a.cpp", line=i + 1),
            sink=Loc(file="a.cpp", line=i + 1),
            severity=Severity.MEDIUM,
        )
        for i in range(4)
    ]
    ref = save_all_findings(ctx, candidates)
    saved = [json.loads(line) for line in (ws.artifacts / ref).read_text().splitlines()]
    assert len(enforce_finding_budget(candidates, 1)) == 1
    assert enforce_finding_budget(candidates, None) == candidates
    assert [item["finding_id"] for item in saved] == ["0", "1", "2", "3"]
    assert save_all_findings(ctx, candidates) == ref
