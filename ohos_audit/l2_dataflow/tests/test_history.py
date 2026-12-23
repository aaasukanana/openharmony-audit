import subprocess

from ohos_audit.core import Finding, Loc, SecurityTarget, SnapshotRecord
from ohos_audit.l2_dataflow.history import (
    SnapshotQueryEvidence,
    _changed_regions,
    evaluate_history,
)


def git(root, *args):
    return subprocess.run(
        ["git", "-C", str(root), *args], capture_output=True, text=True, check=True
    ).stdout.strip()


def pair(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    git(root, "init", "-q")
    git(root, "config", "user.name", "Test")
    git(root, "config", "user.email", "test@example.invalid")
    (root / "lookup.c").write_text(
        "int lookup(const char *name) { return hash(name); }\n"
    )
    git(root, "add", ".")
    git(root, "commit", "-qm", "before")
    old = git(root, "rev-parse", "HEAD")
    (root / "lookup.c").write_text(
        "int lookup(const char *name) { if (name == NULL) return 0; return hash(name); }\n"
    )
    git(root, "commit", "-qam", "after")
    new = git(root, "rev-parse", "HEAD")
    vulnerable = tmp_path / "vulnerable"
    git(root, "worktree", "add", "-q", "--detach", str(vulnerable), old)
    target = SecurityTarget(cve_id="CVE-2099-0001", repo="sample", cwe="CWE-476")
    snap = SnapshotRecord(
        cve_id=target.cve_id,
        repo=target.repo,
        source_repo=str(root),
        vulnerable_commit=old,
        fix_commit=new,
        snapshot_path=str(vulnerable),
        fixed_snapshot_path=str(root),
        status="created",
    )
    return target, snap


def test_heuristic_coverage_does_not_count_as_query_detection(tmp_path):
    target, snap = pair(tmp_path)
    report = evaluate_history([target], [snap])
    assert report["snapshot_available"] == 1
    assert report["heuristic_covered"] == 1
    assert report["heuristic_disappeared"] == 1
    assert report["query_evaluated"] == report["query_candidate_hits"] == 0


def test_query_provenance_and_diff_anchors_are_not_recall(tmp_path):
    target, snap = pair(tmp_path)
    finding = Finding(
        finding_id="a",
        repo="sample",
        query_id="q",
        cwe="CWE-476",
        source=Loc(file="lookup.c", line=1),
        sink=Loc(file="lookup.c", line=1),
        tier="diff",
    )
    evidence = SnapshotQueryEvidence(
        vulnerable_commit=snap.vulnerable_commit, findings=[finding]
    )
    report = evaluate_history(
        [target], [snap], query_findings={target.cve_id: evidence}
    )
    assert report["query_evaluated"] == 1 and report["query_candidate_hits"] == 0
    wrong = evidence.model_copy(update={"vulnerable_commit": "wrong"})
    report = evaluate_history([target], [snap], query_findings={target.cve_id: wrong})
    assert report["query_evaluated"] == 0
    assert report["rows"][0]["query_status"] == "unverified_input"


def test_fixed_query_result_is_evaluated_separately(tmp_path):
    target, snap = pair(tmp_path)
    finding = Finding(
        finding_id="a",
        repo="sample",
        query_id="q",
        cwe="CWE-476",
        source=Loc(file="lookup.c", line=1),
        sink=Loc(file="lookup.c", line=1),
    )
    evidence = SnapshotQueryEvidence(
        vulnerable_commit=snap.vulnerable_commit,
        findings=[finding],
        fixed_commit=snap.fix_commit,
        fixed_findings=[],
    )
    report = evaluate_history(
        [target], [snap], query_findings={target.cve_id: evidence}
    )
    assert report["query_candidate_hits"] == report["query_disappeared_in_fix"] == 1


def test_deleted_source_is_in_the_vulnerable_evaluation():
    diff = "diff --git a/old.c b/old.c\n--- a/old.c\n+++ /dev/null\n@@ -1,3 +0,0 @@\n"
    assert _changed_regions(diff) == {"old.c": [(1, 3)]}
    assert _changed_regions(diff, fixed=True) == {}


def test_intermediate_function_is_not_enough_to_claim_cve_hit(tmp_path):
    from ohos_audit.l2_dataflow.history import _finding_at_fix

    (tmp_path / "lookup.c").write_text(
        "int lookup(char *name) {\n if (!name) return 0;\n other();\n return hash(name);\n}\n"
    )
    finding = Finding(
        finding_id="a",
        repo="r",
        query_id="q",
        cwe="CWE-476",
        source=Loc(file="other.c", line=1),
        sink=Loc(file="alloc.c", line=1),
        path=[Loc(file="lookup.c", line=3, func="lookup")],
    )
    assert not _finding_at_fix(tmp_path, finding, {"lookup.c": [(2, 2)]})
    assert _finding_at_fix(tmp_path, finding, {"lookup.c": [(3, 3)]})


def test_different_source_contract_is_not_the_same_fixed_candidate(tmp_path):
    target, snap = pair(tmp_path)
    old = Finding(
        finding_id="a",
        repo="sample",
        query_id="q",
        cwe="CWE-476",
        source=Loc(file="lookup.c", line=1, func="lookup", code="name"),
        sink=Loc(file="hash.c", line=5, func="hash"),
    )
    other = old.model_copy(
        update={
            "finding_id": "b",
            "source": Loc(file="lookup.c", line=1, func="lookup", code="other"),
        }
    )
    evidence = SnapshotQueryEvidence(
        vulnerable_commit=snap.vulnerable_commit,
        findings=[old],
        fixed_commit=snap.fix_commit,
        fixed_findings=[other],
    )
    report = evaluate_history(
        [target], [snap], query_findings={target.cve_id: evidence}
    )
    assert report["query_disappeared_in_fix"] == 1
