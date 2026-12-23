"""真实 Git、真实 HTTP 与阶段落盘验证，不替换流水线入口。"""

from __future__ import annotations

import json
import subprocess
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from ohos_audit.core import Config, RunContext, Workspace
from ohos_audit.graph.cli import main
from ohos_audit.graph.console import ConsoleStore, handler_for
from ohos_audit.graph.pipeline import Pipeline
from ohos_audit.graph.progress import read_jsonl
from ohos_audit.graph.repository import (
    prepare_repository,
    validate_run_id,
    validate_source,
)


@pytest.fixture
def repository(tmp_path):
    root = tmp_path / "communication_ipc"
    root.mkdir()
    subprocess.run(
        ["git", "init", "-b", "main", str(root)], check=True, capture_output=True
    )
    subprocess.run(["git", "-C", str(root), "config", "user.name", "Test"], check=True)
    subprocess.run(
        ["git", "-C", str(root), "config", "user.email", "test@example.invalid"],
        check=True,
    )
    (root / "example_stub.cpp").write_text(
        "int OnRemoteRequest(unsigned int code) { return code; }", encoding="utf-8"
    )
    subprocess.run(["git", "-C", str(root), "add", "."], check=True)
    subprocess.run(
        ["git", "-C", str(root), "commit", "-m", "fixture"],
        check=True,
        capture_output=True,
    )
    subprocess.run(["git", "-C", str(root), "branch", "release"], check=True)
    return root


def test_checkout_isolated_and_resolves_non_default_branch(repository, tmp_path):
    original = (repository / "example_stub.cpp").read_text()
    ws = Workspace.create(tmp_path / "data", "checkout")
    record = prepare_repository(str(repository), ws, "release")
    assert len(record["commit"]) == 40
    assert (ws.repos / "communication_ipc" / "example_stub.cpp").read_text() == original
    (ws.repos / "communication_ipc" / "example_stub.cpp").write_text(
        "modified", encoding="utf-8"
    )
    assert (repository / "example_stub.cpp").read_text() == original
    with pytest.raises(ValueError, match="改动"):
        prepare_repository(str(repository), ws, "release")


@pytest.mark.parametrize(
    "source",
    [
        "--upload-pack=bad",
        "https://token@github.com/org/repo",
        "file:///etc",
        "ext::command",
        "git://github.com/org/repo",
    ],
)
def test_bad_repository_source_rejected(source):
    with pytest.raises(ValueError):
        validate_source(source)


@pytest.mark.parametrize("value", ["../run", "/tmp/run", "run/name", "..", ""])
def test_bad_run_id_rejected(value):
    with pytest.raises(ValueError):
        validate_run_id(value)


def test_real_pipeline_publishes_eight_stages_and_downloadable_artifacts(
    repository, tmp_path
):
    root = tmp_path / "data"
    cfg = Config()
    cfg.paths.data_root = str(root)
    cfg.l0.rules_mode = "L0-a"
    ws = Workspace.create(root, "real-run")
    record = prepare_repository(str(repository), ws)
    run = RunContext(
        repos=[record["name"]], branch=record["commit"], config_hash=cfg.stable_hash()
    )
    result = Pipeline(cfg, run, ws).run()
    events = read_jsonl(ws.logs / "stages.jsonl")
    assert [e["layer"] for e in events if e["event"] == "finished"] == [
        f"L{i}" for i in range(8)
    ]
    store = ConsoleStore(root)
    task = store.detail("real-run")
    assert task["completed"] == 8
    assert task["status"] == "degraded"
    assert task["stages"][0]["artifacts"]
    assert task["stages"][4]["status"] == "no_input"
    assert task["stages"][6]["status"] == "no_input"
    assert len(task["reports"]) >= 2
    for kind, ref in result.steps[0].artifacts.items():
        assert store.file("real-run", "artifacts", ref).is_file(), kind
    with pytest.raises(FileNotFoundError):
        store.file("real-run", "reports", "../../../outside")
    outside = tmp_path / "private.txt"
    outside.write_text("secret", encoding="utf-8")
    (ws.reports / "escape.txt").symlink_to(outside)
    with pytest.raises(FileNotFoundError):
        store.file("real-run", "reports", "escape.txt")


def test_stage_crash_visible_in_progress_and_console(tmp_path, monkeypatch):
    root = tmp_path / "data"
    cfg = Config()
    cfg.paths.data_root = str(root)
    cfg.l0.rules_mode = "L0-a"
    ws = Workspace.create(root, "crash")
    pipe = Pipeline(cfg, RunContext(repos=[]), ws)
    original = pipe._run_stage

    def crash(stage, state, **kwargs):
        if stage == "L2":
            raise RuntimeError("expected failure")
        return original(stage, state, **kwargs)

    monkeypatch.setattr(pipe, "_run_stage", crash)
    pipe.run()
    task = ConsoleStore(root).detail("crash")
    assert task["status"] == "failed"
    assert task["stages"][2]["status"] == "failed"
    assert task["completed"] == 8


def test_partial_jsonl_is_readable(tmp_path):
    path = tmp_path / "events.jsonl"
    path.write_text('{"layer":"L0"}\n{"layer":', encoding="utf-8")
    assert read_jsonl(path) == [{"layer": "L0"}]


def test_http_ui_and_reject_cross_origin_submission(tmp_path):
    store = ConsoleStore(tmp_path)
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_for(store))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_port}"
    try:
        with urllib.request.urlopen(base) as response:
            assert "新建审计" in response.read().decode()
        with urllib.request.urlopen(base + "/api/tasks") as response:
            assert json.load(response) == []
        request = urllib.request.Request(
            base + "/api/tasks",
            data=b"{}",
            headers={
                "Content-Type": "application/json",
                "Origin": "https://external.invalid",
            },
        )
        with pytest.raises(urllib.error.HTTPError) as error:
            urllib.request.urlopen(request)
        assert error.value.code == 403
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_restart_marks_unfinished_job_interrupted(tmp_path):
    path = tmp_path / "console" / "tasks" / "old.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"id": "old", "status": "running"}), encoding="utf-8")
    task = ConsoleStore(tmp_path).detail("old")
    assert task["status"] == "interrupted"
    assert "重启" in task["error"]


def test_single_repo_cli_preserves_runs_and_loads_isolated_prior(
    repository, tmp_path, capsys
):
    common = [
        "run",
        "--repo",
        str(repository),
        "--rules",
        "L0-a",
        "--data-root",
        str(tmp_path / "data"),
    ]
    assert main([*common, "--run-id", "first"]) == 0
    first = tmp_path / "data/workspaces/first/runs/first"
    original = (first / "run_manifest.json").read_bytes()
    assert main([*common, "--run-id", "first"]) == 2
    assert (first / "run_manifest.json").read_bytes() == original
    assert main([*common, "--run-id", "second", "--prior-run", "first"]) == 0
    assert "[L7]" in capsys.readouterr().out


def test_findings_page_preserves_drops_and_unselected_candidates(tmp_path):
    root = tmp_path / "data"
    run = root / "runs" / "sample"
    artifacts = run / "artifacts"
    for name in ("l2_findings_all", "l2_findings", "l2_heuristic_leads", "l3_verdicts", "l4_poc_results"):
        (artifacts / name).mkdir(parents=True)
    candidates = [
        {"finding_id": "drop-1", "repo": "ipc", "cwe": "CWE-862", "query_id": "permission",
         "sink": {"file": "stub.cpp", "line": 8}},
        {"finding_id": "budget-2", "repo": "ipc", "cwe": "CWE-20", "query_id": "input",
         "sink": {"file": "other.cpp", "line": 12}},
    ]
    (artifacts / "l2_findings_all/all.jsonl").write_text(
        "".join(json.dumps(x) + "\n" for x in candidates), encoding="utf-8")
    (artifacts / "l2_findings/selected.json").write_text(
        json.dumps({"data": {"items": candidates[:1]}}), encoding="utf-8")
    (artifacts / "l2_heuristic_leads/leads.json").write_text(
        json.dumps({"data": {"items": [{"lead_id": "heur-3", "repo": "ipc",
                "suggested_cwes": ["CWE-281"], "location": {"file": "identity.cpp", "line": 9},
                "rationale": "review identity restoration"}]}}), encoding="utf-8")
    (artifacts / "l3_verdicts/verdicts.json").write_text(
        json.dumps({"data": {"items": [{"finding_id": "drop-1", "decision": "drop",
                "blocking_evidence": "The caller already validates the permission."}]}}), encoding="utf-8")
    stages = [{"id": "L2", "artifacts": {"findings_all": "l2_findings_all/all.jsonl",
                "findings_raw": "l2_findings/selected.json", "heuristic_leads": "l2_heuristic_leads/leads.json"}},
              {"id": "L3", "artifacts": {"verdicts": "l3_verdicts/verdicts.json"}},
              {"id": "L4", "artifacts": {}}]
    from ohos_audit.graph.findings import list_findings

    first = list_findings(run, stages, page_size=2)
    assert first["counts"] == {"all": 3, "drop": 1, "review": 2, "candidate": 0, "verified": 0}
    assert first["inventory_complete"]
    assert first["items"][0]["status"] == "drop"
    assert "validates the permission" in first["items"][0]["reason"]
    second = list_findings(run, stages, page=2, page_size=2)
    assert second["items"][0]["kind"] == "heuristic"
    assert list_findings(run, stages, status="review", query="other.cpp")["matched"] == 1
    with pytest.raises(ValueError):
        list_findings(run, stages, page_size=1000)


def test_l3_budget_does_not_discard_l2_candidates_or_fix_anchor():
    from ohos_audit.core import Finding, Loc, Severity
    from ohos_audit.graph.pipeline import _select_for_triage

    candidates = [
        Finding(finding_id=str(i), repo=f"repo{i % 3}", query_id="q", cwe="CWE-476",
                source=Loc(file="a.cpp", line=i + 1), sink=Loc(file="a.cpp", line=i + 1),
                severity=Severity.MEDIUM)
        for i in range(600)
    ]
    anchor = candidates[-1].model_copy(update={"tier": "diff"})
    candidates[-1] = anchor
    selected = _select_for_triage(candidates, 500)
    assert len(candidates) == 600
    assert len(selected) == 500
    assert anchor in selected


def test_poc_without_patch_is_candidate_conclusion(tmp_path):
    from ohos_audit.graph.findings import list_findings

    run = tmp_path / "run"
    artifacts = run / "artifacts"
    for name in ("l2_findings_all", "l4_poc_results", "l6_patch_results"):
        (artifacts / name).mkdir(parents=True)
    (artifacts / "l2_findings_all/all.jsonl").write_text(
        json.dumps({"finding_id": "poc-only", "cwe": "CWE-20",
                    "sink": {"file": "stub.cpp", "line": 4}}) + "\n"
        + json.dumps({"finding_id": "both", "cwe": "CWE-281",
                      "sink": {"file": "auth.cpp", "line": 8}}) + "\n"
        + json.dumps({"finding_id": "draft", "cwe": "CWE-20",
                      "sink": {"file": "draft.cpp", "line": 12}}) + "\n",
        encoding="utf-8",
    )
    (artifacts / "l4_poc_results/results.json").write_text(json.dumps({
        "data": {"items": [
            {"finding_id": "poc-only", "status": "verified", "poc_dir": "poc/one"},
            {"finding_id": "both", "status": "verified", "poc_dir": "poc/two"},
            {"finding_id": "draft", "status": "unverified", "poc_dir": "poc/draft"},
        ]}}), encoding="utf-8")
    (artifacts / "l6_patch_results/results.json").write_text(json.dumps({
        "data": {"items": [
            {"finding_id": "poc-only", "status": "give_up", "patch": ""},
            {"finding_id": "both", "status": "verified", "patch": "diff --git a/x b/x"},
        ]}}), encoding="utf-8")
    stages = [
        {"id": "L2", "artifacts": {"findings_all": "l2_findings_all/all.jsonl"}},
        {"id": "L4", "artifacts": {"poc_results": "l4_poc_results/results.json"}},
        {"id": "L6", "artifacts": {"patch_results": "l6_patch_results/results.json"}},
    ]
    result = list_findings(run, stages)
    assert result["counts"] == {"all": 3, "drop": 0, "review": 0,
                                  "candidate": 2, "verified": 1}
    candidate = list_findings(run, stages, status="candidate")["items"][0]
    assert candidate["id"] == "poc-only"
    assert candidate["has_poc"] and not candidate["has_patch"]
    assert "尚未生成补丁" in candidate["reason"]
    draft = list_findings(run, stages, status="candidate", query="draft.cpp")["items"][0]
    assert draft["poc_status"] == "unverified" and draft["has_poc"]


def test_targeted_lexical_candidates_get_triage_budget():
    from ohos_audit.core import Finding, Loc, Severity
    from ohos_audit.graph.pipeline import _select_for_triage
    findings = [Finding(finding_id=str(i), repo="r", query_id="generic",
                        cwe="CWE-476", source=Loc(file="a.cpp", line=i+1),
                        sink=Loc(file="a.cpp", line=i+1), severity=Severity.MEDIUM)
                for i in range(600)]
    target = findings[-1].model_copy(update={"query_id": "cpp/ohos/requested-permissions-without-caller-check",
                                              "cwe": "CWE-281", "tier": "lexical",
                                              "path_complete": False})
    findings[-1] = target
    selected = _select_for_triage(findings, 500)
    assert len(selected) == 500 and target in selected
