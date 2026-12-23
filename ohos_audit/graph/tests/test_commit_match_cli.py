"""CLI acceptance test for deterministic L5 commit matching."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from ohos_audit.core import Finding, Loc
from ohos_audit.graph.cli import main
from ohos_audit.l5_ground.branches import _git_executable


def _git(repo: Path, *args: str) -> str:
    result = subprocess.run(
        [_git_executable(), "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    return result.stdout.strip()


def test_match_cli_exports_typed_report(tmp_path: Path, capsys) -> None:
    repo = tmp_path / "communication_dsoftbus"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "CLI Test")
    _git(repo, "config", "user.email", "cli@example.invalid")
    source = repo / "stub.cpp"
    source.write_text("void f() { memcpy(out, in, len); }\n", encoding="utf-8")
    _git(repo, "add", "stub.cpp")
    _git(repo, "commit", "-m", "add copy")
    loc = Loc(file="stub.cpp", line=1, func="f", code="memcpy(out, in, len);")
    finding = Finding(
        finding_id="finding-1",
        repo=repo.name,
        query_id="OHOS-IPC-002",
        cwe="CWE-787",
        source=loc,
        sink=loc,
    )
    findings = tmp_path / "findings.json"
    findings.write_text(json.dumps([finding.model_dump(mode="json")]), encoding="utf-8")

    code = main(
        [
            "match-fix-commits",
            "--repo",
            str(repo),
            "--findings",
            str(findings),
            "--data-root",
            str(tmp_path / "data"),
            "--run-id",
            "match-test",
        ]
    )

    assert code == 0
    assert "findings: 1; matched: 1" in capsys.readouterr().out
    run_dir = tmp_path / "data" / "runs" / "match-test"
    step = json.loads((run_dir / "commit_match_step.json").read_text("utf-8"))
    artifact = run_dir / "artifacts" / step["artifacts"]["commit_match_report"]
    payload = json.loads(artifact.read_text("utf-8"))
    assert payload["_model"] == "CommitMatchReport"
    assert payload["data"]["matches"][0]["status"] == "matched"
    manifest = json.loads((run_dir / "run_manifest.json").read_text("utf-8"))
    assert manifest["status"] == "finished"
