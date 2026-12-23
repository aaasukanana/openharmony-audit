"""CLI acceptance tests for L5 vulnerable snapshot materialisation."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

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


def _history(tmp_path: Path) -> tuple[Path, str, str]:
    repos = tmp_path / "repos"
    repo = repos / "communication_dsoftbus"
    repo.mkdir(parents=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "CLI Test")
    _git(repo, "config", "user.email", "cli@example.invalid")
    (repo / "code.txt").write_text("unsafe\n", encoding="utf-8")
    _git(repo, "add", "code.txt")
    _git(repo, "commit", "-m", "vulnerable")
    vulnerable = _git(repo, "rev-parse", "HEAD")
    (repo / "code.txt").write_text("safe\n", encoding="utf-8")
    _git(repo, "commit", "-am", "fix")
    return repos, vulnerable, _git(repo, "rev-parse", "HEAD")


def test_snapshot_cli_exports_typed_report(tmp_path: Path, capsys) -> None:
    repos, vulnerable, fixed = _history(tmp_path)
    targets = tmp_path / "targets.json"
    targets.write_text(
        json.dumps(
            [
                {
                    "cve_id": "CVE-2023-0035",
                    "repo": "communication_dsoftbus",
                    "fix_commit": fixed,
                }
            ]
        ),
        encoding="utf-8",
    )
    data = tmp_path / "data"

    code = main(
        [
            "materialize-snapshots",
            "--targets",
            str(targets),
            "--repos-root",
            str(repos),
            "--data-root",
            str(data),
            "--run-id",
            "snapshot-test",
        ]
    )

    assert code == 0
    assert "targets: 1; available: 1; created: 1" in capsys.readouterr().out
    run_dir = data / "runs" / "snapshot-test"
    step = json.loads((run_dir / "snapshot_step.json").read_text(encoding="utf-8"))
    artifact = run_dir / "artifacts" / step["artifacts"]["snapshot_report"]
    payload = json.loads(artifact.read_text(encoding="utf-8"))
    assert payload["_model"] == "SnapshotReport"
    assert payload["data"]["records"][0]["vulnerable_commit"] == vulnerable
    manifest = json.loads((run_dir / "run_manifest.json").read_text(encoding="utf-8"))
    assert manifest["status"] == "finished"


def test_snapshot_cli_fails_when_no_snapshot_is_available(
    tmp_path: Path, capsys
) -> None:
    repos, _, _ = _history(tmp_path)
    targets = tmp_path / "targets.json"
    targets.write_text(
        json.dumps([{"cve_id": "CVE-2023-0035", "repo": "communication_dsoftbus"}]),
        encoding="utf-8",
    )

    code = main(
        [
            "materialize-snapshots",
            "--targets",
            str(targets),
            "--repos-root",
            str(repos),
            "--data-root",
            str(tmp_path / "data"),
            "--run-id",
            "snapshot-failed",
        ]
    )

    assert code == 1
    assert "available: 0" in capsys.readouterr().out
