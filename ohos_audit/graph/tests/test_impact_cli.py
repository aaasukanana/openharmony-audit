"""CLI acceptance test for L5 branch impact export."""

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


def test_impact_matrix_cli_exports_typed_artifact(tmp_path: Path, capsys) -> None:
    repo = tmp_path / "source"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "CLI Test")
    _git(repo, "config", "user.email", "cli@example.invalid")
    (repo / "code.txt").write_text("vulnerable\n", encoding="utf-8")
    _git(repo, "add", "code.txt")
    _git(repo, "commit", "-m", "introduce")
    introduced = _git(repo, "rev-parse", "HEAD")
    _git(repo, "branch", "vulnerable", introduced)
    (repo / "code.txt").write_text("fixed\n", encoding="utf-8")
    _git(repo, "commit", "-am", "fix")
    fixed = _git(repo, "rev-parse", "HEAD")

    data_root = tmp_path / "data"
    code = main(
        [
            "impact-matrix",
            "--repo",
            str(repo),
            "--introduced",
            introduced,
            "--fix",
            fixed,
            "--data-root",
            str(data_root),
            "--run-id",
            "impact-test",
        ]
    )

    assert code == 0
    output = capsys.readouterr().out
    assert "refs: 2; affected: 1" in output
    step = json.loads(
        (data_root / "runs" / "impact-test" / "impact_step.json").read_text(
            encoding="utf-8"
        )
    )
    artifact = (
        data_root
        / "runs"
        / "impact-test"
        / "artifacts"
        / step["artifacts"]["impact_matrix"]
    )
    payload = json.loads(artifact.read_text(encoding="utf-8"))
    assert payload["_model"] == "ImpactMatrix"
    assert payload["data"]["introduced_commit"] == introduced
    assert payload["data"]["fix_commit"] == fixed
    assert {row["branch"] for row in payload["data"]["rows"]} == {
        "main",
        "vulnerable",
    }


def test_impact_matrix_cli_rejects_unknown_commit(tmp_path: Path, capsys) -> None:
    repo = tmp_path / "source"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "CLI Test")
    _git(repo, "config", "user.email", "cli@example.invalid")
    (repo / "code.txt").write_text("base\n", encoding="utf-8")
    _git(repo, "add", "code.txt")
    _git(repo, "commit", "-m", "base")

    code = main(
        [
            "impact-matrix",
            "--repo",
            str(repo),
            "--introduced",
            "missing",
            "--data-root",
            str(tmp_path / "data"),
            "--run-id",
            "failed-impact",
        ]
    )

    assert code == 1
    assert "does not resolve" in capsys.readouterr().err
