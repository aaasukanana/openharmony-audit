"""Tests for deterministic L5 Git reachability analysis."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from ohos_audit.l5_ground.branches import (
    ImpactMatrixError,
    _git_executable,
    affected_branches,
    build_impact_matrix,
)


def _git(repo: Path, *args: str) -> str:
    result = subprocess.run(
        [_git_executable(), "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    return result.stdout.strip()


def _commit(repo: Path, message: str, content: str) -> str:
    (repo / "code.txt").write_text(content, encoding="utf-8")
    _git(repo, "add", "code.txt")
    _git(repo, "commit", "-m", message)
    return _git(repo, "rev-parse", "HEAD")


@pytest.fixture
def history(tmp_path: Path) -> tuple[Path, str, str]:
    repo = tmp_path / "repo with spaces"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "L5 Test")
    _git(repo, "config", "user.email", "l5@example.invalid")
    base = _commit(repo, "base", "safe\n")
    _git(repo, "branch", "release-unaffected", base)

    introduced = _commit(repo, "introduce bug", "unsafe\n")
    _git(repo, "branch", "vulnerable", introduced)
    _git(repo, "tag", "v1-vulnerable", introduced)

    fixed = _commit(repo, "fix bug", "safe again\n")
    _git(repo, "branch", "fixed", fixed)
    _git(repo, "tag", "-a", "v1-fixed", "-m", "fixed release", fixed)
    _git(repo, "update-ref", "refs/remotes/origin/vulnerable", introduced)
    _git(repo, "update-ref", "refs/remotes/origin/fixed", fixed)
    _git(repo, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/fixed")
    return repo, introduced, fixed


def test_matrix_covers_all_branches_and_tags(
    history: tuple[Path, str, str],
) -> None:
    repo, introduced, fixed = history
    rows = build_impact_matrix(None, str(repo), introduced, fixed)  # type: ignore[arg-type]
    by_name = {row.branch: row for row in rows}

    assert list(by_name) == [
        "fixed",
        "main",
        "release-unaffected",
        "remotes/origin/fixed",
        "remotes/origin/vulnerable",
        "vulnerable",
        "tags/v1-fixed",
        "tags/v1-vulnerable",
    ]
    assert by_name["vulnerable"].affected is True
    assert by_name["remotes/origin/vulnerable"].affected is True
    assert by_name["tags/v1-vulnerable"].affected is True
    assert by_name["main"].affected is False
    assert by_name["release-unaffected"].affected is False
    assert by_name["tags/v1-fixed"].version_range == "v1-fixed"
    assert by_name["tags/v1-fixed"].ref_type == "tag"
    assert by_name["tags/v1-fixed"].ref_commit == fixed
    assert by_name["vulnerable"].ref_type == "branch"
    assert by_name["vulnerable"].ref_commit == introduced
    assert "fix commit" in by_name["main"].basis
    assert "not reachable" in by_name["release-unaffected"].basis
    assert "remotes/origin/HEAD" not in by_name


def test_affected_branches_excludes_tags(history: tuple[Path, str, str]) -> None:
    repo, introduced, fixed = history
    assert affected_branches(str(repo), introduced, fixed) == [
        "remotes/origin/vulnerable",
        "vulnerable",
    ]


def test_missing_fix_means_introduced_refs_remain_affected(
    history: tuple[Path, str, str],
) -> None:
    repo, introduced, _ = history
    rows = build_impact_matrix(None, str(repo), introduced, None)  # type: ignore[arg-type]
    affected = {row.branch for row in rows if row.affected}
    assert "main" in affected
    assert "fixed" in affected
    assert "vulnerable" in affected
    assert "release-unaffected" not in affected


def test_invalid_revision_is_rejected(history: tuple[Path, str, str]) -> None:
    repo, _, fixed = history
    with pytest.raises(ImpactMatrixError, match="introduced commit does not resolve"):
        affected_branches(str(repo), "--not-a-revision", fixed)


def test_non_repository_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(ImpactMatrixError, match="not a Git work tree"):
        affected_branches(str(tmp_path), "HEAD", None)


def test_shallow_repository_is_rejected(
    history: tuple[Path, str, str], tmp_path: Path
) -> None:
    repo, _, _ = history
    shallow = tmp_path / "shallow"
    git_dir = str(Path(_git_executable()).parent)
    result = subprocess.run(
        [
            _git_executable(),
            "clone",
            "--depth",
            "1",
            "--no-local",
            str(repo),
            str(shallow),
        ],
        capture_output=True,
        text=True,
        check=False,
        env={**os.environ, "PATH": git_dir + os.pathsep + os.environ.get("PATH", "")},
    )
    assert result.returncode == 0, result.stderr
    with pytest.raises(ImpactMatrixError, match="shallow repositories"):
        affected_branches(str(shallow), "HEAD", None)
