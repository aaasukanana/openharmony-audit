"""Tests for reproducible L5 vulnerable worktrees."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from ohos_audit.core import SecurityTarget
from ohos_audit.l5_ground.branches import _git_executable
from ohos_audit.l5_ground.schema import SnapshotReport
from ohos_audit.l5_ground.snapshot import (
    SnapshotError,
    make_snapshot,
    materialize_vulnerable_snapshots,
    snapshot_path,
)

REPO = "communication_dsoftbus"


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
def history(tmp_path: Path) -> tuple[Path, Path, str, str]:
    repos_root = tmp_path / "repos"
    repo = repos_root / REPO
    repo.mkdir(parents=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Snapshot Test")
    _git(repo, "config", "user.email", "snapshot@example.invalid")
    vulnerable = _commit(repo, "vulnerable", "unsafe\n")
    fixed = _commit(repo, "fix", "safe\n")
    return repos_root, repo, vulnerable, fixed


def _target(fix: str | None) -> SecurityTarget:
    return SecurityTarget(cve_id="CVE-2023-0035", repo=REPO, fix_commit=fix)


def _report(ctx, result) -> SnapshotReport:
    return ctx.store.get_json(result.artifacts["snapshot_report"], SnapshotReport)


def test_materializes_exact_first_parent_worktree(ctx, history) -> None:
    repos_root, _, vulnerable, fixed = history
    result = materialize_vulnerable_snapshots(ctx, [_target(fixed)], repos_root)
    record = _report(ctx, result).records[0]

    assert record.status == "created"
    assert record.fix_commit == fixed
    assert record.vulnerable_commit == vulnerable
    assert record.parent_count == 1
    destination = Path(record.snapshot_path)
    fixed_destination = Path(record.fixed_snapshot_path)
    assert _git(destination, "rev-parse", "HEAD") == vulnerable
    assert _git(destination, "rev-parse", "--abbrev-ref", "HEAD") == "HEAD"
    assert _git(fixed_destination, "rev-parse", "HEAD") == fixed
    assert _git(fixed_destination, "rev-parse", "--abbrev-ref", "HEAD") == "HEAD"
    assert result.metrics.extra["available"] == 1


def test_existing_clean_detached_worktree_is_reused(ctx, history) -> None:
    repos_root, _, _, fixed = history
    first = materialize_vulnerable_snapshots(ctx, [_target(fixed)], repos_root)
    second = materialize_vulnerable_snapshots(ctx, [_target(fixed)], repos_root)

    assert _report(ctx, first).records[0].status == "created"
    assert _report(ctx, second).records[0].status == "reused"
    assert second.metrics.extra["reused"] == 1


def test_dirty_existing_snapshot_is_not_reused(ctx, history) -> None:
    repos_root, _, _, fixed = history
    first = materialize_vulnerable_snapshots(ctx, [_target(fixed)], repos_root)
    snapshot = Path(_report(ctx, first).records[0].snapshot_path)
    (snapshot / "code.txt").write_text("tampered\n", encoding="utf-8")

    second = materialize_vulnerable_snapshots(ctx, [_target(fixed)], repos_root)
    record = _report(ctx, second).records[0]
    assert record.status == "failed"
    assert "未提交修改" in record.detail
    assert second.degradations[0].fallback == "snapshot_unavailable"


def test_dirty_fixed_snapshot_invalidates_the_pair(ctx, history) -> None:
    repos_root, _, _, fixed = history
    first = materialize_vulnerable_snapshots(ctx, [_target(fixed)], repos_root)
    snapshot = Path(_report(ctx, first).records[0].fixed_snapshot_path)
    (snapshot / "code.txt").write_text("tampered fixed tree\n", encoding="utf-8")

    second = materialize_vulnerable_snapshots(ctx, [_target(fixed)], repos_root)
    record = _report(ctx, second).records[0]
    assert record.status == "failed"
    assert "未提交修改" in record.detail
    assert second.degradations[0].fallback == "snapshot_unavailable"


def test_missing_fix_is_a_typed_skip(ctx, history) -> None:
    repos_root, _, _, _ = history
    result = materialize_vulnerable_snapshots(ctx, [_target(None)], repos_root)
    record = _report(ctx, result).records[0]
    assert record.status == "skipped"
    assert "fix_commit" in record.detail
    assert result.metrics.extra["available"] == 0


def test_batch_keeps_success_when_another_target_is_skipped(ctx, history) -> None:
    repos_root, _, _, fixed = history
    result = materialize_vulnerable_snapshots(
        ctx, [_target(fixed), _target(None)], repos_root
    )
    records = _report(ctx, result).records
    assert [record.status for record in records] == ["created", "skipped"]
    assert result.metrics.extra["available"] == 1
    assert result.metrics.extra["failed"] == 1
    assert len(result.degradations) == 1


def test_short_fix_hash_is_rejected(ctx, history) -> None:
    _, repo, _, fixed = history
    with pytest.raises(SnapshotError, match="40 位"):
        make_snapshot(ctx, _target(fixed[:12]), repo)


def test_root_commit_has_no_vulnerable_snapshot(ctx, tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Snapshot Test")
    _git(repo, "config", "user.email", "snapshot@example.invalid")
    root_commit = _commit(repo, "root", "only\n")
    with pytest.raises(SnapshotError, match="根提交"):
        make_snapshot(ctx, _target(root_commit), repo)


def test_shallow_repository_is_rejected(ctx, history, tmp_path: Path) -> None:
    _, repo, _, fixed = history
    shallow = tmp_path / "shallow"
    git_dir = str(Path(_git_executable()).parent)
    subprocess.run(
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
        check=True,
        env={**os.environ, "PATH": git_dir + os.pathsep + os.environ.get("PATH", "")},
    )
    with pytest.raises(SnapshotError, match="浅克隆"):
        make_snapshot(ctx, _target(fixed), shallow)


def test_merge_fix_records_parent_count_and_uses_first_parent(
    ctx, tmp_path: Path
) -> None:
    repo = tmp_path / "merge-repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Snapshot Test")
    _git(repo, "config", "user.email", "snapshot@example.invalid")
    vulnerable = _commit(repo, "vulnerable", "unsafe\n")
    _git(repo, "switch", "-c", "fix-branch")
    (repo / "guard.txt").write_text("guarded\n", encoding="utf-8")
    _git(repo, "add", "guard.txt")
    _git(repo, "commit", "-m", "fix on branch")
    _git(repo, "switch", "main")
    _git(repo, "merge", "--no-ff", "fix-branch", "-m", "merge fix")
    merge_fix = _git(repo, "rev-parse", "HEAD")

    record = make_snapshot(ctx, _target(merge_fix), repo)
    assert record.parent_count == 2
    assert record.vulnerable_commit == vulnerable


@pytest.mark.parametrize("value", ["../../x", "cve-2023-x", "CVE-23-1234"])
def test_snapshot_path_rejects_unsafe_or_invalid_ids(value: str) -> None:
    with pytest.raises(SnapshotError):
        snapshot_path(value)
