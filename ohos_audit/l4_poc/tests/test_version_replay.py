"""Real Git worktrees and native builds for the bounded multi-version replay."""

from __future__ import annotations

import subprocess
from pathlib import Path

from tools.replay_poc_versions import replay


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], text=True,
                          capture_output=True, check=True).stdout.strip()


def test_replay_uses_two_real_commits_and_repeats_behavior(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "test@example.invalid")
    _git(repo, "config", "user.name", "Test")
    source = repo / "poc.c"
    source.write_text("int main(void) { return 3; }\n")
    _git(repo, "add", "poc.c")
    _git(repo, "commit", "-qm", "vulnerable")
    old = _git(repo, "rev-parse", "HEAD")
    source.write_text("int main(void) { return 0; }\n")
    _git(repo, "commit", "-qam", "fixed")
    fixed = _git(repo, "rev-parse", "HEAD")
    _git(repo, "tag", "old-alias", old)

    manifest = {
        "repo": str(repo), "refs": [old, "old-alias", fixed],
        "build_argv": ["cc", "poc.c", "-o", "poc"],
        "binary": "poc", "poc_argv": [], "runs": 3,
        "timeout_s": 10, "max_as_mib": 512,
    }
    report = replay(manifest, tmp_path / "out")
    rows = report["versions"]
    assert [row["commit"] for row in rows] == [old, old, fixed]
    assert all(row["status"] == "tested" and row["stable"] for row in rows)
    assert [[run["exit_code"] for run in row["observations"]] for row in rows] == [
        [3, 3, 3], [3, 3, 3], [0, 0, 0],
    ]
    first_worktree = Path(rows[0]["worktree"])
    (first_worktree / "poc.c").write_text("int main(void) { return 8; }\n")
    repeated = replay(manifest, tmp_path / "out")
    assert (tmp_path / "out" / "report-previous-1.json").is_file()
    assert all(row["status"] == "tested" and row["stable"]
               for row in repeated["versions"])
    assert repeated["versions"][0]["worktree"] != str(first_worktree)
    assert [run["exit_code"] for run in repeated["versions"][0]["observations"]] == [3] * 3
    assert (first_worktree / "poc.c").read_text() == "int main(void) { return 8; }\n"
    assert _git(repo, "status", "--porcelain") == ""


def test_replay_kills_a_timed_out_poc(tmp_path: Path) -> None:
    import sys
    from tools.replay_poc_versions import _bounded

    outcome = _bounded([sys.executable, "-c", "import time; time.sleep(10)"],
                       tmp_path, timeout_s=1, max_as_mib=512)
    assert outcome["timed_out"] is True
    assert outcome["exit_code"] == -9
