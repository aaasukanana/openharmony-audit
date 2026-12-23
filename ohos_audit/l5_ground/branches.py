"""Deterministic Git branch and tag impact analysis.

The matrix is derived from reachability only: a ref is affected when it contains
the introducing commit and does not contain the fixing commit. No branch names
or release ranges are guessed.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from ohos_audit.core import ImpactRow, StepContext, instrument

_GIT_TIMEOUT_S = 60


class ImpactMatrixError(ValueError):
    """The repository or one of the requested commits cannot be analysed."""


@dataclass(frozen=True)
class _Ref:
    name: str
    revision: str
    kind: Literal["branch", "tag"]
    version: str = ""


@instrument("L5", "build_impact_matrix")
def build_impact_matrix(
    _ctx: StepContext, repo_path: str, introduced_commit: str, fix_commit: str | None
) -> list[ImpactRow]:
    """Return the impact state of every local/remote branch and tag.

    A row is affected iff ``introduced_commit`` is reachable from the ref and
    ``fix_commit`` is not. When no fix is supplied, every ref containing the
    introducing commit remains affected. Remote symbolic ``*/HEAD`` refs are
    excluded because they duplicate a real branch and vary by user config.
    """
    repo = _repository(repo_path)
    introduced = _resolve_commit(repo, introduced_commit, label="introduced")
    fixed = (
        _resolve_commit(repo, fix_commit, label="fix")
        if fix_commit is not None
        else None
    )

    rows: list[ImpactRow] = []
    for ref in _refs(repo):
        ref_commit = _resolve_commit(repo, ref.revision, label=f"ref {ref.name}")
        has_introduced = _is_ancestor(repo, introduced, ref_commit)
        has_fix = fixed is not None and _is_ancestor(repo, fixed, ref_commit)
        rows.append(
            ImpactRow(
                branch=ref.name,
                version_range=ref.version,
                affected=has_introduced and not has_fix,
                basis=_basis(introduced, fixed, has_introduced, has_fix),
                ref_commit=ref_commit,
                ref_type=ref.kind,
            )
        )
    return rows


def affected_branches(repo_path: str, introduced: str, fixed: str | None) -> list[str]:
    """Return affected branch names, excluding tags, in stable order."""
    repo = _repository(repo_path)
    introduced_hash = _resolve_commit(repo, introduced, label="introduced")
    fixed_hash = (
        _resolve_commit(repo, fixed, label="fix") if fixed is not None else None
    )
    affected: list[str] = []
    for ref in _refs(repo):
        if ref.kind != "branch":
            continue
        ref_commit = _resolve_commit(repo, ref.revision, label=f"ref {ref.name}")
        if _is_ancestor(repo, introduced_hash, ref_commit) and (
            fixed_hash is None or not _is_ancestor(repo, fixed_hash, ref_commit)
        ):
            affected.append(ref.name)
    return affected


def resolve_commit(repo_path: str | Path, revision: str, *, label: str) -> str:
    """Resolve a revision to the full hash of a commit object."""
    repo = _repository(repo_path)
    return _resolve_commit(repo, revision, label=label)


def _repository(repo_path: str | Path) -> Path:
    repo = Path(repo_path).expanduser().resolve()
    if not repo.is_dir():
        raise ImpactMatrixError(f"repository directory does not exist: {repo}")
    result = _git(repo, "rev-parse", "--is-inside-work-tree", check=False)
    if result.returncode != 0 or result.stdout.strip() != "true":
        raise ImpactMatrixError(f"not a Git work tree: {repo}")
    shallow = _git(repo, "rev-parse", "--is-shallow-repository")
    if shallow.stdout.strip() == "true":
        raise ImpactMatrixError(
            "shallow repositories cannot prove commit reachability; fetch full history first"
        )
    return repo


def _resolve_commit(repo: Path, revision: str | None, *, label: str) -> str:
    if revision is None or not revision.strip():
        raise ImpactMatrixError(f"{label} commit is empty")
    result = _git(
        repo,
        "rev-parse",
        "--verify",
        "--end-of-options",
        f"{revision}^{{commit}}",
        check=False,
    )
    resolved = result.stdout.strip()
    if result.returncode != 0 or len(resolved) != 40:
        raise ImpactMatrixError(
            f"{label} commit does not resolve to a commit: {revision}"
        )
    return resolved.lower()


def _refs(repo: Path) -> list[_Ref]:
    result = _git(
        repo,
        "for-each-ref",
        "--format=%(refname)",
        "refs/heads",
        "refs/remotes",
        "refs/tags",
    )
    refs: list[_Ref] = []
    for full_name in result.stdout.splitlines():
        if full_name.startswith("refs/heads/"):
            refs.append(
                _Ref(full_name.removeprefix("refs/heads/"), full_name, "branch")
            )
        elif full_name.startswith("refs/remotes/"):
            short = full_name.removeprefix("refs/remotes/")
            if short.endswith("/HEAD"):
                continue
            refs.append(_Ref(f"remotes/{short}", full_name, "branch"))
        elif full_name.startswith("refs/tags/"):
            short = full_name.removeprefix("refs/tags/")
            refs.append(_Ref(f"tags/{short}", full_name, "tag", version=short))
    order = {"branch": 0, "tag": 1}
    return sorted(refs, key=lambda ref: (order[ref.kind], ref.name))


def _is_ancestor(repo: Path, commit: str, revision: str) -> bool:
    result = _git(repo, "merge-base", "--is-ancestor", commit, revision, check=False)
    if result.returncode == 0:
        return True
    if result.returncode == 1:
        return False
    detail = result.stderr.strip() or f"exit status {result.returncode}"
    raise ImpactMatrixError(
        f"failed to compare {commit[:12]} with {revision}: {detail}"
    )


def _basis(
    introduced: str, fixed: str | None, has_introduced: bool, has_fix: bool
) -> str:
    intro = introduced[:12]
    if not has_introduced:
        return f"introduced commit {intro} is not reachable"
    if fixed is None:
        return f"introduced commit {intro} is reachable; no fix commit supplied"
    fix = fixed[:12]
    if has_fix:
        return f"fix commit {fix} is reachable"
    return f"introduced commit {intro} is reachable; fix commit {fix} is not reachable"


def _git(
    repo: Path, *args: str, check: bool = True
) -> subprocess.CompletedProcess[str]:
    command = [_git_executable(), "-C", str(repo), *args]
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=_GIT_TIMEOUT_S,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ImpactMatrixError(f"Git command failed: {exc}") from exc
    if check and result.returncode != 0:
        detail = result.stderr.strip() or f"exit status {result.returncode}"
        raise ImpactMatrixError(f"Git command failed: {detail}")
    return result


def _git_executable() -> str:
    configured = os.environ.get("OHOS_AUDIT_GIT")
    if configured:
        candidate = shutil.which(configured) or configured
        if Path(candidate).is_file():
            return str(candidate)
        raise ImpactMatrixError(f"OHOS_AUDIT_GIT does not exist: {configured}")

    discovered = shutil.which("git")
    if discovered:
        return discovered

    if sys.platform == "win32":
        runtime_roots = {
            Path(sys.executable).resolve().parent.parent,
            Path(sys.base_prefix).resolve().parent,
        }
        candidates = [
            root / "native" / "git" / "cmd" / "git.exe" for root in runtime_roots
        ]
        for variable in ("ProgramFiles", "ProgramFiles(x86)"):
            root = os.environ.get(variable)
            if root:
                candidates.append(Path(root) / "Git" / "cmd" / "git.exe")
        for candidate in candidates:
            if candidate.is_file():
                return str(candidate)

    raise ImpactMatrixError(
        "Git executable not found; install Git or set OHOS_AUDIT_GIT"
    )
