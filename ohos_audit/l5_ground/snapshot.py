"""Materialise reproducible benchmark pairs at ``fix^`` and ``fix``.

Both snapshots are deliberately detached Git worktrees.  A branch would be a
mutable name, while the two full commits form an immutable, distribution-
matched positive/negative pair that L4, L6 and L7 can audit and reuse.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

from ohos_audit.core import (
    SecurityTarget,
    StepContext,
    StepMetrics,
    StepResult,
    instrument,
    make_result,
)

from .branches import _git_executable
from .schema import SnapshotRecord, SnapshotReport

_FULL_SHA = re.compile(r"[0-9a-fA-F]{40}")
_REPO_NAME = re.compile(r"[A-Za-z0-9_.-]+")
_CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}", re.IGNORECASE)
_GIT_TIMEOUT_S = 120


class SnapshotError(ValueError):
    """A target cannot be represented by a trustworthy local worktree."""


def materialize_vulnerable_snapshots(
    ctx: StepContext,
    targets: list[SecurityTarget],
    repos_root: str | Path,
) -> StepResult:
    """Create or reuse ``fix^1``/``fix`` worktree pairs for all targets.

    Per-target failures are typed degradations so one missing repository or
    incomplete history does not discard the rest of the batch.
    """
    if not targets:
        raise ValueError("至少需要一个 SecurityTarget")
    root = Path(repos_root).expanduser().resolve()
    if not root.is_dir():
        raise ValueError(f"仓库根目录不存在: {root}")

    records: list[SnapshotRecord] = []
    with ctx.step_scope("L5", "materialize_vulnerable_snapshots"):
        for target in targets:
            try:
                repo = _target_repo(root, target.repo)
                record = make_snapshot(ctx, target, repo)
            except (OSError, SnapshotError, subprocess.TimeoutExpired) as exc:
                record = SnapshotRecord(
                    cve_id=target.cve_id,
                    repo=target.repo,
                    source_repo=str(root / target.repo),
                    fix_commit=target.fix_commit or "",
                    status="skipped" if target.fix_commit is None else "failed",
                    detail=str(exc),
                )
                ctx.degradations.record(
                    error=f"{target.cve_id}: {exc}",
                    fallback="snapshot_unavailable",
                    impact="无法构造可验证的 fix^/fix 快照对；该目标不能进入差分验证或正负基准集",
                    repo=target.repo,
                )
            records.append(record)

        report = SnapshotReport(records=records)
        report_ref = ctx.store.put_json(report, "snapshot_report")
        available = sum(record.status in {"created", "reused"} for record in records)
        return make_result(
            ctx,
            layer="L5",
            stage="materialize_vulnerable_snapshots",
            artifacts={"snapshot_report": report_ref},
            metrics=StepMetrics(
                wall_time_s=0.0,
                peak_rss_mb=0.0,
                extra={
                    "targets": len(records),
                    "available": available,
                    "created": sum(record.status == "created" for record in records),
                    "reused": sum(record.status == "reused" for record in records),
                    "failed": len(records) - available,
                },
            ),
        )


@instrument("L5", "make_snapshot")
def make_snapshot(
    ctx: StepContext, target: SecurityTarget, repo_path: str | Path
) -> SnapshotRecord:
    """Create one detached snapshot pair and prove both commit identities."""
    repo = _repository(repo_path)
    fix = _full_fix_commit(target.fix_commit)
    resolved_fix = _git(
        repo, "rev-parse", "--verify", "--end-of-options", f"{fix}^{{commit}}"
    )
    if resolved_fix.casefold() != fix:
        raise SnapshotError("fix_commit 未精确解析到输入的完整提交")

    parents = _git(repo, "rev-list", "--parents", "-n", "1", fix).split()
    if not parents or parents[0].casefold() != fix:
        raise SnapshotError("无法读取 fix_commit 的父提交关系")
    if len(parents) == 1:
        raise SnapshotError("fix_commit 是根提交，不存在可构造的 fix^ 快照")
    vulnerable = parents[1].casefold()
    parent_count = len(parents) - 1
    _git(repo, "cat-file", "-e", f"{vulnerable}^{{commit}}", allow_empty=True)

    vulnerable_destination = _destination(
        ctx.workspace.snapshots, target, vulnerable
    )
    fixed_destination = _destination(ctx.workspace.snapshots, target, fix)
    vulnerable_status = _ensure_worktree(
        repo, vulnerable_destination, vulnerable, existing=_worktrees(repo)
    )
    fixed_status = _ensure_worktree(
        repo, fixed_destination, fix, existing=_worktrees(repo)
    )
    status = (
        "reused"
        if vulnerable_status == fixed_status == "reused"
        else "created"
    )
    detail = (
        "已复用提交一致、干净且 detached 的 fix^/fix worktree 对"
        if status == "reused"
        else "已物化并复核 detached 的 fix^ 正样本与 fix 负样本"
    )

    return SnapshotRecord(
        cve_id=target.cve_id,
        repo=target.repo,
        source_repo=str(repo),
        fix_commit=fix,
        vulnerable_commit=vulnerable,
        parent_count=parent_count,
        snapshot_path=str(vulnerable_destination),
        fixed_snapshot_path=str(fixed_destination),
        status=status,
        detail=detail,
    )


def _ensure_worktree(
    repo: Path,
    destination: Path,
    commit: str,
    *,
    existing: dict[Path, tuple[str, bool]],
) -> str:
    """Create or verify one immutable, clean detached worktree."""
    registered = existing.get(destination)
    if destination.exists():
        if registered is None:
            raise SnapshotError(f"快照路径已存在但不是已注册 worktree: {destination}")
        head, detached = registered
        if head != commit or not detached:
            raise SnapshotError("已有 worktree 的提交或 detached 状态与目标不一致")
        if _git(destination, "status", "--porcelain", allow_empty=True):
            raise SnapshotError("已有快照包含未提交修改，拒绝作为可复现证据复用")
        return "reused"

    if registered is not None:
        raise SnapshotError("Git 仍登记了缺失的 worktree；请先人工核查并 prune")
    destination.parent.mkdir(parents=True, exist_ok=True)
    _git(
        repo,
        "worktree",
        "add",
        "--detach",
        str(destination),
        commit,
        allow_empty=True,
    )
    actual = _git(destination, "rev-parse", "HEAD").casefold()
    dirty = _git(destination, "status", "--porcelain", allow_empty=True)
    if actual != commit or dirty:
        raise SnapshotError("新建 worktree 未通过提交或洁净度复核")
    return "created"


def snapshot_path(cve_id: str) -> str:
    """Return the canonical, traversal-safe directory segment for a CVE."""
    if not _CVE_ID.fullmatch(cve_id):
        raise SnapshotError(f"非法 CVE 编号，不能用于快照路径: {cve_id}")
    return cve_id.upper()


def _target_repo(root: Path, name: str) -> Path:
    if not _REPO_NAME.fullmatch(name) or name in {".", ".."}:
        raise SnapshotError(f"非法仓库名: {name}")
    repo = (root / name).resolve()
    if not repo.is_relative_to(root):
        raise SnapshotError(f"仓库路径越界: {name}")
    return repo


def _repository(repo_path: str | Path) -> Path:
    repo = Path(repo_path).expanduser().resolve()
    if not repo.is_dir():
        raise SnapshotError(f"本地仓库不存在: {repo}")
    top = _git(repo, "rev-parse", "--show-toplevel")
    if Path(top).resolve() != repo:
        raise SnapshotError(f"路径不是 Git worktree 根目录: {repo}")
    if _git(repo, "rev-parse", "--is-shallow-repository") == "true":
        raise SnapshotError("浅克隆不能证明 fix^ 边界；请先获取完整历史")
    return repo


def _full_fix_commit(value: str | None) -> str:
    if value is None:
        raise SnapshotError("目标没有已解析的 fix_commit")
    if not _FULL_SHA.fullmatch(value):
        raise SnapshotError("fix_commit 必须是完整的 40 位十六进制提交哈希")
    return value.casefold()


def _destination(root: Path, target: SecurityTarget, vulnerable: str) -> Path:
    if not _REPO_NAME.fullmatch(target.repo) or target.repo in {".", ".."}:
        raise SnapshotError(f"非法仓库名: {target.repo}")
    base = root.resolve()
    destination = (
        base / target.repo / snapshot_path(target.cve_id) / vulnerable
    ).resolve()
    if not destination.is_relative_to(base):
        raise SnapshotError("快照路径越界")
    return destination


def _worktrees(repo: Path) -> dict[Path, tuple[str, bool]]:
    output = _git(repo, "worktree", "list", "--porcelain", allow_empty=True)
    result: dict[Path, tuple[str, bool]] = {}
    current_path: Path | None = None
    head = ""
    detached = False
    for line in [*output.splitlines(), ""]:
        if line.startswith("worktree "):
            current_path = Path(line.removeprefix("worktree ")).resolve()
        elif line.startswith("HEAD "):
            head = line.removeprefix("HEAD ").casefold()
        elif line == "detached":
            detached = True
        elif line == "" and current_path is not None:
            result[current_path] = (head, detached)
            current_path, head, detached = None, "", False
    return result


def _git(repo: Path, *args: str, allow_empty: bool = False) -> str:
    try:
        result = subprocess.run(
            [_git_executable(), "-C", str(repo), *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=_GIT_TIMEOUT_S,
            check=False,
        )
    except OSError as exc:
        raise SnapshotError(f"Git 命令启动失败: {exc}") from exc
    if result.returncode != 0:
        detail = result.stderr.strip() or f"退出码 {result.returncode}"
        raise SnapshotError(f"Git 命令失败: {detail}")
    value = result.stdout.strip()
    if not value and not allow_empty:
        raise SnapshotError("Git 命令没有返回预期结果")
    return value
