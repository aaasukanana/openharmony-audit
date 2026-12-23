"""Deterministic Git-history matching for possible security fixes.

The matcher is a recall stage, not a CVE oracle. It searches every local ref,
records immutable commit evidence and leaves the security decision to the
classifier. No branch names, commit-message CVE numbers or short hashes are
treated as identity evidence.
"""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path, PurePosixPath

from ohos_audit.core import (
    Finding,
    StepContext,
    StepMetrics,
    StepResult,
    instrument,
    make_result,
)

from .branches import _git_executable, _repository
from .feature import extract_feature, generalize
from .schema import CommitCandidate, CommitMatch, CommitMatchReport

_FULL_SHA = re.compile(r"[0-9a-f]{40}")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_GUARD_CALL = re.compile(
    r"\b(?:(?:Check|Verify)|[A-Za-z_][A-Za-z0-9_]*(?:Check|Verify))"
    r"[A-Za-z0-9_]*(?:Permission|Token)[A-Za-z0-9_]*\s*\("
)
#: 判"这段 diff 加了个守卫"。**``null`` 与 ``nullptr`` 都要有**：``NULL`` 是 C
#: 里唯一的空指针拼法，而本仓语料是纯 C（``.c``），``nullptr`` 根本不会出现。
#: 少了它，``if (name == NULL) return NULL;`` 这类**空指针守卫**一条都不算守卫，
#: 于是 CWE-476 的修复提交进不了候选——实测 mksh CVE-2025-25218 的修复
#: （467a83e）正因此被漏掉。``\bnull\b`` 不会误吞 ``nullptr``（``\b`` 卡在 p
#: 前），两个词条并存不冲突。
_GUARD_IF = re.compile(
    r"\bif\s*\([^\n)]*\b(?:len|length|size|count|permission|token|nullptr|null)\b[^\n)]*\)",
    re.IGNORECASE,
)
_MAX_COMMITS = 100
_MAX_FILE_HISTORY = 200
_MAX_DIFF_BYTES = 2 * 1024 * 1024
_MAX_EXCERPT_CHARS = 12_000
_EXCERPT_CONTEXT_LINES = 15
_GIT_TIMEOUT_S = 60


class CommitMatchError(ValueError):
    """The requested history search cannot be performed safely."""


def load_findings(path: Path) -> list[Finding]:
    """Load a raw finding array or a typed L2 ``Findings`` artifact."""
    try:
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"无法读取 finding 文件 {path}: {exc}") from exc

    if isinstance(payload, list):
        raw = payload
    elif isinstance(payload, dict):
        data = payload.get("data", payload)
        raw = None
        if isinstance(data, dict):
            raw = data.get("items", data.get("findings"))
    else:
        raw = None
    if not isinstance(raw, list) or not raw:
        raise ValueError("finding 文件必须包含非空 Finding 数组")
    try:
        findings = [Finding.model_validate(item) for item in raw]
    except Exception as exc:
        raise ValueError(f"finding 文件不符合 Finding 契约: {exc}") from exc
    ids = [finding.finding_id for finding in findings]
    if len(ids) != len(set(ids)):
        raise ValueError("finding_id 必须在输入批次中唯一")
    return findings


@instrument("L5", "match_commit_history")
def match_commit_history(
    ctx: StepContext,
    repo_path: str | Path,
    findings: list[Finding],
    *,
    repo_name: str | None = None,
) -> StepResult:
    """Match a batch of findings and store a typed evidence report."""
    if not findings:
        raise ValueError("至少需要一个 Finding")
    repo = _repository(repo_path)
    expected_repo = repo_name or repo.name
    matches: list[CommitMatch] = []

    with ctx.step_scope("L5", "match_commit_history"):
        for finding in findings:
            if finding.repo.casefold() != expected_repo.casefold():
                detail = (
                    f"finding 仓库 {finding.repo} 与本地仓库 {expected_repo} 不一致"
                )
                matches.append(
                    CommitMatch(
                        finding_id=finding.finding_id,
                        repo=finding.repo,
                        status="failed",
                        detail=detail,
                    )
                )
                _record_unknown(ctx, finding, detail)
                continue
            try:
                feature = extract_feature(finding)
                candidates = match_finding_commits(ctx, repo, finding, feature=feature)
                status = "matched" if candidates else "unmatched"
                detail = (
                    "找到带完整 Git 证据的历史候选"
                    if candidates
                    else "全分支历史中没有找到可验证候选"
                )
                matches.append(
                    CommitMatch(
                        finding_id=finding.finding_id,
                        repo=finding.repo,
                        feature=feature,
                        status=status,
                        candidates=candidates,
                        detail=detail,
                    )
                )
                if not candidates:
                    _record_unknown(ctx, finding, detail)
            except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
                detail = str(exc)
                matches.append(
                    CommitMatch(
                        finding_id=finding.finding_id,
                        repo=finding.repo,
                        status="failed",
                        detail=detail,
                    )
                )
                _record_unknown(ctx, finding, detail)

        report = CommitMatchReport(source_repo=str(repo), matches=matches)
        report_ref = ctx.store.put_json(report, "commit_match_report")
        matched = sum(item.status == "matched" for item in matches)
        unmatched = sum(item.status == "unmatched" for item in matches)
        failed = sum(item.status == "failed" for item in matches)
        candidates = sum(len(item.candidates) for item in matches)
        return make_result(
            ctx,
            layer="L5",
            stage="match_commit_history",
            artifacts={"commit_match_report": report_ref},
            metrics=StepMetrics(
                wall_time_s=0.0,
                peak_rss_mb=0.0,
                extra={
                    "findings": len(matches),
                    "matched": matched,
                    "unmatched": unmatched,
                    "failed": failed,
                    "candidates": candidates,
                },
            ),
        )


def _record_unknown(ctx: StepContext, finding: Finding, detail: str) -> None:
    ctx.degradations.record(
        error=f"{finding.finding_id}: {detail}",
        fallback="commit_candidate_unknown",
        impact="无法把 finding 接地到可验证的历史提交；不得据此分配 CVE 编号",
        repo=finding.repo,
    )


def match_finding_commits(
    ctx: StepContext,
    repo_path: str | Path,
    finding: Finding,
    *,
    feature: str | None = None,
) -> list[CommitCandidate]:
    """Search all generalisation levels and deduplicate by full commit hash."""
    source = feature or extract_feature(finding)
    by_commit: dict[str, CommitCandidate] = {}
    for candidate_feature in generalize(source):
        for candidate in match_commits(
            ctx, str(repo_path), candidate_feature, finding.sink.file
        ):
            by_commit.setdefault(candidate.commit, candidate)
            if len(by_commit) >= _MAX_COMMITS:
                return list(by_commit.values())
    return list(by_commit.values())


@instrument("L5", "match_commits")
def match_commits(
    _ctx: StepContext, repo_path: str, feature: str, file: str | None = None
) -> list[CommitCandidate]:
    """Search all refs for commits that change or guard a source feature.

    Pickaxe finds commits where the feature occurrence count changed. A second
    bounded pass over the file history catches the common security-fix shape in
    which a guard is added near an unchanged sink call.
    """
    repo = _repository(repo_path)
    needle = _validate_feature(feature)
    path = _normalise_file(repo, file) if file else None
    pathspec = f":(top,literal){path}" if path else None

    pickaxe_args = [
        "log",
        "--all",
        f"--max-count={_MAX_COMMITS}",
        "--format=%H",
        "--fixed-strings",
        f"-S{needle}",
    ]
    if pathspec:
        pickaxe_args.extend(["--", pathspec])
    pickaxe = _hashes(_git(repo, *pickaxe_args, allow_empty=True))

    contextual: list[str] = []
    if pathspec:
        history = _hashes(
            _git(
                repo,
                "log",
                "--all",
                f"--max-count={_MAX_FILE_HISTORY}",
                "--format=%H",
                "--",
                pathspec,
                allow_empty=True,
            )
        )
        for commit in history:
            if commit in pickaxe:
                continue
            diff = _diff(repo, commit, pathspec)
            if needle in diff and _added_guards(diff):
                contextual.append(commit)
                if len(pickaxe) + len(contextual) >= _MAX_COMMITS:
                    break

    commits = list(dict.fromkeys([*pickaxe, *contextual]))[:_MAX_COMMITS]
    candidates: list[CommitCandidate] = []
    for commit in commits:
        diff = _diff(repo, commit, pathspec)
        candidates.append(
            CommitCandidate(
                repo=repo.name,
                commit=commit,
                subject=_git(repo, "show", "-s", "--format=%s", commit),
                touched_files=_touched_files(repo, commit),
                added_guards=_added_guards(diff),
                matched_feature=needle,
                diff_excerpt=_diff_excerpt(diff, needle),
            )
        )
    return candidates


def _validate_feature(feature: str) -> str:
    value = feature.strip()
    if len(value) < 3 or len(value) > 256 or _CONTROL.search(value):
        raise CommitMatchError("Git 检索特征必须是 3–256 字符的单行文本")
    return value


def _normalise_file(repo: Path, file: str) -> str:
    raw = file.strip()
    if not raw or "\x00" in raw:
        raise CommitMatchError("finding 文件路径为空或包含 NUL")
    candidate = Path(raw)
    if candidate.is_absolute():
        resolved = candidate.resolve()
        if not resolved.is_relative_to(repo):
            raise CommitMatchError(f"finding 文件路径越出仓库: {file}")
        raw = resolved.relative_to(repo).as_posix()
    else:
        pure = PurePosixPath(raw.replace("\\", "/"))
        if pure.is_absolute() or any(part in {"", ".", ".."} for part in pure.parts):
            raise CommitMatchError(f"finding 文件路径不安全: {file}")
        raw = pure.as_posix()
    return raw


def _hashes(output: str) -> list[str]:
    return [
        value.casefold()
        for value in output.splitlines()
        if _FULL_SHA.fullmatch(value.casefold())
    ]


def _diff(repo: Path, commit: str, pathspec: str | None) -> str:
    args = [
        "show",
        "--format=",
        "--no-ext-diff",
        "--no-renames",
        "--unified=20",
        commit,
    ]
    if pathspec:
        args.extend(["--", pathspec])
    return _git(repo, *args, allow_empty=True, max_bytes=_MAX_DIFF_BYTES)


def _touched_files(repo: Path, commit: str) -> list[str]:
    output = _git(
        repo,
        "diff-tree",
        "--root",
        "--no-commit-id",
        "--name-only",
        "-r",
        commit,
        allow_empty=True,
    )
    return sorted({line for line in output.splitlines() if line})


def _added_guards(diff: str) -> list[str]:
    guards: list[str] = []
    for line in diff.splitlines():
        if not line.startswith("+") or line.startswith("+++"):
            continue
        code = line[1:].strip()
        if _GUARD_CALL.search(code) or _GUARD_IF.search(code):
            guards.append(code[:240])
    return list(dict.fromkeys(guards))


def _diff_excerpt(diff: str, needle: str) -> str:
    """Return bounded, stable windows around the matched feature and guards."""
    lines = diff.splitlines()
    relevant = [
        index
        for index, line in enumerate(lines)
        if needle in line or _added_guards(line)
    ]
    if not relevant:
        return ""

    selected: set[int] = set()
    for index in relevant:
        start = max(0, index - _EXCERPT_CONTEXT_LINES)
        stop = min(len(lines), index + _EXCERPT_CONTEXT_LINES + 1)
        selected.update(range(start, stop))

    output: list[str] = []
    previous = -2
    size = 0
    for index in sorted(selected):
        if index > previous + 1:
            output.append("... omitted ...")
            size += len(output[-1]) + 1
        line = lines[index]
        if size + len(line) + 1 > _MAX_EXCERPT_CHARS:
            output.append("... excerpt truncated ...")
            break
        output.append(line)
        size += len(line) + 1
        previous = index
    return "\n".join(output)


def _git(
    repo: Path,
    *args: str,
    allow_empty: bool = False,
    max_bytes: int | None = None,
) -> str:
    try:
        result = subprocess.run(
            [_git_executable(), "-C", str(repo), *args],
            capture_output=True,
            text=False,
            timeout=_GIT_TIMEOUT_S,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise CommitMatchError(f"Git 命令启动失败: {exc}") from exc
    if result.returncode != 0:
        detail = result.stderr.decode("utf-8", errors="replace").strip()
        raise CommitMatchError(detail or f"Git 命令退出码 {result.returncode}")
    if max_bytes is not None and len(result.stdout) > max_bytes:
        raise CommitMatchError(f"单个 Git diff 超过 {max_bytes} 字节限制")
    value = result.stdout.decode("utf-8", errors="replace").strip()
    if not value and not allow_empty:
        raise CommitMatchError("Git 命令没有返回预期结果")
    return value
