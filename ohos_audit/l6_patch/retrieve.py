"""历史修复检索（RAG 接地）。

第一性：补丁的质量取决于它<b>像不像这个项目自己的修复风格</b>。
检索到的示例越贴合，生成的补丁越像项目自己会写的补丁，
可操作性也越高。
"""

from __future__ import annotations

import re
from pathlib import PurePosixPath

from ohos_audit.core import (
    CommandRunner,
    Finding,
    SecurityTarget,
    SnapshotRecord,
    StepContext,
    SubprocessRunner,
    instrument,
)

from .schema import RetrievalHit, RetrievalHits

#: 检索优先级。同模块的修复风格比同 CWE 的更贴切——
#: 它连命名习惯、错误处理方式、注释风格都是对的。
PRIORITY = ("same_module", "same_cwe", "same_language")


@instrument("L6", "retrieve_fixes")
def retrieve_fixes(
    ctx: StepContext,
    finding: Finding,
    k: int = 5,
    *,
    corpus: list[RetrievalHit] | None = None,
) -> list[RetrievalHit]:
    """检索相似的历史漏洞-修复对。

    完成判据：对给定 finding 返回 3~5 条相似修复示例并给出相似度排序。
    """
    if k <= 0:
        return []
    source = list(corpus or [])
    if not source:
        ctx.degradations.record(
            repo=finding.repo,
            error=f"{finding.finding_id}: 没有可用的历史修复语料",
            fallback="patch_retrieval_empty",
            impact="补丁生成退化为无 few-shot 示例的通用修复模式，项目风格置信度下降",
        )
        return []

    module = _module_of(finding.sink.file)
    language = _language_of(finding.sink.file)
    key = ctx.store.key(
        finding_id=finding.finding_id,
        repo=finding.repo.casefold(),
        module=module,
        cwe=finding.cwe,
        language=language,
        k=k,
        corpus=sorted(
            (h.repo, h.commit, h.cwe, h.module, h.language, h.diff)
            for h in source
        ),
    )

    def compute() -> RetrievalHits:
        scored: list[RetrievalHit] = []
        for hit in _deduplicate(source):
            score = _score(hit, finding, module, language)
            scored.append(hit.model_copy(update={"score": score}))
        return RetrievalHits(items=rank_examples(scored)[:k])

    return ctx.store.memoize(
        kind="l6_retrieval", key=key, model=RetrievalHits, compute=compute
    ).value.items


def rank_examples(hits: list[RetrievalHit]) -> list[RetrievalHit]:
    """稳定排序；输入顺序不能影响同分结果。"""
    return sorted(
        hits,
        key=lambda hit: (-hit.score, hit.repo.casefold(), hit.commit, hit.module),
    )


def build_corpus(
    ctx: StepContext,
    targets: list[SecurityTarget],
    snapshots: list[SnapshotRecord],
    *,
    runner: CommandRunner | None = None,
) -> list[RetrievalHit]:
    """把 L5 的 ``fix^``/``fix`` 快照对转换为可审计的修复示例。"""
    target_by_key = {
        (target.cve_id, target.repo.casefold()): target for target in targets
    }
    command = runner or SubprocessRunner()
    git = command.which("git")
    if not git:
        ctx.degradations.record(
            error="找不到 git，无法从 L5 快照构造 L6 历史修复语料",
            fallback="patch_corpus_unavailable",
            impact="L6 仍可生成补丁，但没有 OpenHarmony 官方修复作为 RAG 接地",
        )
        return []

    output: list[RetrievalHit] = []
    for snapshot in snapshots:
        if snapshot.status not in {"created", "reused"}:
            continue
        if not snapshot.fix_commit or not snapshot.vulnerable_commit:
            continue
        root = snapshot.fixed_snapshot_path or snapshot.snapshot_path
        result = command.run(
            [
                git,
                "-C",
                root,
                "diff",
                "--no-ext-diff",
                "--no-color",
                "--unified=20",
                snapshot.vulnerable_commit,
                snapshot.fix_commit,
                "--",
            ]
        )
        if not result.ok or not result.stdout.strip():
            ctx.degradations.record(
                repo=snapshot.repo,
                error=(
                    f"{snapshot.cve_id}: 无法读取 {snapshot.vulnerable_commit[:12]}.."
                    f"{snapshot.fix_commit[:12]} 的官方修复 diff"
                ),
                fallback="patch_corpus_entry_skipped",
                impact="该条官方修复未进入 L6 检索语料，其余条目继续可用",
            )
            continue
        target = target_by_key.get((snapshot.cve_id, snapshot.repo.casefold()))
        files = _changed_files(result.stdout)
        output.append(
            RetrievalHit(
                repo=snapshot.repo,
                commit=snapshot.fix_commit,
                cwe=(target.cwe if target and target.cwe else ""),
                module=_common_module(files),
                language=_language_of(files[0]) if files else "cpp",
                diff=_clip_diff(result.stdout),
            )
        )
    return _deduplicate(output)


def _score(hit: RetrievalHit, finding: Finding, module: str, language: str) -> float:
    """用不重叠数量级落实 same_module > same_cwe > same_language。"""
    score = 0.0
    if hit.repo.casefold() == finding.repo.casefold() and hit.module == module:
        score += 300.0
    if hit.cwe and hit.cwe == finding.cwe:
        score += 200.0
    if hit.language == language:
        score += 100.0
    if hit.repo.casefold() == finding.repo.casefold():
        score += 10.0
    return score


def _deduplicate(hits: list[RetrievalHit]) -> list[RetrievalHit]:
    unique: dict[tuple[str, str], RetrievalHit] = {}
    for hit in sorted(
        hits,
        key=lambda item: (
            item.repo.casefold(),
            item.commit,
            item.cwe,
            item.module,
            item.language,
            item.diff,
        ),
    ):
        unique.setdefault((hit.repo.casefold(), hit.commit), hit)
    return list(unique.values())


def _module_of(path: str) -> str:
    parts = PurePosixPath(path.replace("\\", "/")).parts
    return "/".join(parts[:-1]) or "."


def _language_of(path: str) -> str:
    suffix = PurePosixPath(path.replace("\\", "/")).suffix.casefold()
    return "cpp" if suffix in {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"} else suffix.lstrip(".") or "unknown"


def _changed_files(diff: str) -> list[str]:
    return [match.group(1) for match in re.finditer(r"^\+\+\+ b/(.+)$", diff, re.MULTILINE)]


def _common_module(files: list[str]) -> str:
    modules = {_module_of(path) for path in files}
    return modules.pop() if len(modules) == 1 else "."


def _clip_diff(diff: str, limit: int = 16_000) -> str:
    if len(diff) <= limit:
        return diff
    return diff[:limit] + "\n... [diff truncated by L6 retrieval]"
