"""Pinned, fail-closed acceptance against official OpenHarmony evidence."""

from __future__ import annotations

import re
from pathlib import Path

from ohos_audit.core import (
    CommandRunner,
    StepContext,
    StepMetrics,
    StepResult,
    SubprocessRunner,
    make_result,
)

from .advisory import parse_advisories
from .pr_resolver import HttpFetcher, resolve_advisory_fixes
from .schema import (
    AcceptanceCheck,
    FixResolutionReport,
    L5AcceptanceReport,
)

SECURITY_COMMIT = "ceaf1b4fbe38e46cd18bfcffd7353516bdc34227"
EXPECTED_FILES = 58
EXPECTED_TARGETS = 225
EXPECTED_THIRD_PARTY_ROWS = 1499
EXPECTED_WITHOUT_CVE = 23
ANCHOR_CVE = "CVE-2023-0035"
ANCHOR_REPO = "communication_dsoftbus"
ANCHOR_PR = "https://gitee.com/openharmony/communication_dsoftbus/pulls/2140"
ANCHOR_COMMIT = "319168676be4b58127e49b38fa96703991c5a203"
_FULL_SHA = re.compile(r"[0-9a-f]{40}")
_SHA256 = re.compile(r"[0-9a-f]{64}")


def run_l5_acceptance(
    ctx: StepContext,
    security_root: Path,
    *,
    runner: CommandRunner | None = None,
    git_executable: str = "git",
    fetcher: HttpFetcher | None = None,
    timeout_s: float = 20.0,
) -> StepResult:
    """Run the acceptance under a correctly attributed degradation scope."""
    with ctx.step_scope("L5", "accept_real_world"):
        return _run_l5_acceptance(
            ctx,
            security_root,
            runner=runner,
            git_executable=git_executable,
            fetcher=fetcher,
            timeout_s=timeout_s,
        )


def _run_l5_acceptance(
    ctx: StepContext,
    security_root: Path,
    *,
    runner: CommandRunner | None,
    git_executable: str,
    fetcher: HttpFetcher | None,
    timeout_s: float,
) -> StepResult:
    """Verify the pinned corpus and refresh one official PR from Gitee.

    The checkout revision is part of the contract. Exact corpus counts therefore
    detect parser regressions without turning ordinary upstream growth into noise.
    The PR request deliberately bypasses the cache so a green result proves that
    the current Gitee response is still understood.
    """
    root = Path(security_root).expanduser().resolve()
    if timeout_s <= 0:
        raise ValueError("timeout_s 必须大于 0")
    if not root.is_dir():
        raise ValueError(f"security checkout 不存在或不是目录: {root}")

    runner = runner or SubprocessRunner()
    revision = runner.run(
        [git_executable, "-C", str(root), "rev-parse", "HEAD"], timeout=15
    )
    security_commit = revision.stdout.strip().casefold() if revision.ok else ""
    if not _FULL_SHA.fullmatch(security_commit):
        security_commit = ""

    corpus = parse_advisories(ctx, root)
    anchors = [
        target
        for target in corpus.targets
        if target.cve_id == ANCHOR_CVE and target.repo == ANCHOR_REPO
    ]
    anchor = anchors[0] if len(anchors) == 1 else None
    resolved_commit = ""
    response_sha256 = ""
    resolution_status = "anchor_missing"
    if anchor is not None:
        resolution = resolve_advisory_fixes(
            ctx,
            [anchor],
            fetcher=fetcher,
            refresh=True,
            timeout_s=timeout_s,
        )
        resolution_report = ctx.store.get_json(
            resolution.artifacts["fix_resolution_report"], FixResolutionReport
        )
        resolved_commit = resolution_report.targets[0].fix_commit or ""
        evidence = resolution_report.evidence[0]
        response_sha256 = evidence.response_sha256
        resolution_status = evidence.status

    # 检出里到底有没有 pin 的那个提交。**这不是 HEAD 比对**：
    # 指向 Gitee 镜像时 HEAD 是另一个哈希，而且对象库里根本没有 pin 的提交
    # ——此时只报 "security_commit 不符"，读的人会以为是上游版本漂移，
    # 于是去查解析器，而真正的原因是选错了 remote（Gitee 只是滞后镜像）。
    pinned_present = runner.run(
        [
            git_executable,
            "-C",
            str(root),
            "cat-file",
            "-e",
            f"{SECURITY_COMMIT}^{{commit}}",
        ],
        timeout=15,
    ).ok

    checks = [
        _check("checkout_contains_pinned_commit", True, pinned_present),
        _check("security_commit", SECURITY_COMMIT, security_commit),
        _check("files_scanned", EXPECTED_FILES, corpus.files_scanned),
        _check("targets", EXPECTED_TARGETS, len(corpus.targets)),
        _check(
            "skipped_third_party_rows",
            EXPECTED_THIRD_PARTY_ROWS,
            corpus.skipped_third_party_rows,
        ),
        _check("skipped_without_cve", EXPECTED_WITHOUT_CVE, corpus.skipped_without_cve),
        _check("anchor_count", 1, len(anchors)),
        _check(
            "anchor_pr",
            ANCHOR_PR,
            ANCHOR_PR if anchor is not None and ANCHOR_PR in anchor.fix_urls else "",
        ),
        _check("gitee_resolution_status", "resolved", resolution_status),
        _check("gitee_fix_commit", ANCHOR_COMMIT, resolved_commit),
        _check(
            "gitee_response_sha256",
            True,
            bool(_SHA256.fullmatch(response_sha256)),
        ),
        _check(
            "target_integrity",
            True,
            all(
                target.repo and target.affected_versions and target.advisory_files
                for target in corpus.targets
            ),
        ),
    ]
    passed = all(check.passed for check in checks)
    report = L5AcceptanceReport(
        security_root=str(root),
        security_commit=security_commit,
        expected_security_commit=SECURITY_COMMIT,
        checks=checks,
        response_sha256=response_sha256,
        passed=passed,
    )
    report_ref = ctx.store.put_json(report, "l5_acceptance_report")
    if not passed:
        failed = ", ".join(check.name for check in checks if not check.passed)
        if not pinned_present:
            # 把"选错来源"与"解析器回归"分开。两者都会让计数检查变红，
            # 但处置方式完全相反：一个是换 remote，另一个是改代码。
            ctx.degradations.record(
                error=f"L5 真实验收失败: {failed}（检出里没有 {SECURITY_COMMIT}）",
                fallback="l5_acceptance_wrong_checkout",
                impact=f"这个 checkout 的对象库里没有 pin 的提交 {SECURITY_COMMIT}，"
                "下面的计数失败是它的后果而不是原因。该 pin 在 "
                "github.com/openharmony/security 上；Gitee 只是滞后镜像，"
                "其 master 停在 2025-09-02，据此得到的 46 个文件 / 167 个目标"
                "不是本次要验的那份语料。请改用 GitHub 的 checkout 后重跑，"
                "在此之前不能宣称 L5 真实验收通过",
            )
        else:
            ctx.degradations.record(
                error=f"L5 真实验收失败: {failed}",
                fallback="l5_real_world_acceptance_failed",
                impact="官方公告规模或 PR 修复证据未满足锁定契约，"
                "不能宣称 L5 真实验收通过",
            )
    return make_result(
        ctx,
        layer="L5",
        stage="accept_real_world",
        artifacts={"l5_acceptance_report": report_ref},
        metrics=StepMetrics(
            wall_time_s=0.0,
            peak_rss_mb=0.0,
            extra={
                "passed": float(passed),
                "checks": len(checks),
                "targets": len(corpus.targets),
                "failed_checks": sum(not check.passed for check in checks),
            },
        ),
    )


def _check(name: str, expected: object, actual: object) -> AcceptanceCheck:
    return AcceptanceCheck(
        name=name,
        expected=str(expected),
        actual=str(actual),
        passed=actual == expected,
    )
