"""Fail-closed contract tests for the L5 real-world acceptance gate."""

from __future__ import annotations

import json

from ohos_audit.core import CommandResult, SecurityTarget
from ohos_audit.l5_ground import acceptance
from ohos_audit.l5_ground.schema import AdvisoryCorpus, L5AcceptanceReport


class _Git:
    def __init__(self, commit: str = acceptance.SECURITY_COMMIT):
        self.commit = commit

    def which(self, _name: str) -> str | None:
        return "git"

    def run(self, argv, **_kwargs):
        return CommandResult(argv=tuple(argv), stdout=f"{self.commit}\n")


def _corpus(targets: int = acceptance.EXPECTED_TARGETS) -> AdvisoryCorpus:
    anchor = SecurityTarget(
        cve_id=acceptance.ANCHOR_CVE,
        repo=acceptance.ANCHOR_REPO,
        affected_versions=["OpenHarmony 3.0"],
        fix_urls=[acceptance.ANCHOR_PR],
        advisory_files=["zh/security-disclosure/2023/2023-01.md"],
    )
    return AdvisoryCorpus(
        targets=[anchor]
        + [
            anchor.model_copy(update={"cve_id": f"CVE-2024-{10000 + index}"})
            for index in range(targets - 1)
        ],
        files_scanned=acceptance.EXPECTED_FILES,
        skipped_third_party_rows=acceptance.EXPECTED_THIRD_PARTY_ROWS,
        skipped_without_cve=acceptance.EXPECTED_WITHOUT_CVE,
    )


def _gitee_fetch(url, _headers, _timeout):
    assert url.endswith("/pulls/2140")
    return json.dumps(
        {
            "state": "merged",
            "merged_at": "2022-08-18T21:10:20+08:00",
            "merge_commit_sha": acceptance.ANCHOR_COMMIT,
        }
    ).encode()


def test_acceptance_passes_only_when_every_pinned_check_matches(
    ctx, tmp_path, monkeypatch
):
    monkeypatch.setattr(acceptance, "parse_advisories", lambda _ctx, _root: _corpus())
    result = acceptance.run_l5_acceptance(
        ctx, tmp_path, runner=_Git(), fetcher=_gitee_fetch
    )
    report = ctx.store.get_json(
        result.artifacts["l5_acceptance_report"], L5AcceptanceReport
    )
    assert report.passed
    assert all(check.passed for check in report.checks)
    assert report.response_sha256
    assert result.metrics.extra["failed_checks"] == 0


def test_acceptance_reports_revision_and_corpus_drift(ctx, tmp_path, monkeypatch):
    monkeypatch.setattr(
        acceptance,
        "parse_advisories",
        lambda _ctx, _root: _corpus(acceptance.EXPECTED_TARGETS - 1),
    )
    result = acceptance.run_l5_acceptance(
        ctx, tmp_path, runner=_Git("a" * 40), fetcher=_gitee_fetch
    )
    report = ctx.store.get_json(
        result.artifacts["l5_acceptance_report"], L5AcceptanceReport
    )
    failed = {check.name for check in report.checks if not check.passed}
    assert not report.passed
    assert failed == {"security_commit", "targets"}
    assert result.degradations[0].fallback == "l5_real_world_acceptance_failed"


def test_acceptance_rejects_invalid_input(ctx, tmp_path):
    missing = tmp_path / "missing"
    try:
        acceptance.run_l5_acceptance(ctx, missing)
    except ValueError as exc:
        assert "不存在" in str(exc)
    else:
        raise AssertionError("missing checkout must fail")


class _StaleMirror(_Git):
    """一个滞后镜像的 checkout：HEAD 是别的版本，对象库里也没有 pin 的提交。

    这正是 Gitee 的实况——它停在 2025-09-02，而 pin 的 ceaf1b4f 只在
    GitHub 上。以前这种 checkout 会抛出四条计数失败，读起来像是解析器
    回归；真正的原因却在 remote 上。
    """

    def run(self, argv, **kwargs):
        if "cat-file" in argv:
            return CommandResult(argv=tuple(argv), returncode=128, stderr="Not a valid object")
        return super().run(argv, **kwargs)


def test_stale_mirror_is_named_instead_of_looking_like_a_parser_regression(
    ctx, tmp_path, monkeypatch
):
    """★ 选错 checkout 与解析器回归必须能区分开——处置方式完全相反。"""
    monkeypatch.setattr(
        acceptance, "parse_advisories", lambda _ctx, _root: _corpus(167)
    )
    result = acceptance.run_l5_acceptance(
        ctx, tmp_path, runner=_StaleMirror("b" * 40), fetcher=_gitee_fetch
    )
    report = ctx.store.get_json(
        result.artifacts["l5_acceptance_report"], L5AcceptanceReport
    )

    assert not report.passed
    failed = {check.name for check in report.checks if not check.passed}
    assert "checkout_contains_pinned_commit" in failed

    assert result.degradations[0].fallback == "l5_acceptance_wrong_checkout"
    impact = result.degradations[0].impact
    # 话术必须点名"换 remote"这条处置方式，否则读的人只会去查解析器
    assert "GitHub" in impact and "Gitee" in impact
    assert acceptance.SECURITY_COMMIT in impact
