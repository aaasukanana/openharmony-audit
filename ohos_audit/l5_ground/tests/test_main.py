"""End-to-end tests for the L5 batch entry point and scan feedback plan."""

from __future__ import annotations

from ohos_audit.core import (
    Channel,
    Finding,
    Loc,
    PoCResult,
    PoCStatus,
    SecurityTarget,
    TriageVerdict,
)
from ohos_audit.l5_ground.main import GroundingInputs, run
from ohos_audit.l5_ground.schema import (
    CommitCandidate,
    CommitMatch,
    CommitMatchReport,
    GroundingReport,
    SnapshotRecord,
    TargetedScanPlan,
)
from ohos_audit.l5_ground.targeted_scan import run_targeted_scan

FIX = "a" * 40
VULNERABLE = "b" * 40


def _finding() -> Finding:
    loc = Loc(file="src/stub.cpp", line=7, code="memcpy(out, in, len);")
    return Finding(
        finding_id="finding-1",
        repo="communication_dsoftbus",
        query_id="OHOS-IPC-002",
        cwe="CWE-787",
        source=loc,
        sink=loc,
    )


def _target() -> SecurityTarget:
    return SecurityTarget(
        cve_id="CVE-2023-0035",
        repo="communication_dsoftbus",
        cwe="CWE-20",
        fix_commit=FIX,
        fix_urls=[
            "https://gitee.com/openharmony/communication_dsoftbus/commit/"
            + FIX
        ],
    )


def _snapshot() -> SnapshotRecord:
    return SnapshotRecord(
        cve_id="CVE-2023-0035",
        repo="communication_dsoftbus",
        source_repo="/repos/communication_dsoftbus",
        fix_commit=FIX,
        vulnerable_commit=VULNERABLE,
        snapshot_path="/snapshots/communication_dsoftbus/CVE-2023-0035/" + VULNERABLE,
        status="created",
    )


def _report(*candidates: CommitCandidate) -> CommitMatchReport:
    return CommitMatchReport(
        source_repo="/repos/communication_dsoftbus",
        matches=[
            CommitMatch(
                finding_id="finding-1",
                repo="communication_dsoftbus",
                feature="memcpy",
                status="matched",
                candidates=list(candidates),
            )
        ],
    )


def test_nvd_sourced_target_cwe_is_not_relabelled_as_advisory(ctx, tmp_path) -> None:
    """★ 接线时最容易写错的一处：把 NVD 填的 cwe 当公告值传进 ``arbitrate``。

    那样最终值是对的，``cwe_source`` 却是假的——而且 ``"nvd"`` 这一级在真实
    语料上会变成永远走不到的死分支（NVD 一填，advisory 就永远非空）。

    这条目标就是 ``parse_advisories`` 接上 NVD 之后产出的形状。
    """
    from ohos_audit.l5_ground.tests.test_nvd import make_db

    ctx.cfg.l5.nvd_db = str(
        make_db(tmp_path / "cve.db", cves={"CVE-2023-0035": ["CWE-294"]})
    )
    poc = PoCResult(
        finding_id="finding-1",
        channel=Channel.A_FUZZING,
        status=PoCStatus.VERIFIED,
    )
    candidate = CommitCandidate(
        repo="communication_dsoftbus",
        commit=FIX,
        matched_feature="memcpy",
        is_security_fix=True,
    )
    verdict = TriageVerdict(
        finding_id="finding-1",
        decision="keep",
        confidence=0.9,
        reasoning="confirmed",
        suggested_cwe="CWE-787",
    )
    target = _target().model_copy(update={"cwe": "CWE-294", "cwe_source": "nvd"})
    result = run(
        ctx,
        GroundingInputs(
            poc_results=[poc],
            findings=[_finding()],
            verdicts=[verdict],
            targets=[target],
            commit_reports=[_report(candidate)],
            snapshots=[_snapshot()],
        ),
    )
    grounding = ctx.store.get_json(
        result.artifacts["groundings"], GroundingReport
    ).items[0]
    assert grounding.cve_id == "CVE-2023-0035"
    assert grounding.cwe == "CWE-294"
    assert grounding.cwe_source == "nvd", "NVD 填的值不许被记成公告来源"


def test_main_joins_git_advisory_and_cwe_evidence(ctx) -> None:
    poc = PoCResult(
        finding_id="finding-1",
        channel=Channel.A_FUZZING,
        status=PoCStatus.VERIFIED,
    )
    candidate = CommitCandidate(
        repo="communication_dsoftbus",
        commit=FIX,
        matched_feature="memcpy",
        is_security_fix=True,
    )
    verdict = TriageVerdict(
        finding_id="finding-1",
        decision="keep",
        confidence=0.9,
        reasoning="confirmed",
        suggested_cwe="CWE-787",
    )

    result = run(
        ctx,
        GroundingInputs(
            poc_results=[poc],
            findings=[_finding()],
            verdicts=[verdict],
            targets=[_target()],
            commit_reports=[_report(candidate)],
            snapshots=[_snapshot()],
        ),
    )

    report = ctx.store.get_json(result.artifacts["groundings"], GroundingReport)
    grounding = report.items[0]
    assert grounding.cve_id == "CVE-2023-0035"
    assert grounding.evidence.commit_hash == FIX
    assert grounding.evidence.matched_feature == "memcpy"
    assert grounding.cwe == "CWE-20"
    assert grounding.cwe_source == "advisory"
    assert grounding.needs_human_review
    plan = ctx.store.get_json(
        result.artifacts["targeted_scan_plan"], TargetedScanPlan
    )
    assert plan.targets[0].status == "ready"
    assert plan.targets[0].vulnerable_commit == VULNERABLE


def test_main_refuses_ambiguous_security_fix(ctx) -> None:
    poc = PoCResult(
        finding_id="finding-1",
        channel=Channel.B_DIFFERENTIAL,
        status=PoCStatus.UNVERIFIED,
    )
    candidates = [
        CommitCandidate(
            repo="communication_dsoftbus",
            commit=value * 40,
            is_security_fix=True,
        )
        for value in ("a", "c")
    ]

    result = run(
        ctx,
        GroundingInputs(
            poc_results=[poc],
            findings=[_finding()],
            targets=[_target()],
            commit_reports=[_report(*candidates)],
        ),
    )

    report = ctx.store.get_json(result.artifacts["groundings"], GroundingReport)
    assert report.items[0].cve_id is None
    assert report.items[0].needs_human_review
    assert any(item.fallback == "grounding_ambiguous" for item in result.degradations)


def test_main_refuses_cross_repo_commit_identity(ctx) -> None:
    poc = PoCResult(
        finding_id="finding-1",
        channel=Channel.A_FUZZING,
        status=PoCStatus.VERIFIED,
    )
    candidate = CommitCandidate(
        repo="communication_dsoftbus",
        commit=FIX,
        is_security_fix=True,
    )
    foreign_target = _target().model_copy(update={"repo": "security_access_token"})

    result = run(
        ctx,
        GroundingInputs(
            poc_results=[poc],
            findings=[_finding()],
            targets=[foreign_target],
            commit_reports=[_report(candidate)],
        ),
    )

    report = ctx.store.get_json(result.artifacts["groundings"], GroundingReport)
    assert report.items[0].cve_id is None
    assert report.items[0].evidence.commit_hash is None
    assert report.items[0].needs_human_review


def test_targeted_scan_keeps_unavailable_targets_visible(ctx) -> None:
    result = run_targeted_scan(ctx, [_target()], [])
    plan = ctx.store.get_json(
        result.artifacts["targeted_scan_plan"], TargetedScanPlan
    )

    assert plan.targets[0].status == "skipped"
    assert result.metrics.extra == {"targets": 1.0, "ready": 0.0, "skipped": 1.0}
    assert result.degradations[0].fallback == "targeted_scan_skipped"


def test_legacy_empty_list_input_remains_supported(ctx) -> None:
    result = run(ctx, [])

    assert result.layer == "L5"
    assert result.artifacts == {}
    assert result.metrics.extra["groundings"] == 0.0
