"""L5 CWE 来源仲裁测试。"""

from __future__ import annotations

import pytest

from ohos_audit.l5_ground import arbitrate


def test_advisory_is_authoritative_for_grounded_cve() -> None:
    result = arbitrate(
        "CWE-862",
        "CWE-287",
        "CWE-294",
        finding_id="finding-1",
    )

    assert result.cwe == "CWE-294"
    assert result.cwe_source == "advisory"
    assert result.needs_human_review


def test_query_wins_when_no_advisory_exists() -> None:
    result = arbitrate("CWE-787", "CWE-119", None, finding_id="finding-2")

    assert result.cwe == "CWE-787"
    assert result.cwe_source == "query_tag"
    assert result.needs_human_review


def test_llm_is_used_only_as_fallback() -> None:
    result = arbitrate("", "cwe-416", None, finding_id="finding-3")

    assert result.cwe == "CWE-416"
    assert result.cwe_source == "llm"
    assert not result.needs_human_review


def test_identical_sources_do_not_require_review() -> None:
    result = arbitrate(
        " CWE-287 ",
        "cwe-287",
        "CWE-287",
        finding_id="finding-4",
    )

    assert result.cwe == "CWE-287"
    assert result.cwe_source == "advisory"
    assert not result.needs_human_review


def test_invalid_nonempty_source_forces_review() -> None:
    result = arbitrate(
        "not-a-cwe",
        "CWE-476",
        None,
        finding_id="finding-5",
    )

    assert result.cwe == "CWE-476"
    assert result.cwe_source == "llm"
    assert result.needs_human_review


def test_all_empty_sources_remain_unknown() -> None:
    result = arbitrate("", "  ", None, finding_id="finding-6")

    assert result.cwe == ""
    assert result.cwe_source == ""
    assert not result.needs_human_review


def test_invalid_only_source_remains_unknown_and_requires_review() -> None:
    result = arbitrate("CWE-abc", "", None, finding_id="finding-7")

    assert result.cwe == ""
    assert result.cwe_source == ""
    assert result.needs_human_review


def test_finding_id_is_required_for_auditable_review_queue() -> None:
    with pytest.raises(ValueError, match="finding_id"):
        arbitrate("CWE-787", "", None, finding_id=" ")
