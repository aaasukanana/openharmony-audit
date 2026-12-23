"""L5 的测试。"""

from __future__ import annotations

from ohos_audit.core import Evidence, SecurityTarget
from ohos_audit.l5_ground.cve_map import lookup


def test_evidence_requires_backing() -> None:
    """★ CVE 编号必须落到证据上。

    第一性：这是输出层的最后一道闸。没有证据的编号一律丢弃，
    判定为"新发现漏洞"。
    """
    assert Evidence(commit_hash="abc").is_backed()
    assert Evidence(advisory_url="http://x").is_backed()
    assert not Evidence().is_backed()


def test_security_target_shape() -> None:
    t = SecurityTarget(
        cve_id="CVE-2023-0035",
        repo="communication_dsoftbus",
        component="softbus_client_stub",
        affected_versions=["OpenHarmony-v3.0-LTS"],
        fix_commit="deadbeef",
    )
    assert t.cwe is None, "公告不含 CWE 字段，需从描述映射"


def test_never_emits_unbacked_cve() -> None:
    """★ 绝对禁止输出无证据的 CVE 编号。"""
    cve, evidence = lookup("a" * 40, {})
    assert cve is None
    assert not evidence.is_backed()
