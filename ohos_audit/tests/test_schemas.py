"""契约模型的测试。

重点验证两类东西：
  ① 那些写成"纯函数"的领域判断（通道分派、证据校验）——它们不依赖任何状态，
     所以可以在 L4/L5 动工之前就测完；
  ② 模型的严格性——extra="forbid" 与 frozen 是刻意的设计选择，要有测试守住。
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from ohos_audit.core import (
    Channel,
    Evidence,
    Finding,
    Loc,
    PatternSpec,
    PoCResult,
    PoCStatus,
    RuleStats,
    Severity,
    dispatch_channel,
)


# ============================================================ 通道分派


@pytest.mark.parametrize(
    "cwe",
    ["CWE-787", "CWE-125", "CWE-416", "CWE-476", "CWE-190", "CWE-120", "CWE-122",
     "CWE-415"],
)
def test_memory_cwes_go_to_channel_a(cwe: str) -> None:
    assert dispatch_channel(cwe) is Channel.A_FUZZING


@pytest.mark.parametrize("cwe", ["CWE-862", "CWE-306", "CWE-863", "CWE-284"])
def test_semantic_cwes_go_to_channel_b(cwe: str) -> None:
    """权限/认证类走差分验证。

    第一性：sanitizer 对这类漏洞<b>根本不报警</b>——
    没有内存错误，程序正常返回 0。用签名比对会让它们永远停在 unverified。
    """
    assert dispatch_channel(cwe) is Channel.B_DIFFERENTIAL


def test_missing_cwe_defaults_to_channel_b() -> None:
    """CWE 缺失时走 B（更保守）。

    第一性：差分验证对内存类同样有效，而签名比对对语义类完全无效。
    所以不确定时选 B 的期望损失更小。
    """
    assert dispatch_channel(None) is Channel.B_DIFFERENTIAL
    assert dispatch_channel("") is Channel.B_DIFFERENTIAL
    assert dispatch_channel("CWE-99999") is Channel.B_DIFFERENTIAL


def test_dispatch_is_pure() -> None:
    """分派是纯函数，因此可以在 L4 动工前就写完并测完。"""
    assert dispatch_channel("CWE-416") is dispatch_channel("CWE-416")


# ============================================================ 模型严格性


def test_extra_fields_are_rejected() -> None:
    """上游多写一个字段就报错，好过下游静默忽略。

    第一性：静默忽略会让"契约漂移"潜伏很久，直到某天发现
    某个字段一直是空的。
    """
    with pytest.raises(ValidationError):
        Finding(
            finding_id="f1", repo="r", query_id="q", cwe="CWE-1",
            source=Loc(file="a", line=1), sink=Loc(file="a", line=2),
            unexpected_field="boom",  # type: ignore[call-arg]
        )


def test_models_are_frozen() -> None:
    """不可变。改数据一律用 model_copy(update=...)。

    第一性：可变对象在 fan-out 并发下会产生极难复现的串数据问题。
    """
    f = Finding(
        finding_id="f1", repo="r", query_id="q", cwe="CWE-1",
        source=Loc(file="a", line=1), sink=Loc(file="a", line=2),
    )
    with pytest.raises(ValidationError):
        f.repo = "other"  # type: ignore[misc]


def test_model_copy_works_for_updates() -> None:
    f = Finding(
        finding_id="f1", repo="r", query_id="q", cwe="CWE-1",
        source=Loc(file="a", line=1), sink=Loc(file="a", line=2),
    )
    g = f.model_copy(update={"severity": Severity.CRITICAL})
    assert f.severity is Severity.MEDIUM
    assert g.severity is Severity.CRITICAL


def test_defaults_are_not_shared() -> None:
    """默认值必须用 default_factory，否则所有实例共享同一个列表。"""
    a = PatternSpec(id="A", semantics="s", cwe="CWE-1", provenance="L0-a")
    b = PatternSpec(id="B", semantics="s", cwe="CWE-1", provenance="L0-a")
    a.required_guard.append("CheckPermission")
    assert b.required_guard == []


# ============================================================ 领域判断


def test_evidence_requires_backing() -> None:
    """CVE 编号必须落到证据上，LLM 的记忆不算证据。"""
    assert Evidence(commit_hash="abc123").is_backed()
    assert Evidence(advisory_url="https://example.com/a").is_backed()
    assert not Evidence().is_backed()


def test_rule_stats_needs_min_samples() -> None:
    """样本量太小的规则不给结论。

    第一性：用 3 个样本算出来的"精度 100%"是没有意义的，
    拿它去抑制规则会误伤真实漏洞。
    """
    few = RuleStats(tp=3, fp=0).compute()
    assert few.insufficient_data is True
    assert few.measured_precision is None


def test_rule_stats_computes_when_enough_samples() -> None:
    s = RuleStats(tp=197, fp=8).compute()
    assert s.insufficient_data is False
    assert s.measured_precision == pytest.approx(197 / 205)


def test_poc_result_verified_helper() -> None:
    base = dict(finding_id="f1", channel=Channel.B_DIFFERENTIAL, attempts=1)
    assert PoCResult(**base, status=PoCStatus.VERIFIED).is_verified
    assert not PoCResult(**base, status=PoCStatus.GIVE_UP).is_verified
    assert not PoCResult(**base, status=PoCStatus.FLAKY).is_verified
    assert not PoCResult(**base, status=PoCStatus.UNVERIFIED).is_verified


def test_confidence_bounds_are_enforced() -> None:
    from ohos_audit.core import Decision, TriageVerdict

    with pytest.raises(ValidationError):
        TriageVerdict(
            finding_id="f", decision=Decision.KEEP, confidence=1.5, reasoning="x"
        )


def test_finding_path_defaults_empty_but_is_per_instance() -> None:
    a = Finding(finding_id="a", repo="r", query_id="q", cwe="C-C",
                source=Loc(file="f", line=1), sink=Loc(file="f", line=2))
    b = Finding(finding_id="b", repo="r", query_id="q", cwe="C-C",
                source=Loc(file="f", line=1), sink=Loc(file="f", line=2))
    a.path.append(Loc(file="f", line=1))
    assert b.path == []
