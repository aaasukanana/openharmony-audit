"""Mode routing and evidence labels without invoking models or toolchains."""
from types import SimpleNamespace

from ohos_audit.core import Config, Decision, Finding, Loc, PoCResult, PoCStatus, PoCShape, Severity, TriageVerdict, Channel, Signature
from ohos_audit.l4_poc.channel_a.fuzz import CrashReport
from ohos_audit.l4_poc import main as l4
from ohos_audit.l6_patch import main as l6


def finding():
    return Finding(finding_id="f1", repo="repo", query_id="cpp/missing-null-test", cwe="CWE-476", source=Loc(file="src/a.c", line=10, func="sink"), sink=Loc(file="src/a.c", line=12, func="sink"), severity=Severity.HIGH)


def test_mode_changes_config_hash_and_l4_selection():
    cfg = Config()
    strict = cfg.model_copy(update={"audit_mode": "strict"})
    assert cfg.stable_hash() != strict.stable_hash()
    f = finding()
    dropped = TriageVerdict(finding_id="f1", decision=Decision.DROP, confidence=0.1, reasoning="no caller")
    assert l4.confirmed([f], [dropped], mode="standard") == [f]
    assert l4.confirmed([f], [dropped], mode="strict") == []


def test_crash_requires_target_source_frame():
    f = finding()
    sig = Signature(error_type="SEGV", func="sink", line=12)
    target = CrashReport(input_path="/tmp/input", signature=sig, stderr="ERROR: AddressSanitizer: SEGV\n#0 sink /repo/src/a.c:12\n#1 LLVMFuzzerTestOneInput /tmp/harness.c:8")
    harness = CrashReport(input_path="/tmp/input", signature=sig, stderr="ERROR: AddressSanitizer: SEGV\n#0 sink /tmp/harness.c:12\n#1 LLVMFuzzerTestOneInput /tmp/harness.c:8")
    assert l4._target_source_crash(f, target)
    assert not l4._target_source_crash(f, harness)


def test_strict_patch_gate_rejects_crash_only():
    f = finding()
    poc = PoCResult(finding_id="f1", cwe=f.cwe, channel=Channel.A_FUZZING, shape=PoCShape.UNIT, status=PoCStatus.CRASH_OBSERVED, poc_dir="poc/f1")
    records = []
    ctx = SimpleNamespace(cfg=SimpleNamespace(audit_mode="strict"), degradations=SimpleNamespace(record=lambda **kw: records.append(kw)))
    result, candidates = l6._patch_one(ctx, f, poc, l6.Services(), [], None, {})
    assert result.status == "give_up" and not candidates
    assert "crash_observed" in result.verification.detail
    assert records
