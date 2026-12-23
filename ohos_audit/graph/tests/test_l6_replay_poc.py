"""L6 复跑通道 A 的 PoC —— 补丁后**崩不崩**，而不是**崩在哪一行**。

这个文件存在的第一性理由，比"缺一条边界用例"更根本：
``Pipeline._replay_poc`` 的通道 A 分支此前<b>从未被执行过</b>。所有 L6 测试
都把 ``replay_poc`` 当替身注入（``l6_patch/tests/test_l6.py`` 与
``tests_metrics/test_doc_l6_patch.py`` 里共 11 处），于是这个函数里的两处
假通过（fail-open）谁也没碰到：

  ① ``compare_signature(..., line_tolerance=±5)`` 决定 ``triggered``。
     打补丁本身就会移动行号，所以"没修好漏洞、只是让文件位移超过 5 行"的
     补丁 → ``triggered=False`` → ``verify.py`` 判 ``ok=True``。
  ② 同一个调用没传 ``accepted=``，默认退化成"只认
     ``expected_signature.error_type`` 一种"。而同一个 CWE 下合法的
     sanitizer 类型不止一种（``EXPECTED_ERRORS["CWE-787"]`` 有三种），
     补丁后崩成 ``stack-buffer-overflow`` 也被读成"没触发"。

两条都是**假通过**方向：把一个没修好的补丁判成修好了。

修法：``triggered`` 只看错误类型（与 L4 通道 A 判据同源，都走
``error_type_accepted`` + ``accepted_errors``），行号照旧算、照旧记，
但只进 ``location_check``，不参与判定。
"""

from __future__ import annotations

import pytest

from ohos_audit.core import (
    BuildResult,
    Channel,
    DifferentialResult,
    PoCResult,
    PoCStatus,
    Signature,
)
from ohos_audit.graph import pipeline as pipeline_module
from ohos_audit.graph.pipeline import Pipeline
from ohos_audit.l4_poc.sandbox import SandboxResult
from ohos_audit.l6_patch.schema import PoCReplayResult
from ohos_audit.l6_patch.verify import verify

#: 判据那一次报出来的 sink 位置。
SINK_LINE = 765
#: 打补丁后崩溃**仍然发生**，但被挪到了这一行 —— |765 - 742| = 23 > 容差 5。
#: 这正是"没修好、只是位移"的形状。
SHIFTED_LINE = 742

PATCH = """diff --git a/src/msg.cpp b/src/msg.cpp
--- a/src/msg.cpp
+++ b/src/msg.cpp
@@ -10,6 +10,8 @@ void DecodeMessage(MessageParcel &data) {
     int len = data.ReadInt32();
+    // 只是插了两行注释，没有校验 len
+    // （这就是"没修好但位移"的补丁）
     memcpy(buf, data.ReadBuffer(), len);
"""


def _asan(error_type: str, line: int) -> str:
    return (
        f"==9==ERROR: AddressSanitizer: {error_type} on address 0x602000000010\n"
        f"    #0 0x55f0 in __asan_memcpy /src/llvm/asan_interceptors.cpp:1:1\n"
        f"    #1 0x55f1 in DecodeMessage(char const*, unsigned long) "
        f"/src/msg.cpp:{line}:9\n"
        f"SUMMARY: AddressSanitizer: {error_type} /src/msg.cpp:{line}:9 "
        f"in DecodeMessage\n"
    )


#: 补丁后仍崩，只是行号从 765 挪到了 742（Δ=23 > 容差 5）。
ASAN_SHIFTED = _asan("heap-buffer-overflow", SHIFTED_LINE)
#: 补丁后崩在**原来的行号**上 —— 位置对得上，但补丁显然没生效。
ASAN_IN_PLACE = _asan("heap-buffer-overflow", SINK_LINE)
#: 同一 CWE 下的另一种合法类型（`EXPECTED_ERRORS["CWE-787"]` 的第二项）。
ASAN_STACK = _asan("stack-buffer-overflow", SHIFTED_LINE)
#: 不属于 CWE-787 可接受集合的类型。
ASAN_UAF = _asan("heap-use-after-free", SINK_LINE)
#: 补丁真的修好了。
CLEAN = SandboxResult(stdout="", exit_code=0)


class _BuildService:
    """只回一个"构建成功"的替身 —— 本文件测的是复跑判据，不是构建。"""

    def __init__(self, binary: str) -> None:
        self.binary = binary

    def build(self, request):  # noqa: ANN001, ARG002
        return BuildResult(status="ok", binary=self.binary)


def _patched_binary(tmp_path) -> str:
    path = tmp_path / "patched_harness"
    path.write_bytes(b"\x7fELF")
    return str(path)


def _poc(ws, *, cwe: str = "CWE-787", finding_id: str = "F-1") -> PoCResult:
    poc_dir = f"poc/{finding_id}/fuzz"
    staged = ws.run_dir / poc_dir
    staged.mkdir(parents=True, exist_ok=True)
    (staged / "crash_input").write_text("AAAA", encoding="utf-8")
    return PoCResult(
        finding_id=finding_id,
        cwe=cwe,
        channel=Channel.A_FUZZING,
        status=PoCStatus.VERIFIED,
        poc_dir=poc_dir,
        expected_signature=Signature(
            error_type="heap-buffer-overflow", func="DecodeMessage", line=SINK_LINE
        ),
    )


def _install_sandbox(monkeypatch, result: SandboxResult) -> list[list[str]]:
    """把沙箱执行换掉，并记下每次真正跑起来的 argv。"""
    calls: list[list[str]] = []

    def fake(ctx, image, binary, args=None, **kw):  # noqa: ANN001, ANN003, ARG001
        del image, kw
        calls.append([str(binary), *[str(a) for a in (args or [])]])
        return result

    monkeypatch.setattr(pipeline_module, "run_in_sandbox", fake)
    return calls


def _run(monkeypatch, cfg, run_ctx, ws, tmp_path, report: SandboxResult, poc=None):
    """走完整链路：verify → _check_built → 真的 _replay_poc。"""
    _install_sandbox(monkeypatch, report)
    poc = poc if poc is not None else _poc(ws)
    return verify(
        PATCH,
        poc,
        _BuildService(_patched_binary(tmp_path)),
        repo="communication_dsoftbus",
        commit="HEAD",
        target="arm64",
        replay_poc=Pipeline(cfg, run_ctx, ws)._replay_poc,
    )


# ============================================================ 假通过 ①：行号漂移


def test_unfixed_patch_that_shifts_the_crash_line_is_still_triggered(
    monkeypatch, cfg, run_ctx, ws, tmp_path
) -> None:
    """★ 验收标准：补丁没修好、只是让崩溃行号偏移 >5，必须判**不通过**。

    回退即红：把 ``triggered`` 换回 ``compare_signature(..., line_tolerance)``
    就会红 —— 这正是本文件要钉死的那条 fail-open。
    """
    result = _run(monkeypatch, cfg, run_ctx, ws, tmp_path,
                  SandboxResult(stderr=ASAN_SHIFTED, exit_code=1))

    assert not result.ok, (
        "补丁后崩溃照旧发生，只是行号从 765 挪到了 742 —— 这是没修好，不是修好了。"
        f"实际 detail：{result.detail}"
    )
    assert result.failure is not None
    assert result.failure.value == "poc_still_triggers"


def test_the_shifted_crash_is_recorded_as_a_location_mismatch(
    monkeypatch, cfg, run_ctx, ws, tmp_path
) -> None:
    """位移这件事本身不能被丢掉 —— 它进的是行号判据，不是判据本体。"""
    result = _run(monkeypatch, cfg, run_ctx, ws, tmp_path,
                  SandboxResult(stderr=ASAN_SHIFTED, exit_code=1))

    check = result.location_check
    assert check is not None
    assert check.matched is False
    assert "23" in check.detail, check.detail
    assert result.error_type == "heap-buffer-overflow"


# ============================================================ 假通过 ②：未传 accepted


def test_the_other_legal_error_type_of_the_same_cwe_still_triggers(
    monkeypatch, cfg, run_ctx, ws, tmp_path
) -> None:
    """★ 第二条回退即红：CWE-787 的另一种合法类型也必须算"仍然触发"。

    旧代码不传 ``accepted=``，只认 ``expected_signature.error_type``
    （heap-buffer-overflow），于是崩成 stack-buffer-overflow 被读成"没触发"
    → 补丁假通过。
    """
    result = _run(monkeypatch, cfg, run_ctx, ws, tmp_path,
                  SandboxResult(stderr=ASAN_STACK, exit_code=1))

    assert not result.ok, "stack-buffer-overflow 同属 CWE-787，补丁并没有关掉它"
    assert result.error_type == "stack-buffer-overflow"


# ============================================================ 不能把正常的弄红


def test_a_real_fix_passes(monkeypatch, cfg, run_ctx, ws, tmp_path) -> None:
    """补丁后不崩 ⇒ 判通过。"""
    result = _run(monkeypatch, cfg, run_ctx, ws, tmp_path, CLEAN)

    assert result.ok
    assert result.failure is None
    assert result.error_type == ""


def test_crash_of_a_different_error_type_does_not_trigger(
    monkeypatch, cfg, run_ctx, ws, tmp_path
) -> None:
    """崩出的错误类型不在可接受集合里 ⇒ 不是这个洞 ⇒ 判通过。"""
    result = _run(monkeypatch, cfg, run_ctx, ws, tmp_path,
                  SandboxResult(stderr=ASAN_UAF, exit_code=1))

    assert result.ok
    assert result.error_type == "heap-use-after-free"


def test_line_in_tolerance_but_wrong_error_type_is_still_judged_by_type(
    monkeypatch, cfg, run_ctx, ws, tmp_path
) -> None:
    """位置**对得上**也不是触发证据 —— 判据只看类型。

    反向断言：谁把"行号在容差内"重新并进 ``triggered``，这条就红。
    """
    result = _run(monkeypatch, cfg, run_ctx, ws, tmp_path,
                  SandboxResult(stderr=ASAN_UAF, exit_code=1))

    assert result.ok, "类型不符就不是这个洞，位置对上不能推翻这一点"
    assert result.location_check is not None
    assert result.location_check.matched is True


# ============================================================ 两个判据都在产物里


def test_both_judgements_land_in_the_artifact(
    monkeypatch, cfg, run_ctx, ws, tmp_path
) -> None:
    """产物里同时能读到「类型判据结论」与「行号比对结论」。"""
    result = _run(monkeypatch, cfg, run_ctx, ws, tmp_path,
                  SandboxResult(stderr=ASAN_SHIFTED, exit_code=1))

    assert result.error_type == "heap-buffer-overflow"          # 类型那一半
    assert result.location_check is not None                     # 位置那一半
    assert result.location_check.matched is False
    assert result.location_check.tolerance == cfg.l4.signature_line_tolerance


def test_replay_result_carries_both_halves(monkeypatch, cfg, run_ctx, ws, tmp_path) -> None:
    """``_replay_poc`` 自己的返回值（``_check_built`` 的输入）两个字段都在。"""
    _install_sandbox(monkeypatch, SandboxResult(stderr=ASAN_SHIFTED, exit_code=1))
    poc = _poc(ws)
    replay = Pipeline(cfg, run_ctx, ws)._replay_poc(
        poc, patched_binary=_patched_binary(tmp_path)
    )

    assert isinstance(replay, PoCReplayResult)
    assert replay.triggered is True
    assert replay.error_type == "heap-buffer-overflow"
    assert replay.location_check is not None
    assert replay.location_check.matched is False


# ============================================================ 边界


def test_channel_a_replay_ignores_the_channel_b_oracle(
    monkeypatch, cfg, run_ctx, ws, tmp_path
) -> None:
    """通道 A 的复跑不读 ``poc.differential``。

    第一性：通道 B 比的是"行为指纹 + ``sink_hit`` 探针"，通道 A 比的是
    "补丁后还崩不崩"。把探针语义混进来会让"探针丢了"被读成"没触发"——
    而这两件事完全不同。这里给一个**会让通道 B 判成仍触发**的
    ``differential``，同时让 sanitizer 报告干净：通道 A 必须不受影响。
    """
    poc = _poc(ws).model_copy(
        update={
            "differential": DifferentialResult(
                differs=True, sink_hit=True,
                behavior_vulnerable="", behavior_fixed="",
            )
        }
    )
    result = _run(monkeypatch, cfg, run_ctx, ws, tmp_path, CLEAN, poc=poc)

    assert result.ok, "通道 A 的判据不该被通道 B 的差分/探针字段左右"


@pytest.mark.parametrize("mutation", ["drop_signature", "drop_crash_input"])
def test_missing_evidence_is_unjudgeable_not_ok(
    monkeypatch, cfg, run_ctx, ws, tmp_path, mutation
) -> None:
    """证据不全时**拒绝出结论**，绝不能变成"静默通过"。

    没有期望签名 / 没有 crash input 的 PoC 本身就是降级产物（缺了说明上游
    没正常跑完）。过严在这里优于过松：卡成判不了，而不是放行。
    """
    poc = _poc(ws)
    if mutation == "drop_signature":
        poc = poc.model_copy(update={"expected_signature": None})
    else:
        (ws.run_dir / poc.poc_dir / "crash_input").unlink()

    _install_sandbox(monkeypatch, CLEAN)
    result = verify(
        PATCH,
        poc,
        _BuildService(_patched_binary(tmp_path)),
        repo="communication_dsoftbus",
        commit="HEAD",
        target="arm64",
        replay_poc=Pipeline(cfg, run_ctx, ws)._replay_poc,
    )

    assert not result.ok, "证据不全不能判通过"
    assert "复跑失败" in result.detail


def test_without_a_cwe_the_expected_type_is_the_fallback(
    monkeypatch, cfg, run_ctx, ws, tmp_path
) -> None:
    """``poc.cwe`` 为空（老产物）时退回"只认 expected_signature 那一种"。

    第一性：老产物不能因为这次改动变得**更宽松**。没有 cwe 就没有可接受
    集合，此时退回改动前的行为才是安全的；而 ``accepted_errors("")`` 会返回
    ``("unknown",)``，那是"任何非空错误类型都算"——**比改动前更松**，不能用。
    """
    poc = _poc(ws).model_copy(update={"cwe": ""})
    result = _run(monkeypatch, cfg, run_ctx, ws, tmp_path,
                  SandboxResult(stderr=ASAN_STACK, exit_code=1), poc=poc)

    assert result.ok, "没有 cwe 时不该把 stack-buffer-overflow 当成已知合法类型"
    assert result.error_type == "stack-buffer-overflow"
