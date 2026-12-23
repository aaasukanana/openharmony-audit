"""L4 的测试 —— 本层的测试最值钱。

核心的几条（拒绝错位置的崩溃、拒绝被 mock 的 sink、显式 give_up、
差分环境必须一致）都可以在没有模型、没有容器、没有工具链的情况下测，
因为它们测的是<b>判据逻辑</b>，不是外部工具。
"""

from __future__ import annotations

import json
import threading
import time

import pytest

from ohos_audit.core import (
    FALLBACK_GIVE_UP,
    FALLBACK_HARNESS_NO_COVERAGE,
    FALLBACK_LLM_CALL_FAILED,
    FALLBACK_LLM_UNAVAILABLE,
    FALLBACK_POC_INPUT_INSUFFICIENT,
    FALLBACK_POC_SHAPE,
    BuildRequest,
    BuildResult,
    Channel,
    Config,
    Decision,
    DifferentialResult,
    DifferentialVerdict,
    DualVersionSamples,
    Finding,
    HarnessDifferential,
    LLMError,
    Loc,
    PoCShape,
    PoCStatus,
    SandboxError,
    Signature,
    TriageVerdict,
    dual_version_rate,
)
from ohos_audit.l4_poc import main as main_mod
from ohos_audit.l4_poc import sandbox as sandbox_mod
from ohos_audit.l4_poc.channel_a.corpus import (
    build_dictionary,
    dict_entry,
    find_seed_corpora,
    seed_corpus,
    write_dictionary,
)
from ohos_audit.l4_poc.channel_a.directed import (
    NOOP,
    TRAP,
    prepare,
)
from ohos_audit.l4_poc.channel_a.fuzz import (
    VALUE_PROFILE_FLAG,
    FuzzOutcome,
    run_fuzzer,
)
from ohos_audit.l4_poc.channel_a.harness import (
    compile_harness,
    find_existing_targets,
    generate_harness,
)
from ohos_audit.l4_poc.channel_a.signature import (
    accepted_errors,
    compare_signature,
    expected_signature,
    parse_sanitizer_output,
)
from ohos_audit.l4_poc.channel_b.differential import (
    behavior_key,
    check_differential,
    extract_sink_hits,
)
from ohos_audit.l4_poc.channel_b.generate import generate_poc
from ohos_audit.l4_poc.channel_b.instrument import (
    SINK_REACHED,
    forbid_sink_mock,
    locate_entry,
    stage_instrumented_copy,
    verify_probe_present,
)
from ohos_audit.l4_poc.channel_b.variants import build_variants
from ohos_audit.l4_poc.dispatch import dispatch, shape_of
from ohos_audit.l4_poc.errors import MockedSink, ProbeLost
from ohos_audit.l4_poc.impact import check_impact, impact_from_signature
from ohos_audit.l4_poc.main import (
    Services,
    _render_signature,
    _unproven_nullable_parameter,
    channel_entry,
    confirmed,
    route_after_check,
    run,
    verify_finding,
)
from ohos_audit.l4_poc.repair import build_feedback, next_status
from ohos_audit.l4_poc.sandbox import (
    SandboxResult,
    assert_isolated,
    container_argv,
    run_in_sandbox,
    sanitizer_env,
)
from ohos_audit.l4_poc.schema import AttemptRecord, HarnessDraft, HarnessSpec
from ohos_audit.l4_poc.stability import verify_stability


def test_direct_null_call_into_unchecked_parameter_needs_caller_evidence():
    finding = Finding(
        finding_id="bare-null", repo="r",
        query_id="cpp/ohos/unchecked-pointer-parameter", cwe="CWE-476",
        source=Loc(file="list.h", line=12, func="ListDelInit"),
        sink=Loc(file="list.h", line=14, func="ListDelInit"),
        path_complete=False,
    )
    assert _unproven_nullable_parameter(finding, None)
    assert not _unproven_nullable_parameter(
        finding, HarnessDifferential(verdict=DifferentialVerdict.PASSED)
    )
    assert not _unproven_nullable_parameter(
        finding.model_copy(update={"path_complete": True}), None
    )
    assert _unproven_nullable_parameter(
        finding.model_copy(update={"query_id": "cpp/missing-null-test"}), None
    )
    assert _unproven_nullable_parameter(
        finding.model_copy(update={"query_id": "cpp/inconsistent-nullness-testing"}), None
    )


# ============================================================ 夹具与替身


@pytest.fixture(autouse=True)
def _allow_fake_executor(ctx):
    """假执行器不需要容器，所以测试里放行本地执行。

    真实隔离由 test_sandbox_* 单独验证 —— 那些用例自己构造默认配置。
    """
    ctx.cfg.l4.allow_local_execution = True
    return ctx


def _finding(cwe: str = "CWE-862", **loc: object) -> Finding:
    sink = Loc(
        file=str(loc.get("file", "src/msg.cpp")),
        line=int(loc.get("line", 214)),
        func=str(loc.get("func", "DecodeMessage")),
    )
    return Finding(
        finding_id=str(loc.get("finding_id", "f1")),
        repo="communication_dsoftbus",
        query_id="OHOS-SA-001",
        cwe=cwe,
        source=Loc(file="src/msg.cpp", line=100, func="OnRemoteRequest"),
        sink=sink,
    )


class FakeExecutor:
    """按命令行内容返回预设输出 —— 让整条闭环无需容器即可测。"""

    def __init__(self, by_marker: dict[str, SandboxResult]) -> None:
        self.by_marker = by_marker
        self.calls: list[list[str]] = []

    def run(self, argv, *, timeout_s):  # noqa: ARG002
        self.calls.append([str(a) for a in argv])
        joined = " ".join(str(a) for a in argv)
        for marker, result in self.by_marker.items():
            if marker in joined:
                return result
        return SandboxResult(stdout="", exit_code=0)


class FakeBuild:
    """满足 core.BuildService 协议。"""

    def __init__(self, *, ok: bool = True, digest: str = "sha256:img1") -> None:
        self.ok = ok
        self.digest = digest
        self.requests: list[BuildRequest] = []

    def build(self, req) -> BuildResult:
        self.requests.append(req)
        if not self.ok:
            return BuildResult(status="failed")
        return BuildResult(
            status="ok",
            binary=f"/out/{req.commit}/poc",
            image_digest=self.digest,
            # L1 会回填校验过的实际提交。假实现照做，否则它比真实现宽松——
            # 而"假实现比真实现宽松"正是这类测试最容易骗过自己的地方。
            built_commit=req.commit,
            flags=["-fsanitize=address"],
        )


class FakeLLM:
    """返回预置 JSON 的假模型。"""

    model_id = "fake"

    def __init__(self, payload: dict) -> None:
        self.payload = payload

    def complete(self, prompt: str, *, system: str = "") -> str:  # noqa: ARG002
        return json.dumps(self.payload)

    def complete_structured(self, prompt, schema, *, system="", cache_system=False):  # noqa: ARG002
        return schema.model_validate(self.payload)


ASAN_WRONG_LOCATION = """==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000010
    #0 0x55f0 in __asan_memcpy /src/llvm/asan_interceptors.cpp:1:1
    #1 0x55f1 in parse_header(char const*, unsigned long) /src/other.cpp:7:9
SUMMARY: AddressSanitizer: heap-buffer-overflow /src/other.cpp:7:9 in parse_header
"""

ASAN_AT_SINK = """==2==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000010
    #0 0x55f0 in __asan_memcpy /src/llvm/asan_interceptors.cpp:1:1
    #1 0x55f1 in DecodeMessage(char const*, unsigned long) /src/msg.cpp:214:9
SUMMARY: AddressSanitizer: heap-buffer-overflow /src/msg.cpp:214:9 in DecodeMessage
"""

#: 提供了 sink 的替代实现 —— 必须被拦下
MOCKED_POC = """#include <cstdio>
int DecodeMessage(const char *d) { return 0; }
int main() { return DecodeMessage("x"); }
"""

#: 只声明不定义，真正调用 —— 合法
CLEAN_POC = """#include <cstdio>
extern int DecodeMessage(const char *d);
int main() { return DecodeMessage("x"); }
"""

SINK_HIT = "[SINK_HIT] /src/msg.cpp:214"
IMPACT_JSON = json.dumps(
    {"kind": "privilege_escalation", "observable": "uid 0 拿到他人数据",
     "before": "uid=1000", "after": "uid=0"},
    ensure_ascii=False,
)


# ============================================================ 分派


def test_dispatch_memory_to_channel_a() -> None:
    assert dispatch(_finding("CWE-416")) is Channel.A_FUZZING


def test_dispatch_semantic_to_channel_b() -> None:
    """★ 语义类必须走差分验证。

    sanitizer 对权限绕过根本不报警 —— 没有内存错误，程序正常返回 0。
    """
    assert dispatch(_finding("CWE-862")) is Channel.B_DIFFERENTIAL


def test_dispatch_missing_cwe_is_conservative() -> None:
    """CWE 缺失时走 B（差分对内存类同样有效，反之则不然）。"""
    assert dispatch(_finding("")) is Channel.B_DIFFERENTIAL


# ============================================================ 循环控制


def test_route_verified_goes_to_stability_not_success() -> None:
    """★ 判据通过要进稳定性验证，而不是直接成功。"""
    assert route_after_check(PoCStatus.VERIFIED, 1, 5) == "verify_stability"


def test_route_exhausted_gives_up() -> None:
    """★ 超次数必须显式放弃，绝不返回 success。"""
    assert route_after_check(PoCStatus.UNVERIFIED, 5, 5) == "give_up"


def test_route_retries_below_limit() -> None:
    assert route_after_check(PoCStatus.UNVERIFIED, 1, 5) == "repair"


def test_channel_entry_routes_back_to_own_entry() -> None:
    assert channel_entry(Channel.A_FUZZING) == "gen_harness"
    assert channel_entry(Channel.B_DIFFERENTIAL) == "build_both"


def test_status_machine() -> None:
    assert next_status(3, 5, passed=True) is PoCStatus.VERIFIED
    assert next_status(5, 5, passed=False) is PoCStatus.GIVE_UP
    assert next_status(1, 5, passed=False) is PoCStatus.UNVERIFIED


def test_give_up_is_never_verified() -> None:
    for attempt in range(1, 10):
        assert next_status(attempt, 5, passed=False) is not PoCStatus.VERIFIED


# ============================================================ 签名比对器


def test_parses_asan_signature_and_skips_runtime_frames() -> None:
    signature = parse_sanitizer_output(ASAN_AT_SINK)
    assert signature is not None
    assert signature.error_type == "heap-buffer-overflow"
    assert signature.func == "DecodeMessage", "取到了 asan 运行时帧"
    assert signature.line == 214


def test_parses_ubsan_signature() -> None:
    text = ("x.cpp:9:3: runtime error: signed integer overflow: 2147483647 + 1 "
            "cannot be represented in type 'int'\n"
            "    #0 0x1 in DecodeMessage /src/msg.cpp:9:3\n")
    signature = parse_sanitizer_output(text)
    assert signature is not None
    assert signature.error_type == "signed integer overflow"
    assert signature.func == "DecodeMessage"


def test_parse_returns_none_without_sanitizer_report() -> None:
    assert parse_sanitizer_output("") is None
    assert parse_sanitizer_output("plain output, exit 0\n") is None


def test_rejects_crash_at_wrong_location() -> None:
    """★★ 故意让 PoC 崩在无关位置，签名比对必须拒绝。

    "程序崩了"不等于"漏洞触发了"。崩在完全无关的地方说明没打中目标——
    这是 PoC-GYM 揭示的头号假成功模式。
    """
    actual = parse_sanitizer_output(ASAN_WRONG_LOCATION)
    matched, reason = compare_signature(
        actual=actual, expected=Signature(error_type="heap-buffer-overflow", func="DecodeMessage", line=214)
    )
    assert matched is False, "崩在无关位置却判通过 —— 这正是 71.5% 假成功的成因"
    assert "parse_header" in reason


def test_accepts_crash_at_sink() -> None:
    matched, reason = compare_signature(
        actual=parse_sanitizer_output(ASAN_AT_SINK),
        expected=Signature(error_type="heap-buffer-overflow", func="DecodeMessage", line=214),
    )
    assert matched is True, reason


def test_rejects_wrong_error_type_even_at_right_function() -> None:
    """位置对但错误类型不对 —— CWE 分类就是错的，同样拒绝。"""
    matched, _ = compare_signature(
        actual=Signature(error_type="heap-use-after-free", func="DecodeMessage", line=214),
        expected=Signature(error_type="heap-buffer-overflow", func="DecodeMessage", line=214),
    )
    assert matched is False


def test_line_tolerance_absorbs_inlining_shift() -> None:
    """内联与宏展开会让行号偏移，容差内仍判匹配。"""
    near, _ = compare_signature(
        actual=Signature(error_type="heap-buffer-overflow", func="DecodeMessage", line=218),
        expected=Signature(error_type="heap-buffer-overflow", func="DecodeMessage", line=214),
        line_tolerance=5,
    )
    far, _ = compare_signature(
        actual=Signature(error_type="heap-buffer-overflow", func="DecodeMessage", line=240),
        expected=Signature(error_type="heap-buffer-overflow", func="DecodeMessage", line=214),
        line_tolerance=5,
    )
    assert near is True
    assert far is False


def test_mangled_symbol_still_matches_by_substring() -> None:
    matched, _ = compare_signature(
        actual=Signature(error_type="SEGV", func="_ZN4ohos13DecodeMessageEPKc", line=214),
        expected=Signature(error_type="SEGV", func="DecodeMessage", line=214),
    )
    assert matched is True


def test_expected_signature_derives_from_cwe() -> None:
    assert expected_signature("CWE-416", "Free", 1).error_type == "heap-use-after-free"
    assert expected_signature("CWE-787", "Write", 1).error_type == "heap-buffer-overflow"


# ============================================================ M2-2：空 func 的降级


def test_empty_expected_func_degrades_to_error_type_plus_line_tolerance() -> None:
    """★ G2 的空 ``func``：只比错误类型 + 行号容差，且**降级要写进 detail**。

    行号在容差内 → 判匹配（否则这类输入整类验不出来）；但 detail 必须点名
    "位置锚点不全"，不能让读者以为崩点被钉在了目标 sink 上。
    """
    matched, detail = compare_signature(
        actual=Signature(error_type="heap-buffer-overflow", func="wherever", line=5760),
        expected=Signature(error_type="heap-buffer-overflow", func="", line=5761),
    )
    assert matched is True
    assert "位置锚点不全" in detail


def test_empty_expected_func_still_rejects_a_far_line() -> None:
    """降级的是**位置**判据，不是判据本身：行号偏出容差一样拒绝。"""
    matched, _ = compare_signature(
        actual=Signature(error_type="heap-buffer-overflow", func="wherever", line=100),
        expected=Signature(error_type="heap-buffer-overflow", func="", line=5761),
    )
    assert matched is False


def test_empty_expected_func_without_line_evidence_is_not_silently_passed() -> None:
    """★ 两侧都没有位置证据时**不许放行**：空串不是"跳过检查"的借口。

    这是"空 func 降级"里最容易写反的一条——把它写成
    ``if not expected.func: return True`` 就等于对所有解析不出位置的
    sanitizer 输出无条件通过，正是 71.5% 假成功的入口。
    """
    matched, _ = compare_signature(
        actual=Signature(error_type="heap-buffer-overflow", func="", line=None),
        expected=Signature(error_type="heap-buffer-overflow", func="", line=None),
    )
    assert matched is False


def test_empty_sink_func_records_the_input_gate_degradation(ctx) -> None:
    """★ 锚点不全是**结构性缺口**，必须在降级总账里看得见（且只记一条）。

    G2 的输入（``tier=breadth`` 建库没有函数级信息）会让 ``sink.func`` 为空。
    M1 的输入闸门据此**直接 give_up**（而不是放宽判据继续跑：没有函数名时
    定向探针插不进去，放宽判据救不回瞄准）。报告不点名这一点，
    "只证明了错误类型对"就会被读成"证明了崩在目标 sink 上"。
    """
    finding = _finding("CWE-476", file="edit.c", line=5761, func="")
    result, _ = verify_finding(ctx, finding, Services())

    gates = [
        d for d in ctx.degradations.items
        if d.fallback == FALLBACK_POC_INPUT_INSUFFICIENT
    ]
    assert len(gates) == 1, "锚点缺口是 finding 自带的，不该随尝试次数重复记"
    assert "edit.c:5761" in gates[0].error
    assert result.status is PoCStatus.GIVE_UP, "闸门必须在循环之前拦住，不烧预算"


def test_sink_with_func_does_not_trip_the_input_gate(ctx) -> None:
    """反向锁：有函数名时闸门不许开，否则它会误杀一整类可验证的 finding。"""
    finding = _finding("CWE-476", func="DecodeMessage")
    verify_finding(ctx, finding, Services())

    assert FALLBACK_POC_INPUT_INSUFFICIENT not in [
        d.fallback for d in ctx.degradations.items
    ]


# ============================================================ 沙箱


def test_container_argv_enforces_isolation() -> None:
    argv = container_argv("podman", "img", "/work/poc", ["-runs=1"], workdir="/tmp")
    assert "--network=none" in argv
    assert "--read-only" in argv
    assert any(a.startswith("--pids-limit=") for a in argv)
    assert "/work/poc" in argv


def test_sandbox_refuses_host_execution_by_default() -> None:
    """★ PoC 是攻击代码，没放行就绝不在宿主机执行。"""
    context = _ctx(Config(), local=False)
    assert context.cfg.l4.allow_local_execution is False
    with pytest.raises(SandboxError, match="拒绝在宿主机"):
        run_in_sandbox(context, "", "/bin/true")


def test_sandbox_uses_container_when_runtime_present(ctx, monkeypatch) -> None:
    monkeypatch.setattr(sandbox_mod, "find_runtime", lambda: "podman")
    executor = FakeExecutor({})
    run_in_sandbox(ctx, "img", "/work/poc", executor=executor)
    assert executor.calls[0][0] == "podman"
    assert "--network=none" in executor.calls[0]


def test_sandbox_local_execution_is_an_explicit_degradation(ctx) -> None:
    ctx.cfg.l4.allow_local_execution = True
    run_in_sandbox(ctx, "", "/bin/true", executor=FakeExecutor({}))
    assert [d.fallback for d in ctx.degradations.items] == ["sandbox_local_exec"]


def test_sandbox_blocks_network_and_fs() -> None:
    """★ 隔离失效是安全事故，不是 bug —— 自检必须能判出来。"""
    leaky = FakeExecutor({"sh": SandboxResult(stdout="NET_OK\nFS_OK\nPROBE_DONE\n")})
    clean = FakeExecutor({"sh": SandboxResult(stdout="PROBE_DONE\n")})

    with pytest.raises(SandboxError, match="隔离失效"):
        assert_isolated(_ctx(Config()), "img", executor=leaky)
    assert_isolated(_ctx(Config()), "img", executor=clean)


def test_sandbox_reports_probe_that_never_ran() -> None:
    with pytest.raises(SandboxError, match="自检未执行"):
        assert_isolated(_ctx(Config()), "img", executor=FakeExecutor({"sh": SandboxResult()}))


# ============================================================ SINK_HIT 插桩


def test_locate_entry_finds_function_body(tmp_path) -> None:
    src = tmp_path / "msg.cpp"
    src.write_text(
        "int Helper();\n"
        "int DecodeMessage(const char *data)\n"
        "{\n"
        "    int n = 0;\n"
        "    memcpy(buf, data, n);\n"
        "    return n;\n"
        "}\n",
        encoding="utf-8",
    )
    lines = src.read_text(encoding="utf-8").splitlines()
    # { 在第 3 行 → 探针插在第 4 行（函数体首行之后）
    assert locate_entry(lines, "DecodeMessage", 5) == 4


def test_locate_entry_ignores_declarations_and_calls(tmp_path) -> None:
    """只有调用没有定义 → 返回 None，而不是把探针插到调用点上。"""
    src = tmp_path / "msg.cpp"
    src.write_text("void f() {\n  DecodeMessage(x);\n}\n", encoding="utf-8")
    lines = src.read_text(encoding="utf-8").splitlines()
    assert locate_entry(lines, "DecodeMessage", 2) is None


def test_locate_entry_ignores_forward_declaration(tmp_path) -> None:
    src = tmp_path / "msg.cpp"
    src.write_text("int DecodeMessage(const char *d);\nint other;\n", encoding="utf-8")
    lines = src.read_text(encoding="utf-8").splitlines()
    assert locate_entry(lines, "DecodeMessage", 2) is None


def test_locate_entry_returns_none_when_symbol_absent() -> None:
    assert locate_entry(["int other() {", "}"], "DecodeMessage", 1) is None


def test_verify_probe_present_reads_binary_bytes(tmp_path) -> None:
    """只看探针的字符串字面量 —— 符号名在 -O1 下常常已经不在，不能拿它当判据。"""
    binary = tmp_path / "poc"
    binary.write_bytes(b"\x7fELF junk [SINK_HIT] more junk")
    assert verify_probe_present(str(binary)) is True
    binary.write_bytes(b"\x7fELF junk without the marker DecodeMessage")
    assert verify_probe_present(str(binary)) is False


def test_verify_probe_present_raises_on_missing_binary(tmp_path) -> None:
    with pytest.raises(ProbeLost):
        verify_probe_present(str(tmp_path / "nope"))


def test_forbid_sink_mock_rejects_definition() -> None:
    """★ 防 PoC-GYM 式假成功的最后一道闸。"""
    with pytest.raises(MockedSink):
        forbid_sink_mock("int DecodeMessage(const char *d) { return 0; }", "DecodeMessage")
    with pytest.raises(MockedSink):
        forbid_sink_mock("#define DecodeMessage(x) 0\n", "DecodeMessage")


def test_forbid_sink_mock_allows_calls() -> None:
    forbid_sink_mock("int main() { return DecodeMessage(data); }\n", "DecodeMessage")
    forbid_sink_mock("if (DecodeMessage(data)) { run(); }\n", "DecodeMessage")


# ============================================================ 模板桩替换后 SINK_HIT 不亮


def test_mock_sink_does_not_trigger_sink_hit(ctx) -> None:
    """★★ harness 里用假函数替换 sink → SINK_HIT 必须不亮。

    PoC-GYM 的失败模式之一是"mock 掉被调用库而不真正调用"，
    防御方式是探针必须插在真实编译出的 sink 实现里，且禁止生成物提供替代实现。
    """
    with pytest.raises(MockedSink):
        generate_poc(ctx, _finding("CWE-862"), _bundle(), _llm(MOCKED_POC))

    # 换一个真的调用了 sink 的版本 → 生成通过，但沙箱里没有 SINK_HIT 输出
    clean = generate_poc(ctx, _finding("CWE-862"), _bundle(), _llm(CLEAN_POC))
    assert "DecodeMessage" in clean.files["poc.cpp"]

    executor = FakeExecutor({"poc": SandboxResult(stdout="操作成功\n[IMPACT_PROOF]")})
    pair = _pair()
    diff = check_differential(ctx, pair, executor=executor)
    assert diff.sink_hit is False, "mock 掉了 sink 却亮了探针 —— 假命中"


def test_extract_sink_hits() -> None:
    result = SandboxResult(stdout=f"hello\n{SINK_HIT}\n", stderr=f"{SINK_HIT}\n")
    assert extract_sink_hits(result) == ["/src/msg.cpp:214"]
    assert extract_sink_hits(SandboxResult(stdout="nothing")) == []


def test_probe_lost_is_not_silently_treated_as_miss(ctx, tmp_path) -> None:
    """★ 探针丢失与"未命中"必须区分 —— 混淆会埋没真实 PoC。"""
    binary = tmp_path / "poc"
    binary.write_bytes(b"\x7fELF built without the probe")
    pair = _pair(vuln=str(binary), fixed=str(binary), sink_symbol="DecodeMessage")
    executor = FakeExecutor({"poc": SandboxResult(stdout="no marker anywhere")})

    with pytest.raises(ProbeLost, match="探针不在二进制里"):
        check_differential(ctx, pair, executor=executor)


def test_unreadable_binary_is_a_recorded_degradation(ctx) -> None:
    """产物不在本机时查不了探针 —— 不能判"丢"，也不能静默当"未命中"。"""
    pair = _pair(sink_symbol="DecodeMessage")   # /out/abc^/poc 在本机不存在
    executor = FakeExecutor({"poc": SandboxResult(stdout="no marker anywhere")})

    diff = check_differential(ctx, pair, executor=executor)

    assert diff.sink_hit is False
    assert "probe_unverifiable" in [d.fallback for d in ctx.degradations.items]


def test_sink_hit_from_another_file_does_not_count(ctx) -> None:
    """探针插错位置、或触发的是同一目录里的别的函数 —— 不能算打中目标。"""
    pair = _pair(sink_file="src/msg.cpp")
    executor = FakeExecutor({"poc": SandboxResult(
        stdout="[SINK_HIT] /src/other.cpp:9\naccess granted", exit_code=0)})

    diff = check_differential(ctx, pair, executor=executor)

    assert diff.sink_hit is False, "亮在别的文件上却算命中"
    assert diff.differs is False, "两个版本行为相同"


# ============================================================ 差分


def test_differential_requires_behavior_change(ctx) -> None:
    """语义类漏洞没有 sanitizer 信号，唯一的 oracle 是"补丁前后行为不同"。"""
    pair = _pair()
    same = FakeExecutor({"poc": SandboxResult(stdout="ok", exit_code=0)})
    assert check_differential(ctx, pair, executor=same).differs is False

    executor = FakeExecutor({
        "/vuln/": SandboxResult(stdout="access granted", exit_code=0),
        "/fixed/": SandboxResult(stdout="permission denied", exit_code=1),
    })
    diff = check_differential(ctx, _pair(vuln="/vuln/poc", fixed="/fixed/poc"), executor=executor)
    assert diff.differs is True
    assert diff.behavior_vulnerable == "access granted"
    assert diff.behavior_fixed == "permission denied"


def test_differential_ignores_volatile_output() -> None:
    """地址与长数字每次都变，抹平后不应被判成"行为不同"。"""
    a = behavior_key(SandboxResult(stdout="obj at 0x7ffd1234 pid 999999", exit_code=0))
    b = behavior_key(SandboxResult(stdout="obj at 0x7ffd9999 pid 111111", exit_code=0))
    assert a == b


def test_differential_returncode_counts_as_behavior() -> None:
    """语义漏洞的"被拒绝"经常只体现在返回码上。"""
    a = behavior_key(SandboxResult(stdout="denied", exit_code=1))
    b = behavior_key(SandboxResult(stdout="denied", exit_code=0))
    assert a != b


def test_differential_env_identical(ctx) -> None:
    """★ 两次构建必须同镜像 / 同参数 / 同输入。

    否则行为差异可能来自环境而非代码 → 假验证通过。
    """
    svc = FakeBuild()
    pair = build_variants(ctx, svc, "communication_dsoftbus", "abc^", "abc", "arm64")
    assert pair.identical_env is True
    assert pair.image_digest == "sha256:img1"
    assert len(svc.requests) == 2
    assert [r.commit for r in svc.requests] == ["abc^", "abc"]


def test_differential_rejects_inconsistent_environments(ctx) -> None:
    class DriftingBuild(FakeBuild):
        def build(self, req):
            self.digest = "sha256:img1" if req.commit.endswith("^") else "sha256:img2"
            return super().build(req)

    with pytest.raises(Exception, match="环境不一致"):
        build_variants(ctx, DriftingBuild(), "r", "abc^", "abc", "arm64")


def test_differential_names_the_missing_carrier_instead_of_blaming_the_build(ctx) -> None:
    """★ ``status=ok`` 且没有二进制 —— 必须说清是**哪一种**没有。

    这是采纳交付导入件时的常态：L1 本地编不动，采纳了别人编好的编译数据库，
    于是 ``status="ok"`` 而 ``binary=None``。原先这里统一报
    "构建失败：status=ok"——自相矛盾，读者会去找一个并不存在的构建失败，
    而真原因（交付件里没有链接步骤）一个字都没说。两者的处置完全不同：
    一个是查工具链，另一个是这条通道本轮**结构上不可能成立**。
    """

    class Adopted(FakeBuild):
        def build(self, req):
            self.requests.append(req)
            return BuildResult(
                status="ok",
                binary=None,
                image_digest=self.digest,
                built_commit=req.commit,
                flags=["compdb=imported", "compdb_commit=HEAD", "build_command=replay"],
            )

    with pytest.raises(Exception) as caught:
        build_variants(ctx, Adopted(), "communication_dsoftbus", "abc^", "abc", "arm64")

    message = str(caught.value)
    assert "没有本机构建产物" in message
    assert "构建失败" not in message, "报告成功却说是构建失败，读者会查错方向"
    assert "compdb=imported" in message, "要指认是哪条路来的，报告才可复核"
    assert "链接" in message, "说清为什么重放也产不出二进制"


def test_differential_rejects_missing_digest(ctx) -> None:
    class NoDigest(FakeBuild):
        def build(self, req):
            self.requests.append(req)
            return BuildResult(status="ok", binary="/out/poc", image_digest=None)

    with pytest.raises(Exception, match="无法证明两次构建环境一致"):
        build_variants(ctx, NoDigest(), "r", "abc^", "abc", "arm64")


def test_differential_rejects_two_builds_of_the_same_code(ctx) -> None:
    """★ 环境一致不等于"两次构建的代码不同"——这一半原先没人查。

    两次构建都指向同一个工作树时，镜像一致、参数一致、产物齐全，
    唯一的问题是它们建的是<b>同一份代码</b>。于是"行为有差异"只能来自
    非确定性，而判据会判通过、报告会写"差异已验证"。

    这是 L1 拿 HEAD 的产物冒充 fix^ 时会走到的分支：本层守住它，
    那类错误就只剩一个显式失败，而不是一条看起来很成功的假验证。
    """
    class SameCode(FakeBuild):
        def build(self, req):
            self.requests.append(req)
            return BuildResult(
                status="ok",
                binary=f"/out/{req.commit}/poc",
                image_digest=self.digest,
                built_commit="c" * 40,  # 两次都是同一个提交
            )

    with pytest.raises(Exception, match="构建的是同一份代码"):
        build_variants(ctx, SameCode(), "r", "abc^", "abc", "arm64")


def test_differential_rejects_missing_code_anchor(ctx) -> None:
    """没有提交锚点时必须拒绝，而不是把它读成"环境没问题"。

    话术要和 digest 那条分开：前者要去看构建服务有没有回填，
    后者要去看那两个快照目录是不是指到了同一个地方。
    """
    class NoCommit(FakeBuild):
        def build(self, req):
            self.requests.append(req)
            return BuildResult(
                status="ok", binary="/out/poc", image_digest=self.digest
            )

    with pytest.raises(Exception, match="没有返回 built_commit"):
        build_variants(ctx, NoCommit(), "r", "abc^", "abc", "arm64")


def test_differential_passes_both_roots_and_the_image_to_the_build(ctx) -> None:
    """两次构建必须各自去建自己的快照目录，而不是都去建工作树。

    不传目录时 L1 只会建 ``repos/<repo>``，而它不可能同时停在 fix^ 与 fix 上，
    于是它当场判失败（commit_mismatch）。这里确认本层确实把两个目录
    和镜像都传下去了——否则通道 B 缺的那一环就还在编排层里。
    """
    svc = FakeBuild()
    build_variants(
        ctx,
        svc,
        "communication_dsoftbus",
        "abc^",
        "abc",
        "arm64",
        image="ohos-poc:latest",
        source_root_vuln="/snap/vuln",
        source_root_fixed="/snap/fixed",
    )
    roots = [(r.commit, r.source_root, r.image) for r in svc.requests]
    assert roots == [
        ("abc^", "/snap/vuln", "ohos-poc:latest"),
        ("abc", "/snap/fixed", "ohos-poc:latest"),
    ]


def test_differential_refuses_when_env_not_identical(ctx) -> None:
    ctx.cfg.l4.allow_local_execution = True
    pair = _pair().model_copy(update={"identical_env": False})
    diff = check_differential(ctx, pair, executor=FakeExecutor({}))
    assert diff.differs is False
    assert "环境不一致" in diff.detail


# ============================================================ 稳定性


def test_stability_requires_consistent_signatures(ctx) -> None:
    stable, runs, _ = verify_stability(ctx, lambda: ASAN_AT_SINK, 3)
    assert stable is True
    assert runs == 3


def test_stability_counts_the_judging_run_too(ctx) -> None:
    """★ 判据那次必须一并比对。

    只比对复跑的话，"第一次能得手、后面都不行"这种典型 flaky 会被判成稳定。
    """
    stable, runs, signatures = verify_stability(
        ctx, lambda: ASAN_WRONG_LOCATION, 2, first=ASAN_AT_SINK
    )
    assert stable is False
    assert runs == 1
    assert len(signatures) == 3


def test_stability_flags_varying_signatures(ctx) -> None:
    """不稳定 → 标 flaky，不冒充 verified。"""
    outputs = iter([ASAN_AT_SINK, ASAN_WRONG_LOCATION, ASAN_AT_SINK])
    stable, runs, signatures = verify_stability(ctx, lambda: next(outputs), 3)
    assert stable is False
    assert len(set(signatures)) == 2


def test_stability_rejects_empty_signal(ctx) -> None:
    """跑得出来但没有任何信号（如差分不成立）不算稳定。"""
    stable, runs, _ = verify_stability(ctx, lambda: "", 3)
    assert stable is False
    assert runs == 0


def test_stability_treats_failed_differential_as_no_signal(ctx) -> None:
    failed = DifferentialResult(
        differs=False, sink_hit=False, behavior_vulnerable="same", behavior_fixed="same"
    )
    stable, _, _ = verify_stability(ctx, lambda: failed, 3)
    assert stable is False


# ============================================================ 影响证明


def test_impact_requires_the_marker() -> None:
    """★ 赛题排除纯 DoS：没有影响证明的 PoC 不通过。"""
    assert check_impact(None, "程序崩溃了", "privilege_escalation").is_meaningful is False


def test_impact_parses_marker() -> None:
    evidence = check_impact(None, f"运行输出\nIMPACT_PROOF: {IMPACT_JSON}\n", "privilege_escalation")
    assert evidence.is_meaningful is True
    assert evidence.after == "uid=0"


def test_impact_requires_delta_for_privilege_escalation() -> None:
    flat = json.dumps({"kind": "privilege_escalation", "observable": "成功了",
                       "before": "uid=0", "after": "uid=0"})
    evidence = check_impact(None, f"IMPACT_PROOF: {flat}", "privilege_escalation")
    assert evidence.is_meaningful is False


def test_impact_ignores_malformed_marker() -> None:
    assert check_impact(None, "IMPACT_PROOF: {not json", "info_leak").is_meaningful is False


def test_channel_a_impact_comes_from_sanitizer_report() -> None:
    evidence = impact_from_signature(
        Signature(error_type="heap-buffer-overflow", func="DecodeMessage", line=214),
        "CWE-787", ASAN_AT_SINK,
    )
    assert evidence.is_meaningful is True
    assert "SUMMARY" in evidence.observable or "ERROR" in evidence.observable


# ============================================================ 修复回灌


def test_feedback_for_compile_failure() -> None:
    text = build_feedback(AttemptRecord(
        attempt=1, compiled=False, compiled_errors="error: 'x' was not declared in this scope"
    ))
    assert "编译失败" in text
    assert "was not declared" in text


def test_feedback_for_signature_mismatch() -> None:
    text = build_feedback(AttemptRecord(
        attempt=2, compiled=True,
        expected_signature="heap-buffer-overflow in DecodeMessage:214",
        actual_signature="heap-buffer-overflow in parse_header:7",
    ))
    assert "签名不匹配" in text
    assert "DecodeMessage" in text and "parse_header" in text


def test_feedback_clips_huge_compile_errors() -> None:
    text = build_feedback(AttemptRecord(attempt=1, compiled=False, compiled_errors="E" * 20000))
    assert len(text) < 6000
    assert "已截断" in text


# ============================================================ 闭环


def test_channel_b_loop_verifies_and_emits_poc(ctx, tmp_path) -> None:
    """通道 B 全闭环：生成 → 双构建 → 差分 + SINK_HIT → 稳定性 → verified。"""
    _write_repo(tmp_path)
    finding = _finding("CWE-862")
    build = FakeBuild()
    deps = Services(
        llm=_llm(_poc_source(f'n = DecodeMessage(d); fprintf(stdout, "{IMPACT_JSON}");')),
        build=build,
        commits={finding.finding_id: ("abc^", "abc")},
        source_roots={finding.finding_id: ("/snap/vulnerable", "/snap/fixed")},
        repo_roots={"communication_dsoftbus": str(tmp_path)},
        executor=FakeExecutor({
            "/out/abc^/poc": SandboxResult(stdout=f"access granted\n{SINK_HIT}\nIMPACT_PROOF: {IMPACT_JSON}\n", exit_code=0),
            "/out/abc/poc": SandboxResult(stdout="permission denied", exit_code=1),
        }),
    )

    result, trace = verify_finding(ctx, finding, deps)

    assert result.status is PoCStatus.VERIFIED
    assert result.differential is not None and result.differential.differs is True
    assert result.differential.sink_hit is True
    assert result.stable_runs == ctx.cfg.l4.poc_stable_runs + 1, "含判据那次"
    assert result.impact_proof and "uid=0" in result.impact_proof
    assert trace.channel == "B_differential"
    assert len(trace.attempts) == 1
    assert [(item.commit, item.source_root) for item in build.requests[:2]] == [
        ("abc^", "/snap/vulnerable"),
        ("abc", "/snap/fixed"),
    ]

    poc_dir = ctx.workspace.run_dir / str(result.poc_dir)
    assert (poc_dir / "status.json").is_file()
    assert (poc_dir / "build.sh").is_file()
    assert (poc_dir / "impact_proof.txt").is_file()
    assert (poc_dir / "README.md").is_file()
    assert json.loads((poc_dir / "status.json").read_text())["status"] == "verified"


def test_channel_b_without_impact_proof_is_not_verified(ctx, tmp_path) -> None:
    """★ 纯崩溃/纯触发不计分 —— 缺少影响证明必须回到修复循环。"""
    _write_repo(tmp_path)
    finding = _finding("CWE-862")
    deps = Services(
        llm=_llm(_poc_source(f'n = DecodeMessage(d);\n{SINK_HIT}')),
        build=FakeBuild(),
        commits={finding.finding_id: ("abc^", "abc")},
        repo_roots={"communication_dsoftbus": str(tmp_path)},
        executor=FakeExecutor({
            "/out/abc^/poc": SandboxResult(stdout=f"granted\n{SINK_HIT}", exit_code=0),
            "/out/abc/poc": SandboxResult(stdout="denied", exit_code=1),
        }),
    )

    result, trace = verify_finding(ctx, finding, deps)

    assert result.status is PoCStatus.GIVE_UP
    assert result.status is not PoCStatus.VERIFIED
    assert len(trace.attempts) == ctx.cfg.l4.max_poc_attempts


def test_loop_gives_up_explicitly_after_max_attempts(ctx, tmp_path) -> None:
    """★ 超次数必须显式放弃，绝不静默降级为"已验证"。"""
    _write_repo(tmp_path)
    finding = _finding("CWE-862")

    class UnhelpfulLLM(FakeLLM):
        calls = 0

        def complete_structured(self, *a, **kw):
            UnhelpfulLLM.calls += 1
            return super().complete_structured(*a, **kw)

    deps = Services(
        llm=UnhelpfulLLM(_payload(_poc_source("n = DecodeMessage(d);"))),
        build=FakeBuild(),
        commits={finding.finding_id: ("abc^", "abc")},
        repo_roots={"communication_dsoftbus": str(tmp_path)},
        # 两个版本行为完全相同 → 差分永远不成立
        executor=FakeExecutor({"poc": SandboxResult(stdout=f"same output\n{SINK_HIT}")}),
    )

    result, trace = verify_finding(ctx, finding, deps)

    assert result.status is PoCStatus.GIVE_UP
    assert result.attempts == 5
    assert len(trace.attempts) == 5
    assert UnhelpfulLLM.calls == 5, "每次重试都应带上反馈重新生成"


def test_loop_gives_up_when_build_service_missing(ctx, tmp_path) -> None:
    """L1 未就绪时给 give_up，而不是崩溃或假成功。"""
    _write_repo(tmp_path)
    finding = _finding("CWE-862")
    deps = Services(
        llm=_llm(_poc_source("n = DecodeMessage(d);")),
        commits={finding.finding_id: ("abc^", "abc")},
        repo_roots={"communication_dsoftbus": str(tmp_path)},
    )

    result, _ = verify_finding(ctx, finding, deps)

    assert result.status is PoCStatus.GIVE_UP
    assert result.attempts == 1
    # CWE-862 属提权类（形态 3），形态降级与放弃原因各自留痕，谁也不吞谁。
    assert [d.fallback for d in ctx.degradations.items] == [
        FALLBACK_POC_SHAPE,
        FALLBACK_GIVE_UP,
    ]


def test_single_version_poc_is_saved_as_unverified_candidate(ctx) -> None:
    """没有 fix^/fix 时可留触发源码，但不能声称已经验证。"""
    finding = _finding("CWE-862")
    deps = Services(llm=_llm(_poc_source("x")), build=FakeBuild(), repo_roots={})
    result, trace = verify_finding(ctx, finding, deps)
    assert result.status is PoCStatus.UNVERIFIED
    assert result.poc_dir and result.stable_runs == 0
    root = ctx.workspace.run_dir / result.poc_dir
    assert (root / "build.sh").is_file()
    assert "尚未构建" in (root / "README.md").read_text(encoding="utf-8")
    assert trace.attempts[0].compiled is False
    assert any(d.fallback == "single_version_poc_unverified" for d in ctx.degradations.items)


def test_channel_a_loop_verifies_on_matching_signature(ctx, monkeypatch) -> None:
    """通道 A：crash input 固化后签名一致 → verified。"""
    finding = _finding("CWE-787", finding_id="f2")
    fuzz_dir = ctx.workspace.run_dir / "poc" / finding.finding_id / "fuzz"
    fuzz_dir.mkdir(parents=True)
    (fuzz_dir / "crash-abc").write_text("AAAA", encoding="utf-8")

    monkeypatch.setattr(
        "ohos_audit.l4_poc.main.generate_harness",
        lambda *_a, **_kw: HarnessSpec(
            finding_id=finding.finding_id, source="// harness", compiles=True,
            binary="/out/harness", origin="generated",
        ),
    )
    deps = Services(
        executor=FakeExecutor({"/out/harness": SandboxResult(stderr=ASAN_AT_SINK)}),
    )

    result, trace = verify_finding(ctx, finding, deps)

    assert result.status is PoCStatus.CRASH_OBSERVED
    assert result.channel is Channel.A_FUZZING
    assert result.actual_signature is not None
    assert result.actual_signature.func == "DecodeMessage"
    assert result.impact_proof, "通道 A 的影响证据来自 sanitizer 报告"


def test_channel_a_rejects_crash_at_wrong_location(ctx, monkeypatch) -> None:
    """★★ 通道 A 最值钱的一条：崩了但没崩在该崩的地方 → 不算数。"""
    finding = _finding("CWE-787", finding_id="f3")
    fuzz_dir = ctx.workspace.run_dir / "poc" / finding.finding_id / "fuzz"
    fuzz_dir.mkdir(parents=True)
    (fuzz_dir / "crash-abc").write_text("AAAA", encoding="utf-8")

    monkeypatch.setattr(
        "ohos_audit.l4_poc.main.generate_harness",
        lambda *_a, **_kw: HarnessSpec(
            finding_id=finding.finding_id, source="// harness", compiles=True,
            binary="/out/harness",
        ),
    )
    deps = Services(
        executor=FakeExecutor({"/out/harness": SandboxResult(stderr=ASAN_WRONG_LOCATION)}),
    )

    result, _ = verify_finding(ctx, finding, deps)

    assert result.status is not PoCStatus.VERIFIED
    assert result.status is PoCStatus.GIVE_UP


def test_channel_a_harness_compile_error_goes_back_to_the_model(ctx, monkeypatch) -> None:
    """编译错误要回灌给模型重生成，而不是当场放弃；重试耗尽才是 give_up。"""
    finding = _finding("CWE-787", finding_id="f4")
    monkeypatch.setattr(
        "ohos_audit.l4_poc.main.generate_harness",
        lambda *_a, **_kw: HarnessSpec(
            finding_id=finding.finding_id, source="// bad", compiles=False,
            compile_error="error: expected ';' before '}' token",
        ),
    )
    result, trace = verify_finding(ctx, finding, Services())

    assert result.status is PoCStatus.GIVE_UP
    assert result.attempts == ctx.cfg.l4.max_poc_attempts
    assert "expected ';'" in trace.attempts[0].compiled_errors
    assert build_feedback(trace.attempts[0]).startswith("第 1 次尝试未通过")


# ============================================================ 通道 A：差分是一级判据
#
# 实测背景（CVE-2023-43756，communication_dsoftbus）：fuzzer 命中的崩溃在
# client_trans_proxy_file_manager.c:742，而 finding 报的 sink 是 765。
# 同一根因（dataLen 与 frameLength 不对账）有多个可达越界点，偏差 23 > ±5 容差，
# 机械判 unverified —— 而差分证明修复提交正好关掉这个崩溃。
#
# ±5 容差是为**内联与宏展开的行号漂移**设计的，表达不了"同根因、不同点"。
# 但差分证明的是"修复关掉了这个崩溃"，**不是**"崩溃点就是 finding 描述的 sink"
# （L6 的 patch_targets_sink 恰恰要看归因）——所以行容差照旧计算并记录，
# 两半谁也不能覆盖谁。

_SINK_LINE = 765
_CRASH_LINE = 742  # 同根因的另一个可达点：|765 - 742| = 23 > 容差 5

#: 同一个函数、同一个错误类型，只是崩在另一个可达点上
ASAN_OTHER_REACHABLE_POINT = """==9==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000010
    #0 0x55f0 in __asan_memcpy /src/llvm/asan_interceptors.cpp:1:1
    #1 0x55f1 in DecodeMessage(char const*, unsigned long) /src/msg.cpp:742:9
SUMMARY: AddressSanitizer: heap-buffer-overflow /src/msg.cpp:742:9 in DecodeMessage
"""

#: 另一种同根因的形态：崩在**完全不同的函数**里（归因更可疑，但修复仍关掉了它）
ASAN_OTHER_FUNCTION = """==10==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000010
    #0 0x55f0 in __asan_memcpy /src/llvm/asan_interceptors.cpp:1:1
    #1 0x55f1 in ReadFrameLength(char const*, unsigned long) /src/msg.cpp:742:9
SUMMARY: AddressSanitizer: heap-buffer-overflow /src/msg.cpp:742:9 in ReadFrameLength
"""

CLEAN_RUN = SandboxResult(stdout="", exit_code=0)


def _fallbacks(ctx) -> list[str]:
    """本次运行记下的全部降级标记。

    只看集合成员，不看总数：假执行器与无容器环境本身就会产生
    ``sandbox_local_exec`` / ``directed_fuzz_unavailable`` 这类环境降级，
    断言总列表会把它们当成被测行为。
    """
    return [d.fallback for d in ctx.degradations.items]


class _FakeHarnessCompile:
    """假编译：只记录"被要求编什么"，不真起工具链、不真起容器。

    两侧"编的是不是同一份源码、指的是不是不同的快照"是判据的前提，
    所以这些参数必须落到可断言的地方。
    """

    def __init__(self, *, ok: bool = True) -> None:
        self.ok = ok
        self.calls: list[dict] = []

    def __call__(self, source, out_dir, name, **kw):  # noqa: ANN001, ANN003
        self.calls.append({"source": source, "out_dir": str(out_dir), "name": name, **kw})
        if not self.ok:
            return False, "", "fatal error: 'client_trans_proxy_file_manager.h' not found"
        return True, f"/out/{name}", ""


def _channel_a_with_differential(
    ctx,
    monkeypatch,
    *,
    crash_output: str = ASAN_OTHER_REACHABLE_POINT,
    fixed: SandboxResult = CLEAN_RUN,
    snapshots: tuple[str | None, str | None] | None = ("/snap/fix-parent", "/snap/fix"),
    compiles: bool = True,
):
    """把通道 A 跑到"有 crash、差分待判"的位置，返回 (finding, deps, 假编译)。

    sink 报在 765 行，crash 落在 742 —— 行容差必然不匹配，差分才有话事权。
    """
    finding = _finding("CWE-787", finding_id="mem742", line=_SINK_LINE)
    fuzz_dir = ctx.workspace.run_dir / "poc" / finding.finding_id / "fuzz"
    fuzz_dir.mkdir(parents=True, exist_ok=True)
    (fuzz_dir / "crash-abc").write_text("AAAA", encoding="utf-8")

    monkeypatch.setattr(
        "ohos_audit.l4_poc.main.generate_harness",
        lambda *_a, **_kw: HarnessSpec(
            finding_id=finding.finding_id, source="// harness", compiles=True,
            binary="/out/harness", origin="generated",
        ),
    )
    compiled = _FakeHarnessCompile(ok=compiles)
    monkeypatch.setattr(
        "ohos_audit.l4_poc.channel_a.differential.compile_harness", compiled
    )

    deps = Services(
        source_roots={finding.finding_id: snapshots} if snapshots else {},
        executor=FakeExecutor({
            "/out/harness": SandboxResult(stderr=crash_output, exit_code=1),
            "/out/diff_vuln": SandboxResult(stderr=crash_output, exit_code=1),
            "/out/diff_fixed": fixed,
        }),
    )
    return finding, deps, compiled


def test_channel_a_differential_passes_on_the_real_corpus_shape(ctx, monkeypatch) -> None:
    """★① 差分通过 → verified。这就是 CVE-2023-43756 那条形状。

    崩溃点（742）与 finding 报的 sink（765）差 23 行，行容差必然判不匹配；
    差分说"修复版不再崩"，这一条就该成立。
    """
    finding, deps, compiled = _channel_a_with_differential(ctx, monkeypatch)

    ctx.cfg.audit_mode = "strict"
    deps.product_entry_check = lambda _finding, _input: (True, "产品入口复现通过")
    result, _ = verify_finding(ctx, finding, deps)

    assert result.status is PoCStatus.VERIFIED
    assert result.product_entry_verified and "产品入口" in result.product_entry_detail
    assert result.harness_differential is not None
    assert result.harness_differential.verdict is DifferentialVerdict.PASSED
    assert result.harness_differential.vuln_crashed is True
    assert result.harness_differential.fixed_crashed is False
    assert result.harness_differential.vuln_snapshot == "/snap/fix-parent"
    assert result.harness_differential.fixed_snapshot == "/snap/fix"
    assert result.stable_runs == ctx.cfg.l4.poc_stable_runs + 1

    # 六级：同一份 harness 源码，分别编到两个不同的快照上
    assert [c["source"] for c in compiled.calls] == ["// harness", "// harness"]
    assert [c["include_dirs"] for c in compiled.calls] == [
        ("/snap/fix-parent",), ("/snap/fix",),
    ]


def test_channel_a_differential_fails_when_the_fixed_side_also_crashes(
    ctx, monkeypatch
) -> None:
    """★② 修复版也崩 → 判不通过：这个 PoC 命中的不是该修复关掉的缺陷。

    这一条走不了行容差的后门 —— 差分失败不是"退回更松的判据"，
    而是拿着一条更严的证据否掉这次尝试。
    """
    finding, deps, _ = _channel_a_with_differential(
        ctx, monkeypatch,
        fixed=SandboxResult(stderr=ASAN_OTHER_REACHABLE_POINT, exit_code=1),
    )

    result, trace = verify_finding(ctx, finding, deps)

    assert result.status is PoCStatus.CRASH_OBSERVED
    assert result.status is not PoCStatus.VERIFIED
    assert result.harness_differential.verdict is DifferentialVerdict.FAILED
    assert result.attempts == 1
    assert trace.attempts[0].differential_verdict == "failed"
    assert "差分=failed" in trace.attempts[0].behavior
    assert "修复版仍然触发" in result.harness_differential.detail


def test_channel_a_without_a_fix_snapshot_keeps_computing_the_line_check(
    ctx, monkeypatch
) -> None:
    """★③ 无 fix 快照（新发现漏洞）→ not_applicable，**且行容差仍在计算**。

    这一条同时守住两件事：不能静默把"没有差分"读成"差分通过"，
    也不能因为加了差分就把行容差从判据里删掉。
    """
    finding = _finding("CWE-787", finding_id="f5")  # sink 214 == crash 214
    fuzz_dir = ctx.workspace.run_dir / "poc" / finding.finding_id / "fuzz"
    fuzz_dir.mkdir(parents=True, exist_ok=True)
    (fuzz_dir / "crash-abc").write_text("AAAA", encoding="utf-8")
    monkeypatch.setattr(
        "ohos_audit.l4_poc.main.generate_harness",
        lambda *_a, **_kw: HarnessSpec(
            finding_id=finding.finding_id, source="// harness", compiles=True,
            binary="/out/harness",
        ),
    )
    compiled = _FakeHarnessCompile()
    monkeypatch.setattr(
        "ohos_audit.l4_poc.channel_a.differential.compile_harness", compiled
    )
    deps = Services(
        executor=FakeExecutor({"/out/harness": SandboxResult(stderr=ASAN_AT_SINK)}),
    )

    result, _ = verify_finding(ctx, finding, deps)

    assert result.harness_differential is not None
    assert result.harness_differential.verdict is DifferentialVerdict.NOT_APPLICABLE
    assert "无差分可比" in result.harness_differential.detail
    # 退回行容差，且**确实算了**：位置对得上 → 仍然成立
    assert result.signature_check is not None
    assert result.signature_check.matched is True
    assert result.status is PoCStatus.CRASH_OBSERVED
    # 没有快照不是能力下降（本来就没有 CVE），不该往降级表里灌噪声
    assert "harness_differential_unavailable" not in _fallbacks(ctx)
    assert compiled.calls == [], "没有快照就不该去编译两侧快照"


def test_differential_pass_does_not_stand_in_for_sink_attribution(
    ctx, monkeypatch
) -> None:
    """★④ 反向守卫：差分通过 ≠ 崩在 finding 报的那个 sink 上。

    差分的结论是"这个修复关掉了这个崩溃"，它对 sink 归因**没有**发言权
    （L6 的 patch_targets_sink 要看归因）。所以产物里必须同时留着两半，
    而且位置不一致要原样保留 —— 谁把差分当成归因正确，这条就红。
    """
    finding, deps, _ = _channel_a_with_differential(
        ctx, monkeypatch, crash_output=ASAN_OTHER_FUNCTION
    )

    result, _ = verify_finding(ctx, finding, deps)

    assert result.harness_differential.verdict is DifferentialVerdict.PASSED
    assert result.status is PoCStatus.CRASH_OBSERVED
    # 位置那一半没有被差分抹掉：函数名对不上，原样记着
    assert result.signature_check.matched is False
    assert "崩溃位置不符" in result.signature_check.detail
    assert result.expected_signature.func == "DecodeMessage"
    assert result.actual_signature.func == "ReadFrameLength"
    # 差分的措辞本身也不得冒充"崩在 sink 上"
    assert "该修复确实关掉了这个崩溃" in result.harness_differential.detail
    assert "sink" not in result.harness_differential.detail


def test_differential_that_cannot_be_built_is_a_named_degradation(
    ctx, monkeypatch
) -> None:
    """★⑤ 有快照却没编出来 → not_applicable + 具名降级 + 退回行容差。

    这一条才是"能力下降"（本可更强却没做到），必须进降级表 ——
    与"压根没有快照"区别对待，后者是本来就没有的东西。
    """
    finding, deps, _ = _channel_a_with_differential(ctx, monkeypatch, compiles=False)

    result, _ = verify_finding(ctx, finding, deps)

    assert result.status is PoCStatus.CRASH_OBSERVED, "标准档保留目标源码崩溃并标注差分缺口"
    hits = [
        d for d in ctx.degradations.items
        if d.fallback == "harness_differential_unavailable"
    ]
    assert len(hits) == 1, "首轮已有可复现崩溃，不再空转重试"
    assert "编译不过" in hits[0].error


def test_differential_replays_the_same_crash_input_on_both_sides(
    ctx, monkeypatch
) -> None:
    """★⑥ 重放的必须是**判据那一次用的同一个 crash input**，不另挑输入。"""
    finding, deps, _ = _channel_a_with_differential(ctx, monkeypatch)

    verify_finding(ctx, finding, deps)

    replayed = [
        [str(a) for a in call]
        for call in deps.executor.calls
        if "/out/diff_" in " ".join(str(a) for a in call)
    ]
    assert [c[0] for c in replayed] == ["/out/diff_vuln", "/out/diff_fixed"]
    inputs = {tuple(c[1:]) for c in replayed}
    assert len(inputs) == 1, f"两侧必须喂同一个输入，实际出现 {inputs}"
    assert next(iter(inputs))[0].endswith("crash-abc")
    # 判据那一次两侧各跑一遍。多出来意味着这条 finding 没在第一次判据上收敛
    # （每一次重试都会再跑一遍差分）—— 那本身就是该报出来的事。
    assert len(replayed) == 2, f"两侧各跑一次，实际 {len(replayed)} 次：{replayed}"


# ============================================================ run() 契约


def test_run_ignores_dropped_findings() -> None:
    findings = [_finding("CWE-862", finding_id="f1"), _finding("CWE-862", finding_id="f2")]
    verdicts = [
        TriageVerdict(finding_id="f1", decision=Decision.DROP, confidence=0.1, reasoning="x"),
        TriageVerdict(finding_id="f2", decision=Decision.KEEP, confidence=0.9, reasoning="y"),
    ]
    assert [f.finding_id for f in confirmed(findings, verdicts)] == ["f2"]


def test_run_without_verdicts_produces_nothing(ctx) -> None:
    """没有 L3 的确认就没有验证对象 —— 不猜。"""
    ctx.cfg.audit_mode = "strict"
    result = run(ctx, [_finding()], [])
    assert result.layer == "L4"
    assert result.artifacts == {}
    assert result.metrics.extra["in"] == 0.0


def test_run_emits_poc_results_artifact(ctx, tmp_path) -> None:
    _write_repo(tmp_path)
    finding = _finding("CWE-862")
    deps = Services(
        llm=_llm(_poc_source(f'n = DecodeMessage(d); {IMPACT_JSON}')),
        build=FakeBuild(),
        commits={finding.finding_id: ("abc^", "abc")},
        repo_roots={"communication_dsoftbus": str(tmp_path)},
        executor=FakeExecutor({
            "/out/abc^/poc": SandboxResult(stdout=f"granted\n{SINK_HIT}\nIMPACT_PROOF: {IMPACT_JSON}"),
            "/out/abc/poc": SandboxResult(stdout="denied", exit_code=1),
        }),
    )
    verdicts = [TriageVerdict(
        finding_id=finding.finding_id, decision=Decision.KEEP, confidence=0.9, reasoning="ok",
    )]

    result = run(ctx, [finding], verdicts, deps)

    assert "poc_results" in result.artifacts
    assert result.metrics.extra["verified"] == 1.0
    assert result.metrics.extra["A_fuzzing"] == 0.0
    assert result.metrics.extra["B_differential"] == 1.0


# ============================================================ §L1 判据 3 的样本
#
# develop_report §L1-B 说这条判据"无任何测试覆盖，也无法在本机测"。
# 判据<b>本身</b>（core.dual_version_rate）是纯算术，已在 l1 的测试里测过；
# 这里测的是另一半——**样本从哪来**。判定"这一对能不能用来差分"的
# 不是判据，是通道 B 的 build_variants；少记一条失败样本，就等于把
# 最难的一批样本从分母里悄悄拿掉，90% 那条线于是永远虚高。


def test_channel_b_records_a_successful_dual_version_sample(ctx, tmp_path) -> None:
    """建成一对 fix^/fix，就应该多一条 ``ok=True`` 的样本。"""
    _write_repo(tmp_path)
    finding = _finding("CWE-862")
    deps = Services(
        llm=_llm(_poc_source(f'n = DecodeMessage(d); fprintf(stdout, "{IMPACT_JSON}");')),
        build=FakeBuild(),
        commits={finding.finding_id: ("abc^", "abc")},
        repo_roots={"communication_dsoftbus": str(tmp_path)},
        executor=FakeExecutor({
            "/out/abc^/poc": SandboxResult(stdout=f"granted\n{SINK_HIT}\nIMPACT_PROOF: {IMPACT_JSON}\n"),
            "/out/abc/poc": SandboxResult(stdout="denied", exit_code=1),
        }),
    )

    result, _ = verify_finding(ctx, finding, deps)

    assert result.status is PoCStatus.VERIFIED
    assert [(s.label, s.ok) for s in deps.dual_version] == [(finding.finding_id, True)]
    assert dual_version_rate(deps.dual_version).rate == 1.0


def test_channel_b_does_not_verify_product_without_generated_carrier(ctx, tmp_path) -> None:
    """A product-only comparison cannot prove that generated PoC code ran."""
    _write_repo(tmp_path)
    finding = _finding("CWE-862")

    class SpyLLM(FakeLLM):
        calls = 0

        def complete_structured(self, *args, **kwargs):
            self.calls += 1
            return super().complete_structured(*args, **kwargs)

    llm = SpyLLM(_llm(_poc_source("n = DecodeMessage(d);")).payload)
    deps = Services(
        llm=llm, build=FakeBuild(),
        commits={finding.finding_id: ("abc^", "abc")},
        repo_roots={"communication_dsoftbus": str(tmp_path)},
    )
    result, trace = verify_finding(ctx, finding, deps)
    assert result.status is PoCStatus.GIVE_UP
    assert llm.calls == 0
    assert "PoC 沙箱镜像" in trace.attempts[0].unexpected_error


def test_channel_b_records_why_a_dual_version_build_failed(ctx, tmp_path) -> None:
    """★ 建不出来必须留下一条带原因的失败样本 —— 漏记它就等于篡改分母。

    让 build_service 两侧都失败。``build_variants`` 抛 ``BuildError``，
    ``verify_finding`` 的兜底把它转成 ``give_up`` 并记降级——循环到此为止，
    所以每个 finding 只留一条失败样本。判据读出来必须是 0%，而不是空集
    上的 1.0（那才是真正危险的：没有样本被读成"全建成了"）。
    """
    _write_repo(tmp_path)
    finding = _finding("CWE-862")
    class SpyLLM(FakeLLM):
        calls = 0

        def complete_structured(self, *args, **kwargs):
            self.calls += 1
            return super().complete_structured(*args, **kwargs)

    llm = SpyLLM(_llm(_poc_source("n = DecodeMessage(d);")).payload)
    deps = Services(
        llm=llm,
        build=FakeBuild(ok=False),
        commits={finding.finding_id: ("abc^", "abc")},
        repo_roots={"communication_dsoftbus": str(tmp_path)},
    )

    result, _ = verify_finding(ctx, finding, deps)

    assert result.status is PoCStatus.GIVE_UP
    assert llm.calls == 0, "双版本无法构建时不应消耗模型调用"
    assert len(deps.dual_version) == 1
    assert not deps.dual_version[0].ok
    assert deps.dual_version[0].reason, "失败样本必须带原因，不能只有计数"
    rate = dual_version_rate(deps.dual_version)
    assert (rate.attempted, rate.succeeded) == (1, 0)
    assert rate.rate == 0.0 and rate.meets_target is False
    assert any("构建失败" in f for f in rate.failures)


def test_run_emits_the_dual_version_samples_artifact(ctx, tmp_path) -> None:
    """★ 样本要落盘，L7 才有东西可拿去算 §L1 判据 3。"""
    _write_repo(tmp_path)
    finding = _finding("CWE-862")
    deps = Services(
        llm=_llm(_poc_source(f'n = DecodeMessage(d); fprintf(stdout, "{IMPACT_JSON}");')),
        build=FakeBuild(),
        commits={finding.finding_id: ("abc^", "abc")},
        repo_roots={"communication_dsoftbus": str(tmp_path)},
        executor=FakeExecutor({
            "/out/abc^/poc": SandboxResult(stdout=f"granted\n{SINK_HIT}\nIMPACT_PROOF: {IMPACT_JSON}\n"),
            "/out/abc/poc": SandboxResult(stdout="denied", exit_code=1),
        }),
    )
    verdicts = [TriageVerdict(
        finding_id=finding.finding_id, decision=Decision.KEEP, confidence=0.9, reasoning="ok",
    )]

    result = run(ctx, [finding], verdicts, deps)

    ref = result.artifacts["dual_version_samples"]
    samples = ctx.store.get_json(ref, DualVersionSamples).items
    assert [s.ok for s in samples] == [True]


def test_run_omits_the_samples_artifact_when_no_pair_was_built(ctx, tmp_path) -> None:
    """★ 空集不落盘：报告里"没有这个数"比"这个数是 100%"诚实。

    通道 A 的 finding 不走双版本构建，所以本次运行压根没有 §L1 判据 3 的
    样本。落一份空样本会让 L7 算出一个不含任何构建的 1.0，读起来像
    "构建全成了"。
    """
    _write_repo(tmp_path)
    finding = _finding("CWE-787", finding_id="mem1")  # 内存类 → 通道 A
    deps = Services(llm=_llm(_poc_source("x")), build=FakeBuild(), repo_roots={})
    verdicts = [TriageVerdict(
        finding_id=finding.finding_id, decision=Decision.KEEP, confidence=0.9, reasoning="ok",
    )]

    result = run(ctx, [finding], verdicts, deps)

    assert "dual_version_samples" not in result.artifacts


# ============================================================ 工具


def _ctx(cfg: Config, *, local: bool = True):
    """独立的 StepContext（给不想吃 autouse 夹具的用例，如默认隔离行为）。"""
    import tempfile
    from pathlib import Path

    from ohos_audit.core import RunContext, StepContext, Workspace

    cfg.l4.allow_local_execution = local
    root = Path(tempfile.mkdtemp())
    ws = Workspace.create(root, run_id="t")
    return StepContext.create(cfg, RunContext(repos=["r"]), ws)


def _bundle():
    from ohos_audit.core import ContextBundle

    return ContextBundle(
        finding_id="f1", source=Loc(file="src/msg.cpp", line=100),
        sink=Loc(file="src/msg.cpp", line=214), path_funcs=["int DecodeMessage(const char *d) {}"],
    )


def _payload(source: str) -> dict:
    return {
        "files": {"poc.cpp": source},
        "build_script": "#!/bin/sh\nclang++ -fsanitize=address poc.cpp -o poc\n",
        "impact_assertion": "打印调用前后的 uid",
    }


def _llm(source: str) -> FakeLLM:
    return FakeLLM(_payload(source))


def _poc_source(body: str) -> str:
    return f"#include <cstdio>\nint main() {{ {body} return 0; }}\n"


def _pair(
    vuln: str = "/out/abc^/poc",
    fixed: str = "/out/abc/poc",
    sink_symbol: str = "",
    sink_file: str = "",
):
    from ohos_audit.l4_poc.channel_b.variants import VariantPair

    return VariantPair(
        vulnerable_binary=vuln,
        fixed_binary=fixed,
        image_digest="sha256:img1",
        identical_env=True,
        instrumented=bool(sink_symbol),
        sink_symbol=sink_symbol,
        sink_file=sink_file,
    )


def _write_repo(root) -> None:
    """造一个最小仓库：sink 函数在 src/msg.cpp 里，供上下文与插桩定位。"""
    src = root / "src"
    src.mkdir(parents=True, exist_ok=True)
    (src / "msg.cpp").write_text(
        "int OnRemoteRequest(const char *data)\n"
        "{\n"
        "    return DecodeMessage(data);\n"
        "}\n"
        "\n"
        "int DecodeMessage(const char *data)\n"
        "{\n"
        "    int n = 0;\n"
        "    memcpy(buf, data, n);\n"
        "    return n;\n"
        "}\n",
        encoding="utf-8",
    )


# ============================================================ 内核态显式放弃


def test_kernel_findings_are_explicitly_out_of_scope(ctx) -> None:
    """★ 内核态 PoC 显式放弃：报告里写明原因，而不是交一个跑不通的 PoC。

    这条同时验证"放弃"被记成降级而不是静默跳过 —— 覆盖率自检章节要用它。
    """
    finding = _finding("CWE-787").model_copy(update={"repo": "kernel_liteos_a"})
    result, trace = verify_finding(ctx, finding, Services())

    assert result.status is PoCStatus.GIVE_UP
    assert result.attempts == 0, "内核态根本不进入循环"
    assert trace.attempts == []
    assert [d.fallback for d in ctx.degradations.items] == ["kernel_no_poc_by_design"]
    assert "内核态" in ctx.degradations.items[0].impact


def test_flaky_poc_is_never_reported_as_verified(ctx) -> None:
    """★ 首次得手、复跑不再得手 → flaky。不稳定的 PoC 绝不能冒充 verified。"""

    class DeterioratingExecutor(FakeExecutor):
        def __init__(self) -> None:
            super().__init__({})
            self.seen = 0

        def run(self, argv, *, timeout_s):  # noqa: ARG002
            self.calls.append([str(a) for a in argv])
            joined = " ".join(str(a) for a in argv)
            if "abc^" in joined:
                self.seen += 1
                out = f"granted\n{SINK_HIT}\nIMPACT_PROOF: {IMPACT_JSON}"
                return SandboxResult(stdout=out if self.seen == 1 else "granted, but no effect")
            return SandboxResult(stdout="denied", exit_code=1)

    finding = _finding("CWE-862")
    deps = Services(
        llm=_llm(_poc_source("n = DecodeMessage(d);")),
        build=FakeBuild(),
        commits={finding.finding_id: ("abc^", "abc")},
        executor=DeterioratingExecutor(),
    )

    result, _ = verify_finding(ctx, finding, deps)

    assert result.status is PoCStatus.FLAKY
    assert result.is_verified is False, "不稳定就是不稳定，不能因为跑通过一次就算数"
    assert result.stable_runs < ctx.cfg.l4.poc_stable_runs
    assert "poc_flaky" in [d.fallback for d in ctx.degradations.items]


def test_impact_kind_must_match_the_vulnerability_type() -> None:
    """改个标签就能绕开 before/after 要求 —— 必须钉死。"""
    relabelled = json.dumps({"kind": "info_leak", "observable": "成功了",
                             "before": "", "after": ""})
    evidence = check_impact(None, f"IMPACT_PROOF: {relabelled}", "privilege_escalation")
    assert evidence.is_meaningful is False
    assert "不符" in evidence.detail


def test_crash_input_is_delivered_byte_for_byte(ctx, monkeypatch) -> None:
    """★ 通道 A 的 PoC 就是那个 crash input —— 按文本落盘会把它毁掉。"""
    finding = _finding("CWE-787", finding_id="f5")
    fuzz_dir = ctx.workspace.run_dir / "poc" / finding.finding_id / "fuzz"
    fuzz_dir.mkdir(parents=True)
    raw = bytes(range(256))
    (fuzz_dir / "crash-bin").write_bytes(raw)

    monkeypatch.setattr(
        "ohos_audit.l4_poc.main.generate_harness",
        lambda *_a, **_kw: HarnessSpec(
            finding_id=finding.finding_id, source="// harness", compiles=True,
            binary="/out/harness",
        ),
    )
    deps = Services(
        executor=FakeExecutor({"/out/harness": SandboxResult(stderr=ASAN_AT_SINK)}),
    )

    result, _ = verify_finding(ctx, finding, deps)

    assert result.status is PoCStatus.CRASH_OBSERVED
    delivered = ctx.workspace.run_dir / str(result.poc_dir) / "crash_input"
    assert delivered.read_bytes() == raw


# ============================================================ 回归：审查发现的缺陷


def test_accepts_any_memory_error_type_for_the_cwe() -> None:
    """★ CWE-787 的越界写可能落在堆上也可能落在栈上 —— 只认一种会整类漏判。"""
    expected = expected_signature("CWE-787", "DecodeMessage", 214)
    for kind in ("heap-buffer-overflow", "stack-buffer-overflow", "global-buffer-overflow"):
        matched, reason = compare_signature(
            Signature(error_type=kind, func="DecodeMessage", line=214),
            expected,
            accepted=accepted_errors("CWE-787"),
        )
        assert matched is True, f"{kind}: {reason}"


def test_ubsan_error_type_matches_hyphenated_expectation() -> None:
    """ASan 写连字符，UBSan 写空格 —— 不归一化的话整数类一条都匹配不上。"""
    matched, reason = compare_signature(
        Signature(error_type="signed integer overflow", func="DecodeMessage", line=9),
        expected_signature("CWE-190", "DecodeMessage", 9),
        accepted=accepted_errors("CWE-190"),
    )
    assert matched is True, reason


def test_cannot_pass_without_a_location_evidence() -> None:
    """★ 解析不出函数名时不能"跳过位置检查" —— 那正是 71.5% 假成功的入口。"""
    matched, reason = compare_signature(
        actual=Signature(error_type="heap-buffer-overflow", func="", line=None),
        expected=Signature(error_type="heap-buffer-overflow", func="DecodeMessage", line=214),
    )
    assert matched is False
    assert "无法确认" in reason


def test_expected_signature_without_location_is_rejected() -> None:
    matched, _ = compare_signature(
        actual=Signature(error_type="heap-buffer-overflow", func="f", line=9),
        expected=Signature(error_type="heap-buffer-overflow", func="", line=None),
    )
    assert matched is False


def test_summary_line_yields_the_line_not_the_column() -> None:
    """SUMMARY 行的行号也曾被贪婪匹配成列号。"""
    text = ("SUMMARY: AddressSanitizer: heap-buffer-overflow "
            "/src/msg.cpp:214:9 in DecodeMessage\n")
    signature = parse_sanitizer_output(text)
    assert signature is not None
    assert signature.line == 214


def test_locate_entry_ignores_call_in_condition() -> None:
    """`if (DecodeMessage(x)) {` 也是以 { 结尾的，但探针插上去就插错人了。"""
    lines = [
        "int other()",
        "{",
        "    if (DecodeMessage(data)) {",
        "        run();",
        "    }",
        "    sink_here();",
        "}",
    ]
    assert locate_entry(lines, "DecodeMessage", 6) is None


def test_missing_sink_symbol_is_recorded_not_silent(ctx) -> None:
    """★ sink 没有函数名 → 退化为纯差分。静默退化是最危险的一种降级。"""
    finding = _finding("CWE-862").model_copy(
        update={"sink": Loc(file="src/msg.cpp", line=214, func="")}
    )
    deps = Services(
        llm=_llm(_poc_source("n = 1;")),
        build=FakeBuild(),
        commits={finding.finding_id: ("abc^", "abc")},
        executor=FakeExecutor({
            "/out/abc^/poc": SandboxResult(stdout="granted", exit_code=0),
            "/out/abc/poc": SandboxResult(stdout="denied", exit_code=1),
        }),
    )

    verify_finding(ctx, finding, deps)

    assert "sink_probe_unavailable" in [d.fallback for d in ctx.degradations.items]


def test_mocked_sink_returns_to_the_repair_loop(ctx, tmp_path) -> None:
    """★ 模型写了 sink 的替代实现是可修的 —— 必须回修复循环，不是一次就放弃。"""
    finding = _finding("CWE-862")
    deps = Services(
        llm=_llm(MOCKED_POC),
        build=FakeBuild(),
        executor=FakeExecutor({}),
        commits={finding.finding_id: ("abc^", "abc")},
        repo_roots={"communication_dsoftbus": str(tmp_path)},
    )

    result, trace = verify_finding(ctx, finding, deps)

    assert result.status is PoCStatus.GIVE_UP
    assert len(trace.attempts) == ctx.cfg.l4.max_poc_attempts, "应重试到上限"
    assert "替代实现" in trace.attempts[0].feedback


def test_llm_validation_error_does_not_take_down_the_layer(ctx, tmp_path) -> None:
    """★ 模型返回的结构化输出不合法时，只废掉这条 finding，不能废掉整层。"""

    class BadLLM(FakeLLM):
        def complete_structured(self, prompt, schema, *, system="", cache_system=False):  # noqa: ARG002
            # CachedLLM 的缓存命中路径也会这样重新校验一次：模型漏了必填字段
            return HarnessDraft.model_validate({})

    _write_repo(tmp_path)
    finding = _finding("CWE-862")
    deps = Services(
        llm=BadLLM({}),
        build=FakeBuild(),
        executor=FakeExecutor({}),
        commits={finding.finding_id: ("abc^", "abc")},
        repo_roots={"communication_dsoftbus": str(tmp_path)},
    )
    verdicts = [TriageVerdict(
        finding_id=finding.finding_id, decision=Decision.KEEP, confidence=0.9, reasoning="ok",
    )]

    result = run(ctx, [finding], verdicts, deps)

    assert "poc_results" in result.artifacts, "整层的结果不该因为一条 finding 崩掉"
    assert result.metrics.extra["give_up"] == 1.0
    assert any("ValidationError" in d.error for d in result.degradations)
    # 且必须具名：模型侧失败不能被笼统的 give_up 吞掉（否则报告读成编译失败）
    assert FALLBACK_LLM_CALL_FAILED in [d.fallback for d in result.degradations]


# ============================================================ 通道 A：字典与种子
#
# 这一组守的是"让试得快一点"的那两样东西。它们不改变判定的**对错**，
# 但决定了在深入口上"到底试不试得到"——空语料 + 无字典的 libFuzzer
# 在需要先命中协议常量的入口上等于必败。


def _bundle(source_code: str = "", path: list[str] | None = None):
    from ohos_audit.core import ContextBundle, Loc

    return ContextBundle(
        finding_id="f1",
        source=Loc(file="a.cpp", line=1, code=source_code),
        sink=Loc(file="a.cpp", line=9, code='CheckPermission("ohos.permission.DISTRIBUTED_DATASYNC");'),
        path_funcs=path or [],
    )


def test_dictionary_collects_strings_hex_and_large_decimals() -> None:
    """路径上的字面量正是最可能出现在目标协议头里的那些。"""
    bundle = _bundle(
        'uint32_t code = 0x1001; buf.resize(4096); tag = "softbus"; c = \'x\';'
    )
    tokens = build_dictionary(None, bundle)

    assert "0x1001" in tokens
    assert "4096" in tokens
    assert "softbus" in tokens


def test_dictionary_drops_noise() -> None:
    """★ 字典不是越多越好：短串与小整数只会把变异预算摊薄。

    libFuzzer 自带的小整数变异已经覆盖了 0/1/-1 这些边界，
    写进字典纯属占位；一两个字符的串（"%d"、"a"）同理。
    """
    tokens = build_dictionary(None, _bundle('x = 3; s = "a"; f = "ab"; y = 255;'))

    assert "a" not in tokens and "ab" not in tokens
    assert "3" not in tokens and "255" not in tokens


def test_dictionary_is_deduplicated() -> None:
    tokens = build_dictionary(None, _bundle('a = "dupstr";', ['b = "dupstr";']))
    assert tokens.count("dupstr") == 1


def test_dictionary_file_uses_the_libfuzzer_format(tmp_path) -> None:
    path = write_dictionary(["abc", 'has"quote'], tmp_path / "d.dict")
    assert path.endswith("d.dict")
    body = (tmp_path / "d.dict").read_text(encoding="utf-8")
    assert '"abc"' in body
    # 不钉死转义写法（\" 与 \x22 都合法），只钉"文件里不能出现裸字节"这条性质
    assert "\\" in body, "引号没转义会让字典文件解析失败"
    for line in body.splitlines():
        assert line.startswith('"') and line.endswith('"')
        assert line[1:-1].replace("\\x", "").isascii() or "\\" in line


def test_dictionary_escapes_non_ascii_tokens() -> None:
    """★ 非 ASCII 条目必须转义成 ``\\xNN``，否则 libFuzzer 拒绝整个字典文件。

    这是本机实测过的静默失败：``ParseDictionaryFile: error in line 1`` 之后
    libFuzzer **以退出码 0 直接结束**，一次 fuzz 都不跑。产物上只剩下
    "覆盖率 0、用时 0s、没有 crash"，被熔断记成"耗尽预算"——
    与"目标没有漏洞"完全同形。

    而条目来源决定了它一定会遇到非 ASCII：字典取材于污点路径上的字面量，
    OpenHarmony 的 C++ 注释里大量用 ASCII 双引号引中文短语
    （``// ..."永远不报错的假自检"``），``_STRING_LITERAL`` 照收不误。
    """
    token = "永远不报错的假自检"
    entry = dict_entry(token)

    assert entry.isascii(), f"字典条目里还有裸的非 ASCII 字节：{entry}"
    assert entry.startswith('"') and entry.endswith('"')
    # 转义必须能还原回原 token，而不是把内容丢掉
    payload = entry[1:-1]
    assert bytes(
        int(payload[i + 2 : i + 4], 16)
        for i in range(0, len(payload), 4)
        if payload[i : i + 2] == "\\x"
    ).decode("utf-8") == token


def test_empty_dictionary_writes_nothing(tmp_path) -> None:
    """没有条目就不写文件——传一个空字典给 fuzzer 是白搭一次解析。"""
    assert write_dictionary([], tmp_path / "d.dict") == ""


def test_seed_corpus_copies_instead_of_linking(tmp_path) -> None:
    """★ 必须复制：fuzzer 会在语料目录里增删改（最小化、合并），
    软链会把改动写回仓库自带的语料。"""
    src = tmp_path / "repo" / "test" / "fuzztest" / "x" / "corpus"
    src.mkdir(parents=True)
    (src / "seed1").write_bytes(b"\x01\x02")
    (src / "seed2").write_bytes(b"\x03")

    dest = tmp_path / "dest"
    assert seed_corpus(dest, [src]) == 2
    assert len(list(dest.iterdir())) == 2
    assert not any(p.is_symlink() for p in dest.iterdir())


def test_find_seed_corpora_only_picks_nonempty_ones(tmp_path) -> None:
    root = tmp_path / "repo"
    (root / "test" / "fuzztest" / "a" / "corpus").mkdir(parents=True)
    (root / "test" / "fuzztest" / "b" / "corpus").mkdir(parents=True)
    (root / "test" / "fuzztest" / "b" / "corpus" / "s").write_bytes(b"x")

    found = find_seed_corpora(str(root))
    assert len(found) == 1, "空语料目录不该被当成种子来源"


# ============================================================ 通道 A：定向 fuzz


def test_value_profile_flag_is_actually_passed(ctx, tmp_path) -> None:
    """★ 这条守的是本轮最便宜、收益最大的那个改动。

    OpenHarmony 的入口要先精确命中一个整数常量（``memberFuncMap_.find(code)``）
    才谈得上走到处理函数。不开 trace-cmp，libFuzzer 只能瞎猜那个常量，
    于是永远卡在第一层分发上——而它会以"耗尽预算"收场，
    看起来像"这个漏洞不存在"。

    断言落在 argv 上而不是常量上：常量改了没关系，没传下去才是 bug。
    """
    executor = FakeExecutor({"harness": SandboxResult(stdout="cov: 12\n")})
    run_fuzzer(ctx, str(tmp_path), binary="harness", executor=executor)

    argv = executor.calls[0]
    assert VALUE_PROFILE_FLAG in argv


def test_dictionary_and_seeds_reach_the_fuzzer(ctx, tmp_path) -> None:
    seeds = tmp_path / "seeds"
    seeds.mkdir()
    (seeds / "s1").write_bytes(b"seed")
    d = tmp_path / "d.dict"
    d.write_text('"tok"\n', encoding="utf-8")

    executor = FakeExecutor({"harness": SandboxResult(stdout="cov: 1\n")})
    run_fuzzer(
        ctx, str(tmp_path), binary="harness", executor=executor,
        dict_path=str(d), seed_dirs=[seeds],
    )

    argv = executor.calls[0]
    assert any(a.startswith("-dict=") for a in argv)
    corpus = tmp_path / "corpus"
    assert any(corpus.iterdir()), "种子没被复制进语料目录"


def test_staged_copy_lands_at_the_repo_relative_path(tmp_path) -> None:
    """★ ``-I`` 遮蔽靠的就是"副本保持仓库内的相对路径"。

    路径变了，harness 里那句 ``#include "core/foo/bar.cpp"`` 就搜不到副本，
    编译器会去编原文件——**编译照样成功，只是探针不在二进制里**，
    于是"没打中"与"探针没插上"分不出来。
    """
    from ohos_audit.core import Instrument

    repo = tmp_path / "repo"
    src = repo / "core" / "stub.cpp"
    src.parent.mkdir(parents=True)
    src.write_text(
        "int Handle(int x)\n{\n    return x;\n}\n", encoding="utf-8"
    )

    dest = stage_instrumented_copy(
        repo, Instrument(file="core/stub.cpp", line=3, symbol="Handle"), tmp_path / "staged"
    )

    assert dest == tmp_path / "staged" / "core" / "stub.cpp"
    body = dest.read_text(encoding="utf-8")
    assert f"{SINK_REACHED}()" in body
    # 原文件必须原封不动——源码树要保持干净、可审计
    assert SINK_REACHED not in src.read_text(encoding="utf-8")


def test_directed_plan_falls_back_without_a_repo_root(ctx, tmp_path) -> None:
    """定向是**增益**不是前提：做不成要能退回普通 fuzz，且必须说清原因。"""
    finding = _finding("CWE-787")
    plan = prepare(
        ctx, finding, "// harness", tmp_path, repo_root=None
    )
    assert not plan.usable
    assert "仓库根" in plan.reason


def test_directed_plan_falls_back_when_the_sink_vanishes(ctx, tmp_path) -> None:
    """★ sink 文件不在了（或符号定位不到）→ 退回，而不是假装定向成功。

    假装的代价是"探针插到别人身上"，那比退化危险得多。
    """
    repo = tmp_path / "repo"
    repo.mkdir()
    finding = _finding("CWE-787")
    plan = prepare(ctx, finding, "// harness", tmp_path, repo_root=str(repo))

    assert not plan.usable
    assert "插桩未能落地" in plan.reason


def test_compile_harness_puts_staged_dir_first(tmp_path, monkeypatch) -> None:
    """★ 顺序反了会编到未插桩的那一份，而编译照样成功。

    这是"探针丢失"最隐蔽的一种成因：不是插桩失败，是被遮蔽失败。
    """
    import shutil as _shutil
    import subprocess as _subprocess

    seen: dict[str, list[str]] = {}

    class _Proc:
        returncode = 1  # 不真编，只看 argv
        stdout = ""
        stderr = "boom"

    def fake_run(argv, **kwargs):  # noqa: ANN001, ANN003, ARG001
        seen["argv"] = list(argv)
        return _Proc()

    monkeypatch.setattr(_shutil, "which", lambda _n: "/usr/bin/clang++")
    monkeypatch.setattr(_subprocess, "run", fake_run)

    compile_harness(
        "// src", tmp_path, "h", include_dirs=("/staged", "/repo"),
        defines={f"{SINK_REACHED}()": TRAP},
    )

    argv = seen["argv"]
    assert argv.index("-I/staged") < argv.index("-I/repo"), "暂存目录必须排在前面"
    assert f"-D{SINK_REACHED}()={TRAP}" in argv


def test_two_stages_use_opposite_macro_expansions() -> None:
    """到达那一遍崩，检查那一遍不崩——两段的区别只在这一处。"""
    assert TRAP == "__builtin_trap()"


# ============================================================ 编译位置与编译参数
#
# 这一组守的是"编译出来的二进制到底能不能跑"。三条独立的坑，都是静默的：
#   · 不关 PIE       → 3/10 次裸 SIGSEGV，stderr 空，看起来像"没触发"
#   · 宿主编译       → 进容器报 GLIBC 版本不匹配，同样拿不到签名
#   · include 重排   → 编到未插桩的那一份，探针没了
# 它们都不会让编译**失败**，所以只有在 argv 层面才测得出来。


def _host_compile_argv(tmp_path, monkeypatch, **kwargs) -> list[str]:
    """在宿主分支上截获 argv（不真编）。"""
    import shutil as _shutil
    import subprocess as _subprocess

    seen: dict[str, list[str]] = {}

    class _Proc:
        returncode = 1
        stdout = ""
        stderr = "boom"

    def fake_run(argv, **kw):  # noqa: ANN001, ANN003, ARG001
        seen["argv"] = [str(a) for a in argv]
        return _Proc()

    monkeypatch.setattr(_shutil, "which", lambda _n: "/usr/bin/clang++")
    monkeypatch.setattr(_subprocess, "run", fake_run)
    compile_harness("// src", tmp_path, "h", **kwargs)
    return seen["argv"]


def test_compile_harness_disables_pie(tmp_path, monkeypatch) -> None:
    """★ 必须带 ``-no-pie``：PIE 下的失败是"裸 SIGSEGV + 空输出"。

    这种死法跟"这个输入没问题"在产物上完全一样（没有 ASan 报告、
    没有签名、没有栈），于是同一次 fuzz 里的一部分 crash 被静默丢掉，
    稳定性验证还会把它报成 flaky。实测 10 次里 3 次如此，`-no-pie` 后 0 次。
    """
    argv = _host_compile_argv(tmp_path, monkeypatch)
    assert "-no-pie" in argv, (
        "编译参数里没有 -no-pie —— PIE 二进制跑 ASan 会间歇性裸 SIGSEGV，"
        "而那种失败在产物上与'没崩'无法区分"
    )


def test_compile_harness_runs_inside_the_target_image(ctx, tmp_path, monkeypatch) -> None:
    """★ 给了镜像就必须在镜像里编译，且 include 目录要挂进去。

    宿主编译的二进制链接宿主 glibc（本机 2.43），而镜像里是 2.35：
    进容器只会得到 ``GLIBC_2.38 not found``，一个 sanitizer 报告都没有。
    这不是"编译失败"也不是"没触发"，是最容易被读成"没有漏洞"的一种。
    """
    out = tmp_path / "work"
    out.mkdir()
    (out / "h").write_bytes(b"")  # 假装编译产物已落地，好让存在性检查通过
    staged = tmp_path / "staged"
    staged.mkdir()

    seen: dict[str, list[str]] = {}

    class _Exec:
        def run(self, argv, *, timeout_s):  # noqa: ANN001, ARG002
            seen["argv"] = [str(a) for a in argv]
            return sandbox_mod.SandboxResult(stdout="", exit_code=0)

    # harness 与 sandbox 各自绑定了一份 find_runtime，两处都要钉住，
    # 否则这条用例在装了 docker 和没装 docker 的机器上走的不是同一条分支。
    monkeypatch.setattr(
        "ohos_audit.l4_poc.channel_a.harness.find_runtime", lambda: "docker"
    )
    monkeypatch.setattr(sandbox_mod, "find_runtime", lambda: "docker")

    ok, binary, err = compile_harness(
        "// src", out, "h", image="ohos-poc:latest", ctx=ctx, executor=_Exec(),
        include_dirs=(str(staged),),
    )

    assert ok, err
    argv = seen["argv"]
    joined = " ".join(argv)
    assert argv[0] == "docker" and "ohos-poc:latest" in argv, "没走容器"
    # 隔离一条都不许放宽
    assert "--network=none" in argv
    assert "--read-only" in argv
    # 工作目录挂成可写（编译器要往这里写产物），根文件系统仍然只读
    assert f"{out.resolve()}:/work:rw" in argv
    # 工作目录之外的 include 目录挂进去，且容器内的 -I 指向挂载点
    assert f"{staged.resolve()}:/inc/0:ro" in joined
    assert "-I/inc/0" in argv
    # 源码与产物都换成容器内路径
    assert "/work/h.cpp" in argv and "/work/h" in argv
    assert str(binary) == str(out / "h"), "返回的仍是宿主路径（fuzz 时再换算）"


def test_compile_harness_include_inside_workdir_needs_no_extra_mount(
    ctx, tmp_path, monkeypatch
) -> None:
    """工作目录里的 include 随 /work 自动可见，不必再挂一次。"""
    out = tmp_path / "work"
    (out / "sub").mkdir(parents=True)
    (out / "h").write_bytes(b"")

    seen: dict[str, list[str]] = {}

    class _Exec:
        def run(self, argv, *, timeout_s):  # noqa: ANN001, ARG002
            seen["argv"] = [str(a) for a in argv]
            return sandbox_mod.SandboxResult(stdout="", exit_code=0)

    monkeypatch.setattr(
        "ohos_audit.l4_poc.channel_a.harness.find_runtime", lambda: "docker"
    )
    monkeypatch.setattr(sandbox_mod, "find_runtime", lambda: "docker")
    compile_harness(
        "// src", out, "h", image="img", ctx=ctx, executor=_Exec(),
        include_dirs=(str(out / "sub"),),
    )

    argv = seen["argv"]
    assert "-I/work/sub" in argv
    mounts = [a for a in argv if a.endswith(":ro")]
    assert not mounts, f"工作目录内的 include 不该产生额外挂载：{mounts}"


def test_generate_harness_llm_path_actually_compiles(ctx, tmp_path, monkeypatch) -> None:
    """★ LLM 生成的那条分支必须真的走到编译，而不是在调用编译时炸掉。

    这里守的是一个曾经真实存在过的缺陷：``generate_harness`` 的 LLM 分支
    调用 ``_compile_checked`` 时少传了一个必填参数，于是**每一份由模型
    生成的 harness 都会抛 TypeError**。而通道 A 在"仓库里没有可复用 fuzz
    target"时走的正是这条路，且异常被上层的兜底记成整层崩溃——
    报告上只剩一个计数。

    之所以一直没被发现：所有端到端用例都把 ``generate_harness`` 整个
    mock 掉了（"已有 target"那条分支则是另一条代码路径）。
    """
    import shutil as _shutil
    import subprocess as _subprocess

    class _Proc:
        returncode = 1
        stdout = ""
        stderr = "boom"

    def fake_run(*args, **kwargs):  # noqa: ANN002, ANN003, ARG001
        return _Proc()

    monkeypatch.setattr(_shutil, "which", lambda _n: "/usr/bin/clang++")
    monkeypatch.setattr(_subprocess, "run", fake_run)

    llm = FakeLLM({"source": "// 模型写的 harness", "entry_point": ""})
    spec = generate_harness(
        ctx, _finding("CWE-787"), _bundle(), llm, out_dir=str(tmp_path),
    )

    assert spec.origin == "generated", "应当走模型生成分支"
    assert spec.compiles is False
    assert spec.compile_error == "boom", "编译被真的执行了，并把错误带了回来"


def test_container_argv_extra_mounts_are_read_only() -> None:
    """额外挂载一律只读——编译器只需要读源码。"""
    argv = container_argv(
        "docker", "img", "/work/poc", ["-runs=1"], workdir="/tmp",
        extra_mounts=[("/src/repo", "/inc/0")],
    )
    assert "/src/repo:/inc/0:ro" in argv
    assert "--network=none" in argv
    assert "--read-only" in argv
    assert NOOP == "((void)0)"


# ============================================================ 符号化器必须到场
#
# 没有 llvm-symbolizer，ASan 的栈帧只剩地址，``parse_sanitizer_output`` 于是
# 只能给出一个没有函数名、没有行号的签名。这不是"锦上添花缺了一块"，而是
# 判据（崩在预期 sink 上）与稳定性判据同时失效——两个不同崩溃点会长得一样。


def test_sanitizer_env_pins_the_symbolizer_and_overrides_symbolize() -> None:
    """★ 只钉路径不够：镜像里的 ``symbolize=0`` 只能靠命令行这一层压过去。"""
    env = sanitizer_env("/usr/bin/llvm-symbolizer")
    assert env["ASAN_SYMBOLIZER_PATH"] == "/usr/bin/llvm-symbolizer"
    assert env["ASAN_OPTIONS"] == "symbolize=1"
    assert env["UBSAN_OPTIONS"] == "symbolize=1"
    assert sanitizer_env("") == {}, "留空 = 镜像自保，不该硬塞一个不存在的路径"


def test_container_argv_injects_env_before_the_image() -> None:
    argv = container_argv(
        "podman", "img", "/work/poc", ["-runs=1"], env={"ASAN_OPTIONS": "symbolize=1"}
    )
    assert "--env" in argv
    assert "ASAN_OPTIONS=symbolize=1" in argv
    assert argv.index("ASAN_OPTIONS=symbolize=1") < argv.index("img")


def test_run_in_sandbox_injects_the_symbolizer_env_by_default(
    ctx, monkeypatch
) -> None:
    """★ 注入点放在 ``run_in_sandbox`` 而非各调用点：漏一处 = 一份看不懂的残缺签名。"""
    ctx.cfg.l4.symbolizer_path = "/usr/bin/llvm-symbolizer"
    monkeypatch.setattr(sandbox_mod, "find_runtime", lambda: "podman")
    executor = FakeExecutor({})
    run_in_sandbox(ctx, "img", "/work/poc", executor=executor)
    argv = executor.calls[0]
    assert "ASAN_SYMBOLIZER_PATH=/usr/bin/llvm-symbolizer" in argv
    # 调用方仍可追加自己的变量
    run_in_sandbox(ctx, "img", "/work/poc", executor=executor, env={"A": "B"})
    assert "A=B" in executor.calls[1]


#: 真实的无符号 ASan 报告形状（本机 clang 21 + ``ASAN_OPTIONS=symbolize=0`` 实测）。
#: 栈帧只有 ``(模块+偏移)``，没有 ``in func file:line``。
_ASAN_UNSYMBOLIZED = (
    "==12345==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000010\n"
    "    #0 0x0000004ce6c1  (/work/harness+0x4ce6c1) (BuildId: 3f2a)\n"
    "    #1 0x0000004ce801  (/work/harness+0x4ce801) (BuildId: 3f2a)\n"
)


def test_unsymbolized_report_is_marked_instead_of_silently_truncated() -> None:
    """★ 「没符号」与「崩在无名处」必须分得开——否则成因不可修。"""
    signature = parse_sanitizer_output(_ASAN_UNSYMBOLIZED)
    assert signature is not None
    assert signature.error_type == "heap-buffer-overflow"
    assert signature.symbolized is False
    assert signature.func == ""
    assert signature.raw_frame == "/work/harness+0x4ce6c1"


def test_stability_distinguishes_two_unsymbolized_crash_sites() -> None:
    """★ 没有符号时，两次崩在不同地方**不能**被压成同一个串判成稳定。"""
    from ohos_audit.core import Signature
    from ohos_audit.l4_poc.stability import signature_of

    here = signature_of(
        Signature(error_type="SEGV", func="", symbolized=False, raw_frame="+0x111")
    )
    there = signature_of(
        Signature(error_type="SEGV", func="", symbolized=False, raw_frame="+0x222")
    )
    assert here != there
    assert signature_of(
        Signature(error_type="SEGV", func="", symbolized=False, raw_frame="+0x111")
    ) == here


def test_delivered_signature_says_it_has_no_symbols() -> None:
    """交付物里不许把无符号签名印成 ``heap-buffer-overflow in :None``。"""
    from ohos_audit.core import Signature

    text = _render_signature(
        Signature(
            error_type="heap-buffer-overflow",
            func="",
            symbolized=False,
            raw_frame="/work/p",
        )
    )
    assert "无符号" in text
    assert "/work/p" in text
    assert "in :None" not in text


# ============================================================ 通道 A：够不着要说清
#
# 这一组守的是本轮最在意的那条线：**不能让"没做到"看起来像"没有漏洞"**。
# 第一段（目标＝到达 sink）跑完没有任何 crash，是一个比"没有 bug"强得多、
# 也完全不同方向的结论——harness 够不着目标函数。这两句话必须分开说，
# 否则修复循环会往错误的方向改。


def _fuzz_directed_probe(monkeypatch, reached_crashes: list[str], bug_crashes: list[str]):
    """把两段 fuzz 的产出替换成预设值，其余逻辑走真的。"""
    import ohos_audit.l4_poc.main as m
    from ohos_audit.l4_poc.channel_a.directed import DirectedPlan

    monkeypatch.setattr(
        m, "prepare",
        lambda *a, **k: DirectedPlan(
            reach_binary="/b/reach", bug_binary="/b/bug",
            staged_root="/s", probe_file="a.cpp", probe_line=3,
        ),
    )

    calls: list[str] = []

    def fake_run(ctx, harness_dir, **kw):  # noqa: ANN001, ANN003
        which = "reach" if kw.get("binary") == "/b/reach" else "bug"
        calls.append(which)
        crashes = reached_crashes if which == "reach" else bug_crashes
        return FuzzOutcome(crashes=list(crashes), coverage=42.0, corpus_dir="/c")

    monkeypatch.setattr(m, "run_fuzzer", fake_run)
    return m, calls


def test_unreachable_harness_is_reported_as_such_not_as_no_bug(
    ctx, tmp_path, monkeypatch
) -> None:
    """★ 第一段没崩 = harness 够不着目标，不是"目标没有缺陷"。"""
    m, _ = _fuzz_directed_probe(monkeypatch, reached_crashes=[], bug_crashes=[])
    finding = _finding("CWE-787")

    deps = Services(
        llm=_llm(_poc_source("x")), build=FakeBuild(),
        repo_roots={"communication_dsoftbus": str(tmp_path)},
    )
    _, note = m._fuzz_directed(
        ctx, finding, deps, "// harness", tmp_path, "/b/plain",
        str(tmp_path), _bundle(),
    )

    assert "够不着" in note and "harness" in note
    assert "缺陷" in note, "必须点明这不是'没有缺陷'的结论"


def test_reachable_but_untriggerable_says_so(ctx, tmp_path, monkeypatch) -> None:
    """★ 够得着但触发不了，与够不着是**两个方向相反**的修改建议。"""
    m, calls = _fuzz_directed_probe(
        monkeypatch,
        reached_crashes=[str(tmp_path / "crash-aaa")],
        bug_crashes=[],
    )
    finding = _finding("CWE-787")
    deps = Services(
        llm=_llm(_poc_source("x")), build=FakeBuild(),
        repo_roots={"communication_dsoftbus": str(tmp_path)},
    )

    _, note = m._fuzz_directed(
        ctx, finding, deps, "// harness", tmp_path, "/b/plain",
        str(tmp_path), _bundle(),
    )

    assert calls == ["reach", "bug"], "两段都必须跑"
    assert "到达了" in note and "触发" in note
    assert "够不着" not in note, "够得着就不该说够不着——方向反了"


def test_directed_unavailable_degrades_instead_of_passing_silently(
    ctx, tmp_path, monkeypatch
) -> None:
    """★ 退回盲搜必须留痕。

    盲搜在深入口上基本等于必败，所以"这次其实是盲搜"不进报告的话，
    "没找到 PoC"会被读成"这个漏洞不存在"。
    """
    from ohos_audit.l4_poc.channel_a.directed import DirectedPlan

    m, _ = _fuzz_directed_probe(monkeypatch, [], [])
    monkeypatch.setattr(
        m, "prepare",
        lambda *a, **k: DirectedPlan(
            reach_binary="", bug_binary="", staged_root="",
            probe_file="", probe_line=0, reason="测试用：sink 定位不到",
        ),
    )
    finding = _finding("CWE-787")
    deps = Services(
        llm=_llm(_poc_source("x")), build=FakeBuild(),
        repo_roots={"communication_dsoftbus": str(tmp_path)},
    )

    m._fuzz_directed(
        ctx, finding, deps, "// harness", tmp_path, "/b/plain",
        str(tmp_path), _bundle(),
    )

    hits = [d for d in ctx.degradations.items if d.fallback == m.FALLBACK_DIRECTED_UNAVAILABLE]
    assert len(hits) == 1
    assert "盲搜" in hits[0].impact
    assert "该漏洞不存在" in hits[0].impact, "要说清它不能被当作'没问题'的证据"


# ============================================================ 覆盖率零增长（#16）
#
# 同一主题的另一面：**"0 crash" 与 "harness 被 -O1 优化成空操作" 同形**。
#
# 真实目标上实测（communication_dsoftbus / CVE-2023-43756）：
#   · 不消费目标函数的结果 → ``LLVMFuzzerTestOneInput`` 被削成
#     ``addb; xor eax,eax; ret``（调用指令 0 条），cov 恒为 1，跑满预算 0 crash；
#   · 同一份源码补一句 ``asm volatile`` 把出参消费掉 → -O1 下 26 个调用点、
#     cov 2 → 6、15 秒内崩出真 crash。
# 也就是说"没崩"和"没跑"在产物上一模一样，只有覆盖率能分开它们。

#: 被优化掉的 harness 长这样：INITED 一个数，之后一步不涨。
_STALLED_COV = (
    "#2 INITED cov: 1 ft: 2 corp: 1/1b exec/s: 0 rss: 30Mb\n"
    "#1048576 pulse cov: 1 ft: 2 corp: 1/2b lim: 4096 exec/s: 524288 rss: 31Mb\n"
)
#: 真在跑的 harness 长这样：INITED 之后一路涨。
_GROWING_COV = (
    "#2 INITED cov: 2 ft: 3 corp: 1/1b exec/s: 0 rss: 30Mb\n"
    "#1048576 DONE cov: 6 ft: 9 corp: 1/8b exec/s: 131072 rss: 31Mb\n"
)


def test_zero_coverage_growth_is_a_named_degradation(ctx, tmp_path) -> None:
    """★ 覆盖率零增长 ⇒ 具名降级，不是混进"没 crash"。

    守的是本轮反复出现的那类缺口：产品路径上确实有一条熔断
    （``exhausted_budget``），但它最终在报告里退化成
    "未产生 crash：覆盖率 1"，而"harness 被优化成空操作"和
    "目标没有缺陷"在那一行上是同一个样子。
    """
    executor = FakeExecutor({"harness": SandboxResult(stdout=_STALLED_COV)})

    outcome = run_fuzzer(ctx, str(tmp_path), binary="harness", executor=executor)

    assert outcome.coverage_seen, "统计行是有的——这不是'fuzzer 没起来'"
    assert (outcome.initial_coverage, outcome.coverage) == (1.0, 1.0)
    assert outcome.coverage_stalled
    assert outcome.exhausted_budget

    hits = [d for d in ctx.degradations.items if d.fallback == FALLBACK_HARNESS_NO_COVERAGE]
    assert len(hits) == 1, "零覆盖率必须有自己的名字，不能混进'没崩'或'耗尽预算'"
    assert hits[0].stage == "fuzz"
    assert "cov 1 → 1" in hits[0].error, "要把两个数都写出来，否则读不出'一步没涨'"
    assert "-O1" in hits[0].error, "最可能的成因要写明，否则下一轮无从下手"
    assert "不得据此判定无漏洞" in hits[0].impact
    assert "未真正执行到被测代码" in hits[0].impact


def test_growing_coverage_and_crashes_are_not_flagged(ctx, tmp_path) -> None:
    """反向：**真跑起来了就不许报这条降级**（否则它会被当噪声淹掉）。

    两种"真跑起来"都要覆盖：
      · 覆盖率在涨（哪怕没崩）；
      · 崩了（cov 不涨也说明代码执行过了——没有执行就不会崩）。
    少了任何一条，实现就可以靠"没崩就报降级"糊弄过去。
    """
    executor = FakeExecutor({"harness": SandboxResult(stdout=_GROWING_COV)})
    outcome = run_fuzzer(ctx, str(tmp_path), binary="harness", executor=executor)

    assert (outcome.initial_coverage, outcome.coverage) == (2.0, 6.0)
    assert not outcome.coverage_stalled
    assert not outcome.exhausted_budget
    # 只数本条：这一轮没有容器运行时，沙箱自己会记一条 ``sandbox_local_exec``，
    # 那与本条判据无关（把它一起断言掉会让这条测试在别的环境里变脆）。
    assert [
        d for d in ctx.degradations.items if d.fallback == FALLBACK_HARNESS_NO_COVERAGE
    ] == [], "在涨的覆盖率不该被判成'什么都没执行'"

    # 崩了：cov 一个没涨，但显然执行到了目标代码
    crash = tmp_path / "crash-aaa"
    crash.write_bytes(b"x")
    crashed = FuzzOutcome(
        crashes=[str(crash)], coverage=1.0, initial_coverage=1.0, coverage_seen=True
    )
    assert not crashed.coverage_stalled, "崩了就不可能是'什么都没执行'"


def test_stalled_coverage_feedback_tells_the_model_what_to_fix(ctx, tmp_path, monkeypatch) -> None:
    """★ 回灌的话必须指出"消费结果"，不能只说"harness 无效，请重写"。

    覆盖率零增长时若仍回灌"请检查喂输入的路径"，模型会去调一条**根本
    没被执行的 harness** 的参数——修复循环朝着错误方向空转。
    """
    import ohos_audit.l4_poc.main as m
    from ohos_audit.l4_poc.channel_a.directed import DirectedPlan

    # 只替掉定向：``run_fuzzer`` 走真的 —— 本条的断言对象正是它记的降级。
    monkeypatch.setattr(
        m, "prepare",
        lambda *_args, **_kw: DirectedPlan(
            reach_binary="", bug_binary="", staged_root="",
            probe_file="", probe_line=0, reason="测试用：sink 定位不到",
        ),
    )
    binary = str(tmp_path / "harness_bin")
    finding = _finding("CWE-787")
    deps = Services(
        llm=_llm(_poc_source("x")), build=FakeBuild(),
        repo_roots={"communication_dsoftbus": str(tmp_path)},
        executor=FakeExecutor({"harness_bin": SandboxResult(stdout=_STALLED_COV)}),
    )

    _, note = m._fuzz_directed(
        ctx, finding, deps, "// harness", tmp_path, binary,
        str(tmp_path), _bundle(),
    )

    assert "cov 1 → 1" in note
    assert "优化掉" in note and "消费" in note, "要说清怎么改：让目标函数的结果被消费掉"
    assert [d for d in ctx.degradations.items if d.fallback == FALLBACK_HARNESS_NO_COVERAGE]


def test_dead_harness_in_the_reach_stage_is_not_called_unreachable(
    ctx, tmp_path, monkeypatch
) -> None:
    """★ 定向第一段覆盖率一步没涨时，别再说"够不着"。

    两者要给的修改建议是相反的："够不着"→ 调喂输入的路径；
    "一步没涨"→ 先让目标函数的结果被消费掉（否则模型会去调一条
    **根本没被执行**的 harness 的参数）。这一条与它上面那条
    ``test_unreachable_harness_is_reported_as_such_not_as_no_bug``
    配对：那条走的是"覆盖率在涨（42 > 0）但没到 sink"，这条走"零增长"。
    """
    import ohos_audit.l4_poc.main as m
    from ohos_audit.l4_poc.channel_a.directed import DirectedPlan

    monkeypatch.setattr(
        m, "prepare",
        lambda *_args, **_kw: DirectedPlan(
            reach_binary="/b/reach", bug_binary="/b/bug",
            staged_root="/s", probe_file="a.cpp", probe_line=3,
        ),
    )
    monkeypatch.setattr(
        m, "run_fuzzer",
        lambda *_args, **_kw: FuzzOutcome(
            coverage=1.0, initial_coverage=1.0, coverage_seen=True
        ),
    )
    finding = _finding("CWE-787")
    deps = Services(
        llm=_llm(_poc_source("x")), build=FakeBuild(),
        repo_roots={"communication_dsoftbus": str(tmp_path)},
    )

    _, note = m._fuzz_directed(
        ctx, finding, deps, "// harness", tmp_path, "/b/plain",
        str(tmp_path), _bundle(),
    )

    assert "覆盖率一步没涨" in note
    assert "消费" in note, "要给出可执行的下一步"
    assert "够不着" not in note, "什么都没跑的时候说'够不着'是误诊"


def test_poc_behavior_line_shows_the_coverage_span() -> None:
    """★ 落进报告的那句话：``1 → 1`` 而不是一个孤零零的"覆盖率 1"。

    一个数读起来像"跑过了、只是没崩"；区间才说明这一轮什么都没探索到。
    """
    import ohos_audit.l4_poc.main as m

    stalled = FuzzOutcome(coverage=1.0, initial_coverage=1.0, coverage_seen=True)
    text = m._fuzz_summary(stalled)
    assert "覆盖率 1 → 1" in text
    assert "零增长" in text and "未探索到任何新覆盖边" in text

    growing = FuzzOutcome(coverage=6.0, initial_coverage=2.0, coverage_seen=True)
    assert "覆盖率 2 → 6" in m._fuzz_summary(growing)
    assert "零增长" not in m._fuzz_summary(growing)


def test_harness_keeps_o1_and_requires_consuming_the_result(tmp_path, monkeypatch) -> None:
    """★ 把 #16 的**决定**钉住：保 ``-O1`` + 要求消费结果，而不是降优化级。

    两个半边单独改都会红，因为它们是一体的：
      · 只降 -O0：保真度没了（harness 把目标 .c include 进同一 TU，
        这个优化级同时作用在被测代码上，而真实产物是 -O2 编的；
        这类"长度字段驱动 memcpy"的缺陷对优化级最敏感），
        而且它是拿一个 harness 缺陷换一个看不见的依赖；
      · 只要求消费、不测：模型不照做时没人知道。
    """
    from ohos_audit.l4_poc.channel_a.harness import PROMPT

    argv = _host_compile_argv(tmp_path, monkeypatch)
    assert "-O1" in argv
    assert "-O0" not in argv, "降优化级会把'harness 不消费结果'这个真问题藏起来"
    assert "结果必须被消费" in PROMPT
    assert "volatile" in PROMPT, "要给一个可照抄的写法，不能只说'别被优化掉'"
    assert "删掉" in PROMPT or "死代码" in PROMPT, "要说清不消费的后果"


# ============================================================ 形态 1/2/3（#15）

def _shape_finding(
    *,
    cwe: str = "CWE-787",
    sink: Loc | None = None,
    query_id: str = "OHOS-SA-001",
    finding_id: str = "f1",
) -> Finding:
    """构造一条可控 CWE/位置 的 finding，用来驱动形态选择。"""
    return Finding(
        finding_id=finding_id,
        repo="communication_dsoftbus",
        query_id=query_id,
        cwe=cwe,
        source=Loc(file="src/msg.cpp", line=100, func="OnRemoteRequest"),
        sink=sink or Loc(file="src/msg.cpp", line=214, func="DecodeMessage"),
    )


@pytest.mark.parametrize(
    ("cwe", "marker", "expected"),
    [
        # 提权类 → 形态 3，无论是否落在组件边界上
        ("CWE-862", None, PoCShape.SYSTEM),
        ("CWE-863", "src/ipc/sa_server.cpp", PoCShape.SYSTEM),
        ("CWE-269", "napi", PoCShape.SYSTEM),
        # 组件信号 → 形态 2（含记忆类 CWE，证明形态不受通道影响）
        ("CWE-787", "src/ipc/sa_server.cpp", PoCShape.COMPONENT),
        ("CWE-416", "napi", PoCShape.COMPONENT),
        ("CWE-120", "systemability", PoCShape.COMPONENT),
        # 都无 → 形态 1
        ("CWE-787", None, PoCShape.UNIT),
        ("CWE-190", "src/decoder.cpp", PoCShape.UNIT),
        ("", None, PoCShape.UNIT),  # CWE 缺失：既不提权也不落组件边界
    ],
)
def test_select_shape_table(cwe, marker, expected) -> None:
    """形态选择是纯函数：提权 > 组件信号 > 单元级。"""
    sink_file = marker if marker and marker.endswith(".cpp") else "src/msg.cpp"
    sink = Loc(file=sink_file, line=1, func="DecodeMessage")
    f = _shape_finding(cwe=cwe, sink=sink, query_id=marker or "OHOS-SA-001")
    assert shape_of(f) is expected


def test_shape_is_orthogonal_to_channel() -> None:
    """★ 通道与形态互不影响：同一 CWE 换位置只动形态，同一位置换 CWE 只动通道。"""
    unit_mem = _shape_finding(cwe="CWE-787")
    comp_mem = _shape_finding(cwe="CWE-787", sink=Loc(file="src/ipc/x.cpp", line=1, func="f"))
    system_sem = _shape_finding(cwe="CWE-862")
    unit_sem = _shape_finding(cwe="CWE-200")

    # 换位置：通道不动，形态动
    assert [dispatch(f) for f in (unit_mem, comp_mem)] == [Channel.A_FUZZING] * 2
    assert [shape_of(f) for f in (unit_mem, comp_mem)] == [PoCShape.UNIT, PoCShape.COMPONENT]

    # 换 CWE：形态从 UNIT 变 SYSTEM 的同时通道从 A 变 B —— 两个维度各自独立
    assert dispatch(unit_mem) is not dispatch(system_sem)
    assert shape_of(unit_mem) is not shape_of(system_sem)

    # 形态非 UNIT 不意味着通道是 B，通道 B 也不意味着形态非 UNIT
    assert dispatch(comp_mem) is Channel.A_FUZZING and shape_of(comp_mem) is not PoCShape.UNIT
    assert dispatch(unit_sem) is Channel.B_DIFFERENTIAL and shape_of(unit_sem) is PoCShape.UNIT


def test_verify_finding_records_unit_shape_without_degradation(ctx, tmp_path) -> None:
    """形态恰为单元级时不记降级 —— 降级只在"本可更强"时出现。

    注意这条走的是**通道 A**（CWE-787 是内存类），所以要给模型喂
    ``HarnessDraft`` 形状的载荷。原先这里用的是通道 B 的 ``_llm()`` 载荷，
    结果是 ValidationError 提前终止 —— 断言虽然成立，但成立的原因是
    "整条通道压根没跑起来"，而不是"形态判断对了"。
    """

    class HarnessLLM(FakeLLM):
        """通道 A 问的是 harness，不是 PoC 载荷。"""

        def complete_structured(self, prompt, schema, *, system="", cache_system=False):  # noqa: ARG002
            return schema.model_validate(
                {"source": _poc_source("n = DecodeMessage(d);")}
            )

    _write_repo(tmp_path)
    finding = _shape_finding(cwe="CWE-787")
    deps = Services(
        llm=HarnessLLM({}),
        commits={finding.finding_id: ("abc^", "abc")},
        repo_roots={"communication_dsoftbus": str(tmp_path)},
    )
    result, trace = verify_finding(ctx, finding, deps)
    assert result.shape is PoCShape.UNIT
    # 形态判断本身不该产生降级。试满次数而放弃是**正常结局**，它记在
    # status/attempts 上（下面两条），不进降级表 —— 降级表只装"能力下降"。
    assert [d.fallback for d in ctx.degradations.items] == []
    assert result.status is PoCStatus.GIVE_UP
    assert result.attempts == ctx.cfg.l4.max_poc_attempts
    # 通道 A 真的跑到了编译这一步（而不是停在 schema 校验上）
    assert trace.attempts[0].compiled_errors, "harness 编译不过应当如实进 compiled_errors"
    assert trace.attempts[0].llm_error == ""


def test_verify_finding_records_shape_degradation_for_component(ctx, tmp_path) -> None:
    """组件级形态不可得 → 具名降级，result.shape 仍如实记录所需形态。"""
    _write_repo(tmp_path)
    finding = _shape_finding(
        cwe="CWE-787", sink=Loc(file="src/ipc/sa_server.cpp", line=5, func="DecodeMessage")
    )
    deps = Services(
        llm=_llm(_poc_source("n = DecodeMessage(d);")),
        commits={finding.finding_id: ("abc^", "abc")},
        repo_roots={"communication_dsoftbus": str(tmp_path)},
    )
    result, _ = verify_finding(ctx, finding, deps)
    assert result.shape is PoCShape.COMPONENT
    hits = [d for d in ctx.degradations.items if d.fallback == FALLBACK_POC_SHAPE]
    assert len(hits) == 1
    assert "component" in hits[0].error
    assert hits[0].stage == "poc_shape"


# ---------------------------------------------------------------- 已有 fuzz target


_FUZZ_TARGET = """#include <stdint.h>
#include <stddef.h>
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) { return 0; }
"""


def test_find_existing_targets_covers_both_layouts(tmp_path) -> None:
    """两种仓库布局都要收：``test/fuzztest/`` 与 ``tests/**/fuzztest/``。

    第一性：glob 写窄的失败方式是**静默**的 —— 退回 LLM 生成 harness，
    而"仓库里没有可复用的 target"与"我们的 glob 漏了一种布局"在报告里
    长得完全一样。dsoftbus 正是第二种布局，而它是真实漏洞样本所在仓。
    """
    for rel in (
        "test/fuzztest/a_fuzzer.cpp",  # 多数仓的布局
        "tests/sdk/transmission/fuzztest/b_fuzzer.cpp",  # dsoftbus 的布局
        "tests/fuzztest/c_fuzzer.cpp",  # tests 下的浅布局
        "src/nope.cpp",  # 不在 fuzztest 下，不该收
        "test/fuzztest/readme.md",  # 后缀不对，不该收
    ):
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        text = _FUZZ_TARGET if path.suffix == ".cpp" else "没有入口"
        path.write_text(text, encoding="utf-8")

    assert find_existing_targets(str(tmp_path)) == [
        "test/fuzztest/a_fuzzer.cpp",
        "tests/fuzztest/c_fuzzer.cpp",
        "tests/sdk/transmission/fuzztest/b_fuzzer.cpp",
    ]


def test_find_existing_targets_requires_the_entry_point(tmp_path) -> None:
    """目录对但文件里没有入口，不算 fuzz target —— 名字不算证据。"""
    path = tmp_path / "test/fuzztest/empty_fuzzer.cpp"
    path.parent.mkdir(parents=True)
    path.write_text("int main() { return 0; }", encoding="utf-8")
    assert find_existing_targets(str(tmp_path)) == []


# ---------------------------------------------------------------- 模型侧失败 ≠ 编译失败
#
# 背景（真实事故 #15）：默认档位 strong=deepseek-reasoner 不支持强制
# tool_choice，complete_structured 在请求期就 400。旧代码把这个异常
# 写进了 ``compiled_errors``，于是报告把"连 harness 都没生成出来"
# 读成"生成的 harness 编译不过"——排查方向整个反了。


class _BrokenLLM(FakeLLM):
    """调用即报错，复现 provider 的 400。"""

    model_id = "deepseek:deepseek-reasoner"

    def complete_structured(self, *a, **kw):  # noqa: ARG002
        raise LLMError("400 Thinking mode does not support this tool_choice")


class _UnusableOutputLLM(FakeLLM):
    """调用通了，但返回物不符合 schema —— 同样属于模型侧失败。"""

    def complete_structured(self, prompt, schema, **kw):  # noqa: ARG002
        return schema.model_validate({})  # 缺必填字段 → ValidationError


def test_model_call_failure_is_not_recorded_as_a_compile_error(ctx, tmp_path) -> None:
    """★ 模型调用失败必须与编译失败分开记，且尝试次数如实记为 1。

    第一性：这是两种后果完全不同的事故。混记之后，报告里"编译失败"
    会被当成目标仓库的问题去查，而真正的动作是修模型/档位配置。
    """
    _write_repo(tmp_path)
    finding = _finding("CWE-125")  # 内存类 → 通道 A → 第一步就是生成 harness
    deps = Services(
        llm=_BrokenLLM(_payload("")),
        commits={finding.finding_id: ("abc^", "abc")},
        repo_roots={"communication_dsoftbus": str(tmp_path)},
    )

    result, trace = verify_finding(ctx, finding, deps)

    assert result.status is PoCStatus.GIVE_UP
    # 模型失败后立即中止，不会把 5 次尝试跑满 —— 报告必须能看出这一点
    assert result.attempts == 1
    assert result.attempts != ctx.cfg.l4.max_poc_attempts
    assert len(trace.attempts) == 1
    record = trace.attempts[0]
    assert "tool_choice" in record.llm_error
    assert record.compiled_errors == "", "模型侧失败不许混进编译错误字段"
    assert record.unexpected_error == ""

    named = [d for d in ctx.degradations.items if d.fallback == FALLBACK_LLM_CALL_FAILED]
    assert len(named) == 1, "必须具名降级，而不是笼统的 give_up"
    assert "未跑满" in named[0].impact, "impact 必须写明尝试次数没跑满"


def test_unusable_structured_output_is_a_model_side_failure(ctx, tmp_path) -> None:
    """ValidationError 同样归模型侧：编译与执行从未发生。"""
    _write_repo(tmp_path)
    finding = _finding("CWE-125")
    deps = Services(
        llm=_UnusableOutputLLM(_payload("")),
        commits={finding.finding_id: ("abc^", "abc")},
        repo_roots={"communication_dsoftbus": str(tmp_path)},
    )

    result, trace = verify_finding(ctx, finding, deps)

    assert result.status is PoCStatus.GIVE_UP
    assert "ValidationError" in trace.attempts[0].llm_error
    assert trace.attempts[0].compiled_errors == ""
    assert FALLBACK_LLM_CALL_FAILED in [d.fallback for d in ctx.degradations.items]


def test_feedback_does_not_call_a_model_failure_a_compile_failure() -> None:
    """回灌文本也不能说"编译失败" —— 否则模型会去改代码而不是等配置修好。"""
    record = AttemptRecord(
        attempt=1, compiled=False,
        llm_error="LLMError: 400 Thinking mode does not support this tool_choice",
    )
    text = build_feedback(record)
    assert "模型调用失败" in text
    assert "编译失败" not in text


def test_feedback_still_reports_real_compile_errors() -> None:
    """反向断言：真编译失败仍走【编译失败】分支，别一起改掉。"""
    record = AttemptRecord(attempt=1, compiled=False, compiled_errors="error: no member")
    text = build_feedback(record)
    assert "编译失败" in text
    assert "模型调用失败" not in text


# ============================================================ 输入闸门与模型缺席具名化（M1）


def _channel_a_finding(**loc: object) -> Finding:
    """默认是一条**内存类**（走通道 A）且 sink 有函数名的 finding。

    ``query_id`` 特意不含 ``ipc`` 这类组件标记，形态才是单元级（形态 1）——
    否则 ``verify_finding`` 会先记一条 ``poc_shape_degraded``，
    把"闸门是不是唯一动作"这类断言搅浑（组件形态的降级是另一码事）。
    """
    sink = Loc(
        file=str(loc.get("file", "src/msg.cpp")),
        line=int(loc.get("line", 214)),
        func=str(loc.get("func", "DecodeMessage")),
    )
    return Finding(
        finding_id="f1",
        repo="communication_dsoftbus",
        query_id="OHOS-MEM-001",
        cwe="CWE-787",
        source=Loc(file="src/msg.cpp", line=100, func="OnRemoteRequest"),
        sink=sink,
        path_complete=bool(loc.get("path_complete", True)),
    )


def test_poc_input_gate_blocks_channel_a_without_sink_func(ctx) -> None:
    """★ 通道 A 的 finding 若 sink 没有函数名，闸门在**进入 fuzz 之前**拦下。

    第一性：期望签名 ``Signature(error_type, func, line)`` 里 ``func`` 是唯一的
    函数级锚点；空函数名意味着即使崩了也归因不到 sink，定向 fuzz 还插不进探针。
    这种输入渡不过判据，却会烧掉 ``max_poc_attempts`` 次 fuzz 预算——闸门把它
    转成一条具名降级，而不是一条与"试过、没成功"同形的 give_up。
    """
    finding = _channel_a_finding(func="")
    result, trace = verify_finding(ctx, finding, Services())  # 故意不给 LLM
    assert result.status is PoCStatus.GIVE_UP
    assert result.attempts == 0, "被闸门拦下不应消耗任何 fuzz 次数"
    assert trace.attempts == []
    hits = [
        d for d in ctx.degradations.items
        if d.fallback == FALLBACK_POC_INPUT_INSUFFICIENT
    ]
    assert len(hits) == 1, "输入不足应记一条具名降级"
    assert hits[0].stage == "gen_harness"
    # 闸门**先于** harness 生成：不该出现"模型调用失败/编译没发生"那类降级
    assert [d.fallback for d in ctx.degradations.items] == [
        FALLBACK_POC_INPUT_INSUFFICIENT
    ]


def test_poc_input_gate_is_not_path_complete(ctx) -> None:
    """★ 判据不是 ``path_complete`` —— 问题类查询天生没有数据流路径。

    ``missing-null-test`` 一类查询 source == sink、``path_complete=False`` 是正常
    的；拿它当闸门会把一整类合法 finding 误杀。只要 sink 有函数名，闸门就放行。
    """
    finding = _channel_a_finding(path_complete=False)
    verify_finding(ctx, finding, Services())
    assert not [
        d for d in ctx.degradations.items
        if d.fallback == FALLBACK_POC_INPUT_INSUFFICIENT
    ], "path_complete=False 的 finding 被闸门误杀"


def test_poc_input_gate_does_not_apply_to_channel_b(ctx) -> None:
    """通道 B 的判据是行为差分（SINK_HIT 只是增强），空函数名不是致命伤。"""
    verify_finding(ctx, _finding("CWE-862", func=""), Services())
    assert not [
        d for d in ctx.degradations.items
        if d.fallback == FALLBACK_POC_INPUT_INSUFFICIENT
    ], "通道 B 不该被通道 A 的输入闸门拦下"


def test_run_records_named_llm_absence_when_there_is_work(ctx) -> None:
    """★ 有验证对象却没有模型 → 记一条**整层**具名降级。"""
    finding = _finding("CWE-862")
    verdicts = [
        TriageVerdict(
            finding_id="f1", decision=Decision.KEEP, confidence=0.9, reasoning="ok"
        )
    ]
    deps = Services(llm=None, llm_unavailable_reason="no_credentials: 未配置凭据")
    result = run(ctx, [finding], verdicts, deps)
    hits = [d for d in result.degradations if d.fallback == FALLBACK_LLM_UNAVAILABLE]
    assert len(hits) == 1
    assert "no_credentials" in hits[0].error
    assert hits[0].layer == "L4"


def test_run_does_not_blame_llm_when_there_is_nothing_to_do(ctx) -> None:
    """没有验证对象时，缺模型不是这次失败的原因 —— 不得误报。"""
    deps = Services(llm=None, llm_unavailable_reason="no_credentials: 未配置凭据")
    ctx.cfg.audit_mode = "strict"
    result = run(ctx, [_finding("CWE-862")], [], deps)
    assert not [
        d for d in result.degradations if d.fallback == FALLBACK_LLM_UNAVAILABLE
    ]


def test_helper_call_null_injection_needs_real_caller_or_fix_oracle() -> None:
    from ohos_audit.core import Finding, Loc
    from ohos_audit.l4_poc.main import _unproven_nullable_parameter

    finding = Finding(
        finding_id="helper", repo="r",
        query_id="cpp/ohos/unguarded-pointer-helper-call",
        cwe="CWE-476", source=Loc(file="a.c", line=3, func="f"),
        sink=Loc(file="a.c", line=3, func="f"), path_complete=False,
    )
    assert _unproven_nullable_parameter(finding, None)
    assert not _unproven_nullable_parameter(
        finding.model_copy(update={"path_complete": True}), None
    )


def test_single_version_rejects_literal_impact_proof():
    from ohos_audit.l4_poc.main import _hardcoded_impact_proof
    fake = {'poc.cpp': 'std::cout << "IMPACT_PROOF: fake fixed leak" << std::endl;'}
    measured = {'poc.cpp': 'std::cout << "IMPACT_PROOF: count=" << actual_count << std::endl;'}
    assert _hardcoded_impact_proof(fake)
    assert not _hardcoded_impact_proof(measured)


def test_single_version_registration_volume_guard() -> None:
    from ohos_audit.l4_poc.main import _unsafe_registration_volume

    assert _unsafe_registration_volume({"poc.cpp": "const int N = 50000; for (int i = 0; i < N; ++i) {}"})
    assert _unsafe_registration_volume({"poc.cpp": "for (int i = 0; i < 1000; ++i) {}"})
    assert not _unsafe_registration_volume({"poc.cpp": "for (int i = 0; i < 128; ++i) {}"})


def test_run_prioritizes_verifiable_pocs_and_preserves_result_order(ctx, monkeypatch) -> None:
    from ohos_audit.core import PoCResult
    from ohos_audit.l4_poc import main as l4_main
    from ohos_audit.l4_poc.schema import AttemptTrace, PoCResults

    draft = _finding("CWE-862").model_copy(update={"finding_id": "draft"})
    ready = _finding("CWE-862").model_copy(update={"finding_id": "ready"})
    deps = Services(
        commits={"ready": ("old", "fixed")},
        source_roots={"ready": ("/snap/old", "/snap/fixed")},
    )
    called = []

    def fake_verify(_ctx, finding, _deps, _log):
        called.append(finding.finding_id)
        return (
            PoCResult(finding_id=finding.finding_id, cwe=finding.cwe,
                      channel=Channel.B_DIFFERENTIAL, shape=PoCShape.UNIT,
                      status=PoCStatus.GIVE_UP),
            AttemptTrace(finding_id=finding.finding_id, channel="B_differential"),
        )

    monkeypatch.setattr(l4_main, "verify_finding", fake_verify)
    verdicts = [TriageVerdict(finding_id=f.finding_id, decision=Decision.KEEP,
                              confidence=0.8, reasoning="test")
                for f in (draft, ready)]
    result = run(ctx, [draft, ready], verdicts, deps)
    saved = ctx.store.get_json(result.artifacts["poc_results"], PoCResults).items
    assert called == ["ready", "draft"]
    assert [item.finding_id for item in saved] == ["draft", "ready"]


# ============================================================ 逐条 finding 的并发


def test_verify_all_keys_results_by_original_index(ctx, monkeypatch) -> None:
    """结果按**原索引**装回，不按完成顺序。

    第一性：并发下完成顺序天然被打乱，而产物里的 finding 顺序必须与 L3
    给的顺序一致——下游是按位置 join 的，错位了是静默的。
    """
    ordered = list(enumerate(_finding(finding_id=f"f{i}") for i in range(4)))
    ctx.cfg.l4.max_concurrency = 1
    monkeypatch.setattr(
        main_mod, "verify_finding", lambda _c, f, _d, _l: (f.finding_id, "trace")
    )

    done = main_mod._verify_all(ctx, ordered, Services(), ctx.degradations)

    assert done == {i: (f"f{i}", "trace") for i in range(4)}


def test_verify_all_runs_every_finding(ctx, monkeypatch) -> None:
    """并发只改"同时跑几条"，不改"每条都跑"。"""
    seen: list[str] = []
    ordered = list(enumerate(_finding(finding_id=f"f{i}") for i in range(6)))
    ctx.cfg.l4.max_concurrency = 3

    def _record(_c, f, _d, _l):
        seen.append(f.finding_id)
        return (f.finding_id, None)

    monkeypatch.setattr(main_mod, "verify_finding", _record)
    main_mod._verify_all(ctx, ordered, Services(), ctx.degradations)

    assert sorted(seen) == [f"f{i}" for i in range(6)]


def test_concurrent_verification_really_overlaps(ctx, monkeypatch) -> None:
    """并发必须是真的重叠，而不是"配了但没生效"。

    判据用 ``Barrier``：4 条必须**同时**进到 ``verify_finding`` 里才放行。
    串行跑会在 timeout 上抛 ``BrokenBarrierError``。这条因此是结构性的，
    不靠测时间——测时间在带负载的机器上会飘。
    """
    bar = threading.Barrier(4, timeout=10)
    ordered = list(enumerate(_finding(finding_id=f"f{i}") for i in range(4)))
    ctx.cfg.l4.max_concurrency = 4

    def _rendezvous(_c, f, _d, _l):
        bar.wait()
        return (f.finding_id, None)

    monkeypatch.setattr(main_mod, "verify_finding", _rendezvous)
    main_mod._verify_all(ctx, ordered, Services(), ctx.degradations)

    assert bar.n_waiting == 0, "四条都到过屏障"


def test_concurrency_never_exceeds_the_configured_ceiling(ctx, monkeypatch) -> None:
    """在跑的条数不许超过 ``max_concurrency``——上限是拿来约束的。"""
    state = {"now": 0, "peak": 0}
    guard = threading.Lock()
    ordered = list(enumerate(_finding(finding_id=f"f{i}") for i in range(7)))
    ctx.cfg.l4.max_concurrency = 3

    def _track(_c, f, _d, _l):
        with guard:
            state["now"] += 1
            state["peak"] = max(state["peak"], state["now"])
        time.sleep(0.05)
        with guard:
            state["now"] -= 1
        return (f.finding_id, None)

    monkeypatch.setattr(main_mod, "verify_finding", _track)
    main_mod._verify_all(ctx, ordered, Services(), ctx.degradations)

    assert state["peak"] > 1, "并发没生效"
    assert state["peak"] <= 3, f"超出上限：峰值 {state['peak']}"


def test_default_is_still_serial(ctx, monkeypatch) -> None:
    """默认值与串行行为都不许被顺手改掉。

    第一性：并发会改变沙箱与模型端点的瞬时压力，它必须是一个要显式打开的
    开关。这条同时锁住"默认 1"和"1 时真的不重叠"。
    """
    assert Config().l4.max_concurrency == 1

    state = {"now": 0, "peak": 0}
    guard = threading.Lock()
    ordered = list(enumerate(_finding(finding_id=f"f{i}") for i in range(4)))

    def _track(_c, f, _d, _l):
        with guard:
            state["now"] += 1
            state["peak"] = max(state["peak"], state["now"])
        time.sleep(0.02)
        with guard:
            state["now"] -= 1
        return (f.finding_id, None)

    monkeypatch.setattr(main_mod, "verify_finding", _track)
    main_mod._verify_all(ctx, ordered, Services(), ctx.degradations)

    assert state["peak"] == 1, f"默认档出现了并发：峰值 {state['peak']}"
