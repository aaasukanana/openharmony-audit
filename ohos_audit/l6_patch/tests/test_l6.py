"""L6 的测试。"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from ohos_audit.core import (
    FALLBACK_LLM_UNAVAILABLE,
    BuildResult,
    Channel,
    CommandResult,
    Config,
    Finding,
    Loc,
    PatchFailure,
    PoCResult,
    PoCStatus,
    Signature,
    ScriptedLLM,
    VerificationResult,
)
from ohos_audit.l6_patch.failure import build_feedback, classify, patch_targets_sink
from ohos_audit.l6_patch.generate import _extract_diff, _normalize_sink_path, format_patch, generate_patch
from ohos_audit.l6_patch.main import PatchInputs, Services, run
from ohos_audit.l6_patch.minimal import count_changed_lines, is_minimal
from ohos_audit.l6_patch.retrieve import rank_examples, retrieve_fixes
from ohos_audit.l6_patch.schema import (
    PatchResults,
    PoCReplayResult,
    RetrievalHit,
)
from ohos_audit.l6_patch.verify import (
    PatchApplyError,
    apply_patch,
    verify,
    verify_against_official,
)

SAMPLE_PATCH = """diff --git a/src/msg.cpp b/src/msg.cpp
--- a/src/msg.cpp
+++ b/src/msg.cpp
@@ -10,3 +10,6 @@ void DecodeMessage(MessageParcel &data) {
     int len = data.ReadInt32();
+    if (len <= 0 || len > MAX_LEN) {
+        return;
+    }
     memcpy(buf, data.ReadBuffer(), len);
 }
"""


def test_count_changed_lines() -> None:
    """只数 +/- 行，不数 diff 头（--- / +++）。"""
    assert count_changed_lines(SAMPLE_PATCH) == 3


# ------------------------------------------------------------------ hunk 头重算
#
# 实测（2026-10-10，mksh CVE-2025-25218 全链路）的原始样本：模型的第 2 次尝试
# 写对了修复（把 ``if (name == NULL)`` 放到 ``hash(name)`` **之前**），但 hunk
# 头声明 ``6/9``、正文只有 ``4/6``。``git apply`` 顺着正文多读两行，读到信封的
# ``2.39.0`` 就报 ``补丁在第 18 行损坏``：一条语义正确的补丁被判
# ``COMPILE_FAILED``，第 3 次尝试收到"补丁损坏"的反馈后**退回**了错的那一版。
# 下面三条锁住"按正文重算"，以及两条不许越界的行为。

#: 头声明的行数**比正文大**：声明 6/9，正文只有 4/6（真实样本，逐字）。
_HEADER_LARGER = """diff --git a/exec.c b/exec.c
--- a/exec.c
+++ b/exec.c
@@ -1167,6 +1167,9 @@ findcom(const char *name, int flags)
 {
 \tstatic struct tbl temp;
+\tif (name == NULL)
+\t\treturn (NULL);
 \tuint32_t h = hash(name);
 \tstruct tbl *tp = NULL, *tbi;
"""

#: 头声明的行数**比正文小**：声明 5/6，正文有 7/8。``+`` 那一行落在头声明之外。
_HEADER_SMALLER = """diff --git a/exec.c b/exec.c
--- a/exec.c
+++ b/exec.c
@@ -1167,5 +1167,6 @@ findcom(const char *name, int flags)
 {
 \tstatic struct tbl temp;
 \tuint32_t h = hash(name);
+\t/* 头声明之外的这一行 */
 \tstruct tbl *tp = NULL, *tbi;
 \t/* insert if not found */
 \tunsigned char insert = Flag(FTRACKALL);
 \t/* for function autoloading */
"""


def _hunk_header(diff: str) -> str:
    return next(line for line in diff.splitlines() if line.startswith("@@"))


def test_patch_path_uses_the_exact_sarif_sink_when_model_adds_a_prefix() -> None:
    diff = "diff --git a/cpp/ohos/exec.c b/cpp/ohos/exec.c\n--- a/cpp/ohos/exec.c\n+++ b/cpp/ohos/exec.c\n@@ -1 +1 @@\n-old\n+new\n"
    fixed = _normalize_sink_path(diff, "exec.c")
    assert "diff --git a/exec.c b/exec.c" in fixed
    assert "--- a/exec.c\n+++ b/exec.c" in fixed
    assert "cpp/ohos" not in fixed
    assert _normalize_sink_path(diff, "other.c") == diff
    assert _normalize_sink_path(diff + diff, "exec.c") == diff + diff


def test_hunk_header_larger_than_its_body_is_recounted() -> None:
    """★ 头比正文大 ⇒ 按正文改账，补丁从"损坏"变成可应用。

    第一性：头里的行数是**冗余记账**（正文决定它，不是它决定正文）。错了不修，
    ``git apply`` 会读到 diff 之外并报"损坏"——一条正确的补丁就此丢掉，而重试
    循环还会从这条反馈里读出"我语法写坏了"再退回上一版。
    """
    diff, recounted = _extract_diff(_HEADER_LARGER)

    assert recounted == 1
    assert _hunk_header(diff) == "@@ -1167,4 +1167,6 @@ findcom(const char *name, int flags)"
    # 正文一个字都不动：修的是账，不是内容。
    assert diff.count("+	if (name == NULL)") == 1
    assert " \tuint32_t h = hash(name);" in diff


def test_hunk_header_smaller_than_its_body_is_recounted() -> None:
    """★ 头比正文小 ⇒ 同样按正文改账，不许信头。

    第一性：账不对时 git 走**启发式** —— 实测这株 mksh 树上它照常整份应用
    （连同落在头声明之外的那一行），最小例子里则报 ``打补丁失败``。也就是说
    "能不能应用、应用出来的是不是模型写的那一份"由 git 决定，产物上看不出来。
    改账之后是确定的。
    """
    diff, recounted = _extract_diff(_HEADER_SMALLER)

    assert recounted == 1
    assert _hunk_header(diff) == "@@ -1167,7 +1167,8 @@ findcom(const char *name, int flags)"
    assert "\t/* 头声明之外的这一行 */" in diff


def test_well_formed_hunk_is_left_byte_for_byte_alone() -> None:
    """账本来就对 ⇒ 一个字节都不改，且报 0（报告里要能看出模型自己写对了）。"""
    diff, recounted = _extract_diff(SAMPLE_PATCH)

    assert recounted == 0
    assert diff == SAMPLE_PATCH


def test_recount_covers_every_file_and_every_hunk() -> None:
    """多文件多 hunk：每个头各算各的，第二个文件的 ``diff --git`` 不被吞掉。"""
    two_files = (
        "diff --git a/a.c b/a.c\n--- a/a.c\n+++ b/a.c\n"
        "@@ -1,3 +1,4 @@\n ctx\n+add\n ctx\n ctx\n"
        "diff --git a/b.c b/b.c\n--- a/b.c\n+++ b/b.c\n"
        "@@ -5,6 +5,9 @@\n-old\n+new\n ctx\n"
    )
    diff, recounted = _extract_diff(two_files)

    assert recounted == 1, "只有第二个 hunk 的账不对（2/2 写成 6/9）"
    assert diff.count("diff --git ") == 2
    assert _hunk_header(diff) == "@@ -1,3 +1,4 @@"
    assert "@@ -5,2 +5,2 @@" in diff


def test_unreadable_body_is_left_to_git_instead_of_guessed_at() -> None:
    """正文里夹了读不懂的行 ⇒ 一个字不改，交给 ``git apply`` 响亮地报错。

    第一性：行数是从正文数出来的。正文读不懂时，"重算"就等于**编**一个行数，
    而编出来的账会让一份谁也没读懂的 diff 通过预检。宁可失败。
    """
    broken = (
        "diff --git a/a.c b/a.c\n--- a/a.c\n+++ b/a.c\n"
        "@@ -1,3 +1,4 @@\n ctx\n这一行既不是上下文也不是增删\n ctx\n"
    )
    diff, recounted = _extract_diff(broken)

    assert recounted == 0
    assert "这一行既不是上下文也不是增删" in diff
    assert "@@ -1,3 +1,4 @@" in diff


def test_no_newline_marker_is_preserved_and_not_counted() -> None:
    """``\\ No newline at end of file`` 保留在正文里，但不计入行数。"""
    diff, recounted = _extract_diff(
        "diff --git a/a.c b/a.c\n--- a/a.c\n+++ b/a.c\n"
        "@@ -1,2 +1,2 @@\n-old\n+new\n ctx\n\\ No newline at end of file\n"
    )

    assert recounted == 0
    assert "\\ No newline at end of file" in diff


def test_omitted_hunk_counts_become_explicit() -> None:
    """``@@ -1 +1 @@``（省略即 1）也要落成显式计数，否则正文一多就无从校验。"""
    diff, recounted = _extract_diff(
        "diff --git a/a.c b/a.c\n--- a/a.c\n+++ b/a.c\n@@ -1 +1 @@\n-old\n+new\n"
    )

    assert recounted == 1
    assert _hunk_header(diff) == "@@ -1,1 +1,1 @@"


def test_minimal_patch_passes() -> None:
    ok, note = is_minimal(SAMPLE_PATCH, Config())
    assert ok, note


def test_large_patch_is_rejected() -> None:
    """★ 改动 200 行的补丁，可操作性远低于改 3 行的。"""
    huge = "\n".join(f"+line {i}" for i in range(200))
    ok, note = is_minimal(huge, Config())
    assert not ok
    assert "超过阈值" in note


def test_failure_classification() -> None:
    assert classify(
        VerificationResult(ok=False, failure=PatchFailure.COMPILE_FAILED)
    ) is PatchFailure.COMPILE_FAILED
    assert classify(
        VerificationResult(ok=False, failure=PatchFailure.POC_STILL_TRIGGERS)
    ) is PatchFailure.POC_STILL_TRIGGERS


def test_unknown_failure_defaults_to_max_attempts() -> None:
    assert classify(VerificationResult(ok=False)) is PatchFailure.MAX_ATTEMPTS


class _BuildService:
    def __init__(self, result: BuildResult) -> None:
        self.result = result
        self.requests = []

    def build(self, request):
        self.requests.append(request)
        return self.result


def _verified_poc() -> PoCResult:
    return PoCResult(
        finding_id="F-1",
        channel=Channel.A_FUZZING,
        status=PoCStatus.VERIFIED,
    )


def test_validator_accepts_official_fix() -> None:
    """★★ 拿官方修复 commit 当标准答案。

    第一性：如果双验证器判官方补丁不通过，是<b>验证器错了</b>。
    这条测试是验证器正确性的唯一锚点。
    """
    svc = _BuildService(BuildResult(status="ok", binary="patched/harness"))
    replayed = []

    def replay(poc, *, patched_binary):
        replayed.append((poc.finding_id, patched_binary))
        return PoCReplayResult(triggered=False, detail="官方补丁阻断了 PoC")

    result = verify_against_official(
        SAMPLE_PATCH,
        _verified_poc(),
        svc,
        repo="communication_ipc",
        commit="a" * 40,
        target="arm64",
        replay_poc=replay,
    )

    assert result.ok
    assert result.failure is None
    assert result.detail == "官方补丁阻断了 PoC"
    assert replayed == [("F-1", "patched/harness")]
    request = svc.requests[0]
    assert request.repo == "communication_ipc"
    assert request.commit == "a" * 40
    assert request.patch == SAMPLE_PATCH


def test_compile_is_prerequisite() -> None:
    """★ 编译失败 + PoC 恰好没触发 ≠ 验证通过。"""
    svc = _BuildService(BuildResult(status="failed"))
    replayed = False

    def replay(_poc, *, patched_binary):
        nonlocal replayed
        del patched_binary
        replayed = True
        return PoCReplayResult(triggered=False)

    result = verify(
        SAMPLE_PATCH,
        _verified_poc(),
        svc,
        repo="communication_ipc",
        commit="HEAD",
        target="arm64",
        replay_poc=replay,
    )

    assert not result.ok
    assert result.failure is PatchFailure.COMPILE_FAILED
    assert not replayed


def test_validator_rejects_patch_when_poc_still_triggers() -> None:
    svc = _BuildService(BuildResult(status="ok", binary="patched/harness"))
    result = verify(
        SAMPLE_PATCH,
        _verified_poc(),
        svc,
        repo="communication_ipc",
        commit="HEAD",
        target="arm64",
        replay_poc=lambda *_args, **_kw: PoCReplayResult(
            triggered=True, detail="仍匹配 heap-buffer-overflow 签名"
        ),
    )

    assert not result.ok
    assert result.failure is PatchFailure.POC_STILL_TRIGGERS
    assert "heap-buffer-overflow" in result.detail


@pytest.mark.parametrize(
    ("patch", "status", "binary", "detail"),
    [
        ("", PoCStatus.VERIFIED, "patched/harness", "补丁为空"),
        (SAMPLE_PATCH, PoCStatus.UNVERIFIED, "patched/harness", "不是 verified"),
        (SAMPLE_PATCH, PoCStatus.VERIFIED, None, "没有可供 PoC 复跑的二进制"),
    ],
)
def test_validator_fails_closed_before_poc_replay(
    patch, status, binary, detail
) -> None:
    svc = _BuildService(BuildResult(status="ok", binary=binary))
    poc = _verified_poc().model_copy(update={"status": status})

    result = verify(
        patch,
        poc,
        svc,
        repo="communication_ipc",
        commit="HEAD",
        target="arm64",
        replay_poc=lambda *_args, **_kw: pytest.fail("不应复跑 PoC"),
    )

    assert not result.ok
    assert detail in result.detail


class _GitRunner:
    def __init__(self, *, fail_at: str = "") -> None:
        self.fail_at = fail_at
        self.calls = []

    def which(self, name):
        return "git" if name == "git" else None

    def run(self, argv, *, cwd=None, timeout=None, env=None):
        del timeout, env
        args = tuple(str(item) for item in argv)
        self.calls.append((args, None if cwd is None else str(cwd)))
        action = (
            "resolve"
            if "rev-parse" in args
            else "clone"
            if "clone" in args
            else "checkout"
            if "checkout" in args
            else "check"
            if "--check" in args
            else "apply"
        )
        if action == "clone":
            Path(args[-1]).mkdir(parents=True)
        return CommandResult(
            argv=args,
            returncode=1 if action == self.fail_at else 0,
            stdout="a" * 40 if action == "resolve" else "",
            stderr="synthetic failure" if action == self.fail_at else "",
        )


def test_apply_patch_uses_isolated_clone_and_preflight(tmp_path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    destination = tmp_path / "patched"
    runner = _GitRunner()

    result = apply_patch(
        SAMPLE_PATCH,
        str(source),
        destination=str(destination),
        runner=runner,
    )

    assert result == str(destination.resolve())
    assert destination.is_dir()
    assert ["clone" in call[0] for call in runner.calls] == [False, True, False, False, False]
    assert "--check" in runner.calls[3][0]
    assert not (tmp_path / ".patched.patch").exists()


def test_apply_patch_rejects_failed_preflight(tmp_path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    runner = _GitRunner(fail_at="check")

    with pytest.raises(PatchApplyError, match="补丁预检失败"):
        apply_patch(SAMPLE_PATCH, str(source), runner=runner)

    assert len(runner.calls) == 4


def _finding() -> Finding:
    return Finding(
        finding_id="F-1",
        repo="communication_ipc",
        query_id="OHOS-IPC-002",
        cwe="CWE-787",
        source=Loc(file="src/msg.cpp", line=8, func="DecodeMessage", code="int len = data.ReadInt32();"),
        sink=Loc(file="src/msg.cpp", line=10, func="DecodeMessage", code="memcpy(buf, in, len);"),
    )


def _hit(**updates) -> RetrievalHit:
    data = {
        "repo": "communication_ipc",
        "commit": "a" * 40,
        "cwe": "CWE-787",
        "module": "src",
        "diff": SAMPLE_PATCH,
    }
    data.update(updates)
    return RetrievalHit(**data)


def test_retrieval_priority_and_cache_are_deterministic(ctx) -> None:
    corpus = [
        _hit(commit="c" * 40, module="other", cwe="CWE-787"),
        _hit(commit="b" * 40, module="src", cwe="CWE-20"),
        _hit(commit="a" * 40, module="src", cwe="CWE-787"),
        _hit(commit="a" * 40, module="src", cwe="CWE-787"),
    ]

    first = retrieve_fixes(ctx, _finding(), k=3, corpus=corpus)
    second = retrieve_fixes(ctx, _finding(), k=3, corpus=list(reversed(corpus)))

    assert [item.commit for item in first] == ["a" * 40, "b" * 40, "c" * 40]
    assert [item.commit for item in second] == ["a" * 40, "b" * 40, "c" * 40]
    assert rank_examples(first) == first


def test_generate_patch_uses_structured_output_and_deterministic_envelope(ctx) -> None:
    llm = ScriptedLLM(
        default=json.dumps(
            {
                "commit_message": "fix ipc length validation",
                "patch": SAMPLE_PATCH,
                "rationale": "reject invalid lengths before memcpy",
            }
        )
    )

    candidate = generate_patch(ctx, _finding(), [_hit()], llm, attempt=2)

    assert candidate.attempt == 2
    assert candidate.line_count == 3
    assert candidate.retrieved_examples == ["a" * 40]
    assert "Subject: [PATCH] fix ipc length validation" in candidate.patch
    assert "diff --git a/src/msg.cpp b/src/msg.cpp" in candidate.patch


def test_generate_patch_rejects_non_diff_output(ctx) -> None:
    llm = ScriptedLLM(
        default=json.dumps(
            {"commit_message": "fix", "patch": "looks good", "rationale": ""}
        )
    )
    with pytest.raises(ValueError, match="diff --git"):
        generate_patch(ctx, _finding(), [], llm)


def test_failure_feedback_is_specific_and_sink_guard_is_fail_closed() -> None:
    compile_feedback = build_feedback(
        VerificationResult(
            ok=False,
            failure=PatchFailure.COMPILE_FAILED,
            detail="unknown type name",
            compile_log_ref="logs/compile.txt",
        ),
        SAMPLE_PATCH,
    )
    trigger_feedback = build_feedback(
        VerificationResult(
            ok=False,
            failure=PatchFailure.POC_STILL_TRIGGERS,
            detail="same ASan signature",
        ),
        SAMPLE_PATCH,
    )

    assert "unknown type name" in compile_feedback
    assert "logs/compile.txt" in compile_feedback
    assert "sink" in trigger_feedback
    assert patch_targets_sink(
        SAMPLE_PATCH,
        _verified_poc(),
        sink_file="src/msg.cpp",
        sink_func="DecodeMessage",
    )
    assert not patch_targets_sink(
        SAMPLE_PATCH,
        _verified_poc(),
        sink_file="src/other.cpp",
        sink_func="DecodeMessage",
    )


def test_batch_closes_generation_validation_and_artifact_loop(ctx) -> None:
    llm = ScriptedLLM(
        default=json.dumps(
            {
                "commit_message": "fix ipc length validation",
                "patch": SAMPLE_PATCH,
                "rationale": "minimal guard",
            }
        )
    )
    build = _BuildService(BuildResult(status="ok", binary="patched/harness"))
    result = run(
        ctx,
        PatchInputs(
            poc_results=[_verified_poc()],
            findings=[_finding()],
            retrieval_corpus=[_hit()],
        ),
        Services(
            llm=llm,
            build=build,
            replay_poc=lambda *_args, **_kw: PoCReplayResult(triggered=False),
        ),
    )

    output = ctx.store.get_json(result.artifacts["patch_results"], PatchResults)
    assert output.items[0].status == "verified"
    assert output.items[0].attempts == 1
    assert output.items[0].reused_poc == _verified_poc().poc_dir
    assert result.metrics.extra["verified"] == 1.0
    assert ctx.store.get_text(result.artifacts["patch:F-1"]).startswith("From ")


def test_recounted_header_is_visible_in_the_product(ctx) -> None:
    """★ 改过账的补丁，产物里要**看得出**改过。

    第一性：``PatchResult.patch`` 是模型输出的修订版。丢了 ``recounted_hunks``，
    读产物的人分不清"模型自己写对了"与"我们替它改对了"——于是"模型常写坏
    hunk 头"这个可改的毛病既看不见、也数不出来，而它恰恰是能靠改 prompt 收敛的。
    """
    wrong = SAMPLE_PATCH.replace("@@ -10,3 +10,6 @@", "@@ -10,4 +10,7 @@")
    llm = ScriptedLLM(
        default=json.dumps(
            {"commit_message": "guard len", "patch": wrong, "rationale": ""}
        )
    )
    result = run(
        ctx,
        PatchInputs(
            poc_results=[_verified_poc()],
            findings=[_finding()],
            retrieval_corpus=[_hit()],
        ),
        Services(
            llm=llm,
            build=_BuildService(BuildResult(status="ok", binary="patched/harness")),
            replay_poc=lambda *_args, **_kw: PoCReplayResult(triggered=False),
        ),
    )

    output = ctx.store.get_json(result.artifacts["patch_results"], PatchResults)
    assert output.items[0].status == "verified"
    assert output.items[0].recounted_hunks == 1
    assert "@@ -10,3 +10,6 @@" in output.items[0].patch
    assert result.metrics.extra["recounted"] == 1.0


def test_a_self_consistent_header_reports_zero_recounts(ctx) -> None:
    """模型自己写对了账 ⇒ 报 0，别把"我们改动过"当成常态。"""
    llm = ScriptedLLM(
        default=json.dumps(
            {"commit_message": "guard len", "patch": SAMPLE_PATCH, "rationale": ""}
        )
    )
    result = run(
        ctx,
        PatchInputs(
            poc_results=[_verified_poc()],
            findings=[_finding()],
            retrieval_corpus=[_hit()],
        ),
        Services(
            llm=llm,
            build=_BuildService(BuildResult(status="ok", binary="patched/harness")),
            replay_poc=lambda *_args, **_kw: PoCReplayResult(triggered=False),
        ),
    )

    output = ctx.store.get_json(result.artifacts["patch_results"], PatchResults)
    assert output.items[0].recounted_hunks == 0
    assert result.metrics.extra["recounted"] == 0.0


class _SequenceLLM:
    model_id = "sequence"

    def __init__(self, patches: list[str]) -> None:
        self.patches = iter(patches)
        self.prompts: list[str] = []

    def complete(self, _prompt, *, system=""):  # noqa: ARG002
        raise AssertionError("structured output required")

    def complete_structured(self, prompt, schema, *, system="", cache_system=False):
        del system, cache_system
        self.prompts.append(prompt)
        return schema(
            commit_message="fix ipc bounds",
            patch=next(self.patches),
            rationale="minimal",
        )


def test_batch_retries_large_patch_with_typed_feedback(ctx) -> None:
    huge = SAMPLE_PATCH + "\n" + "\n".join(f"+extra_{i}" for i in range(60))
    llm = _SequenceLLM([huge, SAMPLE_PATCH])
    result = run(
        ctx,
        PatchInputs(
            poc_results=[_verified_poc()],
            findings=[_finding()],
            retrieval_corpus=[_hit()],
        ),
        Services(
            llm=llm,
            build=_BuildService(BuildResult(status="ok", binary="patched/harness")),
            replay_poc=lambda *_args, **_kw: PoCReplayResult(triggered=False),
        ),
    )

    output = ctx.store.get_json(result.artifacts["patch_results"], PatchResults)
    assert output.items[0].status == "verified"
    assert output.items[0].attempts == 2
    assert "【补丁过大】" in llm.prompts[1]


def test_batch_can_require_clean_l2_rescan(ctx) -> None:
    ctx.cfg.l6.rescan_after_patch = True
    llm = _SequenceLLM([SAMPLE_PATCH, SAMPLE_PATCH])
    scans = iter([(False, "new CWE-20 finding"), (True, "clean")])
    result = run(
        ctx,
        PatchInputs(
            poc_results=[_verified_poc()],
            findings=[_finding()],
            retrieval_corpus=[_hit()],
        ),
        Services(
            llm=llm,
            build=_BuildService(BuildResult(status="ok", binary="patched/harness")),
            replay_poc=lambda *_args, **_kw: PoCReplayResult(triggered=False),
            rescan_patch=lambda _finding, _patch: next(scans),
        ),
    )

    output = ctx.store.get_json(result.artifacts["patch_results"], PatchResults)
    assert output.items[0].status == "verified"
    assert output.items[0].attempts == 2
    assert "【回归扫描失败】" in llm.prompts[1]


def test_batch_gives_up_explicitly_when_dependency_is_missing(ctx) -> None:
    result = run(
        ctx,
        PatchInputs(poc_results=[_verified_poc()], findings=[_finding()]),
        Services(),
    )
    output = ctx.store.get_json(result.artifacts["patch_results"], PatchResults)
    assert output.items[0].status == "give_up"
    assert "缺少 L6 运行依赖" in output.items[0].verification.detail


def test_verify_materializes_patch_before_build(tmp_path) -> None:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    original = """void DecodeMessage(MessageParcel &data) {
    int len = data.ReadInt32();
    memcpy(buf, data.ReadBuffer(), len);
}
"""
    (repo / "src" / "msg.cpp").write_text(original, encoding="utf-8")
    git = "git"
    subprocess.run([git, "init", "-q", str(repo)], check=True)
    subprocess.run([git, "-C", str(repo), "add", "src/msg.cpp"], check=True)
    subprocess.run(
        [git, "-C", str(repo), "-c", "user.name=test", "-c", "user.email=test@example.com", "commit", "-qm", "base"],
        check=True,
    )
    patch = format_patch("fix ipc length validation", """diff --git a/src/msg.cpp b/src/msg.cpp
--- a/src/msg.cpp
+++ b/src/msg.cpp
@@ -1,4 +1,7 @@
 void DecodeMessage(MessageParcel &data) {
     int len = data.ReadInt32();
+    if (len <= 0 || len > MAX_LEN) {
+        return;
+    }
     memcpy(buf, data.ReadBuffer(), len);
 }
""")

    class InspectBuild:
        def __init__(self) -> None:
            self.request = None
            self.content = ""

        def build(self, request):
            self.request = request
            self.content = (Path(request.source_root) / "src" / "msg.cpp").read_text(encoding="utf-8")
            return BuildResult(status="ok", binary="patched/harness")

    build = InspectBuild()
    result = verify(
        patch,
        _verified_poc(),
        build,
        repo="communication_ipc",
        commit="HEAD",
        target="arm64",
        replay_poc=lambda *_args, **_kw: PoCReplayResult(triggered=False),
        source_root=str(repo),
    )

    assert result.ok
    assert "MAX_LEN" in build.content
    assert "MAX_LEN" not in (repo / "src" / "msg.cpp").read_text(encoding="utf-8")
    assert build.request.patch is None
    assert Path(build.request.source_root) != repo


# ---------------------------------------------------------------- 模型缺席具名化（M1）


def _unverified_poc() -> PoCResult:
    return PoCResult(
        finding_id="F-1", channel=Channel.A_FUZZING, status=PoCStatus.GIVE_UP
    )


def test_run_records_named_llm_absence_when_a_poc_is_verified(ctx) -> None:
    """★ 有已验证 PoC 却没有模型 → 记一条**整层**具名降级（四种故障可分辨）。"""
    result = run(
        ctx,
        PatchInputs(poc_results=[_verified_poc()], findings=[_finding()]),
        Services(llm=None, llm_unavailable_reason="no_credentials: 未配置凭据"),
    )
    hits = [d for d in result.degradations if d.fallback == FALLBACK_LLM_UNAVAILABLE]
    assert len(hits) == 1
    assert "no_credentials" in hits[0].error
    assert hits[0].layer == "L6"


def test_run_does_not_blame_llm_when_no_poc_verified(ctx) -> None:
    """没有已验证 PoC 时，L6 的 give_up 成因在上游（PoC 未验证），不是缺模型。

    第一性：本层生成补丁的前置是"有一条已验证 PoC"，``_patch_one`` 第一句就
    按 ``is_verified`` 短路。此时记"未接入 LLM"会把报告读偏到模型侧。
    """
    result = run(
        ctx,
        PatchInputs(poc_results=[_unverified_poc()], findings=[_finding()]),
        Services(llm=None, llm_unavailable_reason="no_credentials: 未配置凭据"),
    )
    assert not [
        d for d in result.degradations if d.fallback == FALLBACK_LLM_UNAVAILABLE
    ]


# ------------------------------------- 按 PoC 自己的产物重建（通道 A 的判据载体）

_IPC_SOURCE = """void DecodeMessage(MessageParcel &data) {
    int len = data.ReadInt32();
    memcpy(buf, data.ReadBuffer(), len);
}
"""

_IPC_PATCH = """diff --git a/src/msg.cpp b/src/msg.cpp
--- a/src/msg.cpp
+++ b/src/msg.cpp
@@ -1,4 +1,7 @@
 void DecodeMessage(MessageParcel &data) {
     int len = data.ReadInt32();
+    if (len <= 0 || len > MAX_LEN) {
+        return;
+    }
     memcpy(buf, data.ReadBuffer(), len);
 }
"""


def _git_repo(tmp_path) -> Path:
    """一棵最小可用 git 树 —— ``verify`` 要在它上面建隔离克隆再打补丁。"""
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "msg.cpp").write_text(_IPC_SOURCE, encoding="utf-8")
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "src/msg.cpp"], check=True)
    subprocess.run(
        [
            "git", "-C", str(repo),
            "-c", "user.name=test", "-c", "user.email=test@example.com",
            "commit", "-qm", "base",
        ],
        check=True,
    )
    return repo


def test_rebuild_artifact_replaces_the_repo_product(tmp_path) -> None:
    """★ 通道 A：判据载体是 harness 二进制，不是仓库产品。

    第一性：``BuildService`` 建的是仓库自己的产品，而这条 PoC 当初跑的是 L4
    编出来的 harness —— 两者不是同一个程序。拿仓库产品的行为去说"补丁把
    PoC 关掉了"，证明的是另一件事，而产物上完全看不出来。所以重建回调在场
    时，``svc.build`` **一次都不该被调用**（下面用 ``_BuildService`` 的
    ``requests`` 为空来钉死这一点，而不是只看结果 ok）。
    """
    repo = _git_repo(tmp_path)
    svc = _BuildService(BuildResult(status="ok", binary="never/asked"))
    seen: list[tuple[str, str]] = []
    staged: list[str] = []

    def rebuild(poc, finding, source_root):
        seen.append((finding.finding_id, str(source_root)))
        # 补丁树活在 ``verify`` 的临时目录里，返回时就被删了 —— 现场必须在
        # 回调里读。
        staged.append((Path(source_root) / "src" / "msg.cpp").read_text(encoding="utf-8"))
        return True, str(tmp_path / "harness_patched"), ""

    result = verify(
        format_patch("fix ipc length validation", _IPC_PATCH),
        _verified_poc(),
        svc,
        repo="communication_ipc",
        commit="HEAD",
        target="arm64",
        replay_poc=lambda *_a, **_kw: PoCReplayResult(triggered=False),
        source_root=str(repo),
        finding=_finding(),
        rebuild_artifact=rebuild,
    )

    assert result.ok
    assert svc.requests == [], "重建回调在场时不得再建仓库产品"
    assert [item[0] for item in seen] == ["F-1"], "重建必须拿到 finding 自己的 id"
    # 重建的那棵树是**打过补丁的**，且原树一个字节都没动。
    assert "MAX_LEN" in staged[0]
    assert (repo / "src" / "msg.cpp").read_text(encoding="utf-8") == _IPC_SOURCE


def test_rebuild_failure_is_reported_as_compile_failed(tmp_path) -> None:
    """重建失败 = 编译失败，且话术里是**编译器那句**而不是最后一行。

    第一性：报最后一行会给读者 ``clang: error: no input files`` 这类没有主语
    的总结，把真正的 ``undefined reference to 'shf_iob'`` 压在后面 —— 那是
    补丁作者唯一需要的一句。见 ``verify._salient``。
    """
    repo = _git_repo(tmp_path)
    error = (
        "/usr/bin/ld: harness.o: in function `findcom':\n"
        "exec.c:(.text+0x1f): undefined reference to `hash'\n"
        "clang: error: linker command failed with exit code 1\n"
    )

    result = verify(
        format_patch("fix ipc length validation", _IPC_PATCH),
        _verified_poc(),
        _BuildService(BuildResult(status="ok", binary="x")),
        repo="communication_ipc",
        commit="HEAD",
        target="arm64",
        replay_poc=lambda *_a, **_kw: PoCReplayResult(triggered=False),
        source_root=str(repo),
        finding=_finding(),
        rebuild_artifact=lambda *_a, **_kw: (False, "", error),
    )

    assert not result.ok
    assert result.failure is PatchFailure.COMPILE_FAILED
    assert "undefined reference to `hash'" in result.detail
    assert "linker command failed" not in result.detail


def test_rebuild_ok_still_runs_the_original_judgement(tmp_path) -> None:
    """重建成功也要复跑原判据 —— 只判"编过了"会把补丁当成已验证。

    这条钉的是合流点：两条路（``svc.build`` / ``rebuild_artifact``）走的是
    **同一个** ``_check_binary``，所以 PoC 仍然触发时必须同样判
    ``POC_STILL_TRIGGERS``。
    """
    repo = _git_repo(tmp_path)
    result = verify(
        format_patch("fix ipc length validation", _IPC_PATCH),
        _verified_poc(),
        _BuildService(BuildResult(status="ok", binary="x")),
        repo="communication_ipc",
        commit="HEAD",
        target="arm64",
        replay_poc=lambda *_a, **_kw: PoCReplayResult(
            triggered=True, detail="ASan: heap-buffer-overflow", error_type="heap-buffer-overflow"
        ),
        source_root=str(repo),
        finding=_finding(),
        rebuild_artifact=lambda *_a, **_kw: (True, str(tmp_path / "h"), ""),
    )

    assert not result.ok
    assert result.failure is PatchFailure.POC_STILL_TRIGGERS
    assert result.error_type == "heap-buffer-overflow"


def test_rebuild_artifact_without_finding_falls_back_to_build(tmp_path) -> None:
    """只给了回调、没给 finding ⇒ 退回 ``svc.build``，不留半截状态。

    第一性：回调要拿 finding 才能取到这条 PoC 的 harness 与编译参数。缺了它
    只能走旧路；若此时仍调回调，会把 ``None`` 传进 L4，症状是重建出一份
    **别的** finding 的产物 —— 而那看起来是成功。
    """
    repo = _git_repo(tmp_path)
    svc = _BuildService(BuildResult(status="ok", binary="x"))

    result = verify(
        format_patch("fix ipc length validation", _IPC_PATCH),
        _verified_poc(),
        svc,
        repo="communication_ipc",
        commit="HEAD",
        target="arm64",
        replay_poc=lambda *_a, **_kw: PoCReplayResult(triggered=False),
        source_root=str(repo),
        rebuild_artifact=lambda *_a, **_kw: pytest.fail("缺 finding 时不得调用回调"),
    )

    assert result.ok
    assert len(svc.requests) == 1


def test_channel_b_poc_does_not_go_through_the_harness_rebuilder(tmp_path) -> None:
    """★★ 通道 B 的判据载体就是仓库产品 —— 不能拿 harness 重建器去重建它。

    第一性：重建器（:class:`RebuildArtifact`）存在的理由是**通道 A 的判据载体
    不是仓库产品**。通道 B 的 ``poc_dir`` 里放的是触发源码，没有 harness，
    重建必然失败；而失败会被报成 ``COMPILE_FAILED`` —— 一个本来能在
    ``svc.build`` 下验过的通道 B 补丁被"没有 harness 源码"判死，错在最贵的一种
    方向上（好补丁被判失败 → 去改没问题的生成器 prompt）。

    回调在场只说明这条路**可用**，不等于对这条 PoC **适用**。
    """
    repo = _git_repo(tmp_path)
    svc = _BuildService(BuildResult(status="ok", binary="built/repo-product"))
    poc = _verified_poc().model_copy(update={"channel": Channel.B_DIFFERENTIAL})
    replayed: list[str] = []

    def rebuild(*_a, **_kw):
        pytest.fail("通道 B 的 PoC 不得走 harness 重建器")

    def replay(_poc, *, patched_binary):
        replayed.append(patched_binary)
        return PoCReplayResult(triggered=False)

    result = verify(
        format_patch("fix ipc length validation", _IPC_PATCH),
        poc,
        svc,
        repo="communication_ipc",
        commit="HEAD",
        target="arm64",
        replay_poc=replay,
        source_root=str(repo),
        finding=_finding(),
        rebuild_artifact=rebuild,
        corroboration_opt_level="-O0",
    )

    assert result.ok
    assert len(svc.requests) == 1, "通道 B 必须走 svc.build"
    assert replayed == ["built/repo-product"], "复跑的必须是仓库产品的二进制"
    # 复核是"重建 harness"那条路的附属品，通道 B 上不该凭空多跑一次。
    assert len(replayed) == 1


def test_corroboration_rejects_a_patch_that_only_holds_under_optimization(
    tmp_path,
) -> None:
    """★ 判据档位上的"补丁后不崩"可以来自编译器 —— 第二个档位必须能拆穿它。

    实测（2026-10-10，mksh CVE-2025-25218）：补丁把 ``if (name == NULL)``
    写在 ``hash(name)`` **之后**，而 ``hash`` 在该仓声明为 ``ATTRIBUTE_PURE``。
    早退让它的返回值成了死值，clang 把整条 ``findcom(NULL, …)`` 调用删了 ——
    于是 ``-O1`` 下"不崩"，``-O0`` 下与漏洞版逐字节相同地崩在
    ``hash var.c:1755 ← findcom exec.c:1171``。这条用例钉住"复核档位触发 ⇒
    不通过"，并把话说成生成器能用的反馈。
    """
    repo = _git_repo(tmp_path)
    levels: list[str] = []
    replay_patch: list[str] = []

    def rebuild(poc, finding, source_root, opt_level="-O1"):
        levels.append(opt_level)
        return True, str(tmp_path / f"harness-{opt_level}"), ""

    def replay(poc, *, patched_binary):
        replay_patch.append(patched_binary)
        triggered = patched_binary.endswith("-O0")
        return PoCReplayResult(
            triggered=triggered,
            detail="SEGV in hash" if triggered else "",
            error_type="SEGV" if triggered else "",
        )

    result = verify(
        format_patch("fix ipc length validation", _IPC_PATCH),
        _verified_poc(),
        _BuildService(BuildResult(status="ok", binary="never/asked")),
        repo="communication_ipc",
        commit="HEAD",
        target="arm64",
        replay_poc=replay,
        source_root=str(repo),
        finding=_finding(),
        rebuild_artifact=rebuild,
        corroboration_opt_level="-O0",
    )

    assert levels == ["-O1", "-O0"], "复查必须换档位重编，而不是重放同一个二进制"
    assert replay_patch == [str(tmp_path / "harness--O1"), str(tmp_path / "harness--O0")]
    assert not result.ok
    assert result.failure is PatchFailure.POC_STILL_TRIGGERS
    assert "-O0" in result.detail
    assert "只在优化后有效" in result.detail
    assert result.error_type == "SEGV", "复核那一刻的错误类型要留下，否则读者不知道崩在哪"


def test_corroboration_passes_and_says_what_was_checked(tmp_path) -> None:
    """两个档位都不触发才算数；通过时把复核写进 ``detail``。

    第一性：``detail`` 是复现者唯一能看到的现场记录。"补丁后编译通过，
    原始 PoC 不再触发"在没有复核时与有复核时是同一句话 —— 而两者证明的
    东西不同（后者排除了"编译器让出来的不崩"）。
    """
    repo = _git_repo(tmp_path)
    levels: list[str] = []

    def rebuild(poc, finding, source_root, opt_level="-O1"):
        levels.append(opt_level)
        return True, str(tmp_path / f"harness-{opt_level}"), ""

    result = verify(
        format_patch("fix ipc length validation", _IPC_PATCH),
        _verified_poc(),
        _BuildService(BuildResult(status="ok", binary="never/asked")),
        repo="communication_ipc",
        commit="HEAD",
        target="arm64",
        replay_poc=lambda *_a, **_kw: PoCReplayResult(triggered=False),
        source_root=str(repo),
        finding=_finding(),
        rebuild_artifact=rebuild,
        corroboration_opt_level="-O0",
    )

    assert levels == ["-O1", "-O0"]
    assert result.ok
    assert "-O0" in result.detail
    assert "复核" in result.detail


def test_corroboration_build_failure_fails_closed(tmp_path) -> None:
    """复核重建不出来 ⇒ 判失败，不是"那就当原来的算数"。

    第一性：复核的全部意义是多一条独立证据。拿不到证据时唯一诚实的结论是
    "还没有"，而放宽成通过会**恰好**在"补丁依赖优化、复核编不过"这个组合上
    放行 —— 那正是复核要拦的那一类。
    """
    repo = _git_repo(tmp_path)
    error = "exec.c:1171:5: error: use of undeclared identifier 'name'\n"
    levels: list[str] = []

    def rebuild(poc, finding, source_root, opt_level="-O1"):
        levels.append(opt_level)
        if opt_level == "-O0":
            return False, "", error
        return True, str(tmp_path / "harness-O1"), ""

    result = verify(
        format_patch("fix ipc length validation", _IPC_PATCH),
        _verified_poc(),
        _BuildService(BuildResult(status="ok", binary="never/asked")),
        repo="communication_ipc",
        commit="HEAD",
        target="arm64",
        replay_poc=lambda *_a, **_kw: PoCReplayResult(triggered=False),
        source_root=str(repo),
        finding=_finding(),
        rebuild_artifact=rebuild,
        corroboration_opt_level="-O0",
    )

    assert levels == ["-O1", "-O0"]
    assert not result.ok
    assert result.failure is PatchFailure.COMPILE_FAILED
    assert "-O0" in result.detail
    assert "use of undeclared identifier 'name'" in result.detail


def test_corroboration_replay_failure_fails_closed(tmp_path) -> None:
    """复核复跑抛异常 ⇒ 同样判失败，且异常类型要留在话术里。"""
    repo = _git_repo(tmp_path)

    def rebuild(poc, finding, source_root, opt_level="-O1"):
        return True, str(tmp_path / f"harness-{opt_level}"), ""

    def replay(poc, *, patched_binary):
        if patched_binary.endswith("-O0"):
            raise RuntimeError("容器不可达")
        return PoCReplayResult(triggered=False)

    result = verify(
        format_patch("fix ipc length validation", _IPC_PATCH),
        _verified_poc(),
        _BuildService(BuildResult(status="ok", binary="never/asked")),
        repo="communication_ipc",
        commit="HEAD",
        target="arm64",
        replay_poc=replay,
        source_root=str(repo),
        finding=_finding(),
        rebuild_artifact=rebuild,
        corroboration_opt_level="-O0",
    )

    assert not result.ok
    assert "-O0" in result.detail
    assert "RuntimeError" in result.detail


def test_no_corroboration_level_keeps_the_old_single_build_path(tmp_path) -> None:
    """没给复核档位 ⇒ 只编一次、只跑一次，``detail`` 一字不改。

    这条钉的是"复核是加法"：它不能悄悄改变原有判据的话术，否则 L7 报告里
    同一条结论会在两个版本间对不上。
    """
    repo = _git_repo(tmp_path)
    levels: list[str] = []

    def rebuild(poc, finding, source_root, opt_level="-O1"):
        levels.append(opt_level)
        return True, str(tmp_path / "harness-O1"), ""

    result = verify(
        format_patch("fix ipc length validation", _IPC_PATCH),
        _verified_poc(),
        _BuildService(BuildResult(status="ok", binary="never/asked")),
        repo="communication_ipc",
        commit="HEAD",
        target="arm64",
        replay_poc=lambda *_a, **_kw: PoCReplayResult(triggered=False),
        source_root=str(repo),
        finding=_finding(),
        rebuild_artifact=rebuild,
    )

    assert levels == ["-O1"]
    assert result.ok
    assert result.detail == "补丁后编译通过，原始 PoC 不再触发"


def test_corroboration_is_skipped_when_the_patch_already_failed(tmp_path) -> None:
    """判据档位上就已经触发 ⇒ 不浪费一次复核编译，结论也不被复核改写。

    第一性：复核回答的是"这个'不崩'可信吗"。已经崩了就不存在这个问题，
    再编一次只是白花一分钟，而且会让失败原因从"补丁没修好"漂成复核那一句。
    """
    repo = _git_repo(tmp_path)
    levels: list[str] = []

    def rebuild(poc, finding, source_root, opt_level="-O1"):
        levels.append(opt_level)
        return True, str(tmp_path / f"harness-{opt_level}"), ""

    result = verify(
        format_patch("fix ipc length validation", _IPC_PATCH),
        _verified_poc(),
        _BuildService(BuildResult(status="ok", binary="never/asked")),
        repo="communication_ipc",
        commit="HEAD",
        target="arm64",
        replay_poc=lambda *_a, **_kw: PoCReplayResult(
            triggered=True, detail="SEGV", error_type="SEGV"
        ),
        source_root=str(repo),
        finding=_finding(),
        rebuild_artifact=rebuild,
        corroboration_opt_level="-O0",
    )

    assert levels == ["-O1"]
    assert not result.ok
    assert result.failure is PatchFailure.POC_STILL_TRIGGERS
    assert result.detail == "SEGV"


def test_l6_hands_the_corroboration_level_to_verify(ctx, monkeypatch) -> None:
    """接线：``Services.corroboration_opt_level`` 必须真的落到 ``verify`` 上。

    第一性：这一段是"整条复核缺席"的唯一缺口 —— 参数一路都对，``main.run``
    忘了透传就等于没做，而 ``verify`` 的单元测试全绿。所以钉在 ``run`` 调
    ``verify`` 的那一刻，而不是钉在 ``verify`` 自己的签名上。
    """
    import ohos_audit.l6_patch.main as l6main

    seen: list[str] = []
    real = l6main.verify

    def spy(*args, **kwargs):
        seen.append(kwargs.get("corroboration_opt_level", ""))
        return real(*args, **kwargs)

    monkeypatch.setattr(l6main, "verify", spy)
    run(
        ctx,
        PatchInputs(
            poc_results=[_verified_poc()],
            findings=[_finding()],
            retrieval_corpus=[_hit()],
        ),
        Services(
            llm=_SequenceLLM([SAMPLE_PATCH]),
            build=_BuildService(BuildResult(status="ok", binary="patched/harness")),
            replay_poc=lambda *_args, **_kw: PoCReplayResult(triggered=False),
            corroboration_opt_level="-O0",
        ),
    )

    assert seen == ["-O0"]


def test_salient_prefers_the_first_real_error() -> None:
    """``_salient`` 取**编译器打印顺序里**第一句带 error 标记的行。

    链接失败时 ``ld: … undefined reference`` 在前、``clang: error: linker
    command failed`` 在后。按标记种类先挑 ``error:`` 会稳定挑中后面那句
    没用的总结 —— 这条用例就是钉这个顺序。
    """
    from ohos_audit.l6_patch.verify import _salient

    assert _salient(
        "x.c:1:10: fatal error: 'sh.h' file not found\n1 error generated.\n"
    ) == "x.c:1:10: fatal error: 'sh.h' file not found"
    assert "undefined reference" in _salient(
        "ld: harness.o: in function `findcom':\n"
        "exec.c:(.text+0x1f): undefined reference to `hash'\n"
        "clang: error: linker command failed with exit code 1\n"
    )
    assert _salient("") == "（编译器没有输出）"
    assert _salient("\n\n") == "（编译器没有输出）"
    assert _salient("warning: unused\nnote: something\n") == "note: something"


# ---------------------------------------------------------------- PoC 证据进 prompt


def _anchored_poc(**updates) -> PoCResult:
    """一条像模像样的通道 A 判据：崩点与报告 sink **不在同一个函数**。"""
    data = {
        "finding_id": "F-1",
        "cwe": "CWE-476",
        "channel": Channel.A_FUZZING,
        "status": PoCStatus.VERIFIED,
        "stable_runs": 6,
        "poc_dir": "poc/F-1",
        "expected_signature": Signature(
            error_type="SEGV", func="findcom", line=1170, symbolized=True
        ),
        "actual_signature": Signature(
            error_type="SEGV", func="hash", line=1755, symbolized=True
        ),
        "impact_proof": (
            "kind: memory_corruption\n"
            "observable: ==1==ERROR: AddressSanitizer: SEGV on unknown address 0x0"
        ),
    }
    data.update(updates)
    return PoCResult(**data)


def _write_harness(ctx, source: str, name: str = "harness.c") -> None:
    root = Path(ctx.workspace.run_dir) / "poc" / "F-1"
    root.mkdir(parents=True, exist_ok=True)
    (root / name).write_text(source, encoding="utf-8")


_HARNESS = """#include "exec.c"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	tp = findcom(NULL, FC_PATH);
	return 0;
}
"""


def test_poc_context_hands_the_generator_the_crash_it_must_kill(ctx) -> None:
    """★★ 生成器必须看到**实测崩点**与**复现器**，否则只能对着 sink 猜根因。

    第一性：``verify`` 判"补丁修没修好"靠的就是 ``poc_dir`` 里那份 harness
    重建产物后的行为。验证器读的判据，生成器看不到 —— 实测里模型三次都把
    根因猜成了"ktenter 返回 NULL 时 tp 未判空"，而崩溃实际发生在被调用的
    ``hash`` 里，补丁打在 tp 上复跑照崩。
    """
    from ohos_audit.l6_patch.main import _poc_context

    _write_harness(ctx, _HARNESS)

    text, sources = _poc_context(ctx, _anchored_poc())

    assert "SEGV @ hash:1755" in text  # 实测崩点
    assert "SEGV @ findcom:1170" in text  # 报告的 sink
    assert "findcom(NULL, FC_PATH)" in text  # 复现器源码
    assert "AddressSanitizer: SEGV" in text  # sanitizer 原文
    assert "崩在 sink 调用的下一层" in text  # 结论性的那句提示
    assert sources == ["signature", "impact_proof", "harness:poc/F-1/harness.c"]


def test_poc_context_does_not_invent_a_reproducer_that_is_not_there(ctx) -> None:
    """harness 不在了就只给运行期证据，并**如实记** ``harness:missing``。

    第一性：标签决定这段 prompt 是被当作"照复现器写的"还是"照签名推的"。
    少了 harness 却仍标着有，等于给产物挂了一份不存在的证据。
    """
    from ohos_audit.l6_patch.main import _poc_context

    text, sources = _poc_context(ctx, _anchored_poc(poc_dir="poc/nope"))

    assert "SEGV @ hash:1755" in text
    assert "```c" not in text
    assert sources == ["signature", "impact_proof", "harness:missing"]


def test_poc_context_refuses_a_poc_dir_that_escapes_the_run_dir(ctx, tmp_path) -> None:
    """越界读与"文件没了"分开记：前者是产物被污染的征兆。"""
    from ohos_audit.l6_patch.main import _poc_context

    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "harness.c").write_text("/* 别人的 harness */\n", encoding="utf-8")

    text, sources = _poc_context(ctx, _anchored_poc(poc_dir="../../outside"))

    assert "别人的 harness" not in text
    assert sources[-1] == "harness:escapes_run_dir"


def test_poc_context_carries_the_patch_under_test_on_every_retry(ctx) -> None:
    """同一条 PoC 的证据在每一轮重试里都带上，且不随失败反馈漂移。

    第一性：重试只在 feedback 里加"上一轮为什么没过"。若第 2 轮起证据变薄，
    模型会在更少的信息下改补丁 —— 而产物上看不出来是哪一轮少给了什么。
    """
    from ohos_audit.l6_patch.main import _poc_context

    _write_harness(ctx, _HARNESS)
    first, first_sources = _poc_context(ctx, _anchored_poc())
    again, again_sources = _poc_context(ctx, _anchored_poc())

    assert first == again
    assert first_sources == again_sources


def test_generate_patch_puts_the_poc_evidence_into_the_prompt(ctx) -> None:
    """证据要真的进 prompt，并且**记进候选产物**（``evidence_sources``）。"""
    llm = ScriptedLLM(
        default=json.dumps(
            {"commit_message": "guard null name", "patch": SAMPLE_PATCH, "rationale": ""}
        )
    )
    _write_harness(ctx, _HARNESS)
    from ohos_audit.l6_patch.main import _poc_context

    text, sources = _poc_context(ctx, _anchored_poc())
    candidate = generate_patch(
        ctx,
        _finding(),
        [],
        llm,
        source_context="void DecodeMessage(void) {}",
        poc_context=text,
        evidence_sources=tuple(sources),
    )

    assert "SEGV @ hash:1755" in llm.calls[0]
    assert "findcom(NULL, FC_PATH)" in llm.calls[0]
    assert candidate.evidence_sources == sources


def test_generate_patch_without_poc_evidence_says_nothing_about_one(ctx) -> None:
    """没给证据时 prompt 里不能凭空出现"已复现"的说法。"""
    llm = ScriptedLLM(
        default=json.dumps(
            {"commit_message": "fix", "patch": SAMPLE_PATCH, "rationale": ""}
        )
    )

    candidate = generate_patch(ctx, _finding(), [], llm)

    assert "已经用可执行 PoC 复现" not in llm.calls[0]
    assert candidate.evidence_sources == []


def test_crash_only_replay_requires_standard_gate(tmp_path) -> None:
    """A stable harness crash may test a patch, while retaining its candidate label."""
    repo = _git_repo(tmp_path)
    poc = _verified_poc().model_copy(update={
        "status": PoCStatus.CRASH_OBSERVED,
        "cwe": "CWE-787",
        "poc_dir": "poc/F-1",
        "actual_signature": Signature(error_type="heap-buffer-overflow", func="DecodeMessage", line=17),
    })
    svc = _BuildService(BuildResult(status="ok", binary="unused"))
    kwargs = dict(
        repo="communication_ipc", commit="HEAD", target="arm64",
        replay_poc=lambda *_a, **_kw: PoCReplayResult(triggered=False),
        source_root=str(repo), finding=_finding(),
        rebuild_artifact=lambda *_a, **_kw: (True, str(tmp_path / "harness"), ""),
    )
    patch = format_patch("fix ipc length validation", _IPC_PATCH)
    denied = verify(patch, poc, svc, **kwargs)
    admitted = verify(patch, poc, svc, allow_crash_only=True, **kwargs)
    assert not denied.ok and "crash_observed" in denied.detail
    assert admitted.ok and svc.requests == []
