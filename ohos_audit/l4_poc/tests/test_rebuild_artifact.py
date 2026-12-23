"""``rebuild_poc_artifact`` 的输入闸门。

第一性：这一路是 L6 判"补丁到底修没修好"的**唯一**判据来源。它在拿不出产物
时的正确行为是**明确失败**，而不是返回一个空二进制让调用方"没看到崩溃所以
算通过"——那种通过是从"我们编不出来"里长出来的，产物上完全看不出来。
所以下面的用例大半在钉"什么情况下必须拒绝"。
"""

from __future__ import annotations

from pathlib import Path

import pytest

from ohos_audit.core import (
    Channel,
    Finding,
    Loc,
    PoCResult,
    PoCStatus,
    StepContext,
)
from ohos_audit.l4_poc import main as l4main


def _finding() -> Finding:
    return Finding(
        finding_id="F-1",
        repo="communication_dsoftbus",
        query_id="test",
        cwe="CWE-476",
        source=Loc(file="a.c", line=1),
        sink=Loc(file="a.c", line=2, func="findcom"),
    )


def _poc(poc_dir: str = "poc/F-1") -> PoCResult:
    return PoCResult(
        finding_id="F-1", channel=Channel.A_FUZZING, status=PoCStatus.VERIFIED,
        poc_dir=poc_dir,
    )


def _write_harness(ctx: StepContext, name: str = "harness.c") -> str:
    root = Path(ctx.workspace.run_dir) / "poc" / "F-1"
    root.mkdir(parents=True, exist_ok=True)
    (root / name).write_text("int main(void) { return 0; }\n", encoding="utf-8")
    return "poc/F-1"


@pytest.mark.parametrize(
    "source_root, poc_dir, expected",
    [
        ("", "poc/F-1", "源码根不存在"),
        ("/definitely/not/here", "poc/F-1", "源码根不存在"),
        ("SELF", "", "没有 poc_dir"),
        ("SELF", "poc/missing", "PoC 目录不存在或越界"),
    ],
)
def test_rebuild_refuses_instead_of_returning_an_empty_binary(
    ctx, tmp_path, source_root, poc_dir, expected
) -> None:
    """四种缺料都必须**返回失败**，且话说清楚缺的是哪一样。

    第一性：``(False, "", …)`` 与 ``(True, "", …)`` 在下游只差一个 ok。
    真实的坏结果是后者——一个"成功但没二进制"的返回值，让 L6 走到复跑那一步
    才失败，而错误信息会指向"复跑器"，掩盖"根本没能重建"。
    """
    root = str(tmp_path) if source_root == "SELF" else source_root
    ok, binary, error = l4main.rebuild_poc_artifact(
        ctx, _finding(), l4main.Services(), _poc(poc_dir),
        source_root=root, workdir=tmp_path / "out",
    )

    assert not ok
    assert binary == ""
    assert expected in error


def test_rebuild_refuses_a_poc_dir_that_escapes_the_run_dir(ctx, tmp_path) -> None:
    """``poc_dir`` 是产物里的相对路径，越界的一律不认。

    第一性：它会与 ``run_dir`` 拼起来当**读**的根。``../`` 让这条路径指到
    运行目录之外——那里可能有另一个 run 的同名 PoC，于是重建出来的是**别的
    那条 finding 的** harness，而它编得过、跑得起来，看起来是成功。
    """
    ok, binary, error = l4main.rebuild_poc_artifact(
        ctx, _finding(), l4main.Services(), _poc("../../etc"),
        source_root=str(tmp_path), workdir=tmp_path / "out",
    )

    assert not ok and binary == ""
    assert "越界" in error


def test_rebuild_refuses_a_poc_dir_without_a_harness_source(ctx, tmp_path) -> None:
    """目录在、但没有 harness 源码 —— 同样拒绝，不能"编个空的"。"""
    (Path(ctx.workspace.run_dir) / "poc" / "F-1").mkdir(parents=True)

    ok, binary, error = l4main.rebuild_poc_artifact(
        ctx, _finding(), l4main.Services(), _poc(),
        source_root=str(tmp_path), workdir=tmp_path / "out",
    )

    assert not ok and binary == ""
    assert "没有 harness 源码" in error


def test_rebuild_passes_the_harness_language_and_the_new_source_root(
    ctx, tmp_path, monkeypatch
) -> None:
    """★ 编的是**补丁树**，语言按 harness 落盘时的后缀，sanitizer 与原判据同源。

    第一性：这三样只要有一处不一致，"补丁后没崩"就可以来自**换了个程序**——
    编的是 .cpp 而原判据是 .c、或者 sanitizer 少了一个，都会让本来还在崩的
    PoC 变得安静。所以这里逐一钉住透传下去的值，而不是只看返回值。
    """
    from ohos_audit.l4_poc.channel_a import harness as harness_mod

    poc_dir = _write_harness(ctx, "harness.cpp")
    patched = tmp_path / "patched"
    patched.mkdir()
    seen: dict[str, object] = {}

    def fake_compile(source, out_dir, name, **kwargs):
        seen.update(kwargs, source=source, out_dir=str(out_dir), name=name)
        return True, str(Path(out_dir) / name), ""

    monkeypatch.setattr(l4main, "compile_harness", fake_compile)

    ok, binary, error = l4main.rebuild_poc_artifact(
        ctx, _finding(), l4main.Services(), _poc(poc_dir),
        source_root=str(patched), workdir=tmp_path / "out",
    )

    assert (ok, error) == (True, "")
    assert binary
    assert seen["language"] == "cpp"
    assert seen["include_dirs"] == (str(patched),)
    assert seen["sanitizers"] == harness_mod.sanitizers_for("CWE-476")
    assert seen["ctx"] is ctx
