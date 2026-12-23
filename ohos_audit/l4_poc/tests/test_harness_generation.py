"""直接验证生成入口，避免主循环替身遮住生成器的调用错误。"""

import pytest

from ohos_audit.core import ContextBundle, Finding, Loc, ScriptedLLM
from ohos_audit.l4_poc.channel_a import harness


@pytest.mark.parametrize("sanitizers", [("fuzzer", "address"), ("fuzzer", "address", "integer")])
def test_generated_harness_compiles_with_requested_sanitizers(ctx, tmp_path, monkeypatch, sanitizers):
    finding = Finding(
        finding_id="generated", repo="repo", query_id="test", cwe="CWE-190",
        source=Loc(file="a.cpp", line=1), sink=Loc(file="a.cpp", line=2),
    )
    bundle = ContextBundle(
        finding_id=finding.finding_id, source=finding.source, sink=finding.sink,
    )
    seen = []

    def compile_stub(source, out_dir, name, *, sanitizers, **compile_kwargs):
        seen.append((source, out_dir, name, sanitizers))
        # 编译位置由 image 决定：给了镜像就进容器编（宿主 glibc 与镜像不一致，
        # 宿主产出的二进制在容器里跑不起来）。这三个参数是那条通路的入口，
        # 必须真的透传下来，否则"容器内编译"只是签名上有、实际没接上。
        assert compile_kwargs["ctx"] is ctx
        assert compile_kwargs["image"] == ""  # 本用例不指定镜像 → 走宿主侧路径
        assert compile_kwargs["executor"] is None
        return True, "binary", ""

    monkeypatch.setattr(harness, "compile_harness", compile_stub)
    result = harness.generate_harness(
        ctx, finding, bundle, ScriptedLLM(default='{"source":"generated source"}'),
        out_dir=str(tmp_path), sanitizers=sanitizers,
    )
    assert result.compiles
    assert result.binary == "binary"
    assert seen == [("generated source", str(tmp_path), "harness_generate", sanitizers)]


def test_bare_parameter_prompt_does_not_assume_null_reachability():
    finding = Finding(
        finding_id="bare", repo="repo",
        query_id="cpp/ohos/unchecked-pointer-parameter", cwe="CWE-476",
        source=Loc(file="list.h", line=1, func="ListDelInit"),
        sink=Loc(file="list.h", line=2, func="ListDelInit"),
        path_complete=False,
    )
    advice = harness._edge_case_guidance(finding)
    assert "尚未证明真实调用方可传 NULL" in advice
    assert "不要仅在 harness 里直接给内部 API" in advice


def test_null_dereference_prompt_exercises_nullable_argument(ctx, tmp_path, monkeypatch):
    finding = Finding(
        finding_id="nullable", repo="repo", query_id="test", cwe="CWE-476",
        source=Loc(file="target.c", line=5),
        sink=Loc(file="target.c", line=8, func="target"),
    )
    bundle = ContextBundle(
        finding_id=finding.finding_id, source=finding.source, sink=finding.sink,
    )
    llm = ScriptedLLM(default='{"source":"// generated"}')
    monkeypatch.setattr(
        harness, "compile_harness", lambda *_args, **_kwargs: (True, "binary", ""),
    )
    harness.generate_harness(ctx, finding, bundle, llm, out_dir=str(tmp_path), language="c")
    assert len(llm.calls) == 1
    assert "直接设为 NULL" in llm.calls[0]
    assert "另一分支传非空值" in llm.calls[0]


def test_missing_header_adds_only_a_source_local_include_root(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    source = repo / "base/event_raw/base/raw_data.cpp"
    header = repo / "base/event_raw/include/base/raw_data.h"
    source.parent.mkdir(parents=True)
    header.parent.mkdir(parents=True)
    source.write_text('#include "base/raw_data.h"\n')
    header.write_text("/* header */\n")
    text = '#include "base/event_raw/base/raw_data.cpp"\n'
    assert harness._missing_header_root(
        "fatal error: 'base/raw_data.h' file not found", text, (str(repo),), ()
    ) == str(header.parent.parent)
    seen = []

    def compile_stub(_out, _src, _binary, includes, *_args, **_kwargs):
        seen.append(includes)
        if str(header.parent.parent) in includes:
            return True, "binary", ""
        return False, "", "fatal error: 'base/raw_data.h' file not found"

    monkeypatch.setattr(harness, "_compile_single", compile_stub)
    ok, binary, error = harness.compile_harness(
        text, tmp_path / "out", "h", include_dirs=(str(repo),),
    )
    assert (ok, binary, error) == (True, "binary", "")
    assert seen == [(str(repo),), (str(repo), str(header.parent.parent))]


# ============================================================ G3：首编译缺 -I


def test_harness_includes_orders_the_staged_copy_before_the_repo_root() -> None:
    """顺序即语义：插桩副本必须先被搜到，否则编到未插桩的那一份。"""
    assert harness.harness_includes(None) == ()
    assert harness.harness_includes("/repo") == ("/repo",)
    assert harness.harness_includes("/repo", "/staged") == ("/staged", "/repo")


def _capture_host_compile_argv(monkeypatch) -> list[list[str]]:
    """截获宿主编译的 argv（不真编）—— ``-I`` 只在这一层看得出有没有传下去。"""
    import shutil as _shutil
    import subprocess as _subprocess

    seen: list[list[str]] = []

    class _Proc:
        returncode = 1  # 故意失败：本用例只关心编译器收到了什么参数
        stdout = ""
        stderr = "boom"

    def fake_run(argv, **kwargs):  # noqa: ANN001, ANN003, ARG001
        seen.append([str(a) for a in argv])
        return _Proc()

    monkeypatch.setattr(_shutil, "which", lambda _n: "/usr/bin/clang++")
    monkeypatch.setattr(_subprocess, "run", fake_run)
    return seen


def test_first_compile_receives_the_repo_root_as_include_dir(ctx, tmp_path, monkeypatch) -> None:
    """★ G3：``generate_harness`` 的首编译必须把 ``repo_root`` 变成 ``-I``。

    不给它的后果不是"少搜几个目录"，而是 LLM 好不容易生成的 harness
    **第一次编译就必败**（找不到仓库头文件），反馈回去重写、重写出来的
    又同样缺 ``-I`` —— 把 ``max_poc_attempts`` 整段预算烧在同一个参数上。
    """
    repo = tmp_path / "repo"
    repo.mkdir()
    finding = Finding(
        finding_id="needinclude", repo="r", query_id="q", cwe="CWE-476",
        source=Loc(file="a.cpp", line=1), sink=Loc(file="a.cpp", line=2),
    )
    bundle = ContextBundle(
        finding_id=finding.finding_id, source=finding.source, sink=finding.sink,
    )
    argv_calls = _capture_host_compile_argv(monkeypatch)

    harness.generate_harness(
        ctx, finding, bundle, ScriptedLLM(default='{"source":"// src"}'),
        repo_root=str(repo), out_dir=str(tmp_path / "out"),
    )

    assert argv_calls, "宿主分支应真的调一次编译器"
    assert f"-I{repo}" in argv_calls[0]


def test_first_compile_without_repo_root_stays_backward_compatible(
    ctx, tmp_path, monkeypatch
) -> None:
    """不传 ``repo_root`` 的既有调用方（单测、本地开发）行为不变：一个 ``-I`` 都没有。"""
    finding = Finding(
        finding_id="noinclude", repo="r", query_id="q", cwe="CWE-476",
        source=Loc(file="a.cpp", line=1), sink=Loc(file="a.cpp", line=2),
    )
    bundle = ContextBundle(
        finding_id=finding.finding_id, source=finding.source, sink=finding.sink,
    )
    argv_calls = _capture_host_compile_argv(monkeypatch)

    harness.generate_harness(
        ctx, finding, bundle, ScriptedLLM(default='{"source":"// src"}'),
        out_dir=str(tmp_path / "out"),
    )

    assert argv_calls
    assert not any(arg.startswith("-I") for arg in argv_calls[0])


# ============================================================ 编译配置（compdb）
#
# 被测源码要按**它自己构建系统**的预处理器配置展开。不给它的失败方式很隐蔽：
# 头文件里按宏选系统头的仓库会去 include 一个不存在的头，报错长得像
# "环境缺头文件"（mksh 的 `#if HAVE_TERMIOS_H` → `<termio.h>`，实测）。


def test_extra_flags_reach_the_compiler_before_harness_flags(
    tmp_path, monkeypatch
) -> None:
    """★ 配置要真的到编译器手上，且排在 harness 自己的开关**之前**。

    顺序是语义：clang 取最后一个同类开关，所以 ``-O1`` 必须排在 compdb 的
    ``-O2`` 之后才压得住；反过来，compdb 的 ``-I`` 也不能盖过插桩副本。
    """
    argv_calls = _capture_host_compile_argv(monkeypatch)
    harness.compile_harness(
        "// src", tmp_path / "out", "h",
        extra_flags=("-DHAVE_TERMIOS_H=1", "-I/abs/repo"),
    )

    assert argv_calls
    argv = argv_calls[0]
    assert "-DHAVE_TERMIOS_H=1" in argv
    assert "-I/abs/repo" in argv
    # extra_flags 在 -O1 之前：真实仓库的 -O2 压不过 harness 的 -O1。
    assert argv.index("-DHAVE_TERMIOS_H=1") < argv.index("-O1")


def test_opt_level_replaces_the_default_judging_level(tmp_path, monkeypatch) -> None:
    """``opt_level`` 要真的换掉编译器那一档，且**不能**两个档位都出现。

    第一性：L6 的复核靠"换一个档位再编一次"取得独立证据。若这里只是把新档位
    **追加**在 ``-O1`` 之后，clang 取最后一个同类开关 ⇒ 实际仍是复核档位，看起来
    对；但反过来把顺序写错（新档位在前），复核就会静默地又编了一遍 ``-O1`` ——
    结论与主判定永远相同，而账面上"做过了复核"。所以断言的是"有且只有"。
    """
    argv_calls = _capture_host_compile_argv(monkeypatch)
    harness.compile_harness(
        "// src", tmp_path / "out", "h", opt_level=harness.CORROBORATION_OPT_LEVEL,
    )

    assert argv_calls
    argv = argv_calls[0]
    flag = harness.CORROBORATION_OPT_LEVEL
    assert argv.count(flag) == 1
    assert harness.OPT_LEVEL not in argv


def test_container_compile_drops_host_absolute_includes(tmp_path, monkeypatch) -> None:
    """★ 进容器编时 ``extra_flags`` 里的 ``-I`` 必须丢掉，宏要留下。

    compdb 记的是**宿主**绝对路径，容器里根本没有那个目录，带上只会得到
    一条"目录不存在"的编译错误——而 include 语义已经由 ``include_dirs``
    经 ``_container_includes`` 正确映射过了。宏与路径无关，照搬。
    """
    seen: dict[str, list[str]] = {}

    class _Result:
        timed_out = False
        exit_code = 1
        stdout = ""
        stderr = "boom"

    def fake_run(_ctx, _image, _cmd, argv, **_kw):  # noqa: ANN001, ANN003
        seen["argv"] = [str(a) for a in argv]
        return _Result()

    monkeypatch.setattr(harness, "run_in_sandbox", fake_run)
    harness._compile_in_container(
        ctx=None, image="img", out=tmp_path, src=tmp_path / "h.c",
        binary=tmp_path / "h", include_dirs=(), flags=["-O1"],
        extra_flags=("-DMKSH_BUILDSH", "-I/host/abs/repo", "-std=gnu99"),
        lang_flags=["-x", "c"], executor=None,
    )

    argv = seen["argv"]
    assert "-DMKSH_BUILDSH" in argv
    assert "-std=gnu99" in argv
    assert not any(a.startswith("-I") for a in argv)
    assert "-x" in argv and argv[argv.index("-x") + 1] == "c"


# ============================================================ 目标语言


def test_harness_language_follows_the_target_suffix() -> None:
    """语言由**这个文件**的后缀定，不由整仓标签定：仓里混编是常态。

    ``.C`` 不归一成 ``.c``：Unix 惯例里大写 ``.C`` 是 C++。
    """
    assert harness.harness_language("var.c") == "c"
    assert harness.harness_language("src/foo/bar.c") == "c"
    assert harness.harness_language("a.cpp") == "cpp"
    assert harness.harness_language("a.cc") == "cpp"
    assert harness.harness_language("a.C") == "cpp"
    assert harness.harness_language("include/x.h") == "cpp"  # 拿不准 → 保守


def test_c_target_is_compiled_as_c(tmp_path, monkeypatch) -> None:
    """★ C 目标被 C++ 编不是风格不合，是硬错误。

    实测 mksh ``var.c``：``clang++`` 报 ``assigning to 'char *' from
    incompatible type 'void *'`` 二十余处，同一个文件 ``-x c`` 下 rc=0。
    ``clang++`` 驱动按扩展名也能猜对，但别家驱动（``g++``）把 ``.c`` 当 C++，
    所以显式 ``-x c`` —— 行为确定，不依赖驱动的口味。
    """
    argv_calls = _capture_host_compile_argv(monkeypatch)
    harness.compile_harness("/* c */", tmp_path / "out", "h", language="c")

    argv = argv_calls[0]
    assert "-x" in argv and argv[argv.index("-x") + 1] == "c"
    assert argv[-1].endswith(".c")  # 落盘的文件名也必须是 .c
    assert (tmp_path / "out" / "h.c").is_file()


def test_cpp_target_is_untouched(tmp_path, monkeypatch) -> None:
    """不传 ``language`` 的既有调用方行为不变：没有 ``-x``，文件名仍是 .cpp。"""
    argv_calls = _capture_host_compile_argv(monkeypatch)
    harness.compile_harness("// cpp", tmp_path / "out", "h")

    argv = argv_calls[0]
    assert "-x" not in argv
    assert argv[-1].endswith(".cpp")


def test_c_target_gets_the_c_prompt(ctx, tmp_path, monkeypatch) -> None:
    """★ 提示词必须跟着语言换：只换编译器会让模型继续写 C++。

    写出来的 C++ 掉进"编译失败 → 回灌 → 再失败"的循环，把尝试预算烧光，
    而报告里看起来像"模型写不好 harness"。
    """
    finding = Finding(
        finding_id="cfinding", repo="third_party_mksh", query_id="q", cwe="CWE-476",
        source=Loc(file="var.c", line=1), sink=Loc(file="var.c", line=194),
    )
    bundle = ContextBundle(
        finding_id=finding.finding_id, source=finding.source, sink=finding.sink,
    )
    seen: list[str] = []

    class _LLM:
        def complete_structured(self, prompt, _schema):  # noqa: ANN001
            seen.append(prompt)
            return harness.HarnessDraft(source="/* c */")

    monkeypatch.setattr(
        harness, "compile_harness", lambda *_, **__: (True, "bin", "")
    )
    harness.generate_harness(
        ctx, finding, bundle, _LLM(), out_dir=str(tmp_path), language="c",
    )

    assert seen, "应当调用了一次模型"
    assert "必须是合法的 C" in seen[0]
    assert "clang -fsanitize=fuzzer,address" in seen[0]
    assert "单个 .cpp" not in seen[0]


# ------------------------------------------------- 提示词：include 契约
#
# 实测（2026-10-10，mksh var.c 真跑）：提示词只说了"调用目标函数、不得提供
# 目标函数的替代实现"，模型于是**自己给目标函数写了个 static 声明、再给它的
# 依赖（alloc/ctype/ORD/tbl…）写了一整套简化实现**。产物在编译期就死：
#   `function 'array_index_calc' has internal linkage but is not defined`
#   `undefined reference to 'shf_iob'`
# 而它的性质比"编不过"严重得多：**真实的实现从头到尾没进过这个二进制**，
# 于是"执行到 sink"物理上不可能发生——编译与 fuzz 却全都照常跑完，
# 在产物上看起来与"目标没有缺陷"完全一样。这正是本项目最不能容忍的那种
# 失败：没做到，看起来像没有漏洞。
#
# 契约只能由提示词给出（模型看不到仓库树），所以这里把它锁在提示词上。


def _prompt_for(language: str, ctx, tmp_path, monkeypatch) -> str:
    finding = Finding(
        finding_id="inc", repo="third_party_mksh", query_id="q", cwe="CWE-476",
        source=Loc(file="var.c", line=1), sink=Loc(file="var.c", line=194),
    )
    bundle = ContextBundle(
        finding_id=finding.finding_id, source=finding.source, sink=finding.sink,
    )
    seen: list[str] = []

    class _LLM:
        def complete_structured(self, prompt, _schema):  # noqa: ANN001
            seen.append(prompt)
            return harness.HarnessDraft(source="/* h */")

    monkeypatch.setattr(harness, "compile_harness", lambda *_, **__: (True, "bin", ""))
    harness.generate_harness(
        ctx, finding, bundle, _LLM(), out_dir=str(tmp_path), language=language,
    )
    assert seen
    return seen[0]


@pytest.mark.parametrize("language", ["c", "cpp"])
def test_prompt_demands_including_the_target_source(
    language, ctx, tmp_path, monkeypatch
) -> None:
    """★ 两种语言都必须要求 ``#include "<sink_file>"``，且点名禁止写替代实现。"""
    prompt = _prompt_for(language, ctx, tmp_path, monkeypatch)
    assert '#include "var.c"' in prompt
    assert "undefined reference" in prompt  # 给了"缺符号时怎么办"的具体指令
    assert "桩" in prompt


def test_unrelated_existing_target_does_not_replace_requested_sink(ctx, tmp_path, monkeypatch) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    target = repo / "other_fuzzer.cpp"
    target.write_text("int LLVMFuzzerTestOneInput(const unsigned char *, unsigned long) { return 0; }", encoding="utf-8")
    finding = Finding(
        finding_id="specific", repo="r", query_id="q", cwe="CWE-476",
        source=Loc(file="raw_data.cpp", line=1),
        sink=Loc(file="raw_data.cpp", line=2, func="RawData::Parse"),
    )
    bundle = ContextBundle(finding_id=finding.finding_id,
                           source=finding.source, sink=finding.sink)
    monkeypatch.setattr(harness, "find_existing_targets", lambda *_, **__: [target.name])
    compiled = []
    monkeypatch.setattr(harness, "compile_harness", lambda source, *_, **__: (compiled.append(source) or True, "bin", ""))
    spec = harness.generate_harness(
        ctx, finding, bundle, ScriptedLLM(default='{"source":"generated source"}'),
        repo_root=str(repo), out_dir=str(tmp_path / "out"),
    )
    assert spec.origin == "generated"
    assert compiled == ["generated source"]


def test_relevant_target_compile_failure_falls_back_to_model(ctx, tmp_path, monkeypatch) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    target = repo / "raw_data_fuzzer.cpp"
    target.write_text(
        '#include "raw_data.cpp"\nint LLVMFuzzerTestOneInput(const unsigned char *, unsigned long) { return 0; }',
        encoding="utf-8",
    )
    finding = Finding(
        finding_id="specific", repo="r", query_id="q", cwe="CWE-476",
        source=Loc(file="raw_data.cpp", line=1),
        sink=Loc(file="raw_data.cpp", line=2, func="RawData::Parse"),
    )
    bundle = ContextBundle(finding_id=finding.finding_id,
                           source=finding.source, sink=finding.sink)
    monkeypatch.setattr(harness, "find_existing_targets", lambda *_, **__: [target.name])
    compiled = []

    def fake_compile(source, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ARG001
        compiled.append(source)
        return (False, "", "missing header") if len(compiled) == 1 else (True, "bin", "")

    monkeypatch.setattr(harness, "compile_harness", fake_compile)
    spec = harness.generate_harness(
        ctx, finding, bundle, ScriptedLLM(default='{"source":"generated source"}'),
        repo_root=str(repo), out_dir=str(tmp_path / "out"),
    )
    assert spec.origin == "generated" and spec.compiles
    assert compiled == [target.read_text(encoding="utf-8"), "generated source"]


def test_container_search_paths_map_real_compdb_dirs(tmp_path) -> None:
    from ohos_audit.l4_poc.channel_a.harness import (
        _guest_nonpath_flags, _search_directories,
    )
    include = tmp_path / "generated" / "include"
    include.mkdir(parents=True)
    flags = ("-DTEST=1", f"-I{include}", "-isystem", str(include))
    assert _search_directories(flags, (str(tmp_path),)) == (str(include),)
    assert _guest_nonpath_flags(flags) == ("-DTEST=1",)


def test_compile_harness_uses_compdb_include_directory(tmp_path, monkeypatch) -> None:
    from ohos_audit.l4_poc.channel_a import harness

    include = tmp_path / "generated"
    include.mkdir()
    observed = []

    def fake_compile(_out, _src, _binary, includes, *_args, **_kwargs):
        observed.append(includes)
        return False, "", "syntax error"

    monkeypatch.setattr(harness, "_compile_single", fake_compile)
    harness.compile_harness(
        "int LLVMFuzzerTestOneInput(const unsigned char *p, unsigned long n)"
        " { return 0; }",
        tmp_path / "out", "h", include_dirs=(str(tmp_path),),
        extra_flags=(f"-I{include}",),
    )
    assert observed == [(str(tmp_path), str(include))]
