"""兄弟翻译单元：从 compdb 里取出"还要补编哪几个文件"，以及围绕它的一组判据。

这些判据全部来自实测踩到的坑（mksh CVE-2025-25218，2026-10-10），每一条
失败模式都在对应函数的 docstring 里写了它是怎么暴露的。测试按"失败模式"
组织，不是按函数组织。
"""

import json
import shutil
from pathlib import Path

import pytest

from ohos_audit.core import CompileConfig, CompileUnit, Finding, Loc, StepContext
from ohos_audit.l1_build.context import _unit_source, compile_units
from ohos_audit.l4_poc.channel_a import harness
from ohos_audit.l4_poc.channel_a.differential import fix_guard_macros, reroot_units

# ============================================================ 夹具


def _finding(repo: str = "third_party_mksh", file: str = "exec.c") -> Finding:
    sink = Loc(file=file, line=1170, func="findcom")
    return Finding(
        finding_id="f1", repo=repo, query_id="q", cwe="CWE-476",
        source=sink, sink=sink, tier="diff",
    )


def _write_compdb(ctx: StepContext, repo: str, entries: list[dict]) -> None:
    """按 ``_compdb_entries`` 的目录约定（``compdb/<repo>__<commit>/``）落盘。"""
    root = Path(ctx.workspace.root) / "compdb" / f"{repo}__HEAD"
    root.mkdir(parents=True, exist_ok=True)
    (root / "compile_commands.json").write_text(json.dumps(entries), encoding="utf-8")


def _entry(directory: str, name: str, *, argv: bool = True) -> dict:
    entry = {"directory": directory, "file": f"{directory}/{name}"}
    flags = ["/usr/bin/cc", "-O2", "-DFOO=1"]
    entry["arguments" if argv else "command"] = (
        flags if argv else " ".join([*flags, "-c", f"{directory}/{name}"])
    )
    return entry


# ============================================================ 源文件解析


def test_unit_source_prefers_the_tree_the_build_ran_in(tmp_path) -> None:
    """``file`` 指向另一棵树时，取 ``directory`` 那棵树里的同名文件。

    实测：mksh 的构建脚本把源码整份拷到 ``/tmp/abs3_prec/mksh3/`` 再编，
    compdb 的 ``file`` 因此指向那份拷件，而 ``directory`` 是被测快照根。
    照抄 ``file`` 会把**另一棵树**的目标文件链进 harness，产物上却写着这是
    被测快照的 PoC —— 不报错，所以必须在这里挡住。
    """
    root = tmp_path / "snap"
    root.mkdir()
    (root / "var.c").write_text("int x;\n", encoding="utf-8")
    foreign = tmp_path / "elsewhere"
    foreign.mkdir()
    (foreign / "var.c").write_text("int y;\n", encoding="utf-8")

    got = _unit_source({"file": str(foreign / "var.c"), "directory": str(root)})
    assert got == str(root / "var.c")


def test_unit_source_matches_the_longest_existing_suffix(tmp_path) -> None:
    """同名的 ``var.c`` 在多目录仓里很常见，只取 basename 会取错一个。

    取错**不会报错**，只会链进一份不相干的实现。
    """
    root = tmp_path / "snap"
    (root / "a" / "b").mkdir(parents=True)
    (root / "b").mkdir()
    (root / "a" / "b" / "var.c").write_text("deep\n", encoding="utf-8")
    (root / "b" / "var.c").write_text("shallow\n", encoding="utf-8")

    got = _unit_source(
        {"file": "/build/copy/a/b/var.c", "directory": str(root)}
    )
    assert got == str(root / "a" / "b" / "var.c")


def test_unit_source_keeps_a_file_already_inside_the_directory(tmp_path) -> None:
    root = tmp_path / "snap"
    root.mkdir()
    (root / "syn.c").write_text("int x;\n", encoding="utf-8")
    entry = {"file": str(root / "syn.c"), "directory": str(root)}
    assert _unit_source(entry) == str(root / "syn.c")


def test_unit_source_drops_entries_whose_file_does_not_exist(tmp_path) -> None:
    """编译器探测条目：argv 里没有 ``-c``，源文件也不存在。

    少了这道检查会把它当单元交出去，编译时报的还是一句没有主语的
    ``clang++: error: no input files``（真正的 ``no such file`` 被它压在
    后面），读起来像"我们的编译参数写错了"。
    """
    root = tmp_path / "snap"
    root.mkdir()
    assert _unit_source(
        {"file": str(tmp_path / "elsewhere" / "conftest.c"), "directory": str(root)}
    ) == ""


def test_unit_source_handles_a_relative_file(tmp_path) -> None:
    root = tmp_path / "snap"
    root.mkdir()
    (root / "lex.c").write_text("int x;\n", encoding="utf-8")
    assert _unit_source({"file": "lex.c", "directory": str(root)}) == str(root / "lex.c")
    # 相对路径且没有 directory：无从解析，如实给空。
    assert _unit_source({"file": "lex.c", "directory": ""}) == ""


# ============================================================ compile_units


def test_compile_units_orders_same_directory_first_and_excludes_the_sink(
    ctx: StepContext, tmp_path
) -> None:
    root = tmp_path / "snap"
    (root / "sub").mkdir(parents=True)
    for name in ("exec.c", "var.c", "main.c"):
        (root / name).write_text("int x;\n", encoding="utf-8")
    (root / "sub" / "deep.c").write_text("int x;\n", encoding="utf-8")
    _write_compdb(ctx, "third_party_mksh", [
        _entry(str(root), "exec.c"),      # sink 本身
        _entry(str(root), "var.c"),       # 同目录
        _entry(str(root), "main.c"),      # 同目录
        _entry(str(root / "sub"), "deep.c"),
        _entry(str(root), "notes.txt"),   # 非源文件后缀
    ])

    units = compile_units(ctx, _finding())
    names = [Path(u.source).name for u in units]
    assert "exec.c" not in names, "sink 文件不能被补编，否则 duplicate symbol"
    assert names[:2] == ["var.c", "main.c"], "同目录的必须排在前面（顺序是语义）"
    assert names[-1] == "deep.c"
    assert "notes.txt" not in names


def test_compile_units_excludes_the_sink_by_name_not_by_suffix(
    ctx: StepContext, tmp_path
) -> None:
    """``endswith("exec.c")`` 会把 ``myexec.c`` 也算进去，于是无辜的邻居被排掉。"""
    root = tmp_path / "snap"
    root.mkdir()
    for name in ("exec.c", "myexec.c"):
        (root / name).write_text("int x;\n", encoding="utf-8")
    _write_compdb(ctx, "third_party_mksh", [
        _entry(str(root), "exec.c"), _entry(str(root), "myexec.c"),
    ])

    names = [Path(u.source).name for u in compile_units(ctx, _finding())]
    assert names == ["myexec.c"]


def test_compile_units_accepts_both_arguments_and_command(
    ctx: StepContext, tmp_path
) -> None:
    """compdb 两种写法都要认：gn 用 ``command``，我们的桩用 ``arguments``。"""
    root = tmp_path / "snap"
    root.mkdir()
    for name in ("a.c", "b.c"):
        (root / name).write_text("int x;\n", encoding="utf-8")
    _write_compdb(ctx, "third_party_mksh", [
        _entry(str(root), "exec.c"),
        _entry(str(root), "a.c", argv=True),
        _entry(str(root), "b.c", argv=False),
    ])

    units = {Path(u.source).name: u for u in compile_units(ctx, _finding())}
    assert set(units) == {"a.c", "b.c"}
    assert "-DFOO=1" in units["a.c"].config.flags
    assert "-DFOO=1" in units["b.c"].config.flags


def test_compile_units_respects_the_limit(ctx: StepContext, tmp_path) -> None:
    """大仓编不动：截断必须发生在**同目录优先**排序之后。"""
    root = tmp_path / "snap"
    (root / "far").mkdir(parents=True)
    names = [f"n{i}.c" for i in range(6)]
    for name in ["exec.c", *names]:
        (root / name).write_text("int x;\n", encoding="utf-8")
    (root / "far" / "z.c").write_text("int x;\n", encoding="utf-8")
    _write_compdb(ctx, "third_party_mksh", [
        _entry(str(root), "exec.c"),
        _entry(str(root / "far"), "z.c"),
        *[_entry(str(root), name) for name in names],
    ])

    units = compile_units(ctx, _finding(), limit=2)
    assert [Path(u.source).name for u in units] == ["n0.c", "n1.c"]


def test_compile_units_without_a_compdb_is_empty(ctx: StepContext) -> None:
    """广度档 / L1 未跑：如实给空，调用方退回单翻译单元的老路。"""
    assert compile_units(ctx, _finding(repo="never_built")) == ()


# ============================================================ harness 侧判据


def test_defines_main_accepts_knf_style(tmp_path) -> None:
    """返回类型与函数名分成两行是 KNF 风格（OpenBSD/mksh 全仓如此）。

    要求同一行会**漏判** mksh 的 ``main.c``，后果是链接期撞 libFuzzer 自带的
    ``main``（实测：``multiple definition of `main'`` 卡死全部 5 次尝试，
    而报错指不到这里）。
    """
    knf = tmp_path / "main.c"
    knf.write_text(
        "int\nmain(int argc, const char *argv[])\n{\n\treturn 0;\n}\n",
        encoding="utf-8",
    )
    same_line = tmp_path / "other.c"
    same_line.write_text("int main(void) { return 0; }\n", encoding="utf-8")
    assert harness._defines_main(str(knf)) is True
    assert harness._defines_main(str(same_line)) is True


def test_defines_main_ignores_declarations_and_calls(tmp_path) -> None:
    """误判更危险：把一个只是**调用** main 的文件改名，那处调用会变成未定义符号。"""
    decl = tmp_path / "decl.c"
    decl.write_text("int main(int, char **);\nint f(void) { return 0; }\n", encoding="utf-8")
    call = tmp_path / "call.c"
    call.write_text("int f(void) { return main(0, 0); }\n", encoding="utf-8")
    assert harness._defines_main(str(decl)) is False
    assert harness._defines_main(str(call)) is False


def test_included_names_reads_only_quoted_includes() -> None:
    source = '#include "exec.c"\n#include <stdint.h>\n#include "sub/var.c"\n'
    assert harness._included_names(source) == {"exec.c", "var.c"}


def test_main_rename_only_for_units_that_define_main(tmp_path) -> None:
    with_main = tmp_path / "main.c"
    with_main.write_text("int\nmain(void)\n{\n}\n", encoding="utf-8")
    without = tmp_path / "var.c"
    without.write_text("int x;\n", encoding="utf-8")
    assert harness._main_rename(str(with_main)) == (f"-Dmain={harness.MAIN_RENAME}",)
    assert harness._main_rename(str(without)) == ()


def test_unit_lang_follows_the_suffix_not_the_repo_label() -> None:
    """驱动是 ``clang++``，它把 ``.c`` 当 C++ 编 —— 每个兄弟单元都得显式给语言。"""
    assert harness._unit_lang("a.c") == ("-x", "c")
    assert harness._unit_lang("a.cpp") == ("-x", "c++")
    assert harness._unit_lang("a.cc") == ("-x", "c++")
    assert harness._unit_lang("a.cxx") == ("-x", "c++")
    # ``.C`` 不在这里处理：``_UNIT_SUFFIXES`` 根本不把它当单元，所以这条路
    # 走不到。（``harness_language`` 对目标文件的 ``.C`` 另有说法。）
    assert harness._unit_lang("a.C") == ()


def test_salient_error_prefers_the_line_that_names_the_cause() -> None:
    """取最后一行会把唯一带路径的线索吃掉。"""
    missing = (
        "clang++: error: no such file or directory: '/x/y.c'\n"
        "clang++: error: no input files"
    )
    assert "no such file or directory" in harness._salient_error(missing)

    link = (
        "ld: a.o: in function 'main':\n"
        "/x/main.c:749: multiple definition of 'main'; first defined here\n"
        "clang++: error: linker command failed with exit code 1"
    )
    assert "multiple definition" in harness._salient_error(link)

    assert harness._salient_error("undefined reference to `shf_iob'").endswith("shf_iob'")
    assert harness._salient_error("") == "（无输出）"


def test_with_skipped_says_which_units_were_never_compiled() -> None:
    """不附的话，一串 ``undefined reference`` 会被读成"这个仓里就没有这些符号"。"""
    assert harness._with_skipped("boom", []) == "boom"
    text = harness._with_skipped("boom", ["a.c: 编译不过"])
    assert "1 个兄弟翻译单元未能编译" in text and "a.c: 编译不过" in text


# ============================================================ 差分侧判据


def test_fix_guard_macros_reads_only_added_hunk_lines() -> None:
    """守卫宏必须只来自补丁的**新增**行 —— 那是"修复在哪个宏下才生效"。

    实测：mksh 的修复包在 ``#ifdef MKSH_OH_ADAPT`` 里，同一个提交在
    ``BUILD.gn`` 打开它。按原样编，修复侧照样崩，差分判 ``failed`` ——
    结论是错的，而且错杀真 PoC。
    """
    hunk = (
        "--- a/exec.c\n+++ b/exec.c\n"
        "+#ifdef MKSH_OH_ADAPT\n"
        "+\tif (name == NULL)\n+\t\treturn NULL;\n"
        "+#endif\n"
    )
    assert fix_guard_macros(hunk) == ("MKSH_OH_ADAPT",)
    # 删掉的行不算：那是漏洞版本来的样子。
    assert fix_guard_macros("-#ifdef LEGACY\n") == ()
    # ``#if defined(X)`` 与 ``#ifndef``：前者认，后者**不**认（已知不覆盖）。
    assert fix_guard_macros("+#if defined FOO\n") == ("FOO",)
    assert fix_guard_macros("+#if defined(BAR) || defined(BAZ)\n") == ("BAR",)
    assert fix_guard_macros("+#ifndef NOPE\n") == ()
    assert fix_guard_macros("") == ()


def test_reroot_moves_units_to_this_side_and_drops_missing_ones(tmp_path) -> None:
    """直接拿漏洞树的绝对路径去编修复侧，修复侧的二进制里会混着**漏洞版的**
    实现 —— 于是"修复版也崩"，差分判 ``failed``，真 PoC 被错杀。"""
    vuln, fixed = tmp_path / "vuln", tmp_path / "fixed"
    for root in (vuln, fixed):
        root.mkdir()
    (vuln / "var.c").write_text("buggy\n", encoding="utf-8")
    (fixed / "var.c").write_text("guarded\n", encoding="utf-8")
    (vuln / "only_here.c").write_text("x\n", encoding="utf-8")

    units = (
        CompileUnit(source=str(vuln / "var.c")),
        CompileUnit(source=str(vuln / "only_here.c")),
        CompileUnit(source=str(tmp_path / "outside.c")),
    )
    got = reroot_units(units, str(vuln), str(fixed))
    assert [Path(u.source).parent for u in got] == [fixed], (
        "只保留修复侧存在的那个；缺失的丢掉（退回漏洞版会得出一个**错的**结论），"
        "树外的丢掉"
    )
    # 漏洞侧自己：路径不变，对象也应是同一个。
    assert reroot_units(units, str(vuln), str(vuln))[0].source == str(vuln / "var.c")
    assert reroot_units((), str(vuln), str(fixed)) == ()


def test_reroot_falls_back_to_path_suffix_when_trees_are_unrelated(tmp_path) -> None:
    """``vuln_root`` 不是 ``unit.source`` 的祖先时，按路径后缀从长到短找。

    实测（2026-10-11，mksh CVE-2025-25218）：兄弟单元的 ``source`` 来自整机
    影子树（``…/shadow/third_party/mksh/edit.c``），而 ``vuln_root`` 是 L5
    物化出的快照（``…/snapshots/third_party_mksh/CVE-…/<sha>``）。两者不同源，
    ``relative_to`` 抛 ``ValueError``，**16 个单元一个不剩**，差分于是记
    ``not_applicable`` 退回行容差 —— 而那条差分判据本来该是 ``passed``。
    """
    shadow, vuln, fixed = tmp_path / "shadow", tmp_path / "vuln", tmp_path / "fixed"
    # 影子树：整机源码树，兄弟单元住在仓的树路径下。
    (shadow / "third_party/mksh").mkdir(parents=True)
    (shadow / "third_party/mksh/edit.c").write_text("buggy\n", encoding="utf-8")
    # 两侧快照：仓根，没有 third_party/mksh 这一层前缀。
    for root, text in ((vuln, "buggy\n"), (fixed, "fixed\n")):
        root.mkdir()
        (root / "edit.c").write_text(text, encoding="utf-8")

    units = (CompileUnit(source=str(shadow / "third_party/mksh/edit.c")),)
    got = reroot_units(units, str(vuln), str(fixed))
    assert [u.source for u in got] == [str(fixed / "edit.c")], (
        "取修复侧那一份，而不是漏洞树/影子树里的那一份 —— 否则修复侧的二进制里"
        "混着漏洞版实现，'修复版也崩'，真 PoC 被错杀"
    )
    # 侧树里连同名文件都没有时仍然丢掉，不退化成"随便挑一个"。
    (fixed / "edit.c").unlink()
    assert reroot_units(units, str(vuln), str(fixed)) == ()

    # 同名文件出现在多个深度时取**最深**的那个：只用 basename 会在多目录仓里
    # 取到不相干的实现，而那种错不报错。
    deep = tmp_path / "deep"
    (deep / "third_party/mksh").mkdir(parents=True)
    (deep / "edit.c").write_text("wrong\n", encoding="utf-8")
    (deep / "third_party/mksh/edit.c").write_text("right\n", encoding="utf-8")
    got = reroot_units(units, str(vuln), str(deep))
    assert [u.source for u in got] == [str(deep / "third_party/mksh/edit.c")]


def test_reroot_drops_path_flags_but_keeps_macros(tmp_path) -> None:
    """搬了源文件就得把**路径类开关**留下 —— 那是按原树的目录解析出来的。

    实测（2026-10-11，mksh）：单元自带的
    ``-I…/obj/third_party/musl/usr/include/arm-linux-ohos`` 让 ``size_t``
    变成 musl 的 32 位版本，而宿主 ``void *`` 是 8 字节，``main.c`` 里的
    ``cta(sizet_voidptr_same_size, …)`` 静态断言当场炸掉 ⇒ 单元被跳过 ⇒
    链接缺符号 ⇒ 差分记 ``not_applicable``。判据死在"两棵树混着编"上，
    而那个二进制崩不崩证明的都不是被测快照。
    """
    vuln, fixed = tmp_path / "vuln", tmp_path / "fixed"
    for root in (vuln, fixed):
        root.mkdir()
    (vuln / "var.c").write_text("buggy\n", encoding="utf-8")
    (fixed / "var.c").write_text("fixed\n", encoding="utf-8")

    unit = CompileUnit(
        source=str(vuln / "var.c"),
        config=CompileConfig(
            directory="/somewhere/out/rk3568",
            flags=("-DHAVE_TERMIOS_H=1", "-std=c99", "-I/elsewhere/musl/include"),
        ),
    )
    got = reroot_units((unit,), str(vuln), str(fixed))[0]
    assert got.source == str(fixed / "var.c")
    assert got.config.flags == ("-DHAVE_TERMIOS_H=1", "-std=c99"), (
        "只留与路径无关的宏/方言开关；-I 交给调用方的 include_dirs（快照根本身）"
    )
    # 目标路径与原件**逐字相同**时判成"没搬动"、原样保留（含它的 -I）：
    # 重挂没有意义，也不该动它。这里两侧就是同一棵树，于是走的就是这条。
    own = unit.model_copy(
        update={"config": unit.config.model_copy(update={"directory": str(vuln / "out")})}
    )
    same = reroot_units((own,), str(vuln), str(vuln))[0]
    assert same.config.flags == unit.config.flags


def test_reroot_rebases_flags_for_delivered_paths(tmp_path) -> None:
    """交付 compdb 的 ``file`` 相对 ``directory`` 写，``unit.source`` 于是带 ``..``。

    后缀规则够得着这种写法（交付来的兄弟单元就长这样，够不着的话一个都留不
    下）；而**搬过去**的单元只留宏开关 —— 它那份 ``-I`` 是按交付树的 out
    目录解析出来的，指到 musl 的目标 sysroot 上：进宿主编译会让 ``size_t``
    变成 32 位，``main.c`` 里的 ``cta(sizet_voidptr_same_size, …)`` 当场炸
    （2026-10-12 真 clang 21 复现，rc=1；收掉后 rc=0）。

    侧树按 L5 的物化形状给（``<data_root>/snapshots/<repo>/<CVE>/<sha>``，
    仓根、已 resolve），与交付树不同源 —— 这正是管道里的样子。
    """
    shadow = tmp_path / "shadow"
    mksh = shadow / "third_party/mksh"
    mksh.mkdir(parents=True)
    (mksh / "main.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
    out = shadow / "out/rk3568"
    out.mkdir(parents=True)
    side = tmp_path / "snapshots/third_party_mksh/CVE-2025-25218/8947a4de"
    side.mkdir(parents=True)
    (side / "main.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")

    unit = CompileUnit(
        source=str(out / "../../third_party/mksh/main.c"),
        config=CompileConfig(
            directory=str(out),
            flags=(
                "-DHAVE_TERMIOS_H=1",
                f"-I{out}/obj/third_party/musl/usr/include/arm-linux-ohos",
            ),
        ),
    )
    # ``vuln_root`` 是工作区检出：交付场景下它与影子树、快照都不同源。
    got = reroot_units((unit,), str(tmp_path / "repos/third_party_mksh"), str(side))[0]
    assert got.source == str(side / "main.c"), "取侧树里那一份"
    assert got.config.flags == ("-DHAVE_TERMIOS_H=1",), (
        "搬了源文件就只留与路径无关的宏/方言开关 —— "
        "搜索路径交给调用方的 include_dirs（这一侧的快照根）"
    )


# ============================================================ 端到端：真的链一次

_needs_clang = pytest.mark.skipif(
    shutil.which("clang++") is None and shutil.which("clang") is None,
    reason="没有 clang，编不了",
)


@_needs_clang
def test_two_file_fixture_links_through_the_sibling_path(tmp_path) -> None:
    """单翻译单元编不过时，补编兄弟单元再链接 —— 这是本机制存在的全部理由。

    夹具造得和 mksh 同形：harness 只 ``#include`` 目标文件，目标文件调用
    隔壁文件里定义的函数（在真实仓里那是 ``exec.c`` 缺 ``shf_iob``）。
    """
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "shf.c").write_text("#include <stdio.h>\nvoid shf_iob(void) { }\n", encoding="utf-8")
    (repo / "sink.c").write_text(
        '#include <stddef.h>\nvoid shf_iob(void);\n'
        "int ohos_audit_sink(const char *p) { shf_iob(); return p == 0; }\n",
        encoding="utf-8",
    )
    source = (
        '#include "sink.c"\n'
        "#include <stddef.h>\n"
        "int LLVMFuzzerTestOneInput(const unsigned char *d, size_t n) {\n"
        "\t(void)d; (void)n;\n"
        "\treturn ohos_audit_sink(0);\n"
        "}\n"
    )
    units = (CompileUnit(source=str(repo / "shf.c")),)

    ok, binary, error = harness.compile_harness(
        source, tmp_path / "out", "harness_ln",
        sanitizers=("fuzzer", "address"), include_dirs=(str(repo),),
        units=units, language="c",
    )
    assert ok, f"补编+链接应当成功：{error}"
    assert Path(binary).is_file()
    # 中间产物按序数命名，说明走的确实是"兄弟单元"那条路而不是快路径。
    assert (tmp_path / "out" / "harness_ln.u0.o").is_file()


@_needs_clang
def test_single_file_case_still_takes_the_fast_path(tmp_path) -> None:
    """已有能编过的仓不该被拖进 N 次补编 —— 快路径必须在前面。"""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "sink.c").write_text(
        "#include <stddef.h>\nint plugin(const char *p) { return p == 0; }\n",
        encoding="utf-8",
    )
    source = (
        '#include "sink.c"\n'
        "#include <stddef.h>\n"
        "int LLVMFuzzerTestOneInput(const unsigned char *d, size_t n) {\n"
        "\t(void)d; (void)n;\n"
        "\treturn plugin(0);\n"
        "}\n"
    )
    ok, binary, error = harness.compile_harness(
        source, tmp_path / "out", "harness_fast",
        sanitizers=("fuzzer", "address"), include_dirs=(str(repo),),
        units=(CompileUnit(source=str(repo / "sink.c")),), language="c",
    )
    assert ok, error
    assert not (tmp_path / "out" / "harness_fast.u0.o").exists(), (
        "快路径成功时不该产出兄弟单元的目标文件"
    )

@_needs_clang
def test_missing_libc_symbol_retries_source_local_unit(tmp_path) -> None:
    """A sandbox libc can lack a function omitted by the host compile database."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "sink.c").write_text(
        "#include <stddef.h>\n"
        "size_t localcopy(char *, const char *);\n"
        "int sink(const char *p) { char b[8]; return (int)localcopy(b, p); }\n",
        encoding="utf-8",
    )
    (repo / "localcopy.c").write_text(
        "#include <stddef.h>\n"
        "size_t localcopy(char *d, const char *s) { size_t i=0; "
        "while (s[i] && i<7) {d[i]=s[i]; ++i;} d[i]=0; return i; }\n",
        encoding="utf-8",
    )
    (repo / "unrelated.c").write_text("int unrelated(void) { return 1; }\n", encoding="utf-8")
    source = (
        '#include "sink.c"\n#include <stddef.h>\n'
        "int LLVMFuzzerTestOneInput(const unsigned char *d, size_t n) {\n"
        "char b[8]; size_t i=n<7?n:7; for(size_t j=0;j<i;j++) b[j]='a'; "
        "b[i]=0; (void)d; return sink(b); }\n"
    )
    ok, binary, error = harness.compile_harness(
        source, tmp_path / "out", "harness_missing",
        sanitizers=("fuzzer", "address"), include_dirs=(str(repo),),
        units=(CompileUnit(source=str(repo / "unrelated.c")),), language="c",
    )
    assert ok, error
    assert Path(binary).is_file()
    assert (tmp_path / "out" / "harness_missing.u1.o").is_file()
