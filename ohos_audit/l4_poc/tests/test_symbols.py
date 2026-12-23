"""链接期缺符号 → "它在哪个文件里"。

这一层存在的理由只有一个：模型看不见仓库树。只给它
``undefined reference to 'shf_iob'`` 等于让它猜，而两条猜法都会把
尝试预算烧光（写桩 / 乱 include），前者还会让真实的实现根本不进二进制。
"""

from __future__ import annotations

from ohos_audit.l4_poc.channel_a import symbols


def test_unresolved_symbols_reads_both_ld_and_clang_wording() -> None:
    """★ 第二种报错是本题特有的，漏了它整条回灌就是空的。

    ``internal linkage but is not defined``：模型给目标函数补了个 ``static``
    声明却从不定义，链接器连"去别的目标文件里找"都不会做——
    它报的不是 ``undefined reference``，但那同样是"缺实现"。
    """
    ld_error = "ld: h.o: undefined reference to `shf_iob'"
    clang_error = (
        "h.c:22:20: warning: function 'array_index_calc' has internal linkage "
        "but is not defined [-Wundefined-internal]"
    )
    assert symbols.unresolved_symbols(ld_error) == ["shf_iob"]
    assert symbols.unresolved_symbols(clang_error) == ["array_index_calc"]


def test_unresolved_symbols_dedupes_and_ignores_syntax_errors() -> None:
    """语法错里没有符号可找：返回空表，调用方据此**不**硬凑一句废话。"""
    two = "undefined reference to `b'\nundefined reference to `a'\nundefined reference to `b'"
    assert symbols.unresolved_symbols(two) == ["b", "a"]
    assert symbols.unresolved_symbols("error: expected ';' after expression") == []


def test_locate_definitions_finds_the_file_and_line(tmp_path) -> None:
    (tmp_path / "shf.c").write_text(
        "/* shf */\nstruct shf shf_iob[2];\n", encoding="utf-8"
    )
    (tmp_path / "var.c").write_text("void other(void) {}\n", encoding="utf-8")

    located = symbols.locate_definitions(str(tmp_path), ["shf_iob"])
    assert located == {"shf_iob": [("shf.c", 2)]}


def test_locate_definitions_prefers_definitions_over_declarations(tmp_path) -> None:
    """头文件里的 ``extern`` 声明遍地都是 —— 排序必须把它压到最后。

    模型照着一个头文件去 ``#include``，拿到的还是声明，链接照样失败。
    """
    (tmp_path / "sh.h").write_text("extern struct shf shf_iob[2];\n", encoding="utf-8")
    (tmp_path / "shf.c").write_text("struct shf shf_iob[2];\n", encoding="utf-8")

    located = symbols.locate_definitions(str(tmp_path), ["shf_iob"])
    assert located["shf_iob"][0] == ("shf.c", 1)


def test_locate_definitions_skips_build_output_trees(tmp_path) -> None:
    """``out/`` 里常有整份源码拷贝，在那里命中会把模型引向**另一棵树**。"""
    (tmp_path / "out" / "copy").mkdir(parents=True)
    (tmp_path / "out" / "copy" / "shf.c").write_text(
        "struct shf shf_iob[2];\n", encoding="utf-8"
    )
    assert symbols.locate_definitions(str(tmp_path), ["shf_iob"]) == {}


def test_locate_definitions_says_nothing_when_it_finds_nothing(tmp_path) -> None:
    """找不到就说找不到：那说明符号来自库或宏，不是本仓的另一个 .c。"""
    (tmp_path / "a.c").write_text("void a(void) {}\n", encoding="utf-8")
    assert symbols.locate_definitions(str(tmp_path), ["shf_iob"]) == {}
    assert symbols.render_hint(["shf_iob"], {}) == ""


def test_render_hint_names_the_file_and_line() -> None:
    text = symbols.render_hint(["shf_iob", "unfindable"], {"shf_iob": [("shf.c", 42)]})
    assert "`shf_iob` → `shf.c:42`" in text
    assert "#include" in text
    assert "unfindable" not in text


def test_locate_definitions_without_a_repo_root_is_empty() -> None:
    """没有仓库根（单测、开发路径）时不许抛 —— 回灌是增益，不是前提。"""
    assert symbols.locate_definitions("", ["x"]) == {}
