"""core.source 测试 —— L1 与 L3 共用的源码读取。

大括号配对是这里唯一有难度的地方：朴素计数会被字符串与注释带偏，
产出从中间断掉的"函数体"，而下游用它做可达性判断时看不出问题。
"""

from __future__ import annotations

from pathlib import Path

import pytest

from ohos_audit.core import estimate_tokens, read_function, read_lines

CPP = """#include <cstring>

int helper(int x) {
    return x + 1;
}

void DecodeMessage(MessageParcel &data) {
    const char *msg = "a string with } brace";
    // a comment with { brace
    int len = data.ReadInt32();
    if (len > MAX_LEN) {
        return;
    }
    memcpy(buf, msg, len);
}

int tail() { return 0; }
"""


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "msg.cpp").write_text(CPP, encoding="utf-8")
    return tmp_path


def test_read_lines(repo: Path) -> None:
    assert read_lines(repo, "src/msg.cpp", 3, 5) == "int helper(int x) {\n    return x + 1;\n}"


def test_read_lines_missing_file(repo: Path) -> None:
    assert read_lines(repo, "nope.cpp", 1, 10) == ""


def test_read_lines_clamps_out_of_range(repo: Path) -> None:
    """越界行号要收敛而不是抛错 —— 路径里的行号来自分析器，未必准。"""
    assert read_lines(repo, "src/msg.cpp", 1, 10_000)
    assert read_lines(repo, "src/msg.cpp", 10_000, 10_001) == ""


def test_read_function_covers_whole_body(repo: Path) -> None:
    """★ 必须给完整函数体。

    L3 判断可达性靠的就是中间函数的完整逻辑，截断会直接导致误判，
    而且从判定结果上看不出来。
    """
    body = read_function(repo, "src/msg.cpp", 10)
    assert "DecodeMessage" in body
    assert "memcpy(buf, msg, len);" in body
    assert body.rstrip().endswith("}")
    assert "tail()" not in body


def test_read_function_ignores_braces_in_literals_and_comments(repo: Path) -> None:
    """★ 字符串里的 } 和注释里的 { 都不能影响配对。

    朴素的大括号计数会在这里提前收尾，产出一个断掉的函数体。
    """
    body = read_function(repo, "src/msg.cpp", 10)
    assert "a string with } brace" in body
    assert "a comment with { brace" in body
    assert "if (len > MAX_LEN)" in body


def test_read_function_finds_helper(repo: Path) -> None:
    body = read_function(repo, "src/msg.cpp", 4)
    assert "int helper" in body and "DecodeMessage" not in body


def test_read_function_missing_file(repo: Path) -> None:
    assert read_function(repo, "nope.cpp", 1) == ""


def test_estimate_tokens_is_monotonic() -> None:
    assert estimate_tokens("") == 0
    assert estimate_tokens("a" * 100) < estimate_tokens("a" * 200)
