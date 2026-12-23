"""``(file, line) → 函数名`` 的解析测试。

这一层存在的唯一理由：``Loc.func`` 的契约是<b>函数名</b>，而 SARIF 不给
函数名。所以它的返回值会被 ``l4_poc`` 的输入闸门直接读（``not sink.func``
就拒绝），**返回值必须是名字**：空串是允许的（触发具名降级），
但绝不能是一个源码片段或别的东西——那会让探针插错函数，
产出一个"看起来成功、实际瞄错地方"的 PoC。
"""

from __future__ import annotations

from pathlib import Path

import pytest

from ohos_audit.l2_dataflow.funcname import FunctionResolver, enclosing_function

UAF_FIXTURES = Path(__file__).parent / "uaf_real_fixture"

NS_SRC = "\n".join(
    [
        "namespace ns {",  # 1
        "class Foo {",  # 2
        "public:",  # 3
        "  int bar(int x) {",  # 4
        "    return x + 1;",  # 5
        "  }",  # 6
        "};",  # 7
        "}  // namespace ns",  # 8
    ]
)


def test_plain_function_name() -> None:
    assert enclosing_function("int handle(int n) {\n  return n;\n}\n", 1) == "handle"


def test_line_inside_the_body_resolves_to_the_same_name() -> None:
    src = "int handle(int n) {\n  int x = n;\n  return x;\n}\n"
    assert enclosing_function(src, 3) == "handle"


def test_pointer_returning_function_name() -> None:
    """``struct Buf *make_buf(...)`` 要比普通函数多穿一层 pointer_declarator。"""
    src = "struct Buf *make_buf(int n) {\n  return 0;\n}\n"
    assert enclosing_function(src, 2) == "make_buf"


def test_method_gets_a_qualified_name() -> None:
    """限定名是可接受的返回值（调用方按需要取尾段），但绝不能是空串。"""
    assert enclosing_function(NS_SRC, 4) == "ns::Foo::bar"


# ------------------------------------------------- 类外成员定义（丢类名的坑）

OUT_OF_CLASS = "\n".join(
    [
        "namespace OHOS {",  # 1
        "int32_t SoftBusClientStub::OnRemoteRequest(uint32_t code) {",  # 2
        "  return code;",  # 3
        "}",  # 4
        "}  // namespace OHOS",  # 5
    ]
)


def test_out_of_class_definition_keeps_the_class_name() -> None:
    """★ 类外成员定义必须带类名 —— 这是 OHOS C++ 的主流写法。

    实测：29 个语料快照、2500 个 C/C++ 文件里 25174 个函数定义有 19039 个
    （75.6%）是这种"头文件里声明、.cpp 里定义"的形态。丢了类名，``sink.func``
    会变成 ``OHOS::OnRemoteRequest``，而 ASan 打的帧是
    ``OHOS::SoftBusClientStub::OnRemoteRequest`` —— 两者互不为后缀，
    ``l4_poc`` 的签名比对会把一条真的打中 sink 的 PoC 读成没打中。

    这条测试在修之前是红的：旧实现只走词法父链（``namespace OHOS``），
    declarator 上的 ``SoftBusClientStub::`` 整段没取。
    """
    assert (
        enclosing_function(OUT_OF_CLASS, 3)
        == "OHOS::SoftBusClientStub::OnRemoteRequest"
    )


def test_out_of_class_definition_without_namespace() -> None:
    """全局作用域下的类外定义：类名同样不许丢。"""
    src = "int Foo::bar() {\n  return 1;\n}\n"
    assert enclosing_function(src, 2) == "Foo::bar"


def test_nested_class_scope_in_declarator() -> None:
    """``Outer::Inner::f`` —— declarator 的 scope 本身是限定名，要递归取全。"""
    src = "int Outer::Inner::f() {\n  return 1;\n}\n"
    assert enclosing_function(src, 2) == "Outer::Inner::f"


def test_lexical_and_declarator_prefix_do_not_double_up() -> None:
    """★ 两段来源说的是同一件事时不许拼成 ``ns::ns::Foo::bar``。

    这个写法（在 ``namespace ns`` 里写 ``int ns::Foo::bar()``）合法，
    拼重复会得到一个源码里根本不存在的名字 —— 而它看起来"更像"合格的
    限定名，比空串更难发现。
    """
    src = "\n".join(
        [
            "namespace ns {",  # 1
            "int ns::Foo::bar() {",  # 2
            "  return 1;",  # 3
            "}",  # 4
            "}",  # 5
        ]
    )
    assert enclosing_function(src, 3) == "ns::Foo::bar"


def test_outside_any_function_is_empty() -> None:
    assert enclosing_function("int x = 1;\n", 1) == ""


def test_non_positive_line_is_empty() -> None:
    assert enclosing_function("int handle(int n) { return n; }\n", 0) == ""


def test_unparsable_line_number_is_empty_not_an_exception() -> None:
    """行号超出文件末尾时不许抛——SARIF 的行号来自分析器，我们不改它。"""
    assert enclosing_function("int handle(int n) { return n; }\n", 999) == ""


def test_resolver_reads_the_real_codeql_fixture() -> None:
    """用真 CodeQL 产出的靶子锁定 resolve：SARIF 里 line=16 就是 ``handle``。"""
    root = UAF_FIXTURES
    resolve = FunctionResolver(root)
    assert resolve("uaf.cpp", 16) == "handle"
    assert resolve("uaf.cpp", 7) == "make_buf"
    # 同一个 (file, line) 走缓存，结果必须一致
    assert resolve("uaf.cpp", 16) == "handle"


def test_resolver_without_source_root_is_empty() -> None:
    """只拿到一份 SARIF 做离线复算时不许抛，一律空串。"""
    resolve = FunctionResolver(None)
    assert resolve("uaf.cpp", 16) == ""


def test_resolver_missing_file_is_empty() -> None:
    resolve = FunctionResolver(UAF_FIXTURES)
    assert resolve("does_not_exist.cpp", 1) == ""


def test_resolver_accepts_absolute_uri(tmp_path: Path) -> None:
    """SARIF 的 uri 既可能是相对也可能被展开成绝对路径。"""
    src = tmp_path / "a.cpp"
    src.write_text("int f() { return 1; }\n", encoding="utf-8")
    assert FunctionResolver(tmp_path)(str(src), 1) == "f"


@pytest.mark.parametrize("bad", ["", "  "])
def test_resolver_refuses_blank_uri(bad: str) -> None:
    assert FunctionResolver(UAF_FIXTURES)(bad, 1) == ""
