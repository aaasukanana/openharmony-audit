"""``core.csrc`` 测试 —— L0/L1 共用的 C/C++ 结构工具。

第一性：这个模块是 L0 攻击面提取的地基，而它此前<b>没有任何专属测试</b>。
后果是可验证的：嵌套 switch 的分支会漏到外层、``::`` 限定名回溯差一位、
模板实参的调用被整条漏掉、C 风格八进制标签读成 None——四条都不报错，
只是安静地给出错的结果。

所以这里逐条钉死。**与 tree-sitter 后端的逐字节一致性不在这里测**：
那是 L0 的双后端约定，测在 ``l0_attack_surface/tests/test_l0.py``。
本文件测的是 csrc 自己的契约。
"""

from __future__ import annotations

import pytest

from ohos_audit.core import (
    Span,
    case_code,
    extract_calls,
    find_function_span,
    function_body,
    iter_class_bodies,
    iter_switch_cases,
    mask_noncode,
)

# ------------------------------------------------------------ 夹具

NESTED = """int32_t OnRemoteRequest(uint32_t code, MessageParcel &data,
                            MessageParcel &reply, MessageOption &option)
{
    switch (code) {
        case OPEN_SESSION: {
            std::u16string name = data.ReadString();
            switch (SubCode(data)) {
                case INNER_A:
                    HandleInnerA(data);
                    break;
                case INNER_B:
                    HandleInnerB(data);
                    break;
                default:
                    HandleUnknown(data);
                    break;
            }
            reply.WriteInt32(OpenSession(name));
            break;
        }
        case CLOSE_SESSION: {
            switch (SubCode(data)) {
                case INNER_C:
                    HandleInnerC(data);
                    break;
            }
            reply.WriteInt32(0);
            break;
        }
        default:
            return IPCObjectStub::OnRemoteRequest(code, data, reply, option);
    }
    return ERR_NONE;
}
"""

QUALIFIED_RETURN = """std::u16string OnRemoteRequest(uint32_t code, MessageParcel &data,
                                   MessageParcel &reply, MessageOption &option)
{
    switch (code) {
        case 010: {
            (void)data.ReadInt32();
            reply.WriteInt32(HandleOctal(data));
            break;
        }
        default:
            return {};
    }
}
"""


def _cases(
    source: str, fn_name: str = "OnRemoteRequest"
) -> list[tuple[str, list[str]]]:
    """把一份源码逐分支跑成 ``(标签, 该分支的调用名)``。"""
    masked = mask_noncode(source)
    fn = find_function_span(masked, fn_name)
    assert fn is not None, f"没找到 {fn_name}"
    body = function_body(masked, fn)
    return [
        (c.label, extract_calls(masked[c.span.start : c.span.end]))
        for c in iter_switch_cases(masked, body, source=source)
    ]


# ------------------------------------------------------------ 掩码


def test_mask_blanks_comments_and_strings_to_equal_length() -> None:
    """掩码必须<b>等长</b>替换。

    第一性：csrc 的所有 ``Span`` 都是掩码文本上的字符下标，用来切<b>原文</b>。
    掩码一变短，下标就全部错位——而错位后的切片仍然是"一段合法的 C++"，
    看不出来切歪了。
    """
    src = 'case A: x = "case B:"; // case C:\ncase D: y = 1;'
    masked = mask_noncode(src)
    assert len(masked) == len(src)
    # 字符串与注释里的 case 都被抹掉，只剩两个真的
    assert masked.count("case ") == 2
    # 抹掉的位置变成等长空白而不是空串
    lit = src.index('"case B:"')
    assert masked[lit : lit + 9] == " " * 9
    cmt = src.index("// case C:")
    assert masked[cmt : cmt + 10] == " " * 10
    # 没被抹掉的部分原样保留
    assert masked[:lit] == src[:lit]


def test_span_offsets_index_the_original_text() -> None:
    """掩码上的下标切原文，必须切回原文的内容。"""
    src = "foo(); /* bar(); */ baz();"
    masked = mask_noncode(src)
    call_span = Span(masked.index("baz"), masked.index("baz") + 3)
    assert src[call_span.start : call_span.end] == "baz"


# ------------------------------------------------------------ switch 分支


def test_nested_switch_labels_do_not_leak_to_the_outer_switch() -> None:
    """★ 嵌套 switch 的标签不许算进外层。

    第一性：一个 ``case`` 就是一个 IPC 攻击面入口。内层标签漏到外层，
    一条命令就裂成三条，凭空多出的两条会进 prompt、进报告，
    而报告里的攻击面数量是交付件的一部分——虚高就是虚报覆盖。
    """
    labels = [label for label, _ in _cases(NESTED)]
    # ``default`` 也在产出之列——是否忽略它由调用方决定（L0 忽略，
    # 因为默认分支不可被调用方寻址），csrc 不替它做决定
    assert labels == ["OPEN_SESSION", "CLOSE_SESSION", "default"]
    assert "INNER_A" not in labels
    assert "INNER_B" not in labels
    assert "INNER_C" not in labels


def test_nested_calls_still_belong_to_the_outer_case() -> None:
    """★ 内层标签要跳过，但内层代码<b>不能</b>跳过。

    第一性：内层 switch 通常就写在 ``case OPEN_SESSION:`` 的处理体里，
    它调度到的处理函数是在处理这条命令的过程中被调用的。
    把内层整段丢掉，等于说"这条命令什么都没干"——
    这正是攻击面建模最不该有的结果，而且是静默的。
    """
    by_label = dict(_cases(NESTED))
    assert "HandleInnerA" in by_label["OPEN_SESSION"]
    assert "HandleInnerB" in by_label["OPEN_SESSION"]
    assert "HandleUnknown" in by_label["OPEN_SESSION"]
    assert "OpenSession" in by_label["OPEN_SESSION"]
    # 内层处理函数不许记到 CLOSE_SESSION 名下
    assert "HandleInnerA" not in by_label["CLOSE_SESSION"]
    assert "HandleInnerC" in by_label["CLOSE_SESSION"]


def test_no_switch_yields_no_cases() -> None:
    """没有 switch 就是没有分支——不许凭别的东西造出分支来。"""
    src = "void f(int code) {\n    if (code) { g(); }\n}\n"
    masked = mask_noncode(src)
    fn = find_function_span(masked, "f")
    assert fn is not None
    assert list(iter_switch_cases(masked, function_body(masked, fn), source=src)) == []


# ------------------------------------------------------------ 签名跨度


def test_qualified_return_type_stays_in_the_signature() -> None:
    """★ ``::`` 限定名回溯要整对跳过，不能只退一格。

    第一性：L3 读的就是这段跨度。差一位会让切片以 ``:`` 开头、
    同时丢掉返回类型——判断依据少一半，而切片本身仍是合法 C++，
    看不出错。
    """
    masked = mask_noncode(QUALIFIED_RETURN)
    fn = find_function_span(masked, "OnRemoteRequest")
    assert fn is not None
    head = masked[fn.start : fn.end].lstrip()
    assert head.startswith("std::u16string OnRemoteRequest"), head[:60]
    assert not head.startswith(":"), "签名以冒号开头说明 :: 回溯差了一位"


def test_access_specifier_still_terminates_the_signature() -> None:
    """反方向也要守住：单个 ``:`` 之后开始，不许把 ``public:`` 吃进来。"""
    src = "public:\n    int32_t Handle(uint32_t code) {\n        return 0;\n    }\n"
    masked = mask_noncode(src)
    fn = find_function_span(masked, "Handle")
    assert fn is not None
    head = masked[fn.start : fn.end].lstrip()
    assert head.startswith("int32_t Handle"), head[:60]
    assert "public" not in head


# ------------------------------------------------------------ case 标签的数值


@pytest.mark.parametrize(
    ("label", "want"),
    [
        ("12", 12),
        ("0x1f", 31),
        ("-1", -1),
        ("0", 0),
        # C 风格八进制：010 是 8，不是 10，也不是"读不出来"
        ("010", 8),
        ("0777", 511),
        ("0u", 0),
        ("42UL", 42),
        # C++14 数字分隔符：先删分隔符，再按 C 的规则读
        ("1'000", 1000),
        ("0'20", 16),  # 八进制 020
        ("0x1F'000", 0x1F000),
        # 撇号两侧不是数字时不删：``'1'`` 的字符值是 49，不是 1。
        # 读不出来就是 None——比"读出来一个错的值"好。
        ("'1'", None),
        # 符号常量的值编译期才定，拿不到就是 None，不猜
        ("OPEN_SESSION", None),
        ("1f", None),
        ("08", None),  # 前导零但含 8 → 不是合法八进制，也不是十进制字面量
        ("", None),
        ("default", None),
    ],
)
def test_case_code_reads_c_literals_by_c_rules(label: str, want: int | None) -> None:
    """★ ``case`` 标签要按 <b>C</b> 的字面量规则读，不是 Python 的。

    第一性：``int(s, 0)`` 是 Python 的规则，它拒绝前导零（``010`` 在
    Python 里是非法字面量）。用 Python 的规则读 C 源码，一批合法的
    数字标签会读成 None，于是下游只拿到"这是个符号常量"，
    静默地对不上协议号。
    """
    assert case_code(label) == want


# ------------------------------------------------------------ 调用名


def test_extract_calls_matches_the_documented_conventions() -> None:
    """调用名的两种限定形式、模板实参、消歧关键字，一次钉死。

    第一性：``body_calls`` 会进 prompt、进报告，并与 tree-sitter 后端的
    产出直接互比。这里写死的是<b>实测过的后端口径</b>，
    不是"看起来合理"的形式。
    """
    src = (
        "GetVector<int>(d);\n"
        "DoWork<K, V>(d);\n"
        "holder.push_back(1);\n"
        "static_cast<Foo *>(ptr);\n"
        "IPCSkeleton::GetCallingTokenID();\n"
        "std::vector<int>::push_back(2);\n"
        "obj.template fetch<Key>(3);\n"
        "A::template other<int>(4);\n"
        "if (a < b) { c(); }\n"
        "Outer::Inner::Deep(d);\n"
    )
    assert extract_calls(mask_noncode(src)) == [
        # 消歧关键字 ``template`` 是被调用表达式原文的一部分
        "A::template other",
        "DoWork",
        "GetVector",
        "IPCSkeleton::GetCallingTokenID",
        "Outer::Inner::Deep",
        "c",
        # 接收者（``.`` / ``->``）不进名字，函数名本身保留
        "push_back",
        # 四种 cast 在后端里就是 call_expression，所以照收
        "static_cast",
        # 模板实参连同它所在的限定段一起切掉
        "std::vector",
        "template fetch",
    ]


def test_extract_calls_ignores_masked_out_calls() -> None:
    """注释与字符串里的 ``foo(`` 不是调用。

    第一性：把它算进来会让"这个分支做了什么"的多一条假证据，
    而假的证据同样会进 prompt。
    """
    src = '// memcpy(dst, src, n);\nconst char *s = "strlen(x)";\nreal(y);\n'
    assert extract_calls(mask_noncode(src)) == ["real"]


def test_extract_calls_is_deterministic() -> None:
    """产物必须逐字节可复现，否则内容寻址缓存全部失效。"""
    src = "b(); a(); b(); c();"
    first = extract_calls(mask_noncode(src))
    assert first == sorted(first)
    assert first == extract_calls(mask_noncode(src))


# ------------------------------------------------------------ 掩码：字面量边界


@pytest.mark.parametrize(
    ("name", "src"),
    [
        # C++14 数字分隔符。当成字面量起始 → 一路挖到下一个撇号，
        # 而下一个撇号在几百行外 → 整份文件的有效代码被抹光。
        ("十进制", "int a = 1'000;\nok(a);\n"),
        ("十六进制", "int a = 0x1F'000;\nok(a);\n"),
        ("二进制", "int a = 0b1010'1010;\nok(a);\n"),
        ("多位", "int a = 1'000'000;\nok(a);\n"),
    ],
)
def test_mask_keeps_digit_separators(name: str, src: str) -> None:
    """★ ``1'000`` 的撇号是数字分隔符，不是字符字面量的开始。

    第一性：判错的代价不是"这一行错了"，而是<b>整份文件被抹光</b>——
    掩码从那个撇号一路挖到下一个撇号，中间所有代码都变成空白。
    扫描器随后产出 0 个接口，不抛异常、不记降级，
    报告上就是"这个 stub 没有可调用入口"。
    """
    masked = mask_noncode(src)
    assert len(masked) == len(src), "掩码必须等长"
    assert "ok(a)" in masked, f"{name}：{masked!r}"


@pytest.mark.parametrize(
    ("name", "src"),
    [
        ("单字符", "char c = 'a';\nok(c);\n"),
        ("转义撇号", "char q = '\\'';\nok(q);\n"),
        ("宽字符", "wchar_t w = L'a';\nok(w);\n"),
        ("UTF-8 字符", "char8_t u = u8'a';\nok(u);\n"),
        # ``case`` 的 ``e`` 是十六进制数字母：只看撇号两侧会被误判成分隔符
        ("case 后无空格", "switch(c){ case'A': ok(1); }\n"),
    ],
)
def test_mask_still_blanks_real_char_literals(name: str, src: str) -> None:
    """反方向：真字符字面量必须照旧挖掉。

    第一性：数字分隔符那条判据放宽过头，字符字面量就不再被掩码，
    字符串里的 ``case`` 又变回"代码"——攻击面凭空多出分支。
    两个方向都要守住，这也是 ``case'A':`` 那个用例存在的理由。
    """
    masked = mask_noncode(src)
    assert len(masked) == len(src)
    assert "ok(" in masked or "case" in masked
    # 字面量本体（含引号）必须已经变成空白
    lit = src.index("'")
    assert masked[lit] == " ", f"{name}：字面量没被挖掉 → {masked!r}"


@pytest.mark.parametrize(
    ("name", "src"),
    [
        ("空分隔符", 'const char* s = R"(he said "}")";\nreal();\n'),
        ("自定义分隔符", 'const char* s = R"xx(a)"b)xx";\nreal();\n'),
        ("跨行", 'const char* s = R"(\nline " one\n)";\nreal();\n'),
        ("UTF-8 前缀", 'const char* s = u8R"(a)b)";\nreal();\n'),
    ],
)
def test_mask_handles_raw_string_literals(name: str, src: str) -> None:
    """★ 原始字符串 ``R"(…)`` 要整段挖掉，不能被正文里的 ``"`` 提前收尾。

    第一性：按普通字面量处理，掩码会在正文第一个 ``"`` 处收尾，
    后面的内容重新变成"代码"。掩码长度仍然对得上（等长不变量不破），
    所以没有任何异常迹象——只是函数体从中间被截断，
    后面那些调用一个都不会出现在 ``body_calls`` 里。
    """
    masked = mask_noncode(src)
    assert len(masked) == len(src)
    assert "real(" in masked, f"{name}：原始字符串后面的代码被吃掉了 → {masked!r}"
    assert "he said" not in masked and "line " not in masked


def test_mask_confines_damage_of_an_unterminated_quote_to_one_line() -> None:
    """★ 起点判错时，最多毁掉一行，不能毁掉整个文件。

    第一性：字面量<b>不能跨行</b>（真续行是 ``\\`` 加换行，由转义分支处理），
    所以在一行之内没等到收尾引号，就说明起点判错了。原先会继续往下挖到
    文件尾——一个坏引号换来整份文件的静默失效。
    """
    src = 'int a = 1;\nchar* s = "unterminated\nreal_work();\nmore();\n'
    masked = mask_noncode(src)
    assert len(masked) == len(src)
    assert "real_work();" in masked
    assert "more();" in masked


def test_raw_string_prefix_needs_a_token_boundary() -> None:
    """``fooR"x"`` 里的 ``R`` 是变量名的一部分，不是原始字符串前缀。"""
    src = 'int fooR = 1; bar("x"); baz();\n'
    masked = mask_noncode(src)
    assert len(masked) == len(src)
    assert "baz();" in masked
    assert "fooR = 1" in masked


# ------------------------------------------------------------ 类体：限定符与模板


def test_class_with_attribute_prefix_is_found_under_its_real_name() -> None:
    """★ ``class __attribute__((…)) Foo {`` 的类名是 ``Foo``，不是 ``__attribute__``。

    第一性：调用方按类名找 stub（``"stub" in name.lower()``）。
    名字取错等于整个类看不见——漏掉的是一整类攻击面，不是一两个分支。
    原先的实现还会更早失败：一见 ``(`` 就断定"这不是定义"，
    于是这种写法的类<b>整类消失</b>。
    """
    src = (
        'class __attribute__((visibility("default"))) DemoStub {\n'
        "public:\n    void f() {}\n};\n"
    )
    assert [c.name for c in iter_class_bodies(mask_noncode(src))] == ["DemoStub"]


@pytest.mark.parametrize(
    ("name", "src"),
    [
        ("导出宏", "class MY_API DemoStub {\npublic:\n    void f() {}\n};\n"),
        ("final", "class DemoStub final {\npublic:\n    void f() {}\n};\n"),
        ("属性列表", "class [[nodiscard]] DemoStub {\npublic:\n    void f() {}\n};\n"),
        ("基类列表", "class DemoStub : public IRemoteStub {\nvoid f() {}\n};\n"),
    ],
)
def test_class_name_is_the_last_identifier_before_the_body(name: str, src: str) -> None:
    """名字前的限定符形式不唯一，但名字永远是类体前最后一个标识符。"""
    assert [c.name for c in iter_class_bodies(mask_noncode(src))] == ["DemoStub"], name


def test_template_parameter_class_keyword_does_not_duplicate_the_class() -> None:
    """★ ``template <class T> class Foo {`` 只能产出一个类。

    第一性：模板参数里的 ``class`` 和类关键字在文本上一样，
    ``iter_identifier`` 会照收。从这个位置起步扫描会一路扫到 ``Foo``
    的类体，于是同一个类体产出两次（修复前还会给出名为 ``T`` 的幻影类）。
    调用方按类名筛 stub，重复项会变成重复的接口——报告里的攻击面数量翻倍。
    """
    src = "template <class T>\nclass DemoStub {\npublic:\n    void f() {}\n};\n"
    bodies = list(iter_class_bodies(mask_noncode(src)))
    assert [c.name for c in bodies] == ["DemoStub"]
    assert len({c.span.start for c in bodies}) == len(bodies), "同一类体不许产出两次"


# ------------------------------------------------------------ case 标签：字面量


def test_char_literal_case_labels_are_reported() -> None:
    """★ ``case 'a':`` 是一条真分支，不许丢。

    第一性：标签在掩码里已经被挖空（``case    :``），只按掩码读会得到
    空标签，于是这条分支被静默跳过——一条 IPC 命令入口凭空消失。
    更麻烦的是<b>两个后端会不一样</b>：tree-sitter 报得出来，扫描器报不出来，
    于是"装没装 tree-sitter"会得出不同的攻击面。所以标签必须按原文读。
    """
    src = (
        "void OnRemoteRequest(int code) {\n"
        "    switch (code) {\n"
        "        case 'a':\n            HandleA();\n            break;\n"
        "        case 'b':\n            HandleB();\n            break;\n"
        "        case 0x1f:\n            HandleC();\n            break;\n"
        "    }\n"
        "}\n"
    )
    assert [(label, calls) for label, calls in _cases(src)] == [
        ("'a'", ["HandleA"]),
        ("'b'", ["HandleB"]),
        ("0x1f", ["HandleC"]),
    ]


def test_switch_labels_reject_a_source_of_a_different_length() -> None:
    """掩码与原文不等长 = 调用方搞错了，必须当场说，不能按偏移硬切。"""
    masked = mask_noncode(
        "void f(int c) {\n    switch (c) {\n        case 1: g();\n    }\n}\n"
    )
    fn = find_function_span(masked, "f")
    assert fn is not None
    body = function_body(masked, fn)
    with pytest.raises(ValueError, match="等长"):
        list(iter_switch_cases(masked, body, source="短得多"))


# ------------------------------------------------------------ 不是调用的东西


@pytest.mark.parametrize(
    ("name", "src"),
    [
        ("构造函数初始化", "Foo f(1);\n"),
        ("限定类型", "os::AutoLock lock(mutex_);\n"),
        ("内置类型", "unsigned int n(5);\n"),
        ("模板类型", "std::lock_guard<std::mutex> lk(m);\n"),
        ("嵌套模板", "std::map<int, std::vector<int>> m2(1);\n"),
        # tree-sitter 把语句开头的 ``a<b> c(d);`` 读成声明（最令人困惑的解析）
        ("最令人困惑的解析", "a < b > c(d);\n"),
    ],
)
def test_extract_calls_ignores_declarations(name: str, src: str) -> None:
    """★ 声明不是调用。

    第一性：``body_calls`` 是「这条命令做了什么」的证据，会进 prompt、
    进报告。多一条假证据和少一条真证据一样坏，只是坏得更容易被相信——
    报告上写着这条 IPC 命令调用了 ``lk``，而 ``lk`` 根本不是函数。
    """
    assert extract_calls(mask_noncode(src)) == [], name


@pytest.mark.parametrize(
    ("name", "src", "want"),
    [
        # 反方向：这些形状和声明只差一个词，但都是真调用
        ("return", "return Foo(1);\n", ["Foo"]),
        ("赋值", "y = foo(1);\n", ["foo"]),
        ("解引用", "*foo(1);\n", ["foo"]),
        ("比较表达式", "bool z = a > f(1);\n", ["f"]),
        ("括号内比较", "x = (a<b) > f(c);\n", ["f"]),
        ("co_await", "co_await foo(1);\n", ["foo"]),
        ("语句开头", "foo(1);\n", ["foo"]),
        ("模板调用", "Foo<int>(1);\n", ["Foo"]),
        ("限定模板调用", "std::vector<int>::push_back(2);\n", ["std::vector"]),
    ],
)
def test_extract_calls_still_reports_real_calls(
    name: str, src: str, want: list[str]
) -> None:
    """反方向：排除声明的规则不许把真调用一起吃掉。

    第一性：这类规则最危险的失败方向是<b>漏报</b>——攻击面安静地少一块。
    所以每条"不是调用"的判据都要配一组贴着它边界的反例，
    上面这些就是那些边界（``bool z = a > f(1);`` 里 ``f`` 前面也是个 ``>``）。
    """
    assert extract_calls(mask_noncode(src)) == want, name


@pytest.mark.parametrize(
    ("name", "src"),
    [
        ("普通 new", "auto p = new Foo(1);\n"),
        ("placement new", "auto p = new (std::nothrow) Foo(1);\n"),
        ("限定类型 new", "auto p = new std::vector<int>(n);\n"),
        ("嵌套 new", "Foo *q = new Foo(new Bar(2));\n"),
        ("数组 new", "auto p = new int[5];\n"),
        ("无实参 new", "auto p = new Foo;\n"),
    ],
)
def test_extract_calls_ignores_new_expressions(name: str, src: str) -> None:
    """★ ``new Foo(1)`` 里的 ``Foo`` 不是被调函数。

    第一性：tree-sitter 里 ``new`` 表达式是 ``new_expression``，
    类型和实参表都是它的字段，<b>没有</b> ``call_expression``。
    扫描器把 ``Foo`` 算成调用，两个后端就会给出不同的 ``body_calls``——
    而双后端的意义正是"装没装 tree-sitter 不影响结论"。
    """
    assert extract_calls(mask_noncode(src)) == [], name


def test_new_expression_scan_stops_at_a_statement_boundary() -> None:
    """反方向：``new`` 的影响范围止于它自己那条语句。

    第一性：判定是往前退着找 ``new``，退得太远就会把
    ``new Foo(1); Handle(p);`` 里的 ``Handle`` 一起吃掉——
    那是一条真调用，丢了不会有人发现。
    """
    src = "auto p = new Foo(1);\nHandle(p);\n"
    assert extract_calls(mask_noncode(src)) == ["Handle"]
