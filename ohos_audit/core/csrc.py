"""C/C++ 源码结构工具 —— 掩码、定位、切分。

第一性：L0 的降级扫描器与 L1 的上下文选择器都要「在源码里定位结构」，
而<b>两者都不能用正则</b>。

正则在注释与字面量上会静默出错：一条 ``// case FOO:`` 注释让分支数多一条，
一个函数体里的 ``"}"`` 字符串让函数体提前截断。这两类错误都<b>不抛异常</b>——
它们产出「语法上看着完整、内容却是错的」结果，而下游（L0-b 的 prompt、
L3 的判定）无从察觉。多出来的分支会被当成真实攻击面写进报告，
提前截断的函数体会让 L3 看不到后半段的判空与校验，于是「不安全的代码」
看起来像「安全的」。

所以本模块的全部工具都建立在同一条前提上：
**先掩码，再在掩码文本上定位，最后拿偏移去原文切片。**

## 掩码必须等长

``mask_noncode`` 把注释与字面量挖成<b>等长空白</b>，而不是删除。
原因：所有 ``Span`` 都是字符偏移，调用方拿它去 ``text[span.start:span.end]``
取原文（见 ``l1_build.context``）。长度一变，偏移全部错位——
而且是错得很安静的那种：切片仍然成功，只是取到了别的代码。
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass

#: 找 ``{`` 时向后看多远。超出的按「没有函数体」处理。
#: 有上限是刻意的：畸形输入上无界前进比漏一个函数贵得多。
_LOOKAHEAD = 512

#: ``extract_calls`` 不认为调用名的词。三类，都不是函数名（关键字或
#: 运算符），后面跟 ``(`` 时和调用长得一模一样：
#:
#: * <b>控制流</b>：``if (``、``while (``、``switch (``、``return (``…
#: * <b>运算符关键字</b>：``delete (p)``、``new (std::nothrow)``、
#:   ``operator ()``、``and (``…
#: * <b>取类型/求值</b>：``sizeof (``、``alignof (``、``decltype (``…
_NOT_CALLS = frozenset(
    {
        "if",
        "for",
        "while",
        "switch",
        "return",
        "sizeof",
        "catch",
        "do",
        "else",
        "case",
        "delete",
        "new",
        "throw",
        "goto",
        "co_await",
        "co_yield",
        "co_return",
        "operator",
        "typeid",
        "alignof",
        "decltype",
        "noexcept",
        "requires",
        "static_assert",
        "and",
        "or",
        "not",
        "and_eq",
        "or_eq",
        "xor_eq",
        "not_eq",
        "bitand",
        "bitor",
        "xor",
        "compl",
    }
)

#: 能<b>紧挨在调用之前</b>的关键字。只用在「它前面那个词是不是类型名」
#: 这一个判断上：紧跟在关键字后面的名字是<b>调用</b>（``return Foo(x)``），
#: 紧跟在标识符后面的名字是<b>声明符</b>（``Foo f(x)``）。
#:
#: 这个集合<b>少一个成员，就会把一次真调用静默丢掉</b>——所以宁可多收。
#: 反过来不能多收的是类型关键字（``int``/``char``/``void``…）：
#: ``unsigned int n(5);`` 里 ``n`` 前面的 ``int`` 必须<b>不</b>在这个集合里，
#: 否则那条声明会被当成调用。
_CALL_PRECEDING_KEYWORDS = _NOT_CALLS | frozenset({"template", "using", "typedef"})

#: 注意：``static_cast<Foo*>(p)`` 这类<b>不要</b>加进 ``_NOT_CALLS``。
#: 直觉上它们是 cast 不是调用，但 tree-sitter 的 C++ 语法把
#: ``static_cast<...>(...)`` 解析成 ``call_expression``（``cast_expression``
#: 只留给 C 风格的 ``(T)x``）。两个后端必须逐字节一致，
#: 所以这里跟着后端走，不跟着直觉走——实测过：排除它们会立刻产生分歧。


# ============================================================ 基本类型


@dataclass(frozen=True, slots=True)
class Span:
    """源码里的字符偏移区间 ``[start, end)``。

    用字符偏移而不是行列号：调用方几乎总是拿它直接去
    ``text[span.start:span.end]`` 切片，换成行列号还得再做一次转换，
    而那次转换正是引入 off-by-one 的地方。
    """

    start: int
    end: int

    def __len__(self) -> int:
        return self.end - self.start


@dataclass(frozen=True, slots=True)
class ClassBody:
    """一个 ``class`` / ``struct`` 的定义。

    ``span`` 覆盖<b>花括号及其内容</b>（不含类名与基类列表）：
    调用方拿它切片后要在里面找成员函数，把类名带进来只会让
    同名函数更容易被误认。
    """

    name: str
    span: Span


@dataclass(frozen=True, slots=True)
class SwitchCase:
    """``switch`` 里的一条 ``case`` / ``default`` 分支。

    ``label`` 是标签原文（``OPEN_SESSION`` / ``0x12`` / ``default``），
    ``code`` 只在标签是数字字面量时给出——符号常量的值编译期才确定，
    <b>拿不到就是 None，不猜</b>。
    """

    label: str
    code: int | None
    span: Span


# ============================================================ 掩码


def mask_noncode(text: str) -> str:
    """把注释、字符串、字符字面量挖成等长空白。

    换行符原样保留，因此掩码文本与原文<b>逐行对应</b>，
    偏移也对得上。这是全模块的地基：所有定位都在它的产物上做。

    有<b>两种撇号不是字符字面量</b>，必须区别对待，它们的失败方式都是
    静默的、而且都是整段整段地丢攻击面：

    ``1'000``
        C++14 的数字分隔符。当成字面量起始，就会一路挖到下一个撇号；
        下一个撇号在几百行之外，于是<b>整份文件的有效代码被抹光</b>，
        扫描器产出 0 个接口——不抛异常、不记降级，报告里就是"这个
        stub 没有可调用入口"。

    ``R"(...)"``
        原始字符串。按普通字面量处理会在正文里第一个 ``"`` 处收尾，
        后面的内容重新变成"代码"——掩码长度仍然对得上（等长不变量不破），
        所以看不出任何异常，只是函数体被从中间截断。
    """
    out = list(text)
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            i = _blank_to(out, text, i, "\n")
        elif ch == "/" and nxt == "*":
            i = _blank_block_comment(out, text, i)
        elif ch == '"':
            raw = _raw_string_at(text, i)
            if raw is None:
                i = _blank_literal(out, text, i, ch)
            else:
                i = _blank_raw_string(out, text, i, raw)
        elif ch == "'":
            # 数字分隔符要<b>先</b>判：它是撇号，但不是字面量起始。
            if _is_digit_separator(text, i):
                i += 1
            else:
                i = _blank_literal(out, text, i, ch)
        else:
            i += 1
    return "".join(out)


def _blank_to(out: list[str], text: str, i: int, stop: str) -> int:
    """从 ``i`` 起把字符挖成空白，直到遇到 ``stop``（不消费它）。"""
    n = len(text)
    while i < n and text[i] != stop:
        out[i] = " "
        i += 1
    return i


def _blank_block_comment(out: list[str], text: str, i: int) -> int:
    """挖掉 ``/* ... */``。未闭合时一直挖到文件尾——比留着不挖安全。"""
    n = len(text)
    out[i] = " "
    out[i + 1] = " "
    j = i + 2
    while j < n:
        if text[j] == "*" and j + 1 < n and text[j + 1] == "/":
            out[j] = " "
            out[j + 1] = " "
            return j + 2
        out[j] = "\n" if text[j] == "\n" else " "
        j += 1
    return j


def _blank_literal(out: list[str], text: str, i: int, quote: str) -> int:
    """挖掉一个字符串/字符字面量，含两端引号。处理转义与续行。

    遇到<b>未转义的换行就收手</b>：C/C++ 的字符串与字符字面量都不能跨行
    （真正的续行是 ``\\`` 加换行，由上面的转义分支吃掉）。所以在这一行
    之内没等到收尾引号，就说明<i>起点判错了</i>——继续往下挖会把后面
    整段真代码一起抹掉。收手最多毁掉一行，而不是整个文件。
    """
    n = len(text)
    out[i] = " "
    j = i + 1
    while j < n:
        if text[j] == "\\":
            out[j] = " "
            if j + 1 < n:
                out[j + 1] = "\n" if text[j + 1] == "\n" else " "
            j += 2
            continue
        if text[j] == quote:
            out[j] = " "
            return j + 1
        if text[j] == "\n":
            return j
        out[j] = " "
        j += 1
    return j


#: 原始字符串的合法前缀，长的在前——``u8R"`` 不能被 ``R"`` 抢先匹配。
_RAW_PREFIXES = ("u8R", "LR", "uR", "UR", "R")

#: 数字分隔符两侧可能出现的字符。十六进制数字母也在内：
#: ``0x1F'000`` 的撇号两边都是十六进制数字。
_DIGIT_CHARS = frozenset("0123456789abcdefABCDEF")

#: 数字字面量里除了数字以外的合法字符（``0x`` / ``0b`` 的前缀、小数点）。
_DIGIT_EXTRA = frozenset("xXbB.")


def _is_digit_separator(text: str, i: int) -> bool:
    """``text[i]`` 是 C++14 的数字分隔符撇号吗。

    判断依据是<b>两侧都是数字、且撇号左边确实是一个完整的数字字面量</b>。
    最后一条是关键：``case'A':`` 里撇号左边是 ``e``（十六进制数字母），
    只看两侧会把它读成分隔符，于是真正的字符字面量不再被掩码——
    字符串里的 ``case`` 又会变回"代码"，攻击面凭空多出分支。

    所以还要往前走到这个 token 的起点，要求它前面不是标识符字符：
    ``case`` 回溯到 ``s`` 时，前面是 ``a``，仍在标识符里，判定失败。
    """
    n = len(text)
    if i == 0 or i + 1 >= n:
        return False
    if text[i - 1] not in _DIGIT_CHARS or text[i + 1] not in _DIGIT_CHARS:
        return False
    j = i - 1
    while j > 0 and (text[j - 1] in _DIGIT_CHARS or text[j - 1] in _DIGIT_EXTRA):
        j -= 1
    if j > 0 and _ident_char(text[j - 1]):
        return False
    # 数字字面量的主体里至少得有一个十进制数字：``0x1F`` 有，
    # 而 ``case'A'`` 那种"光是十六进制字母"的伪 token 没有。
    return any(c in "0123456789" for c in text[j:i])


def _raw_string_at(text: str, i: int) -> str | None:
    """``text[i]`` 是 ``"`` 时，判断它是不是原始字符串的开引号。

    是则返回<b>分隔符</b>（``R"(`` 返回空串、``R"xx(`` 返回 ``"xx"``），
    否则返回 ``None``。

    前缀本身也要判词边界：``fooR"(`` 里的 ``R`` 前面是标识符字符，
    那是变量名的一部分，不是原始字符串前缀。
    """
    for pref in _RAW_PREFIXES:
        start = i - len(pref)
        if start < 0 or text[start:i] != pref:
            continue
        if start > 0 and _ident_char(text[start - 1]):
            continue
        j = i + 1
        while j < len(text) and j - (i + 1) < 16:
            ch = text[j]
            if ch == "(":
                return text[i + 1 : j]
            # 分隔符只能由「非空白、非 ``(``/``)``/``\``」的字符组成。
            # 出现别的，说明这个 ``R`` 不是前缀——不再试更短的前缀，
            # 因为 ``u8R`` 匹配上而 ``R`` 不匹配时，后者一定被词边界挡掉。
            if ch.isspace() or ch in "\\)":
                break
            j += 1
        return None
    return None


def _blank_raw_string(out: list[str], text: str, i: int, delim: str) -> int:
    """挖掉 ``R"delim( ... )delim"``，未闭合时挖到文件尾。

    未闭合也照挖，理由与块注释相同：留着不挖会让后面的内容被当成代码，
    而那是「看起来正常的错误结果」。
    """
    # 前缀连着引号一起挖掉：``u8R"`` / ``LR"`` / ``uR"`` / ``UR"`` / ``R"``
    start = i
    for pref in _RAW_PREFIXES:
        if i >= len(pref) and text[i - len(pref) : i] == pref:
            start = i - len(pref)
            break
    body = i + 1 + len(delim) + 1
    term = ")" + delim + '"'
    end = text.find(term, body)
    stop = len(text) if end == -1 else end + len(term)
    for k in range(start, stop):
        out[k] = "\n" if text[k] == "\n" else " "
    return stop


# ============================================================ 标识符与括号


def iter_identifier(masked: str, word: str) -> Iterator[int]:
    """产出 ``word`` 作为<b>完整标识符</b>出现的每个起始偏移。

    词边界必须自己判：``OnRemoteRequest`` 里含 ``Remote``，
    子串匹配会把它算成一次命中，于是定位到的体是别人的。
    """
    n = len(masked)
    span = len(word)
    if span == 0:
        return
    i = masked.find(word)
    while i != -1:
        before = masked[i - 1] if i > 0 else ""
        after = masked[i + span] if i + span < n else ""
        if not _ident_char(before) and not _ident_char(after):
            yield i
        i = masked.find(word, i + 1)


def _ident_char(ch: str) -> bool:
    return bool(ch) and (ch.isalnum() or ch == "_")


def find_matching_brace(text: str, pos: int) -> int | None:
    """``text[pos]`` 是 ``{`` 时，返回配对 ``}`` 的位置。

    在掩码文本上调用时，注释与字面量里的花括号已被挖空，
    因此计数不会被 ``"}"`` 这类内容带偏。这是它比
    ``str.count`` / 朴素配对强的地方，也是它存在的唯一理由。
    """
    if pos >= len(text) or text[pos] != "{":
        return None
    depth = 0
    for i in range(pos, len(text)):
        ch = text[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
    return None


def _match_paren(text: str, pos: int) -> int | None:
    """``text[pos]`` 是 ``(`` 时返回配对 ``)`` 的位置。"""
    if pos >= len(text) or text[pos] != "(":
        return None
    depth = 0
    for i in range(pos, len(text)):
        ch = text[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
    return None


def _skip_ws(text: str, i: int) -> int:
    n = len(text)
    while i < n and text[i].isspace():
        i += 1
    return i


def split_top_level(text: str, sep: str) -> Iterator[str]:
    """按 ``sep`` 切分，但<b>忽略括号内</b>的分隔符。

    参数表里的 ``std::map<int, std::vector<int>>`` 含逗号，
    朴素 ``split`` 会把它切成两半，而切坏的那半看起来仍像个类型名——
    于是错误的参数表一路带到下游，没人发现。
    """
    depth = 0
    start = 0
    for i, ch in enumerate(text):
        if ch in "([{<":
            depth += 1
        elif ch in ")]}>":
            depth -= 1
        elif ch == sep and depth <= 0:
            yield text[start:i]
            start = i + 1
    yield text[start:]


# ============================================================ 类体


#: 扫类名时不算名字的词：它们出现在名字<b>之后</b>（``final``）
#: 或属于模板头（``template <class T>`` 里的 ``class``、``<typename T>``）。
_NOT_CLASS_NAMES = frozenset({"final", "class", "struct", "typename", "template"})


def iter_class_bodies(masked: str) -> Iterator[ClassBody]:
    """产出 ``class`` / ``struct`` 的定义体。

    只认这两种关键字。IDL 的 ``interface`` 不在这里——套上去一条都找不到，
    然后会静默退化成「用文件名当类名」，那是比找不到更坏的结果
    （见 ``l0_attack_surface.collector._idl_bodies``）。

    按类体起点的偏移去重。``template <class T> class Foo {`` 里那个
    ``class`` 属于<b>模板参数</b>，但在文本上和类关键字长得一样，
    ``iter_identifier`` 会照收；从它起步扫描会一路扫到 ``Foo`` 的类体，
    于是同一个类体被产出两次。调用方按类名筛 stub，重复项会变成
    重复的接口——报告里的攻击面数量翻倍。
    """
    seen: set[int] = set()
    for kw in ("class", "struct"):
        for pos in iter_identifier(masked, kw):
            found = _class_at(masked, pos + len(kw))
            if found is None or found.span.start in seen:
                continue
            seen.add(found.span.start)
            yield found


def _class_at(masked: str, i: int) -> ClassBody | None:
    """从关键字之后定位类名与类体；不是定义（如前向声明）则返回 None。

    名字取<b>类体花括号之前最后一个</b>标识符，不是第一个。名字前面
    可以挂东西，而且形式不唯一::

        class __attribute__((visibility("default"))) Foo { … };
        class MY_API Foo { … };
        class Foo final { … };

    取第一个会拿到 ``__attribute__`` 或 ``MY_API``。调用方是按类名找
    stub 的（``"stub" in name.lower()``），名字取错等于整个类看不见，
    而且不报任何错——这是本节里最贵的一种失败。

    限定符里的 ``(...)`` 整组跳过。原先一见 ``(`` 就断定"这不是定义"，
    于是 ``__attribute__((…))`` 写法的类<b>整类消失</b>。
    """
    n = len(masked)
    i = _skip_ws(masked, i)
    limit = min(n, i + _LOOKAHEAD)
    name = ""
    after_name = False  # 已进入基类列表，后面的标识符不再是类名
    while i < limit:
        ch = masked[i]
        if _ident_char(ch) and not ch.isdigit():
            j = i
            while j < limit and _ident_char(masked[j]):
                j += 1
            word = masked[i:j]
            if not after_name and word not in _NOT_CLASS_NAMES:
                name = word  # 越靠后的越像真名字
            i = _skip_ws(masked, j)
            continue
        if ch == "(":
            # 属性 / 导出宏的参数表：整组跳过，而不是"这里不是定义"
            close = _match_paren(masked, i)
            if close is None:
                return None
            i = _skip_ws(masked, close + 1)
            continue
        if ch == "[":
            # C++11 属性列表 ``[[nodiscard]]``
            end = masked.find("]]", i, limit)
            if end == -1:
                return None
            i = _skip_ws(masked, end + 2)
            continue
        if ch == ":":
            # 基类列表起点：类名已定，``class Foo : public Bar`` 的名字是 Foo
            after_name = True
            i += 1
            continue
        if ch == "{":
            break
        if ch == ";":
            return None
        i += 1
    if not name or i >= limit or masked[i] != "{":
        return None
    close = find_matching_brace(masked, i)
    if close is None:
        return None
    return ClassBody(name=name, span=Span(i, close + 1))


# ============================================================ 函数体


def find_function_span(
    masked: str, name: str, *, at_line: int | None = None
) -> Span | None:
    """定位函数 ``name`` 的定义，返回覆盖「签名 + 函数体」的跨度。

    推进顺序是确定的：标识符 → ``(`` → 配对 ``)`` → 限定符 → ``{``。
    任何一步不符就跳过这次出现、继续找下一个——<b>不猜测</b>。
    朴素的花括号配对会被函数体里的 ``"}"``、行尾续行宏、``#if 0``
    全部骗过，而它失败的方式是静默截断：返回一个语法上看着完整的短函数体。
    """
    for pos in iter_identifier(masked, name):
        brace = _body_brace_after_params(masked, pos, name)
        if brace is None:
            continue
        close = find_matching_brace(masked, brace)
        if close is None:
            continue
        span = Span(_signature_start(masked, pos), close + 1)
        if at_line is not None:
            first = masked.count("\n", 0, span.start) + 1
            last = masked.count("\n", 0, span.end) + 1
            if not first <= at_line <= last:
                continue
        return span
    return None


def _body_brace_after_params(masked: str, pos: int, name: str) -> int | None:
    """从函数名推进到函数体 ``{``；是声明（``;``）或形态不符则返回 None。"""
    n = len(masked)
    j = _skip_ws(masked, pos + len(name))
    if j >= n or masked[j] != "(":
        return None
    close = _match_paren(masked, j)
    if close is None:
        return None
    # ``)`` 之后可能有 const / override / noexcept(...) / -> T / final 等限定符，
    # 逐个跳过，直到看见函数体的 ``{``；看见 ``;`` 说明这是声明而非定义。
    limit = min(n, close + 1 + _LOOKAHEAD)
    k = _skip_ws(masked, close + 1)
    while k < limit:
        ch = masked[k]
        if ch == "{":
            return k
        if ch == ";":
            return None
        if _ident_char(ch):
            while k < limit and _ident_char(masked[k]):
                k += 1
            k = _skip_ws(masked, k)
            continue
        if ch == "(":  # noexcept(...) 之类
            inner = _match_paren(masked, k)
            if inner is None:
                return None
            k = _skip_ws(masked, inner + 1)
            continue
        k += 1
    return None


def _signature_start(masked: str, name_pos: int) -> int:
    """从函数名向前回溯到签名起点。

    回溯到最近的语句边界之后，这样返回值类型与类限定名
    （``int32_t Session::Handle``）都在跨度内——L3 读的是这段代码，
    少了返回类型就少了一半的判断依据。
    """
    n = len(masked)
    i = name_pos
    while i > 0:
        prev = masked[i - 1]
        # ``{`` 也是边界：类内成员函数向前回溯时必须在类体的 ``{`` 处停下，
        # 否则会把上一个函数整段吃进签名里。
        if prev in "};{":
            break
        if prev == ":":
            # ``::`` 是类限定名的一部分，必须留着。注意这里是<b>整对跳过</b>：
            # 只退一格会停在第二个 ``:`` 上，下一轮看到的是第一个 ``:``，
            # 于是以「单个冒号」为由在此停住——跨度就从第二个 ``:`` 开始，
            # 丢掉 ``void Session`` 这一段，切片以 ``:HandleOpen`` 打头。
            if i >= 2 and masked[i - 2] == ":":
                i -= 2
                continue
            # 单个 ``:`` 结束回溯（``public:``、三目、位域都不该进跨度）。
            break
        i -= 1
    return _skip_ws(masked, min(i, n))


def function_body(text: str, fn: Span) -> Span:
    """从函数跨度里取出<b>函数体</b>（含花括号）的跨度。

    跳过参数表：参数表里可以有 ``{``（比如默认实参
    ``std::vector<int> v{1,2}``），直接找第一个 ``{`` 会截到那里去。
    """
    n = min(fn.end, len(text))
    i = fn.start
    while i < n:
        ch = text[i]
        if ch == "(":
            close = _match_paren(text, i)
            if close is None or close >= n:
                return fn
            i = close + 1
            continue
        if ch == "{":
            end = find_matching_brace(text, i)
            return Span(i, (end + 1) if end is not None else n)
        i += 1
    return fn


# ============================================================ switch 分支


def iter_switch_cases(text: str, body: Span, *, source: str) -> Iterator[SwitchCase]:
    """产出 ``body`` 内<b>最外层</b> ``switch`` 的全部分支。

    只取最外层：嵌套 switch 的分支属于它自己那条命令，
    算成外层的分支会让一条 IPC 命令变成好几条，
    而多出来的每一条都会进 prompt、进报告。

    ``text`` 是<b>掩码</b>文本，``source`` 是同一份代码的<b>原文</b>，
    两者必须等长（``mask_noncode`` 的不变量）。定位全部在掩码上做，
    但标签正文按原文取——因为字面量在掩码里已经被挖空了：

        case 'a':   →  掩码里是 ``case    :``

    只按掩码读，这条分支的标签是空串，于是被静默丢掉——一条 IPC
    命令入口凭空消失，而两个后端里只有扫描器后端会这样，
    装上 tree-sitter 与否会得出不同的攻击面。原文是强制的关键字参数，
    不设默认值：忘了传，丢的是一条条分支，而且没有任何迹象。
    """
    if len(source) != len(text):
        raise ValueError(
            f"掩码与原文必须等长：掩码 {len(text)} 字符、原文 {len(source)} 字符。"
            "不等长说明传进来的不是同一份代码的两种形态，此时按偏移取标签会取错位置——"
            "错位后的切片仍然是合法 C++，看不出错。"
        )
    outer = _outermost_switch_body(text, body)
    if outer is None:
        return
    yield from _cases_in(text, outer, source)


def _outermost_switch_body(text: str, body: Span) -> Span | None:
    """找出 ``body`` 里第一个 ``switch`` 的复合语句跨度。"""
    limit = min(body.end, len(text))
    for pos in iter_identifier(text[:limit], "switch"):
        if pos < body.start:
            continue
        j = _skip_ws(text, pos + len("switch"))
        if j >= limit or text[j] != "(":
            continue
        close = _match_paren(text, j)
        if close is None:
            continue
        k = _skip_ws(text, close + 1)
        if k >= limit or text[k] != "{":
            continue
        end = find_matching_brace(text, k)
        if end is None or end > limit:
            continue
        return Span(k, end + 1)
    return None


def _cases_in(text: str, span: Span, source: str) -> Iterator[SwitchCase]:
    """在 ``span`` 内逐条产出 ``case`` / ``default`` 分支。

    ``span`` 是<b>最外层</b> switch 的复合语句（一对花括号，含括号本身）。
    只认花括号深度为 0 处的标签：内层 switch 的标签属于内层那条命令，
    在这里一并收走的话，一条 IPC 命令会裂成好几条命令，凭空多出的
    每一条都会进 prompt、进报告，并成为一处并不存在的攻击面入口。

    深度判定按 ``{`` / ``}`` 计。``span.start`` 那一位就是外层 ``{``，
    所以从它后面一格起扫、深度从 0 起步。

    内层标签被跳过，但<b>跨度不跳</b>：内层标签到下一个外层标签之间的代码
    仍算在外层这条分支的跨度里。这是刻意的——内层 switch 通常就写在
    ``case OPEN_SESSION:`` 的处理体里，它调度到的那些处理函数是在
    处理这条命令的过程中被调用的，理当记在这条命令名下。
    这条与 tree-sitter 后端的口径一致：后端取的是 ``case`` 节点的整段
    原文，嵌套分支的调用同样落在原文里。

    每条分支的跨度从它的标签起、到下一条<b>外层</b>标签前止；最后一条止于 ``}``。
    标签<b>连同 ``default`` 一起产出</b>——是否忽略 ``default`` 由调用方决定，
    这里替它做决定会让「为什么少了一条」无处可查。

    标签正文取自 ``source``（原文），位置取自 ``text``（掩码）：冒号要靠
    掩码找，否则 ``case ':'`` 里那个被挖空的冒号会提前终止标签。
    """
    limit = min(span.end, len(text))
    hits: list[tuple[int, str]] = []  # (标签起点, 标签原文)
    depth = 0
    i = span.start + 1  # span.start 是外层的 ``{``，不计入深度
    while i < limit:
        ch = text[i]
        if ch == "{":
            depth += 1
            i += 1
            continue
        if ch == "}":
            depth -= 1
            i += 1
            continue
        if depth == 0 and _ident_char(ch) and not ch.isdigit():
            j = i
            while j < limit and _ident_char(text[j]):
                j += 1
            kw = text[i:j]
            if kw in ("case", "default"):
                colon = _label_colon(text, j, limit)
                if colon is not None:
                    label = source[j:colon].strip() if kw == "case" else kw
                    if label:
                        hits.append((i, label))
            i = j
            continue
        i += 1
    for idx, (pos, label) in enumerate(hits):
        end = hits[idx + 1][0] if idx + 1 < len(hits) else limit - 1
        yield SwitchCase(label=label, code=case_code(label), span=Span(pos, end))


def _label_colon(text: str, pos: int, limit: int) -> int | None:
    """找到标签后的 ``:``；中间不允许跨过 ``;`` 或 ``{``。"""
    i = pos
    while i < limit:
        ch = text[i]
        if ch == ":":
            return i
        if ch in ";{}":
            return None
        i += 1
    return None


def case_code(label: str) -> int | None:
    """``case`` 标签对应的数字 code；符号常量返回 None。

    ``0x12`` → 18、``12`` → 12、``010`` → 8、``OPEN_SESSION`` → None。

    符号常量的值编译期才确定，**拿不到就是 None，不猜**——
    猜一个错的值会让下游按错误的 code 去比对协议。

    前导零单独处理：``010`` 在 C/C++ 里是八进制（= 8），但 Python 的
    ``int(s, 0)`` 拒绝它——那在 Python 里是非法字面量。用 Python 的
    字面量规则去读 C 源码的字面量，就会把一批合法的数字标签读成 None，
    于是下游只拿到 ``code=None``，静默地按"符号常量"对待，
    再也对不上协议号。这里是 C 的源码，就按 C 的规则读。

    C++14 的数字分隔符同理：``1'000`` 是 1000、``0'20`` 是八进制 020（= 16）。
    只在撇号<b>两侧都是数字</b>时删它——``case '1':`` 的标签是 ``'1'``，
    无差别删撇号会把它读成 1（真值是 49），那是比 None 更坏的结果：
    None 表示"读不出来"，1 表示"读出来了，而且是错的"。
    """
    text = label.strip()
    if not text:
        return None
    if "'" in text:
        text = "".join(
            c
            for k, c in enumerate(text)
            if not (
                c == "'"
                and 0 < k < len(text) - 1
                and text[k - 1] in _DIGIT_CHARS
                and text[k + 1] in _DIGIT_CHARS
            )
        )
    # 后缀 ``u`` / ``U`` / ``l`` / ``L`` 在 C 里合法，Python 不认。
    body = text.rstrip("uUlL")
    if not body:
        return None
    try:
        return int(body, 0)
    except ValueError:
        pass
    if len(body) > 1 and body[0] == "0" and all(c in "01234567" for c in body[1:]):
        try:
            return int(body, 8)
        except ValueError:
            return None
    return None


# ============================================================ 调用名


def extract_calls(masked: str) -> list[str]:
    """提取被调用的名字，去重并排序。

    在掩码文本上工作：字符串里的 ``"memcpy("`` 不是调用，
    把它算进来会让「这个分支做了什么」的证据多一条假的。

    ## 两种限定形式区别对待

    ``A::f(`` 里的 ``A`` 是<b>类/命名空间限定</b>，它是「调的是谁」的
    一部分——``IPCSkeleton::GetCallingTokenID`` 与 ``GetCallingTokenID``
    在审计里是两条不同的线索，丢掉限定符会让后者看起来像本地函数。
    所以 ``::`` 链<b>整体保留</b>。

    而 ``obj.f(`` 里的 ``obj`` 是<b>接收者表达式</b>（可能是变量、
    可能是 ``a.b.c`` 链），它不是被调函数名字的一部分，
    保留它会让同一个函数因为接收者不同而算出不同的名字。
    所以 ``.`` / ``->`` 之后的调用只留函数名本身。

    返回值排序是硬要求——产物必须逐字节可复现，
    否则内容寻址缓存全部失效。

    ## 不是调用的东西，一个都不能报

    ``f(x)`` 这个形状在 C++ 里不止一种含义，另两种在文本上和调用
    无法区分，但在语法树里都不是 ``call_expression``：**声明**
    （``Foo f(1);``、``std::lock_guard<std::mutex> lk(m);``）与
    **new 表达式的构造**（``new (std::nothrow) Foo(1)``）。
    把它们算成调用，``body_calls`` 里会多出几条并不存在的调用；
    而 ``body_calls`` 是「这条命令做了什么」的证据，会进 prompt、
    进报告——假证据和漏证据一样坏，只是坏得更容易被相信。

    判据必须是可证伪的语法事实，不是"看着像类型"：见
    ``_is_declarator_name`` 与 ``_in_new_expression``，
    两处的适用边界都写在各自的文档里。
    """
    found: set[str] = set()
    n = len(masked)
    i = 0
    while i < n:
        ch = masked[i]
        if not _ident_char(ch) or ch.isdigit():
            i += 1
            continue
        j = i
        while j < n and _ident_char(masked[j]):
            j += 1
        name = masked[i:j]
        k = _skip_ws(masked, j)
        # 显式模板实参：``foo<int>(x)``、``obj.erase<Key>(x)``。
        # 跳过 ``<...>`` 再看后面是不是 ``(``；名字本身仍只取到 ``<`` 前
        # （_qualified_name 里统一切模板），与后端 ``split("<", 1)[0]`` 同口径。
        if k < n and masked[k] == "<":
            gt = _match_angle(masked, k)
            if gt is not None:
                k = _skip_ws(masked, gt + 1)
        if (
            k < n
            and masked[k] == "("
            and name not in _NOT_CALLS
            and not _is_declarator_name(masked, i)
            and not _in_new_expression(masked, i)
        ):
            # ``obj.template fetch<Key>(x)``：``template`` 是消歧关键字，
            # 它在 tree-sitter 里是被调用表达式原文的一部分
            # （``_ts_text(fn)`` == ``"template fetch"``）。要逐字节一致，
            # 就得把它一起带上——注意它只改回溯起点，不改名字起点。
            head = None
            back = _skip_ws_back(masked, i)
            if back > 0:
                q = back
                while q > 0 and _ident_char(masked[q - 1]):
                    q -= 1
                if masked[q:back] == "template":
                    head = q
            found.add(_qualified_name(masked, i, name, head))
        i = j
    return sorted(found)


def _match_angle(text: str, lt: int) -> int | None:
    """从前向的 ``<`` 起找配对的 ``>``；找不到返回 None。

    遇到 ``;`` / ``{`` / ``}`` 直接判失败：模板实参表里不会有它们，
    出现了就说明这个 ``<`` 是<b>小于号</b>而不是模板起始，继续往后找
    ``>`` 会跨过半个函数，把 ``if (a < b) { … x > y … }`` 之类
    读成一次模板调用。
    """
    depth = 0
    n = len(text)
    i = lt
    while i < n:
        ch = text[i]
        if ch == "<":
            depth += 1
        elif ch == ">":
            depth -= 1
            if depth == 0:
                return i
        elif ch in ";{}":
            return None
        i += 1
    return None


def _qualified_name(masked: str, start: int, name: str, head: int | None = None) -> str:
    """把 ``name`` 向前接上 ``::`` 链，得到完整限定名。

    ``start`` 是<b>名字本身</b>的起点——返回的切片终点由它加名字长度决定。
    ``head`` 是可选的回溯起点，用在名字前面还挂着别的东西的时候
    （``template`` 消歧关键字）：回溯从 ``head`` 开始、切片仍到名字末尾。
    把 ``head`` 直接当 ``start`` 传会切短——终点会按 ``head + len(name)``
    算，于是 ``template fetch`` 变成 ``templ``。

    只看 ``::``：``.`` / ``->`` 是接收者，不在限定名之内。

    ## 必须与 tree-sitter 后端逐字节一致

    L0 有两个后端（tree-sitter 与扫描器），产出的 ``body_calls``
    <b>要能直接互比</b>——否则「装没装 tree-sitter」会改变下游判定，
    而那是这套双后端设计要避免的事（见 ``l0_attack_surface.collector``
    的 ``_ts_call_name``：``data.ReadString()`` → ``ReadString``，
    ``IPCSkeleton::GetCallingTokenID()`` → 保留限定符全称）。

    那个后端的做法是把调用表达式的<b>原文</b>取出后
    ``split("<", 1)[0]``。所以模板实参要连同它所在的限定段一起被切掉：
    ``std::vector<int>::push_back`` 两边都必须是 ``std``，
    而不是 ``push_back``。这正是本函数要先还原整段原文、
    再统一切模板、而不是「碰到 ``>`` 就停」的原因——
    后者看着更聪明，却和后端对不上。
    """
    i = start if head is None else head
    while True:
        j = _skip_ws_back(masked, i)
        if j < 2 or masked[j - 1] != ":" or masked[j - 2] != ":":
            break
        k = _skip_ws_back(masked, j - 2)
        # ``...<T>::f``：把模板实参也算进这一段，稍后统一切掉。
        if k > 0 and masked[k - 1] == ">":
            lt = _match_angle_back(masked, k - 1)
            if lt is None:
                break
            k = _skip_ws_back(masked, lt)
        end = k
        while k > 0 and _ident_char(masked[k - 1]):
            k -= 1
        ident = masked[k:end]
        if not ident or not _ident_char(ident[0]):
            break
        i = k
    return masked[i : start + len(name)].split("<", 1)[0].strip()


def _skip_ws_back(text: str, i: int) -> int:
    """从 ``i`` 向前跳过空白，返回第一个非空白字符之后的位置。"""
    while i > 0 and text[i - 1].isspace():
        i -= 1
    return i


def _match_angle_back(text: str, gt: int) -> int | None:
    """``text[gt]`` 是 ``>`` 时，向前找配对的 ``<``。

    反向计数以容纳 ``std::map<int, std::vector<int>>`` 的 ``>>``。
    这个函数只在「``::`` 前面紧跟 ``>``」时被调用，
    那个位置上的 ``<`` 只可能是模板实参表的开头。
    """
    depth = 0
    i = gt
    while i >= 0:
        ch = text[i]
        if ch == ">":
            depth += 1
        elif ch == "<":
            depth -= 1
            if depth == 0:
                return i
        i -= 1
    return None


def _match_pair_back(text: str, close: int) -> int | None:
    """``text[close]`` 是 ``)`` / ``]`` 时，向前找配对的开括号。"""
    pairs = {")": "(", "]": "["}
    opener = pairs.get(text[close])
    if opener is None:
        return None
    depth = 0
    i = close
    while i >= 0:
        ch = text[i]
        if ch == text[close]:
            depth += 1
        elif ch == opener:
            depth -= 1
            if depth == 0:
                return i
        i -= 1
    return None


def _is_declarator_name(masked: str, name_start: int) -> bool:
    """``name_start`` 处的名字是不是<b>声明符</b>（类型后面那个名字）。

    两条判据，都是语法事实而非"看着像"：

    1. **紧跟在一个标识符后面**。C++ 里没有任何表达式在调用名前还带一个
       裸标识符，``Foo f(1);`` 只能是声明。这里要把<b>能紧挨在调用前的
       关键字</b>排除掉（``_CALL_PRECEDING_KEYWORDS``）：``return Foo(x);``
       里 ``Foo`` 前面也"是个词"，但那是关键字，后面跟的是真调用。

    2. **紧跟在一个模板实参表的 ``>`` 后面**，且这个类型名链起始于
       语句边界（``;`` / ``{`` / ``}`` / 文件头）。
       ``std::lock_guard<std::mutex> lk(m);``、``std::vector<int> v(5);``
       都是这一类，而且都很常见。

       语句边界这一条不能省。表达式里的 ``a > f(1)`` 同样"``f`` 前面
       是个 ``>``"，``_match_angle_back`` 会一路往前找 ``<``，跨过整个
       表达式把别人的 ``<`` 认成模板开头——加上"必须紧接 ``;``/``{``/``}``"
       之后，``bool z = a > f(1);`` 里那个 ``>`` 前面是 ``=``，判定失败，
       调用照常报出（实测两个后端在此一致）。

    ## 两处已知不一致（都往"多报"偏，不往"漏报"偏）

    ``_LOOKAHEAD`` 与后端的实测比照见 ``tests/test_csrc.py`` 的同名用例；
    下列两条是刻意留下的，不是没发现：

    ``for (std::vector<int> v(5); …)``
        for 初始化里的声明，``v`` 前面是 ``(` 而不是 ``;``/``{``/``}``。
        把 ``(`` 也当成语句边界能修掉它，但 ``x = (a<b) > f(c);`` 里
        那个 ``f`` 会被连带吃掉——后者是<b>漏报</b>，前者是多报。取多报。

    ``os::AutoLock a(m), b(m);``
        逗号连写的多声明符，``b`` 前面是 ``,``。收了 ``,`` 就会吃掉
        ``return a, b(c);`` 这类逗号表达式里的真调用。同样取多报。
    """
    i = _skip_ws_back(masked, name_start)
    if i == 0:
        return False
    ch = masked[i - 1]
    if _ident_char(ch):
        j = i
        while j > 0 and _ident_char(masked[j - 1]):
            j -= 1
        return masked[j:i] not in _CALL_PRECEDING_KEYWORDS
    if ch != ">":
        return False
    if i >= 2 and masked[i - 2] == "-":  # ``->`` 是接收者，不是模板
        return False
    # ``_match_angle_back`` 反向计数，``std::map<int, std::vector<int>> m(1)``
    # 的 ``>>`` 也能整段配对，不必特判。
    lt = _match_angle_back(masked, i - 1)
    if lt is None:
        return False
    # 从模板实参表的 ``<`` 往前退整条限定名链（``std::lock_guard``），
    # 再要求链的起点落在语句边界上。
    k = _skip_ws_back(masked, lt)
    while True:
        end = k
        while k > 0 and _ident_char(masked[k - 1]):
            k -= 1
        if k == end:
            return False
        k = _skip_ws_back(masked, k)
        if k >= 2 and masked[k - 1] == ":" and masked[k - 2] == ":":
            k = _skip_ws_back(masked, k - 2)
            continue
        break
    return k == 0 or masked[k - 1] in ";{}"


def _in_new_expression(masked: str, name_start: int) -> bool:
    """``name_start`` 处的名字是不是 ``new`` 表达式的构造名。

    ``new Foo(1)`` 在 tree-sitter 里是 ``new_expression``：类型和实参表
    都是它的字段，<b>没有</b> ``call_expression``。所以那对括号里的名字
    不算被调函数——``new (std::nothrow) Foo(1)`` 里的 ``Foo`` 也不是。

    做法是从名字往前退，一路跨过 ``(...)`` / ``[...]`` / ``<...>``
    与 ``::`` 链，遇到第一个不是这些东西的 token 就停；退的过程中
    见到 ``new`` 就算命中。

    停止条件是关键：``new Foo(); bar();`` 里 ``bar`` 往前退两步就撞上
    ``;``，退不到 ``new`` 那里——否则第二行起的所有调用都会被吃掉。
    """
    i = _skip_ws_back(masked, name_start)
    floor = max(0, i - _LOOKAHEAD)
    while i > floor:
        ch = masked[i - 1]
        if ch in ")]>":
            if ch == ">":
                if i >= 2 and masked[i - 2] == "-":  # ``->``
                    i = _skip_ws_back(masked, i - 2)
                    continue
                opened = _match_angle_back(masked, i - 1)
            else:
                opened = _match_pair_back(masked, i - 1)
            if opened is None:
                return False
            i = _skip_ws_back(masked, opened)
            continue
        if ch == ":" and i >= 2 and masked[i - 2] == ":":
            i = _skip_ws_back(masked, i - 2)
            continue
        if not _ident_char(ch):
            return False
        j = i
        while j > floor and _ident_char(masked[j - 1]):
            j -= 1
        if masked[j:i] == "new":
            return True
        i = _skip_ws_back(masked, j)
    return False
