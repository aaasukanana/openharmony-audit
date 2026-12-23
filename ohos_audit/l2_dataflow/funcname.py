"""从源码定位 ``(file, line)`` 所在的函数名。

**为什么必须有这一层**：``Loc.func`` 的契约是<b>函数名</b>
（``core/schemas.py``：``func: str = ""`` 与 ``code: str = ""`` 是两个字段，
后者才放源码片段）。而 SARIF 本身**不给函数名**：

* ``logicalLocations`` —— CodeQL 2.27.1 的 C++ 输出里根本不出现
  （2026-10-10 实测：真构建 + ``cpp/use-after-free``，2/2 条结果里 0 条有它）。
* ``contextRegion`` —— CodeQL 默认不产，要 ``--sarif-add-snippets`` 才有；
  而且给的是<b>整段源码文本</b>，不是名字。

所以只能拿 ``file:line`` 回源码里查。查不到就返回空串 —— **宁可留空，
不可编一个名字**：``l4_poc`` 的输入闸门就是 ``not sink.func``，空名会被
正确地拦下并具名降级；编错的名会让探针插到别的函数里，产出一个
看起来成功、实际瞄错地方的 PoC，这比拿不到 PoC 更坏。

解析用 tree-sitter（与 ``l0_attack_surface/collector.py`` 同一套加载方式）。
没装 tree-sitter 时返回空串，不抛异常：这一步是<b>增强</b>，不是前置条件。
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

#: 这些节点带函数体，是我们找"所在函数"的目标。
_FUNCTION_NODES = frozenset({"function_definition", "function_declarator"})

#: 会贡献限定前缀的作用域节点。
_SCOPE_NODES = {
    "namespace_definition": "name",
    "class_specifier": "name",
    "struct_specifier": "name",
    "union_specifier": "name",
}

#: 穿越 declarator 链的次数上限。畸形输入上的死循环比漏一个名字贵得多
#: （``collector.py::_ts_declarator_name`` 用的是同一个上限）。
_DECLARATOR_DEPTH = 8

_PARSER: Any = None
_PARSER_READY = False


def _parser() -> Any:
    """惰性加载 tree-sitter 的 C++ 语法。装不上就返回 None（不抛）。"""
    global _PARSER, _PARSER_READY
    if _PARSER_READY:
        return _PARSER
    _PARSER_READY = True
    try:
        import tree_sitter_cpp  # type: ignore[import-not-found]
        from tree_sitter import Language, Parser  # type: ignore[import-not-found]
    except Exception:  # noqa: BLE001 —— 缺依赖是正常分支，不是错误
        _PARSER = None
        return None
    try:
        _PARSER = Parser(Language(tree_sitter_cpp.language()))
    except Exception:  # noqa: BLE001 —— 语法 ABI 不匹配时同样退化为"查不到"
        _PARSER = None
    return _PARSER


def _text(node: Any, src: bytes) -> str:
    return src[node.start_byte : node.end_byte].decode("utf-8", "replace")


def _declarator_name(fn: Any, src: bytes) -> str:
    """取函数定义的名字。要穿过 declarator 链（指针/引用/括号包装）。

    类外成员定义（``int Foo::bar() {...}``）在这里得到的是**完整限定名**
    ``Foo::bar``：tree-sitter 把 ``A::B::f`` 解析成右嵌套的
    ``qualified_identifier(scope=A, name=qualified_identifier(B::f))``，
    只取 ``name`` 字段会漏掉最外层那一段。所以遇到限定名就整段取走 ——
    见 :func:`_qualified` 如何与词法前缀消重。
    """
    node = fn.child_by_field_name("declarator")
    for _ in range(_DECLARATOR_DEPTH):
        if node is None:
            return ""
        if node.type == "qualified_identifier":
            return _text(node, src).strip()
        inner = node.child_by_field_name("declarator")
        if inner is None:
            break
        node = inner
    if node is None:
        return ""
    # 走到最内层后，若还有 ``name`` 字段（如 function_declarator）就取它。
    named = node.child_by_field_name("name")
    return _text(named if named is not None else node, src).strip()


def _qualifier(fn: Any, src: bytes) -> str:
    """收集**词法上**包住这个定义的 ``Namespace`` 前缀。

    注意这里只走 ``fn.parent`` 链，也就是"定义外面套着哪些作用域"。类外
    成员定义（``int Foo::bar() {...}`` 写在类体之外）的类名不在父链上，
    得从 declarator 里取 —— 见 :func:`_qualified`。
    """
    parts: list[str] = []
    cur = fn.parent
    while cur is not None:
        field = _SCOPE_NODES.get(cur.type)
        if field is not None:
            node = cur.child_by_field_name(field)
            if node is not None:
                name = _text(node, src).strip()
                if name:
                    parts.append(name)
        cur = cur.parent
    return "::".join(reversed(parts))


def _qualified(prefix: str, name: str) -> str:
    """把词法前缀与（可能已是限定名的）函数名拼成一个名字，重叠处只留一份。

    限定前缀有**两个来源**，缺一不可：

      · 词法作用域（``namespace`` / 类内定义）—— ``_qualifier`` 走父链得到；
      · declarator 上的 ``Class::``（**类外**成员定义）—— ``_declarator_name``
        整段取走。

    第一性：``int32_t SoftBusClientStub::OnRemoteRequest(...)`` 里
    ``SoftBusClientStub`` 不是词法作用域，只在 declarator 上。旧实现只走父链，
    于是这个名字被解析成 ``OHOS::OnRemoteRequest`` —— **丢了类名**。这不是
    少数形态：OHOS 的 C++ 一律"头文件里声明、.cpp 里定义"，实测 29 个语料
    快照的 2500 个 C/C++ 文件里，25174 个函数定义有 19039 个（**75.6%**）
    是这种类外定义。丢类名的后果直接打在 ``l4_poc`` 的判据上：期望签名锚在
    一个与类名无关的名字上，而 ASan 打的帧是
    ``OHOS::SoftBusClientStub::OnRemoteRequest`` —— 两者互不为后缀，
    ``_func_ok`` 判否，一条**真的打中了 sink 的 PoC 会被读成没打中**。

    两段来源都可能重叠（``namespace ns { int ns::Foo::bar() {} }`` 是合法写法），
    直接拼接会得到 ``ns::ns::Foo::bar`` —— 一个源码里不存在的名字，
    而它看起来比空串更像"合格的限定名"，更难发现。所以按**最长的已重叠段**
    消重：从左往右找出 ``prefix`` 的哪一段尾巴已经出现在 ``name`` 开头，
    只把缺的外层补上。
    """
    if not prefix:
        return name
    parts = prefix.split("::")
    for k in range(len(parts), 0, -1):
        tail = "::".join(parts[-k:])
        if name == tail or name.startswith(f"{tail}::"):
            missing = parts[:-k]
            return "::".join([*missing, name]) if missing else name
    return f"{prefix}::{name}"


def _innermost_function(root: Any, line: int) -> Any:
    """包含 ``line``（1 基）的最内层函数节点。"""
    best = None
    stack = [root]
    while stack:
        node = stack.pop()
        start = node.start_point[0] + 1
        end = node.end_point[0] + 1
        if start <= line <= end and node.type in _FUNCTION_NODES:
            if best is None or (node.end_byte - node.start_byte) < (
                best.end_byte - best.start_byte
            ):
                best = node
        # 只在范围覆盖该行的子树里继续，省掉大部分遍历
        if start <= line <= end or not stack:
            stack.extend(node.children or [])
    return best


def enclosing_function(source: str, line: int) -> str:
    """``source`` 里第 ``line`` 行（1 基）所在的函数名；查不到返回空串。

    返回值可能是限定名（``Foo::Baz::Bar``），调用方按需要取尾段。

    限定前缀有**两个来源**，缺一不可：词法作用域（``namespace`` / 类内定义）
    与 declarator 上的 ``Class::``（类外成员定义）。只取前者会把类名丢掉，
    而类外定义是 OHOS C++ 的主流写法 —— 见 :func:`_qualified`。
    """
    parser = _parser()
    if parser is None or line <= 0:
        return ""
    src = source.encode("utf-8", "replace")
    try:
        root = parser.parse(src).root_node
    except Exception:  # noqa: BLE001 —— 解析失败按"查不到"处理
        return ""
    node = _innermost_function(root, line)
    if node is None:
        return ""
    name = _declarator_name(node, src)
    if not name:
        return ""
    return _qualified(_qualifier(node, src), name)


class FunctionResolver:
    """把 SARIF 的相对路径 + 行号解析成函数名，按文件缓存。

    SARIF 的 ``uri`` 是相对 ``%SRCROOT%`` 的，所以要一个源码根来落地。
    源码根缺失或文件读不到时返回空串（不抛）——``parse_sarif`` 在
    没有源码的场合（例如只拿到一份 SARIF 做离线复算）仍要能跑完。
    """

    def __init__(self, source_root: str | Path | None = None) -> None:
        self.source_root = Path(source_root) if source_root else None
        self._cache: dict[str, str | None] = {}
        self._memo: dict[tuple[str, int], str] = {}

    def _read(self, file: str) -> str | None:
        if self.source_root is None or not file:
            return None
        if file in self._cache:
            return self._cache[file]
        candidate = Path(file)
        if not candidate.is_absolute():
            candidate = self.source_root / file
        text: str | None
        try:
            text = candidate.read_text(encoding="utf-8", errors="replace")
        except OSError:
            text = None
        self._cache[file] = text
        return text

    def __call__(self, file: str, line: int) -> str:
        if not file or line <= 0:
            return ""
        key = (file, line)
        if key in self._memo:
            return self._memo[key]
        text = self._read(file)
        name = enclosing_function(text, line) if text is not None else ""
        self._memo[key] = name
        return name
