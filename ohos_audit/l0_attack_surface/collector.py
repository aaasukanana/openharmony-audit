"""接口与攻击面收集（纯确定性，零外部依赖）。

第一性：这是 L0 里唯一不需要任何判断力、却决定下游上限的模块。
先把它的召回做到位——漏掉的接口分支，后面用再强的模型也补不回来。

## 两个后端，一份结果

主后端是 tree-sitter-cpp（**可选依赖，惰性导入**），降级后端是本项目自带的
分词扫描器。两条路径产出<b>同一种</b> ``ExtractedInterface``，因此下游
（L0-b 推断、rank、L1 的 context）不知道也不需要知道用的是哪个。

为什么非要两个：装不上 tree-sitter 是常态（离线评分机、精简镜像），
而「因为缺一个可选依赖就整层不能用」是不可接受的。降级不是失败，
所以它记的是 ``FALLBACK_SCANNER``（能力下降）而不是异常。
两者都在 ``backend_name()`` 里可查，并随产物落盘——保证「用了哪档」可审计。

## 一个 case 就是一个攻击面入口

OHOS 的 SA 分派形如 ``OnRemoteRequest(code, data, reply, option)`` 里
一个 ``switch (code)``，每个 ``case`` 是一条 IPC 命令。这里的取舍：

· ``method_name`` 取 **case 标签原文**（``OPEN_SESSION`` / ``0x12``）。
  它是这条命令在协议上的唯一身份，也让 ``(repo, class_name, method_name)``
  这条去重键天然不冲突（同一 switch 里标签不会重复）。
  分支里实际调用的处理函数名在 ``body_calls`` 里，没丢。
· **跳过 ``default`` 分支**：它没有对应的 code 值，即不可被调用方寻址，
  因此不构成攻击面入口。把它收进来只会给 L0-b 的 prompt 添噪声。
· ``code`` 只在标签是数字字面量时给出；``OPEN_SESSION`` 这类符号常量的值
  编译期才确定，**拿不到就是 None，不猜**。

## 两个来源不去重合并

``.idl`` 给出的是**声明的接口**（有签名、有参数），``*_stub.cpp`` 给出的是
**实现的分派分支**（有 code、有调用）。它们是两次不同的观察，名字形态也不同
（``OpenSession`` vs ``OPEN_SESSION``），<b>刻意不做跨来源合并</b>：
合并要有名字映射，而名字映射只能靠猜。宁可多留一条证据，
也不要用一次猜测换一次静默丢失。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from ohos_audit.core import (
    FALLBACK_EXTRACT,
    FALLBACK_REPO_ABSENT,
    IMPACT_EXTRACT,
    IMPACT_REPO_ABSENT,
    EntryType,
    Span,
    StepContext,
    case_code,
    extract_calls,
    find_function_span,
    find_matching_brace,
    function_body,
    instrument,
    iter_class_bodies,
    iter_identifier,
    iter_switch_cases,
    mask_noncode,
    split_top_level,
)

from .schema import ExtractedInterface

#: stub 类名里必须出现这个子串（小写比较）——``softbus_client_stub`` 等。
_STUB_MARKER = "stub"
#: 分派函数名。所有 IRemoteObject stub 都用它，这是 ABI 级约定。
_DISPATCH = "OnRemoteRequest"
#: 不是 IPC 命令的标签。
_IGNORED_LABELS = frozenset({"default"})

#: 探测外部目录时最多看多少个文件——防止在巨型仓库上无上限地走目录树。
_WALK_LIMIT = 200_000


@dataclass
class ScannerStats:
    """扫描器的<b>量化</b>损失证据。

    第一性：「未安装 tree-sitter，召回下降」是一句形容词，报告里没法核对。
    这里把它变成三个可数的数：扫了多少文件、其中多少个 stub 文件明明
    含 ``OnRemoteRequest`` 却一条分支都没提取到。后者正是扫描器的
    已知盲区——经宏展开（``DECLARE_INTERFACE`` 之类）生成的类声明在
    文本上看不出是类，整块被跳过。这个数不为零，就说明有攻击面
    <b>没有进入产物</b>，而不是"这个仓没有攻击面"。

    只在 ``scan_repo`` 显式传入时填充：默认不建这个对象，避免为
    每一次扫描都付一次统计的开销。
    """

    files_scanned: int = 0
    #: 含 ``OnRemoteRequest`` 却零提取的 stub 文件（疑似宏展开类声明）。
    unresolved_stub_files: list[str] = field(default_factory=list)


# ============================================================ 后端选择


_PARSER: object | None = None
_PROBED = False


def _ts_parser():
    """惰性构造 tree-sitter 解析器；不可用则返回 None。

    刻意吞掉所有异常：tree-sitter 是可选依赖，「装不上」和「装了个不兼容的
    版本」对调用方是同一件事——都走降级后端。让这里抛异常等于把
    可选依赖变成硬依赖。
    """
    global _PARSER, _PROBED
    if not _PROBED:
        _PROBED = True
        try:
            import tree_sitter_cpp  # type: ignore[import-not-found]
            from tree_sitter import Language, Parser  # type: ignore[import-not-found]

            _PARSER = Parser(Language(tree_sitter_cpp.language()))
        except Exception:  # noqa: BLE001 - 可选依赖，任何失败都等于「没有」
            _PARSER = None
    return _PARSER


def backend_name() -> str:
    """当前实际使用的解析后端名。进产物，供审计「用的哪一档」。"""
    return "tree-sitter" if _ts_parser() is not None else "scanner"


def fallback_reason() -> str:
    """走到扫描器后端的原因；用了 tree-sitter 则返回空串。

    "没装"和"装了但加载失败"是两件事：前者改环境，后者查版本冲突。
    合成一句"不可用"会让人白花时间。前者由 ``_ts_parser`` 之外的
    探测得出，因此这里单独再 import 一次探因——只在降级路径上跑，不发热。
    """
    if _ts_parser() is not None:
        return ""
    try:
        import tree_sitter  # type: ignore[import-not-found]  # noqa: F401
    except ImportError:
        return "未安装 tree-sitter（pip install 'ohos-audit[parse]' 可启用）"
    return "tree-sitter 已安装但加载失败（版本不兼容或缺少 tree-sitter-cpp）"


# ============================================================ 对外入口


@instrument("L0", "scan_repo")
def scan_repo(
    ctx: StepContext, repo: str, *, stats: ScannerStats | None = None
) -> list[ExtractedInterface]:
    """扫描一个仓库，提取全部 SA 接口。

    <b>本函数不抛异常</b>：仓库不存在、单个文件读不动，都记 ``Degradation``
    后继续。理由很直接——流水线跑的是 100+ 个仓库的批，其中一个仓的
    目录名写错就整批中断，代价与收益完全不成比例。

    结果按 ``(repo, class_name, method_name)`` 去重，并按同一顺序排序：
    产物必须逐字节可复现，否则内容寻址缓存全部失效。

    ``stats`` 给了就填（见 :class:`ScannerStats`）：把扫描器的召回损失
    从一句形容词变成几个可核对的数。不给就不统计，调用方按需选择。
    """
    root = ctx.workspace.repos / repo
    if not root.is_dir():
        ctx.degradations.record(
            repo=repo,
            error=f"本地不存在仓库目录 {root}",
            fallback=FALLBACK_REPO_ABSENT,
            impact=IMPACT_REPO_ABSENT,
        )
        return []

    found: list[ExtractedInterface] = []
    for path in _repo_files(root):
        parse = parse_idl_file if path.suffix == ".idl" else parse_stub_file
        try:
            extracted = parse(path, repo=repo, root=root)
        except Exception as e:  # noqa: BLE001 - 单文件失败不得中断整仓
            ctx.degradations.record(
                repo=repo,
                error=f"{_rel(path, root)} 提取失败：{type(e).__name__}: {e}",
                fallback=FALLBACK_EXTRACT,
                impact=IMPACT_EXTRACT,
            )
            continue
        found.extend(extracted)
        if stats is not None:
            stats.files_scanned += 1
            if not extracted and _mentions_dispatch(path):
                # 含 OnRemoteRequest 却一条分支都没提取到 = 扫描器最可能
                # 漏掉的那一类（宏展开生成的类声明）。记下来，
                # 而不是让它看起来像"这个文件没有攻击面"。
                stats.unresolved_stub_files.append(_rel(path, root))
    return _dedupe(found)


def _mentions_dispatch(path: Path) -> bool:
    """文件（掩码后）是否出现分派函数名。

    只在零提取的文件上调用，所以这次多读一次文件的代价是可接受的；
    用掩码而不是原文：注释里的 ``OnRemoteRequest`` 不算数。
    """
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return _DISPATCH in mask_noncode(text)


def _repo_files(root: Path) -> list[Path]:
    """列出待解析的文件，排序后返回。

    ``rglob`` 的产出顺序依赖文件系统，**必须排序**，否则同一份源码
    两次运行的产物顺序可能不同。
    """
    out = [
        p
        for p in root.rglob("*")
        if p.is_file() and (p.suffix == ".idl" or p.name.endswith("_stub.cpp"))
    ]
    return sorted(out)


def _dedupe(items: list[ExtractedInterface]) -> list[ExtractedInterface]:
    """按 ``(repo, class_name, method_name)`` 去重，保留 code 最小的那条。

    先按 (文件, 类, 标签, code) 排序再取舍，是为了让「保留哪一条」
    只取决于源码内容，不取决于遍历顺序——否则去重本身就成了不确定性来源。
    """
    ordered = sorted(
        items,
        key=lambda i: (
            i.stub_file,
            i.class_name,
            i.method_name,
            -1 if i.code is None else i.code,
        ),
    )
    best: dict[tuple[str, str, str], ExtractedInterface] = {}
    for item in ordered:
        best.setdefault((item.repo, item.class_name, item.method_name), item)
    return sorted(best.values(), key=lambda i: (i.repo, i.class_name, i.method_name))


# ============================================================ stub 解析


def parse_stub_file(
    path: Path, *, repo: str = "", root: Path | None = None
) -> list[ExtractedInterface]:
    """解析单个 ``*_stub.cpp``，列出它分派的全部 IPC 分支。

    有 tree-sitter 时走真实语法树（能穿透宏展开），否则走分词扫描器。
    """
    text = path.read_text(encoding="utf-8", errors="replace")
    rel = _rel(path, root)

    parser = _ts_parser()
    if parser is not None:
        try:
            items = _stub_from_tree(parser, text, repo=repo, rel=rel)
        except Exception:  # noqa: BLE001 - 解析器异常也退回扫描器，不中断
            items = []
        if items:
            return items
    return _stub_from_scanner(text, repo=repo, rel=rel)


def _stub_from_scanner(text: str, *, repo: str, rel: str) -> list[ExtractedInterface]:
    """降级后端：掩码 → 定位类体 → 定位分派函数 → 逐 case 提取。

    全程只用 ``core.csrc`` 的结构工具，<b>不用正则</b>：
    注释和字符串里的 ``case`` 会让文本匹配静默多认一个分支，
    多认的分支会一路带到 L0-b 和报告里，且无法察觉。
    """
    masked = mask_noncode(text)
    out: list[ExtractedInterface] = []
    for cls in iter_class_bodies(masked):
        if _STUB_MARKER not in cls.name.lower():
            continue
        # 在类体切片上工作：树内查找比全文件查找快，也避免把别的类的
        # 同名函数认成这个类的。
        inner = masked[cls.span.start : cls.span.end]
        # 同一段切片的<b>原文</b>：等长（掩码的不变量），所以偏移通用。
        # 标签正文只能从原文读——``case 'a':`` 在掩码里已经是 ``case  :``。
        raw = text[cls.span.start : cls.span.end]
        fn = find_function_span(inner, _DISPATCH)
        if fn is None:
            continue
        body = function_body(inner, fn)
        for case in iter_switch_cases(inner, body, source=raw):
            if case.label in _IGNORED_LABELS:
                continue
            calls = extract_calls(inner[case.span.start : case.span.end])
            out.append(
                ExtractedInterface(
                    repo=repo,
                    stub_file=rel,
                    class_name=cls.name,
                    method_name=case.label,
                    code=case.code,
                    body_calls=calls,
                    entry_type=EntryType.IPC,
                )
            )
    return out


def _stub_from_tree(parser, text: str, *, repo: str, rel: str) -> list[ExtractedInterface]:
    """主后端：用语法树做同样的提取。

    比扫描器强的地方只有一处，但很关键：**宏展开后的类声明在树上存在**。
    OHOS 里 ``DECLARE_INTERFACE`` 之类宏生成的 stub 在文本上看不出是类，
    扫描器会整块漏掉；漏掉的是一整类攻击面，不是一两个分支。
    """
    src = text.encode("utf-8")
    tree = parser.parse(src)

    out: list[ExtractedInterface] = []
    for node in _descend(tree.root_node, ("class_specifier", "struct_specifier")):
        name = _ts_class_name(node, src)
        if not name or _STUB_MARKER not in name.lower():
            continue
        for fn in _descend(node, ("function_definition",)):
            if _ts_declarator_name(fn, src) != _DISPATCH:
                continue
            body = fn.child_by_field_name("body")
            if body is None:
                continue
            for case in _ts_cases(body):
                label = _ts_case_label(case, src)
                if not label or label in _IGNORED_LABELS:
                    continue
                out.append(
                    ExtractedInterface(
                        repo=repo,
                        stub_file=rel,
                        class_name=name,
                        method_name=label,
                        code=case_code(label),
                        body_calls=_ts_calls(case, src),
                        entry_type=EntryType.IPC,
                    )
                )
    return out


def _descend(node, types: tuple[str, ...], *, deep: bool = False) -> list:
    """广度优先找出全部指定类型的节点。

    默认「命中即不再深入」：找类时不该把类的嵌套类再算一遍，
    找 switch 时不该把嵌套 switch 的分支算成外层命令。

    ``deep=True`` 则命中后继续下钻——收集调用时必须这样，
    否则 ``reply.WriteInt32(GetStatus())`` 里的内层调用会整个丢掉，
    而丢掉一个调用就等于丢掉一条「这个分支做了什么」的证据。
    """
    out = []
    stack = [node]
    while stack:
        cur = stack.pop()
        if cur.type in types:
            out.append(cur)
            if not deep:
                continue
        stack.extend(reversed(cur.children))
    out.sort(key=lambda n: n.start_byte)
    return out


def _ts_class_name(node, src: bytes) -> str:
    for child in node.children:
        if child.type == "type_identifier":
            return _ts_text(child, src)
    return ""


def _ts_declarator_name(fn, src: bytes) -> str:
    """取函数定义的名字。要穿过 declarator 链（指针/引用/括号包装）。"""
    node = fn.child_by_field_name("declarator")
    for _ in range(8):  # 有上限：畸形输入上的死循环比漏一个名字贵得多
        if node is None:
            return ""
        inner = node.child_by_field_name("declarator")
        if inner is None:
            break
        node = inner
    if node is None:
        return ""
    return _ts_text(node, src)


def _ts_cases(body) -> list:
    """一个函数体里**最外层** switch 的全部分支。

    分支挂在 switch 的 ``compound_statement`` 之下，不是 switch 的直接子节点
    （``switch_statement`` → ``compound_statement`` → ``case_statement``）。
    取该 compound_statement 的<b>直接</b>子节点，嵌套 switch 的分支
    自然归它自己，不会混进来。
    """
    out = []
    for switch in _descend(body, ("switch_statement",)):
        brace = next(
            (c for c in switch.children if c.type == "compound_statement"), None
        )
        if brace is None:
            continue
        out.extend(c for c in brace.children if c.type == "case_statement")
    out.sort(key=lambda n: n.start_byte)
    return out


def _ts_case_label(case, src: bytes) -> str:
    """case 标签表达式原文（不含 ``case`` 关键字）；``default`` 返回 "default"。"""
    for child in case.children:
        if child.type == "case":
            continue
        if child.type == ":":
            return ""
        if child.type == "default":
            return "default"
        return _ts_text(child, src).strip()
    return ""


def _ts_calls(case, src: bytes) -> list[str]:
    """分支体内的调用名，去重排序——与 ``extract_calls`` 的形态对齐。"""
    names = set()
    for call in _descend(case, ("call_expression",), deep=True):
        fn = call.child_by_field_name("function")
        if fn is None:
            continue
        name = _ts_call_name(fn, src)
        if name:
            names.add(name)
    return sorted(names)


def _ts_call_name(fn, src: bytes) -> str:
    """把调用表达式的主体名取出来。

    ``data.ReadString()`` → ``ReadString``（去掉接收者），
    ``IPCSkeleton::GetCallingTokenID()`` → 全称（保留限定符）。
    与 ``core.csrc.extract_calls`` 保持同一约定——两个后端产出的
    ``body_calls`` 必须能直接互比，否则「用哪个后端」会改变下游判定。
    """
    if fn.type == "field_expression":
        field = fn.child_by_field_name("field")
        if field is None:
            return ""
        return _strip_template(_ts_text(field, src))
    return _strip_template(_ts_text(fn, src))


def _strip_template(name: str) -> str:
    return name.split("<", 1)[0].strip()


def _ts_text(node, src: bytes) -> str:
    return src[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


# ============================================================ idl 解析


def parse_idl_file(
    path: Path, *, repo: str = "", root: Path | None = None
) -> list[ExtractedInterface]:
    """解析单个 ``.idl``，拿到方法名与参数类型。

    OHOS 的 IDL 文法比 C++ 简单得多且稳定（``interface X { void M([in] T a); }``），
    所以这里用确定性语句级解析，不引入第二套解析器依赖。

    产出 ``entry_type=IPC``：IDL 只用来描述 IPC 接口。
    """
    text = path.read_text(encoding="utf-8", errors="replace")
    rel = _rel(path, root)
    masked = mask_noncode(text)

    out: list[ExtractedInterface] = []
    for class_name, span in _idl_bodies(masked):
        for method, params in _idl_methods(masked[span.start : span.end]):
            out.append(
                ExtractedInterface(
                    repo=repo,
                    stub_file=rel,
                    class_name=class_name,
                    method_name=method,
                    params=params,
                    entry_type=EntryType.IPC,
                )
            )
    if not out:
        # 少数 IDL 没有 interface 包装，只有裸的方法列表；再兜一次。
        for method, params in _idl_methods(masked):
            out.append(
                ExtractedInterface(
                    repo=repo,
                    stub_file=rel,
                    class_name=path.stem,
                    method_name=method,
                    params=params,
                    entry_type=EntryType.IPC,
                )
            )
    return out


def _idl_bodies(masked: str) -> list[tuple[str, Span]]:
    """定位 IDL 的 ``interface X { ... }`` / ``struct X { ... }``。

    不复用 ``iter_class_bodies``：那认的是 C++ 的 ``class``/``struct``，
    而 IDL 用 ``interface``——套上去只会一条都找不到，然后静默退化成
    「用文件名当类名」。
    """
    out: list[tuple[str, Span]] = []
    for kw in ("interface", "struct"):
        for hit in iter_identifier(masked, kw):
            j = _skip_ws_in(masked, hit + len(kw))
            start = j
            # 名字可能带包前缀：interface OHOS.ISessionService
            while j < len(masked) and (masked[j].isalnum() or masked[j] in "_."):
                j += 1
            name = masked[start:j].split(".")[-1]
            if not name:
                continue
            # 从名字往后找体，但只看很近的一段——否则畸形输入会一路吃到文件尾
            k = _skip_ws_in(masked, j)
            limit = min(len(masked), j + 512)
            while k < limit and masked[k] not in "{;":
                k += 1
            if k >= limit or masked[k] != "{":
                continue
            close = find_matching_brace(masked, k)
            if close is None:
                continue
            out.append((name, Span(k, close + 1)))
    out.sort(key=lambda b: b[1].start)
    return out


def _idl_methods(text: str) -> list[tuple[str, list[str]]]:
    """从 IDL 片段里扫出 ``返回类型 方法名(参数...);``。

    只认「标识符 + 标识符 + ``(`` ... ``)`` + ``;``」这一种形态，
    刻意<b>不</b>排除 ``void``/``int`` 这类返回类型关键字——它们正是
    方法声明的开头；而 ``interface IFoo {`` 因为后面跟的是 ``{`` 而非
    ``(``，会被这条形态自然排除。多加一层关键字黑名单只会把
    ``void OpenSession(...)`` 整条漏掉。

    误认的成本只是多一条接口记录，比漏一条低得多。
    """
    out: list[tuple[str, list[str]]] = []
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        if not (c.isalpha() or c == "_"):
            i += 1
            continue
        # 吃掉返回类型这个标识符，位置本身不需要留——下面用的是 j
        while i < n and (text[i].isalnum() or text[i] == "_"):
            i += 1
        # 期望紧跟一个方法名，再紧跟 (
        j = _skip_ws_in(text, i)
        name_start = j
        while j < n and (text[j].isalnum() or text[j] == "_"):
            j += 1
        if j == name_start:
            continue
        name = text[name_start:j]
        k = _skip_ws_in(text, j)
        if k >= n or text[k] != "(":
            continue
        close = _match_paren_in(text, k)
        if close is None:
            continue
        after = _skip_ws_in(text, close + 1)
        if after >= n or text[after] != ";":
            continue
        out.append((name, _idl_params(text[k + 1 : close])))
        i = close + 1
    return out


def _idl_params(inner: str) -> list[str]:
    """切分参数表，丢掉 ``[in]`` / ``[out]`` 方向标注，只留类型与名字。"""
    out: list[str] = []
    for part in split_top_level(inner, ","):
        text = part.strip()
        while text.startswith("["):
            end = text.find("]")
            if end < 0:
                break
            text = text[end + 1 :].strip()
        if text:
            out.append(" ".join(text.split()))
    return out


def _skip_ws_in(text: str, i: int) -> int:
    while i < len(text) and text[i] in " \t\r\n":
        i += 1
    return i


def _match_paren_in(text: str, open_idx: int) -> int | None:
    depth = 0
    for i in range(open_idx, len(text)):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return i
    return None


# ============================================================ 入口类型识别


def detect_entry_types(root: Path) -> list[EntryType]:
    """判断一个仓库含哪几类攻击面入口。零外部依赖，只看文件名。

    第一性：这是 rank.py 的 ``exposure`` 信号。走文件名的理由是可复现——
    读文件内容会让「同一份源码」因为构建配置不同而得到不同的分数。
    """
    kinds: set[EntryType] = set()
    seen = 0
    for path in sorted(root.rglob("*")):
        seen += 1
        if seen > _WALK_LIMIT:
            break
        if not path.is_file():
            continue
        name = path.name.lower()
        if name.endswith("_stub.cpp") or path.suffix == ".idl":
            kinds.add(EntryType.IPC)
        if "napi" in name or "js_binding" in name or name.endswith("_js.cpp"):
            kinds.add(EntryType.NAPI)
        if "softbus" in str(path).lower() or "socket" in name:
            kinds.add(EntryType.NET)
        if "param" in name or "config" in name:
            kinds.add(EntryType.CONFIG)
    return sorted(kinds, key=lambda e: e.value)


def _rel(path: Path, root: Path | None) -> str:
    """产物里的路径一律用 <b>仓库内相对路径</b>。

    绝对路径会随工作目录变化，破坏产物的可复现性，也把本机目录结构
    泄漏进交付物。
    """
    if root is None:
        return path.name
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.name
