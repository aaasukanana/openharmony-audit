"""上下文选择器 —— 供 L3 组装 prompt、供 L4 生成 PoC。

第一性：``path_funcs`` 必须给<b>完整函数体</b>，不能是片段。
这是决定 L3 判定质量的第一因素，比换模型重要得多。

超 token 预算时的降级方式是"用调用子图聚合"，<b>不是截断</b>——
截断会直接导致 L3 误判，而且难以察觉：被切掉的往往正是
后面那半段里判空/校验的关键几行，于是"不安全的代码"看起来像"安全的"。

## 为什么用 csrc 的掩码扫描而不是大括号配对

``find_function_span`` 在<b>剥离了注释、字符串、字符字面量</b>的文本上
做「标识符 → ( → 配对 ) → 限定符 → {」的确定性推进。朴素的花括号配对
会被函数体里的 ``"}"`` 字符串、行尾续行宏、``#if 0`` 块全部骗过，
而它失败的方式是<b>静默截断</b>——返回一个语法上看着完整的短函数体。
"""

from __future__ import annotations

import os
import re
import shlex
from collections.abc import Iterator
from functools import lru_cache
from pathlib import Path

from ohos_audit.core import (
    CompileConfig,
    CompileUnit,
    ContextBundle,
    Finding,
    Loc,
    StepContext,
    csrc,
    instrument,
)

from .compdb import COMPDB_DIRNAME, COMPDB_NAME, iter_compdb_entries

#: 每个函数体前面加的一行出处注释。没有它，prompt 里就是一大段
#: 匿名代码，L3 判"这一跳在哪"只能靠猜。
_ORIGIN = "// ── {file}:{line}  {func}"

#: 单文件最大读取字节数。超过这个体量的源文件里找函数体没有意义
#: （生成的巨型头文件），而且会拖垮整批。
_MAX_FILE_BYTES = 4_000_000

#: 哪些后缀算"一个能被单独编译的翻译单元"。与 ``harness`` 认的目标后缀
#: 同一批：``.h`` 不在其中（头文件不是翻译单元），``.S``/``.asm`` 也不在
#: （汇编器的命令行与编译器不同族，混进来只会多一批编不过的单元）。
_UNIT_SUFFIXES = (".c", ".cc", ".cpp", ".cxx")

#: 一次最多交出去多少个兄弟翻译单元。理由见 ``compile_units``：
#: 大仓的编译单元数以千计，补编是**增强**不是前置，不能让一次 L4 尝试
#: 卡在编译上几十分钟。64 覆盖了 mksh（17）、dsoftbus 单模块这类规模。
_MAX_SIBLING_UNITS = 64


@instrument("L1", "build_context")
def build_context(
    ctx: StepContext,
    finding: Finding,
    *,
    repo_root: str | Path | None = None,
) -> ContextBundle:
    """为一条 finding 组装完整上下文。

    完成判据：任一 finding 都能组装出完整 ContextBundle，无截断。
    """
    root = Path(repo_root).resolve() if repo_root is not None else (
        ctx.workspace.repos / finding.repo
    )

    # 路径上的每一跳都要，包括 source 与 sink 本身。
    # 去重按 (file, func)：同一次调用的 source 与 path[0] 常常是同一个函数。
    hops: list[Loc] = [finding.source, *finding.path, finding.sink]
    bodies, missing = _collect_bodies(root, hops)

    neighbors: list[str] = []
    if len(bodies) < 2:
        # 路径太短 → L3 看到的只有首尾两端，看不到数据怎么流过去的。
        # 邻域补充按配置的层数走，且<b>同样只补完整函数体</b>。
        neighbors = _targeted_security_context(root, finding)
        if not neighbors and not finding.path_complete:
            neighbors = _caller_context(root, finding, limit=max(1, ctx.cfg.l1.context_neighbor_depth))
        if len(neighbors) < ctx.cfg.l1.context_neighbor_depth:
            neighbors.extend(_neighbors(ctx, root, finding, exclude=hops)[
                :ctx.cfg.l1.context_neighbor_depth - len(neighbors)
            ])

    token_estimate = estimate_tokens("\n".join([*bodies, *neighbors]))
    if token_estimate > ctx.cfg.l3.max_context_tokens:
        # 第一刀砍邻域——它是"补充"而不是"路径"，砍掉最不伤结论。
        neighbors = []
        token_estimate = estimate_tokens("\n".join(bodies))
    if token_estimate > ctx.cfg.l3.max_context_tokens:
        # 砍完邻域还是超。此时**不截断函数体**（那会伪装成安全的），
        # 而是如实记一条降级并让 L3 拿着完整但超预算的上下文去决策。
        ctx.degradations.record(
            repo=finding.repo,
            error=(
                f"{finding.finding_id} 的上下文 {token_estimate} token "
                f"超出预算 {ctx.cfg.l3.max_context_tokens}，"
                f"且已无邻域可砍（路径函数体不可截断）"
            ),
            fallback="context_over_budget",
            impact="该条 finding 的判定上下文超出模型窗口，L3 须自行聚合调用子图；"
            "若它按截断处理，结论可能反向（截掉的常是校验代码）",
        )

    if missing:
        ctx.degradations.record(
            repo=finding.repo,
            error=f"以下函数的函数体定位失败，已从上下文中略去：{missing}",
            fallback="context_function_missing",
            impact="该 finding 的路径不完整，L3 看到的数据流有断点，"
            "判定置信度应相应下调",
        )

    return ContextBundle(
        finding_id=finding.finding_id,
        source=finding.source,
        sink=finding.sink,
        path_funcs=bodies,
        neighbors=neighbors,
        compdb_entry=_compdb_entry(ctx, finding),
        token_estimate=token_estimate,
    )


def _collect_bodies(
    repo_root: Path, hops: list[Loc]
) -> tuple[list[str], list[str]]:
    """按路径顺序取完整函数体。返回（函数体列表, 定位失败的描述）。

    列表本身是有序的，且带有出处注释——L3 读到的顺序就是数据流的顺序。
    """
    seen: set[tuple[str, str]] = set()
    bodies: list[str] = []
    missing: list[str] = []
    for loc in hops:
        if not loc.func:
            continue
        key = (loc.file, loc.func)
        if key in seen:
            continue
        seen.add(key)
        body, actual_file = resolve_function_body(str(repo_root), loc)
        if not body:
            missing.append(f"{loc.file}:{loc.func}")
            continue
        bodies.append(f"{_ORIGIN.format(file=actual_file, line=loc.line, func=loc.func)}\n{body}")
    return bodies, missing


_TARGETED_NEIGHBORS = {
    "cpp/ohos/observer-registration-without-quota": (
        (None, "SubscribeObserver"),
        ("pasteboard_service_stub.cpp", "OnSubscribeObserver"),
        ("pasteboard_service_stub.cpp", "IsObserverValid"),
        ("pasteboard_service_proxy.cpp", "SubscribeObserver"),
    ),
    "cpp/ohos/requested-permissions-without-caller-check": (
        (None, "OnRemoteRequest"),
        ("accesstoken_manager_service.cpp", "GetReqPermissions"),
        ("accesstoken_manager_proxy.cpp", "GetReqPermissions"),
        ("permission_manager.cpp", "GetReqPermissions"),
    ),
}


def _targeted_security_context(repo_root: Path, finding: Finding) -> list[str]:
    """Include the real dispatcher and service operation for these two mechanisms."""
    specs = _TARGETED_NEIGHBORS.get(finding.query_id, ())
    out = []
    for filename, function in specs:
        paths = ([repo_root / finding.sink.file] if filename is None
                 else sorted(repo_root.rglob(filename))[:2])
        for path in paths:
            body = _body_in_file(path, function)
            if not body:
                continue
            relative = path.relative_to(repo_root).as_posix()
            out.append(f"{_ORIGIN.format(file=relative, line=0, func=function)}\n{body}")
            break
    if finding.query_id == "cpp/ohos/requested-permissions-without-caller-check":
        for header in ("accesstoken_service_ipc_interface_code.h", "i_accesstoken_manager.h"):
            for path in sorted(repo_root.rglob(header))[:1]:
                if path.is_file() and path.stat().st_size <= 20_000:
                    relative = path.relative_to(repo_root).as_posix()
                    out.append(f"// ── {relative} (接口常量/声明)\n"
                               + path.read_text(encoding="utf-8", errors="replace"))
    return out


def _caller_context(repo_root: Path, finding: Finding, *, limit: int = 2) -> list[str]:
    """Add full caller bodies when a source-only alert lacks a call path.

    Search is capped at 250 source files; large repositories retain the existing
    uncertain verdict rather than spending unbounded I/O on every alert.
    """
    if not finding.sink.func or limit <= 0:
        return []
    candidates = [repo_root / finding.sink.file]
    # A qualified C++ method such as X::OnRemoteRequest shares its tail with
    # dozens of unrelated stubs. A textual repository-wide search would attach
    # the wrong class's body as caller evidence.
    if "::" in finding.sink.func:
        search_other_files = False
    else:
        search_other_files = True
    scanned = 0
    for directory, subdirs, filenames in os.walk(repo_root) if search_other_files else []:
        subdirs[:] = sorted(name for name in subdirs if name not in
                            {".git", ".repo", "out", "build", "node_modules", ".cache"})
        for filename in sorted(filenames):
            if Path(filename).suffix.lower() not in _UNIT_SUFFIXES:
                continue
            path = Path(directory) / filename
            if path not in candidates:
                candidates.append(path)
            scanned += 1
            if scanned >= 250:
                break
        if scanned >= 250:
            break
    call = re.compile(r"\b" + re.escape(finding.sink.func.split("::")[-1]) + r"\s*\(")
    definition = re.compile(
        r"(?m)^[ \t]*(?:[A-Za-z_][\w:*<>]*[ \t]+){0,5}"
        r"([A-Za-z_][\w]*)[ \t]*\([^;{}]{0,300}\)[ \t\r\n]*\{"
    )
    out: list[str] = []
    seen: set[tuple[str, str]] = set()
    for path in candidates:
        try:
            if not path.is_file() or path.stat().st_size > _MAX_FILE_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        masked = csrc.mask_noncode(text)
        if not call.search(masked):
            continue
        spans = []
        for match in definition.finditer(masked):
            name = match.group(1)
            if name == finding.sink.func.split("::")[-1] or name in {
                "if", "for", "while", "switch", "catch",
            }:
                continue
            line = masked.count("\n", 0, match.start(1)) + 1
            span = csrc.find_function_span(masked, name, at_line=line)
            if span is not None:
                spans.append((name, span))
        for name, span in spans:
            if not call.search(masked[span.start:span.end]):
                continue
            key = (str(path), name)
            if key in seen:
                continue
            seen.add(key)
            rel = str(path.relative_to(repo_root))
            out.append(f"{_ORIGIN.format(file=rel, line=0, func=name)}\n"
                       f"{text[span.start:span.end]}")
            if len(out) >= limit:
                return out
    return out


def _neighbors(
    ctx: StepContext, repo_root: Path, finding: Finding, *, exclude: list[Loc]
) -> list[str]:
    """路径不足时补上下文：取 sink <b>调用了的</b>函数在同文件里的定义。

    为什么是"被 sink 调用的"而不是"同文件里前 N 个函数"：前者是真正的
    <b>调用子图邻居</b>——判空、长度校验、权限检查往往是 sink 函数自己
    调出去的那几步；后者只是文件里的任意函数，补进来的是噪声。
    噪声进 prompt 的代价不只是浪费 token：它会给 L3 提供"这里好像有校验"
    的假线索。

    只在本文件里找定义：跨文件的邻居需要调用图，而调用图是 L2 的产物，
    这一步可能先于它跑。同文件解析是零依赖且确定的。
    """
    depth = max(0, ctx.cfg.l1.context_neighbor_depth)
    if depth == 0:
        return []

    sink_body = extract_function_body(str(repo_root), finding.sink)
    sink_path = repo_root / finding.sink.file
    if not sink_body or not sink_path.is_file():
        return []
    try:
        if sink_path.stat().st_size > _MAX_FILE_BYTES:
            return []
        text = sink_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []

    masked = csrc.mask_noncode(text)
    already = {loc.func.split("::")[-1] for loc in exclude if loc.func}

    out: list[str] = []
    seen: set[str] = set()
    for called in csrc.extract_calls(csrc.mask_noncode(sink_body)):
        if len(out) >= depth:
            break
        tail = called.split("::")[-1]
        if tail in already or tail in seen:
            continue
        seen.add(tail)
        span = csrc.find_function_span(masked, tail)
        if span is None:
            continue
        out.append(
            f"{_ORIGIN.format(file=finding.sink.file, line=0, func=tail)}\n"
            f"{text[span.start:span.end]}"
        )
    return out


@lru_cache(maxsize=32)
def _source_index(repo_root: str) -> dict[str, tuple[Path, ...]]:
    """Index implementation files once per repository for header declarations."""
    root = Path(repo_root)
    found: dict[str, list[Path]] = {}
    for directory, subdirs, filenames in os.walk(root):
        subdirs[:] = [name for name in subdirs if name not in
                      {".git", ".repo", "out", "build", "node_modules", ".cache"}]
        for filename in filenames:
            path = Path(directory) / filename
            if path.suffix.lower() in _UNIT_SUFFIXES:
                found.setdefault(path.stem, []).append(path)
    return {stem: tuple(sorted(paths)) for stem, paths in found.items()}


def _body_in_file(path: Path, name: str, *, at_line: int | None = None) -> str:
    try:
        if not path.is_file() or path.stat().st_size > _MAX_FILE_BYTES:
            return ""
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    span = csrc.find_function_span(csrc.mask_noncode(text), name, at_line=at_line)
    return text[span.start:span.end] if span is not None else ""


def resolve_function_body(repo_root: str, loc: Loc) -> tuple[str, str]:
    """Return a complete body and its real file, including same-stem .cpp files.

    A structural SARIF alert often points into a header declaration. Its body
    lives in a same-named implementation file; showing the declaration as an
    empty context made L3 guess and discard potentially testable findings.
    """
    root = Path(repo_root)
    name = loc.func.split("::")[-1].strip()
    if not name or not loc.file:
        return "", loc.file
    direct = root / loc.file
    if body := _body_in_file(direct, name, at_line=loc.line):
        return body, loc.file
    if direct.suffix.lower() not in {".h", ".hpp", ".hh", ".hxx"}:
        return "", loc.file
    for candidate in _source_index(str(root)).get(direct.stem, ()):
        body = _body_in_file(candidate, name)
        if not body:
            continue
        # A same-named source file may define a different class's method.
        # Require the class qualifier in the recovered signature.
        qualifier = loc.func.split("::")[-2] if "::" in loc.func else ""
        signature = body.split("{", 1)[0]
        if qualifier and f"{qualifier}::{name}" not in signature:
            continue
        return body, str(candidate.relative_to(root))
    return "", loc.file


def extract_function_body(repo_root: str, loc: Loc) -> str:
    """Compatibility entry point for callers that need only the body text."""
    return resolve_function_body(repo_root, loc)[0]


#: 编译参数里**只**保留这一类开关：它们决定"这份源码看到的世界"
#: （宏定义、搜索路径、方言），而不是"这份二进制长什么样"。
#:
#: 用 allowlist 而不是 blocklist 的两条理由见 ``core.CompileConfig``：
#: 代码生成类开关由 harness 编译自己定（改它 = 换了个被测程序），
#: 而编译器专属开关会直接在另一个编译器上报 "unknown argument"
#: （实测 GCC 的 ``-malign-data=abi`` 在 clang++ 上是硬错误）。
_CPP_FLAG_PREFIXES = (
    "-D", "-U", "-I", "-isystem", "-include", "-iquote", "-idirafter", "-std=",
)

#: 这几个开关**自己带一个路径参数**（搜索目录或要预包含的文件）。
#:
#: 参数必须跟着开关一起搬：只留开关会让编译器把**下一个开关**当成路径
#: （``-isystem -DFOO`` 就是把 ``-DFOO`` 当目录），静默搜错地方而编译照样
#: 成功。参数按 ``directory`` 解析成绝对路径，理由与 ``-I`` 相同。
_PATH_TAKING_FLAGS = ("-isystem", "-include", "-iquote", "-idirafter")


def _compdb_file(ctx: StepContext, finding: Finding) -> Path | None:
    """该 finding 所属仓库的那一份 compdb 文件，按**目录约定**找。

    单独抽出来是因为下面有三个调用方（找 sink 的那一条、列出全仓的编译
    单元、给模型看的整行命令），它们必须看到**同一份** compdb ——
    各读各的下场是"prompt 里说这个文件是这么编的、编译时用的却是另一条"，
    而那种不一致在产物上完全看不出来。

    按<b>目录约定</b>找而不是按 artifact ref：调用方是 L3/L4，
    它们手里没有 L1 的 artifacts（跨层传递的是数据流，不是产物表）。
    目录布局是稳定的（见 ``core.compdb_path``）。

    找的是 ``compdb/`` 而不是 ``codeql_db/``：两者曾经同处一室，而 L2
    建库前会 rmtree 掉 ``codeql_db/<repo>__<commit>/``，于是 L1 刚写下的
    compdb 在 L2 跑完就没了 —— 在 L4 眼里这与"这个仓没产出编译参数"
    完全一样。见 ``core.artifacts.compdb_path`` 的说明。

    同一个仓有多个 commit 的库时返回 None——**不猜**。挑一个"最像的"
    会让 L4 拿着 fix 的编译参数去编 fix^ 的 PoC。
    """
    root = Path(ctx.workspace.root) / COMPDB_DIRNAME
    if not root.is_dir():
        return None
    candidates = sorted(root.glob(f"{finding.repo}__*/{COMPDB_NAME}"))
    if len(candidates) != 1:
        return None
    return candidates[0]


def _iter_entries(path: Path) -> Iterator[object]:
    """流式读一个 compdb 文件；**读不动就当作没有**（返回空迭代）。

    判据是保守的：读失败 → 调用方退回"没有编译参数"，而不是拿着半份
    compdb 编出一个用错参数的东西。

    **不设大小上限**。这里曾经有一条"超过 64 MB 整份拒收"，而那个数是对
    L1 自建的 compdb（ninja 为**一个仓**导出，几 MB）拍的。交付过来的
    产品 compdb 拆出来的仓天然就会超（``arkui_ace_engine`` 204 MB、
    ``ability_ability_runtime`` 116 MB），超限的后果又是**静默**变成
    "这个仓没有编译参数" —— 正是本项目最不能接受的那种失效。
    流式读之后大小不再是内存问题，那条上限就只剩坏处了。
    """
    try:
        yield from iter_compdb_entries(path)
    except (OSError, ValueError):
        return


def _compdb_entries(
    ctx: StepContext, finding: Finding
) -> tuple[str, Iterator[object]] | None:
    """``(compdb 路径, 条目迭代器)``；没有可用的 compdb 时返回 None。

    **返回迭代器而不是列表**：交付的产品 compdb 拆到单仓后仍有上百 MB /
    上万条，``json.loads`` 全读进来要十几亿字节，而三个调用方各自只想要
    其中很少几条（sink 那一条、同目录的邻居、给模型看的那一条）。
    迭代器只能走一遍 —— 调用方要两遍就再调一次本函数，反正底层是流式的。
    """
    path = _compdb_file(ctx, finding)
    if path is None:
        return None
    return str(path), _iter_entries(path)


def _compdb_lookup(ctx: StepContext, finding: Finding) -> tuple[str, dict] | None:
    """在 compdb 里找该 finding 所在文件的那一条编译记录。

    返回 ``(compdb 路径, 条目)``；找不到返回 None。

    按文件名**后缀**匹配（``endswith``）在流式读下有个好性质：命中就能
    立刻返回，不必读完。大仓里 sink 文件靠前时省掉后面几百 MB 的解析。
    """
    found = _compdb_entries(ctx, finding)
    if found is None:
        return None
    path, entries = found
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        if str(entry.get("file", "")).endswith(finding.sink.file):
            return path, entry
    return None


def _compdb_entry(ctx: StepContext, finding: Finding) -> str | None:
    """该 finding 所在文件对应的编译命令（**给人/模型看的整行文本**）。

    没有的话返回 None——**不要**退回一条"通用编译命令"。编译参数对
    PoC 能否编出来影响极大（``-std`` / 宏定义 / include 路径），
    编造的参数会让编译失败，而失败原因看起来像"PoC 写错了"，
    排查方向会被带偏一整天。
    """
    found = _compdb_lookup(ctx, finding)
    if found is None:
        return None
    _, entry = found
    command = entry.get("command")
    if command:
        return str(command)
    args = entry.get("arguments")
    if isinstance(args, list):
        return " ".join(str(a) for a in args)
    return None


def compile_config(ctx: StepContext, finding: Finding) -> CompileConfig | None:
    """该 finding 的源文件在真实构建里用的**预处理器配置**。

    与 :func:`_compdb_entry` 同源同查找，区别只在输出形态：那个给模型读
    （一行命令的文本），这个给编译器用（结构化 flag）。两者必须是同一次
    查找的结果 —— 否则会出现"prompt 里写着 ``-DHAVE_TERMIOS_H=1``、
    编译时却没传"这种最难查的不一致。

    返回 None 表示这个仓没有可用的编译参数（广度档、或 L1 未跑）。
    调用方必须把这种情况当"缺配置"如实记录，而不是编一份通用参数。
    """
    found = _compdb_lookup(ctx, finding)
    if found is None:
        return None
    _, entry = found
    argv = entry.get("arguments")
    if not isinstance(argv, list):
        command = entry.get("command")
        if not command:
            return None
        argv = _split_command(str(command))
    directory = str(entry.get("directory") or "")
    return CompileConfig(
        directory=directory, flags=tuple(_cpp_flags(argv, directory))
    )


def compile_units(
    ctx: StepContext, finding: Finding, *, limit: int = _MAX_SIBLING_UNITS
) -> tuple[CompileUnit, ...]:
    """同仓里**其它**翻译单元，每个带它自己那份编译配置。

    存在的理由见 ``core.CompileUnit``：目标函数引用的东西大半不在它自己
    那个文件里，而把它们 ``#include`` 进来在无 include guard 的仓里编不过。
    补编再链接是真实构建一直在做的事，这里只是把 compdb 里已有的信息
    交出去。

    顺序**是语义**：与 sink 文件同目录的排前面。同目录的文件最可能是它的
    直接邻居（``exec.c`` 缺的 ``shf_iob`` 就在隔壁 ``var.c``），而 ``limit``
    截断时被丢掉的必须是"整个仓里最不像相关"的那些 —— 否则一个小仓能过、
    大仓恒失败，而两者报的是同一句话。

    ``limit`` 存在的理由与 ``l1_build.compdb`` 的覆盖闸门同：OHOS 的大仓
    编译单元数以千计，全编一遍要几十分钟，而这一层是**增强**不是前置。
    截断时如实把总数写进……不需要——调用方拿到的就是截断后的表，
    链接失败会由 ``channel_a.symbols`` 那条路如实报出来。

    返回空元组是正常分支（广度档 / L1 未跑 / compdb 只有 sink 一个文件），
    调用方据此退回"单翻译单元"的老路。
    """
    found = _compdb_lookup(ctx, finding)
    if found is None:
        return ()
    _, sink_entry = found
    sink_root = str(sink_entry.get("directory") or "")
    sink_dir = Path(sink_root) / Path(finding.sink.file).parent
    sink_name = Path(finding.sink.file).name

    near: list[CompileUnit] = []
    far: list[CompileUnit] = []
    for entry in (_compdb_entries(ctx, finding) or ("", []))[1]:
        if not isinstance(entry, dict):
            continue
        source = _unit_source(entry)
        if not source.endswith(_UNIT_SUFFIXES):
            continue
        if Path(source).name == sink_name:
            # sink 文件本身不补编：它要么已经在 harness 的翻译单元里，
            # 要么模型没 include 它 —— 后者会在链接期如实报缺符号，
            # 而不是在这里被悄悄补上一份导致 duplicate symbol。
            #
            # 按**文件名**比而不是按后缀比：``endswith("exec.c")`` 会把
            # ``myexec.c`` 也算进去，于是一个无辜的邻居被悄悄排掉。
            continue
        directory = str(entry.get("directory") or "")
        unit = CompileUnit(
            source=source,
            config=CompileConfig(
                directory=directory,
                flags=tuple(_cpp_flags(_argv_of(entry), directory)),
            ),
        )
        if Path(source).parent == sink_dir:
            near.append(unit)
        elif len(far) < limit:
            # **只留够用的那些**。``far`` 是"整个仓里最不像相关"的那一堆，
            # 大仓里上万条；全收下来光 CompileConfig 就有几百万个字符串，
            # 而它们最后都会被 ``[:limit]`` 砍掉。``near`` 不设限——同目录的
            # 邻居天然就少，且它们一定排在 far 前面。
            far.append(unit)
    return tuple((near + far)[:limit])


def _unit_source(entry: dict) -> str:
    """这条编译记录对应的**源文件**路径 —— 一律解析到 ``directory`` 那棵树里。

    ## 为什么不直接用 compdb 的 ``file``

    因为 ``file`` 可能指向**另一棵树**。实测（2026-10-10）：mksh 的构建
    脚本会把源码整份拷到别处再编，工作区里那份 compdb 的 ``file`` 指向
    ``/tmp/abs3_prec/mksh3/exec.c``，而 ``directory`` 是快照根
    ``…/CVE-2025-25218/aba8d072…``。照抄 ``file`` 就会把**另一棵树的**
    目标文件链进 harness，而那个二进制崩不崩、崩在哪，证明的都是那棵树
    ——产物上却写着这是被测快照的 PoC。这不报错，所以必须在这里挡住。

    ## 判据

    ``file`` 落在 ``directory`` 里 ⇒ 就是它（正常仓的 compdb 都是这个形状）。
    否则按 ``file`` 的**路径后缀**从长到短在 ``directory`` 下找：先试
    ``root/a/b/var.c``，再 ``root/b/var.c``，最后 ``root/var.c``。只取
    basename 是不够的——同名的 ``var.c`` 在多目录的仓里很常见，取错一个
    不会报错，只会链进一份不相干的实现。

    一个都找不到才退回 ``file`` 本身 —— 且**只在它确实存在时**。这是给
    "构建目录在仓外"留的出口；文件都不在就没得编，返回空串让调用方跳过，
    好过交出一个编译时必崩的路径。

    这不是假想的：实测那份 mksh compdb 里有一条 ``conftest.c``，是构建脚本
    拿来做编译器探测的（argv 里没有 ``-c``/``-o``，源文件也不存在）。少了
    这道存在性检查就会把它当单元交出去，报错还是一句没有主语的
    ``clang++: error: no input files``（真正的 ``no such file`` 被它压在后
    面），读起来像"我们的编译参数写错了"。
    """
    raw = str(entry.get("file") or "")
    if not raw:
        return ""
    directory = str(entry.get("directory") or "")
    path = Path(raw)
    if not path.is_absolute():
        if not directory:
            return raw if path.is_file() else ""
        candidate = Path(directory) / path
        return str(candidate) if candidate.is_file() else ""
    if directory:
        root = Path(directory)
        if path.is_relative_to(root):
            return raw
        parts = path.parts[1:]
        for depth in range(len(parts), 0, -1):
            candidate = root.joinpath(*parts[-depth:])
            if candidate.is_file():
                return str(candidate)
    return raw if path.is_file() else ""


def _argv_of(entry: dict) -> list:
    """compdb 条目的命令行，``arguments`` 与 ``command`` 两种写法都认。

    两种写法在真实 compdb 里都出现过（同一份文件里还可能混着），
    只认一种的后果是**静默**少一批编译单元。
    """
    argv = entry.get("arguments")
    if isinstance(argv, list):
        return [str(a) for a in argv]
    command = entry.get("command")
    return _split_command(str(command)) if command else []


def _cpp_flags(argv: list, directory: str) -> list[str]:
    """从一条编译命令的 argv 里挑出预处理器/搜索路径开关。

    三种形态各自处理，判据是"这个开关的参数在哪"：

      · ``-I``：参数是目录，分离（``-I .``）与粘连（``-Isrc``）两种写法都有；
      · ``-isystem``/``-include``/``-iquote``/``-idirafter``：同样两种写法，
        但参数必须跟着走（见 ``_PATH_TAKING_FLAGS``）；
      · ``-D``/``-U``/``-std=``：与路径无关，原样保留。

    其余一律丢掉——allowlist 的理由见 ``_CPP_FLAG_PREFIXES``。
    """
    flags: list[str] = []
    index = 0
    while index < len(argv):
        raw = str(argv[index])
        index += 1
        if not raw.startswith(_CPP_FLAG_PREFIXES):
            continue
        if raw == "-I":
            # 分离形式（``-I /path``）在 compdb 里很少见，但真出现过。
            if index < len(argv):
                flags.append(f"-I{_abs_include(str(argv[index]), directory)}")
                index += 1
            continue
        if raw.startswith("-I"):
            flags.append(f"-I{_abs_include(raw[2:], directory)}")
            continue
        head = next((h for h in _PATH_TAKING_FLAGS if raw.startswith(h)), None)
        if head is not None:
            rest = raw[len(head):]
            # ``rest`` 以 ``-`` 开头说明这不是"粘连路径"而是另一个开关名
            # （``-include-pch`` 这种同前缀的兄弟），原样放过——
            # 它的参数形态我们没建模，乱猜比不猜更坏。
            if rest and not rest.startswith("-"):
                flags.append(f"{head}{_abs_include(rest, directory)}")
            elif not rest and index < len(argv):
                flags.append(head)
                flags.append(_abs_include(str(argv[index]), directory))
                index += 1
            else:
                flags.append(raw)
            continue
        flags.append(raw)
    return flags


def _abs_include(path: str, directory: str) -> str:
    """相对 ``-I`` 按构建目录解析成绝对路径。

    第一性：harness 编译的 cwd 是**产物目录**，不是仓库。仓库 compdb 里
    那条 ``-I.`` 若原样传下去，编译期会把产物目录当仓库根 —— 编得过时
    静默搜错目录，编不过时报"找不到头文件"，两种都不是真相。
    """
    if not path or path.startswith("-"):
        return path
    if os.path.isabs(path):
        return path
    if not directory:
        return path
    return os.path.normpath(os.path.join(directory, path))


def _split_command(command: str) -> list[str]:
    """把 ``command`` 字符串切成 argv。切不开时返回空表（当成没有参数）。"""
    try:
        return shlex.split(command)
    except ValueError:
        return []


def estimate_tokens(text: str) -> int:
    """粗略估算 token 数。

    第一性：不需要精确——它只用于"要不要降级"的判断，
    误差 20% 对决策没有影响，为此引入 tokenizer 依赖不值得。
    """
    # 中文约 1 字 1 token，英文约 4 字符 1 token。取保守估计。
    return int(len(text) * 0.6)
