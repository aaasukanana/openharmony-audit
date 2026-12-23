"""SINK_HIT 插桩。

差分验证能证明"行为因补丁而改变"，但还需证明触发路径真的经过了目标 sink，
否则可能只是碰巧改了别的行为。

两条硬约束：
  · 探针必须插在真实编译出的 sink 实现里 —— mock 掉的 sink 会让探针假命中；
  · 探针丢失与"未命中"必须区分 —— 混淆会埋没真实 PoC。
"""

from __future__ import annotations

import re
from pathlib import Path

from ohos_audit.core import Instrument, StepContext, instrument

from ..errors import MockedSink, ProbeLost

PROBE_TEMPLATE = 'fprintf(stderr, "[SINK_HIT] %s:%d\\n", __FILE__, __LINE__);'
SINK_HIT = "[SINK_HIT]"

#: 向上找函数签名的最远距离
_SEARCH_UP = 400
_BRACE_WINDOW = 20

#: 函数定义的行首形态：返回类型 + 名字 + 参数表。
#: 必须锚在行首并要求前缀是类型字符 —— 否则 `if (foo(x)) {` 这种条件语句里的
#: 调用（同样以 { 结尾）会被当成定义，探针就插到别人身上去了。
_DEFINITION_HEAD = r"^[ \t]*(?:[\w:*&<>,\s]+?)\b{}\s*\("


def looks_like_definition(line: str, symbol: str) -> bool:
    name = symbol.split("::")[-1].split("(")[0].strip()
    if not name:
        return False
    return re.match(_DEFINITION_HEAD.format(re.escape(name)), _strip_literals(line)) is not None


@instrument("L4", "instrument_sink", sample_memory=False)
def insert_probe(
    ctx: StepContext,
    repo: str,
    sink_file: str,
    sink_line: int,
    symbol: str,
    *,
    repo_root: str | None = None,
) -> Instrument:
    """定位 sink 函数入口，返回探针插入位置。

    只算位置不写文件：真正插桩发生在 L1 的构建里（``BuildRequest.instrument``），
    这样探测点可复现、可审计，也不会污染源码树。
    """
    root = Path(repo_root) if repo_root else ctx.workspace.repos / repo
    path = root / sink_file
    if not path.is_file():
        raise ProbeLost(f"找不到 sink 文件：{path}")

    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    entry = locate_entry(lines, symbol, sink_line)
    if entry is None:
        raise ProbeLost(f"{sink_file} 中定位不到 {symbol} 的函数体（sink 行 {sink_line}）")
    return Instrument(file=sink_file, line=entry, symbol=symbol)


def locate_entry(lines: list[str], symbol: str, sink_line: int) -> int | None:
    """返回探针插入行（1 开始）。即包住 sink 行的最外层函数体首行之后一行。"""
    if not lines:
        return None
    name = symbol.split("::")[-1].split("(")[0].strip()
    if not name:
        return None

    idx = min(max(sink_line - 1, 0), len(lines) - 1)
    for i in range(idx, max(-1, idx - _SEARCH_UP), -1):
        if not looks_like_definition(lines[i], symbol):
            continue  # 声明、调用、条件语句里的调用，都不是定义
        brace = _first_brace(lines, i)
        if brace is not None:
            return brace + 2  # 0 基的 { 行 → 下一行（1 基）
    return None


#: 定向 fuzz 用的"到达 sink"标记。
#:
#: 探针行形如 ``[SINK_HIT] 打印 + OHOS_SINK_REACHED();``——前半段让
#: ``verify_probe_present`` 能照旧确认探针编进去了，后半段由编译期
#: ``-D`` 决定行为：定向那一遍展开成 ``__builtin_trap()``（到达即崩溃，
#: 于是 libFuzzer 的优化目标就变成了"到达 sink"），找真 bug 那一遍展开成
#: 空操作。
SINK_REACHED = "OHOS_SINK_REACHED"


def stage_instrumented_copy(
    repo_root: str | Path,
    item: Instrument,
    dest_root: str | Path,
    *,
    probe: str = PROBE_TEMPLATE,
) -> Path:
    """把 sink 文件复制一份、在指定行插上探针，返回副本路径。

    第一性：**只算位置不写文件**（``insert_probe`` 的纪律）是对的，
    但位置算出来之后总得有人把它落到真正被编译的那份源码上——否则探针
    只是进了 ``BuildRequest`` 和缓存 key，二进制里什么都没有，而
    "探针没插上"与"路径没走到"在产物上完全一样。

    这里用**副本 + ``-I`` 遮蔽**而不是改原文件：源码树必须保持干净
    （可复现、可审计、不污染用户的仓库）。副本保持仓库内的相对路径，
    这样 harness 里写 ``#include "core/foo/bar.cpp"`` 时，
    编译器在 ``-I<暂存>`` 里先搜到插桩过的那一份。

    插在 ``item.line`` 之前——与 ``locate_entry`` 返回的"函数体首行之后
    一行"是同一套坐标，插在那一行之前等于让它成为函数体的第一句。
    """
    root = Path(repo_root)
    source = root / item.file
    if not source.is_file():
        raise ProbeLost(f"找不到 sink 文件：{source}")

    lines = source.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
    index = min(max(item.line - 1, 0), len(lines))
    lines.insert(index, f"{probe} {SINK_REACHED}();\n")

    dest = Path(dest_root) / item.file
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text("".join(lines), encoding="utf-8")
    return dest


def verify_probe_present(binary: str) -> bool:
    """确认探针真的编进了二进制。

    探针因内联或宏展开丢失时，"没输出 SINK_HIT"会被误读成"没打中"。
    探针模板里的字符串字面量一定会进 .rodata，直接搜字节即可 ——
    不要顺带要求符号名还在：``-O1`` 下它本来就常常不在了。
    """
    path = Path(binary)
    if not path.is_file():
        raise ProbeLost(f"二进制不存在：{binary}")
    return SINK_HIT.encode() in path.read_bytes()


def forbid_sink_mock(source: str, sink_symbol: str) -> None:
    """扫生成的代码，若提供了与 sink 同名的函数定义或宏 → 报错。

    这是防 PoC-GYM 式假成功的最后一道闸：mock 掉 sink 会让差分和 SINK_HIT 双双失效。
    """
    name = re.escape(sink_symbol.split("::")[-1].split("(")[0].strip())
    if not name:
        return
    if re.search(rf"#\s*define\s+{name}\b", source):
        raise MockedSink(f"生成的代码用宏替换了 sink {sink_symbol}")
    definition = re.compile(
        _DEFINITION_HEAD.format(name) + r"[^;{]*\)\s*(?:const\s*)?(?:noexcept\s*)?\{",
        re.M,
    )
    if definition.search(source):
        raise MockedSink(f"生成的代码提供了 sink {sink_symbol} 的替代实现")


def _first_brace(lines: list[str], start: int) -> int | None:
    """从签名行起找函数体的左花括号所在行（0 基），跳过字符串与注释。"""
    for i in range(start, min(len(lines), start + _BRACE_WINDOW)):
        for ch in _strip_literals(lines[i]):
            if ch == "{":
                return i
            if ch == ";":
                return None  # 是声明不是定义
    return None


def _strip_literals(line: str) -> str:
    out: list[str] = []
    i, n = 0, len(line)
    while i < n:
        ch = line[i]
        nxt = line[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            break
        if ch in ("'", '"'):
            quote = ch
            i += 1
            while i < n and line[i] != quote:
                i += 2 if line[i] == "\\" else 1
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)
