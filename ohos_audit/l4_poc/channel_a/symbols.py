"""把「链接期缺符号」变成一个**可执行的下一步**。

第一性：模型看不到仓库树。编译失败时它拿到的只有 ``undefined reference to
`shf_iob'`` 这一行——**知道缺谁，但不知道那个谁在哪个文件里**，于是只能猜。
猜的两条路都是坏的：

  · 给符号写个桩 ⇒ 真实的实现从此不进这个二进制，"执行到 sink"物理上
    不可能发生，而编译与 fuzz 全都照常跑完——产物上看起来和"目标没有
    缺陷"一模一样。这是本项目最不能容忍的失败形态。
  · 胡乱多 ``#include`` 几个文件 ⇒ ``redefinition of enumerator 'FMONITOR'``
    这类错，同样把预算烧光。（实测 2026-10-10，mksh ``var.c``：模型两句
    都试过。）

本模块只做一件事：**在本仓里找出这些符号的定义落在哪些文件**，
把"猜"换成"查"。这是回灌质量的问题，不是模型能力的问题——
``repair`` 的模块注释已经写明：回灌质量对收敛速度的影响比换个更强的模型大。

## 只认源码后缀，且**不**解析语义

按行首的形态匹配（``name(`` / ``name[`` / ``name =`` / ``name;``），
不建索引、不做类型推导。代价是会把 ``extern`` 声明也当成候选（头文件里
遍地都是），所以排序时**把它们压到最后**，并优先非头文件。收益是这个
查询足够便宜，可以在每次编译失败后都跑一遍。
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterable
from pathlib import Path

#: 链接器对未解析符号的两种报法。第二种是**本题特有的**：
#: ``function 'X' has internal linkage but is not defined`` —— 模型给目标
#: 函数写了个 ``static`` 声明却从不定义，于是它成了本 TU 的内部符号，
#: 链接器连"去别的目标文件里找"都不会做。
_UNRESOLVED = re.compile(r"undefined reference to [`'\"]([^`'\"]+)[`'\"]")
_INTERNAL_LINKAGE = re.compile(
    r"function '([^']+)' has internal linkage but is not defined"
)

#: 能找到定义的源码后缀。只认这些：符号的定义不可能落在别的后缀里，
#: 而把它们全读一遍的代价按仓的大小走。
_CODE_SUFFIXES = (".c", ".cc", ".cpp", ".cxx")

#: 走仓时跳过的目录：版本库、构建产物、依赖缓存。它们要么不是源码，
#: 要么是**另一棵代码树**（``out/`` 里常有整份拷贝），在那里找到同名
#: 符号会把模型引向错误的文件。
_SKIP_DIRS = frozenset(
    {".git", ".repo", "out", "build", "node_modules", "third_party", ".cache"}
)

#: 单个文件读取上限：巨型生成文件（几 MB 的 .gen）里查定义没有意义，还很贵。
_MAX_FILE_BYTES = 1_000_000

#: 单次查询最多读多少个文件。真实仓里符号通常在前几百个源文件内就有定义；
#: 超出说明这条路径已经不值得再找，**如实说"没找到"比翻遍仓库强**。
_MAX_FILES = 4000

#: 回灌文本里最多列几个符号和几个候选文件。
_MAX_SYMBOLS = 8
_MAX_HITS_PER_SYMBOL = 3


def unresolved_symbols(error: str, *, limit: int = _MAX_SYMBOLS) -> list[str]:
    """从编译/链接错误里取出未解析的符号名，去重保序。

    C++ 的符号在报错里是 mangled 名（``_ZN3Foo3barEv``），按原文返回 ——
    本模块不去 demangle：能派上用场的是**名字**，而名字照抄进 grep 一样
    好使。真正需要精确匹配的场合在 ``locate_definitions`` 的调用方。

    >>> unresolved_symbols("undefined reference to `shf_iob'")
    ['shf_iob']
    >>> unresolved_symbols("undefined reference to `b'\\nundefined reference to `a'\\nundefined reference to `b'")
    ['b', 'a']
    >>> unresolved_symbols("error: expected ';'")
    []
    """
    names: list[str] = []
    for match in _UNRESOLVED.finditer(error or ""):
        name = match.group(1).split("(")[0].strip()
        if name and name not in names:
            names.append(name)
    for match in _INTERNAL_LINKAGE.finditer(error or ""):
        name = match.group(1).strip()
        if name and name not in names:
            names.append(name)
    return names[:limit]


def locate_definitions(
    repo_root: str | os.PathLike[str],
    symbols: Iterable[str],
    *,
    max_files: int = _MAX_FILES,
) -> dict[str, list[tuple[str, int]]]:
    """在本仓里找这些符号的定义，返回 ``{符号: [(相对路径, 行号), ...]}``。

    找不到的符号不出现在返回值里 —— 调用方据此说"这几个没有定义"（那说明
    它来自库或宏，而不是本仓的另一个 .c），比含糊的"没找到"有用。

    候选排序：非头文件在前、``extern`` 声明在后。原因见模块注释。
    """
    wanted = {name for name in symbols if name}
    if not wanted or not repo_root:
        return {}

    patterns = {
        name: re.compile(
            rf"^[ \t]*(?!extern\b)[A-Za-z_][\w \t\*]*\b{re.escape(name)}\b\s*[\(\[=;]",
            re.MULTILINE,
        )
        for name in wanted
    }
    found: dict[str, list[tuple[str, int]]] = {}
    root = Path(repo_root)
    read = 0

    for directory, dirnames, filenames in os.walk(root):
        dirnames[:] = [
            d for d in sorted(dirnames) if d not in _SKIP_DIRS and not d.startswith(".")
        ]
        for filename in sorted(filenames):
            if read >= max_files:
                return _sorted_hits(found)
            if not filename.endswith(_CODE_SUFFIXES):
                continue
            path = Path(directory) / filename
            try:
                if path.stat().st_size > _MAX_FILE_BYTES:
                    continue
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            read += 1
            relative = str(path.relative_to(root))
            for name, pattern in patterns.items():
                if name in found:
                    continue
                match = pattern.search(text)
                if match is None:
                    continue
                line = text.count("\n", 0, match.start()) + 1
                found[name] = [(relative, line)]
    return _sorted_hits(found)


def _sorted_hits(
    found: dict[str, list[tuple[str, int]]],
) -> dict[str, list[tuple[str, int]]]:
    """头文件的命中排到最后 —— 那是声明，不是定义。"""
    return {
        name: sorted(
            hits[: _MAX_HITS_PER_SYMBOL],
            key=lambda hit: hit[0].endswith((".h", ".hpp", ".hh")),
        )
        for name, hits in found.items()
    }


def render_hint(
    symbols: Iterable[str], located: dict[str, list[tuple[str, int]]]
) -> str:
    """把查询结果写成给模型看的几句话。查不到时返回空串（不硬凑一句废话）。

    >>> print(render_hint(["shf_iob"], {"shf_iob": [("shf.c", 42)]}))
    缺的实现就在本仓（`shf.c:42`）。**不要**把它们 `#include` 进来 ——
    这些文件会被自动单独编译并链接进来。

    ## 这句话的方向是**反**的，而且是被实测纠正过来的

    本模块第一版写的是"把它们所在文件也 ``#include`` 进来"。在**头文件
    有 include guard** 的仓里那是可行的；在 mksh 这类 ``sh.h`` 会被第二次
    展开的仓里，模型照着做完就撞 ``redefinition of enumerator 'FMONITOR'``，
    于是它在"include 少了"与"include 多了"之间来回震荡，把尝试预算烧光
    （实测 2026-10-10：两种错交替出现，5 次尝试全部 ``compiled=False``）。

    现在缺符号由 ``compile_harness`` 的补编路径解决，模型**什么都不用做**——
    所以这句话要明确地**劝阻**它去 include。留着本函数而不是删掉，是因为
    补编不可用时（没跑过 L1、没有 compdb）它仍是唯一的线索：那时"缺的符号
    在哪个文件"至少让人知道该往哪个方向查，而不是对着符号名猜。
    """
    names = [name for name in symbols if name]
    if not names:
        return ""
    lines: list[str] = []
    for name in names:
        hits = located.get(name)
        if not hits:
            continue
        where = "、".join(f"`{path}:{line}`" for path, line in hits)
        lines.append(f"  · `{name}` → {where}")
    if not lines:
        return ""
    return (
        "缺的实现确实在本仓（下面列出位置）。**不要**为了它们再去 `#include` "
        "文件——同一个头文件被展开两次会报 redefinition，那是另一条死路。\n"
        + "\n".join(lines)
    )
