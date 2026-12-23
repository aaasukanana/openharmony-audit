"""从**已知 CVE 的修复差分**反推出待复现的靶点。

## 这一层为什么存在

实测（2026-10-10，真快照 + 真 CodeQL 库 + 真 query 目录）：L2 的查询目录
在语料上**产不出指向真实漏洞点的 finding**——

* 官方 C++ 包里没有"越界读"查询，`CVE-2023-43756`（dsoftbus，CWE-125）
  结构上不可见；
* `cpp/missing-null-test` 只在**函数内**做空值数据流，够不到
  `CVE-2025-25218`（mksh `findcom`：``name`` 由调用者传成 NULL，
  函数体里从没测过它，所以函数内的分析压根不知道它可能为空）。

于是那些真漏洞在 L2 产物里恒缺席，L4 再强也没有靶子 —— PoC 恒为 0
的原因不在 L4。这一路输入把靶子**直接给出来**。

## 它是"复现"，不是"发现"，产物里必须能分辨

语料里每个目标都存了 fix^ 与 fix 两份快照，两者的差别就是补丁。补丁
改到哪一行，漏洞点就在哪一行 —— 这是**答案**，不是分析结论。所以：

* ``tier="diff"``：单独一档，不并进 ``precision``。下游凡是拿
  ``tier == "precision"`` 当"这是分析出来的"用的统计（L7 的精度档覆盖率）
  一筛就把它摘出去；
* ``query_id=ohos-audit/diff-anchor``：一个不可能与 CodeQL 规则撞名的 id，
  进 L7 的 SARIF ``ruleId``/``queryId``，人读机器读都能分辨。

不加这一层标记的代价是**报告里看不出"复现"与"发现"的差别**，而那正是
本项目最不能容忍的一类假证据：它不会报错。

## 只做行级、不做语义

差分用 ``difflib.SequenceMatcher`` 按行算（不解析 patch 文本、不建 AST），
函数名回 **fix^ 树**里用 ``funcname.enclosing_function`` 查。两个已知边界：

* 修复**整份删除**某个源码文件时不产出锚点——那是"文件级"改动，
  行级锚点无从谈起，硬凑一个会把 L4 引向一个不存在的靶子；
* 差分挪动了行时按 fix^ 的行号锚定（补丁后的行号是另一棵树里的数）。
"""

from __future__ import annotations

import difflib
import os
from collections.abc import Iterable, Iterator
from pathlib import Path

from ohos_audit.core import Finding, Loc

from .funcname import enclosing_function
from .sarif import finding_id
from .schema import DiffAnchor

#: 这批 finding 的 ``query_id``。**故意不用 ``cpp/...`` 前缀**：那个命名空间
#: 属于 CodeQL 规则，混进去会让报告与抑制表把它当成一条规则。
DIFF_ANCHOR_QUERY_ID = "ohos-audit/diff-anchor"

#: 走仓时跳过的目录，理由与 ``l4_poc.channel_a.symbols`` 同：版本库、构建产物、
#: 依赖缓存要么不是源码，要么是**另一棵代码树**。
_SKIP_DIRS = frozenset(
    {".git", ".repo", "out", "build", "node_modules", "third_party", ".cache"}
)

#: 单份源码文件的读取上限。超大的生成文件（几 MB 的 ``.gen``）里算差分没有
#: 意义，读它只会把这一步的耗时抬起来。
_MAX_FILE_BYTES = 4_000_000

#: 一条锚点最多产出多少个候选位置。一个补丁若横扫上百处，说明它不是
#: "修一个点"而是"改一批风格"——那种提交不该当靶子，截断并如实记数。
_MAX_SITES = 32

#: ``sink.code`` 带出锚点前后各几行源码。见 ``_context_window``。
_CONTEXT_LINES = 3

#: 候选行不在函数里时向后找几行。见 ``_resolve_function_line``。
_FUNC_SCAN = 5


def anchor_findings(spec: DiffAnchor, *, max_sites: int = _MAX_SITES) -> list[Finding]:
    """把一条差分锚点输入展开成 findings。**没有锚点可给时返回空表。**

    返回空表是正常分支，不是错误：两份快照相同、或补丁全落在被排除的后缀上
    都会走到这里。调用方据此**如实记 0**，不要编一条 finding 顶上。
    """
    vuln_root = Path(spec.vuln_root) if spec.vuln_root else None
    fixed_root = Path(spec.fixed_root) if spec.fixed_root else None
    if vuln_root is None or fixed_root is None:
        return []
    if not vuln_root.is_dir() or not fixed_root.is_dir():
        return []

    found: list[Finding] = []
    for relative, vuln_lines, fixed_lines in _changed_files(
        vuln_root, fixed_root, spec.suffixes
    ):
        text = "\n".join(vuln_lines)
        blocks = _change_blocks(vuln_lines, fixed_lines, max_sites=max_sites)
        for candidate, removed, added in blocks:
            if len(found) >= max_sites:
                return found
            line = _resolve_function_line(text, candidate, len(vuln_lines))
            func = enclosing_function(text, line)
            sink = Loc(
                file=relative,
                line=line,
                func=func,
                #: 给的是**锚点周围的一小段源码**，不是单行。理由：L4 的
                #: harness prompt 只喂 ``sink.code``（``harness._source_context``），
                #: 而单行会是一句 ``{`` —— 模型看不到签名就不知道该拿什么参数
                #: 调这个函数。窗口取到函数头，恰好把"怎么调"和"崩在哪"一起
                #: 交出去。这不是美化：它是通道 A 能不能生成出可编译 harness
                #: 的前置条件。
                code=_context_window(vuln_lines, line),
            )
            found.append(
                Finding(
                    finding_id=finding_id(
                        spec.repo, relative, line, DIFF_ANCHOR_QUERY_ID
                    ),
                    repo=spec.repo,
                    query_id=DIFF_ANCHOR_QUERY_ID,
                    cwe=spec.cwe,
                    #: 没有数据流路径可给 —— 如实把 source 记为 sink 并把
                    #: ``path_complete`` 置 False（问题型告警的既有形态）。
                    source=sink,
                    sink=sink,
                    path=[],
                    path_complete=False,
                    tier="diff",
                    fix_hunk=_render_hunk(relative, removed, added),
                )
            )
    return found


def _changed_files(
    vuln_root: Path,
    fixed_root: Path,
    suffixes: Iterable[str],
) -> Iterator[tuple[str, list[str], list[str]]]:
    """产出 ``(相对路径, fix^ 行表, fix 行表)``，只给**两侧都有且内容不同**的文件。

    两侧都读成行表而不是一次性读成字符串：差分与"取第 N 行"都用它，
    读两遍文件是白花的 I/O。
    """
    wanted = tuple(suffixes)
    for directory, dirnames, filenames in os.walk(vuln_root):
        dirnames[:] = [
            d for d in sorted(dirnames) if d not in _SKIP_DIRS and not d.startswith(".")
        ]
        for filename in sorted(filenames):
            if not filename.endswith(wanted):
                continue
            vuln_path = Path(directory) / filename
            relative = vuln_path.relative_to(vuln_root)
            fixed_path = fixed_root / relative
            vuln_lines = _read_lines(vuln_path)
            if vuln_lines is None or not fixed_path.is_file():
                # 修复整份删除的文件不产锚点 —— 见模块注释。
                continue
            fixed_lines = _read_lines(fixed_path)
            if fixed_lines is None or fixed_lines == vuln_lines:
                continue
            yield str(relative), vuln_lines, fixed_lines


def _read_lines(path: Path) -> list[str] | None:
    """读成行表；太大或读不到返回 None（当作"这个文件不参与"）。"""
    try:
        if path.stat().st_size > _MAX_FILE_BYTES:
            return None
        return path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None


def _change_blocks(
    vuln_lines: list[str], fixed_lines: list[str], *, max_sites: int
) -> list[tuple[int, list[str], list[str]]]:
    """差分块 → ``(fix^ 树里的候选锚点行号, 被删掉的行, 新增的行)``，按行号排序。

    每条非 equal 的差分块取一个候选：

    * 替换/删除（``i1 < i2``）⇒ 1 基第 ``i1+1`` 行就是**第一行被改掉的代码**，
      也就是漏洞点本身。
    * 纯插入（``i1 == i2``）⇒ 补丁在某行的**后面**插了新代码（例如在解引用
      之前补一个空值判断）。崩点在插入点**之后**那段既有的代码里，同样是
      1 基第 ``i1+1`` 行。

    两种情形落在同一个公式上，靠的是"改动总是发生在 ``i1`` 这条缝的两侧"。
    行号超出 fix^ 文件长度时（插入点在文件末尾）夹到末行 —— 夹行是**响的**：
    锚点仍在同一函数尾部，签名容差还够得着；返回 0 或负数才会让 L4 拿到一个
    不存在的行。

    被删/新增的行**一并带出来**：它们是补丁的原文，也就是这个缺陷的触发
    前提，L4 没有别的途径知道它（见 ``core.schemas.Finding.fix_hunk``）。
    """
    matcher = difflib.SequenceMatcher(None, vuln_lines, fixed_lines, autojunk=False)
    blocks: list[tuple[int, list[str], list[str]]] = []
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            continue
        candidate = max(1, min(i1 + 1, len(vuln_lines) or 1))
        if any(line == candidate for line, _, _ in blocks):
            continue
        blocks.append((candidate, vuln_lines[i1:i2], fixed_lines[j1:j2]))
        if len(blocks) >= max_sites:
            break
    return sorted(blocks)


def _anchor_lines(
    vuln_lines: list[str], fixed_lines: list[str], *, max_sites: int
) -> list[int]:
    """差分块 → **fix^ 树里的**候选锚点行号（1 基），保序。见 :func:`_change_blocks`。"""
    return [line for line, _, _ in _change_blocks(vuln_lines, fixed_lines, max_sites=max_sites)]


def _render_hunk(relative: str, removed: list[str], added: list[str]) -> str:
    """把一处改动写成 ``-``/``+`` 两栏，空行也保留（缩进本身是线索）。"""
    body = [f"-{line}" for line in removed] + [f"+{line}" for line in added]
    if not body:
        return ""
    return "\n".join([f"--- a/{relative}", f"+++ b/{relative}", *body])


def _resolve_function_line(text: str, candidate: int, total: int) -> int:
    """候选行若不在任何函数里，向后找**最近的**落进函数的行。

    为什么需要它：锚点行是差分给的，差分不认识函数边界。改动落在文件作用域
    （全局表、宏展开区）时那个行号解不出函数名，而 ``sink.func`` 是 L4 的
    唯一函数级锚点 —— 空名会被输入闸门正确拦下，但那样这一条锚点就白给了。

    只向后看 ``_FUNC_SCAN`` 行，且**不越过函数结尾**：
    距离一远就可能落到下一个函数里，那是"锚错了地方"，比"锚不到"更坏 ——
    它会产出一个人工看着像成功的 PoC，证明的却是别的函数。
    """
    if enclosing_function(text, candidate):
        return candidate
    limit = min(total, candidate + _FUNC_SCAN)
    for probe in range(candidate + 1, limit + 1):
        if enclosing_function(text, probe):
            return probe
    return candidate


def _context_window(lines: list[str], line: int) -> str:
    """锚点行前后各 ``_CONTEXT_LINES`` 行的原文，给模型看"怎么调、崩在哪"。"""
    start = max(1, line - _CONTEXT_LINES)
    end = min(len(lines), line + _CONTEXT_LINES)
    return "\n".join(lines[start - 1 : end])
