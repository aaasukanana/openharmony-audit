"""源码读取。

L1（上下文选择器）与 L3（prompt 组装）共用，因此放在 core 而不是任一层内。
"""

from __future__ import annotations

from pathlib import Path

#: 提不出函数体时最多回退多少行。宁可给多，不可给断——
#: L3 判定可达性靠的就是中间函数的完整逻辑。
FALLBACK_WINDOW = 80
MAX_FUNCTION_LINES = 400


def estimate_tokens(text: str) -> int:
    """粗略估算 token 数。

    不需要精确——它只用于"要不要降级上下文"的判断，
    误差 20% 对决策没有影响，为此引入 tokenizer 依赖不值得。
    中英文混排下按 0.6 字符/token 估，偏保守。
    """
    return int(len(text) * 0.6)


def read_lines(repo_root: str | Path, file: str, start: int, end: int) -> str:
    """读文件的一段。行号从 1 开始，越界自动收敛。"""
    path = Path(repo_root) / file
    if not path.is_file():
        return ""
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    lo = max(0, start - 1)
    hi = min(len(lines), end)
    return "\n".join(lines[lo:hi])


def read_function(repo_root: str | Path, file: str, line: int) -> str:
    """提取包含指定行的完整函数体。

    用大括号配对定位边界，但<b>跳过字符串与注释</b>——
    朴素的大括号计数会被字符串字面量里的 ``{`` 和注释里的 ``}`` 带偏，
    产出的"函数体"会从中间断掉，而 L3 拿它做可达性判断时看不出问题。
    """
    path = Path(repo_root) / file
    if not path.is_file():
        return ""
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    if not lines:
        return ""

    idx = min(max(line - 1, 0), len(lines) - 1)
    start = _find_signature(lines, idx)
    end = _match_braces(lines, start)
    if end is None:
        end = min(len(lines), idx + FALLBACK_WINDOW)
    start = max(0, start)
    end = min(end, start + MAX_FUNCTION_LINES)
    return "\n".join(lines[start:end])


def _find_signature(lines: list[str], idx: int) -> int:
    """找到包住目标行的<b>最外层</b>函数的签名起始行。

    只找最近的那个 ``{`` 是不够的：目标行常落在嵌套的 if / for 块里，
    那样会只截出内层块，丢掉函数签名与前半段逻辑。
    """
    best: int | None = None
    for i in range(idx, max(-1, idx - FALLBACK_WINDOW), -1):
        if not _strip_literals(lines[i]).rstrip().endswith("{"):
            continue
        end = _match_braces(lines, i)
        if end is None or end <= idx:
            continue  # 这个块不包住目标行
        start = i
        while start > 0 and not _is_boundary(lines[start - 1]):
            start -= 1
        best = start  # 继续向上找更外层的，最后一轮即最外层
    return best if best is not None else max(0, idx - 10)


def _is_boundary(line: str) -> bool:
    """该行是否是函数与函数之间的分界。"""
    text = line.strip()
    return (
        not text
        or text.endswith((";", "}"))
        or text.startswith(("#", "//", "/*", "*"))
    )


def _match_braces(lines: list[str], start: int) -> int | None:
    """从 start 开始做括号配对，返回函数体结束行（含）。"""
    depth = 0
    seen = False
    for i in range(start, len(lines)):
        for ch in _strip_literals(lines[i]):
            if ch == "{":
                depth += 1
                seen = True
            elif ch == "}":
                depth -= 1
                if seen and depth == 0:
                    return i + 1
    return None


def _strip_literals(line: str) -> str:
    """去掉字符串、字符字面量与行尾注释，只保留结构字符。"""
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
