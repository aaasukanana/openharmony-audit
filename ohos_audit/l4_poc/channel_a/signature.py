"""签名比对器 —— 通道 A 的技术核心。

判据不是"程序崩了"，而是"崩在预期的 sink 上"。
前者可能崩在完全无关的地方，这正是 PoC-GYM 揭示的头号假成功模式。
"""

from __future__ import annotations

import re

from ohos_audit.core import MEMORY_CWES, Signature

#: ASan 典型输出：
#:   ==12345==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x...
#:       #0 0x... in DecodeMessage(char const*, unsigned long) /src/msg.cpp:214:9
_HEADER = re.compile(r"ERROR: \w*Sanitizer: ([\w-]+)")
_UBSAN = re.compile(r"runtime error: ([^\n:]+)")
#: 文件名必须非贪婪 —— 贪婪的 \S+ 会把 ``file.cpp:214:9`` 整个吃掉，
#: 于是取到列号 9 当作行号，行号容差判定随即失效。
_FRAME = re.compile(
    r"#\d+\s+0x[0-9a-fA-F]+\s+in\s+(.+?)\s+(\S+?):(\d+)(?::\d+)?\s*$", re.M
)
#: 文件名同样必须非贪婪，否则 ``file.cpp:214:9`` 会被整个吃掉、取到列号
_SUMMARY = re.compile(r"SUMMARY: \w*Sanitizer: ([\w-]+)\s+(\S+?):(\d+)(?::\d+)?")
#: 无符号栈帧：``#0 0x0000004ce6c1  (/out/harness+0x4ce6c1) (BuildId: ...)``。
#: 这是 ASan 拿不到 llvm-symbolizer 时打出的形状——没有 ``in func file:line``，
#: 所以 _FRAME 一个都匹配不上。本机实测（clang 21, ``ASAN_OPTIONS=symbolize=0``）
#: 就是这个样子。取 ``模块+偏移`` 而不是前导的运行时地址：前者对同一崩溃点
#: 稳定可复现（实测同一二进制两次运行一致），后者在 PIE 下每次都可能不同。
_RAW_FRAME = re.compile(r"#\d+\s+0x[0-9a-fA-F]+\s+\((?P<where>[^)]+)\)")
#: sanitizer 运行时自身的栈帧，不是程序逻辑
_RUNTIME_FRAME = re.compile(
    r"^(__asan|__ubsan|__msan|__tsan|__sanitizer|asan_|ubsan_|sanitizer_|_sanitizer"
    r"|fuzzer::|libFuzzer|LLVMFuzzer|__interceptor)"
)

#: CWE → 可接受的 sanitizer 错误类型（首个为期望值）。
EXPECTED_ERRORS: dict[str, tuple[str, ...]] = {
    "CWE-787": ("heap-buffer-overflow", "stack-buffer-overflow", "global-buffer-overflow"),
    "CWE-122": ("heap-buffer-overflow",),
    "CWE-120": ("stack-buffer-overflow", "global-buffer-overflow", "heap-buffer-overflow"),
    "CWE-125": ("heap-buffer-overflow", "stack-buffer-overflow", "global-buffer-overflow"),
    "CWE-416": ("heap-use-after-free",),
    "CWE-415": ("double-free", "attempting double-free"),
    "CWE-476": ("SEGV", "null-pointer-dereference"),
    "CWE-190": ("signed-integer-overflow", "unsigned-integer-overflow", "integer-overflow"),
}


def expected_signature(cwe: str, func: str, line: int | None = None) -> Signature:
    """由 CWE + sink 位置推出期望签名。"""
    return Signature(error_type=accepted_errors(cwe)[0], func=func, line=line)


#: 期望签名缺函数名时的显式降级说明。
#:
#: 第一性：G2 的输入（``tier=breadth`` 建库、没有函数级信息）让 ``sink.func``
#: 是空串，于是期望签名锚不住崩点。这不许静默——"没做到"看起来像"做到了"
#: 是本项目最痛的一类错误。所以：能判的照判（错误类型 + 行号容差），
#: 但每一条这样的判定都带上这句话，让报告读者知道位置证据是不完整的。
ANCHOR_INCOMPLETE = (
    "位置锚点不全：期望签名没有函数名，仅按错误类型 + 行号容差判定"
)


def anchor_incomplete(expected: Signature) -> bool:
    """期望签名是否缺少函数名 —— 缺少即位置锚点不全，比对降级。"""
    return not expected.func


def accepted_errors(cwe: str) -> tuple[str, ...]:
    """该 CWE 下判定通过的全部错误类型。"""
    return EXPECTED_ERRORS.get(cwe, ("unknown",))


def is_memory_cwe(cwe: str) -> bool:
    return cwe in MEMORY_CWES


def parse_sanitizer_output(stderr: str) -> Signature | None:
    """从 sanitizer 输出里提取签名三元组。

    取第一个非运行时栈帧 —— asan_* / __interceptor_* 这些帧永远在最顶上，
    拿它们当签名会让所有崩溃长得一模一样。

    **没有符号时必须说出来**：栈帧全是原始地址时（见 ``_RAW_FRAME``），
    返回的签名带 ``symbolized=False`` 与崩溃点指纹 ``raw_frame``。这不是
    锦上添花——它是"测量缺口"与"结论"的分界线。默默返回一个
    ``func=""`` 的残缺签名，会让报告分不清"没符号化"和"崩在无名处"，
    也会让稳定性判据把两次崩在不同地方读成一致。
    """
    if not stderr:
        return None

    error_type = _error_type(stderr)
    if not error_type:
        return None

    for frame in _FRAME.finditer(stderr):
        func, line = frame.group(1).strip(), int(frame.group(3))
        if _RUNTIME_FRAME.match(func):
            continue
        return Signature(error_type=error_type, func=normalize_func(func), line=line)

    # 走到这里 = 没有任何一帧带 func:line。可能是没符号，也可能是日志被截断。
    raw = _raw_frame(stderr)
    summary = _SUMMARY.search(stderr)
    if summary:
        return Signature(
            error_type=error_type, func="", line=int(summary.group(3)),
            symbolized=False, raw_frame=raw,
        )
    return Signature(error_type=error_type, func="", line=None,
                     symbolized=False, raw_frame=raw)


def _raw_frame(stderr: str) -> str:
    """第一个无符号栈帧的 ``模块+偏移``；一个都没有时返回空串。"""
    match = _RAW_FRAME.search(stderr)
    return match.group("where").strip() if match else ""


def compare_signature(
    actual: Signature | None,
    expected: Signature,
    *,
    line_tolerance: int = 5,
    accepted: tuple[str, ...] | None = None,
) -> tuple[bool, str]:
    """比对实际签名与期望签名，返回 ``(是否匹配, 差异说明)``。

    以"函数名 + 错误类型"为主，行号只作容差判定——内联与宏展开会导致行号偏移，
    把行号当硬条件会产生大量假阴性。

    ``accepted`` 给该 CWE 下全部可接受的错误类型（如越界写可能是 heap 也可能是
    stack）；不给就只认 ``expected.error_type`` 一个。

    期望签名没有函数名时（G2 的空 ``func``），比对<b>降级</b>为"错误类型 +
    行号容差"，但降级本身写进返回的 ``detail``——空函数名只能是"少了证据"，
    不能变成"证据够了"。正因如此，这条路径**依然要求有可比的定位证据**：
    连行号都没有时返回 False，绝不因为两侧都是空串就放行。
    """
    if actual is None:
        return False, "没有解析到 sanitizer 签名：目标未触发，或输出不含 sanitizer 报告"

    kinds = tuple(accepted) if accepted else (expected.error_type,)
    if not error_type_accepted(actual, kinds):
        return False, (
            f"错误类型不符：实际 {actual.error_type}，"
            f"期望 {'/'.join(kinds)}"
        )

    if expected.func:
        if not actual.func:
            # 位置确认不了就不能算匹配 —— 否则"崩在无关位置"会全部通过。
            # 没符号时把成因也写出来（缺 llvm-symbolizer 与"崩在无名处"
            # 要用不同的办法修，一句"解析不出函数名"分不开二者）。
            why = (
                "（sanitizer 报告没有符号：栈帧只有地址，"
                "多半是缺 llvm-symbolizer / ASAN_SYMBOLIZER_PATH）"
                if not actual.symbolized
                else ""
            )
            return False, (
                f"实际栈帧没有解析出函数名，无法确认崩在 {expected.func} 上{why}"
            )
        if not _func_ok(actual.func, expected.func):
            return False, f"崩溃位置不符：实际 {actual.func}，期望 {expected.func}"

    if expected.line and actual.line:
        delta = abs(actual.line - expected.line)
        if delta > line_tolerance:
            return False, (
                f"行号偏离 {delta} 行（容差 {line_tolerance}）："
                f"实际 {actual.line}，期望 {expected.line}"
            )
    elif not expected.func:
        # 既没有函数名也没有可比对的行号 → 没有任何位置证据。
        # 这一条是防"空串静默放行"的最后一道闸，不许删。
        return False, "期望签名缺少函数名与行号，无法确认崩溃发生在目标 sink 上"

    if not expected.func:
        # 走到这里 = 错误类型对上了，且行号在容差内（或只有期望侧有行号、
        # 实际侧恰好解析到了行号）。位置证据只剩行号这一重，如实说出来。
        return True, f"签名匹配（{ANCHOR_INCOMPLETE}）"
    return True, "签名匹配"


def error_type_accepted(actual: Signature | None, accepted: tuple[str, ...]) -> bool:
    """实际签名的**错误类型**是否落在可接受集合里（完全不看位置）。

    差分判据需要这个"只看类别"的函数：它放松的是**位置**归因
    （同一根因可以有多个可达越界点，行容差表达不了），不是漏洞**类别**——
    放开类别的话，一条 UBSan 整数溢出就能靠差分冒充 CWE-787 的越界写。
    """
    if actual is None:
        return False
    return any(_error_ok(actual.error_type, kind) for kind in accepted)


def normalize_func(name: str) -> str:
    """去掉参数表与限定前缀，留下可比较的函数名。"""
    head = name.split("(")[0].strip()
    head = re.sub(r"\bconst\b", " ", head).strip()
    return head.split()[-1] if " " in head else head


def _error_type(stderr: str) -> str:
    if (m := _HEADER.search(stderr)) is not None:
        return m.group(1)
    if (m := _UBSAN.search(stderr)) is not None:
        # UBSan 的"错误类型"是一句描述，取冒号前的部分
        return m.group(1).strip()
    # 只有 SUMMARY 行（截断的日志、人工粘出来的片段）时也能认出来
    if (m := _SUMMARY.search(stderr)) is not None:
        return m.group(1)
    return ""


def _error_ok(actual: str, expected: str) -> bool:
    a, b = _canon(actual), _canon(expected)
    if not b or b == "unknown":
        return bool(a)  # 期望未知时不否定，但要求实际确实报了错
    return a == b or a in b or b in a


def _canon(text: str) -> str:
    """连字符 / 下划线 / 空格统一 —— ASan 写 ``heap-use-after-free``，
    UBSan 写 ``signed integer overflow``，不归一化的话整数类一条都匹配不上。"""
    return re.sub(r"[\s_-]+", " ", text.strip().lower())


def _func_ok(actual: str, expected: str) -> bool:
    a, b = normalize_func(actual), normalize_func(expected)
    if not a or not b:
        return False
    if a == b:
        return True
    if a.startswith("_Z") or b.startswith("_Z"):
        # 符号没被反解：退化为子串判定（mangled 名里含原函数名）
        return a in b or b in a or b in actual
    return a.endswith(b) or b.endswith(a)
