"""fuzz 的输入素材：字典与种子语料。

第一性：**空语料 + 无字典的 libFuzzer，在深入口上等于盲搜。**

OpenHarmony 的入口长这样：

    Stub::OnRemoteRequest(code, data, reply, ...)
      └─ memberFuncMap_.find(code)      ← 需要精确命中一个整数常量
         └─ (this->*memberFunc)(data, reply)
            └─ 目标 sink

libFuzzer 从零字节起步去"猜中"那个常量，概率是 2⁻³²——它会永远卡在第一层
分发上，然后在熔断里被判"harness 无效"。而 harness 很可能是完全正确的。

字典与种子语料就是把这个必败题变成可解题的两样东西：
  · **字典**告诉 fuzzer「这些常量值得一试」（来自污点路径上的字面量）
  · **种子**把「一个能过协议头部的输入长什么样」直接示范给它

两者都是启发式，不承诺有效——所以它们只影响"试得快不快"，
不影响"试出来的东西对不对"：判定仍然由 sanitizer 签名说了算。
"""

from __future__ import annotations

import re
from pathlib import Path

from ohos_audit.core import ContextBundle, StepContext, instrument

#: 字典条目上限。libFuzzer 每条变异都会过一遍字典，
#: 条目太多会把变异预算摊薄——几百条是收益与成本的分界。
MAX_DICT_ENTRIES = 256

#: 短于这个长度的字符串字面量不进字典（"a"、"%d" 这类是噪声）。
MIN_TOKEN_LEN = 4

#: 小于这个值的十进制整数不进字典：libFuzzer 自带的小整数变异
#: 已经覆盖了 0/1/-1 这些边界，写进去只是占位。
MIN_DECIMAL = 256

_STRING_LITERAL = re.compile(r'"((?:[^"\\]|\\.){2,120})"')
_HEX_LITERAL = re.compile(r"\b0[xX][0-9a-fA-F]{2,16}\b")
_DEC_LITERAL = re.compile(r"\b\d{3,12}\b")
_ESCAPE = re.compile(r"\\[nrt\"'\\]")


@instrument("L4", "build_dict", sample_memory=False)
def build_dictionary(
    ctx: StepContext,  # noqa: ARG001 - @instrument 契约，第一个位置参数必须是 ctx
    bundle: ContextBundle,
    *,
    extra: tuple[str, ...] = (),
) -> list[str]:
    """从污点路径上的字面量抽 fuzzer 字典。

    取材范围刻意限定在**这条路径自己**的代码上，而不是整个仓库：
    整仓扫描会捞进几万条无关常量，把字典变成噪声。路径上的字面量
    恰恰是最可能出现在目标协议头里的那些——权限名、tag、魔数、长度。

    不做"猜哪些是 IPC code"这种判断：那需要解析枚举定义，
    猜错了会把 fuzzer 引向错误方向。宁可少给，不可给错。
    """
    texts = [
        bundle.source.code or "",
        bundle.sink.code or "",
        *(bundle.path_funcs or []),
    ]
    tokens: list[str] = []
    for text in texts:
        tokens.extend(_tokens(text))
    tokens.extend(extra)

    seen: set[str] = set()
    unique: list[str] = []
    for token in tokens:
        if token in seen:
            continue
        seen.add(token)
        unique.append(token)
        if len(unique) >= MAX_DICT_ENTRIES:
            break
    return unique


def dict_entry(token: str) -> str:
    """把一个 token 写成 libFuzzer 字典里合法的一行。

    第一性：**字典文件不可解析时 libFuzzer 直接退出，一次 fuzz 都不跑**。
    它的解析器只认可打印 ASCII 与 ``\\xNN`` 转义，原样塞进多字节 UTF-8
    会让 ``ParseDictionaryFile`` 报 "error in line 1" 然后**以退出码 1 结束**——
    产物上表现为"覆盖率 0、用时 0s、没有 crash"。

    ⚠️ **这个退出码 1 与"真的崩了"的退出码 1 撞车，只看码分不开。**
    2026-10-10 实测（``ohos-poc:latest``，同一 crash 输入各跑一遍）：
    畸形字典 → 退出码 1 + ``ParseDictionaryFile: error in line 1`` + **没有**
    ``Running with entropic power schedule`` 那一行；转义后的字典 → 退出码 1 +
    ASan 报告。所以别用退出码判，**要判就看有没有 ``crash-*`` 产物与统计行**——
    ``fuzz.py`` 正是这么做的（glob ``crash-*``），因此畸形字典在这里落成
    ``coverage_stalled`` 的具名降级（``FALLBACK_HARNESS_NO_COVERAGE``），
    而不是伪造一个 crash，也不是静默读成"没有漏洞"。判据对了，
    但这一步空转本身仍是纯损失，所以下面照转义。

    这不是假想：字典取材于污点路径上的字面量，而 OpenHarmony 的 C++ 注释
    里大量用 ASCII 双引号引中文短语（``// ..."永远不报错的假自检"``），
    ``_STRING_LITERAL`` 会照收。本机实测：这样的字典让整个 fuzz 步骤空转。

    所以逐字节转义，只放行可打印 ASCII，其余一律 ``\\xNN``。
    """
    out: list[str] = []
    for byte in token.encode("utf-8"):
        if 0x20 <= byte < 0x7F and byte not in (0x22, 0x5C):  # 排除 " 和 \
            out.append(chr(byte))
        else:
            out.append(f"\\x{byte:02x}")
    return '"' + "".join(out) + '"'


def write_dictionary(tokens: list[str], path: str | Path) -> str:
    """写 libFuzzer 字典文件，返回路径；没有条目时返回空串。"""
    if not tokens:
        return ""
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        "\n".join(dict_entry(t) for t in tokens) + "\n", encoding="utf-8"
    )
    return str(out)


def find_seed_corpora(repo_root: str | None, *, limit: int = 8) -> list[Path]:
    """找仓库自带的 fuzz 语料目录。

    优先取 ``test/fuzztest/**/corpus``——OSS-Fuzz 与 OpenHarmony 的惯例位置。
    找不到就返回空：宁可没有种子，也不拿无关目录充数（那只会拖慢启动）。
    """
    if not repo_root:
        return []
    root = Path(repo_root)
    if not root.is_dir():
        return []
    found: list[Path] = []
    for path in sorted(root.glob("**/test/fuzztest/**/corpus")):
        if path.is_dir() and any(path.iterdir()):
            found.append(path)
        if len(found) >= limit:
            break
    return found


def seed_corpus(dest: str | Path, sources: list[Path], *, limit: int = 200) -> int:
    """把种子语料复制进 fuzzer 的语料目录，返回复制了几个文件。

    复制而不是软链：fuzzer 会在语料目录里增删改（最小化、合并），
    软链会把改动写回仓库自带的语料。
    """
    if not sources:
        return 0
    target = Path(dest)
    target.mkdir(parents=True, exist_ok=True)
    copied = 0
    for src_dir in sources:
        for item in sorted(src_dir.iterdir()):
            if not item.is_file():
                continue
            if copied >= limit:
                return copied
            try:
                (target / f"seed_{copied:04d}_{item.name}").write_bytes(item.read_bytes())
            except OSError:
                continue  # 单个种子读不了不该中断；少一个种子不影响正确性
            copied += 1
    return copied


def _tokens(text: str) -> list[str]:
    """从一段 C++ 源码里抽出候选字典条目。"""
    if not text:
        return []
    out = [m.group(1) for m in _STRING_LITERAL.finditer(text)]
    out += _HEX_LITERAL.findall(text)
    out += [n for n in _DEC_LITERAL.findall(text) if int(n) >= MIN_DECIMAL]
    return [_ESCAPE.sub("", t) for t in out if len(t) >= MIN_TOKEN_LEN]
