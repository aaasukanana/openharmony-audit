"""QL 名字存在性检查。

第一性：写 QL 时最容易犯的错误是**凭记忆写一个不存在的类或谓词**
（本项目已经踩过一次：`DereferenceExpr` 在 CodeQL 里根本不存在，
指针与引用是两个没有共同父类的类）。这类错误只有在真编译时才暴露，
而 CodeQL 工具链又大又慢。

这组测试用一个粗暴但有效的办法提前拦住它：**拿标准库源码当字典**，
核对查询里引用的每个类名与谓词名是否真的存在。

需要 CodeQL 源码仓（不是 CLI，是 `github/codeql` 的源码）。获取方式：

    # 代理或直连皆可，约 50 MB
    curl -L -o codeql.tar.gz \\
      https://github.com/github/codeql/archive/refs/tags/codeql-cli-v2.27.1.tar.gz
    mkdir -p ~/.local/opt/codeql-src
    tar xzf codeql.tar.gz -C ~/.local/opt/codeql-src --strip-components=1

或者用环境变量 ``CODEQL_SRC`` 指向已有的源码目录。
没有源码时整组测试跳过 —— 不阻塞开发。
"""

from __future__ import annotations

import os
import re
from pathlib import Path

import pytest

from ohos_audit.l2_dataflow import querypack as qp

QL_SRC = Path(os.environ.get("CODEQL_SRC", Path.home() / ".local/opt/codeql-src"))
LIB = QL_SRC / "cpp" / "ql" / "lib"
#: 谓词可能定义在 cpp 库之外（如 `getBaseName` 在共享库里），
#: 所以索引范围要覆盖整个源码树，否则会报大量"不存在"的假阳性。
ALL_LIB = QL_SRC

pytestmark = pytest.mark.skipif(
    not LIB.is_dir(),
    reason=f"未找到 CodeQL 标准库源码（{LIB}）。设置 CODEQL_SRC 或按模块文档下载。",
)

#: 类与模块定义。要吃掉 abstract/final/private/cached/deprecated 等修饰符。
_DEF = re.compile(
    r"^\s*(?:abstract\s+|final\s+|private\s+|cached\s+|deprecated\s+|external\s+|"
    r"sealed\s+|pragma\[[^\]]*\]\s*)*(class|module)\s+([A-Za-z_]\w*)",
    re.M,
)

#: QL 有两种谓词写法：`predicate foo(..)` 与返回值形式 `Expr foo(..)`。
#: 只认前者会把 getOperand / getName 这类全判成"不存在"——全是误报。
_PRED = re.compile(
    r"^\s*(?:abstract\s+|private\s+|cached\s+|deprecated\s+|override\s+|final\s+|"
    r"pragma\[[^\]]*\]\s*)*"
    r"(?:predicate\s+([a-z_]\w*)|[A-Za-z_][\w:.<>\[\]]*\s+([a-z_]\w*)\s*\()",
    re.M,
)

_CLAUSE = re.compile(r"\b(?:from|exists|forall)\s*\(?\s*([^|)]*?)\s*(?:\||\)|\bwhere\b)", re.S)
_DECL = re.compile(r"^\s*(?:[A-Za-z_]\w*\s+)?([A-Z][A-Za-z0-9_]*)\s+[a-z_]\w*")
_INSTANCEOF = re.compile(r"\binstanceof\s+([A-Z][A-Za-z0-9_]*)")
_CALL = re.compile(r"\.([a-z_]\w*)\s*\(")

_QL_BUILTIN = frozenset(
    {
        # 聚合与量词
        "exists", "forall", "count", "strictcount", "any", "min", "max", "sum", "rank",
        "concat", "avg", "unique", "strictconcat", "strictsum", "instanceof",
        # 字符串与数值内建
        "matches", "toString", "toInt", "toFloat", "toLowerCase", "toUpperCase",
        "length", "prefix", "suffix", "replaceAll", "splitAt", "indexOf", "trim",
        "charAt", "substring", "regexpMatch", "regexpCapture", "abs", "sqrt", "pow",
    }
)


def _index(paths, pattern: re.Pattern[str]) -> set[str]:
    out: set[str] = set()
    for f in paths:
        for match in pattern.findall(f.read_text(encoding="utf-8", errors="replace")):
            out.update(g for g in match if g) if isinstance(match, tuple) else out.add(match)
    return out


@pytest.fixture(scope="module")
def known_classes() -> set[str]:
    return _index(ALL_LIB.rglob("*.qll"), _DEF)


@pytest.fixture(scope="module")
def known_predicates() -> set[str]:
    return _index(ALL_LIB.rglob("*.qll"), _PRED)


def _used_classes(text: str) -> set[str]:
    out = set(_INSTANCEOF.findall(text))
    for clause in _CLAUSE.findall(text):
        for part in clause.split(","):
            if (m := _DECL.match(part)) is not None:
                out.add(m.group(1))
    return out


QL_FILES = sorted(qp.PACK_ROOT.glob("*.ql"))


@pytest.mark.parametrize("path", QL_FILES, ids=lambda p: p.name)
def test_no_undefined_classes(path: Path, known_classes: set[str]) -> None:
    """★ 查询引用的类必须在标准库或本文件里存在。

    这条能抓住 `DereferenceExpr` 那类 bug —— 它就是被这么发现的。
    """
    text = path.read_text(encoding="utf-8")
    local = {m[1] for m in _DEF.findall(text)}
    unknown = sorted(_used_classes(text) - known_classes - local)
    assert not unknown, (
        f"{path.name} 引用了标准库里不存在的类：{unknown}\n"
        f"  （若其中某个名字其实存在，检查是不是写成了近似的另一个类）"
    )


@pytest.mark.parametrize("path", QL_FILES, ids=lambda p: p.name)
def test_no_unknown_predicates(path: Path, known_predicates: set[str]) -> None:
    """查询调用的谓词名必须在库里存在。

    这是<b>弱检查</b>：不做类型推断，只问"这个名字在库里有没有"。
    所以它抓得到拼写错误（`getEnclosingFunctin`），
    抓不到"这个谓词存在但不在这个类上"。后者留给完整编译。
    """
    text = path.read_text(encoding="utf-8")
    local = {g for m in _PRED.findall(text) for g in m if g}
    unknown = sorted(
        {c for c in _CALL.findall(text) if c not in known_predicates | local | _QL_BUILTIN}
    )
    assert not unknown, f"{path.name} 调用了库里不存在的谓词：{unknown}"


def test_checker_actually_catches_mistakes(known_classes: set[str], tmp_path: Path) -> None:
    """★ 自检：一个什么都放过的检查器毫无价值。

    故意注入一个不存在的类，确认检查逻辑真的会报。
    """
    source = (qp.PACK_ROOT / "OHOS-IPC-001.ql").read_text(encoding="utf-8")
    broken = source.replace("from FunctionCall read", "from FunctionCallXX read")
    assert broken != source, "回归样本失效：OHOS-IPC-001.ql 的 from 子句结构变了"

    local = {m[1] for m in _DEF.findall(broken)}
    unknown = _used_classes(broken) - known_classes - local
    assert "FunctionCallXX" in unknown, "检查器漏报了不存在的类"


def test_library_index_is_non_trivial(known_classes: set[str], known_predicates: set[str]) -> None:
    """索引不能是空的 —— 否则上面两条测试会永远通过。"""
    assert len(known_classes) > 1000, f"类索引只有 {len(known_classes)} 项，可能取错了目录"
    assert len(known_predicates) > 1000, f"谓词索引只有 {len(known_predicates)} 项"
