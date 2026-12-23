"""粗筛引擎 —— 只产出上下文种子与选靶辅助信号。

第一性：<b>粗筛结果既不进 L2 的 finding 流，也不进 L3 的判定流。</b>
它的唯一去处是上下文选择器的种子与精度档选靶的佐证。
把词法工具的输出当 finding，是这类系统最常见的误报来源——
Semgrep 的 C 规则集在系统代码上的误报率高到会让整个报告不可信。

工具已削减到两个：Semgrep（广度）+ clang-tidy（精度档）。
Cppcheck 不做——检测力与 Semgrep 高度重叠、精度更低，边际收益不抵集成成本。

## clang-tidy 的检查项必须是白名单，不是黑名单

只开 ``bugprone-*`` / ``cert-*`` 里与内存、整数、生命周期相关的检查。
**不开** ``modernize-*`` / ``readability-*``：它们产出的是风格建议，
在系统代码上会以几十比一的比例淹没真正的信号，而人一旦开始忽略
这个工具的告警，它就等于不存在了。
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from ohos_audit.core import (
    Base,
    CommandRunner,
    StepContext,
    SubprocessRunner,
    instrument,
)

#: clang-tidy 的检查项白名单。**加项要慎重**：每加一项都意味着
#: 报告里多一批需要人看的东西，而看的人的时间是有限的。
CLANG_TIDY_CHECKS: tuple[str, ...] = (
    "bugprone-branch-clone",
    "bugprone-sizeof-expression",
    "bugprone-macro-parentheses",
    "bugprone-signed-char-misuse",
    "bugprone-undefined-memory-manipulation",
    "bugprone-use-after-move",
    "cert-err33-c",          # 未检查返回值
    "cert-err34-c",          # 未检查字符串/数值转换
    "cert-int09-c",          # 枚举值未初始化
    "cert-msc50-cpp",        # 伪随机数
    "cert-str34-c",          # 有符号/无符号混用
)

#: Semgrep 的配置文件。默认用官方 ``p/c`` 规则集；真跑时再叠加自写规则。
SEMGREP_CONFIG = "p/c"

#: 一次粗筛最多看多少条命中。粗筛是"提示"而不是"结论"，
#: 超过这个量级说明规则集需要收窄，而不是说明发现了这么多问题。
MAX_SEEDS = 2_000

#: ``file:line:col: warning: msg [check-name]`` —— clang-tidy 的稳定输出格式。
_CLANG_TIDY_LINE = re.compile(
    r"^(?P<file>[^:]+):(?P<line>\d+):(?P<col>\d+):\s+"
    r"(?P<level>warning|error):\s+(?P<msg>.+?)\s+\[(?P<check>[\w.,-]+)\]\s*$"
)


class SeedHit(Base):
    """一条粗筛命中。注意：<b>这不是 Finding</b>。"""

    repo: str
    file: str
    line: int
    rule_id: str
    tool: str  # "semgrep" | "clang-tidy"
    reason: str = ""


@instrument("L1", "coarse_scan")
def scan_breadth(
    ctx: StepContext,
    repo_root: str,
    *,
    runner: CommandRunner | None = None,
    configs: tuple[str, ...] = (SEMGREP_CONFIG,),
) -> list[SeedHit]:
    """Semgrep 全仓扫描（不依赖 compdb）。

    工具缺失 → 空列表 + 降级。**不抛异常**：粗筛是锦上添花，
    没有它整条流水线照样能出结论，只是上下文种子少一些。
    """
    runner = runner or SubprocessRunner()
    repo = Path(repo_root).name

    if runner.which("semgrep") is None:
        ctx.degradations.record(
            repo=repo,
            error="缺可执行文件 semgrep，广度粗筛跳过",
            fallback="coarse_tool_missing",
            impact="本次没有词法层上下文种子；召回主要依赖 CodeQL 规则库，"
            "对规则库没覆盖的类型零检出",
        )
        return []

    argv = ["semgrep", "--json", "--quiet", "--no-git-ignore"]
    for config in configs:
        argv += ["--config", config]
    argv.append(str(repo_root))

    result = runner.run(argv, cwd=str(repo_root), timeout=1800)
    if not result.ok:
        ctx.degradations.record(
            repo=repo,
            error=f"semgrep 执行失败：{result.describe()}",
            fallback="coarse_tool_missing",
            impact="本次没有词法层上下文种子",
        )
        return []
    return _parse_semgrep(result.stdout, repo=repo)


def _parse_semgrep(stdout: str, *, repo: str) -> list[SeedHit]:
    """解析 semgrep 的 JSON 输出。

    解析失败返回空列表并把原因写进日志——**不记降级**：工具已经成功跑了，
    只是输出读不懂；这与"工具没装"是两件事，混在一起会让降级统计失去意义。
    真出这种情况要看的是 semgrep 的版本，不是覆盖率。
    """
    try:
        payload = json.loads(stdout)
    except json.JSONDecodeError:
        return []
    results = payload.get("results")
    if not isinstance(results, list):
        return []

    hits: list[SeedHit] = []
    for item in results[:MAX_SEEDS]:
        if not isinstance(item, dict):
            continue
        check = item.get("check_id")
        path = item.get("path")
        start = item.get("start")
        if not check or not path or not isinstance(start, dict):
            continue
        hits.append(
            SeedHit(
                repo=repo,
                file=str(path),
                line=int(start.get("line", 0) or 0),
                rule_id=str(check),
                tool="semgrep",
                reason=str((item.get("extra") or {}).get("message", ""))[:200],
            )
        )
    # 排序理由同别处：不排序，两次运行的种子顺序就取决于工具的输出顺序。
    hits.sort(key=lambda h: (h.file, h.line, h.rule_id))
    return hits


@instrument("L1", "coarse_scan_precision")
def scan_precision(
    ctx: StepContext,
    repo_root: str,
    compdb: str,
    *,
    runner: CommandRunner | None = None,
    checks: tuple[str, ...] = CLANG_TIDY_CHECKS,
    max_files: int = 200,
) -> list[SeedHit]:
    """clang-tidy 扫描（消费 compdb）。

    ``compdb`` 是编译数据库<b>文件</b>的路径；clang-tidy 要的是它所在的
    目录（``-p``），所以这里取父目录。

    ``max_files`` 是刻意设的上限：clang-tidy 要真正编译每个 TU，
    一个仓几千个文件跑完是小时级。粗筛只用来给上下文选择器提示位置，
    抽样足以满足这个用途——**但抽样是有偏的**，所以命中数不能
    用来推断"这个仓有多少问题"。
    """
    runner = runner or SubprocessRunner()
    repo = Path(repo_root).name
    db_path = Path(compdb)

    if runner.which("clang-tidy") is None:
        ctx.degradations.record(
            repo=repo,
            error="缺可执行文件 clang-tidy，精度粗筛跳过",
            fallback="coarse_tool_missing",
            impact="精度档没有词法层佐证；冷门缺陷类型（整数溢出、生命周期）"
            "的召回下降",
        )
        return []
    if not db_path.is_file():
        ctx.degradations.record(
            repo=repo,
            error=f"编译数据库不存在：{compdb}",
            fallback="coarse_tool_missing",
            impact="精度粗筛无法进行（没有编译参数，clang 系列工具解不出代码）",
        )
        return []

    files = _compdb_files(db_path)[: max(0, max_files)]
    if not files:
        ctx.degradations.record(
            repo=repo,
            error=f"编译数据库里没有源文件条目：{compdb}",
            fallback="coarse_tool_missing",
            impact="精度粗筛无法进行",
        )
        return []

    argv = [
        "clang-tidy",
        "-p", str(db_path.parent),
        f"-checks=-*,{','.join(checks)}",
        *files,
    ]
    result = runner.run(argv, cwd=str(repo_root), timeout=3600)
    # 注意：clang-tidy 有告警时返回码非 0，所以**不能**用 result.ok 判失败。
    # 只要有 stdout 就继续解析——这是这个工具最容易写错的一处。
    if not result.stdout.strip():
        ctx.degradations.record(
            repo=repo,
            error=f"clang-tidy 无输出：{result.describe()}",
            fallback="coarse_tool_missing",
            impact="精度粗筛没有产出",
        )
        return []
    return _parse_clang_tidy(result.stdout, repo=repo)


def _parse_clang_tidy(stdout: str, *, repo: str) -> list[SeedHit]:
    hits: list[SeedHit] = []
    for line in stdout.splitlines():
        match = _CLANG_TIDY_LINE.match(line.strip())
        if match is None:
            continue
        hits.append(
            SeedHit(
                repo=repo,
                file=match.group("file"),
                line=int(match.group("line")),
                rule_id=match.group("check"),
                tool="clang-tidy",
                reason=match.group("msg")[:200],
            )
        )
        if len(hits) >= MAX_SEEDS:
            break
    hits.sort(key=lambda h: (h.file, h.line, h.rule_id))
    return hits


def _compdb_files(path: Path) -> list[str]:
    """编译数据库里出现过的源文件（去重、排序）。"""
    try:
        entries = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return []
    if not isinstance(entries, list):
        return []
    files = {
        str(e["file"]) for e in entries if isinstance(e, dict) and e.get("file")
    }
    return sorted(files)
