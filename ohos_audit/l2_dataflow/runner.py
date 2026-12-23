"""跑 query 并解析结果为 Finding。"""

from __future__ import annotations

import subprocess
from pathlib import Path

from ohos_audit.core import (
    Finding,
    Loc,
    QueryError,
    StepContext,
    instrument,
)

from . import funcname, sarif as sarif_mod
from .schema import QuerySpec, Tier


@instrument("L2", "codeql_analyze")
def analyze(
    ctx: StepContext,
    db_path: str,
    queries: list[QuerySpec],
    *,
    repo: str,
    tier: Tier,
    language: str = "cpp",
    source_root: str | Path | None = None,
) -> list[Finding]:
    """跑一组 query，产出 findings。

    用 ``database analyze --format=sarif-latest`` 而不是 ``query run``：
    后者只跑单条查询且不产出 SARIF，需要再走一步 interpret-results。

    ``language`` 只做<b>一致性校验</b>，不加进命令行：CodeQL 的语言由数据库
    自身携带，多传 ``--language`` 有的子命令认、有的不认。校验拦的是更危险的
    错误——拿 C++ 规则去跑 JS 库（或反过来），CodeQL 不会报错，只会零命中，
    而零命中与"代码干净"在产物上完全一样。
    """
    if not queries:
        return []
    mismatched = sorted({q.query_id for q in queries if q.language != language})
    if mismatched:
        raise QueryError(
            f"query 语言与数据库语言（{language}）不一致：{mismatched}"
        )

    out = Path(ctx.workspace.artifacts) / f"l2_{repo}_{tier}.sarif"
    cmd = [
        "codeql", "database", "analyze", db_path,
        *[q.path for q in queries],
        "--format=sarif-latest",
        f"--output={out}",
        "--threads=2",
        *([f"--ram={ctx.cfg.l1.codeql_ram_mb}"] if ctx.cfg.l1.codeql_ram_mb > 0 else []),
        f"--max-paths={ctx.cfg.l2.max_paths_per_alert}",
        # 必须显式要求重跑。CodeQL 默认对"已在数据库缓存里"的查询直接复用上次结果，
        # 改了 .ql 重新跑仍会拿到旧结论（输出里只写一句 No need to rerun）。
        # 表现是"改了规则但数字不动"，极易误判成规则无效 ——
        # 这与本项目的核心纪律（缓存 key 必须含工具与查询版本）是同一件事。
        "--rerun",
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    except FileNotFoundError as e:
        raise QueryError("找不到 codeql 可执行文件") from e

    if proc.returncode != 0:
        raise QueryError(f"codeql analyze 失败：{(proc.stderr or '')[-1500:]}")

    exported = sarif_mod.load(out)
    capped = sum(len(result.get("codeFlows") or []) >= ctx.cfg.l2.max_paths_per_alert
                 for _, result in sarif_mod.iter_results(exported))
    if capped:
        ctx.degradations.record(
            repo=repo, fallback="path_export_limit_possible",
            error=f"{capped} 个告警的导出路径达到每条上限 {ctx.cfg.l2.max_paths_per_alert}",
            impact="CodeQL 可能省略了其他输入路径；保留路径不是全部可达路径，不能据此断言历史入口未命中",
        )

    return parse_sarif(
        out,
        repo=repo,
        tier=tier,
        by_id={q.query_id: q for q in queries},
        source_root=source_root,
    )


def parse_sarif(
    path: str | Path,
    *,
    repo: str,
    tier: Tier,
    by_id: dict[str, QuerySpec],
    source_root: str | Path | None = None,
) -> list[Finding]:
    """把 SARIF 展开成 Finding。

    CWE 优先取 query 自带的 ``@cwe`` tag，取不到才回落到 query 元数据 ——
    tag 是分析器自己声明的，比我们侧写的元数据更可靠。

    ``source_root`` 用来把每个位置的函数名查出来（SARIF 不带函数名，
    见 ``funcname`` 模块）。不给时函数名一律为空 —— 下游 ``l4_poc`` 的
    输入闸门会据此具名降级，而不是拿一个假名字去插探针。
    """
    sarif = sarif_mod.load(path)
    findings: list[Finding] = []
    resolver = funcname.FunctionResolver(source_root)

    for run, result in sarif_mod.iter_results(sarif):
        rules = sarif_mod.rule_table(run)
        query_id = result.get("ruleId", "")
        spec = by_id.get(query_id)
        if spec is not None and spec.role == "seed_only":
            continue

        sink = sarif_mod.primary_loc(run, result, resolver=resolver)
        if sink is None:
            continue  # 没有物理位置的结果无法验证，也进不了报告

        kind = _query_kind(rules.get(query_id, {}))
        cwe = sarif_mod.rule_cwe(rules.get(query_id, {})) or (spec.cwe if spec else "")
        paths = list(sarif_mod.iter_paths(run, result, resolver=resolver)) or [[]]
        for path_locs in paths:
            source = path_locs[0] if path_locs else sink
            ident = (sarif_mod.path_finding_id(repo, source, sink, query_id)
                     if kind == "path-problem" and path_locs
                     else sarif_mod.finding_id(repo, sink.file, sink.line, query_id))
            findings.append(Finding(
                finding_id=ident, repo=repo, query_id=query_id, query_kind=kind, cwe=cwe,
                source=source, sink=sink, path=path_locs,
                severity=sarif_mod.resolve_level(run, result, rules), tier=tier,
                path_complete=_path_complete(tier, path_locs, spec),
            ))
    return _dedup(findings)


def _dedup(findings: list[Finding]) -> list[Finding]:
    """按 finding_id 去重，保留路径最完整的一条。

    路径查询按 source/sink 配对定键，同一配对的路径重复时只保留最长的一条。
    finding_id 已含 query_id，所以同 id 必为重复；
    留路径长的那条——L3 取上下文时按路径走，短的会缺中间函数。
    """
    best: dict[str, Finding] = {}
    for f in findings:
        cur = best.get(f.finding_id)
        if cur is None or len(f.path) > len(cur.path):
            best[f.finding_id] = f
    return list(best.values())


def _path_complete(tier: Tier, path_locs: list[Loc], spec: QuerySpec | None) -> bool:
    """路径是否可信。

    广度档不追踪跨过程流：需要跨过程的 query 在广度档下
    即使给出了路径，也是断的 —— 据它写 PoC 一定失败。
    """
    if tier != "precision" and (spec is None or spec.needs_interprocedural):
        return False
    return len(path_locs) >= 2


def _query_kind(rule: dict) -> str:
    kind = (rule.get("properties") or {}).get("kind", "unknown")
    return kind if kind in {"problem", "path-problem"} else "unknown"
