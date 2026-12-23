"""SARIF 2.1.0 解析。

本层唯一的 SARIF 读取实现，其它模块不得重复实现路径展开逻辑。

结构（OASIS SARIF 2.1.0）::

    runs[].results[]
      ├─ ruleId / level / message.text / fingerprints
      ├─ locations[] → physicalLocation → artifactLocation.uri + region.startLine
      └─ codeFlows[] → threadFlows[] → locations[]      ← 污点路径在这里
                          └─ { location: {...}, kinds: ["taint", ...], state: {...} }
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

from ohos_audit.core import ArtifactError, Loc, Severity

Sarif = dict[str, Any]
Run = dict[str, Any]
Result = dict[str, Any]

_LEVELS = {
    "error": Severity.HIGH,
    "warning": Severity.MEDIUM,
    "note": Severity.LOW,
    "none": Severity.INFO,
}


def load(path: str | Path) -> Sarif:
    p = Path(path)
    if not p.exists():
        raise ArtifactError(f"SARIF 文件不存在：{p}")
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        raise ArtifactError(f"SARIF 不是合法 JSON：{p}") from e


def iter_results(sarif: Sarif) -> Iterator[tuple[Run, Result]]:
    for run in sarif.get("runs", []):
        yield from ((run, r) for r in run.get("results", []))


# ------------------------------------------------------------------ 位置


def _uri(run: Run, physical: dict[str, Any]) -> str:
    """解析文件路径。

    CodeQL 通常直接给 ``uri``，但规范允许用 ``index`` 引用 ``run.artifacts``，
    两种都要支持——只处理一种会在某些 query 上静默丢位置。
    """
    artifact = physical.get("artifactLocation") or {}
    if "uri" in artifact:
        return str(artifact["uri"]).removeprefix("file://")
    if "index" in artifact:
        artifacts = run.get("artifacts") or []
        idx = artifact["index"]
        if 0 <= idx < len(artifacts):
            return str((artifacts[idx].get("location") or {}).get("uri", ""))
    return ""


def _loc(
    run: Run,
    location: dict[str, Any],
    *,
    code: str = "",
    resolver: Callable[[str, int], str] | None = None,
) -> Loc | None:
    physical = location.get("physicalLocation") or {}
    uri = _uri(run, physical)
    if not uri:
        return None
    region = physical.get("region") or {}
    line = int(region.get("startLine") or 0)
    message = (location.get("message") or {}).get("text", "")
    snippet = (physical.get("contextRegion") or {}).get("snippet", {}).get("text", "")
    return Loc(
        file=uri,
        line=line,
        # 函数名回源码查（见 funcname 模块）。SARIF 自己不带函数名：
        # logicalLocations 在 C++ 输出里不出现，contextRegion 给的是片段。
        # **绝不能拿片段当函数名**——那会让 l4_poc 的瞄准闸门扑空。
        func=resolver(uri, line) if resolver is not None else "",
        code=code
        or (snippet.strip() if isinstance(snippet, str) else "")
        or (message if isinstance(message, str) else ""),
    )


def primary_loc(
    run: Run, result: Result, *, resolver: Callable[[str, int], str] | None = None
) -> Loc | None:
    """结果的主位置（sink 所在处）。"""
    for location in result.get("locations") or []:
        if (loc := _loc(run, location, resolver=resolver)) is not None:
            return loc
    return None


def extract_path(
    run: Run, result: Result, *, resolver: Callable[[str, int], str] | None = None
) -> list[Loc]:
    """兼容入口：第一条路径。生产解析使用 iter_paths 保留独立分支。"""
    return next(iter_paths(run, result, resolver=resolver), [])


def iter_paths(
    run: Run, result: Result, *, resolver: Callable[[str, int], str] | None = None
) -> Iterator[list[Loc]]:
    """每条 threadFlow 单独输出，不拼接并行分支、不丢弃后续输入源。"""
    for flow in result.get("codeFlows") or []:
        for thread in flow.get("threadFlows") or []:
            path = []
            for step in thread.get("locations") or []:
                loc = _loc(run, step.get("location") or {}, resolver=resolver)
                if loc is not None:
                    path.append(loc)
            if path:
                yield path


def taint_steps(
    run: Run, result: Result, *, resolver: Callable[[str, int], str] | None = None
) -> list[Loc]:
    """只取带 ``kinds`` 含 taint 的步骤。

    CodeQL 会在路径上插入非污点步骤（函数进入/返回），
    取首尾两端时用这个比取整个 path 更准。
    """
    flows = result.get("codeFlows") or []
    if not flows:
        return []
    threads = flows[0].get("threadFlows") or []
    if not threads:
        return []
    out: list[Loc] = []
    for step in threads[0].get("locations") or []:
        kinds = step.get("kinds") or []
        if any("taint" in str(k) for k in kinds):
            if (loc := _loc(run, step.get("location") or {}, resolver=resolver)) is not None:
                out.append(loc)
    return out


# ------------------------------------------------------------------ 元数据


def rule_table(run: Run) -> dict[str, dict[str, Any]]:
    """ruleId → 规则定义（含 defaultConfiguration.level 与 @cwe tag）。"""
    driver = (run.get("tool") or {}).get("driver") or {}
    return {r.get("id", ""): r for r in driver.get("rules", [])}


def resolve_level(run: Run, result: Result, rules: dict[str, dict[str, Any]]) -> Severity:
    """严重级：结果自身 > 规则默认 > MEDIUM。

    第一性：level 常常挂在<b>规则</b>上而不是结果上，只看 result['level']
    会把大部分告警判成默认值。
    """
    level = result.get("level")
    if not level:
        rule = rules.get(result.get("ruleId", "")) or {}
        level = (rule.get("defaultConfiguration") or {}).get("level")
    return _LEVELS.get(str(level), Severity.MEDIUM)


def rule_cwe(rule: dict[str, Any]) -> str:
    """从规则的 tags 里取 CWE。

    CodeQL 把 CWE 放在 ``properties.tags`` 里，形如 ``external/cwe/cwe-787``。
    这是"CWE 分类准确性"最可靠的来源——比事后让模型猜准得多。
    """
    for tag in (rule.get("properties") or {}).get("tags", []) or []:
        if "cwe-" in str(tag).lower():
            return normalize_cwe(str(tag))
    return ""


_CWE_RE = re.compile(r"(?:CWE-)?(\d+)", re.IGNORECASE)


def normalize_cwe(raw: str) -> str:
    """把各种写法归一成 ``CWE-<数字>``。

    >>> normalize_cwe("787")
    'CWE-787'
    >>> normalize_cwe("external/cwe/cwe-787")
    'CWE-787'
    """
    match = _CWE_RE.search(raw or "")
    return f"CWE-{int(match.group(1))}" if match else ""


def fingerprint(result: Result) -> str:
    """稳定指纹，用于跨次运行去重。"""
    prints = result.get("partialFingerprints") or result.get("fingerprints") or {}
    if isinstance(prints, dict) and prints:
        blob = "|".join(f"{k}={v}" for k, v in sorted(prints.items()))
        return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]
    return ""


def finding_id(repo: str, file: str, line: int, query_id: str) -> str:
    """L2 的 finding 主键。

    第一性：必须<b>跨次运行稳定</b>——L3 的判定、L4 的 PoC、L6 的补丁
    全按它关联。掺进任何一次性的东西（时间戳、运行号）都会让闭环断掉。
    """
    blob = f"{repo}|{file}|{line}|{query_id}"
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]


def path_finding_id(repo: str, source: Loc, sink: Loc, query_id: str) -> str:
    """同一个 sink 的不同输入源必须分别保留；中间路径变化不改变关联键。"""
    blob = f"{repo}|{sink.file}|{sink.line}|{query_id}|{source.file}|{source.line}"
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]
