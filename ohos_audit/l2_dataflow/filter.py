"""Query 黑白名单 —— 去误报的第一道确定性闸门。

名单里的实测数字来自文献，只作起点；OpenHarmony 上的真实精度
必须由 L7 基准集自己测（见 ``ohos_audit.l7_report.search``）。
"""

from __future__ import annotations

from collections import defaultdict, deque

from ohos_audit.core import Channel, Finding, SuppressionTable, dispatch_channel

from .querypack import DEMOTE_TO_SEED, DISABLE
from .schema import QuerySpec


def apply_filter(
    queries: list[QuerySpec], table: SuppressionTable | None = None
) -> list[QuerySpec]:
    """按抑制表过滤 query 集。

    ``table`` 为 None 时用内置黑名单；L7 产出实测表后应传进来 ——
    实测值优先于文献值。
    """
    disable = set(table.disable) if table and table.disable else set(DISABLE)
    demote = set(table.demote_to_seed) if table and table.demote_to_seed else set(DEMOTE_TO_SEED)

    out: list[QuerySpec] = []
    for q in queries:
        if not q.enabled or q.query_id in disable:
            continue
        if q.query_id in demote:
            q = q.model_copy(update={"role": "seed_only"})
        out.append(q)
    return out


def enforce_finding_budget(
    findings: list[Finding], cap: int | None, *, prior_findings: list[Finding] | None = None
) -> list[Finding]:
    """Keep broad coverage and rotate scarce slots across vulnerability classes.

    A flood from one rule must not consume the entire downstream L3/L4 budget.
    Within each class, prefer an anchor that L4 can target; severity breaks ties.
    """
    prior_findings = prior_findings or []
    if prior_findings:
        prior_ids = {finding.finding_id for finding in prior_findings}
        findings = [finding for finding in findings if finding.finding_id not in prior_ids]
    if cap is None or len(findings) <= cap:
        return findings
    if cap <= 0:
        return []

    # Repeated waves must explore a different sink file before another hit in
    # a previously sampled file. This keeps the existing first-wave ordering.
    seen_files = {(f.repo, f.query_id, f.sink.file) for f in prior_findings}
    seen_funcs = {(f.repo, f.query_id, f.sink.file, f.sink.func)
                  for f in prior_findings}
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

    def rank(index: int) -> tuple[int, int, int, int, int, str, str, int]:
        finding = findings[index]
        fuzzable = dispatch_channel(finding.cwe) is Channel.A_FUZZING
        return (
            int((finding.repo, finding.query_id, finding.sink.file) in seen_files),
            int((finding.repo, finding.query_id, finding.sink.file,
                 finding.sink.func) in seen_funcs),
            0 if not fuzzable or finding.sink.func else 1,
            0 if finding.path_complete else 1,
            order.get(finding.severity.value, 9),
            finding.repo, finding.query_id, index,
        )

    kept: list[Finding] = []
    chosen: set[int] = set()

    def add(index: int) -> None:
        chosen.add(index)
        kept.append(findings[index])

    by_cwe: dict[str, list[int]] = defaultdict(list)
    by_repo: dict[str, list[int]] = defaultdict(list)
    for index, finding in enumerate(findings):
        by_cwe[finding.cwe or "unknown"].append(index)
        by_repo[finding.repo].append(index)

    # First give each supported class a representative.
    cwe_representatives = [min(indices, key=rank) for indices in by_cwe.values()]
    for index in sorted(cwe_representatives, key=rank):
        add(index)
        if len(kept) == cap:
            return kept

    # Then give every repository one slot where the cap allows it.
    represented_repos = {finding.repo for finding in kept}
    repo_representatives = [
        min(indices, key=rank)
        for repo, indices in by_repo.items()
        if repo not in represented_repos
    ]
    for index in sorted(repo_representatives, key=rank):
        add(index)
        if len(kept) == cap:
            return kept

    # Every repo/query pair gets a representative when the cap permits. A
    # CWE/repo-only pass previously dropped the mksh helper-call query even
    # though 131 distinct pairs fitted into 150 slots.
    represented_pairs = {(f.repo, f.query_id) for f in kept}
    pair_indices: dict[tuple[str, str], list[int]] = defaultdict(list)
    for index, finding in enumerate(findings):
        pair = (finding.repo, finding.query_id)
        if pair not in represented_pairs:
            pair_indices[pair].append(index)
    missing_by_cwe: dict[str, list[int]] = defaultdict(list)
    for indices in pair_indices.values():
        representative = min(indices, key=rank)
        missing_by_cwe[findings[representative].cwe or "unknown"].append(
            representative
        )
    for cwe in missing_by_cwe:
        missing_by_cwe[cwe].sort(key=rank)
    pending = deque(sorted(missing_by_cwe))
    while pending and len(kept) < cap:
        cwe = pending.popleft()
        add(missing_by_cwe[cwe].pop(0))
        if missing_by_cwe[cwe]:
            pending.append(cwe)
    if len(kept) == cap:
        return kept

    # Remaining slots rotate by CWE, then by (repo, query). Severity alone
    # previously spent 132/150 slots on CWE-862 and left memory PoCs starved.
    groups: dict[str, dict[tuple[str, str], deque[int]]] = defaultdict(dict)
    for cwe, indices in by_cwe.items():
        grouped: dict[tuple[str, str], list[int]] = defaultdict(list)
        for index in indices:
            if index not in chosen:
                finding = findings[index]
                grouped[(finding.repo, finding.query_id)].append(index)
        groups[cwe] = {
            key: deque(sorted(items, key=rank)) for key, items in grouped.items()
        }
    active_cwes = deque(sorted(cwe for cwe, group in groups.items() if group))
    active_groups = {cwe: deque(sorted(group)) for cwe, group in groups.items()}
    while active_cwes and len(kept) < cap:
        cwe = active_cwes.popleft()
        key = active_groups[cwe].popleft()
        add(groups[cwe][key].popleft())
        if groups[cwe][key]:
            active_groups[cwe].append(key)
        if active_groups[cwe]:
            active_cwes.append(cwe)
    return kept


def select_finding_waves(
    findings: list[Finding], cap: int, max_waves: int
) -> list[list[Finding]]:
    """Select bounded, nonoverlapping waves with new sink files prioritized.

    A downstream run can stop after any wave based on cost or memory pressure.
    Prior-wave findings remain available for audit, rather than being silently
    replaced by a larger one-shot cap.
    """
    waves: list[list[Finding]] = []
    earlier: list[Finding] = []
    for _ in range(max(0, max_waves)):
        wave = enforce_finding_budget(findings, cap, prior_findings=earlier)
        if not wave:
            break
        waves.append(wave)
        earlier.extend(wave)
    return waves


#: §L2 判据：「召回 ≥ 90%」的目标值，与文档保持一致。
RECALL_TARGET: float = 0.9


def compute_recall(found: int, total_known: int) -> float | None:
    """§L2 判据「召回 ≥ 90%」的度量函数。

    召回 = 检出的真漏洞 / 基准集里的全部真漏洞。

    第一性：没有基准（``total_known == 0``）时返回 ``None`` 而不是 0 ——
    0 会被当成「召回为 0」，是坏的度量（它混淆了"一条没测"和"测得极差"）。
    调用方应据此记降级而不是断言阈值。
    """
    if total_known <= 0:
        return None
    return found / total_known
