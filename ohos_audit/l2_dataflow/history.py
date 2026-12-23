"""Historical CVE coverage inventory with independent query and heuristic evidence.

Diffs define evaluation locations only. They never enter the source scanner or create findings.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
from collections import Counter
from functools import lru_cache
from pathlib import Path

from pydantic import Field

from ohos_audit.core import Base, Finding, SecurityTarget, SnapshotRecord, mask_noncode

from .filter import apply_filter
from .leads import _functions, scan_sources
from .querypack import default_catalog


class SnapshotQueryEvidence(Base):
    vulnerable_commit: str
    findings: list[Finding] = Field(default_factory=list)
    fixed_commit: str | None = None
    fixed_findings: list[Finding] | None = None


_HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def _changed_regions(
    diff: str, *, fixed: bool = False
) -> dict[str, list[tuple[int, int]]]:
    regions = {}
    name = ""
    for line in diff.splitlines():
        prefix = "+++ b/" if fixed else "--- a/"
        if line.startswith("diff --git "):
            name = ""
        if line.startswith(prefix):
            name = line[len(prefix) :]
            if Path(name).is_absolute() or ".." in Path(name).parts:
                name = ""
        match = _HUNK.match(line)
        if match and name:
            start = int(match.group(3 if fixed else 1))
            length = int(match.group(4 if fixed else 2) or 1)
            regions.setdefault(name, []).append((start, start + max(length, 1) - 1))
    return regions


def _same_changed_function(
    root: Path, file: str, line: int, regions: dict[str, list[tuple[int, int]]]
) -> bool:
    windows = regions.get(file, [])
    if any(first <= line <= last for first, last in windows):
        return True
    for first, last in _function_lines(root, file):
        if first <= line <= last and any(a <= last and b >= first for a, b in windows):
            return True
    return False


def _finding_at_fix(
    root: Path, finding: Finding, regions: dict[str, list[tuple[int, int]]]
) -> bool:
    # Endpoints can belong to the repaired function. A passing intermediate node
    # must touch the actual hunk: merely traversing this function is insufficient.
    return any(
        _same_changed_function(root, loc.file, loc.line, regions)
        for loc in [finding.source, finding.sink]
    ) or any(
        first <= loc.line <= last
        for loc in finding.path
        for first, last in regions.get(loc.file, [])
    )


def _candidate_identity(finding: Finding) -> tuple:
    source_token = finding.source.code.strip()
    if not re.fullmatch(r"[A-Za-z_]\w*", source_token):
        source_token = ""
    return (
        finding.query_id,
        finding.source.file,
        finding.source.func,
        source_token,
        finding.sink.file,
        finding.sink.func,
    )


@lru_cache(maxsize=256)
def _function_lines(root: Path, file: str) -> tuple[tuple[int, int], ...]:
    try:
        text = (root / file).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ()
    masked = mask_noncode(text)
    return tuple(
        (masked.count("\n", 0, start) + 1, masked.count("\n", 0, end) + 1)
        for _, _, start, end in _functions(masked)
    )


def evaluate_history(
    targets: list[SecurityTarget],
    snapshots: list[SnapshotRecord],
    *,
    query_findings: dict[str, SnapshotQueryEvidence] | None = None,
) -> dict:
    """Coverage is reported per mechanism; heuristic coverage is never called recall."""
    _function_lines.cache_clear()
    records = {(s.cve_id, s.repo): s for s in snapshots}
    queries = apply_filter(default_catalog())
    cwes = {q.cwe for q in queries}
    rows = []
    for target in targets:
        row = {
            "cve_id": target.cve_id,
            "repo": target.repo,
            "advisory_cwe": target.cwe,
            "declared_query_for_cwe": target.cwe in cwes,
            "query_status": "not_evaluated",
            "query_candidates_at_fix": 0,
            "query_disappeared_in_fix": False,
            "heuristic_at_fix": [],
            "heuristic_removed_in_fix": [],
            "snapshot_status": "unavailable",
            "detail": "",
        }
        record = records.get((target.cve_id, target.repo))
        if record is None or not record.snapshot_path or not record.fixed_snapshot_path:
            row["detail"] = record.detail if record else "没有快照记录"
            rows.append(row)
            continue
        vuln, fixed = Path(record.snapshot_path), Path(record.fixed_snapshot_path)
        if not vuln.is_dir() or not fixed.is_dir():
            row["detail"] = "快照源码缺失"
            rows.append(row)
            continue
        try:
            for root, commit in [
                (vuln, record.vulnerable_commit),
                (fixed, record.fix_commit),
            ]:
                head = subprocess.run(
                    ["git", "-C", str(root), "rev-parse", "HEAD"],
                    capture_output=True,
                    text=True,
                    timeout=20,
                    check=True,
                ).stdout.strip()
                if not commit or head != commit:
                    raise ValueError("快照当前提交与记录不一致")
                dirty = subprocess.run(
                    [
                        "git",
                        "-C",
                        str(root),
                        "status",
                        "--porcelain",
                        "--untracked-files=no",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=20,
                    check=True,
                ).stdout
                if dirty.strip():
                    raise ValueError(
                        "快照有未提交的源码改动，不能作为提交对应的评测样本"
                    )
            diff = subprocess.run(
                [
                    "git",
                    "-C",
                    str(vuln),
                    "diff",
                    "--unified=0",
                    record.vulnerable_commit,
                    record.fix_commit,
                    "--",
                ],
                capture_output=True,
                text=True,
                timeout=30,
                check=True,
            ).stdout
        except (OSError, subprocess.SubprocessError, ValueError) as exc:
            row["detail"] = str(exc)
            rows.append(row)
            continue
        old, new = _changed_regions(diff), _changed_regions(diff, fixed=True)
        # Evaluation restricts scan to files touched by the reference fix, never to its lines.
        before = scan_sources(
            target.repo, vuln, files=[vuln / f for f in old], limit=100000
        )
        after = scan_sources(
            target.repo, fixed, files=[fixed / f for f in new], limit=100000
        )
        selected = [
            h
            for h in before.items
            if _same_changed_function(vuln, h.location.file, h.location.line, old)
        ]
        later = {
            h.mechanism
            for h in after.items
            if _same_changed_function(fixed, h.location.file, h.location.line, new)
        }
        mechanisms = sorted({h.mechanism for h in selected})
        row.update(
            snapshot_status="available",
            heuristic_at_fix=mechanisms,
            heuristic_removed_in_fix=sorted(set(mechanisms) - later),
            heuristic_candidates=[h.model_dump() for h in selected],
            scan_issues=[*before.issues, *after.issues],
        )
        supplied = (query_findings or {}).get(target.cve_id)
        if (
            supplied is not None
            and supplied.vulnerable_commit != record.vulnerable_commit
        ):
            row["query_status"] = "unverified_input"
            row["detail"] = "查询结果的源码提交与漏洞快照不一致"
        elif supplied is not None:
            matches = [
                f
                for f in supplied.findings
                if f.repo == target.repo
                and f.tier != "diff"
                and _finding_at_fix(vuln, f, old)
            ]
            row.update(
                query_status="candidate_hit" if matches else "not_detected",
                query_candidates_at_fix=len(matches),
                query_ids=sorted({f.query_id for f in matches}),
            )
            if (
                supplied.fixed_commit == record.fix_commit
                and supplied.fixed_findings is not None
            ):
                repaired = [
                    f
                    for f in supplied.fixed_findings
                    if f.repo == target.repo
                    and f.tier != "diff"
                    and _candidate_identity(f)
                    in {_candidate_identity(m) for m in matches}
                    and _finding_at_fix(fixed, f, new)
                ]
                row["query_disappeared_in_fix"] = bool(matches) and not repaired
        rows.append(row)
    return {
        "targets": len(rows),
        "snapshot_available": sum(r["snapshot_status"] == "available" for r in rows),
        "query_evaluated": sum(
            r["query_status"] in {"candidate_hit", "not_detected"} for r in rows
        ),
        "query_candidate_hits": sum(r["query_status"] == "candidate_hit" for r in rows),
        "query_disappeared_in_fix": sum(r["query_disappeared_in_fix"] for r in rows),
        "heuristic_covered": sum(bool(r["heuristic_at_fix"]) for r in rows),
        "heuristic_disappeared": sum(bool(r["heuristic_removed_in_fix"]) for r in rows),
        "cwe_distribution": dict(Counter(t.cwe or "unknown" for t in targets)),
        "notes": [
            "线索覆盖不是漏洞检出率；diff 锚点不计为查询检出",
            "源扫描独立于修复内容，评测仅限修复涉及文件；同函数候选仍需人工确认与成对查询验证",
            "query_findings 必须来自所列漏洞快照；本工具不自行构建 CodeQL 数据库",
        ],
        "rows": rows,
    }


def read_data(path: Path):
    value = json.loads(path.read_text(encoding="utf-8"))
    return value.get("data", value) if isinstance(value, dict) else value


def run_cli(
    target_path: Path,
    snapshot_path: Path,
    output: Path,
    finding_path: Path | None = None,
) -> int:
    targets = read_data(target_path)
    if isinstance(targets, dict):
        targets = targets["targets"]
    snapshots = read_data(snapshot_path)
    findings = read_data(finding_path) if finding_path else {}
    report = evaluate_history(
        [SecurityTarget.model_validate(t) for t in targets],
        [SnapshotRecord.model_validate(s) for s in snapshots["records"]],
        query_findings={
            cve: SnapshotQueryEvidence.model_validate(evidence)
            for cve, evidence in findings.items()
        },
    )
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(
        json.dumps(
            {k: v for k, v in report.items() if k not in {"rows", "cwe_distribution"}},
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--security-targets", required=True, type=Path)
    parser.add_argument("--snapshots", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--query-findings", type=Path)
    args = parser.parse_args()
    raise SystemExit(
        run_cli(args.security_targets, args.snapshots, args.output, args.query_findings)
    )
