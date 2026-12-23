"""Run the production L2 query set on verified fix^/fix CVE snapshots.

Advisory CWE selects the query family for this directed benchmark. Results are
candidates, not proof. Missing snapshots, extraction failures and unsupported
CWEs remain explicit statuses and never count as clean scans.
"""

from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path

from ohos_audit.core import Config, RunContext, SnapshotRecord, StepContext, Workspace
from ohos_audit.l2_dataflow.filter import apply_filter
from ohos_audit.l2_dataflow.history import SnapshotQueryEvidence, evaluate_history
from ohos_audit.l2_dataflow.querypack import default_catalog
from ohos_audit.l2_dataflow.runner import analyze
from ohos_audit.l5_ground.pr_resolver import load_targets


def run_cmd(cmd: list[str], *, timeout: int = 900) -> str:
    cp = subprocess.run(cmd, text=True, capture_output=True, timeout=timeout)
    if cp.returncode:
        raise RuntimeError(
            f"{' '.join(cmd[:3])}: exit {cp.returncode}: {cp.stderr[-1200:]}"
        )
    return cp.stdout.strip()


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--targets", type=Path, required=True)
    p.add_argument("--snapshots", type=Path, required=True)
    p.add_argument("--data-root", type=Path, required=True)
    p.add_argument("--max-cves", type=int, default=0)
    p.add_argument("--cves", nargs="*", default=[])
    args = p.parse_args()
    root = args.data_root.resolve()
    root.mkdir(parents=True, exist_ok=True)
    raw = json.loads(args.snapshots.read_text())
    records = [SnapshotRecord.model_validate(x) for x in raw["data"]["records"]]
    by_key = {(r.cve_id, r.repo): r for r in records}
    catalog = apply_filter(default_catalog("cpp"))
    targets = load_targets(args.targets)
    out: dict[str, dict] = {}
    examined = 0
    for target in targets:
        if args.cves and target.cve_id not in args.cves:
            continue
        key = (target.cve_id, target.repo)
        rec = by_key.get(key)
        row = {"repo": target.repo, "cwe": target.cwe, "status": "not_evaluated"}
        out[target.cve_id + "|" + target.repo] = row
        if rec is None or not rec.snapshot_path or not rec.fixed_snapshot_path:
            row.update(
                status="snapshot_unavailable", detail=rec.detail if rec else "no record"
            )
            continue
        queries = [q for q in catalog if q.cwe == target.cwe]
        if not queries:
            row.update(status="unsupported_cwe", detail="C++ 查询目录没有对应 CWE")
            continue
        if args.max_cves and examined >= args.max_cves:
            row.update(status="not_evaluated_due_to_limit")
            continue
        examined += 1
        row.update(queries=[q.query_id for q in queries], status="running")
        (root / "results.json").write_text(
            json.dumps(out, ensure_ascii=False, indent=2)
        )
        try:
            pair = []
            findings_pair = []
            for label, path, commit in [
                ("vuln", rec.snapshot_path, rec.vulnerable_commit),
                ("fixed", rec.fixed_snapshot_path, rec.fix_commit),
            ]:
                source = Path(path)
                actual = run_cmd(["git", "-C", str(source), "rev-parse", "HEAD"])
                if actual != commit:
                    raise ValueError(f"{label} commit mismatch: {actual} != {commit}")
                if run_cmd(
                    [
                        "git",
                        "-C",
                        str(source),
                        "status",
                        "--porcelain",
                        "--untracked-files=no",
                    ]
                ):
                    raise ValueError(f"{label} tracked source dirty")
                data = root / target.repo / target.cve_id / label
                data.mkdir(parents=True, exist_ok=True)
                db = data / "db"
                if not (db / "codeql-database.yml").exists():
                    run_cmd(
                        [
                            "codeql",
                            "database",
                            "create",
                            str(db),
                            "--language=cpp",
                            "--build-mode=none",
                            f"--source-root={source}",
                            "--threads=2",
                        ],
                        timeout=1200,
                    )
                cfg = Config()
                cfg.l2.max_paths_per_alert = 16
                ctx = StepContext.create(
                    cfg,
                    RunContext(repos=[target.repo]),
                    Workspace.create(data, run_id="l2-history"),
                )
                findings = analyze(
                    ctx,
                    str(db),
                    queries,
                    repo=target.repo,
                    tier="breadth",
                    source_root=source,
                )
                (data / "findings.json").write_text(
                    json.dumps([f.model_dump() for f in findings], ensure_ascii=False)
                )
                findings_pair.append(findings)
                pair.append(
                    {
                        "commit": commit,
                        "findings": len(findings),
                        "with_path": sum(bool(f.path) for f in findings),
                        "queries": sorted({f.query_id for f in findings}),
                        "extraction": "source_only",
                        "degradations": [d.fallback for d in ctx.degradations.items],
                    }
                )
            evidence = SnapshotQueryEvidence(
                vulnerable_commit=rec.vulnerable_commit,
                findings=findings_pair[0],
                fixed_commit=rec.fix_commit,
                fixed_findings=findings_pair[1],
            )
            comparison = evaluate_history(
                [target], [rec], query_findings={target.cve_id: evidence}
            )["rows"][0]
            row.update(
                status="evaluated",
                vulnerable=pair[0],
                fixed=pair[1],
                query_status=comparison["query_status"],
                query_candidates_at_fix=comparison["query_candidates_at_fix"],
                query_disappeared_in_fix=comparison["query_disappeared_in_fix"],
                query_ids=comparison.get("query_ids", []),
            )
        except Exception as exc:
            row.update(status="failed", detail=f"{type(exc).__name__}: {exc}")
        (root / "results.json").write_text(
            json.dumps(out, ensure_ascii=False, indent=2)
        )
        print(
            target.cve_id,
            target.repo,
            row["status"],
            row.get("vulnerable", {}).get("findings"),
            row.get("fixed", {}).get("findings"),
            flush=True,
        )

    (root / "results.json").write_text(json.dumps(out, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
