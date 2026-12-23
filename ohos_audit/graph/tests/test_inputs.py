from __future__ import annotations

import json

import pytest

from ohos_audit.graph.inputs import load_pipeline_inputs


def _write(path, value) -> None:
    path.write_text(json.dumps(value), encoding="utf-8")


def test_loads_raw_and_typed_l5_inputs(tmp_path) -> None:
    fix = "a" * 40
    vulnerable = "b" * 40
    targets = tmp_path / "targets.json"
    reports = tmp_path / "reports.json"
    snapshots = tmp_path / "snapshots.json"
    impact = tmp_path / "impact.json"
    stats = tmp_path / "stats.json"
    scan_plan = tmp_path / "scan-plan.json"
    _write(
        targets,
        [{"cve_id": "CVE-2026-1234", "repo": "r", "fix_commit": fix}],
    )
    _write(
        reports,
        {
            "_model": "CommitMatchReport",
            "data": {
                "source_repo": "/repos/r",
                "matches": [
                    {
                        "finding_id": "F-1",
                        "repo": "r",
                        "status": "matched",
                        "candidates": [
                            {
                                "repo": "r",
                                "commit": fix,
                                "is_security_fix": True,
                            }
                        ],
                    }
                ],
            },
        },
    )
    _write(
        snapshots,
        {
            "data": {
                "records": [
                    {
                        "cve_id": "CVE-2026-1234",
                        "repo": "r",
                        "source_repo": "/repos/r",
                        "fix_commit": fix,
                        "vulnerable_commit": vulnerable,
                        "snapshot_path": "/snap/vulnerable",
                        "fixed_snapshot_path": "/snap/fixed",
                        "status": "created",
                    }
                ]
            }
        },
    )
    _write(
        impact,
        {
            "data": {
                "repo": "r",
                "introduced_commit": vulnerable,
                "fix_commit": fix,
                "rows": [{"branch": "master", "affected": True}],
            }
        },
    )
    _write(stats, {"Q-1": {"tp": 9, "fp": 1, "min_samples": 10}})
    _write(
        scan_plan,
        {
            "targets": [
                {
                    "cve_id": "CVE-2026-1234",
                    "repo": "r",
                    "vulnerable_commit": vulnerable,
                    "fix_commit": fix,
                    "snapshot_path": "/snap/vulnerable",
                    "status": "ready",
                }
            ]
        },
    )

    loaded = load_pipeline_inputs(
        security_targets=targets,
        commit_reports=[reports],
        snapshots=snapshots,
        impact_matrices=[f"CVE-2026-1234={impact}"],
        query_stats=stats,
        targeted_scan_plan=scan_plan,
    )

    payload = loaded.payload()
    assert payload["security_targets"][0].cve_id == "CVE-2026-1234"
    assert payload["commit_reports"][0].matches[0].finding_id == "F-1"
    assert payload["snapshots"][0].vulnerable_commit == vulnerable
    assert payload["impact_by_cve"]["CVE-2026-1234"][0].affected
    assert payload["query_stats"]["Q-1"].compute().measured_precision == 0.9
    assert payload["targeted_scan_plan"].targets[0].vulnerable_commit == vulnerable


def test_impact_matrix_requires_explicit_cve_key(tmp_path) -> None:
    with pytest.raises(ValueError, match="CVE-ID=PATH"):
        load_pipeline_inputs(impact_matrices=[str(tmp_path / "impact.json")])
