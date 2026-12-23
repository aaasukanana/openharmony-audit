from __future__ import annotations

import json

from ohos_audit.graph.cli import main


def _target(commit: str) -> dict:
    return {
        "cve_id": "CVE-2024-12345",
        "repo": "communication_dsoftbus",
        "affected_versions": ["v4.0"],
        "fix_urls": [
            f"https://gitee.com/openharmony/communication_dsoftbus/commit/{commit}"
        ],
    }


def test_resolve_fixes_cli_exports_evidence_and_targets(tmp_path, capsys):
    commit = "a" * 40
    targets = tmp_path / "targets.json"
    targets.write_text(json.dumps([_target(commit)]), encoding="utf-8")
    data = tmp_path / "data"
    assert (
        main(
            [
                "resolve-advisory-fixes",
                "--targets",
                str(targets),
                "--data-root",
                str(data),
                "--run-id",
                "resolve-test",
            ]
        )
        == 0
    )
    run_dir = data / "runs" / "resolve-test"
    step = json.loads(
        (run_dir / "fix_resolution_step.json").read_text(encoding="utf-8")
    )
    resolved = json.loads(
        (
            run_dir / "artifacts" / step["artifacts"]["resolved_security_targets"]
        ).read_text(encoding="utf-8")
    )
    assert resolved[0]["fix_commit"] == commit
    assert "targets: 1; resolved: 1; unresolved: 0" in capsys.readouterr().out
    manifest = json.loads((run_dir / "run_manifest.json").read_text(encoding="utf-8"))
    assert manifest["status"] == "finished"


def test_resolve_fixes_cli_reports_bad_input(tmp_path, capsys):
    targets = tmp_path / "targets.json"
    targets.write_text("[]", encoding="utf-8")
    assert (
        main(
            [
                "resolve-advisory-fixes",
                "--targets",
                str(targets),
                "--data-root",
                str(tmp_path / "data"),
            ]
        )
        == 1
    )
    assert "修复提交解析失败" in capsys.readouterr().err
