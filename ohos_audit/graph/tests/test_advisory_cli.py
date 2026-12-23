from __future__ import annotations

import json

from ohos_audit.graph.cli import build_parser, main


def test_accept_l5_cli_contract_is_explicit():
    args = build_parser().parse_args(
        ["accept-l5", "--security-root", "security", "--git", "custom-git"]
    )
    assert args.command == "accept-l5"
    assert str(args.security_root) == "security"
    assert args.git == "custom-git"


def test_ingest_cli_exports_artifacts_and_manifest(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("OHOS_AUDIT__L5__NVD_DB", "")
    root = tmp_path / "advisories"
    root.mkdir()
    (root / "sample.md").write_text(
        "| CVE | affected projects | affected versions | fix link |\n"
        "| --- | --- | --- | --- |\n"
        "| CVE-2023-0035 | communication_dsoftbus | v3.0 | https://gitee.com/openharmony/communication_dsoftbus/pulls/2140 |\n",
        encoding="utf-8",
    )
    data = tmp_path / "data"
    args = [
        "ingest-advisories",
        "--root",
        str(root),
        "--data-root",
        str(data),
        "--run-id",
        "cli-test",
    ]
    assert main(args) == 0
    run_dir = data / "runs" / "cli-test"
    step = json.loads((run_dir / "advisory_step.json").read_text(encoding="utf-8"))
    targets = json.loads(
        (run_dir / "artifacts" / step["artifacts"]["security_targets"]).read_text(
            encoding="utf-8"
        )
    )
    assert targets[0]["cve_id"] == "CVE-2023-0035"
    assert "targets: 1; warnings: 1" in capsys.readouterr().out
    # 这一条来自 NVD 接线：官方公告一个字都不含 CWE，所以没配 l5.nvd_db 就等于
    # 没有"CWE 分类准确性"这一项。断言**哪一条**降级而不只是条数，否则将来
    # 换成别的降级、把 NVD 缺口重新盖住，这条测试照样绿。
    assert [d["fallback"] for d in step["degradations"]] == ["nvd_not_configured"]
    manifest = json.loads((run_dir / "run_manifest.json").read_text(encoding="utf-8"))
    assert manifest["status"] == "finished"
    assert manifest["config_hash"]
    assert manifest["degradations_total"] == 1


def test_ingest_cli_reports_missing_input(tmp_path, capsys):
    assert (
        main(
            [
                "ingest-advisories",
                "--root",
                str(tmp_path / "absent"),
                "--data-root",
                str(tmp_path / "data"),
            ]
        )
        == 1
    )
    assert "公告导入失败" in capsys.readouterr().err


def test_ingest_cli_empty_corpus_is_not_success(tmp_path, monkeypatch):
    monkeypatch.setenv("OHOS_AUDIT__L5__NVD_DB", "")
    root = tmp_path / "advisories"
    root.mkdir()
    (root / "README.md").write_text("# No advisories", encoding="utf-8")
    assert (
        main(
            [
                "ingest-advisories",
                "--root",
                str(root),
                "--data-root",
                str(tmp_path / "data"),
                "--run-id",
                "empty",
            ]
        )
        == 1
    )
    manifest = json.loads(
        (tmp_path / "data/runs/empty/run_manifest.json").read_text(encoding="utf-8")
    )
    assert manifest["status"] == "failed"
    # ① 公告目录里没有可用行；② 没配 l5.nvd_db。两条都要在，缺任何一条都说明
    # "零命中"与"没查"又混在一起了。
    step = json.loads(
        (tmp_path / "data/runs/empty/advisory_step.json").read_text(encoding="utf-8")
    )
    assert sorted(d["fallback"] for d in step["degradations"]) == [
        "advisory_incomplete",
        "nvd_not_configured",
    ]
    assert manifest["degradations_total"] == 2
