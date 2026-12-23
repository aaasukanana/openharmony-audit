"""Compiled CodeQL regression for caller quota and sensitive permission rules."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from ohos_audit.l2_dataflow.querypack import PACK_ROOT

pytestmark = [
    pytest.mark.slow,
    pytest.mark.skipif(shutil.which("codeql") is None or shutil.which("g++") is None,
                       reason="CodeQL and g++ required"),
]


def test_cwe20_281_vulnerable_and_guarded_paths(tmp_path: Path) -> None:
    fixture = Path(__file__).parent / "fixtures" / "cwe20_281.cpp"
    shutil.copy(fixture, tmp_path / fixture.name)
    shutil.copy(PACK_ROOT / "qlpack.yml", tmp_path / "qlpack.yml")
    db = tmp_path / "db"
    build = subprocess.run(
        ["codeql", "database", "create", str(db), "--language=cpp",
         "--command=g++ -c cwe20_281.cpp -o fixture.o", f"--source-root={tmp_path}",
         "--threads=1", "--ram=2048"],
        cwd=tmp_path, capture_output=True, text=True,
    )
    assert build.returncode == 0, build.stderr[-1200:]
    sarif = tmp_path / "findings.sarif"
    analyze = subprocess.run(
        ["codeql", "database", "analyze", str(db),
         str(PACK_ROOT / "OHOS-INPUT-020.ql"), str(PACK_ROOT / "OHOS-AUTH-281.ql"),
         "--format=sarif-latest", f"--output={sarif}", "--threads=1", "--ram=2048"],
        cwd=tmp_path, capture_output=True, text=True,
    )
    assert analyze.returncode == 0, analyze.stderr[-1200:]
    results = {
        (item["ruleId"], item["locations"][0]["physicalLocation"]["region"]["startLine"])
        for run in json.loads(sarif.read_text(encoding="utf-8"))["runs"]
        for item in run.get("results", [])
    }
    lines = fixture.read_text(encoding="utf-8").splitlines()
    expected = {
        ("cpp/ohos/observer-registration-without-quota",
         next(i for i, line in enumerate(lines, 1) if "CWE20_BAD" in line)),
        ("cpp/ohos/requested-permissions-without-caller-check",
         next(i for i, line in enumerate(lines, 1) if "CWE281_BAD" in line)),
    }
    assert results == expected
