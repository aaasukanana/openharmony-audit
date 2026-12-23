"""Download pinned repository versions and test source leads and real CodeQL output.

Run from the installed ohos312 environment. Recipes are explicit build commands in
trusted manifests, like ordinary component build_script configuration. Output is
an inventory of candidates, not CVE recall or proof of vulnerability.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
from collections import Counter
from pathlib import Path

from ohos_audit.core import Config, QueryError, RunContext, StepContext, Workspace
from ohos_audit.l2_dataflow.leads import scan_sources
from ohos_audit.l2_dataflow.querypack import PACK_ROOT, default_catalog
from ohos_audit.l2_dataflow.runner import analyze


def command(args, *, cwd=None, timeout=600):
    return subprocess.run(
        args, cwd=cwd, text=True, capture_output=True, check=True, timeout=timeout
    ).stdout.strip()


def evaluate(
    manifest: Path, root: Path, *, codeql: bool = False, output: Path | None = None
) -> dict:
    root = root.resolve()
    root.mkdir(parents=True, exist_ok=True)
    output = output or root / "report.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256()
    for path in sorted(PACK_ROOT.iterdir()):
        if path.suffix in {".ql", ".qll"}:
            digest.update(path.name.encode() + path.read_bytes())
    report = {
        "query_pack_sha256": digest.hexdigest(),
        "notes": [
            "发布标签不等于漏洞/修复边界；候选数不是漏洞数",
            "编译命令和完整提交固定记录；失败不视为零命中",
        ],
        "versions": [],
    }
    for recipe in json.loads(manifest.read_text()):
        name = recipe["repo"]
        if Path(name).name != name or name in {".", ".."}:
            raise ValueError("repo 必须是目录名")
        repo = root / "repos" / name
        if not repo.exists():
            command(["git", "clone", "--quiet", recipe["url"], str(repo)])
        elif (
            command(["git", "-C", str(repo), "remote", "get-url", "origin"])
            != recipe["url"]
        ):
            raise ValueError("已有仓库来源与清单不一致")
        command(["git", "-C", str(repo), "fetch", "--tags", "origin"])
        for ref in recipe["refs"]:
            row = {
                "repo": name,
                "requested_ref": ref,
                "origin": recipe["url"],
                "status": "failed",
            }
            print(name, ref, flush=True)
            try:
                commit = command(
                    [
                        "git",
                        "-C",
                        str(repo),
                        "rev-parse",
                        "--verify",
                        "--end-of-options",
                        ref + "^{commit}",
                    ]
                )
                row["commit"] = commit
                data = root / "versions" / name / commit
                source = data / "repos" / name
                source.parent.mkdir(parents=True, exist_ok=True)
                if not source.exists():
                    command(
                        [
                            "git",
                            "-C",
                            str(repo),
                            "worktree",
                            "add",
                            "--detach",
                            str(source),
                            commit,
                        ]
                    )
                if command(["git", "-C", str(source), "rev-parse", "HEAD"]) != commit:
                    raise ValueError("快照提交不一致")
                if command(
                    [
                        "git",
                        "-C",
                        str(source),
                        "status",
                        "--porcelain",
                        "--untracked-files=no",
                    ]
                ):
                    raise ValueError("快照的受版本控制源码有修改")
                leads = scan_sources(name, source, limit=100000)
                data.mkdir(parents=True, exist_ok=True)
                (data / "leads.json").write_text(leads.model_dump_json(indent=2))
                row.update(
                    source=str(source),
                    leads=len(leads.items),
                    mechanisms=dict(Counter(h.mechanism for h in leads.items)),
                    scan_issues=leads.issues,
                    truncated=leads.truncated,
                    build_script=recipe.get("build_script"),
                )
                row["tested_scope"] = "source_leads"
                if codeql and not recipe.get("source_only"):
                    build = recipe["build_script"]
                    if recipe.get("build_defines_from"):
                        config = (source / recipe["build_defines_from"]).read_text()
                        macros = sorted(
                            set(re.findall(r'"([A-Z_]\w*)=\(?([0-9]+)\)?"', config))
                        )
                        if any(
                            len({v for k, v in macros if k == key}) > 1
                            for key, _ in macros
                        ):
                            raise ValueError(
                                "构建宏存在条件分支的不同值；需要显式构建配置"
                            )
                        row["effective_defines"] = dict(macros)
                        build = (
                            "env CFLAGS='"
                            + " ".join(f"-D{k}={v}" for k, v in macros)
                            + "' "
                            + build
                        )
                        row["build_script"] = build
                    db = data / "codeql_db" / name
                    db.parent.mkdir(parents=True, exist_ok=True)
                    build_file = data / "build-component.sh"
                    build_file.write_text("#!/bin/sh\nset -eu\n" + build + "\n")
                    stamp = data / "build-recipe.sha256"
                    signature = hashlib.sha256(build.encode()).hexdigest()
                    if (
                        not db.exists()
                        or not stamp.exists()
                        or stamp.read_text() != signature
                    ):
                        log = command(
                            [
                                "codeql",
                                "database",
                                "create",
                                str(db),
                                "--language=cpp",
                                f"--source-root={source}",
                                f"--command=sh {build_file}",
                                "--threads=2",
                                "--overwrite",
                            ],
                            cwd=source,
                        )
                        (data / "extract.log").write_text(log)
                        stamp.write_text(signature)
                    cfg = Config()
                    ctx = StepContext.create(
                        cfg,
                        RunContext(repos=[name]),
                        Workspace.create(data, run_id="version-test"),
                    )
                    queries = [
                        q
                        for q in default_catalog()
                        if q.enabled and q.query_id.startswith("cpp/ohos/")
                    ]
                    findings = analyze(
                        ctx,
                        str(db),
                        queries,
                        repo=name,
                        tier="precision",
                        source_root=source,
                    )
                    (data / "findings.json").write_text(
                        json.dumps(
                            [f.model_dump() for f in findings],
                            ensure_ascii=False,
                            indent=2,
                        )
                    )
                    row.update(
                        findings=len(findings),
                        with_path=sum(bool(f.path) for f in findings),
                        queries=dict(Counter(f.query_id for f in findings)),
                    )
                    row["tested_scope"] = "source_leads_and_native_codeql"
                    row["degradations"] = [
                        d.model_dump() for d in ctx.degradations.items
                    ]
                row["status"] = "tested"
            except (OSError, ValueError, QueryError, subprocess.SubprocessError) as exc:
                row["error"] = str(exc)
                if isinstance(exc, subprocess.CalledProcessError):
                    row["stderr"] = (exc.stderr or "")[-3000:]
            report["versions"].append(row)
            output.write_text(json.dumps(report, ensure_ascii=False, indent=2))
            print(
                row["status"],
                row.get("findings"),
                row.get("leads"),
                row.get("error", ""),
                flush=True,
            )
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--data-root", type=Path, required=True)
    parser.add_argument("--codeql", action="store_true")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    result = evaluate(
        args.manifest, args.data_root, codeql=args.codeql, output=args.output
    )
    raise SystemExit(any(row["status"] != "tested" for row in result["versions"]))
