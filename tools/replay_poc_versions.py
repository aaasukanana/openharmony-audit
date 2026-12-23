"""Replay one executable PoC against pinned local Git revisions.

The tool never fetches or edits the source checkout. Each revision is materialized
in an output worktree, built with the same command, and run repeatedly under a
per-process address-space limit. Observations are not vulnerability verdicts.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import resource
import shutil
import signal
import subprocess
import tempfile
from pathlib import Path
from typing import Any


def _command(argv: list[str], *, cwd: Path | None = None) -> str:
    result = subprocess.run(argv, cwd=cwd, text=True, capture_output=True,
                            check=True, timeout=30)
    return result.stdout.strip()


def _bounded(argv: list[str], cwd: Path, timeout_s: int, max_as_mib: int) -> dict[str, Any]:
    def limits() -> None:
        ceiling = max_as_mib * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_AS, (ceiling, ceiling))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

    with tempfile.TemporaryFile(mode="w+b") as out, \
            tempfile.TemporaryFile(mode="w+b") as err:
        process = subprocess.Popen(
            argv, cwd=cwd, stdout=out, stderr=err,
            start_new_session=True, preexec_fn=limits,
        )
        timed_out = False
        try:
            process.wait(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            timed_out = True
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
        def tail(stream) -> str:
            stream.seek(0, os.SEEK_END)
            stream.seek(max(0, stream.tell() - 1000))
            return stream.read().decode("utf-8", errors="replace")
        return {
            "exit_code": process.returncode,
            "timed_out": timed_out,
            "stdout": tail(out),
            "stderr": tail(err),
        }


def _file_digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _select_worktree(repo: Path, output_dir: Path, commit: str, ref: str) -> Path:
    ref_key = hashlib.sha256(ref.encode("utf-8")).hexdigest()[:10]
    base = output_dir / "worktrees" / f"{commit}-{ref_key}"
    for attempt in range(11):
        candidate = base if attempt == 0 else Path(f"{base}-rerun-{attempt}")
        if candidate.exists():
            if _command(["git", "-C", str(candidate), "rev-parse", "HEAD"]) != commit:
                raise ValueError("existing worktree points to another commit")
            # A prior build may leave ignored binaries that Git status cannot see.
            continue
        candidate.parent.mkdir(parents=True, exist_ok=True)
        _command(["git", "-C", str(repo), "worktree", "add", "--detach",
                  str(candidate), commit])
        return candidate
    raise ValueError("all available replay worktree slots are occupied")


def replay(manifest: dict[str, Any], output_dir: Path) -> dict[str, Any]:
    repo = Path(manifest["repo"]).resolve(strict=True)
    refs = manifest["refs"]
    build_argv = manifest["build_argv"]
    poc_argv = manifest["poc_argv"]
    binary_rel = Path(manifest["binary"])
    runs = int(manifest.get("runs", 5))
    timeout_s = int(manifest.get("timeout_s", 180))
    max_as_mib = int(manifest.get("max_as_mib", 6144))
    if (not isinstance(refs, list) or not 2 <= len(refs) <= 20 or
            not all(isinstance(ref, str) and ref for ref in refs)):
        raise ValueError("refs must contain 2-20 nonempty Git refs")
    if (not isinstance(build_argv, list) or not build_argv or
            not all(isinstance(arg, str) for arg in build_argv)):
        raise ValueError("build_argv must be an argv list")
    if (not isinstance(poc_argv, list) or
            not all(isinstance(arg, str) for arg in poc_argv)):
        raise ValueError("poc_argv must be an argv list")
    if binary_rel.is_absolute() or ".." in binary_rel.parts or str(binary_rel) in {"", "."}:
        raise ValueError("binary must stay inside each revision worktree")
    if not 1 <= runs <= 20 or not 1 <= timeout_s <= 900 or not 256 <= max_as_mib <= 8192:
        raise ValueError("runs, timeout_s, or max_as_mib is outside safe bounds")
    _command(["git", "-C", str(repo), "rev-parse", "--is-inside-work-tree"])

    output_dir = output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    current_report = output_dir / "report.json"
    if current_report.exists():
        for number in range(1, 1001):
            archive = output_dir / f"report-previous-{number}.json"
            if not archive.exists():
                shutil.copy2(current_report, archive)
                break
        else:
            raise ValueError("report archive slots are exhausted")
    report: dict[str, Any] = {
        "repo": str(repo), "build_argv": build_argv, "poc_argv": poc_argv,
        "runs_per_ref": runs, "max_as_mib": max_as_mib, "versions": [],
        "note": "A stable runtime difference is an observation, not proof of vulnerability or CVE impact.",
    }
    for ref in refs:
        row: dict[str, Any] = {"ref": ref, "status": "failed"}
        try:
            commit = _command(["git", "-C", str(repo), "rev-parse", "--verify",
                               "--end-of-options", ref + "^{commit}"])
            row["commit"] = commit
            worktree = _select_worktree(repo, output_dir, commit, ref)
            row["worktree"] = str(worktree)
            built = _bounded(build_argv, worktree, timeout_s, max_as_mib)
            row["build"] = built
            binary = (worktree / binary_rel).resolve()
            if (built["exit_code"] != 0 or built["timed_out"] or
                    not binary.is_relative_to(worktree.resolve()) or
                    not binary.is_file() or not os.access(binary, os.X_OK)):
                row["status"] = "build_failed"
            else:
                row["binary_sha256"] = _file_digest(binary)
                observations = [
                    _bounded([str(binary), *poc_argv], worktree, timeout_s, max_as_mib)
                    for _ in range(runs)
                ]
                row["observations"] = observations
                signatures = [
                    (x["exit_code"], x["timed_out"], x["stdout"], x["stderr"])
                    for x in observations
                ]
                row["stable"] = all(x == signatures[0] for x in signatures[1:])
                row["status"] = "tested"
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            row["error"] = f"{type(error).__name__}: {error}"
        report["versions"].append(row)
        (output_dir / "report.json").write_text(
            json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
        )
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    report = replay(json.loads(args.manifest.read_text(encoding="utf-8")), args.output_dir)
    for row in report["versions"]:
        codes = [x["exit_code"] for x in row.get("observations", [])]
        print(row["ref"], row["status"], "stable=" + str(row.get("stable")), codes)
    return 0 if all(row["status"] == "tested" for row in report["versions"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
