"""Rebuild and replay four source-backed OpenHarmony musl PoCs.

This is a historical regression suite, not an autonomous discovery count.
Target sources come from pinned Git refs; fix pairs use only the upstream fix
patch. Each executable runs five times in a networkless, memory-capped Docker
container. Results are written as structured PoC information with raw logs.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import resource
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
HARNESSES = HERE / "examples" / "native-memory-pocs"
FIX_DNS = "12590c8b"
FIX_VFW = "4724793f"
V40 = "OpenHarmony-v4.0-Release"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def invoke(argv: list[str], *, cwd: Path | None = None, timeout: int = 600,
           log: Path | None = None, checked: bool = True) -> subprocess.CompletedProcess[str]:
    def limits() -> None:
        ceiling = 6 * 1024**3
        resource.setrlimit(resource.RLIMIT_AS, (ceiling, ceiling))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    result = subprocess.run(argv, cwd=cwd, text=True, capture_output=True,
                            timeout=timeout, check=False, preexec_fn=limits)
    if log:
        log.write_text(result.stdout + result.stderr, encoding="utf-8")
    if checked and result.returncode:
        raise RuntimeError(f"{argv[0]} failed ({result.returncode}): {result.stderr[-1200:]}")
    return result


def git(repo: Path, *args: str) -> str:
    return invoke(["git", "-C", str(repo), *args], timeout=60).stdout.strip()


def worktree(repo: Path, out: Path, name: str, ref: str, *,
             allow_modified: bool = False) -> tuple[Path, str]:
    commit = git(repo, "rev-parse", "--verify", ref + "^{commit}")
    target = out / "worktrees" / name
    if not target.exists():
        target.parent.mkdir(parents=True, exist_ok=True)
        invoke(["git", "-C", str(repo), "worktree", "add", "--detach", str(target), commit])
    elif git(target, "rev-parse", "HEAD") != commit:
        raise RuntimeError(f"{target} points to another commit")
    if not allow_modified and git(target, "diff", "--name-only"):
        raise RuntimeError(f"{target} has modified tracked source")
    return target, commit


def configure(work: Path, prefix: Path | None = None) -> None:
    if (work / "config.mak").exists():
        return
    command = ["./configure", "--disable-shared"]
    if prefix:
        command.append(f"--prefix={prefix}")
    invoke(command, cwd=work, timeout=120)


def patched_worktree(repo: Path, out: Path, name: str, ref: str,
                     fix: str, relative: str) -> tuple[Path, str]:
    work, commit = worktree(repo, out, name, ref, allow_modified=True)
    patch = invoke(["git", "-C", str(repo), "show", "--format=", fix, "--", relative],
                   timeout=60).stdout
    if not patch.startswith("diff --git"):
        raise RuntimeError(f"fix {fix} has no patch for {relative}")
    patch_file = out / f"{name}.patch"
    patch_file.write_text(patch, encoding="utf-8")
    if not git(work, "diff", "--", relative):
        invoke(["git", "-C", str(work), "apply", "--check", str(patch_file)])
        invoke(["git", "-C", str(work), "apply", str(patch_file)])
    changed = git(work, "diff", "--name-only").splitlines()
    if changed != [relative]:
        raise RuntimeError(f"fix worktree modified unexpected source: {changed}")
    actual = git(work, "diff", "--", relative)
    def edits(diff: str) -> list[str]:
        return [line for line in diff.splitlines()
                if line.startswith(("+", "-"))
                and not line.startswith(("+++", "---"))]
    if edits(actual) != edits(patch):
        raise RuntimeError("fix worktree differs from the upstream patch")
    return work, commit


def build_iconv(repo: Path, out: Path) -> dict:
    versions = {}
    for side, ref in (("vulnerable", "OpenHarmony-v5.0.0-Release"),
                      ("fixed", "OpenHarmony-v5.1.0-Release")):
        work, commit = worktree(repo, out, f"iconv-{side}", ref)
        configure(work)
        invoke(["make", "-j2",
                "CFLAGS=-I./porting/linux/user/include -I./src/internal/linux -O0 -g -fsanitize=address",
                "obj/src/locale/iconv.o", "obj/src/locale/c_locale.o"],
               cwd=work, log=out / f"iconv-{side}-build.log")
        renamed = out / f"iconv-{side}.o"
        invoke(["objcopy", "--redefine-sym", "iconv=ohos_iconv",
                "--redefine-sym", "iconv_open=ohos_iconv_open",
                str(work / "obj/src/locale/iconv.o"), str(renamed)])
        binary = out / f"iconv-{side}"
        invoke(["clang", "-O0", "-g", "-fsanitize=address",
                str(HARNESSES / "iconv.c"), str(renamed),
                str(work / "obj/src/locale/c_locale.o"), "-o", str(binary)])
        impact_binary = out / f"iconv-impact-{side}"
        invoke(["clang", "-O0", "-g", "-fsanitize=address",
                str(HARNESSES / "iconv_impact.c"), str(renamed),
                str(work / "obj/src/locale/c_locale.o"), "-o", str(impact_binary)])
        versions[side] = {"ref": ref, "commit": commit, "binary": str(binary),
                          "source_sha256": sha256(work / "src/locale/iconv.c"),
                          "binary_sha256": sha256(binary),
                          "impact_binary": str(impact_binary),
                          "impact_binary_sha256": sha256(impact_binary)}
    return versions


def build_wcs(repo: Path, out: Path) -> dict:
    versions = {}
    for side, ref in (("vulnerable", "OpenHarmony-v3.1-Release"),
                      ("fixed", "OpenHarmony-v4.0-Release")):
        work, commit = worktree(repo, out, f"wcs-{side}", ref)
        source = work / "src/multibyte/wcsnrtombs.c"
        binary = out / f"wcs-{side}"
        invoke(["clang", "-O0", "-g", "-fsanitize=address",
                "-Dwcsnrtombs=ohos_wcsnrtombs", str(source),
                str(HARNESSES / "wcsnrtombs.c"), "-o", str(binary)])
        impact_binary = out / f"wcs-impact-{side}"
        invoke(["clang", "-O0", "-g", "-fsanitize=address",
                "-Dwcsnrtombs=ohos_wcsnrtombs", str(source),
                str(HARNESSES / "wcsnrtombs_impact.c"), "-o", str(impact_binary)])
        versions[side] = {"ref": ref, "commit": commit, "binary": str(binary),
                          "source_sha256": sha256(source),
                          "binary_sha256": sha256(binary),
                          "impact_binary": str(impact_binary),
                          "impact_binary_sha256": sha256(impact_binary)}
    return versions


def build_dns(repo: Path, out: Path) -> dict:
    old, commit = worktree(repo, out, "dns-vulnerable", V40)
    fixed, _ = patched_worktree(repo, out, "dns-fixed", V40,
                                FIX_DNS, "src/network/dns_parse.c")
    versions = {}
    for side, work in (("vulnerable", old), ("fixed", fixed)):
        source = work / "src/network/dns_parse.c"
        binary = out / f"dns-{side}"
        invoke(["clang", "-O1", "-g", "-fsanitize=address",
                "-fno-omit-frame-pointer", "-Dhidden=",
                "-I" + str(work / "src/network"),
                str(HARNESSES / "dns_parse.c"), str(source), "-o", str(binary)])
        versions[side] = {"ref": V40 + (f"+{FIX_DNS}" if side == "fixed" else ""),
                          "commit": commit, "fix_commit": FIX_DNS if side == "fixed" else None,
                          "binary": str(binary), "source_sha256": sha256(source),
                          "binary_sha256": sha256(binary)}
    return versions


def build_vfw(repo: Path, out: Path) -> dict:
    old, commit = worktree(repo, out, "vfw-vulnerable", V40)
    fixed, _ = patched_worktree(repo, out, "vfw-fixed", V40,
                                FIX_VFW, "src/stdio/vfwprintf.c")
    prefix = out / "musl-install"
    configure(old, prefix)
    if not (prefix / "lib/libc.a").is_file():
        invoke(["make", "-j2"], cwd=old, timeout=900,
               log=out / "vfw-lib-build.log")
        invoke(["make", "install"], cwd=old, timeout=300,
               log=out / "vfw-lib-install.log")
    configure(fixed)
    versions = {}
    for side, work in (("vulnerable", old), ("fixed", fixed)):
        invoke(["make", "-B", "-j2",
                "CFLAGS=-O0 -g -fsanitize=bounds -fsanitize-undefined-trap-on-error",
                "obj/src/stdio/vfwprintf.o"],
               cwd=work, timeout=120, log=out / f"vfw-{side}-build.log")
        binary = out / f"vfw-{side}"
        invoke([str(prefix / "bin/musl-gcc"), "-static",
                str(HARNESSES / "vfwprintf.c"),
                str(work / "obj/src/stdio/vfwprintf.o"),
                "-o", str(binary)])
        source = work / "src/stdio/vfwprintf.c"
        versions[side] = {"ref": V40 + (f"+{FIX_VFW}" if side == "fixed" else ""),
                          "commit": commit, "fix_commit": FIX_VFW if side == "fixed" else None,
                          "binary": str(binary), "source_sha256": sha256(source),
                          "binary_sha256": sha256(binary)}
    return versions


CASES = {
    "iconv_euc_kr": {
        "build": build_iconv, "source": "src/locale/iconv.c",
        "cwe": "CWE-787", "historical_cve": "CVE-2025-26519",
        "effect": "ASan heap out-of-bounds write", "access": "WRITE",
        "fixed_output": "errno=84 remaining=6 advanced=0",
        "impact_output": {"vulnerable": "guard=42", "fixed": "guard=a5"},
    },
    "wcsnrtombs": {
        "build": build_wcs, "source": "src/multibyte/wcsnrtombs.c",
        "cwe": "CWE-787", "historical_cve": "CVE-2020-28928",
        "effect": "ASan heap out-of-bounds write", "access": "WRITE",
        "fixed_output": "converted=0 consumed=0",
        "impact_output": {"vulnerable": "guard=ac", "fixed": "guard=a5"},
    },
    "dns_parse": {
        "build": build_dns, "source": "src/network/dns_parse.c",
        "cwe": "CWE-125", "historical_cve": None,
        "effect": "ASan heap out-of-bounds read", "access": "READ",
        "fixed_output": "parse_result=-1",
    },
    "vfwprintf": {
        "build": build_vfw, "source": "src/stdio/vfwprintf.c",
        "cwe": "CWE-787", "historical_cve": None,
        "effect": "incorrect ninth argument due to out-of-bounds numbered-argument arrays",
        "vulnerable_output": "1 2 3 4 5 6 7 8 42949672969",
        "fixed_output": "1 2 3 4 5 6 7 8 9",
    },
}


def replay(out: Path, image: str, case: str, versions: dict, definition: dict) -> dict:
    result = {"id": case, "source": definition["source"], "cwe": definition["cwe"],
              "historical_cve": definition["historical_cve"],
              "effect": definition["effect"], "versions": versions,
              "classification": "historical_regression", "runs_per_side": 5}
    for side, metadata in versions.items():
        binary = Path(metadata["binary"])
        observations = []
        for number in range(1, 6):
            process = invoke(
                ["docker", "run", "--rm", "--network=none", "--read-only",
                 "--memory=1g", "--pids-limit=64", "--cpus=2",
                 "--ulimit", "core=0", "--tmpfs", "/tmp:rw,size=32m",
                 "-e", "ASAN_OPTIONS=detect_leaks=0:abort_on_error=1",
                 "-v", f"{out}:/work:ro", image, f"/work/{binary.name}"],
                timeout=45, checked=False,
                log=out / f"{case}-{side}-{number}.log")
            output = process.stdout + process.stderr
            target_frames = []
            if side == "vulnerable" and case != "vfwprintf":
                offsets = set(re.findall(
                    rf"\(/work/{re.escape(binary.name)}\+0x([0-9a-f]+)\)", output
                ))
                for offset in offsets:
                    frame = invoke(["addr2line", "-f", "-C", "-e", str(binary),
                                    "0x" + offset], timeout=10).stdout.strip()
                    if definition["source"] in frame:
                        target_frames.append(frame)
            observations.append({
                "exit_code": process.returncode,
                "target_frames": sorted(target_frames),
                "access_matches": f"{definition.get('access', '')} of size" in output
                    if definition.get("access") else None,
                "asan_heap_buffer_overflow":
                    "ERROR: AddressSanitizer: heap-buffer-overflow" in output,
                "expected_output":
                    definition.get(side + "_output", "") in output
                    if definition.get(side + "_output") else None,
                "log": str(out / f"{case}-{side}-{number}.log"),
            })
        metadata["observations"] = observations
        if "impact_binary" in metadata:
            impact_binary = Path(metadata["impact_binary"])
            impact_observations = []
            for number in range(1, 6):
                process = invoke(
                    ["docker", "run", "--rm", "--network=none", "--read-only",
                     "--memory=1g", "--pids-limit=64", "--cpus=2",
                     "--ulimit", "core=0", "-v", f"{out}:/work:ro",
                     image, f"/work/{impact_binary.name}"],
                    timeout=45, checked=False,
                    log=out / f"{case}-{side}-impact-{number}.log")
                impact_observations.append({
                    "exit_code": process.returncode,
                    "expected_output": definition["impact_output"][side]
                        in (process.stdout + process.stderr),
                    "log": str(out / f"{case}-{side}-impact-{number}.log"),
                })
            metadata["impact_observations"] = impact_observations
    old = versions["vulnerable"]["observations"]
    fixed = versions["fixed"]["observations"]
    if case == "vfwprintf":
        result["verified"] = (
            all(x["exit_code"] == 0 and x["expected_output"] for x in old)
            and all(x["exit_code"] == 0 and x["expected_output"] for x in fixed)
        )
    else:
        result["verified"] = (
            all(x["exit_code"] != 0 and x["asan_heap_buffer_overflow"]
                and x["access_matches"] and x["target_frames"] for x in old)
            and all(x["exit_code"] == 0 and not x["asan_heap_buffer_overflow"]
                    and x["expected_output"] for x in fixed)
        )
    if case == "vfwprintf":
        result["observable_impact_verified"] = result["verified"]
    elif definition.get("impact_output"):
        result["observable_impact_verified"] = all(
            x["exit_code"] == 0 and x["expected_output"]
            for side in ("vulnerable", "fixed")
            for x in versions[side]["impact_observations"]
        )
        result["verified"] = result["verified"] and result["observable_impact_verified"]
    else:
        result["observable_impact_verified"] = False
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--musl-repo", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--image", default="ohos-poc:latest")
    args = parser.parse_args()
    repo = args.musl_repo.resolve(strict=True)
    out = args.output_dir.resolve()
    out.mkdir(parents=True, exist_ok=True)
    report = {"repo": str(repo), "image": args.image,
              "memory_limit": "1g per sequential container",
              "classification": "historical_regression",
              "pocs": [], "verified_count": 0, "observable_impact_count": 0}
    for case, definition in CASES.items():
        print(f"building {case}", flush=True)
        try:
            versions = definition["build"](repo, out)
            row = replay(out, args.image, case, versions, definition)
        except (OSError, subprocess.SubprocessError, RuntimeError) as error:
            row = {"id": case, "verified": False, "error": f"{type(error).__name__}: {error}"}
        report["pocs"].append(row)
        report["verified_count"] = sum(bool(item.get("verified")) for item in report["pocs"])
        report["observable_impact_count"] = sum(
            bool(item.get("observable_impact_verified")) for item in report["pocs"])
        (out / "poc-info.json").write_text(json.dumps(report, ensure_ascii=False, indent=2),
                                            encoding="utf-8")
        print(case, "verified" if row.get("verified") else "not verified", flush=True)
    return 0 if report["verified_count"] == len(CASES) else 1


if __name__ == "__main__":
    raise SystemExit(main())
