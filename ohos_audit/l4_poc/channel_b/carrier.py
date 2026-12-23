"""Build and execute generated semantic PoCs against both source revisions."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

from ohos_audit.core import BuildError, StepContext

from ..sandbox import Executor, run_in_sandbox
from ..schema import PoCSource
from .variants import VariantPair

_SAFE_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}\Z")


def build_poc_carriers(
    ctx: StepContext,
    source: PoCSource,
    pair: VariantPair,
    roots: tuple[str, str],
    *,
    finding_id: str,
    attempt: int,
    executor: Executor | None = None,
) -> VariantPair:
    """Compile the submitted PoC on each revision; never run a product binary alone."""
    if not pair.image:
        raise BuildError("Generated PoC requires a configured sandbox image")
    if not source.files or not source.build_script.strip():
        raise BuildError("Generated PoC has no source files or build script")
    if any(not _SAFE_NAME.fullmatch(name) for name in source.files):
        raise BuildError("Generated PoC contains an unsafe source filename")

    root = ctx.workspace.run_dir / "artifacts" / "l4_carriers" / finding_id / str(attempt)
    binaries: list[str] = []
    for label, revision_root, target_binary in (
        ("vulnerable", roots[0], pair.vulnerable_binary),
        ("fixed", roots[1], pair.fixed_binary),
    ):
        revision = Path(revision_root).resolve()
        target = Path(target_binary).resolve()
        if not revision.is_dir() or not target.is_file():
            raise BuildError(f"{label}: source snapshot or product binary is missing")
        directory = root / label
        directory.mkdir(parents=True, exist_ok=True)
        for name, content in source.files.items():
            (directory / name).write_text(content, encoding="utf-8")
        (directory / "build.sh").write_text(source.build_script, encoding="utf-8")
        result = run_in_sandbox(
            ctx, pair.image, "/bin/sh", ["/work/build.sh"],
            workdir=str(directory), writable=True, executor=executor,
            extra_mounts=((str(revision), "/src"), (str(target.parent), "/target")),
            env={"REPO_ROOT": "/src", "TARGET_BINARY": f"/target/{target.name}"},
        )
        binary = directory / "poc"
        if result.exit_code != 0 or result.timed_out or result.oom or not binary.is_file():
            raise BuildError(
                f"{label}: generated PoC did not compile to /work/poc "
                f"(exit={result.exit_code}, timeout={result.timed_out}, oom={result.oom}): "
                f"{result.stderr[-1200:]}"
            )
        if not binary.stat().st_mode & 0o111:
            raise BuildError(f"{label}: /work/poc is not executable")
        if _digest(binary) == _digest(target):
            raise BuildError(f"{label}: generated PoC is only a copy of the product binary")
        binaries.append(str(binary))
    return pair.model_copy(update={
        "vulnerable_binary": binaries[0],
        "fixed_binary": binaries[1],
        "workdir": str(root),
        "detail": f"{pair.detail}; generated PoC compiled on both revisions",
    })


def _digest(path: Path) -> bytes:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(block)
    return value.digest()
