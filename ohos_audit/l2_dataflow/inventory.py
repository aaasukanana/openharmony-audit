"""Stream the complete L2 candidate inventory without copying it into a JSON array."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from pathlib import Path

from ohos_audit.core import Finding, StepContext


def save_all_findings(ctx: StepContext, findings: list[Finding]) -> str:
    """Persist every candidate before downstream budgeting, with bounded extra memory."""
    directory = ctx.workspace.artifacts / "l2_findings_all"
    directory.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256()
    fd, temporary = tempfile.mkstemp(prefix=".inventory-", dir=directory)
    try:
        with os.fdopen(fd, "wb") as stream:
            for finding in findings:
                line = (
                    json.dumps(
                        finding.model_dump(mode="json"),
                        ensure_ascii=False,
                        sort_keys=True,
                    ).encode("utf-8")
                    + b"\n"
                )
                stream.write(line)
                digest.update(line)
        target = directory / (digest.hexdigest()[:16] + ".jsonl")
        if target.exists():
            Path(temporary).unlink()
        else:
            Path(temporary).replace(target)
        return target.relative_to(ctx.workspace.artifacts).as_posix()
    finally:
        if Path(temporary).exists():
            Path(temporary).unlink()
