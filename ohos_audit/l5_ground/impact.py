"""Artifact-producing entry point for L5 branch impact analysis."""

from __future__ import annotations

from pathlib import Path

from ohos_audit.core import StepContext, StepMetrics, StepResult, make_result

from .branches import build_impact_matrix, resolve_commit
from .schema import ImpactMatrix


def analyze_impact(
    ctx: StepContext,
    repo_path: str | Path,
    introduced_commit: str,
    fix_commit: str | None = None,
) -> StepResult:
    """Analyse all refs and store a typed, content-addressed matrix."""
    repo = Path(repo_path).expanduser().resolve()
    introduced = resolve_commit(repo, introduced_commit, label="introduced")
    fixed = resolve_commit(repo, fix_commit, label="fix") if fix_commit else None
    rows = build_impact_matrix(ctx, str(repo), introduced, fixed)
    matrix = ImpactMatrix(
        repo=str(repo), introduced_commit=introduced, fix_commit=fixed, rows=rows
    )
    ref = ctx.store.put_json(matrix, "impact_matrix")
    return make_result(
        ctx,
        layer="L5",
        stage="impact_matrix",
        artifacts={"impact_matrix": ref},
        metrics=StepMetrics(
            wall_time_s=0.0,
            peak_rss_mb=0.0,
            extra={
                "refs": float(len(rows)),
                "affected_refs": float(sum(row.affected for row in rows)),
                "tags": float(sum(row.branch.startswith("tags/") for row in rows)),
            },
        ),
    )
