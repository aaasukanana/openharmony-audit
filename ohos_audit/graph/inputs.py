"""Load the typed evidence produced by the standalone L5/L7 commands."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import Field

from ohos_audit.core import (
    Base,
    ImpactRow,
    RuleStats,
    SecurityTarget,
    SnapshotRecord,
    TargetedScanPlan,
)
from ohos_audit.l2_dataflow.schema import DiffAnchor
from ohos_audit.l5_ground.schema import CommitMatchReport, ImpactMatrix


class PipelineInputs(Base):
    """External evidence that seeds a full pipeline run.

    The individual L5 commands deliberately remain independently runnable.  This
    model is the explicit hand-off back into ``ohos-audit run``; without it those
    commands can produce valid artifacts that the main pipeline never consumes.
    """

    security_targets: list[SecurityTarget] = Field(default_factory=list)
    commit_reports: list[CommitMatchReport] = Field(default_factory=list)
    snapshots: list[SnapshotRecord] = Field(default_factory=list)
    impact_by_cve: dict[str, list[ImpactRow]] = Field(default_factory=dict)
    query_stats: dict[str, RuleStats] = Field(default_factory=dict)
    targeted_scan_plan: TargetedScanPlan | None = None
    #: 「复现已知 CVE」的差分锚点（见 ``l2_dataflow.schema.DiffAnchor``）。
    #: 这是本文件里唯一**不是**从 L5 独立命令带着走的一类输入：它替换的是
    #: "等 L2 自己发现"那一步，因为有些真漏洞在 CodeQL 目录里恒不可见。
    diff_anchors: list[DiffAnchor] = Field(default_factory=list)

    def payload(self) -> dict[str, Any]:
        values = {
            "security_targets": self.security_targets,
            "commit_reports": self.commit_reports,
            "snapshots": self.snapshots,
            "impact_by_cve": self.impact_by_cve,
            "query_stats": self.query_stats,
            "targeted_scan_plan": self.targeted_scan_plan,
            "diff_anchors": self.diff_anchors,
        }
        return {key: value for key, value in values.items() if value}


def load_pipeline_inputs(
    *,
    security_targets: Path | None = None,
    commit_reports: list[Path] | None = None,
    snapshots: Path | None = None,
    impact_matrices: list[str] | None = None,
    query_stats: Path | None = None,
    targeted_scan_plan: Path | None = None,
    diff_anchors: Path | None = None,
) -> PipelineInputs:
    """Load raw JSON or self-describing artifact envelopes, fail closed on drift."""

    targets = _model_list(security_targets, SecurityTarget, ("targets", "items"))
    reports = [
        CommitMatchReport.model_validate(_data(_read(path)))
        for path in commit_reports or []
    ]
    snapshot_rows = _model_list(snapshots, SnapshotRecord, ("records", "items"))

    impact: dict[str, list[ImpactRow]] = {}
    for spec in impact_matrices or []:
        cve_id, separator, raw_path = spec.partition("=")
        if not separator or not cve_id.strip() or not raw_path.strip():
            raise ValueError("--impact-matrix 必须使用 CVE-ID=PATH 格式")
        key = cve_id.strip().upper()
        if key in impact:
            raise ValueError(f"重复的影响矩阵：{key}")
        matrix = ImpactMatrix.model_validate(_data(_read(Path(raw_path))))
        impact[key] = matrix.rows

    stats: dict[str, RuleStats] = {}
    if query_stats is not None:
        raw_stats = _data(_read(query_stats))
        if not isinstance(raw_stats, dict):
            raise ValueError("query-stats 必须是 query_id 到统计对象的映射")
        stats = {
            str(key): RuleStats.model_validate(value)
            for key, value in raw_stats.items()
        }

    scan_plan = None
    if targeted_scan_plan is not None:
        scan_plan = TargetedScanPlan.model_validate(_data(_read(targeted_scan_plan)))

    return PipelineInputs(
        security_targets=targets,
        commit_reports=reports,
        snapshots=snapshot_rows,
        impact_by_cve=impact,
        query_stats=stats,
        targeted_scan_plan=scan_plan,
        diff_anchors=_model_list(diff_anchors, DiffAnchor, ("anchors", "items")),
    )


def _read(path: Path) -> Any:
    try:
        return json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"无法读取流水线输入 {path}: {exc}") from exc


def _data(raw: Any) -> Any:
    if isinstance(raw, dict) and "data" in raw:
        return raw["data"]
    return raw


def _model_list(path: Path | None, model: type[Base], keys: tuple[str, ...]) -> list:
    if path is None:
        return []
    raw = _data(_read(path))
    if isinstance(raw, dict):
        raw = next((raw[key] for key in keys if key in raw), None)
    if not isinstance(raw, list):
        raise ValueError(f"{path} 未包含 {model.__name__} 数组")
    return [model.model_validate(item) for item in raw]
