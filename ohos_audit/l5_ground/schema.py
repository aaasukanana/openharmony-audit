"""L5 层内部模型。"""

from __future__ import annotations

from typing import Literal

from pydantic import Field

from ohos_audit.core import (
    Base,
    Grounding,
    ImpactRow,
    SecurityTarget,
    SnapshotRecord,
)
from ohos_audit.core import (
    TargetedScanPlan as TargetedScanPlan,
)
from ohos_audit.core import (
    TargetedScanTarget as TargetedScanTarget,
)


class CommitCandidate(Base):
    """一个候选修复 commit。"""

    repo: str
    commit: str
    subject: str = ""
    touched_files: list[str] = Field(default_factory=list)
    added_guards: list[str] = Field(default_factory=list)
    is_security_fix: bool | None = None  # 由 classify 填充
    confidence: float = 0.0
    matched_feature: str = ""
    diff_excerpt: str = ""
    classification_reason: str = ""
    classification_evidence: list[str] = Field(default_factory=list)


class CommitJudgment(Base):
    """Structured LLM assessment; policy converts probability to three states."""

    security_fix_probability: float = Field(ge=0.0, le=1.0)
    reasoning: str
    evidence_lines: list[str] = Field(default_factory=list)


class CommitMatch(Base):
    """One finding and the immutable Git candidates found for it."""

    finding_id: str
    repo: str
    feature: str = ""
    status: Literal["matched", "unmatched", "failed"]
    candidates: list[CommitCandidate] = Field(default_factory=list)
    detail: str = ""


class CommitMatchReport(Base):
    """Batch output of deterministic commit-history matching."""

    source_repo: str
    matches: list[CommitMatch] = Field(default_factory=list)


class AdvisoryCorpus(Base):
    """解析后的公告库。"""

    targets: list[SecurityTarget] = Field(default_factory=list)
    synced_at: str = ""
    source: str = "openharmony/security"
    parse_warnings: list[str] = Field(default_factory=list)
    files_scanned: int = 0
    skipped_third_party_rows: int = 0
    skipped_without_cve: int = 0
    file_hashes: dict[str, str] = Field(default_factory=dict)


class ImpactMatrix(Base):
    """Reproducible branch/tag reachability result for one vulnerability."""

    repo: str
    introduced_commit: str
    fix_commit: str | None = None
    rows: list[ImpactRow] = Field(default_factory=list)


class FixEvidence(Base):
    """One auditable attempt to turn an advisory URL into a fix commit."""

    cve_id: str
    repo: str
    source_url: str
    #: ``gitcode`` = gitcode.com（OpenHarmony 公告里第三大来源，实测 119 条）。
    #: 它跑的是 Gitee 兼容的 API v5，所以解析路径与 gitee 同族。
    provider: Literal["github", "gitee", "gitcode", "none"]
    source_kind: Literal["commit", "pull_request", "aggregate", "unsupported"]
    #: ``rate_limited`` = 上游限流（HTTP 429），这条 URL **本轮没查过**。
    #: 刻意不并进 ``failed``：``failed`` 的意思是"查了、拿不到唯一提交"，
    #: 把限流混进去，报告就会把"不许查"读成"这些链接解析不出来"。
    status: Literal[
        "resolved", "unmerged", "ambiguous", "failed", "rejected", "rate_limited"
    ]
    api_urls: list[str] = Field(default_factory=list)
    pull_number: int | None = None
    commit_candidates: list[str] = Field(default_factory=list)
    selected_commit: str | None = None
    merged_at: str = ""
    response_sha256: str = ""
    detail: str = ""


class FixResolutionReport(Base):
    """Resolved targets plus the complete evidence trail for every URL."""

    targets: list[SecurityTarget] = Field(default_factory=list)
    evidence: list[FixEvidence] = Field(default_factory=list)


class AcceptanceCheck(Base):
    """One fail-closed assertion in the pinned L5 real-world acceptance."""

    name: str
    expected: str
    actual: str
    passed: bool


class L5AcceptanceReport(Base):
    """Auditable result for the official corpus and live PR acceptance."""

    security_root: str
    security_commit: str = ""
    expected_security_commit: str
    checks: list[AcceptanceCheck] = Field(default_factory=list)
    response_sha256: str = ""
    passed: bool = False


class SnapshotReport(Base):
    """Batch report consumed by later L5/L6/L7 steps."""

    records: list[SnapshotRecord] = Field(default_factory=list)


class GroundingReport(Base):
    """Auditable batch of final L5 finding groundings."""

    items: list[Grounding] = Field(default_factory=list)
