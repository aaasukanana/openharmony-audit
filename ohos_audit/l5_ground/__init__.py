"""L5 CVE/CWE 接地与分支影响矩阵。

第一性：CVE 编号是<b>查出来的，不是想出来的</b>。
LLM 对编号的记忆不可验证，而 git 历史可验证。

而且 OpenHarmony 的安全公告本身就是一份带标注的 ground truth——
同一份数据同时喂 L7 基准集、L5 匹配、L0 冒烟测试。
"""

from .acceptance import run_l5_acceptance
from .advisory import parse_advisories
from .branches import affected_branches, build_impact_matrix
from .classify import classify, prefilter
from .commit_match import load_findings, match_commit_history, match_finding_commits
from .cve_map import build_map, lookup
from .cwe_arbiter import arbitrate
from .pr_resolver import resolve_advisory_fixes
from .snapshot import materialize_vulnerable_snapshots
from .targeted_scan import run_targeted_scan

__all__ = [
    "affected_branches",
    "arbitrate",
    "build_impact_matrix",
    "build_map",
    "classify",
    "load_findings",
    "lookup",
    "match_commit_history",
    "match_finding_commits",
    "parse_advisories",
    "prefilter",
    "materialize_vulnerable_snapshots",
    "resolve_advisory_fixes",
    "run_targeted_scan",
    "run_l5_acceptance",
]
