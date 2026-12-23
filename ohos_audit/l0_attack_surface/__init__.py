"""L0 攻击面建模与靶标规划。

第一性：静态分析的检出上界，由"规则定义了什么算 source / sink"决定。
规则里没有的东西，后面七层再强也找不出来。
所以这一层不是预处理，它是整个系统的能力天花板。

按 web/dev-scaffold.html 的步骤填实；当前为骨架。
"""

from .collector import ScannerStats
from .schema import (
    CoverageGaps,
    CoverageMatrix,
    ExtractedInterface,
    GapFeedback,
    GapFeedbackItem,
    InterfaceTable,
    ParserBackend,
    RepoScore,
    RuleCandidates,
    RuleSet,
)

__all__ = [
    "ExtractedInterface",
    "RuleSet",
    "RepoScore",
    "ParserBackend",
    "InterfaceTable",
    "CoverageMatrix",
    "CoverageGaps",
    "RuleCandidates",
    "GapFeedback",
    "GapFeedbackItem",
    "ScannerStats",
]
