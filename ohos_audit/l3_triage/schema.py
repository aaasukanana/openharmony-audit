"""L3 层内部模型。跨层契约（TriageVerdict / RuleStats / SuppressionTable）在 core.schemas。"""

from __future__ import annotations

from pydantic import Field

from ohos_audit.core import Base, TriageVerdict


class JudgeOutput(Base):
    """LLM 直接产出的字段。

    关键：这里<b>没有</b> ``decision``。keep/drop 由外部阈值算出，
    不由模型自报 —— 否则调阈值这件事就没有意义了，
    模型的自报分类会覆盖它。
    """

    confidence: float = Field(ge=0.0, le=1.0)
    reasoning: str
    blocking_evidence: str | None = None
    preconditions: list[str] = Field(default_factory=list)
    suggested_cwe: str = ""
    #: SA 结构性告警的特权级（IPC 数据流不填，留空）。
    #: high_privilege / low_risk / callback / unknown —— 由模型对第四问作答，
    #: L3 用分级决策表把"服务型高特权→keep"从 confidence 一刀切里剥出来兜底。
    operation_level: str = ""


class PromptPackage(Base):
    """组装好的 prompt。落盘供人工审阅与版本对比。"""

    finding_id: str
    system: str
    user: str
    token_estimate: int = 0
    #: 一旦为 True，说明上下文被截断过 —— 这是缺陷，不是降级
    truncated: bool = False


class SuppressionOutcome(Base):
    """第一级剪枝的结果。"""

    total_in: int = 0
    disabled: int = 0
    demoted: int = 0
    #: 路径不完整（广度档产出）的 finding 数 —— 这类无法写 PoC
    incomplete_path: int = 0
    survived: int = 0
    by_query: dict[str, int] = Field(default_factory=dict)

    @property
    def reduction(self) -> float:
        return 0.0 if not self.total_in else 1 - self.survived / self.total_in


class Verdicts(Base):
    items: list[TriageVerdict] = Field(default_factory=list)


class PromptPackages(Base):
    items: list[PromptPackage] = Field(default_factory=list)
