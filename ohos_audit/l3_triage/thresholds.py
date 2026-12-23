"""阈值控制 —— 全部外部可配。

没有这一层，L3 就是一个黑盒旋钮：准确性的调优本质上就是调这两个阈值，
把阈值写死在代码里等于放弃这个评分项。
"""

from __future__ import annotations

import re

from ohos_audit.core import Config, Decision, TriageVerdict

from .schema import JudgeOutput

#: 形如 ``a.cpp:42`` 或 ``msg.cpp:42:9`` 的引用
_CITATION = re.compile(r"[\w./+-]+\.\w+:\d+")


def has_citation(text: str) -> bool:
    return bool(_CITATION.search(text or ""))


def classify(confidence: float, cfg: Config) -> Decision:
    """置信度 → 三分类。

    >>> from ohos_audit.core import Config
    >>> classify(0.9, Config()).value
    'keep'
    >>> classify(0.1, Config()).value
    'drop'
    >>> classify(0.5, Config()).value
    'uncertain'
    """
    if confidence >= cfg.l3.keep_threshold:
        return Decision.KEEP
    if confidence <= cfg.l3.drop_threshold:
        return Decision.DROP
    return Decision.UNCERTAIN


def apply_thresholds(
    finding_id: str,
    out: JudgeOutput,
    cfg: Config,
    *,
    truncated: bool = False,
    judged: bool = True,
    operation_level: str = "",
) -> TriageVerdict:
    """把 LLM 输出转成判定记录。

    降级为 uncertain 的三种情况（都不丢弃，交人工）：
      · 上下文被截断 —— 判定前提不成立
      · 没有 file:line 引用 —— 可能幻觉出了不存在的校验
      · 未实际调用模型

    SA 结构性告警额外按 ``operation_level`` 分级兜底：
    模型对"特权级"的作答比单纯 confidence 更可信 ——
    高特权即使置信度略低也应 keep（那是真漏洞主战场），
    低风险/回调型即使置信度略高也 drop。IPC 数据流不传
    ``operation_level``，走纯 confidence 阈值。
    """
    decision = classify(out.confidence, cfg)
    level = (operation_level or out.operation_level or "").strip().lower()
    if level == "high_privilege":
        # High impact describes the operation, not proof of caller reachability.
        # Preserve low-confidence cases for review instead of marking them proven.
        if truncated or not judged or not has_citation(out.reasoning):
            decision = Decision.UNCERTAIN
        elif (out.confidence <= cfg.l3.drop_threshold
              and has_citation(out.blocking_evidence or "")):
            decision = Decision.DROP
        elif out.confidence < cfg.l3.keep_threshold:
            decision = Decision.UNCERTAIN
        else:
            decision = Decision.KEEP
    elif level in ("low_risk", "callback"):
        if truncated or not judged or not has_citation(out.reasoning):
            decision = Decision.UNCERTAIN
        else:
            decision = Decision.DROP
    elif truncated or not judged or not has_citation(out.reasoning):
        decision = Decision.UNCERTAIN

    return TriageVerdict(
        finding_id=finding_id,
        decision=decision,
        confidence=out.confidence,
        reasoning=out.reasoning,
        blocking_evidence=out.blocking_evidence,
        preconditions=out.preconditions,
        suggested_cwe=out.suggested_cwe,
        operation_level=level,
        # 原样带出"模型有没有真的判过"：uncertain 的下游处置要按它分流，
        # 丢掉它就等于让"没判"冒充"判了"（见 TriageVerdict.judged 的说明）。
        judged=judged,
    )
