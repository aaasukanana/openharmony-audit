"""uncertain 复核队列。

中间置信度的 finding 既不是确定的漏洞、也不是确定的误报。
丢弃它们等于用"模型没把握"冒充"这是误报"。
"""

from __future__ import annotations

from ohos_audit.core import Decision, TriageVerdict

HEADER = """# L3 待复核队列

共 {n} 条。这些是置信度落在中间区间、或缺少代码引用的判定，
需要人工（或第二轮不同 prompt 的模型）过一遍。

| finding_id | 置信度 | 建议 CWE | 阻断点 | 理由摘要 |
|---|---|---|---|---|"""


def collect(verdicts: list[TriageVerdict]) -> list[TriageVerdict]:
    return [v for v in verdicts if v.decision is Decision.UNCERTAIN]


def render(verdicts: list[TriageVerdict]) -> str:
    """渲染成可读的 markdown。"""
    items = collect(verdicts)
    if not items:
        return "# L3 待复核队列\n\n（空）\n"

    rows = [
        f"| `{v.finding_id}` | {v.confidence:.2f} | {v.suggested_cwe or '—'} | "
        f"{(v.blocking_evidence or '—')[:80]} | {v.reasoning[:120].replace(chr(10), ' ')} |"
        for v in sorted(items, key=lambda x: -x.confidence)
    ]
    return "\n".join([HEADER.format(n=len(items)), *rows, ""])
