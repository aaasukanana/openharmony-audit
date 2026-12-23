"""CWE 来源仲裁。

第一性：多来源交叉验证——
  ① 已接地到 CVE 时，官方公告的 CWE 是评分依据
  ①' 同一情形下 NVD 的结构化 CWE 是第二权威来源（见 ``nvd.py``）
  ② 未接地时，CodeQL query 的 @cwe tag 是最可靠的本地来源
  ③ L3 的 suggested_cwe 只作补充

不一致时<b>标记冲突，而非静默选择</b>。
自动选择会把一个不确定的判断伪装成确定的结论。
"""

from __future__ import annotations

import re

from ohos_audit.core import Grounding

_CWE = re.compile(r"^CWE-(\d+)$", re.IGNORECASE)


def arbitrate(
    query_cwe: str,
    llm_cwe: str,
    advisory_cwe: str | None,
    *,
    finding_id: str,
    nvd_cwe: str | None = None,
) -> Grounding:
    """决定最终 CWE 并标注来源。

    公告 CWE 非空意味着 finding 已接地到官方 CVE，因此公告优先；否则
    使用 query tag，再退到 LLM。任何非空但非法的输入或有效来源之间的
    分歧都会置 ``needs_human_review``，避免静默掩盖数据质量问题。

    **NVD 与公告同级。** 两者都是按 CVE 查到的权威分类，所以排在
    query_tag 与 LLM 之前；公告在前是因为它是本项目直接对标的上游。
    加上 NVD 不是锦上添花——实测官方公告 **225 条里一条都没有写 CWE**，
    没有它，这一级对整份语料恒定为空。

    完成判据：不一致的条目全部进复核队列，没有静默采用某一级。
    """
    normalized_finding_id = finding_id.strip()
    if not normalized_finding_id:
        raise ValueError("CWE 仲裁需要非空 finding_id")

    raw_sources = (
        ("advisory", advisory_cwe or ""),
        ("nvd", nvd_cwe or ""),
        ("query_tag", query_cwe),
        ("llm", llm_cwe),
    )
    sources = [(source, _normalize_cwe(value)) for source, value in raw_sources]
    invalid_source = any(
        value.strip() and not cwe
        for (_, value), (_, cwe) in zip(raw_sources, sources, strict=True)
    )
    valid = [(source, cwe) for source, cwe in sources if cwe]

    if not valid:
        return Grounding(
            finding_id=normalized_finding_id,
            needs_human_review=invalid_source,
        )

    source, cwe = valid[0]
    distinct = {candidate for _, candidate in valid}
    return Grounding(
        finding_id=normalized_finding_id,
        cwe=cwe,
        cwe_source=source,
        needs_human_review=invalid_source or len(distinct) > 1,
    )


def _normalize_cwe(value: str) -> str:
    """Return a canonical CWE identifier or an empty string for invalid input."""
    match = _CWE.fullmatch(value.strip())
    return f"CWE-{match.group(1)}" if match else ""
