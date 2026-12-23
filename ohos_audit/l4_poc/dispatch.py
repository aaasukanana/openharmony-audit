"""通道分派 —— 确定性，无依赖，可以先写完并测完。

第一性：分派<b>不得交给 LLM</b>。理由有二：
  ① LLM 决策不可复现，违反赛题的稳定复现要求；
  ② 分派错误会让整类漏洞静默地走错通道，而且错得看不出来。

真实实现在 core.schemas.dispatch_channel —— 这里只是本层的再导出，
保持"L4 的入口都在 L4 包里"的可读性。
"""

from __future__ import annotations

from ohos_audit.core import Channel, Finding, PoCShape, dispatch_channel, select_shape


def dispatch(finding: Finding) -> Channel:
    """由 finding 的 CWE 确定性地选出验证通道。

    >>> from ohos_audit.core import Finding, Loc
    >>> f = Finding(finding_id="f", repo="r", query_id="q", cwe="CWE-416",
    ...             source=Loc(file="a", line=1), sink=Loc(file="a", line=2))
    >>> dispatch(f).value
    'A_fuzzing'
    """
    return dispatch_channel(finding.cwe)


def shape_of(finding: Finding) -> PoCShape:
    """由 finding 确定性地选出 PoC <b>形态</b>（与通道正交）。

    形态不是通道的别名：通道 A/B 决定 oracle，形态 1/2/3 决定复现规模。
    真实实现在 ``core.schemas.select_shape``，这里只是本层的再导出
    （与 ``dispatch`` 同一约定：L4 的入口都在 L4 包里）。

    >>> from ohos_audit.core import Finding, Loc
    >>> f = Finding(finding_id="f", repo="r", query_id="q", cwe="CWE-787",
    ...             source=Loc(file="a", line=1), sink=Loc(file="a", line=2))
    >>> shape_of(f).value
    'unit'
    """
    return select_shape(finding)
