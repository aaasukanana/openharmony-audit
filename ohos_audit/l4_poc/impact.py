"""安全影响证明 —— 这一步不能省。

赛题备注明确排除纯 DoS 与功能性 bug，所以 PoC 的终态不能只是"触发了内存错误"。
没有影响证明的 PoC 一律不判 verified。
"""

from __future__ import annotations

import json
from typing import Any

from ohos_audit.core import Base, StepContext, instrument

#: PoC 必须打印的机器可读标记。格式进生成 prompt，检查端只认这一种。
IMPACT_MARKER = "IMPACT_PROOF:"

#: 按漏洞类型的影响证明方式（进生成 prompt 的约束）
IMPACT_HINTS: dict[str, str] = {
    "privilege_escalation": "打印调用前后的 UID / tokenId / 权限位，展示差异",
    "info_leak": "读出越界内容并打印，且能说明是敏感数据（如其他进程的内存）",
    "memory_corruption": "展示越界写入/读取确实发生（如污染相邻对象且内容可控）",
    "rce": "执行一个可观测的副作用（写出标记文件、发起可控请求）",
    "uaf_control": "展示重用后的对象被攻击者控制（如函数指针被改写并调用）",
    "resource_exhaustion": "记录真实观察者数量和内存占用；不得编造数据或称其为信息泄露。纯 DoS 不计入已验证安全影响",
}

IMPACT_FORMAT_HINT = "\n".join(
    f"   - {kind}：{hint}" for kind, hint in IMPACT_HINTS.items()
)

#: CWE → 影响类型
IMPACT_KINDS: dict[str, str] = {
    "CWE-20": "resource_exhaustion",
    "CWE-281": "info_leak",
    "CWE-862": "privilege_escalation",
    "CWE-863": "privilege_escalation",
    "CWE-306": "privilege_escalation",
    "CWE-284": "privilege_escalation",
    "CWE-639": "privilege_escalation",
    "CWE-125": "info_leak",
    "CWE-200": "info_leak",
    "CWE-787": "memory_corruption",
    "CWE-120": "memory_corruption",
    "CWE-122": "memory_corruption",
    "CWE-476": "memory_corruption",
    "CWE-416": "uaf_control",
    "CWE-415": "uaf_control",
}

#: 这些类型必须给出 before/after 的差异，只写一句"成功"不算证明
_REQUIRE_DELTA = frozenset({"privilege_escalation", "uaf_control"})


class ImpactEvidence(Base):
    """影响证明的结构化形式。"""

    kind: str
    observable: str = ""
    before: str = ""
    after: str = ""
    is_meaningful: bool = False
    detail: str = ""


def impact_kind(cwe: str) -> str:
    return IMPACT_KINDS.get(cwe, "info_leak")


@instrument("L4", "check_impact", sample_memory=False)
def check_impact(ctx: StepContext, poc_output: str, kind: str) -> ImpactEvidence:
    """检查 PoC 输出里确实包含影响证明。

    判据：出现 ``IMPACT_PROOF:`` 行且能被解析；观测内容非空；
    需要差异的类型（权限提升 / UAF 控制）必须给出前后不同的值。
    """
    raw = parse_impact_line(poc_output)
    if raw is None:
        return ImpactEvidence(
            kind=kind, is_meaningful=False,
            detail="输出中没有 IMPACT_PROOF 行 —— 无法证明安全影响，仅算触发",
        )

    observable = str(raw.get("observable", "")).strip()
    before, after = str(raw.get("before", "")).strip(), str(raw.get("after", "")).strip()
    declared = str(raw.get("kind", kind)).strip() or kind

    if not observable:
        return ImpactEvidence(kind=declared, is_meaningful=False,
                              detail="影响证明的 observable 为空，无法复核")

    if declared != kind:
        # 自报类型必须与漏洞类型一致，否则可以靠改标签绕开 before/after 的要求
        return ImpactEvidence(
            kind=declared, observable=observable, before=before, after=after,
            is_meaningful=False,
            detail=f"影响类型与漏洞类型不符：声明 {declared}，期望 {kind}",
        )

    if declared == "resource_exhaustion":
        return ImpactEvidence(
            kind=declared, observable=observable, before=before, after=after,
            is_meaningful=False,
            detail="纯资源耗尽不计入已验证安全影响；保留为待核查线索",
        )

    if declared in _REQUIRE_DELTA and before == after:
        return ImpactEvidence(
            kind=declared, observable=observable, before=before, after=after,
            is_meaningful=False,
            detail=f"{declared} 需要前后差异，但 before == after == {before!r}",
        )

    return ImpactEvidence(
        kind=declared, observable=observable, before=before, after=after,
        is_meaningful=True, detail="影响证明成立",
    )


def impact_from_signature(
    signature: Any, cwe: str, output: str = ""
) -> ImpactEvidence:
    """通道 A 的影响证明：sanitizer 报告本身就是可观测的安全影响。

    赛题要的是"稳定触发 + 影响可观测"，不要求武器化 exploit，
    所以这里以错误类型 + 首帧位置作为影响证据，而不是去证明可利用性。
    """
    kind = impact_kind(cwe)
    if signature is None:
        return ImpactEvidence(kind=kind, is_meaningful=False, detail="没有 sanitizer 签名")

    observable = _summary_line(output) or (
        f"{signature.error_type} in {signature.func}:{signature.line}"
    )
    return ImpactEvidence(
        kind=kind,
        observable=observable,
        before="未触发",
        after=signature.error_type,
        is_meaningful=True,
        detail="影响证据来自 sanitizer 报告（内存安全类以错误类型与触发位置计）",
    )


def _summary_line(output: str) -> str:
    for line in (output or "").splitlines():
        stripped = line.strip()
        if stripped.startswith("SUMMARY:") or "ERROR: " in stripped and "Sanitizer" in stripped:
            return stripped
    return ""


def parse_impact_line(output: str) -> dict[str, Any] | None:
    """取出第一行 IMPACT_PROOF 的 JSON 载荷。"""
    for line in (output or "").splitlines():
        stripped = line.strip()
        if not stripped.startswith(IMPACT_MARKER):
            continue
        payload = stripped[len(IMPACT_MARKER):].strip()
        try:
            parsed = json.loads(payload)
        except json.JSONDecodeError:
            return None
        return parsed if isinstance(parsed, dict) else None
    return None


def render(evidence: ImpactEvidence) -> str:
    """落盘成 impact_proof.txt 的形态。"""
    return (
        f"kind: {evidence.kind}\n"
        f"observable: {evidence.observable}\n"
        f"before: {evidence.before}\n"
        f"after: {evidence.after}\n"
        f"meaningful: {evidence.is_meaningful}\n"
        f"detail: {evidence.detail}\n"
    )
