"""稳定性验证。

``verified`` 的前提是 N 次连续运行产生一致的签名。
赛题明确"PoC 的可复现性和稳定性会影响评分"。
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from ohos_audit.core import (
    DifferentialResult,
    SandboxError,
    Signature,
    StepContext,
    instrument,
)

from .channel_a.signature import parse_sanitizer_output
from .channel_b.differential import normalize_output
from .sandbox import SandboxResult


@instrument("L4", "verify_stability")
def verify_stability(
    ctx: StepContext,
    run_once: Callable[[], Any],
    runs: int,
    *,
    first: str = "",
) -> tuple[bool, int, list[str]]:
    """连续跑 N 次，签名完全一致才判稳定。

    返回 ``(是否稳定, 一致的运行次数, 各次签名)``。不稳定 → 标 flaky，不冒充 verified。

    ``first`` 是判据那一次运行的签名，必须一并纳入比较：只比对复跑的那几次，
    "第一次能得手、后面都不行"这种典型 flaky 会被判成稳定。
    """
    signatures: list[str] = [first] if first else []
    for _ in range(max(runs, 1)):
        try:
            signatures.append(signature_of(run_once()))
        except SandboxError as e:
            # 单次失败不当场放弃：它本身就是"不稳定"的证据，记空签名继续
            signatures.append("")
            ctx.degradations.record(
                error=f"{type(e).__name__}: {e}",
                fallback="poc_flaky",
                impact="稳定性验证中一次运行未能执行，该 PoC 不能被判 verified",
            )

    # 以判据那次为基准数一致次数：这才是"连续 N 次都成立"的语义。
    # 统计"有效信号数"会把"第一次得手、后面都不得手"算成 5 次可用，方向正好反了。
    baseline = signatures[0] if signatures else ""
    consistent = sum(1 for s in signatures if s == baseline) if baseline else 0
    stable = bool(baseline) and consistent == len(signatures)
    return stable, consistent, signatures


def signature_of(payload: Any) -> str:
    """把一次运行的结果压成可比较的签名字符串。空串 = 这次没有有效信号。"""
    if isinstance(payload, SandboxResult):
        signature = parse_sanitizer_output(payload.stderr or payload.stdout)
        return "" if signature is None else _render(signature)
    if isinstance(payload, Signature):
        return _render(payload)
    if isinstance(payload, DifferentialResult):
        if not payload.differs:
            return ""
        # sink_hit 是通道标记而非必要条件：探针插不上时，判据退化为纯差分，
        # 此时仍然有可比对的信号，不能因为没插桩就把每次运行都判成不稳定。
        vuln = normalize_output(payload.behavior_vulnerable)
        fixed = normalize_output(payload.behavior_fixed)
        return f"differs=1;sink_hit={int(payload.sink_hit)};{vuln}\n--\n{fixed}"
    return str(payload or "").strip()


def _render(signature: Signature) -> str:
    """把一份签名压成可比较的字符串。

    没有符号的签名**不能**按 ``err||None`` 渲染：那样两次崩在不同地方的
    run 会得到同一个串，``verify_stability`` 于是把"每次崩在不同处"读成
    "五次完全一致"——稳定性判据在这里不但失效，还会给出反向结论。
    改用崩溃点指纹（``模块+偏移``），同一个崩溃点仍然稳定，
    不同崩溃点则如实区分。
    """
    if not signature.symbolized:
        return f"{signature.error_type}|unsymbolized|{signature.raw_frame}"
    return f"{signature.error_type}|{signature.func}|{signature.line}"
