"""差分检查器 —— 语义类漏洞唯一有效的 oracle。

语义类漏洞没有 sanitizer 信号（程序正常返回 0），但有一个更强、更便宜的判据：
补丁前后行为必须不同。两次相同 ⇒ 触发代码没打中根因，或这根本不是漏洞。
"""

from __future__ import annotations

import re
from pathlib import Path

from ohos_audit.core import DifferentialResult, StepContext, instrument

from ..errors import ProbeLost
from ..sandbox import Executor, SandboxResult, container_path, run_in_sandbox
from .instrument import verify_probe_present
from .variants import VariantPair

_SINK = re.compile(r"\[SINK_HIT\]\s*(\S+)")

#: 产物不在本机时，"探针丢失"与"没打中"分不开。这不是无结论，是证据强度下降。
FALLBACK_PROBE_UNVERIFIED = "probe_unverifiable"
#: 每次运行都变的内容 —— 比对前先抹平，否则永远"行为不同"
_VOLATILE = re.compile(r"0x[0-9a-fA-F]+|\b\d{6,}\b")


@instrument("L4", "differential_check")
def check_differential(
    ctx: StepContext,
    pair: VariantPair,
    args: list[str] | None = None,
    *,
    executor: Executor | None = None,
) -> DifferentialResult:
    """跑两个版本并比对行为，返回判据结果。

    ``sink_hit`` 以 fix^ 侧为准：修复版在守卫处就被拒绝，走不到 sink 是正常的。
    """
    if not pair.identical_env:
        return DifferentialResult(
            differs=False, sink_hit=False,
            detail="两次构建环境不一致，拒绝出结论（否则差异可能来自环境）",
        )

    vuln = _run(ctx, pair, pair.vulnerable_binary, args, executor)
    fixed = _run(ctx, pair, pair.fixed_binary, args, executor)

    hits_vuln = _hits_at_sink(extract_sink_hits(vuln), pair)
    hits_fixed = _hits_at_sink(extract_sink_hits(fixed), pair)

    if pair.instrumented and not hits_vuln and not hits_fixed:
        _check_probe_intact(ctx, pair)

    differs = behavior_key(vuln) != behavior_key(fixed)

    return DifferentialResult(
        differs=differs,
        sink_hit=bool(hits_vuln),
        # 存原始输出：回灌给模型与影响证明解析都要看原文，不是抹平后的指纹
        behavior_vulnerable=_clip(vuln.stdout),
        behavior_fixed=_clip(fixed.stdout),
        detail=(
            f"fix^ sink_hit={hits_vuln}；fix sink_hit={hits_fixed}；"
            f"{'行为不同，判据成立' if differs else '行为相同，未打中根因'}"
        ),
    )


def extract_sink_hits(result: SandboxResult) -> list[str]:
    """提取 SINK_HIT 标记（形如 ``file:line``）。空列表 = 未命中。"""
    return sorted(set(_SINK.findall(f"{result.stdout}\n{result.stderr}")))


def _hits_at_sink(hits: list[str], pair: VariantPair) -> list[str]:
    """只认打在本 finding 那个 sink 文件上的探针。

    探针是插在 sink 函数体里的，但"亮了一下"本身不足以证明路径真的经过了目标 ——
    插错位置、或 PoC 触发了同一文件里另一个函数，都会亮。
    """
    if not pair.sink_file:
        return hits
    want = Path(pair.sink_file).name
    return [h for h in hits if Path(h.rsplit(":", 1)[0]).name == want]


def _check_probe_intact(ctx: StepContext, pair: VariantPair) -> None:
    """两边都没亮时，先分清是探针丢了还是路径没走到 —— 混淆会埋没真实 PoC。

    二进制不在本机（构建发生在容器里）时查不了。这时既不能判"丢"，
    也不能静默当"没命中"，记一条降级让它在报告里可见。
    """
    if not Path(pair.vulnerable_binary).is_file():
        ctx.degradations.record(
            error=f"读不到构建产物：{pair.vulnerable_binary}",
            fallback=FALLBACK_PROBE_UNVERIFIED,
            impact="无法区分“探针丢失”与“没打中 sink”，本次判据只依据行为差分",
        )
        return
    if not verify_probe_present(pair.vulnerable_binary):
        raise ProbeLost(
            f"探针不在二进制里（symbol={pair.sink_symbol}）——插桩被内联或宏展开"
            f"吃掉了，也可能**这次构建根本没有插桩**（L1 的构建路线不带探针，"
            f"见降级明细 instrument_not_applied）；两种情况的处置不同，"
            f"都不能当作未命中"
        )


def behavior_key(result: SandboxResult) -> str:
    """把一次运行压成可比对的行为指纹。

    退出码进指纹：语义漏洞的"被拒绝"经常只体现在返回码上。
    地址与长数字先抹平，否则每次运行都"行为不同"。
    """
    flags = "".join(
        k for k, on in (("T", result.timed_out), ("O", result.oom)) if on
    )
    return f"exit={result.exit_code}{flags}\n{normalize_output(result.stdout)}"


def normalize_output(text: str) -> str:
    """抹平每次运行都会变的内容（地址、大数字）。"""
    return _VOLATILE.sub("?", (text or "").strip())


def _clip(text: str, limit: int = 4000) -> str:
    text = (text or "").strip()
    return text if len(text) <= limit else text[:limit] + "\n…（已截断）"


def _run(
    ctx: StepContext,
    pair: VariantPair,
    binary: str,
    args: list[str] | None,
    executor: Executor | None,
) -> SandboxResult:
    return run_in_sandbox(
        ctx, pair.image, container_path(binary, pair.image, pair.workdir or None),
        list(args or []),
        workdir=pair.workdir or None, executor=executor,
    )
