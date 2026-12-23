"""覆盖率自检 —— 诚实性披露。

第一性：这一节是<b>可信度的来源</b>。
声称 100% 覆盖但实际降级了一大片，一旦被发现损失更大。
主动标注未覆盖区域，反而提升报告可信度。
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from ohos_audit.core import Config, Degradation, DualVersionRate, PrecisionCoverage

from .schema import CoverageSelfCheck


def build(
    degradations: list[Degradation | dict[str, Any]],
    cfg: Config,  # noqa: ARG001 - kept in the public contract for policy expansion
    extra: dict[str, Any],
) -> CoverageSelfCheck:
    """Build the auditable facts used by the honesty section."""
    items = [
        item if isinstance(item, Degradation) else Degradation.model_validate(item)
        for item in degradations
    ]
    by_layer = Counter(item.layer for item in items)
    by_fallback = Counter(item.fallback for item in items)
    # 接线降级没有归属层，条数只有编排层数得准（它持有 ``self._wiring``）。
    # 这里不猜、也不从 ``stage`` 反推：注入值缺省时显式理解为"独立运行 L7"，
    # 那时本就没有接线，全部条目都是层业务降级。
    wiring = int(extra.get("wiring_degradations_total") or 0)
    wiring = min(max(wiring, 0), len(items))
    coverage = list(extra.get("coverage_rows") or [])
    verdicts = list(extra.get("verdicts") or [])
    pocs = list(extra.get("poc_results") or [])
    patches = list(extra.get("patch_results") or [])
    return CoverageSelfCheck(
        degradations_total=len(items),
        degradations_wiring=wiring,
        degradations_layers=len(items) - wiring,
        degradations_by_layer=dict(sorted(by_layer.items())),
        degradations_by_fallback=dict(sorted(by_fallback.items())),
        degraded_repos=sorted({item.repo for item in items if item.repo}),
        uncovered_cwes=sorted(
            {
                str(_value(row, "cwe"))
                for row in coverage
                if _value(row, "cwe")
                and (
                    not bool(_value(row, "has_rule", False))
                    or not bool(_value(row, "has_query", False))
                )
            },
            key=_cwe_key,
        ),
        uncertain_findings=sorted(
            str(_value(item, "finding_id"))
            for item in verdicts
            if str(_value(item, "decision")) == "uncertain"
        ),
        unverified_pocs=sorted(
            str(_value(item, "finding_id"))
            for item in pocs
            if str(_value(item, "status")) != "verified"
        ),
        unverified_patches=sorted(
            str(_value(item, "finding_id"))
            for item in patches
            if str(_value(item, "status")) != "verified"
        ),
        design_decisions=list(DESIGN_DECISIONS),
        # §L1 的两条判据值由编排层算好放进 payload（见 graph/pipeline.py）：
        # 判据 1 来自 L1 的 BuildLog，判据 3 由 L4 的样本现算。缺失时保持
        # None —— 本函数不做算术，更不替一个没算出来的判据填默认值。
        precision_coverage=_coerce(extra.get("precision_coverage"), PrecisionCoverage),
        dual_version_rate=_coerce(extra.get("dual_version_rate"), DualVersionRate),
    )


def render(
    degradations: list[Degradation | dict[str, Any]],
    cfg: Config,
    extra: dict[str, Any],
) -> str:
    """Render the coverage self-check without making inferred coverage claims."""
    result = build(degradations, cfg, extra)
    lines = [
        "## 覆盖率与诚实性自检",
        "",
        f"- 降级记录：{result.degradations_total} 条"
        f"（接线 {result.degradations_wiring} / 各层 {result.degradations_layers}）",
        f"- 未形成完整规则+查询覆盖的 CWE：{len(result.uncovered_cwes)} 个",
        f"- 待人工复核：{len(result.uncertain_findings)} 条",
        f"- 未验证 PoC：{len(result.unverified_pocs)} 条",
        f"- 未验证补丁：{len(result.unverified_patches)} 条",
        "",
        "",
        "> 「接线」指某层产物没能送达下游（下游会拿到空输入）；「各层」指层内"
        "自报的能力缺失。缺工具链的环境里接线降级会成片出现——把它们与层业务"
        "降级混成一个数，真正要紧的信号就被淹没了。",
        "",
        "### 降级明细",
        "",
    ]
    if result.degradations_by_fallback:
        lines.extend(
            f"- `{name}`：{count} 条"
            for name, count in result.degradations_by_fallback.items()
        )
    else:
        lines.append("- 本次没有记录到能力降级。")
    lines.extend(["", "### 未覆盖范围", ""])
    lines.append(
        "- CWE：" + ", ".join(result.uncovered_cwes)
        if result.uncovered_cwes
        else "- CWE：未发现规则/查询缺口。"
    )
    lines.append(
        "- 受降级影响的仓库：" + ", ".join(result.degraded_repos)
        if result.degraded_repos
        else "- 受降级影响的仓库：无具名仓库。"
    )
    lines.append(
        "- uncertain finding：" + ", ".join(result.uncertain_findings)
        if result.uncertain_findings
        else "- uncertain finding：无。"
    )
    lines.extend(["", "### 验收判据", ""])
    lines.extend(_render_criteria(result))
    lines.extend(["", "### 主动范围决定", ""])
    lines.extend(f"- {item}" for item in result.design_decisions)
    return "\n".join(lines) + "\n"


def _render_criteria(result: CoverageSelfCheck) -> list[str]:
    """§L1 判据 1 / 判据 3 的实测值。

    ``None`` 与"100%"必须区别对待：前者是"本次没有这个数"，后者是"都做到了"。
    把它们渲染成同一句话，这个章节就从诚实披露变成了粉饰。
    """
    lines: list[str] = []
    coverage = result.precision_coverage
    if coverage is None:
        lines.append(
            "- 精度档覆盖率（§L1 判据 1）：本次没有这个数——L1 未回填靶标表，"
            "不得据此宣称精度档已达标。"
        )
    else:
        verdict = "达标" if coverage.meets_target else "**未达标**"
        lines.append(
            f"- 精度档覆盖率（§L1 判据 1）：{coverage.rate:.0%}"
            f"（{len(coverage.achieved)}/{len(coverage.requested)} 个仓，"
            f"目标 {coverage.target:.0%}）—— {verdict}"
        )
        lines.append(f"  - {coverage.note}")

    rate = result.dual_version_rate
    if rate is None:
        lines.append(
            "- 双版本构建成功率（§L1 判据 3）：本次没有这个数——没有任何"
            "fix^/fix 双版本构建，不得把它读成 100%。"
        )
    else:
        verdict = "达标" if rate.meets_target else "**未达标**"
        lines.append(
            f"- 双版本构建成功率（§L1 判据 3）：{rate.rate:.0%}"
            f"（{rate.succeeded}/{rate.attempted} 对，目标 {rate.target:.0%}）—— {verdict}"
        )
        lines.append(f"  - {rate.note}")
        lines.extend(f"  - 失败样本：{failure}" for failure in rate.failures)
    return lines


def _value(item: Any, field: str, default: Any = "") -> Any:
    if isinstance(item, dict):
        return item.get(field, default)
    return getattr(item, field, default)


def _coerce[T](value: Any, model: type[T]) -> T | None:
    """payload 里的判据值可能是模型（流水线内）或 dict（单层测试）。

    ``None``/缺失一律返回 ``None``，绝不返回一个"空但达线"的默认值——
    那会把这个判据在报告里伪造成通过。
    """
    if value is None:
        return None
    if isinstance(value, model):
        return value
    return model.model_validate(value)


def _cwe_key(value: str) -> tuple[int, str]:
    try:
        return int(value.split("-", 1)[1]), value
    except (IndexError, ValueError):
        return 2**31 - 1, value


#: 必须出现在自检章节里的主动放弃项。
#: 第一性：把"主动放弃"和"没做到"分开陈述——前者是设计决定，后者是缺陷。
DESIGN_DECISIONS: tuple[str, ...] = (
    "内核态漏洞只检测、不提供 PoC：稳定复现需要完整可引导的内核镜像与可重现时序，"
    "工程量与用户态不在一个量级，而评分收益很小。",
    "三方库 CVE 扫描默认关闭：大量已知 CVE 容易被视为凑数，与误报负扣分的基调相冲。",
)
