"""Final human-readable report and SARIF 2.1.0 export."""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from ohos_audit.core import (
    FALLBACK_LLM_UNAVAILABLE,
    PRECISION_TARGET,
    Degradation,
    Finding,
    Grounding,
    HeuristicLeads,
    PatchResult,
    PoCResult,
    PrecisionCoverage,
    StepContext,
    TargetPlan,
    TriageVerdict,
    instrument,
)

from .schema import CoverageMatrix, PerformanceSummary
from .selfcheck import render as render_selfcheck


@instrument("L7", "generate_report")
def generate_report(ctx: StepContext, **payload) -> str:
    """产出符合赛题交付件 4 的完整报告。

    结构（六要素，缺一不可）：
      1. 执行摘要（漏洞总数、按严重级/CWE 分布、覆盖仓库数）
      2. 每条漏洞：
         ├─ 源码位置与内容
         ├─ 漏洞描述：CWE、触发条件、影响路径（source→sink 完整链）
         ├─ CVE 编号 + 匹配证据链        ← 无证据链的编号一律不出现
         ├─ PoC 源代码 + 运行说明 + 预期输出 + <b>验证状态</b>
         ├─ 影响的代码模块 / 功能模块 / 版本分支矩阵
         └─ 修复建议 + 补丁代码 + 验证结果
      3. 工具性能说明
      4. <b>覆盖率与粒度说明</b>

    The renderer is deterministic: it uses the immutable run context and sorted
    input records, never the wall clock.  Missing evidence is printed as missing
    instead of being guessed.
    """
    findings = _models(payload.get("findings"), Finding)
    verdicts = _by_id(_models(payload.get("verdicts"), TriageVerdict))
    groundings = _by_id(_models(payload.get("groundings"), Grounding))
    pocs = _by_id(_models(payload.get("poc_results"), PoCResult))
    patches = _by_id(_models(payload.get("patch_results"), PatchResult))
    degradations = _degradations(payload.get("degradations"))
    coverage = _coverage(payload.get("coverage_rows"))
    performance = _performance(payload.get("performance"))

    severities = Counter(str(item.severity) for item in findings)
    cwes = Counter(item.cwe or "未标注" for item in findings)
    repos = sorted({item.repo for item in findings})
    backed = sum(
        bool(g := groundings.get(item.finding_id)) and g.evidence.is_backed()
        for item in findings
    )
    verified_pocs = sum(
        str(item.status) == "verified" for item in pocs.values()
    )
    verified_patches = sum(
        str(item.status) == "verified" for item in patches.values()
    )
    lines = [
        "# OpenHarmony 漏洞审计报告",
        "",
        "## 执行摘要",
        "",
        f"- 运行分支：`{ctx.run.branch}`",
        f"- 配置摘要：`{ctx.run.config_hash or ctx.cfg.stable_hash()}`",
        f"- 漏洞候选：{len(findings)} 条；覆盖仓库：{len(repos)} 个",
        f"- 有证据的 CVE 映射：{backed} 条",
        f"- 已验证 PoC：{verified_pocs} 条；已验证补丁：{verified_patches} 条",
        f"- 严重级分布：{_counts(severities)}",
        f"- CWE 分布：{_counts(cwes)}",
        *_executive_extras(findings, degradations, payload),
        "",
        "## 漏洞明细",
        "",
    ]
    if not findings:
        lines.append(
            "本次没有收到 finding；这不等价于仓库无漏洞，请结合末尾覆盖率自检判断。"
        )
    for finding in sorted(findings, key=lambda item: item.finding_id):
        lines.extend(
            _finding_markdown(
                ctx,
                finding,
                verdicts.get(finding.finding_id),
                groundings.get(finding.finding_id),
                pocs.get(finding.finding_id),
                patches.get(finding.finding_id),
            )
        )
    lines.extend(_leads_markdown(payload.get("heuristic_leads")))
    lines.extend(_performance_markdown(performance))
    lines.extend(_coverage_markdown(coverage))
    lines.append(
        render_selfcheck(
            degradations,
            ctx.cfg,
            {
                "coverage_rows": coverage.rows,
                "verdicts": list(verdicts.values()),
                "poc_results": list(pocs.values()),
                "patch_results": list(patches.values()),
                # §L1 判据 1/3 的实测值随 payload 进来（编排层算好，见
                # graph/pipeline.py）。不接着传，这两个数就只进 JSON 产物、
                # 不进人读的报告——而报告才是判据的最终读者。
                "precision_coverage": payload.get("precision_coverage"),
                "dual_version_rate": payload.get("dual_version_rate"),
                # 接线/各层的拆分同理，而且后果更隐蔽：这个数只有编排层数得准
                # （它持有 ``self._wiring``），漏转发时缺省值是 0，于是接线降级
                # 被**静默**算进"各层"——同一轮里 JSON 产物写 `接线 4 / 各层 10`、
                # 交付给人的 reports/audit-report.md 写 `接线 0 / 各层 14`，
                # 两份东西在同一份交付里、口径不同，且没有任何一处报错。
                # **只转发，不在这里另算**：report.py 手上没有接线记录，按
                # ``stage`` 反推会得到一个看着合理的错数（见 selfcheck.build）。
                "wiring_degradations_total": payload.get("wiring_degradations_total"),
            },
        ).rstrip()
    )
    return "\n".join(lines).rstrip() + "\n"


@instrument("L7", "generate_sarif")
def generate_sarif(ctx: StepContext, **payload) -> dict[str, Any]:  # noqa: ARG001
    """Export findings as deterministic SARIF 2.1.0 with L3-L6 evidence."""
    findings = _models(payload.get("findings"), Finding)
    verdicts = _by_id(_models(payload.get("verdicts"), TriageVerdict))
    groundings = _by_id(_models(payload.get("groundings"), Grounding))
    pocs = _by_id(_models(payload.get("poc_results"), PoCResult))
    patches = _by_id(_models(payload.get("patch_results"), PatchResult))
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for finding in sorted(findings, key=lambda item: item.finding_id):
        rule_id = finding.query_id or f"openharmony/{finding.cwe or 'unknown'}"
        rules.setdefault(
            rule_id,
            {
                "id": rule_id,
                "name": rule_id.replace("/", "_"),
                "shortDescription": {
                    "text": f"OpenHarmony {finding.cwe or 'security finding'}"
                },
                "properties": {"tags": [finding.cwe] if finding.cwe else []},
            },
        )
        grounding = groundings.get(finding.finding_id)
        poc = pocs.get(finding.finding_id)
        patch = patches.get(finding.finding_id)
        verdict = verdicts.get(finding.finding_id)
        props: dict[str, Any] = {
            "findingId": finding.finding_id,
            "repo": finding.repo,
            "cwe": finding.cwe,
            "analysisTier": finding.tier,
            "pathComplete": finding.path_complete,
            "triage": str(verdict.decision) if verdict else "missing",
            "pocStatus": str(poc.status) if poc else "missing",
            "patchStatus": str(patch.status) if patch else "missing",
        }
        # 差分锚定的 finding 是"复现已知 CVE"，不是"工具发现"。``analysisTier``
        # 已经把它与 precision 隔开，但一个档位名要人自己去查含义；这里补一句
        # 话，让机器可读的那一份也**不可能**被误读成分析产出。
        if finding.tier == "diff":
            props["reproduction"] = (
                "diff-anchor: 靶点由 fix^/fix 快照的补丁差分给出，非 CodeQL 分析结论"
            )
        if grounding and grounding.evidence.is_backed() and grounding.cve_id:
            props["cve"] = grounding.cve_id
            props["cveEvidence"] = grounding.evidence.model_dump(mode="json")
        # 判据本身也要进机器可读的那一份：只有 ``pocStatus`` 时，"差分 passed"
        # 与"差分 not_applicable（压根没 fix 快照，什么都没证明）"在 SARIF 里
        # 长得一模一样。人读的 Markdown 与机器读的 SARIF 不能各说一套。
        if poc is not None:
            criterion: dict[str, Any] = {}
            if poc.harness_differential is not None:
                criterion["harnessDifferential"] = str(
                    poc.harness_differential.verdict
                )
            if poc.signature_check is not None:
                criterion["signatureCheckMatched"] = poc.signature_check.matched
            if poc.differential is not None:
                criterion["channelBDifferential"] = poc.differential.differs
            if criterion:
                props["pocCriterion"] = criterion
        result: dict[str, Any] = {
            "ruleId": rule_id,
            "level": _sarif_level(str(finding.severity)),
            "message": {
                "text": (
                    f"{finding.cwe or 'Security finding'} at "
                    f"{finding.sink.file}:{finding.sink.line} ({finding.finding_id})"
                )
            },
            "locations": [_sarif_location(finding.repo, finding.sink)],
            "properties": props,
        }
        flow = finding.path or [finding.source, finding.sink]
        result["codeFlows"] = [
            {
                "threadFlows": [
                    {
                        "locations": [
                            {"location": _sarif_location(finding.repo, loc)}
                            for loc in flow
                        ]
                    }
                ]
            }
        ]
        results.append(result)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "openharmony-vuln-audit",
                        "informationUri": "https://github.com/aaasukanana/openharmony-audit",
                        "rules": [rules[key] for key in sorted(rules)],
                    }
                },
                "results": results,
            }
        ],
    }


def _finding_markdown(
    ctx: StepContext,
    finding: Finding,
    verdict: TriageVerdict | None,
    grounding: Grounding | None,
    poc: PoCResult | None,
    patch: PatchResult | None,
) -> list[str]:
    path = finding.path or [finding.source, finding.sink]
    lines = [
        "",
        f"### {finding.finding_id}",
        "",
        f"- 仓库：`{finding.repo}`",
        f"- 规则：`{finding.query_id}`；CWE：`{finding.cwe or '未标注'}`；严重级：`{finding.severity}`",
        f"- source：`{_loc(finding.source)}`",
        f"- sink：`{_loc(finding.sink)}`",
        f"- 分析档位：`{finding.tier}`；路径完整：{'是' if finding.path_complete else '否'}",
        f"- L3 判定：`{verdict.decision if verdict else '缺失'}`"
        + (f"（置信度 {verdict.confidence:.2f}）" if verdict else ""),
        "",
        "#### 触发路径",
        "",
    ]
    lines.extend(f"{index}. `{_loc(loc)}`" for index, loc in enumerate(path, 1))
    if grounding and grounding.cve_id and grounding.evidence.is_backed():
        lines.extend(
            [
                "",
                "#### CVE 与证据",
                "",
                f"- CVE：`{grounding.cve_id}`",
                f"- commit：`{grounding.evidence.commit_hash or '无'}`",
                f"- advisory：{grounding.evidence.advisory_url or '无'}",
                f"- 匹配特征：{grounding.evidence.matched_feature or '无'}",
            ]
        )
    else:
        lines.extend(["", "#### CVE 与证据", "", "未获得可核验的 CVE 证据，报告不输出 CVE 编号。"])
    lines.extend(["", "#### PoC 与影响证明", ""])
    if poc:
        lines.extend(
            [
                f"- 状态：`{poc.status}`；通道：`{poc.channel}`；稳定复跑：{poc.stable_runs}",
                f"- 交付目录：`{poc.poc_dir or '无'}`",
                f"- 影响证明：{poc.impact_proof or '缺失'}",
            ]
        )
        lines.extend(_poc_criteria(poc))
        lines.extend(_poc_sources(ctx, poc))
    else:
        lines.append("未收到 PoC 结果，不能声称该候选已被执行验证。")
    lines.extend(["", "#### 影响版本", ""])
    if grounding and grounding.impact_matrix:
        lines.extend(["| 分支/标签 | 受影响 | 版本范围 | 固定提交 | 依据 |", "| --- | --- | --- | --- | --- |"])
        for row in grounding.impact_matrix:
            lines.append(
                f"| {_cell(row.branch)} | {'是' if row.affected else '否'} | "
                f"{_cell(row.version_range)} | `{row.ref_commit or '未知'}` | {_cell(row.basis)} |"
            )
    else:
        lines.append("没有可复现的分支影响矩阵。")
    lines.extend(["", "#### 修复与验证", ""])
    if patch:
        detail = patch.verification.detail if patch.verification else "缺失"
        lines.extend(
            [
                f"- 状态：`{patch.status}`；尝试次数：{patch.attempts}；改动行数：{patch.line_count}",
                f"- 验证：{detail}",
            ]
        )
        if patch.patch:
            lines.extend(["", "```diff", _safe_fence(patch.patch), "```"])
    else:
        lines.append("未收到补丁结果。")
    return lines


def _signature_text(signature: object | None) -> str:
    """sanitizer 签名三元组的一行文本。``None`` 是"没有"，不是"空"。"""
    if signature is None:
        return "无"
    error_type = getattr(signature, "error_type", "") or "未知类型"
    func = getattr(signature, "func", "") or "未知函数"
    line = getattr(signature, "line", None)
    return f"{error_type} @ {func}" + (f":{line}" if line is not None else "")


def _poc_criteria(poc: PoCResult) -> list[str]:
    """把这条 PoC <b>是被什么证明的</b>印出来。

    第一性：差分升为通道 A 的一级判据之后，"这条 PoC 到底靠什么成立"就成了
    读者判断可信度的唯一入口。此前这一节只印 status / channel / stable_runs /
    poc_dir / impact_proof —— 于是三种**完全不同**的情形在报告里长得一模一样：

      · 差分 ``passed``（真被证明）；
      · 差分 ``failed``（被证明**不**成立）；
      · 差分 ``not_applicable``（压根没有 fix 快照，什么都没证明）。

    而 ``not_applicable`` 恰恰是最容易被读成"通过"的那一种。这正是本项目
    反复要避免的那类错误（让没做到看起来像做到了）—— 判据升级了却不在
    报告里出现，等于升级只发生在产物里。

    行容差那一条**照印但标明是辅助信号**：它与差分证明的不是同一件事
    （见 ``core.schemas.SignatureCheck``），把两者并列而不加区分，读者就会
    拿"行号对上了"去替"修复真的关掉了这个崩溃"背书。
    """
    lines: list[str] = []
    if poc.expected_signature is not None or poc.actual_signature is not None:
        lines.append(
            f"- 期望签名：`{_signature_text(poc.expected_signature)}`；"
            f"实际签名：`{_signature_text(poc.actual_signature)}`"
        )
    if poc.harness_differential is not None:
        diff = poc.harness_differential
        lines.append(
            f"- **差分判据（通道 A 一级）**：`{diff.verdict}` —— "
            f"fix^ 快照崩溃：{'是' if diff.vuln_crashed else '否'}；"
            f"fix 快照崩溃：{'是' if diff.fixed_crashed else '否'}"
        )
        if diff.vuln_snapshot or diff.fixed_snapshot:
            lines.append(
                f"  - 两侧快照：`{diff.vuln_snapshot or '无'}` → "
                f"`{diff.fixed_snapshot or '无'}`"
            )
        if diff.fixed_signature is not None:
            lines.append(
                f"  - 修复版崩在：`{_signature_text(diff.fixed_signature)}`"
            )
        if diff.detail:
            lines.append(f"  - 说明：{diff.detail}")
    if poc.signature_check is not None:
        check = poc.signature_check
        lines.append(
            f"- 行容差（**辅助信号**，不构成一级判据）："
            f"{'命中' if check.matched else '未命中'}（±{check.tolerance} 行）"
        )
        if check.detail:
            lines.append(f"  - 说明：{check.detail}")
    if poc.differential is not None:
        differential = poc.differential
        lines.append(
            f"- **差分判据（通道 B）**：行为"
            f"{'不同' if differential.differs else '相同'}；"
            f"sink 探针：{'命中' if differential.sink_hit else '未命中'}"
        )
        if differential.behavior_vulnerable or differential.behavior_fixed:
            lines.append(
                f"  - fix^ 行为：`{differential.behavior_vulnerable or '无'}`；"
                f"fix 行为：`{differential.behavior_fixed or '无'}`"
            )
        if differential.detail:
            lines.append(f"  - 说明：{differential.detail}")
    if not lines:
        lines.append(
            "- 未记录任何判据（既无差分也无签名比对）—— **不得据此认定已验证**。"
        )
    return lines


def _poc_sources(ctx: StepContext, poc: PoCResult) -> list[str]:
    if not poc.poc_dir:
        return []
    root = (Path(ctx.workspace.run_dir) / poc.poc_dir).resolve()
    run_root = Path(ctx.workspace.run_dir).resolve()
    if not root.is_relative_to(run_root) or not root.is_dir():
        return ["- PoC 源文件不可读取或路径越界。"]
    allowed = {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".py", ".sh"}
    files = sorted(path for path in root.iterdir() if path.is_file() and path.suffix.lower() in allowed)
    lines: list[str] = []
    for path in files:
        try:
            source = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            continue
        suffix = path.suffix.lstrip(".") or "text"
        lines.extend(["", f"`{path.name}`：", "", f"```{suffix}", _safe_fence(source[:32768]), "```"])
    return lines


def _performance_markdown(summary: PerformanceSummary) -> list[str]:
    lines = [
        "",
        "## 工具性能",
        "",
        f"- 埋点记录：{summary.records}",
        f"- 记录区间墙钟时间之和：{summary.total_wall_s:.4f}s（区间可能嵌套或重叠，不冒充端到端耗时）",
        f"- CPU 时间之和：{summary.total_cpu_s:.4f}s",
        f"- 峰值 RSS：{summary.peak_rss_mb:.2f} MiB"
        + ("" if summary.memory_measurements_available else "（当前平台不可用）"),
        f"- LLM：{summary.llm.tokens} tokens / ${summary.llm.cost_usd:.6f}",
        "",
        "| 层 | 步骤 | 调用 | 墙钟时间(s) | 峰值 RSS(MiB) |",
        "| --- | --- | ---: | ---: | ---: |",
    ]
    lines.extend(
        f"| {item.layer} | {_cell(item.stage)} | {item.invocations} | {item.wall_time_s:.4f} | {item.peak_rss_mb:.2f} |"
        for item in summary.bottlenecks
    )
    return lines


def _coverage_markdown(matrix: CoverageMatrix) -> list[str]:
    lines = [
        "",
        "## CWE 覆盖矩阵",
        "",
        "| CWE | 规则 | 查询 | 基准正样本 | 本轮命中 | 缺口优先级 |",
        "| --- | --- | --- | ---: | ---: | ---: |",
    ]
    lines.extend(
        f"| {row.cwe} | {'是' if row.has_rule else '否'} | {'是' if row.has_query else '否'} | "
        f"{row.bench_hits} | {row.real_hits} | {row.gap_priority:g} |"
        for row in matrix.rows
    )
    return lines


def _executive_extras(
    findings: list[Finding],
    degradations: list[Degradation],
    payload: Mapping[str, Any],
) -> list[str]:
    """执行摘要里"有没有真跑成"的一级指标 —— 与产出量并列。

    第一性：执行摘要此前只报**产出量**（多少条 finding / 覆盖多少仓 / 多少条
    PoC）。真实语料上这些数并不难看（506 条 finding），但 finding 全部来自
    广度档、模型从未接入——产出量把"这一轮其实没跑成"盖住了。这里补上三条
    **能力口径**的事实：finding 的档位分布、精度档覆盖、模型缺席的具名原因。
    缺数据时如实写"本次没有这个数"，绝不编一个 100%。
    """
    lines = [f"- 分析档位分布：{_counts(Counter(item.tier for item in findings))}"]

    coverage = _precision_tier_coverage(findings, payload)
    if coverage is None:
        lines.append(
            "- 精度档覆盖（findings 口径）：本次没有这个数——靶标表与 §L1 判据 1 "
            "都缺失，无法确定哪些仓计划进精度档"
        )
    else:
        verdict = "达标" if coverage.meets_target else "**未达标**"
        lines.append(
            f"- 精度档覆盖（findings 口径）：{coverage.rate:.0%}"
            f"（{len(coverage.achieved)}/{len(coverage.requested)} 个仓，"
            f"目标 {coverage.target:.0%}）—— {verdict}"
        )
        lines.append(f"  - {coverage.note}")

    # 模型缺席的**原因**：只报 fallback 计数（自检章节那一条）看不出"没配 key /
    # 没装 langchain / 模型名错 / 配额耗尽"这四种修法不同的故障的差别，
    # 而 reason 正是要在这里被读到。
    reasons = [
        f"{item.layer}：{item.error}"
        for item in degradations
        if item.fallback == FALLBACK_LLM_UNAVAILABLE
    ]
    if reasons:
        lines.append(f"- LLM 未接入（{len(reasons)} 处）：" + "；".join(reasons))
    return lines


def _precision_tier_coverage(
    findings: list[Finding], payload: Mapping[str, Any]
) -> PrecisionCoverage | None:
    """精度档覆盖率（findings 口径）。

    口径：**计划进精度档的仓里，有几个真的产出了精度档的 finding**。
    分母 = ``target_plans`` 里 ``precision_tier`` 为真的仓（``l1.precision_tier_top_n``
    正是这个清单的上限，与 §L1 判据 1 的 ``requested`` 同源）；分子 = 这些仓里
    至少产出一条 ``tier == "precision"`` finding 的。

    第一性：§L1 判据 1 的 ``precision_coverage`` 量的是"L1 有没有把仓**建成**
    精度档库"，读数来自 L1 的 BuildLog，且真实语料上常常**缺失**（L1 未回填
    靶标表时 ``coverage`` 为 None）——于是"精度档全军覆没"这件事在报告里既没
    数字也没句子，只剩自检章节一句"本次没有这个数"。本指标从**最终产物**
    （finding 的 ``tier``）反查同一件事，回答一个不同的、读者真会问的问题：
    计划进精度档的那些仓，有几个真的给出了精度档结论。

    分母未知（靶标表与 §L1 判据 1 都缺失）时返回 ``None`` —— 不替一个没算出来
    的数填默认值。**有**靶标表但计划进精度档的仓一个都没有时返回 0.0 而非
    None：那是一个真实且值得单独说出来的事实（本轮压根没计划跑精度档），
    与"没有这个数"是两回事，混在一起会把前者也读成"算不出来"。
    """
    plans = _models(payload.get("target_plans"), TargetPlan)
    requested = sorted({plan.repo for plan in plans if plan.precision_tier})
    if not plans:
        # 只有在靶标表**整张缺失**时才退回 §L1 判据 1 的值（与靶标表同源，
        # 都是 ``TargetPlan.precision_tier``）；两者都没有就不编一个数出来。
        # 有靶标表却一张都没计划进精度档，是下面那条 0.0 的事实，不是缺口。
        fallback = payload.get("precision_coverage")
        if fallback is None:
            return None
        if not isinstance(fallback, PrecisionCoverage):
            fallback = PrecisionCoverage.model_validate(fallback)
        requested = sorted(fallback.requested)

    if not requested:
        return PrecisionCoverage(
            requested=[],
            achieved=[],
            rate=0.0,
            target=PRECISION_TARGET,
            meets_target=False,
            note="L0 未推荐任何精度档仓库；精度档覆盖无从谈起，不得据此宣称精度档达成",
        )

    wanted = set(requested)
    achieved = sorted(
        {
            item.repo
            for item in findings
            if item.repo in wanted and item.tier == "precision"
        }
    )
    rate = len(achieved) / len(requested)
    meets = rate >= PRECISION_TARGET
    if meets:
        note = (
            f"计划进精度档的 {len(requested)} 个仓里 {len(achieved)} 个产出了精度档 "
            f"finding，达到判据 {PRECISION_TARGET:.0%}"
        )
    else:
        note = (
            f"计划进精度档的 {len(requested)} 个仓里只有 {len(achieved)} 个产出了"
            f"精度档 finding，低于判据 {PRECISION_TARGET:.0%}；其余仓的 finding 停在"
            "广度档，不具备「可生成 PoC」的条件"
        )
    return PrecisionCoverage(
        requested=requested,
        achieved=achieved,
        rate=rate,
        target=PRECISION_TARGET,
        meets_target=meets,
        note=note,
    )


def _models(raw: Any, model: type) -> list:
    return [item if isinstance(item, model) else model.model_validate(item) for item in (raw or [])]


def _by_id(items: Iterable[Any]) -> dict[str, Any]:
    return {str(item.finding_id): item for item in items}


def _degradations(raw: Any) -> list[Degradation]:
    return _models(raw, Degradation)


def _coverage(raw: Any) -> CoverageMatrix:
    if isinstance(raw, CoverageMatrix):
        return raw
    if isinstance(raw, dict) and "rows" in raw:
        return CoverageMatrix.model_validate(raw)
    return CoverageMatrix(rows=list(raw or []))


def _performance(raw: Any) -> PerformanceSummary:
    if isinstance(raw, PerformanceSummary):
        return raw
    return PerformanceSummary.model_validate(raw or {})


def _loc(loc: Any) -> str:
    return f"{loc.file}:{loc.line}" + (f" ({loc.func})" if loc.func else "")


def _counts(values: Counter[str]) -> str:
    return "、".join(f"{key}={values[key]}" for key in sorted(values)) or "无"


def _cell(value: Any) -> str:
    return str(value or "").replace("|", "\\|").replace("\n", " ")


def _safe_fence(value: str) -> str:
    return value.replace("```", "``\\`").rstrip()


def _sarif_level(severity: str) -> str:
    return {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}.get(severity, "warning")


def _sarif_location(repo: str, loc: Any) -> dict[str, Any]:
    path = str(loc.file).replace("\\", "/").lstrip("/")
    uri = f"{repo}/{path}" if repo and not path.startswith(f"{repo}/") else path
    region: dict[str, Any] = {"startLine": max(1, int(loc.line))}
    if loc.code:
        region["snippet"] = {"text": loc.code}
    return {"physicalLocation": {"artifactLocation": {"uri": uri}, "region": region}}


def serialize_sarif(payload: dict[str, Any]) -> str:
    """Canonical JSON representation used by the content-addressed store."""
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2) + "\n"


def _leads_markdown(raw: Any) -> list[str]:
    if raw is None:
        return []
    leads = raw if isinstance(raw, HeuristicLeads) else HeuristicLeads.model_validate(raw)
    lines = ["", "## 启发式线索（待复核）", "",
             f"共 {len(leads.items)} 条，扫描 {leads.files_scanned} 个源码文件。"
             "这些线索不计入漏洞、CVE 命中或已验证 PoC 数量。"]
    if leads.truncated or leads.issues:
        lines.append("扫描存在省略或读取失败，完整范围见 l2_heuristic_leads 产物。")
    lines.extend(["", "| 机制 | 位置 | 复核方向 |", "|---|---|---|"])
    for lead in leads.items[:50]:
        lines.append(f"| {_cell(lead.mechanism)} | "
                     f"{_cell(lead.repo + '/' + lead.location.file)}:{lead.location.line} | "
                     f"{_cell(lead.rationale)} |")
    if len(leads.items) > 50:
        lines.append("正文展示前 50 条，其余见独立 JSON 产物。")
    return lines
