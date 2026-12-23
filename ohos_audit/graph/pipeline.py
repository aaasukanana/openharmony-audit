"""主流水线的顺序执行版。

第一性：<b>先用顺序版跑通，再考虑并发与图。</b>
LangGraph 带来的是断点续跑与 fan-out，不是"能不能跑"。
把顺序版先写出来，有两个实际好处：
  ① 不装 langgraph 也能开发和调试（降低上手门槛）
  ② 它是 LangGraph 版的<b>参照实现</b>——两条路径结果不一致时，先怀疑图
"""

from __future__ import annotations

import hashlib
import re
import shutil
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ohos_audit.core import (
    FALLBACK_CONTEXT_MISSING,
    FALLBACK_PIPELINE_STAGE_CRASHED,
    IMPACT_CONTEXT_MISSING,
    IMPACT_PIPELINE_STAGE_CRASHED,
    Channel,
    Config,
    ContextBundle,
    Degradation,
    DegradationLog,
    DegradationTally,
    DualVersionSamples,
    Finding,
    HeuristicLeads,
    PrecisionCoverage,
    RunContext,
    RunManifest,
    SignatureCheck,
    StepContext,
    StepMetrics,
    StepResult,
    SuppressionTable,
    TargetedScanPlan,
    TargetTable,
    Workspace,
    build_manifest,
    dual_version_rate,
    final_degradations,
    save_manifest,
    tally_degradations,
)
from ohos_audit.l0_attack_surface import main as l0
from ohos_audit.l0_attack_surface.main import PriorEvidence
from ohos_audit.l0_attack_surface.schema import CoverageMatrix as L0CoverageMatrix
from ohos_audit.l1_build import main as l1
from ohos_audit.l1_build.context import build_context
from ohos_audit.l1_build.schema import BuildLog, BuildResults
from ohos_audit.l2_dataflow import AnalysisInputs
from ohos_audit.l2_dataflow import main as l2
from ohos_audit.l2_dataflow.database import db_path as l2_db_path
from ohos_audit.l2_dataflow.filter import apply_filter, enforce_finding_budget
from ohos_audit.l2_dataflow.querypack import default_catalog
from ohos_audit.l2_dataflow.schema import DiffAnchor, DiffAnchorRoots, Findings
from ohos_audit.l3_triage import main as l3
from ohos_audit.l3_triage.backfill import backfill
from ohos_audit.l3_triage.schema import Verdicts
from ohos_audit.l3_triage.suppress import TABLE_KIND
from ohos_audit.l4_poc import main as l4
from ohos_audit.l4_poc.channel_a.harness import CORROBORATION_OPT_LEVEL
from ohos_audit.l4_poc.channel_a.harness import OPT_LEVEL as HARNESS_OPT_LEVEL
from ohos_audit.l4_poc.channel_a.signature import (
    accepted_errors,
    compare_signature,
    error_type_accepted,
    parse_sanitizer_output,
)
from ohos_audit.l4_poc.channel_b.differential import normalize_output
from ohos_audit.l4_poc.sandbox import container_path, run_in_sandbox
from ohos_audit.l4_poc.schema import PoCResults
from ohos_audit.l5_ground import main as l5
from ohos_audit.l5_ground.main import GroundingInputs
from ohos_audit.l5_ground.schema import GroundingReport
from ohos_audit.l6_patch import main as l6
from ohos_audit.l6_patch.schema import PatchResults, PoCReplayResult
from ohos_audit.l6_patch.verify import apply_patch
from ohos_audit.l7_report import main as l7

from .l7_adapters import L7BenchmarkAdapters

#: 接线降级用的 fallback 名。与各层自己的 fallback 并列，供 L7 按类型聚合。
FALLBACK_WIRE_MISSING = "pipeline_input_missing"
#: L5 接地判定拿不到模型。与上面那条分开命名，是因为两者的**修法不同**：
#: 那条要去补上游产物，这条要去配凭据/模型档（见 ``_run_l5``）。
FALLBACK_L5_LLM_UNAVAILABLE = "l5_llm_unavailable"
FALLBACK_WIRE_FAILED = "pipeline_wiring_failed"

#: 接线降级挂在哪一步。它不属于任何一层的业务步骤，单独标出来。
WIRE_STAGE = "wire_payload"


@dataclass
class PipelineState:
    """层间传递的轻量状态。

    第一性：这里只放<b>对象与引用</b>，不放内容。
    大对象（CodeQL 数据库、PoC 源码）全部走 artifact store，
    状态里只有 artifact_ref——否则 checkpointer 一序列化就 OOM。
    """

    artifacts: dict[str, str] = field(default_factory=dict)
    payload: dict[str, Any] = field(default_factory=dict)


@dataclass
class PipelineResult:
    state: PipelineState
    steps: list[StepResult]
    manifest: RunManifest
    #: 接线本身产生的降级（某层产物没送达下游）。
    #:
    #: 第一性：它<b>不能</b>塞进任何一个 StepResult——`step_scope` 退出时
    #: 收集器就还原了，接线发生在两步之间，没有归属的层。但"下游拿空输入"
    #: 恰恰是最需要进报告的一类事实（它看起来像"下游没有发现"），
    #: 所以单独收着、并进总账。
    wiring_degradations: list[Degradation] = field(default_factory=list)

    @property
    def degradations(self) -> list[Degradation]:
        """八层的降级 + 接线降级 —— 直接喂给 L7 的覆盖率自检章节。

        拼接之后再走一次投影（:func:`ohos_audit.core.final_degradations`）：
        各步的列表本来就是投影过的，所以这一层在今天是个恒等变换。留着它是
        为了让"输出只留最后一条"成为**这个属性的性质**，而不是"恰好每个
        步骤都自己投影过"的巧合——将来多一层开始用 ``subject``，
        这里不会悄悄退化成两句话并存。
        """
        return final_degradations(
            [*self.wiring_degradations, *(d for s in self.steps for d in s.degradations)]
        )

    @property
    def tally(self) -> DegradationTally:
        """降级总账（接线 / 各层拆分）。

        与 ``Pipeline.run`` 写进 manifest 的那一份同源——CLI 与测试都从这里取，
        不再各自 ``len(...)`` 一遍，口径才不会漂。
        """
        return tally_degradations(self.wiring_degradations, self.steps)


#: 执行顺序。改这个列表就等于改流水线。
STAGES = ("L0", "L1", "L2", "L3", "L4", "L5", "L6", "L7")


def judge_channel_a_replay(
    poc, actual, *, line_tolerance: int
) -> PoCReplayResult:
    """补丁后复跑通道 A 的 PoC：**只看错误类型**，位置只记录。

    第一性：``triggered`` 的语义是"补丁**没有**关掉这个崩溃"。它必须与
    崩溃位置无关，因为**打补丁本身就会移动行号** —— 一个没修好漏洞、
    只是让文件位移超过容差的补丁，旧判据（``compare_signature`` 的 ±5）
    会判它"没触发"，于是补丁被判通过。那是假通过，方向最坏的一种错。

    位置那一半照旧算，但只进 ``location_check``：它回答的是另一个问题
    （"崩的还是不是 finding 描述的那一处"），是 L6 的``patch_targets_sink``
    要的。两个问题分开记，谁也不能替谁作答。

    ``accepted`` 取 ``accepted_errors(poc.cwe)`` —— 与 L4 通道 A 判据同源。
    不取的话默认只认 ``expected_signature.error_type`` 一种，而同一个 CWE
    下合法的 sanitizer 类型不止一种（CWE-787 有三种），崩成另一种会被读成
    "没触发"，又是一条假通过。
    """
    expected = poc.expected_signature
    accepted = accepted_errors(poc.cwe) if poc.cwe else (expected.error_type,)
    triggered = error_type_accepted(actual, accepted)
    location = _location_check(actual, expected, line_tolerance)
    # ``actual`` 为 None（补丁后没崩、或输出里没有 sanitizer 报告）时不能直接
    # 取 ``.error_type`` —— 那正是"补丁修好了"这个最常见的情形。
    reported = actual.error_type if actual is not None else ""
    verdict = "匹配" if location.matched else "不匹配"
    if triggered:
        detail = (
            f"补丁后仍崩出同类错误：{reported}（属 {poc.cwe or '未知 CWE'} "
            f"的可接受集合）⇒ 原 PoC 判据仍然成立；"
            f"行号比对{verdict}（{location.detail}）"
        )
    else:
        detail = (
            f"补丁后不再出现该类错误（{reported or '无 sanitizer 报告'}）"
            f"⇒ 判据不再成立；行号比对{verdict}（{location.detail}）"
        )
    return PoCReplayResult(
        triggered=triggered,
        detail=detail,
        error_type=reported,
        location_check=location,
    )


def _location_check(actual, expected, line_tolerance: int) -> SignatureCheck:
    """行号/函数名那一半 —— 与 ``triggered`` 完全解耦。

    实现上复用 ``compare_signature``（行容差逻辑不写第二套），但把错误类型
    这一维**固定成通过**：``accepted=(actual.error_type,)`` 时类型判定恒真，
    于是剩下的差异只可能来自函数名或行号。不这么做的话，类型不符时
    ``compare_signature`` 返回的是类型结论，"行号比对结论"就被类型盖掉了 ——
    而这两件事恰恰要分开看。
    """
    if actual is None:
        return SignatureCheck(
            matched=False, tolerance=line_tolerance,
            detail="补丁后没有 sanitizer 报告（未触发），位置无从比对",
        )
    matched, detail = compare_signature(
        actual, expected, line_tolerance=line_tolerance,
        accepted=(actual.error_type,),
    )
    return SignatureCheck(matched=matched, tolerance=line_tolerance, detail=detail)


class Pipeline:
    """顺序执行的主流水线。"""

    def __init__(
        self,
        cfg: Config,
        run: RunContext,
        workspace: Workspace,
        prior: PriorEvidence | None = None,
    ) -> None:
        self.cfg = cfg
        self.run_ctx = run
        self.ws = workspace
        #: 上一轮的回边载荷（L7 缺口 + 公告库），由 CLI 的 ``--prior-run`` 经
        #: ``graph.priors.load_prior`` 载入。不给就是"本轮没有上一轮可用"——
        #: L0 会照旧记 ``rank_prior_only``，不是错误。
        self._prior = prior or PriorEvidence()
        self.ctx = StepContext.create(cfg, run, workspace)
        self._verifier: l4.Services | None = None
        self._l3_bundles: dict[str, ContextBundle] = {}
        #: ``_rebuild_poc_artifact`` 的输出目录序号（见那里的注释：复用目录会
        #: 让上一轮失败尝试留下的对象文件冒充这一轮的编译产物）。
        self._rebuild_seq = 0
        self._wiring: list[Degradation] = []
        from .progress import ProgressRecorder

        self.progress = ProgressRecorder(workspace)

    # ---------------------------------------------------------- 依赖注入

    @property
    def _verifier_services(self) -> l4.Services:
        if self._verifier is None:
            self._verifier = self._build_verifier()
        return self._verifier

    def _verifier_for(self, payload: Mapping[str, Any]) -> l4.Services:
        """组装（并缓存）L4 的依赖，按**此刻**的 payload 取值。

        与 ``_verifier_services`` 的差别只在时机。差分锚点那一路的证据
        （``diff_anchor_roots``）是 L2 跑完才进 payload 的，而 L4 在 L5 之前
        跑 —— 用属性那条路会永久漏掉这份证据，症状是 L4 的 harness 差分
        恒 ``not_applicable``、L6 的补丁复跑退回建仓库产品，两处都不报错。
        """
        if self._verifier is None:
            self._verifier = self._build_verifier(payload)
        return self._verifier

    def _build_verifier(self, payload: Mapping[str, Any] | None = None) -> l4.Services:
        """组装 L4 的外部依赖。

        第一性：L4 不 import 其他层的实现，构建服务与模型都从编排层注入——
        这样 L4 单独跑测试时不需要任何真实工具链。
        """
        from ohos_audit.l1_build.context import compile_config, compile_units
        from ohos_audit.l1_build.service import build_service

        llm, reason = _build_llm_or_reason(self.cfg, "strong")

        data = payload or {}
        commits, source_roots = _l4_history_evidence(data)
        # 差分锚点自带 fix^/fix 两棵树：它是一条"复现已知 CVE"的显式指定，
        # 不必再走 commit_reports 那条严格 join（那条要求"恰好一个被判定为
        # 安全修复的候选"，而锚点这一路压根没有候选可判）。
        roots_ref = data.get("diff_anchor_roots")
        if roots_ref is not None:
            roots = (
                roots_ref
                if isinstance(roots_ref, DiffAnchorRoots)
                else DiffAnchorRoots.model_validate(roots_ref)
            )
            for item in roots.items:
                if item.vuln_root and item.fixed_root:
                    source_roots.setdefault(
                        item.finding_id, (item.vuln_root, item.fixed_root)
                    )
        return l4.Services(
            llm=llm,
            llm_unavailable_reason=reason,
            build=build_service(self.ctx),
            commits=commits,
            source_roots=source_roots,
            repo_roots=_l4_repo_roots(self.ws, self.run_ctx, data),
            contexts=self._l3_bundles,
            # L1 精度档落下的 compdb 只在这里进 L4：编译 harness 时被测源码
            # 得按它自己构建系统的预处理器配置展开（见 core.CompileConfig）。
            compile_config=lambda f: compile_config(self.ctx, f),
            # 目标文件引用的东西大半不在它自己那个文件里，而把它们
            # ``#include`` 进 harness 会在无 include guard 的仓上报
            # redefinition（实测 mksh 的 sh.h）。补编兄弟翻译单元再链接
            # 是真实构建一直在做的事，数据同样来自 L1 的 compdb。
            compile_units=lambda f: compile_units(self.ctx, f),
            image=self.cfg.l4.sandbox_image,
            product_entry_check=data.get("product_entry_check"),
        )

    def _build_patch_services(
        self, payload: Mapping[str, Any] | None = None
    ) -> l6.Services:
        """组装 L6 依赖，并在编排边界复用 L4 的沙箱与判据。"""
        llm, reason = _build_llm_or_reason(self.cfg, "balanced")
        data = payload or {}
        verifier = self._verifier_for(data)
        return l6.Services(
            llm=llm,
            llm_unavailable_reason=reason,
            build=verifier.build,
            replay_poc=self._replay_poc,
            rescan_patch=lambda finding, patch: self._rescan_patch(
                finding, patch, data
            ),
            # 通道 A 的判据载体是 harness 二进制，不是仓库产品 —— 这一条由
            # L4 重建（只有它知道 ``poc_dir`` 里那份 harness 长什么样）。
            rebuild_artifact=self._rebuild_poc_artifact,
            # 判据档位上的"补丁后不崩"可以来自编译器而不是补丁（实测：
            # mksh CVE-2025-25218 的补丁把空值判断写在 hash(name) 之后，
            # clang 因 ATTRIBUTE_PURE 把整条调用删了）。所以再给一个不优化
            # 的档位当独立证据，两个档位都不触发才算数。
            corroboration_opt_level=CORROBORATION_OPT_LEVEL,
            repo_roots=_l4_repo_roots(self.ws, self.run_ctx, data),
        )

    def _rebuild_poc_artifact(
        self,
        poc,
        finding: Finding,
        source_root: str,
        opt_level: str = HARNESS_OPT_LEVEL,
    ) -> tuple[bool, str, str]:
        """在打补丁后的源码树上重建这条 PoC 的执行产物。

        每次调用换一个输出目录：同一份 harness 重编时对象文件按 ``<名>.uN.o``
        落盘，复用目录会让上一轮失败尝试留下的 ``.o`` 与这一轮的混在一起
        （``_run_compiler`` 以"退出码 0 且产物存在"判成功，产物在上一轮就
        写好了）。目录名用序号而不是内容哈希，是为了让复现者能按顺序找到
        每一次尝试的编译现场。

        ``opt_level`` 默认就是判定档位；L6 复核那一趟会显式传复核档位，
        理由见 ``harness.CORROBORATION_OPT_LEVEL``。
        """
        self._rebuild_seq += 1
        workdir = (
            Path(self.ws.run_dir) / "l6" / f"{finding.finding_id}-{self._rebuild_seq}"
        )
        return l4.rebuild_poc_artifact(
            self.ctx,
            finding,
            self._verifier_services,
            poc,
            source_root=source_root,
            workdir=workdir,
            opt_level=opt_level,
        )

    def _run_l5(self, payload: Mapping[str, Any]) -> StepResult:
        """在编排边界把模型注入 L5 的接地判定。

        第一性：``l5_ground.main._accepted_candidate`` 是**唯一**给候选填
        ``is_security_fix`` 的地方，而那一步的前提是 ``llm is not None``
        （``main.py`` 里 ``if llm is not None and any(item.is_security_fix is
        None ...)``）。而 CLI 送进来的 commit 报告是 ``match-fix-commits``
        的产物，它**只做检索不做判定**，候选一律是 ``is_security_fix=None``。

        此前这里的装配写的是 ``llm=payload.get("l5_llm")``，但 ``l5_llm``
        在全仓只出现那一次、**从来没有人往里写**（连测试都没注入过）。后果
        不是"报错"，而是整条接地链恒为空：每条 PoC 都走 ``accepted`` 为空
        那一支，落成 ``grounding_unknown``，且那条降级的文案把根因写成
        "候选仍为拒绝或未知状态" —— 读起来像候选质量问题，与"这一层压根
        没有模型可用"是两回事。所以这里一并做两件事：注入模型；拿不到模型
        时把**真实**原因记成一条接线降级，别让下层替它背锅。

        档位取 ``fast``：与 conda 钩子里那张路由表一致（"fast = L3 判定 /
        L5 commit 分类"），分类这种量大、任务标准化的活不占 strong 档。
        """
        llm = payload.get("l5_llm")
        if llm is None:
            llm, reason = _build_llm_or_reason(self.cfg, "fast")
            if llm is None and payload.get("commit_reports"):
                self._wire(
                    "L5",
                    error=f"接地判定没有模型可用：{reason}",
                    fallback=FALLBACK_L5_LLM_UNAVAILABLE,
                    impact=(
                        "commit 报告的候选无法被判定为安全修复，全部接地停在 "
                        "grounding_unknown；报告不得把'未接地'表述为'确认无关联 CVE'"
                    ),
                )
        return l5.run(
            self.ctx,
            GroundingInputs(
                poc_results=payload.get("poc_results", []),
                findings=payload.get("findings", []),
                verdicts=payload.get("verdicts", []),
                targets=payload.get("security_targets", []),
                commit_reports=payload.get("commit_reports", []),
                snapshots=payload.get("snapshots", []),
                impact_by_cve=payload.get("impact_by_cve", {}),
                llm=llm,
            ),
        )

    def _run_l7(self, payload: Mapping[str, Any]) -> StepResult:
        """在编排边界接通 L7 的 L2 实测与 L3 阈值校准回调。"""
        llm = payload.get("l3_llm")
        if llm is None and payload.get("security_targets"):
            llm = l3.build_llm_or_none(self.ctx)
        with L7BenchmarkAdapters(
            self.ctx, list(payload.get("queries", [])), llm=llm
        ) as adapters:
            wired = dict(payload)
            wired.setdefault("suppression_eval_runner", adapters.run_query)
            wired.setdefault("evaluate_calibration", adapters.evaluate_calibration)
            return l7.run(self.ctx, **wired)

    def _run_l2(
        self, repos: list[str], payload: Mapping[str, Any]
    ) -> StepResult:
        """运行常规 L2，并消费上一轮 L5 的 fix^ 定向扫描计划。"""
        inputs = AnalysisInputs(
            repos=repos,
            commits=payload.get("commits", {}),
            source_roots=payload.get("source_roots", {}),
            build_commands=payload.get("build_commands", {}),
            suppression_table=payload.get("suppression_table"),
            breadth_databases=payload.get("breadth_databases", {}),
            diff_anchors=_diff_anchors(payload),
        )
        base = l2.run(self.ctx, inputs)
        plan = payload.get("targeted_scan_plan")
        if plan is None:
            return base
        if not isinstance(plan, TargetedScanPlan):
            plan = TargetedScanPlan.model_validate(plan)
        ready = [item for item in plan.targets if item.status == "ready"]
        if not ready:
            return base

        base_ref = base.artifacts.get("findings_raw")
        findings = (
            self.ctx.store.get_json(base_ref, Findings).items if base_ref else []
        )
        targeted: list[Finding] = []
        log = DegradationLog(layer="L2", stage="targeted_scan")
        catalog = apply_filter(default_catalog(), inputs.suppression_table)
        for target in ready:
            unit_inputs = AnalysisInputs(
                repos=[target.repo],
                commits={target.repo: target.vulnerable_commit},
                source_roots={target.repo: target.snapshot_path},
                suppression_table=inputs.suppression_table,
            )
            found, _ok = l2.analyze_repo(
                self.ctx, target.repo, unit_inputs, catalog, log
            )
            targeted.extend(found)

        all_findings = _dedupe_findings([*findings, *targeted])
        combined = enforce_finding_budget(all_findings, self.cfg.l2.max_findings)
        artifacts = dict(base.artifacts)
        if combined:
            artifacts["findings_raw"] = self.ctx.store.put_json(
                Findings(items=combined), "l2_findings"
            )
        if targeted:
            artifacts["targeted_scan_findings"] = self.ctx.store.put_json(
                Findings(items=_dedupe_findings(targeted)),
                "l2_targeted_scan_findings",
            )
        extra = dict(base.metrics.extra)
        extra.update(
            {
                "repos": float(len(repos) + len(ready)),
                "findings": float(len(combined)),
                "targeted_scan_units": float(len(ready)),
                "targeted_scan_findings": float(len(targeted)),
            }
        )
        return StepResult(
            layer=base.layer,
            stage=base.stage,
            artifacts=artifacts,
            degradations=[*base.degradations, *log.items],
            metrics=base.metrics.model_copy(update={"extra": extra}),
        )

    def _rescan_patch(
        self,
        finding: Finding,
        patch: str,
        payload: Mapping[str, Any],
    ) -> tuple[bool, str]:
        """在隔离 checkout 上重跑 L2，并拒绝补丁引入的新 finding。

        L6 只定义 ``RescanPatch`` 契约，不能反向 import L2；具体适配必须放在
        编排层。重扫使用补丁内容派生的临时 commit 身份，避免覆盖本轮原始 L2
        数据库。数据库和源码副本均在本次调用结束后清理。
        """
        source_root = self._rescan_source_root(finding, payload)
        digest = hashlib.sha256(patch.encode("utf-8")).hexdigest()[:16]
        commit = f"l6-rescan-{digest}"
        database = l2_db_path(self.ctx, finding.repo, commit)
        baseline = {
            item.finding_id
            for item in payload.get("findings", [])
            if item.repo.casefold() == finding.repo.casefold()
        }
        log = DegradationLog("L6", "post_patch_l2_rescan")

        try:
            with tempfile.TemporaryDirectory(prefix="ohos-audit-l6-rescan-") as raw:
                patched_root = apply_patch(
                    patch,
                    source_root,
                    destination=str(Path(raw) / "checkout"),
                )
                inputs = AnalysisInputs(
                    repos=[finding.repo],
                    commits={finding.repo: commit},
                    source_roots={finding.repo: patched_root},
                    suppression_table=payload.get("suppression_table"),
                )
                catalog = l2.open_batch(inputs, log)
                rescanned, analyzed = l2.analyze_repo(
                    self.ctx, finding.repo, inputs, catalog, log
                )
                l2.close_batch(inputs, int(analyzed), log)
                if not analyzed:
                    reasons = "; ".join(item.error for item in log.items)
                    raise RuntimeError(
                        "补丁后 L2 重扫未完成"
                        + (f"：{reasons}" if reasons else "")
                    )
        finally:
            shutil.rmtree(database, ignore_errors=True)

        introduced = [item for item in rescanned if item.finding_id not in baseline]
        if not introduced:
            return True, f"L2 重扫完成：{len(rescanned)} 条告警，未引入新告警"
        examples = ", ".join(
            f"{item.query_id}@{item.sink.file}:{item.sink.line}"
            for item in introduced[:5]
        )
        return False, f"L2 重扫发现 {len(introduced)} 条新告警：{examples}"

    def _rescan_source_root(
        self, finding: Finding, payload: Mapping[str, Any]
    ) -> str:
        """选择与 L6 首次验证相同的漏洞版本源码根，找不到就 fail closed。"""
        groundings = {
            item.finding_id: item for item in payload.get("groundings", [])
        }
        grounding = groundings.get(finding.finding_id)
        if grounding and grounding.cve_id:
            matches = [
                item
                for item in payload.get("snapshots", [])
                if item.cve_id == grounding.cve_id
                and item.repo.casefold() == finding.repo.casefold()
                and item.status in {"created", "reused"}
                and item.snapshot_path
            ]
            if len(matches) == 1 and Path(matches[0].snapshot_path).is_dir():
                return matches[0].snapshot_path

        configured = payload.get("source_roots", {}).get(finding.repo, "")
        if configured:
            root = Path(configured)
            nested = root / finding.repo
            if nested.is_dir():
                return str(nested)
            if root.is_dir():
                return str(root)

        checkout = self.ws.repos / finding.repo
        if checkout.is_dir():
            return str(checkout)
        raise ValueError(
            f"{finding.repo} 没有可用源码根，无法执行补丁后 L2 重扫"
        )

    def _replay_poc(self, poc, *, patched_binary: str) -> PoCReplayResult:
        """用 L4 原判据复跑补丁后二进制；找不到证据时抛出并由 L6 fail closed。"""
        if not poc.poc_dir:
            raise ValueError("PoCResult 没有 poc_dir，无法复跑原始判据")
        poc_root = (self.ws.run_dir / poc.poc_dir).resolve()
        if not poc_root.is_relative_to(self.ws.run_dir) or not poc_root.is_dir():
            raise ValueError(f"PoC 目录不存在或越界：{poc.poc_dir}")
        binary = Path(patched_binary).resolve()
        if not binary.is_file():
            raise ValueError(f"补丁构建产物不存在：{binary}")

        with tempfile.TemporaryDirectory(prefix="ohos-audit-l6-replay-") as raw:
            workdir = Path(raw)
            staged_binary = workdir / binary.name
            shutil.copy2(binary, staged_binary)
            args: list[str] = []
            if poc.channel is Channel.A_FUZZING:
                crash = poc_root / "crash_input"
                if not crash.is_file() or poc.expected_signature is None:
                    raise ValueError("通道 A 缺少 crash_input 或 expected_signature")
                staged_crash = workdir / "crash_input"
                shutil.copy2(crash, staged_crash)
                args = [
                    container_path(
                        str(staged_crash),
                        self.cfg.l4.sandbox_image,
                        workdir,
                    )
                ]

            executed = run_in_sandbox(
                self.ctx,
                self.cfg.l4.sandbox_image,
                container_path(
                    str(staged_binary), self.cfg.l4.sandbox_image, workdir
                ),
                args,
                workdir=str(workdir),
            )
            if poc.channel is Channel.A_FUZZING:
                actual = parse_sanitizer_output(
                    f"{executed.stderr}\n{executed.stdout}"
                )
                return judge_channel_a_replay(
                    poc,
                    actual,
                    line_tolerance=self.cfg.l4.signature_line_tolerance,
                )

            if poc.differential is None:
                raise ValueError("通道 B 缺少原始 differential 判据")
            actual_behavior = normalize_output(executed.stdout)
            vulnerable_behavior = normalize_output(
                poc.differential.behavior_vulnerable
            )
            if not vulnerable_behavior:
                raise ValueError("通道 B 的 fix^ 行为为空，不能构成复跑判据")
            return PoCReplayResult(
                triggered=actual_behavior == vulnerable_behavior,
                detail=(
                    "补丁后行为仍与 fix^ 一致"
                    if actual_behavior == vulnerable_behavior
                    else "补丁后行为已偏离 fix^ 的漏洞行为"
                ),
            )

    # ---------------------------------------------------------- 执行

    def run(self, initial_payload: Mapping[str, Any] | None = None) -> PipelineResult:
        manifest = build_manifest(self.run_ctx, self.cfg, self.ws)
        save_manifest(manifest, self.ws)

        # 两条输入来源都要在：``seed_payload`` 给的是"非层产出"（回边公告库、
        # 继承来的抑制表），``initial_payload`` 给的是本次显式注入的层输入。
        # 用 update 而不是整体替换——替换会把回边载荷悄悄丢掉，
        # 而结果看起来与"没有回边"一模一样。
        state = self.seed_payload()
        if initial_payload:
            state.payload.update(initial_payload)
        # 这里**故意不**预建 verifier（此前有一句
        # ``self._verifier = self._build_verifier(state.payload)``）。L4 先于
        # L5，它的历史差分证据（commit_reports / snapshot_reports）在
        # ``initial_payload`` 里已经到位，"在 L4 派发时按当时的 payload 建"同样
        # 拿得到；而提前在这里建会让 L4 **看不到 L2 刚产出的
        # ``diff_anchor_roots``**（那份证据要等 L2 跑完才进 payload），症状是
        # 锚点那一路的 harness 差分恒 not_applicable、L6 的补丁复跑退回建仓库
        # 产品，两处都不报错。见 ``_verifier_for``。
        steps: list[StepResult] = []

        for stage in STAGES:
            if stage == "L7":
                # L7 必须看到此前每一层以及接线本身的失败。只看它自己的
                # step_scope，会把上游的能力丢失变成一份"干净"的误导性报告。
                # 自检章节还要能把"接线降级"与"层业务降级"分开报，而接线降级
                # 没有归属层，只有编排层数得准——所以一并在这里注入（L7 不去猜）。
                self._prime_l7_degradations(state, steps)
            steps.append(self.run_stage(stage, state))

        tally = tally_degradations(self._wiring, steps)
        manifest.finished_at = datetime.now(UTC).isoformat()
        manifest.status = "finished"
        manifest.degradations_total = tally.total
        manifest.degradations_wiring = tally.wiring
        manifest.degradations_layers = tally.layers
        # 汇总两栏的**唯一**回填点。``RunManifest`` 从写下这两个字段起就注释着
        # "跑完回填"，但本轮全仓检索（`grep -rn findings_total --include=*.py`）
        # 证明**从来没有任何一行代码给它们赋过值**：于是每一次运行的 manifest
        # 都写着 ``findings_total: 0, poc_verified: 0``，包括那些 L2 明明产出
        # 了 506 条 finding、L7 自己数出 506 条的运行。
        #
        # manifest 是"这次跑了什么、结果如何"的一页纸摘要。把跑了 506 条报成
        # 0 条，与"字段没接线"读者分不出来 —— 这正是本项目最在意的那类错误的
        # 反向版本：真做了的事看起来像没做。
        #
        # 取值口径与 L7 报告**同源**：就是 ``payload`` 里那一份（L7 拿的也是
        # 它），不另算一遍。某个 key 不在 payload 里 = 那一层没跑完（崩了或没
        # 跑到），此时计 0 —— 但那一层会同时在降级总账里留一条
        # ``pipeline_stage_crashed``/接线条目，两处合起来读才是完整的。
        manifest.findings_total = len(state.payload.get("findings") or [])
        manifest.poc_verified = sum(
            1
            for poc in state.payload.get("poc_results") or []
            if getattr(poc, "is_verified", False)
        )
        save_manifest(manifest, self.ws)

        return PipelineResult(
            state=state,
            steps=steps,
            manifest=manifest,
            wiring_degradations=list(self._wiring),
        )

    def seed_payload(self) -> PipelineState:
        """新建一个带好"非层产出"输入的 payload。

        公告库不是任何一层在链路上产出的：它来自 ``ingest-advisories`` 的运行
        目录（经 ``--prior-run`` 载入）。这里先填进 payload，两个消费者才拿得到
        ——L0 用它按 CVE 密度选靶，L5 用它做接地。不填的话 ``_collect_l5`` 会记
        一条 ``pipeline_input_missing``，那正是此前"L5 永远无公告可比对"的原因。
        """
        state = PipelineState()
        if self._prior.security_targets:
            state.payload["security_targets"] = self._prior.security_targets
        if self._prior.targeted_scan_plan is not None:
            state.payload["targeted_scan_plan"] = self._prior.targeted_scan_plan
        if self._prior.holdout_ledger is not None:
            state.payload["prior_holdout_ledger"] = self._prior.holdout_ledger
        # 先写进本轮 store 并发布指针（L3 的 ``load_table`` 走的是查表这条路），
        # 再把同一张表放进 payload（L2 与 L7 的 query 目录走的是这条路）。
        # 两条路都必须铺到：只铺一条的话，另一个消费者静默退回文献黑名单，
        # 而报告里"本轮启用了哪些 query"会与 L2 实际跑的集合对不上。
        self._inherit_suppression_table()
        table = self.ctx.store.get_published_json(TABLE_KIND, SuppressionTable)
        if table is not None:
            state.payload["suppression_table"] = table
        return state

    def rehydrate(self, values: Mapping[str, Any]) -> PipelineState:
        """从已持久化的图状态重建进程内 ``payload`` —— <b>不重跑任何一层</b>。

        第一性：断点续跑时，未完成的节点要接着跑，而已完成节点的**产物引用**
        已经在 checkpoint 里了。若重放时改成重新执行那些层，就同时丢掉两件事：
        ① 已有产物的复用（CodeQL 建库几小时，重跑等于没续跑）；
        ② 确定性（同一个 ref 重建出的 payload 必须与冷启动逐键一致）。

        所以这里只做冷启动 ``run()`` 在每层之后做过的同一件事：把
        ``StepResult.artifacts`` 并进 ``state.artifacts``，再调一次
        ``_collect`` 反序列化进 ``payload``。collector 是纯函数式的
        （同一 store、同一 ref ⇒ 同一 payload），接线降级也因此确定性重建——
        先清空 ``self._wiring`` 再重播，避免同一轮里重复记账。

        L7 之前必须先摆好 ``degradations`` 与 ``wiring_degradations_total``：
        自检章节读的就是这两个 key，冷启动在 ``run()`` 里摆，这里补上同一段，
        两条路径的 L7 输入才真的等价。
        """
        self._wiring = []
        state = self.seed_payload()
        state.artifacts.update(values.get("artifacts") or {})

        raw_steps = [
            item if isinstance(item, StepResult) else StepResult.model_validate(item)
            for item in values.get("steps") or []
        ]
        order = {stage: index for index, stage in enumerate(STAGES)}
        raw_steps.sort(key=lambda step: order.get(step.layer, len(STAGES)))

        for index, step in enumerate(raw_steps):
            if step.layer == "L7":
                self._prime_l7_degradations(state, raw_steps[:index])
            state.artifacts.update(step.artifacts)
            self._collect(step.layer, step, state)
        return state

    def _prime_l7_degradations(
        self, state: PipelineState, done: Sequence[StepResult]
    ) -> None:
        """L7 开跑前把"上游全部降级 + 接线降级"摆进 payload。

        与 ``run()`` 里那段是同一件事，抽出来是为了让冷启动与续跑
        （``rehydrate``）不可能各写一份、然后慢慢漂开。
        """
        state.payload["degradations"] = [
            *self._wiring,
            *(item for step in done for item in step.degradations),
        ]
        state.payload["wiring_degradations_total"] = len(self._wiring)

    def _inherit_suppression_table(self) -> None:
        """把上一轮 L7 的实测抑制表引入本轮 store，并发布 ``latest.ref``。

        第一性：L3 读表只有 ``load_table(ctx)`` 一条路径（按 ``latest.ref``
        取）。本轮自己的 artifacts 里当然没有表——表是 L7 在**本轮末尾**才
        产出的。所以要让回边真的通，就得由编排层把继承来的表<b>写进本轮</b>：
        这样 L3 不需要"注入优先于查表"的第二个分支，独立运行与编排运行走
        同一段代码。写进去的那一份是**继承**而非本轮产物，报告里由 L2/L3
        各自的降级记录与本条注释交代来源。

        表为 None 时什么都不做：``load_table`` 会返回空表，L2/L3 各记一条
        具名降级，而不是静默用空表冒充"没有可抑制的规则"。
        """
        table = self._prior.suppression_table
        if table is None:
            return
        ref = self.ctx.store.put_json(table, TABLE_KIND)
        self.ctx.store.publish_latest(ref, TABLE_KIND)

    def run_stage(self, stage: str, state: PipelineState) -> StepResult:
        """跑一层：执行 → 并产物 → 回填 payload。

        单层崩溃<b>不中断整批</b>，转成一条具名降级 ``pipeline_stage_crashed``
        挂在该层自己的 StepResult 上。第一性：八层里有六层不依赖崩溃层也能
        产出有意义的结论，为一次 L2 建库失败丢掉整轮的覆盖矩阵与缺口清单
        是净损失。但"继续"必须留痕——没有这条降级，崩溃层与"跑过但零命中"
        在产物上无法区分，报告会把一次崩溃读成一次干净的零发现。
        """
        self.progress.start(stage)
        before = len(self._wiring)
        result = self.run_unit(stage, state)
        state.artifacts.update(result.artifacts)
        self._collect(stage, result, state)
        state.artifacts.update(result.artifacts)
        self.progress.finish(result, self._wiring[before:])
        return result

    def run_unit(
        self,
        stage: str,
        state: PipelineState,
        *,
        repos_override: list[str] | None = None,
        payload_override: dict[str, Any] | None = None,
    ) -> StepResult:
        """跑一层的**一个单元**，<b>不回填 payload</b>。

        第一性：fan-out 时多个 worker 并发跑同一层，若它们都写 ``state.payload``
        就是数据竞争，而且谁最后写谁赢——结果依赖调度。所以拆成两半：
        单元只**返回** ``StepResult``（产物是内容寻址的 ref，重复发布是幂等的），
        由唯一的 join 节点汇总后再回填。

        ``repos_override`` 给 L2 传"本单元负责的仓库切片"，
        ``payload_override`` 给 L3/L4 传"本单元负责的 finding/verdict 切片"。
        顺序版 ``run_stage`` 走的就是"不切片 + 立即回填"这条路，
        因此两条路径共用同一段执行代码。

        不切片时**不传** override 关键字，保持 ``_run_stage`` 的调用形态与
        引入 fan-out 之前一字不差——既有的测试替身按旧签名替换它，仍能生效。
        """
        overrides: dict[str, Any] = {}
        if repos_override is not None:
            overrides["repos_override"] = repos_override
        if payload_override is not None:
            overrides["payload_override"] = payload_override
        try:
            return self._run_stage(stage, state, **overrides)
        except Exception as e:
            return StepResult(
                layer=stage,
                stage="",
                artifacts={},
                degradations=[
                    Degradation(
                        layer=stage,
                        stage="crashed",
                        error=f"{type(e).__name__}: {e}"[:400],
                        fallback=FALLBACK_PIPELINE_STAGE_CRASHED,
                        impact=IMPACT_PIPELINE_STAGE_CRASHED,
                    )
                ],
                metrics=StepMetrics(wall_time_s=0.0, peak_rss_mb=0.0),
            )

    # ---------------------------------------------------------- 层间接线

    def _wire(
        self, layer: str, *, error: str, fallback: str, impact: str
    ) -> None:
        """记一条接线降级。见 ``PipelineResult.wiring_degradations`` 的说明。"""
        self._wiring.append(
            Degradation(
                layer=layer,
                stage=WIRE_STAGE,
                repo=None,
                error=error,
                fallback=fallback,
                impact=impact,
            )
        )

    def _missing(self, layer: str, what: str, why: str) -> None:
        self._wire(
            layer,
            error=f"上游没有提供 {what}",
            fallback=FALLBACK_WIRE_MISSING,
            impact=why,
        )

    def _collect(self, stage: str, result: StepResult, state: PipelineState) -> None:
        """把本层产物反序列化进 ``state.payload``，供下游层取用。

        第一性：``StepResult.artifacts`` 里存的是<b>内容寻址的引用字符串</b>，
        不是对象（大对象要能放进 checkpointer）。所以接线必须显式反序列化——
        而这也正是此前整条链路空转的根因：``payload`` 从来没人写。

        <b>不让一条坏产物拖垮八层。</b>反序列化会抛 ``ArtifactNotFound`` /
        ``SchemaMismatch`` / ``ArtifactError``，而 ``Pipeline.run`` 没有兜底；
        一条坏引用就会让整批停摆。这里把异常转成一条降级，其余层继续跑——
        "某一层产物坏了"是局部事故，不该升级成全局失败。
        """
        handler = _COLLECTORS.get(stage)
        if handler is None:
            return
        with self.ctx.step_scope(stage, WIRE_STAGE):
            try:
                handler(self, result, state)
            except Exception as e:  # 反序列化/契约漂移，逐条兜住
                self._wire(
                    stage,
                    error=f"{type(e).__name__}: {e}",
                    fallback=FALLBACK_WIRE_FAILED,
                    impact="本层产物未能传给下游，下游会拿到空输入并因此"
                    "产出为空；报告不得把这次的下游空产出当成'没有发现'",
                )

    def _run_stage(
        self,
        stage: str,
        state: PipelineState,
        *,
        repos_override: list[str] | None = None,
        payload_override: dict[str, Any] | None = None,
    ) -> StepResult:
        """调用一层的 main.run。

        上游产物由 ``_collect`` 在上一层跑完后写进 ``state.payload``，
        这里只负责按 key 取出来传给本层。

        两个 override 只被 fan-out 的单元调用使用（见 ``run_unit``）；
        ``payload_override`` 是**覆盖**而非替换——上游产出的 key 仍要保留，
        否则 L3 的单元就看不到 L2 的 findings 了。

        本函数<b>不</b>兜异常：单层崩溃的策略在 ``run_unit`` 里统一处理
        （转具名降级 ``pipeline_stage_crashed``，其余层继续）。放在调用边界
        而不是这里，是因为这里抛出才能让 ``run_unit`` 拿到完整栈信息。
        """
        repos = self.run_ctx.repos if repos_override is None else repos_override
        p = (
            state.payload
            if payload_override is None
            else {**state.payload, **payload_override}
        )

        dispatch = {
            # 回边在这里接通：``prior`` 带着上一轮 L7 的实测缺口与公告库。
            # 此前这一句是 ``l0.run(self.ctx, repos)``——L0 的 PriorEvidence
            # 写好了也测过了，但流水线从不传，于是回边在实际运行里是断的。
            "L0": lambda: l0.run(self.ctx, repos, self._prior),
            # L0 的产物是 TargetTable（一个容器），L1 要的是里面的 plans 列表。
            # 这两个类形状相同但类名不同，写错会在 get_json 处抛 SchemaMismatch。
            "L1": lambda: l1.run(self.ctx, p.get("target_plans", [])),
            "L2": lambda: self._run_l2(repos, p),
            # L3 的 LLM 在此注入。不注入的话 judge 会走离线分支，
            # 把所有 finding 判成 uncertain——第二级漏斗等于没开，
            # 而它不报错、只是结果全是"待人工复核"。
            # 没有 finding 时不构造客户端：省一次初始化，也让空跑的测试
            # 不因为装了 langchain 就去连模型。
            # 图版会在 payload 里放一个共享的 ``l3_llm``（多个 finding 单元
            # 复用一个客户端，省掉每单元一次初始化）；没有时退回现场构造。
            # 两者都拿不到就是 None，L3 走既有的"全部 uncertain"离线降级 ——
            # 且**带上原因**（见 ``_run_l3``），让"没配 key"与"模型名错"可分辨。
            "L3": lambda: self._run_l3(p),
            # 走 ``_verifier_for(p)`` 而不是 ``_verifier_services`` 属性：L2 刚把
            # ``diff_anchor_roots`` 放进 payload，L4 是第一个要读它的层（见
            # ``_verifier_for``）。显式给了 ``verifier`` 的调用方（测试、图版）
            # 仍然优先。
            "L4": lambda: l4.run(
                self.ctx,
                p.get("findings", []),
                p.get("verdicts", []),
                p.get("verifier") or self._verifier_for(p),
            ),
            "L5": lambda: self._run_l5(p),
            "L6": lambda: l6.run(
                self.ctx,
                l6.PatchInputs(
                    poc_results=p.get("poc_results", []),
                    findings=p.get("findings", []),
                    groundings=p.get("groundings", []),
                    security_targets=p.get("security_targets", []),
                    snapshots=p.get("snapshots", []),
                    retrieval_corpus=p.get("l6_retrieval_corpus", []),
                ),
                p.get("l6_services")
                or (
                    self._build_patch_services(p)
                    if p.get("poc_results")
                    else l6.Services()
                ),
            ),
            "L7": lambda: self._run_l7(p),
        }
        return dispatch[stage]()

    def _run_l3(self, payload: Mapping[str, Any]) -> StepResult:
        """调用 L3，并把"没有模型"的原因一路带进 L3 的产物与降级账本。

        第一性：模型缺席这件事只有编排层看得全 —— 它知道客户端是自己现场
        构造的、还是图版在 payload 里共享进来的（``l3_llm``），也知道构造
        失败的确切成因。把它压成一个裸 ``None`` 交给 L3，L3 就只能记
        ``model_id: none``，复现者无从分辨"没配 key"与"模型名写错"。

        ★ 同样只有编排层能做的第二件事：**给每条 finding 备好源码上下文**。
        L3 的 system prompt 第一句是"推理必须落到具体代码行"，而它自己拿不到
        源码（``l3_triage`` 不许 import ``l1_build`` —— 见
        ``tests/test_architecture.py``）。此前这里从不传 ``bundles=``，L3 便
        静默兜底成空包，prompt 的 ``[相关源码]`` 渲染成 ``(无)``：实测
        2026-10-12 三份 run 是 61/61、60/60、64/64，而模型照旧给出 drop 与
        低 confidence —— "没看到代码"与"看过代码判为误报"在 l3_verdicts 里
        逐字段同形。这一处就是那条断裂。
        """
        findings = payload.get("findings", [])
        if self.cfg.audit_mode == "standard":
            # L3 is an explicit no-op in standard mode; L4 consumes all L2 findings.
            self._l3_bundles = {}
            return l3.run(self.ctx, [])
        if not findings:
            # 没有 finding 时不构造客户端：省一次初始化，也让空跑的测试
            # 不因为装了 langchain 就去连模型（与旧行为一致）。
            return l3.run(self.ctx, [])
        bundles = self._build_bundles(findings)
        self._l3_bundles = bundles
        shared = payload.get("l3_llm")
        if shared is not None:
            # 图版在 payload 里放一个共享客户端，多个 finding 单元复用。
            return l3.run(self.ctx, findings, bundles=bundles, llm=shared)
        return l3.run(
            self.ctx,
            findings,
            bundles=bundles,
            llm=l3.build_llm_with_reason(self.ctx),
        )

    def _build_bundles(self, findings: list[Finding]) -> dict[str, ContextBundle]:
        """为待判的 finding 逐个组装上下文包。

        三条纪律：

        1. **差分锚点不建包** —— 它由 ``l3_triage._anchor_verdict`` 强制 keep，
           压根不进模型（理由见 ``l3_triage/main.py`` 里那段注释），为它读源码
           是白花 IO。跳过它不会让 L3 报"无源码"：L3 只统计 ``uncertain_input``。
        2. **单条失败不打死整层** —— ``build_context`` 会读盘、剥注释、扫函数
           体，某条 finding 指向的文件被删或路径超长都会抛。这里逐条收口，
           失败的那条干脆不进 bundles，交给 L3 侧如实记一条"无源码可判"。
           整层因一条 finding 归零是既有的教训（``l3`` 无逐条隔离）。
        3. **失败记进接线账本，不是记进本层** —— 这里发生在 ``l3.run`` 的
           ``step_scope`` **之外**（本函数由 ``_run_l3`` 调用，而那一层自己的
           ``with ctx.step_scope(...)`` 在 ``l3_triage/main.py`` 里）。此时
           ``ctx.degradations`` 是运行级的默认收集器，**没有任何读者**
           （``PipelineResult.degradations`` 只取 wiring + 各层 StepResult）——
           往那儿记等于静默丢弃。所以走 ``self._wire``：它是编排层没把上下文
           交到 L3 手里，本就该算接线失败，也会进 ``degradations_wiring`` 总账。
        """
        bundles: dict[str, ContextBundle] = {}
        for f in findings:
            if f.tier == l3.DIFF_TIER:
                continue
            try:
                bundles[f.finding_id] = build_context(self.ctx, f)
            except Exception as e:  # noqa: BLE001 —— 逐条隔离，见纪律 2
                self._wire(
                    "L3",
                    error=(
                        f"编排层未能为 {f.repo}/{f.finding_id} 建出源码上下文："
                        f"{type(e).__name__}: {e}；该 finding 会无源码进模型"
                        "（L3 侧另记一条 l3_context_missing 汇总）"
                    ),
                    fallback=FALLBACK_CONTEXT_MISSING,
                    impact=IMPACT_CONTEXT_MISSING,
                )
        return bundles


# ============================================================ 各层的接线器
#
# 每个收集器只做一件事：把本层 result.artifacts 里的引用反序列化成对象，
# 放进 ``state.payload`` 里下游要读的那个 key。
#
# 三条纪律：
#   ① 只读存在的产物（条件产物用 .get()），缺了要**具名降级**而不是静默跳过
#   ② 反序列化必须用**写入时那个类**（get_json 按类名比对）
#   ③ payload 里放对象，artifacts 里放引用 —— 两者不能混


def _collect_l0(self: Pipeline, result: StepResult, state: PipelineState) -> None:
    ref = result.artifacts.get("targets")
    if ref is None:
        self._missing(
            "L0",
            "靶标清单（targets）",
            "L1 会退化为按 run 里的仓库列表逐个建库，靶标的优先级排序丢失；"
            "精度档选靶可能偏离真实风险分布",
        )
    else:
        # TargetTable 是个单字段容器，L1 要的是里面的 plans。
        state.payload["target_plans"] = self.ctx.store.get_json(ref, TargetTable).plans

    coverage_ref = result.artifacts.get("coverage_matrix")
    if coverage_ref is not None:
        state.payload["coverage_rows"] = self.ctx.store.get_json(
            coverage_ref, L0CoverageMatrix
        ).rows
    else:
        self._missing(
            "L7",
            "L0 规则覆盖矩阵（coverage_matrix）",
            "L7 仍会生成 CWE 全集，但无法证明本轮实际加载了哪些 L0 规则；"
            "报告必须把规则覆盖视为未知/未覆盖",
        )


def _collect_l1(self: Pipeline, result: StepResult, state: PipelineState) -> None:
    ref = result.artifacts.get("build_results")
    if ref is None:
        self._missing(
            "L1",
            "构建结果（build_results）",
            "L2 拿不到 source-root，会退化为自建单仓库；"
            "跨仓类型的规则会因此静默零命中，本次零命中不得当成'没有缺陷'",
        )
        return
    by_repo = self.ctx.store.get_json(ref, BuildResults).by_repo

    # source_root 是 P0-2 为联合建库新增的字段：L1 与 L2 是**两个平行的
    # 建库者**，L2 不读 L1 的库，只读这个路径。不传过去，联合建库就只
    # 修好了 L1 自己那份库，L2 的规则命中数不会变。
    roots = {r: b.source_root for r, b in by_repo.items() if b.source_root}
    if roots:
        state.payload["source_roots"] = roots
    else:
        self._missing(
            "L2",
            "source-root（L1 的 BuildResult.source_root）",
            "L2 会用空 source-root 建库，跨仓类型解析不到；"
            "依赖跨仓类型的规则将静默零命中",
        )

    commands = {r: b.build_command for r, b in by_repo.items() if b.build_command}
    if commands:
        state.payload["build_commands"] = commands

    # L1 本轮建成的**广度档库**交给 L2 复用。上面那条注释说"L1 与 L2 是两个
    # 平行的建库者"仍然成立，但在广度档下两者做的是同一件事：同一条
    # ``codeql database create --build-mode=none``、同一个 ``db_path``。
    # 实测同一个 communication_ipc 被建了两遍（L1 269.8s + L2 319.6s），
    # 凭空付掉了整条流水线最贵的一步。
    #
    # 只放**建成**的广度档库：``status == "ok"`` 且走的是 ``build_mode_none``，
    # 且它记下了自己用的 source-root。精度档不在此列 —— 它的库内容还取决于
    # ``build_command``，而复用是 L2 自己的判断（见
    # ``l2_dataflow.database.create_database`` 的复用闸门）。
    breadth = {
        repo: b.source_root
        for repo, b in by_repo.items()
        if b.status == "ok" and b.degraded_to == "build_mode_none" and b.source_root
    }
    if breadth:
        state.payload["breadth_databases"] = breadth
    # commits 刻意不填：L1 恒以 HEAD 建库（l1_build/main.py 的 HEAD 常量），
    # 与 L2 的默认值一致，填与不填等价。真正的历史 commit 来自 L5 的
    # fix^ 快照，那是另一条链（本轮未接）。

    # §L1 判据 1 的实测值（精度档达成率）。L1 已经把它算进 BuildLog，
    # 这里只是把它抬进 payload 供 L7 报告——判据的算法不在编排层，
    # 编排层不做算术。
    log_ref = result.artifacts.get("build_log")
    if log_ref is not None:
        coverage: PrecisionCoverage | None = self.ctx.store.get_json(
            log_ref, BuildLog
        ).coverage
        if coverage is not None:
            state.payload["precision_coverage"] = coverage


def _collect_l2(self: Pipeline, result: StepResult, state: PipelineState) -> None:
    # 查询目录是 L2 本轮真实启用的静态元数据，不依赖是否产生 finding。
    # 由编排层传给 L7，避免业务层之间直接 import 内部实现。
    # 与 ``l2.run`` 用<b>同一张</b>抑制表：两份目录若来源不同，L7 的覆盖矩阵
    # 就会为一组 L2 根本没跑的 query 记 has_query。两者都从 payload 取，
    # 来源同一是结构性的，而不是靠两处写法碰巧一致。
    state.payload["queries"] = apply_filter(default_catalog(), state.payload.get("suppression_table"))
    leads_ref = result.artifacts.get("heuristic_leads")
    if leads_ref:
        state.payload["heuristic_leads"] = self.ctx.store.get_json(leads_ref, HeuristicLeads)
    # findings_raw 是条件产物：**没有命中就不会有这个 key**。
    # 这不是失败——"跑完了、没有发现"是合法结果，所以不记降级。
    ref = result.artifacts.get("findings_raw")
    all_findings = self.ctx.store.get_json(ref, Findings).items if ref else []
    cap = None if self.cfg.audit_mode == "standard" else self.cfg.l3.max_triage_findings
    if cap is not None and len(all_findings) > cap:
        selected = _select_for_triage(all_findings, cap)
        result.artifacts["triage_selection"] = self.ctx.store.put_json(
            Findings(items=selected), "l2_triage_selection"
        )
        result.metrics.extra["triage_selected"] = float(len(selected))
        self._wire(
            "L3",
            error=f"L2 保存 {len(all_findings)} 条，L3 本轮判定预算 {len(selected)} 条",
            fallback="l3_triage_budget",
            impact="其余候选仍保存在 L2 全量产物并显示为待核查，可在后续轮次选择",
        )
    else:
        selected = all_findings
    state.payload["findings"] = selected
    # 锚点 finding → 它那两份快照。**必须在这里读回来进 payload**：L4 的
    # harness 差分与 L6 的补丁重建都按 ``finding_id`` 去这份表里取
    # fix^/fix 树，而 L4 在本层之后立刻跑（``_build_verifier`` 里读它）。
    # 同样是条件产物：没有锚点时没有这个 key，不是失败。
    roots_ref = result.artifacts.get("diff_anchor_roots")
    if roots_ref is not None:
        state.payload["diff_anchor_roots"] = self.ctx.store.get_json(
            roots_ref, DiffAnchorRoots
        )


def _collect_l3(self: Pipeline, result: StepResult, state: PipelineState) -> None:
    ref = result.artifacts.get("verdicts")
    state.payload["verdicts"] = (
        self.ctx.store.get_json(ref, Verdicts).items if ref else []
    )


def _collect_l4(self: Pipeline, result: StepResult, state: PipelineState) -> None:
    ref = result.artifacts.get("poc_results")
    state.payload["poc_results"] = (
        self.ctx.store.get_json(ref, PoCResults).items if ref else []
    )

    # §L1 判据 3 的<b>运行时调用方</b>。此前 ``dual_version_rate`` 只有测试在
    # 驱动——判据写好了却没有任何一处生产代码调它，等于没有判据。
    #
    # 算在编排层而不是 L4：L4 只产生样本（它知道每一对建没建成），
    # 判据的消费者是 L7 报告；把两者凑到一起的地方，只有编排层。
    samples_ref = result.artifacts.get("dual_version_samples")
    if samples_ref is not None:
        samples = self.ctx.store.get_json(samples_ref, DualVersionSamples).items
        state.payload["dual_version_rate"] = dual_version_rate(samples)

    # ★ L4→L3 回边（数据回边，非控制流）。``l3_triage.backfill.backfill`` 与
    # ``TriageVerdict.confirmed_by_execution`` 都写好了、也单测过，但此前
    # **没有任何生产调用点**：L4 跑完只要没经这一句，一个跑通的 PoC 就永远
    # 传不回 L3，报告里 "confirmed_by_execution" 恒为 False，
    # "L3 剪掉但 PoC 证明是真漏洞" 的 finding 会被报告读成 uncertain。
    #
    # 放在编排层而不是 l4_poc 内部：架构守卫禁止 l4_poc import l3_triage
    # （白名单只有一处）。L4 只产 PoC 结果，回填是跨层接线，归编排层。
    poc_items = state.payload.get("poc_results", [])
    verdicts_in = state.payload.get("verdicts", [])
    if poc_items and verdicts_in:
        backfilled = backfill(verdicts_in, poc_items)
        changed = sum(
            a.confirmed_by_execution != b.confirmed_by_execution
            for a, b in zip(verdicts_in, backfilled, strict=True)
        )
        state.payload["verdicts_triaged"] = verdicts_in  # 回填前，供对照
        state.payload["verdicts"] = backfilled
        if changed:
            ref = self.ctx.store.put_json(Verdicts(items=backfilled), "l4_verdicts")
            state.artifacts["verdicts_backfilled"] = ref
            state.payload["verdicts_backfilled"] = ref


def _collect_l5(self: Pipeline, result: StepResult, state: PipelineState) -> None:
    """★ L5 有四项输入不是上游层产的，必须显式承认拿不到。

    公告目标 / commit 匹配报告 / fix^ 快照 / 影响矩阵分别来自
    ``ingest-advisories`` / ``match-fix-commits`` / ``materialize-snapshots`` /
    ``impact-matrix`` 四个独立 CLI。它们**不在流水线的链路上**，而 L5 少了
    它们只会安静地什么都不接地——产物里"没有 CVE"和"这条 finding 确实
    没有对应 CVE"完全一样。所以这里逐项点名，把差别写进降级。
    """
    external = (
        (
            "security_targets",
            "公告目标清单（ingest-advisories 的产物）",
            "L5 没有任何公告可比对，全部 finding 都不会获得 CVE 编号；"
            "报告不得把'未接地'表述为'确认无关联 CVE'",
        ),
        (
            "commit_reports",
            "修复提交匹配报告（match-fix-commits 的产物）",
            "CVE 映射缺少修复提交证据，接地结果会停在 commit_candidate_unknown",
        ),
        (
            "snapshots",
            "fix^ 易受攻击快照（materialize-snapshots 的产物）",
            "定向扫描的 ready 目标为空，本次不会产生任何回扫计划",
        ),
        (
            "impact_by_cve",
            "分支影响矩阵（impact-matrix 的产物）",
            "接地结果缺少受影响版本区间，分支影响这一评分项本次为空",
        ),
    )
    for key, what, why in external:
        if not state.payload.get(key):
            self._missing("L5", what, why)

    # 本层产出，供 L7 汇总
    ref = result.artifacts.get("groundings")
    if ref is not None:
        state.payload["groundings"] = self.ctx.store.get_json(
            ref, GroundingReport
        ).items
    scan_ref = result.artifacts.get("targeted_scan_plan")
    if scan_ref is not None:
        state.payload["targeted_scan_plan"] = self.ctx.store.get_json(
            scan_ref, TargetedScanPlan
        )


def _collect_l6(self: Pipeline, result: StepResult, state: PipelineState) -> None:
    """L6 的补丁与验证结果是 L7 最终报告的直接输入。"""
    ref = result.artifacts.get("patch_results")
    state.payload["patch_results"] = (
        self.ctx.store.get_json(ref, PatchResults).items if ref else []
    )


#: stage → 接线器。L7 是终点，不需要收集器。
_COLLECTORS = {
    "L0": _collect_l0,
    "L1": _collect_l1,
    "L2": _collect_l2,
    "L3": _collect_l3,
    "L4": _collect_l4,
    "L5": _collect_l5,
    "L6": _collect_l6,
}


def run_pipeline(
    cfg: Config,
    run: RunContext,
    workspace: Workspace,
    prior: PriorEvidence | None = None,
    *,
    initial_payload: Mapping[str, Any] | None = None,
    progress: bool = False,
) -> PipelineResult:
    """便捷入口。

    ``prior`` 是上一轮的回边载荷（见 :mod:`ohos_audit.graph.priors`），
    ``initial_payload`` 是本次显式注入的层输入（公告目标、快照、query 统计等）。
    两者都是**输入**而非产物，所以都在这里进、不写进 state。
    """
    pipeline = Pipeline(cfg, run, workspace, prior)
    pipeline.progress.console = progress
    return pipeline.run(initial_payload=initial_payload)


def _select_for_triage(findings: list[Finding], cap: int) -> list[Finding]:
    """Bound L3 context/model work while preserving explicit fix anchors."""
    if len(findings) <= cap:
        return findings
    anchors = [f for f in findings if f.tier == l3.DIFF_TIER]
    targeted = [f for f in findings if f.tier == "lexical" and f.cwe in {"CWE-20", "CWE-281"}]
    candidates = [f for f in findings if f.tier != l3.DIFF_TIER and f not in targeted]
    available = max(0, cap - len(anchors))
    return [*anchors, *targeted[:available],
            *enforce_finding_budget(candidates, max(0, available - len(targeted)))]


def _dedupe_findings(items: Sequence[Finding]) -> list[Finding]:
    """按稳定 finding_id 去重，保留首次出现的宽扫结果。"""
    seen: set[str] = set()
    output: list[Finding] = []
    for item in items:
        if item.finding_id in seen:
            continue
        seen.add(item.finding_id)
        output.append(item)
    return output


def _build_llm_or_reason(cfg: Config, tier: str) -> tuple[Any, str]:
    """构造模型档客户端；失败时返回 ``(None, 具名原因)`` 而不是静默吞掉。

    第一性：编排层是三处注入点（L3/L4/L6）的**唯一共同持有者**，把原因在这里
    定型（``core.llm.unavailable_reason`` 归一类别），再经各层的 ``Services``
    传下去，各层就只需在跑批时把它记进自己的降级账本 —— 既不必各自
    ``try/except`` 一遍，也不会出现"L4 记了、L6 忘了"这种漂移。此前这三处
    各写各的 ``except Exception: llm = None``，把四种修法不同的故障压成同一个
    ``model_id: none``。
    """
    from ohos_audit.core import build_llm, unavailable_reason

    try:
        return build_llm(cfg, tier), ""
    except Exception as e:  # noqa: BLE001 - 任何构造失败都转成具名原因，见 docstring
        return None, unavailable_reason(e)


def _diff_anchors(payload: Mapping[str, Any]) -> list[DiffAnchor]:
    """载荷里的差分锚点，对象与字典两种形态都认。

    两种都要认的理由：``--diff-anchors`` 从 JSON 文件读进来的是字典，而测试
    与图版直接塞的是模型对象。只认一种的后果不是报错，是**整批锚点被静默
    丢掉** —— 那一轮的 L2 就退化成"没有靶子的常规扫描"，报告里看不出区别。
    """
    return [
        item if isinstance(item, DiffAnchor) else DiffAnchor.model_validate(item)
        for item in payload.get("diff_anchors") or []
    ]


def _l4_repo_roots(
    ws: Workspace, run_ctx: RunContext, payload: Mapping[str, Any]
) -> dict[str, str]:
    """L4 眼里"哪个仓的源码在哪"。

    默认是工作树 ``repos/<repo>``；差分锚点给了 ``vuln_root`` 时**改用它** ——
    锚点行号是那棵树里的行号，harness 的 include 根、兄弟单元的路径、生成
    harness 时读的目标文件，全都得来自同一棵树。拿工作树去编会编到另一份
    代码上，而崩不崩、崩在哪，证明的都是那一份。
    """
    roots = {r: str(ws.repos / r) for r in run_ctx.repos}
    for anchor in _diff_anchors(payload):
        if anchor.vuln_root and Path(anchor.vuln_root).is_dir():
            roots[anchor.repo] = anchor.vuln_root
    return roots


def _l4_history_evidence(
    payload: Mapping[str, Any],
) -> tuple[dict[str, tuple[str, str]], dict[str, tuple[str, str]]]:
    """Join classified fixes to immutable snapshots without guessing identity."""
    snapshots = list(payload.get("snapshots", []))
    by_fix: dict[tuple[str, str], list[Any]] = {}
    for snapshot in snapshots:
        if snapshot.status not in {"created", "reused"}:
            continue
        if not snapshot.fix_commit or not snapshot.vulnerable_commit:
            continue
        key = (snapshot.repo.casefold(), snapshot.fix_commit.casefold())
        by_fix.setdefault(key, []).append(snapshot)

    proposals: dict[str, set[tuple[str, str, str, str]]] = {}
    for report in payload.get("commit_reports", []):
        for match in report.matches:
            accepted = [item for item in match.candidates if item.is_security_fix is True]
            if len(accepted) != 1:
                continue
            candidate = accepted[0]
            if candidate.repo.casefold() != match.repo.casefold():
                continue
            if re.fullmatch(r"[0-9a-fA-F]{40}", candidate.commit) is None:
                continue
            joined = by_fix.get((match.repo.casefold(), candidate.commit.casefold()), [])
            if len(joined) != 1:
                continue
            snapshot = joined[0]
            if any(
                re.fullmatch(r"[0-9a-fA-F]{40}", value) is None
                for value in (snapshot.vulnerable_commit, snapshot.fix_commit)
            ):
                continue
            proposals.setdefault(match.finding_id, set()).add(
                (
                    snapshot.vulnerable_commit,
                    snapshot.fix_commit,
                    snapshot.snapshot_path,
                    snapshot.fixed_snapshot_path,
                )
            )

    commits: dict[str, tuple[str, str]] = {}
    roots: dict[str, tuple[str, str]] = {}
    for finding_id, values in proposals.items():
        if len(values) != 1:
            continue
        vulnerable, fix, vulnerable_root, fixed_root = next(iter(values))
        commits[finding_id] = (vulnerable, fix)
        if vulnerable_root and fixed_root:
            roots[finding_id] = (vulnerable_root, fixed_root)
    return commits, roots
