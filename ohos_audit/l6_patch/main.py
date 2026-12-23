"""L6 主入口。"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from ohos_audit.core import (
    FALLBACK_LLM_UNAVAILABLE,
    IMPACT_LLM_UNAVAILABLE,
    BudgetExceeded,
    BuildService,
    Finding,
    Grounding,
    LLMClient,
    LLMError,
    PatchFailure,
    PatchResult,
    PoCResult,
    PoCStatus,
    SecurityTarget,
    Signature,
    SnapshotRecord,
    StepContext,
    StepMetrics,
    StepResult,
    VerificationResult,
    make_result,
    read_function,
)

from .failure import build_feedback, patch_targets_sink
from .generate import generate_patch
from .minimal import is_minimal
from .retrieve import build_corpus, retrieve_fixes
from .schema import PatchCandidate, PatchCandidates, PatchResults, RetrievalHit
from .verify import RebuildArtifact, ReplayPoC, verify

LAYER = "L6"
STAGE = "patch"


@dataclass(frozen=True)
class PatchInputs:
    """L6 批处理输入；列表形式仍兼容旧流水线调用。"""

    poc_results: list[PoCResult] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    groundings: list[Grounding] = field(default_factory=list)
    security_targets: list[SecurityTarget] = field(default_factory=list)
    snapshots: list[SnapshotRecord] = field(default_factory=list)
    retrieval_corpus: list[RetrievalHit] = field(default_factory=list)


class RescanPatch(Protocol):
    def __call__(self, finding: Finding, patch: str) -> tuple[bool, str]: ...


@dataclass
class Services:
    """L6 的外部依赖，由编排层注入，层内不导入 L1/L4 实现。"""

    llm: LLMClient | None = None
    #: 没有模型时的具名原因（``unavailable_reason`` 的产物，见 core.llm）。
    #:
    #: 第一性：``llm is None`` 是四种修法不同的故障的并集（没凭据 / 没装
    #: langchain / 模型名错 / 配额或网络）。不带原因的话，"L6 全 give_up"
    #: 在报告里无法与"其实有模型、只是补丁没验过"区分。编排层构造失败时
    #: 把原因塞在这里，``run`` 在**确实需要模型**时记一条整层降级。
    llm_unavailable_reason: str = ""
    build: BuildService | None = None
    replay_poc: ReplayPoC | None = None
    rescan_patch: RescanPatch | None = None
    #: 按 PoC **自己的**执行产物重建（通道 A 的 harness 二进制），而不是建仓库
    #: 产品。缺省 None = 退回 ``build``，即"仓产品即判据载体"的通道 B 形态。
    #: 两者的差别见 ``verify.RebuildArtifact``。
    rebuild_artifact: RebuildArtifact | None = None
    #: "补丁后不崩"要在第二个优化档位上复核（见 ``verify`` 的复核那一节）。
    #: 空串 = 不复核。档位字符串由编排层注入：它是 harness 编译的属性，
    #: L6 不认识它，只负责"复核不过就判失败"。
    corroboration_opt_level: str = ""
    repo_roots: dict[str, str] = field(default_factory=dict)

    def repo_root(self, repo: str) -> str:
        return self.repo_roots.get(repo, "")


def run(
    ctx: StepContext,
    inputs: PatchInputs | list[PoCResult],
    deps: Services | None = None,
) -> StepResult:
    """执行本层。

    顺序不可颠倒：
      DONE(step-1): verify.py 双验证器 + 官方修复校准入口
      DONE(step-2): retrieve.py 历史修复检索与缓存
      DONE(step-3): generate.py 结构化 LLM 生成 + format-patch
      DONE(step-4): minimal.py 最小性检查
      DONE(step-5): failure.py 失败分流与有界重试

    产出 PatchResult 列表 → L7
    """
    if isinstance(inputs, list):
        inputs = PatchInputs(poc_results=inputs)
    deps = deps or Services()
    started = time.perf_counter()
    results: list[PatchResult] = []
    candidates: list[PatchCandidate] = []
    artifacts: dict[str, str] = {}

    with ctx.step_scope(LAYER, STAGE):
        if (
            deps.llm is None
            and deps.llm_unavailable_reason
            and any(_patch_eligible(ctx, poc) for poc in inputs.poc_results)
        ):
            # ★ 整层降级，一条就够 —— 且**只在模型真被需要时**记。
            # 第一性：本层的模型只用来生成补丁，而生成补丁的前置是
            # "有一条已验证的 PoC"（``_patch_one`` 第一句就按 is_verified 短路）。
            # 若一条都没有，L6 的 give_up 成因是"上游没给出可验证 PoC"，
            # 与有没有模型无关——那种情况下记"未接入 LLM"会把报告读偏。
            # 真有 PoC 却全失败时，这条降级才回答"为什么"。
            ctx.degradations.record(
                repo=None,
                error=f"L6 未接入 LLM（{deps.llm_unavailable_reason}）",
                fallback=FALLBACK_LLM_UNAVAILABLE,
                impact=IMPACT_LLM_UNAVAILABLE,
            )
        corpus = list(inputs.retrieval_corpus)
        if not corpus and inputs.security_targets and inputs.snapshots:
            corpus = build_corpus(ctx, inputs.security_targets, inputs.snapshots)

        findings = {item.finding_id: item for item in inputs.findings}
        groundings = {item.finding_id: item for item in inputs.groundings}
        snapshots = {
            (item.cve_id, item.repo.casefold()): item for item in inputs.snapshots
        }
        for poc in inputs.poc_results:
            finding = findings.get(poc.finding_id)
            if finding is None:
                results.append(
                    _give_up(ctx, poc, "缺少对应 Finding，无法生成补丁", repo=None)
                )
                continue
            result, attempted = _patch_one(
                ctx,
                finding,
                poc,
                deps,
                corpus,
                groundings.get(finding.finding_id),
                snapshots,
            )
            results.append(result)
            candidates.extend(attempted)
            if result.patch:
                artifacts[f"patch:{result.finding_id}"] = ctx.store.put_bytes(
                    result.patch.encode("utf-8"), "l6_patch", suffix=".patch"
                )

        if results:
            artifacts["patch_results"] = ctx.store.put_json(
                PatchResults(items=results), "l6_patch_results"
            )
        if candidates:
            artifacts["patch_attempts"] = ctx.store.put_json(
                PatchCandidates(items=candidates), "l6_patch_attempts"
            )

    return make_result(
        ctx,
        layer=LAYER,
        stage=STAGE,
        artifacts=artifacts,
        metrics=StepMetrics(
            wall_time_s=round(time.perf_counter() - started, 3),
            peak_rss_mb=0.0,
            extra=_summary(results, candidates),
        ),
    )


def _patch_eligible(ctx: StepContext, poc: PoCResult) -> bool:
    """One mode gate for both model demand and actual patch dispatch."""
    if ctx.cfg.audit_mode == "strict":
        return poc.is_verified and poc.product_entry_verified
    return poc.is_verified or poc.status is PoCStatus.CRASH_OBSERVED


def _patch_one(
    ctx: StepContext,
    finding: Finding,
    poc: PoCResult,
    deps: Services,
    corpus: list[RetrievalHit],
    grounding: Grounding | None,
    snapshots: dict[tuple[str, str], SnapshotRecord],
) -> tuple[PatchResult, list[PatchCandidate]]:
    if not _patch_eligible(ctx, poc):
        return _give_up(
            ctx,
            poc,
            f"原始 PoC 状态为 {poc.status.value}，不能作为补丁判据",
            repo=finding.repo,
        ), []
    missing = [
        name
        for name, value in (
            ("LLM", deps.llm),
            ("构建服务", deps.build),
            ("PoC 复跑适配器", deps.replay_poc),
        )
        if value is None
    ]
    if missing:
        return _give_up(
            ctx,
            poc,
            f"缺少 L6 运行依赖：{'、'.join(missing)}",
            repo=finding.repo,
        ), []

    examples = retrieve_fixes(ctx, finding, corpus=corpus)
    commit, source_root = _revision_for(ctx, finding, grounding, snapshots, deps)
    context = _source_context(finding, source_root)
    # ★ 生成器与验证器必须看同一份判据：``verify`` 那边按 ``poc_dir`` 里的
    # harness 重建产物来判"补丁修没修好"，生成器这边却只看 sink 附近的代码，
    # 于是模型只能猜根因。见 ``_poc_context``。
    poc_context, evidence_sources = _poc_context(ctx, poc)
    target = (ctx.run.targets or ["arm64"])[0]
    feedback = ""
    attempted: list[PatchCandidate] = []
    last = VerificationResult(ok=False, failure=PatchFailure.MAX_ATTEMPTS)
    terminal = False
    attempts_used = 0

    for attempt in range(1, ctx.cfg.l6.max_patch_attempts + 1):
        attempts_used = attempt
        try:
            candidate = generate_patch(
                ctx,
                finding,
                examples,
                deps.llm,  # type: ignore[arg-type]
                feedback,
                source_context=context,
                poc_context=poc_context,
                evidence_sources=tuple(evidence_sources) + (("crash_only",) if poc.status is PoCStatus.CRASH_OBSERVED else ()) ,
                attempt=attempt,
            )
        except BudgetExceeded:
            raise
        except (LLMError, ValueError) as exc:
            last = VerificationResult(
                ok=False,
                failure=PatchFailure.MAX_ATTEMPTS,
                detail=f"补丁生成失败：{type(exc).__name__}: {exc}",
            )
            feedback = build_feedback(last, "")
            ctx.degradations.record(
                repo=finding.repo,
                error=f"{finding.finding_id}: {last.detail}",
                fallback="patch_generation_retry",
                impact="本轮没有可验证候选，L6 将在预算内继续重试",
            )
            continue

        attempted.append(candidate)
        minimal, note = is_minimal(candidate.patch, ctx.cfg)
        if not minimal:
            last = VerificationResult(
                ok=False, failure=PatchFailure.TOO_LARGE, detail=note
            )
            feedback = build_feedback(last, candidate.patch)
            continue

        last = verify(
            candidate.patch,
            poc,
            deps.build,  # type: ignore[arg-type]
            repo=finding.repo,
            commit=commit,
            target=target,
            replay_poc=deps.replay_poc,  # type: ignore[arg-type]
            source_root=source_root,
            finding=finding,
            rebuild_artifact=deps.rebuild_artifact,
            corroboration_opt_level=deps.corroboration_opt_level,
            allow_crash_only=ctx.cfg.audit_mode == "standard",
        )
        if last.ok and not patch_targets_sink(
            candidate.patch,
            poc,
            sink_file=finding.sink.file,
            sink_func=finding.sink.func,
        ):
            last = VerificationResult(
                ok=False,
                failure=PatchFailure.POC_STILL_TRIGGERS,
                detail="PoC 不再触发，但补丁没有改到报告的 sink 文件/函数；拒绝假成功",
                compile_log_ref=last.compile_log_ref,
            )
        if last.ok and ctx.cfg.l6.rescan_after_patch:
            if deps.rescan_patch is None:
                last = VerificationResult(
                    ok=False,
                    detail=(
                        "配置要求补丁后重跑 L2（l6.rescan_after_patch=true），"
                        "但编排层未注入 rescan_patch"
                    ),
                    compile_log_ref=last.compile_log_ref,
                )
                terminal = True
            else:
                try:
                    clean, detail = deps.rescan_patch(finding, candidate.patch)
                except Exception as exc:  # 外部 L2 适配器失败不是补丁不安全的证据
                    last = VerificationResult(
                        ok=False,
                        detail=f"补丁后 L2 重扫失败：{type(exc).__name__}: {exc}",
                        compile_log_ref=last.compile_log_ref,
                    )
                    terminal = True
                else:
                    if not clean:
                        last = VerificationResult(
                            ok=False,
                            failure=PatchFailure.REGRESSION_FOUND,
                            detail=detail or "补丁后 L2 重扫出现新增告警",
                            compile_log_ref=last.compile_log_ref,
                        )
        if last.ok:
            return PatchResult(
                finding_id=finding.finding_id,
                status="verified" if poc.is_verified else "unverified",
                patch=candidate.patch,
                line_count=candidate.line_count,
                attempts=attempt,
                recounted_hunks=candidate.recounted_hunks,
                verification=last,
                reused_poc=poc.poc_dir,
                evidence_level=poc.status.value,
            ), attempted
        if last.failure is None:
            terminal = True
            break
        feedback = build_feedback(last, candidate.patch)

    best = attempted[-1] if attempted else None
    return PatchResult(
        finding_id=finding.finding_id,
        status="give_up" if terminal or best is None else "unverified",
        patch=best.patch if best else "",
        line_count=best.line_count if best else 0,
        attempts=attempts_used,
        recounted_hunks=best.recounted_hunks if best else 0,
        verification=last,
        reused_poc=poc.poc_dir,
    ), attempted


def _revision_for(
    ctx: StepContext,
    finding: Finding,
    grounding: Grounding | None,
    snapshots: dict[tuple[str, str], SnapshotRecord],
    deps: Services,
) -> tuple[str, str | None]:
    if grounding and grounding.cve_id:
        snapshot = snapshots.get((grounding.cve_id, finding.repo.casefold()))
        if snapshot and snapshot.status in {"created", "reused"}:
            root = snapshot.snapshot_path or deps.repo_root(finding.repo)
            if snapshot.vulnerable_commit and root:
                return snapshot.vulnerable_commit, root
    root = deps.repo_root(finding.repo)
    if not root:
        candidate = ctx.workspace.repos / finding.repo
        root = str(candidate) if candidate.is_dir() else ""
    return "HEAD", root or None


def _source_context(finding: Finding, source_root: str | None) -> str:
    if source_root:
        bodies: list[str] = []
        for loc in finding.path or [finding.source, finding.sink]:
            body = read_function(source_root, loc.file, loc.line)
            if body and body not in bodies:
                bodies.append(body)
        if bodies:
            return "\n\n".join(bodies)
    return "\n\n".join(
        f"{loc.file}:{loc.line} {loc.func}\n{loc.code}".rstrip()
        for loc in (finding.path or [finding.source, finding.sink])
    )


#: harness 源码进 prompt 的上限。够装一份几十行的 harness，又不至于让
#: prompt 被一层层包进来的仓库头文件挤爆（``harness.c`` 里 ``#include
#: "exec.c"``，本身很短；真被截断时下面的说明会点出来）。
_POC_SOURCE_LIMIT = 6_000


def _signature_text(sig: Signature | None) -> str:
    """签名的人话坐标。``None`` 如实说"未记录"，不编一个空的。"""
    if sig is None:
        return "（未记录）"
    return f"{sig.error_type or '?'} @ {sig.func or '?'}:{sig.line}"


def _poc_context(ctx: StepContext, poc: PoCResult) -> tuple[str, list[str]]:
    """把**已验证 PoC 的触发证据**写给生成器。返回 (文本, 证据来源标签)。

    第一性：本层判"补丁修没修好"的判据就是这份 PoC —— ``verify`` 里
    ``rebuild_artifact`` 重新编译的是 ``poc_dir`` 里那份 harness，补丁算不算
    通过由它崩不崩决定。**验证器读的判据，生成器却看不到**：模型只能对着
    sink 附近的代码猜根因。实测（2026-10-10，mksh CVE-2025-25218）：三次生成
    全部猜成"ktenter 返回 NULL 时 tp 未判空"，而真实根因是
    ``findcom(NULL, …)`` 的入参为空、崩在 ``hash``（var.c:1755）里；补丁打在
    tp 上，复跑照崩 —— 而那份 harness 里第一句就是 ``findcom(NULL, FC_PATH)``。

    给的是**运行期证据**（通道、稳定复现次数、实测崩点与报告 sink 的落差、
    sanitizer 原文）与**复现器本身**，不是 ``Finding.fix_hunk``：参考补丁是
    答案，复现器是题面。需要说清的是二者的血缘 —— 差分锚点这一路（``tier=
    diff``）的 harness 确实是照参考补丁反推出来的触发前提（见
    ``channel_a.differential._fix_context``），但那条路线本身就是"复现已知
    CVE"，harness 是它公开的产物；``evidence_sources`` 把这件事记进产物，
    免得日后有人把"照复现器写的补丁"读成"模型独立定位的根因"。

    ``poc_dir`` 里的 harness 可能已经不在（产物被搬走/清理）：那就只给运行期
    证据，并在标签里记 ``harness:missing``，**不假装给过**。
    """
    sources: list[str] = []
    rows = [
        "这个缺陷**已经用可执行 PoC 复现并验证过**，下面是你手上有的全部证据：",
        f"- 判定通道：{poc.channel.value}（形态 {poc.shape.value}，"
        f"连续 {poc.stable_runs} 次稳定复现）",
        f"- 报告的 sink（L2 认为的崩点）：{_signature_text(poc.expected_signature)}",
        f"- 实测崩点：{_signature_text(poc.actual_signature)}",
    ]
    sources.append("signature")
    if (proof := (poc.impact_proof or "").strip()):
        rows.append(f"- 影响证明（sanitizer 原文）：\n{proof}")
        sources.append("impact_proof")
    if poc.harness_differential is not None:
        rows.append(
            f"- 差分判定：{poc.harness_differential.verdict.value}"
            f"（{poc.harness_differential.detail}）"
        )
        sources.append("harness_differential")

    note = (
        "\n修的时候请注意：**实测崩点未必等于报告的 sink**。"
        "崩在 sink 调用的下一层，说明坏值是从 sink 传下去的 —— "
        "要修的是那个入参／局部变量在 sink 入口处的来历，而不是崩溃函数本身。"
    )
    source_text, source_label = _harness_source(ctx, poc)
    if source_text:
        sources.append(source_label)
        rows.append(
            f"- 复现器（{poc.poc_dir}/harness，就是上面这一路判据实际跑的程序）：\n"
            f"```c\n{source_text}\n```"
        )
    else:
        sources.append(source_label)

    return "\n".join(rows) + "\n" + note + "\n", sources


def _harness_source(ctx: StepContext, poc: PoCResult) -> tuple[str, str]:
    """读 ``poc_dir`` 里的 harness 源码。返回 (文本, 标签)。"""
    if not poc.poc_dir:
        return "", "harness:missing"
    root = (Path(ctx.workspace.run_dir) / poc.poc_dir).resolve()
    run_dir = Path(ctx.workspace.run_dir).resolve()
    # 越界读与"读不到"分开记：前者是产物被污染的征兆，不是"文件没了"。
    if not root.is_relative_to(run_dir):
        return "", "harness:escapes_run_dir"
    for name in ("harness.c", "harness.cpp"):
        path = root / name
        if path.is_file():
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                return "", f"harness:{name}:unreadable"
            clipped = text[:_POC_SOURCE_LIMIT]
            if len(text) > _POC_SOURCE_LIMIT:
                clipped += "\n/* …（复现器过长，此处截断）*/"
            return clipped.rstrip(), f"harness:{poc.poc_dir}/{name}"
    return "", "harness:missing"


def _give_up(
    ctx: StepContext,
    poc: PoCResult,
    detail: str,
    *,
    repo: str | None,
) -> PatchResult:
    ctx.degradations.record(
        repo=repo,
        error=f"{poc.finding_id}: {detail}",
        fallback="patch_give_up",
        impact="该 finding 不产生已验证补丁，L7 必须与 verified 补丁分开展示",
    )
    return PatchResult(
        finding_id=poc.finding_id,
        status="give_up",
        verification=VerificationResult(
            ok=False, failure=PatchFailure.MAX_ATTEMPTS, detail=detail
        ),
        reused_poc=poc.poc_dir,
    )


def _summary(
    results: list[PatchResult], candidates: list[PatchCandidate]
) -> dict[str, float]:
    return {
        "in": float(len(results)),
        "verified": float(sum(item.status == "verified" for item in results)),
        "crash_patch_candidates": float(sum(item.evidence_level == "crash_observed" and bool(item.patch) and bool(item.verification and item.verification.ok) for item in results)),
        "unverified": float(sum(item.status == "unverified" for item in results)),
        "give_up": float(sum(item.status == "give_up" for item in results)),
        "attempts": float(sum(item.attempts for item in results)),
        "candidates": float(len(candidates)),
        #: 落盘补丁里有几个 hunk 头是按正文重算过的。见 ``PatchResult``。
        "recounted": float(sum(item.recounted_hunks for item in results)),
    }


__all__ = ["PatchInputs", "Services", "run"]
