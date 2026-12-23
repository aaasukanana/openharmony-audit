"""LangGraph 版编排 —— 需要并发与断点续跑时才用。

第一性：<b>延迟导入</b>。顺序版（pipeline.py）已经能跑通全流程，
LangGraph 带来的是 fan-out 与 checkpointer，不是"能不能跑"。
所以没装 langgraph 时，其余部分应当照常工作——本模块在 <b>函数内</b>
导入 langgraph，模块级一个重依赖都不碰（``graph/tests/test_pipeline.py``
在模块级 import 这里的 ``CONCURRENCY``，它必须永远可导入）。

对应关系：
  · fan-out 按仓库     → L2（100+ 仓库天然可并行，CodeQL 建库吃内存）
  · fan-out 按 finding → L4（沙箱执行 + 构建吃 CPU/内存）
  · 循环子图           → L4 通道 A/B、L6 补丁（都含重试环）
  · 数据回边           → L4→L3 回填、L7→L0 缺口清单

## 为什么 L3/L6 不 fan-out（与 ARCHITECTURE_DETAILED.md §6.8 的差异，是有意的）

§6.8 画的是 L3 按 finding fan-out。**本实现没做**，因为做了会静默改变
报告内容：L3 的 ``run`` 把"加载抑制表 + ``note_missing_table``"与
"抑制统计汇总"这类<b>整批级</b>动作和逐条判定写在一起，按 finding 切开后
这些记录会按 finding 数重复出现；L6 的检索语料同理。降级条数变多不是
"更诚实"，而是与顺序版对不上的另一套口径——报告里两个数都叫"降级条数"。

所以 fan-out 只落在**能证明与顺序版等价**的两处（见下），其余保持批节点。
"哪些层可并行"由本节显式声明，而不是靠 §6.8 的图默认。

## 两处 fan-out 的等价性论证

L2 按仓库：``open_batch``（选 query 集 + "名单来自文献"降级）由 dispatch
跑一次，``close_batch``（语言覆盖闸门）由 join 跑一次，``enforce_finding_budget``
由 join 对**合并后**的 findings 应用一次——与顺序版逐字相同。单元里只剩
``analyze_repo``（建库 + 跑 query + 单仓失败隔离），本来就是仓级的。

L4 按 finding：``confirmed`` 过滤由 dispatch 做一次；``FALLBACK_NO_POC``
（"全部被剪掉"）由 join 记一次；每个 worker 拿 ``dataclasses.replace(deps,
dual_version=[])`` 的<b>私有</b>样本表，join 拼接后发布唯一一份
``DualVersionSamples``——与顺序版一条 list 累积的结果相同。

两条回边都不是控制流边（见 ``build_graph`` 的说明）。
"""

from __future__ import annotations

import dataclasses
import operator
import sqlite3
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Annotated, Any, TypedDict

from ohos_audit.core import (
    FALLBACK_NO_POC,
    Config,
    Degradation,
    DegradationLog,
    DualVersionSample,
    DualVersionSamples,
    Finding,
    HeuristicLeads,
    LLMError,
    PoCResult,
    RunContext,
    StepMetrics,
    StepResult,
    TargetedScanPlan,
    Workspace,
    build_manifest,
    save_manifest,
    tally_degradations,
)
from ohos_audit.l2_dataflow import main as l2
from ohos_audit.l2_dataflow.filter import enforce_finding_budget
from ohos_audit.l2_dataflow.main import analyze_repo, close_batch, open_batch
from ohos_audit.l2_dataflow.schema import AnalysisInputs, Findings, QueryCatalog
from ohos_audit.l3_triage import main as l3
from ohos_audit.l4_poc import main as l4
from ohos_audit.l4_poc.schema import Attempts, AttemptTrace, PoCResults

from .pipeline import STAGES, Pipeline, PipelineResult, PipelineState, _dedupe_findings

#: 并发度分档配置。
#:
#: 第一性：不同节点类型的瓶颈完全不同——
#: 静态分析吃内存（CodeQL 建库单实例数十 GB），
#: LLM 节点是 IO 受限可以高并发，fuzzing 吃满 CPU。
#: 用同一个并发度跑所有节点，要么 L2 OOM，要么 L3 慢得离谱。
CONCURRENCY: dict[str, int] = {
    "l1_index": 4,      # 内存受限
    "l2_dataflow": 4,   # 内存受限
    "l3_triage": 32,    # IO 受限
    "l6_patch": 8,
    "l4_poc": 8,        # CPU + 沙箱资源
    "l4_fuzz": 4,       # fuzzing 吃满 CPU，必须低于普通执行
}

#: 图上的节点名。新增/改名都要同步 ``_STAGE_NODES`` 与
#: ``Config.graph.interrupt_before`` 的文档——LangGraph 认的是节点名。
NODES: tuple[str, ...] = (
    "l0_attack_surface",
    "l1_index",
    "l2_dispatch",
    "l2_repo",
    "l2_join",
    "l3_triage",
    "l4_dispatch",
    "l4_poc",
    "l4_join",
    "l5_ground",
    "l6_patch",
    "l7_report",
)

#: 逐层跑（不 fan-out）的节点 → 层号。八个层各有一个归属节点。
_BATCH_NODES: dict[str, str] = {
    "l0_attack_surface": "L0",
    "l1_index": "L1",
    "l3_triage": "L3",
    "l5_ground": "L5",
    "l6_patch": "L6",
    "l7_report": "L7",
}


# ============================================================ 图状态
#
# 第一性：checkpoint 里**只放原语**。``PipelineState.payload`` 里有 pydantic
# 对象（verdicts/findings…）与注入的服务句柄（verifier/l6_services/llm），
# 直接进 state 会让 SqliteSaver 在序列化时炸掉，或者悄悄存进一个不可恢复的
# pickle。所以图状态里存量化的 ``StepResult``、artifact **ref 字符串**与
# 量化后的 ``Degradation``；对象在进程内的 ``PipelineState`` 里活着。


def _merge(left: Mapping[str, Any], right: Mapping[str, Any]) -> dict[str, Any]:
    """artifact ref 表的合并 reducer：后写的键覆盖先写的。"""
    return {**(left or {}), **(right or {})}


class GraphState(TypedDict, total=False):
    #: 下游可见的规范 artifact ref（``key -> ref``）。
    artifacts: Annotated[dict[str, str], _merge]
    #: 已完成的层步骤（量化后的 ``StepResult``）。``operator.add`` 累积。
    steps: Annotated[list[dict[str, Any]], operator.add]
    #: 接线降级（量化后的 ``Degradation``）。``operator.add`` 累积。
    wiring: Annotated[list[dict[str, Any]], operator.add]
    #: fan-out 单元结果。join 按单元里的 ``index`` 排序，不依赖完成顺序。
    l2_units: Annotated[list[dict[str, Any]], operator.add]
    l4_units: Annotated[list[dict[str, Any]], operator.add]
    #: L2 dispatch 算出的 catalog ref 与它记下的批级降级。
    l2_catalog_ref: str
    l2_pre: list[dict[str, Any]]
    #: L4 dispatch 算出的待验证 finding（量化）。
    l4_targets: list[dict[str, Any]]
    #: 瞬态：只存在于 Send 载荷里。
    unit: dict[str, Any]


def _dump(item: Any) -> dict[str, Any]:
    return item.model_dump(mode="json")


def _deg_dumps(items: Sequence[Degradation]) -> list[dict[str, Any]]:
    return [_dump(d) for d in items]


# ============================================================ 运行时
#
# 图的节点不能把 ``run/cfg/workspace/服务实例`` 塞进 state（见上），
# 于是这些由闭包持有——``_Runtime`` 就是那个闭包对象。
# 它同时持有<b>进程内的</b> ``Pipeline`` 与 ``PipelineState``：
# 节点对 payload 的写入走它们，对 checkpoint 的写入走返回值。


class _Runtime:
    """图的进程内上下文：一个 ``Pipeline`` + 它的 payload + 注入服务。"""

    def __init__(
        self,
        cfg: Config,
        run: RunContext,
        workspace: Workspace,
        prior: Any = None,
        kernel_runner: Any = None,
        initial_payload: Mapping[str, Any] | None = None,
    ) -> None:
        self.cfg = cfg
        self.run = run
        self.ws = workspace
        self.pipe = Pipeline(cfg, run, workspace, prior)
        self.ctx = self.pipe.ctx
        self.state: PipelineState = self.pipe.seed_payload()
        if initial_payload:
            # 与顺序版 ``Pipeline.run`` 同一处理：显式注入的层输入（公告目标、
            # 快照、query 统计）合并进来，而不是整体替换回边载荷。
            # 不接这一步的话 ``--engine langgraph`` 会把 ``--security-targets``
            # 等参数<b>静默丢掉</b>：图照样跑完，只是所有公告目标都没了。
            self.state.payload.update(initial_payload)
        self.kernel_runner = kernel_runner
        #: 共享 L3 客户端：fan-out 时每个单元复用一个，省掉每单元一次初始化。
        #: 没有凭据时 ``build_llm_or_none`` 返回 None，L3 走既有离线降级。
        self.state.payload.setdefault("l3_llm", l3.build_llm_or_none(self.ctx) if cfg.audit_mode == "strict" else None)
        #: SqliteSaver 的连接要活到进程结束，不能由 context manager 提前 close。
        self._conn: sqlite3.Connection | None = None

    # ---------------------------------------------------------- L2 输入

    def l2_inputs(self, repos: Sequence[str] | None = None) -> AnalysisInputs:
        """本轮 L2 的输入。``repos`` 给了就是"只跑这个切片"。

        与顺序版 ``_run_stage`` 的 L2 分支逐字同源：commits/source_roots/
        build_commands/suppression_table 全部取自 payload。
        """
        p = self.state.payload
        return AnalysisInputs(
            repos=list(self.run.repos if repos is None else repos),
            commits=p.get("commits", {}),
            source_roots=p.get("source_roots", {}),
            build_commands=p.get("build_commands", {}),
            # 与顺序版逐字同源：都取 payload 里那张（``seed_payload`` 铺的），
            # 不直接读 ``_prior``——否则两条引擎路径的 L2 输入可能不同源。
            suppression_table=p.get("suppression_table"),
            # 同上：L1 本轮建成的广度档库，两条引擎路径都要拿到，
            # 否则 fan-out 那条路上"建两遍"照旧。
            breadth_databases=p.get("breadth_databases", {}),
        )

    # ---------------------------------------------------------- L4 依赖

    @property
    def l4_deps(self) -> l4.Services:
        """L4 的外部依赖。payload 里注入了 ``verifier`` 就用注入的（测试用）。"""
        injected = self.state.payload.get("verifier")
        return injected if injected is not None else self.pipe._verifier_for(self.state.payload)


# ============================================================ 通用节点


def _stage_node(rt: _Runtime, node: str) -> Any:
    """批量层节点：直接复用 ``Pipeline.run_stage``（不另写接线）。"""
    stage = _BATCH_NODES[node]

    def run_node(state: GraphState) -> dict[str, Any]:
        before = len(rt.pipe._wiring)
        if stage == "L7":
            # L7 必须看到此前每一层以及接线本身的失败；接线降级没有归属层，
            # 只有编排层数得准。与顺序版 ``run()`` 里那段是同一个函数。
            done = [
                StepResult.model_validate(s) for s in state.get("steps", [])
            ]
            rt.pipe._prime_l7_degradations(rt.state, done)
        result = rt.pipe.run_stage(stage, rt.state)
        return {
            "artifacts": dict(result.artifacts),
            "steps": [_dump(result)],
            "wiring": _deg_dumps(rt.pipe._wiring[before:]),
        }

    return run_node


# ============================================================ L2 fan-out


def _node_l2_dispatch(rt: _Runtime) -> Any:
    def run_node(_state: GraphState) -> dict[str, Any]:
        rt.pipe.progress.start("L2")
        inputs = rt.l2_inputs()
        scratch = DegradationLog(layer="L2", stage=l2.STAGE)
        # 批级前置只跑这一次。各单元拿到的是同一个 catalog —— 每单元各算一遍
        # 会让"未收到实测抑制表"按仓库数重复记。
        catalog = open_batch(inputs, scratch)
        ref = rt.ctx.store.put_json(QueryCatalog(items=catalog), "l2_query_catalog")
        return {"l2_catalog_ref": ref, "l2_pre": _deg_dumps(scratch.items)}

    return run_node


def fan_out_repos(rt: _Runtime) -> Any:
    """路由：给每个仓库发一个单元。没有仓库时直接去 join（不空转图）。"""

    def route(state: GraphState) -> Any:
        from langgraph.types import Send  # noqa: PLC0415

        ref = state.get("l2_catalog_ref", "")
        units = [{"repo": repo} for repo in rt.run.repos]
        raw_plan = rt.state.payload.get("targeted_scan_plan")
        if raw_plan is not None:
            plan = (
                raw_plan
                if isinstance(raw_plan, TargetedScanPlan)
                else TargetedScanPlan.model_validate(raw_plan)
            )
            units.extend(
                {
                    "repo": target.repo,
                    "commit": target.vulnerable_commit,
                    "source_root": target.snapshot_path,
                    "targeted": True,
                }
                for target in plan.targets
                if target.status == "ready"
            )
        if not units:
            return "l2_join"
        return [
            Send("l2_repo", {"index": i, "catalog_ref": ref, **unit})
            for i, unit in enumerate(units)
        ]

    return route


def _node_l2_repo(rt: _Runtime) -> Any:
    def run_node(payload: dict[str, Any]) -> dict[str, Any]:
        repo = payload["repo"]
        catalog = rt.ctx.store.get_json(
            payload["catalog_ref"], QueryCatalog
        ).items
        log = DegradationLog(layer="L2", stage=l2.STAGE)
        if payload.get("targeted"):
            inputs = AnalysisInputs(
                repos=[repo],
                commits={repo: payload["commit"]},
                source_roots={repo: payload["source_root"]},
                suppression_table=rt.state.payload.get("suppression_table"),
            )
        else:
            inputs = rt.l2_inputs(repos=[repo])
        found, ok = analyze_repo(
            rt.ctx, repo, inputs, catalog, log, rt.kernel_runner
        )
        return {
            "l2_units": [
                {
                    "index": payload["index"],
                    "repo": repo,
                    "analyzed": ok,
                    "targeted": bool(payload.get("targeted")),
                    "findings": [_dump(f) for f in found],
                    "degradations": _deg_dumps(log.items),
                }
            ]
        }

    return run_node


def _node_l2_join(rt: _Runtime) -> Any:
    def run_node(state: GraphState) -> dict[str, Any]:
        units = sorted(state.get("l2_units", []), key=lambda u: u["index"])
        findings = [
            Finding.model_validate(f) for u in units for f in u["findings"]
        ]
        targeted = [
            Finding.model_validate(f)
            for u in units
            if u.get("targeted")
            for f in u["findings"]
        ]
        analyzed = sum(1 for u in units if u["analyzed"])

        degs = [Degradation.model_validate(d) for d in state.get("l2_pre", [])]
        for unit in units:
            degs.extend(
                Degradation.model_validate(d) for d in unit["degradations"]
            )
        # 批级后置：与顺序版同一个函数、同样只跑一次。
        scratch = DegradationLog(layer="L2", stage=l2.STAGE)
        close_batch(rt.l2_inputs(), analyzed, scratch)
        degs.extend(scratch.items)

        if rt.cfg.l2.max_findings is not None and len(_dedupe_findings(findings)) > rt.cfg.l2.max_findings:
            scratch.record(fallback="finding_budget_exceeded",
                           error=f"候选 {len(_dedupe_findings(findings))} 超过上限 {rt.cfg.l2.max_findings}",
                           impact="部分规则候选被预算截断；历史 CVE 召回不能据截断后的零命中下结论")
            degs.extend(scratch.items[len(scratch.items) - 1:])
        from ohos_audit.l2_dataflow.inventory import save_all_findings

        from ohos_audit.l2_dataflow.leads import targeted_findings

        with rt.ctx.step_scope("L2", l2.STAGE) as lead_log:
            lead_output, lead_counts = l2.lead_artifacts(rt.ctx, rt.l2_inputs())
        lexical = targeted_findings(rt.ctx.store.get_json(
            lead_output["heuristic_leads"], HeuristicLeads
        ))
        all_findings = _dedupe_findings([*findings, *lexical])
        all_ref = save_all_findings(rt.ctx, all_findings) if all_findings else None
        kept = enforce_finding_budget(all_findings, rt.cfg.l2.max_findings)
        degs.extend(lead_log.items)
        artifacts: dict[str, str] = dict(lead_output)
        if all_ref:
            artifacts["findings_all"] = all_ref
        if kept:
            artifacts["findings_raw"] = rt.ctx.store.put_json(
                Findings(items=kept), "l2_findings"
            )
        if targeted:
            artifacts["targeted_scan_findings"] = rt.ctx.store.put_json(
                Findings(items=_dedupe_findings(targeted)),
                "l2_targeted_scan_findings",
            )
        result = StepResult(
            layer="L2",
            stage=l2.STAGE,
            artifacts=artifacts,
            degradations=degs,
            metrics=StepMetrics(
                wall_time_s=0.0,
                peak_rss_mb=0.0,
                extra={
                    **lead_counts,
                    "lexical_targeted": float(len(lexical)),
                    "with_path": float(sum(bool(f.path) for f in kept)),
                    "complete_paths": float(sum(f.path_complete for f in kept)),
                    "repos": float(len(units)),
                    "findings_total": float(len(all_findings)),
                    "findings": float(len(kept)),
                    "incomplete_path": float(
                        sum(not f.path_complete for f in kept)
                    ),
                    "targeted_scan_units": float(
                        sum(bool(u.get("targeted")) for u in units)
                    ),
                    "targeted_scan_findings": float(len(targeted)),
                },
            ),
        )
        rt.state.artifacts.update(result.artifacts)
        before = len(rt.pipe._wiring)
        rt.pipe._collect("L2", result, rt.state)
        artifacts.update(result.artifacts)
        rt.state.artifacts.update(result.artifacts)
        rt.pipe.progress.finish(result, rt.pipe._wiring[before:])
        return {"artifacts": artifacts, "steps": [_dump(result)]}

    return run_node


# ============================================================ L4 fan-out


def _node_l4_dispatch(rt: _Runtime) -> Any:
    def run_node(_state: GraphState) -> dict[str, Any]:
        rt.pipe.progress.start("L4")
        p = rt.state.payload
        targets = l4.confirmed(p.get("findings", []), p.get("verdicts", []) or [], mode=rt.cfg.audit_mode)
        return {"l4_targets": [_dump(f) for f in targets]}

    return run_node


def fan_out_pocs(_rt: _Runtime) -> Any:
    """路由：给每条被确认的 finding 发一个单元；没有就直接去 join。"""

    def route(state: GraphState) -> Any:
        from langgraph.types import Send  # noqa: PLC0415

        targets = state.get("l4_targets", [])
        if not targets:
            return "l4_join"
        return [
            Send("l4_poc", {"index": i, "finding": target})
            for i, target in enumerate(targets)
        ]

    return route


def _node_l4_poc(rt: _Runtime) -> Any:
    def run_node(payload: dict[str, Any]) -> dict[str, Any]:
        finding = Finding.model_validate(payload["finding"])
        # 每个 worker 一份私有样本表——``Services.dual_version`` 是可变 list，
        # 共享会让两个线程同时 append，产物内容依赖调度。
        deps = dataclasses.replace(rt.l4_deps, dual_version=[])
        log = DegradationLog(layer="L4", stage=l4.STAGE)
        result, trace = l4.verify_finding(rt.ctx, finding, deps, log)
        return {
            "l4_units": [
                {
                    "index": payload["index"],
                    "result": _dump(result),
                    "trace": _dump(trace),
                    "dual_version": [_dump(s) for s in deps.dual_version],
                    "degradations": _deg_dumps(log.items),
                }
            ]
        }

    return run_node


def _node_l4_join(rt: _Runtime) -> Any:
    def run_node(state: GraphState) -> dict[str, Any]:
        units = sorted(state.get("l4_units", []), key=lambda u: u["index"])
        poc_results = [PoCResult.model_validate(u["result"]) for u in units]
        traces = [AttemptTrace.model_validate(u["trace"]) for u in units]
        samples = [s for u in units for s in u["dual_version"]]

        degs = [
            Degradation.model_validate(d)
            for u in units
            for d in u["degradations"]
        ]
        findings = rt.state.payload.get("findings", [])
        if not units and findings:
            # 与顺序版同一条记录、同一个位置：整批没有验证对象。
            scratch = DegradationLog(layer="L4", stage=l4.STAGE)
            scratch.record(
                error=f"{len(findings)} 条 finding 全部被 L3 剪掉",
                fallback=FALLBACK_NO_POC,
                impact="本层无验证对象，报告中不出现任何 PoC",
            )
            degs.extend(scratch.items)
        elif units:
            # ★ 整层"没接上模型"的记录也必须与顺序版同源 —— 顺序版在
            # ``l4.run`` 的 step_scope 里记这一条，图版把所有 finding
            # fan-out 成独立单元、根本不走 ``l4.run``，于是这条记录会
            # 整层缺失（两条引擎的降级账本对不上）。共用同一个 helper
            # 才能保证"记没记、记在哪、记什么文案"永远一致。
            scratch = DegradationLog(layer="L4", stage=l4.STAGE)
            l4.record_llm_absence(scratch, rt.l4_deps, has_work=True)
            degs.extend(scratch.items)

        artifacts: dict[str, str] = {}
        if poc_results:
            artifacts["poc_results"] = rt.ctx.store.put_json(
                PoCResults(items=poc_results), "l4_poc_results"
            )
        if traces:
            artifacts["attempts"] = rt.ctx.store.put_json(
                Attempts(items=traces), "l4_attempts"
            )
        if samples:
            artifacts["dual_version_samples"] = rt.ctx.store.put_json(
                DualVersionSamples(
                    items=[DualVersionSample.model_validate(s) for s in samples]
                ),
                "l4_dual_version_samples",
            )

        result = StepResult(
            layer="L4",
            stage=l4.STAGE,
            artifacts=artifacts,
            degradations=degs,
            metrics=StepMetrics(
                wall_time_s=0.0,
                peak_rss_mb=0.0,
                # 与顺序版<b>同一个</b>计数函数：两条路径的绩效口径必须一致，
                # 各写一份迟早会漂开。
                extra=l4._summary(poc_results),
            ),
        )
        rt.state.artifacts.update(result.artifacts)
        before = len(rt.pipe._wiring)
        rt.pipe._collect("L4", result, rt.state)
        rt.pipe.progress.finish(result, rt.pipe._wiring[before:])
        return {"artifacts": artifacts, "steps": [_dump(result)]}

    return run_node


# ============================================================ 组装


def _build_runtime_closures(rt: _Runtime) -> dict[str, Any]:
    return {
        "l0_attack_surface": _stage_node(rt, "l0_attack_surface"),
        "l1_index": _stage_node(rt, "l1_index"),
        "l2_dispatch": _node_l2_dispatch(rt),
        "l2_repo": _node_l2_repo(rt),
        "l2_join": _node_l2_join(rt),
        "l3_triage": _stage_node(rt, "l3_triage"),
        "l4_dispatch": _node_l4_dispatch(rt),
        "l4_poc": _node_l4_poc(rt),
        "l4_join": _node_l4_join(rt),
        "l5_ground": _stage_node(rt, "l5_ground"),
        "l6_patch": _stage_node(rt, "l6_patch"),
        "l7_report": _stage_node(rt, "l7_report"),
    }


def initial_state() -> GraphState:
    """冷启动的图状态。

    带 reducer 的键必须显式给空容器——``operator.add`` 在缺键时没有左操作数。
    """
    return GraphState(
        artifacts={}, steps=[], wiring=[], l2_units=[], l4_units=[]
    )


def build_graph(
    cfg: Config,
    run: RunContext,
    workspace: Workspace,
    *,
    runtime: _Runtime | None = None,
    prior: Any = None,
    kernel_runner: Any = None,
    checkpointer: Any = None,
) -> Any:
    """构造并编译 LangGraph 图。

    第一性：<b>两条回边都不是控制流边</b>。
      · L4→L3：在节点返回值里用 reducer 覆盖 verdicts，不能让控制流
        真的回到 l3_triage 重跑——那会二次消耗 LLM 调用。
      · L7→L0：缺口清单是待办列表，由<b>下一轮 run</b> 或人工消费。
        做成自动控制流边会形成"补规则 → 重扫 → 又发现缺口"的无限循环。

    ``checkpointer`` 不给就不带持久化（测试可用 ``MemorySaver``）；
    ``run_with_checkpoint`` 会传入 ``SqliteSaver``。
    """
    try:
        from langgraph.graph import END, START, StateGraph  # noqa: PLC0415
    except ImportError as e:
        raise LLMError(
            "需要 langgraph 才能使用并发编排。\n"
            "  安装：pip install 'ohos-audit[llm]'\n"
            "  提示：顺序版 graph.pipeline 不需要它，已经能跑通全流程。"
        ) from e

    rt = runtime or _Runtime(cfg, run, workspace, prior, kernel_runner)
    nodes = _build_runtime_closures(rt)

    builder: Any = StateGraph(GraphState)
    for name, fn in nodes.items():
        builder.add_node(name, fn)

    builder.add_edge(START, "l0_attack_surface")
    builder.add_edge("l0_attack_surface", "l1_index")
    builder.add_edge("l1_index", "l2_dispatch")

    # L2：dispatch → (Send × N | 直接 join) → l2_repo → l2_join（barrier，跑一次）
    builder.add_conditional_edges(
        "l2_dispatch", fan_out_repos(rt), ["l2_repo", "l2_join"]
    )
    builder.add_edge("l2_repo", "l2_join")
    builder.add_edge("l2_join", "l3_triage")
    builder.add_edge("l3_triage", "l4_dispatch")

    # L4：同构。join 是每个 stage 唯一的 payload 写者，worker 一律不写。
    builder.add_conditional_edges(
        "l4_dispatch", fan_out_pocs(rt), ["l4_poc", "l4_join"]
    )
    builder.add_edge("l4_poc", "l4_join")
    builder.add_edge("l4_join", "l5_ground")
    builder.add_edge("l5_ground", "l6_patch")
    builder.add_edge("l6_patch", "l7_report")
    builder.add_edge("l7_report", END)

    kwargs: dict[str, Any] = {}
    if checkpointer is not None:
        kwargs["checkpointer"] = checkpointer
    if cfg.graph.interrupt_before:
        kwargs["interrupt_before"] = list(cfg.graph.interrupt_before)
    return builder.compile(**kwargs)


# ============================================================ 续跑


def _open_saver(rt: _Runtime) -> Any:
    """把 checkpoint 库开在 ``<run_dir>/`` 下，连接活到进程结束。

    第一性：<b>不放 cache 目录</b>。cache 会被 ``--no-cache`` 清、且跨 run
    共享——一个 thread_id 撞车或清一次缓存，待续跑的步骤就全没了，
    而且不会报错，只是"续跑"变成了"重跑"。
    """
    from langgraph.checkpoint.sqlite import SqliteSaver  # noqa: PLC0415

    path = rt.ws.run_dir / rt.cfg.graph.checkpoint_filename
    conn = sqlite3.connect(str(path), check_same_thread=False)
    saver = SqliteSaver(conn)
    saver.setup()
    rt._conn = conn
    return saver


def pin_checkpoint_refs(
    rt: _Runtime, values: Mapping[str, Any], thread_id: str
) -> int:
    """把 checkpoint 引用的 ref 钉在 ``_memo/graph/<thread_id>.<n>.ref`` 下。

    第一性：``ArtifactStore.gc()`` 认为"没被任何 ``.ref`` 索引引用"的产物
    就是垃圾。checkpoint 里的 ref 恰好不属于任何 memo——它们只被图状态引用。
    于是 gc 一跑，待续跑所需的数据就没了；等到真的续跑时才发现，而错误
    出现在"续跑"这一步，看起来像续跑本身的 bug。

    ``gc()`` 的存活判据是"root 下任意 ``*.ref`` 的内容"，所以这里一个 ref
    写一个文件（一个文件只能装一个 ref）。``_memo/`` 下的文件本身不会被删。

    返回钉住的 ref 数。
    """
    refs = sorted(
        {ref for ref in (values.get("artifacts") or {}).values() if ref}
    )
    if not refs:
        return 0
    memo_dir = rt.ws.artifacts / "_memo" / "graph"
    memo_dir.mkdir(parents=True, exist_ok=True)
    for index, ref in enumerate(refs):
        path = memo_dir / f"{thread_id}.{index}.ref"
        if not path.exists() or path.read_text(encoding="utf-8").strip() != ref:
            path.write_text(ref, encoding="utf-8")
    return len(refs)


def run_with_checkpoint(
    cfg: Config,
    run: RunContext,
    workspace: Workspace,
    thread_id: str,
    *,
    resume: bool = False,
    prior: Any = None,
    kernel_runner: Any = None,
    checkpointer: Any = None,
    runtime: _Runtime | None = None,
    initial_payload: Mapping[str, Any] | None = None,
    progress: bool = False,
) -> PipelineResult:
    """带断点续跑的运行。

    第一性：没有断点续跑，几小时的 CodeQL 建库崩一次就要全部重来。
    这是把 checkpointer 引入编排层的唯一理由。

    <b>续跑规则是承重的</b>：``saved.next`` 非空 ⇒ ``invoke(None, cfg)``
    只跑未完节点；拿初始 state 再 invoke 一次会让 ``operator.add`` 把
    ``steps``/``l2_units``/``l4_units`` 双计——报告里的层数会翻倍，
    而每一层都"看起来跑过了"。
    """
    rt = runtime or _Runtime(
        cfg, run, workspace, prior, kernel_runner, initial_payload
    )
    rt.pipe.progress.console = progress
    saver = checkpointer if checkpointer is not None else _open_saver(rt)
    app = build_graph(cfg, run, workspace, runtime=rt, checkpointer=saver)
    config = {"configurable": {"thread_id": thread_id}, "max_concurrency": cfg.graph.max_concurrency}

    saved = app.get_state(config)
    values_saved: Mapping[str, Any] = dict(
        (saved.values if saved is not None else None) or {}
    )
    pending = tuple(getattr(saved, "next", ()) or ())

    if values_saved and not resume:
        # thread_id 撞车。**必须报错，不能"重新跑一遍"**：``operator.add``
        # 会把新的 steps 追加到旧的后面，报告里的层数翻倍，而每一层都
        # "看起来跑过了"。宁可让调用方显式给一个 thread_id 或加 --resume。
        raise LLMError(
            f"thread_id={thread_id!r} 已有 checkpoint"
            f"（已完成 {len(values_saved.get('steps', []))} 步，"
            f"待跑 {list(pending) or '无'}）。\n"
            "  · 要接着跑：传 resume=True（CLI: --resume）\n"
            "  · 要重跑：换一个 --thread-id，或用新的 run 目录"
        )

    # 确认不会撞车之后<b>才</b>写初始 manifest。
    # 反过来的话，一次被拒绝的重复调用会把上一轮已经写好的
    # ``status=finished`` manifest 覆盖成 ``running``——CLI 只打印一句错误，
    # 而那份跑了几小时的结果的存档已经没了。这正是"静默失效"里最贵的一种。
    manifest = build_manifest(rt.run, rt.cfg, rt.ws)
    save_manifest(manifest, rt.ws)

    if values_saved:
        # 重放 collector：只重建 payload 与接线降级，零层执行、零 LLM 调用。
        rt.state = rt.pipe.rehydrate(values_saved)
        # 待续跑所需的 ref 不在 _memo 下，gc() 会把它们当垃圾删掉。
        pin_checkpoint_refs(rt, values_saved, thread_id)
        if pending:
            # 只跑未完节点。**绝不能拿初始 state 再 invoke 一次**。
            app.invoke(None, config)
    else:
        app.invoke(initial_state(), config)

    snapshot = app.get_state(config)
    values = dict(snapshot.values or {})
    return _finalize(rt, values)


def _finalize(rt: _Runtime, values: Mapping[str, Any]) -> PipelineResult:
    """把图状态收成 ``PipelineResult``（与顺序版同构）。"""
    steps = [StepResult.model_validate(s) for s in values.get("steps", [])]
    order = {stage: i for i, stage in enumerate(STAGES)}
    steps.sort(key=lambda s: order.get(s.layer, len(STAGES)))
    wiring = [Degradation.model_validate(d) for d in values.get("wiring", [])]

    manifest = build_manifest(rt.run, rt.cfg, rt.ws)
    tally = tally_degradations(wiring, steps)
    manifest.finished_at = datetime.now(UTC).isoformat()
    manifest.status = "finished"
    manifest.degradations_total = tally.total
    manifest.degradations_wiring = tally.wiring
    manifest.degradations_layers = tally.layers
    save_manifest(manifest, rt.ws)

    return PipelineResult(
        state=rt.state,
        steps=steps,
        manifest=manifest,
        wiring_degradations=wiring,
    )
