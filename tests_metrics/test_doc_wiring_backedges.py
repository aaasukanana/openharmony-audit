"""两条回边 + 层间接线 —— 按 ARCHITECTURE_DETAILED.md 的指标断言。

对应文档：
  · §三 分层总览「两条回边，方向相反」：L4→L3 判定反哺、L7→L0 覆盖回补
  · §6.2 整体图结构 / §6.8 主图组装与 fan-out（两条回边的落地方式）
  · §6.9 并发度配置
  · §五 L3(0)「规则级抑制表」由 L7 基准集实测生成、供 L3 消费
  · §五 L4(5)「执行结果反哺（回路）」

这几条是本轮的重点：**断链的接线不会报错**，只会静默地让机制不生效。
所以这些用例失败即代表文档指标未达标。
"""

from __future__ import annotations

import inspect
from datetime import UTC, datetime

import pytest

from ohos_audit.core import RuleStats, SuppressionTable
from ohos_audit.l3_triage import backfill as backfill_mod
from ohos_audit.l3_triage.suppress import TABLE_KIND, load_table


# ------------------------------------------------- L7 → L3 抑制表回交（§L3(0)）


def test_doc_l3_suppression_table_roundtrips_from_l7(ctx) -> None:
    """★ 文档 §L3(0)：`suppression.yaml` 由 L7 基准集实测产出，是 L3 的第一道闸门。

    这里走真实往返：按 L7 的写法落盘 → 按 L3 的读法加载 → 内容必须一致。
    任何一侧改了 key 约定，这条就会红。
    """
    table = SuppressionTable(
        disable=["cpp/not-initialised"],
        keep={"cpp/dead-code-condition": RuleStats(tp=197, fp=8)},
        generated_at=datetime.now(UTC).isoformat(),
        source_benchmark="L7 calibration split",
    )
    # 完全按 L7 main.py:149-151 的写法落盘，不加任何额外步骤
    ctx.store.put_json(table, "l3_suppression_table")

    loaded = load_table(ctx)
    assert "cpp/not-initialised" in loaded.disable, (
        "L3 读到的抑制表是空的 —— L7 产出的表没有被 L3 消费，"
        "两级剪枝的第一级事实上没有生效（ARCHITECTURE_DETAILED.md §L3(0)）"
    )
    assert loaded.keep


def test_doc_l7_writes_suppression_table(tmp_path) -> None:
    """★ L7 必须真的把抑制表写进 artifact store（§L7 / §L3(0) 的接口）。"""
    from ohos_audit.l7_report.main import run as l7_run

    from ohos_audit.core import (
        Config,
        RunContext,
        StepContext,
        Workspace,
    )

    ws = Workspace.create(tmp_path, run_id="l7-suppression")
    cfg = Config()
    sc = StepContext.create(
        cfg,
        RunContext(repos=["r"], branch="master", config_hash=cfg.stable_hash()),
        ws,
    )
    result = l7_run(
        sc,
        query_stats={
            "cpp/noisy": RuleStats(tp=1, fp=30),
            "cpp/clean": RuleStats(tp=50, fp=0),
        },
    )
    assert "suppression_table" in result.artifacts
    table = sc.store.get_json(result.artifacts["suppression_table"], SuppressionTable)
    assert "cpp/noisy" in table.disable
    # L3 按 kind 取最新一次；L7 必须留下可被 L3 找到的指针
    assert sc.store.has(f"{TABLE_KIND}/latest.ref"), (
        "L7 写出的表没有登记 latest.ref 指针，L3 的 load_table 永远只能拿到空表"
        "（ARCHITECTURE_DETAILED.md §L3(0) 的第一级闸门因此静默失效）"
    )


# ------------------------------------------------------- L4 → L3 回边（§L4(5)）


def test_doc_l2_filter_consumes_measured_suppression_table() -> None:
    """★ 文档 §L2(3)+§L3(0)：实测抑制表必须优先于内置文献黑名单。

    `l2_dataflow/filter.py::apply_filter(queries, table)` 的 docstring 自己写着
    "L7 产出实测表后应传进来 —— 实测值优先于文献值"。
    这是抑制表的**第三个消费者**（另两个是 L3 的 `load_table` 与 L2 自身的调用方）。
    """
    import inspect

    import ohos_audit.graph.pipeline as pipeline

    source = inspect.getsource(pipeline)
    calls = [line for line in source.splitlines() if "apply_filter(" in line]
    assert calls, "pipeline 没有调用 apply_filter"
    assert any(
        "table" in line or "," in line.split("apply_filter(", 1)[1]
        for line in calls
    ), (
        f"pipeline 调用 apply_filter 时没有传实测抑制表，只用了内置黑名单：{calls}"
        "（ARCHITECTURE_DETAILED.md §L2(3) 实测值优先于文献值 / §L3(0)）"
    )


def test_doc_backedge_l4_to_l3_backfill_exists() -> None:
    """§L4(5)：执行结果反哺要求存在强制提升机制。"""
    assert callable(backfill_mod.backfill)


def test_doc_backedge_l4_to_l3_backfill_has_production_caller() -> None:
    """★ §三/§6.2：`l4_poc → l3_triage` 是图上的**回边**，必须有生产调用点。

    只在测试里被调用不算接通 —— 流水线跑起来时它不会被触发，
    "执行成功 ⇒ 强制提升为已确认"这条回路事实上不存在。

    调用点落在**编排层**（``graph/pipeline.py::Pipeline._collect_l4``）而不是
    ``l4_poc`` 内部：架构守卫（``ohos_audit/tests/test_architecture.py``）禁止
    层与层直接 import，回边的实现只能由编排层承担。所以这里断言的是
    "整个生产代码里存在这个调用点"，并额外钉住它就在编排层——
    而不是回到"必须写在 l4_poc 里"那种与架构守卫互斥的写法。
    """
    import ohos_audit.graph.pipeline as pipeline

    source = inspect.getsource(pipeline)
    code_lines = [
        line
        for line in source.splitlines()
        if "backfill(" in line and not line.strip().startswith(("#", '"', "*"))
    ]
    called = [
        line
        for line in code_lines
        if "import" not in line and "``" not in line and "def " not in line
    ]
    assert called, (
        "生产代码里没有调用 l3_triage.backfill —— L4→L3 回边未接通"
        "（ARCHITECTURE_DETAILED.md §L4(5) 执行结果反哺）"
        + (f"；仅有的引用是：{code_lines}" if code_lines else "")
    )
    # 调用点必须在 _collect_l4（L4 产物的收集处），不在别的地方碰巧出现
    body = inspect.getsource(pipeline._collect_l4)
    assert "backfill(" in body, (
        "backfill 不在 _collect_l4 里被调用 —— L4 的执行结果没有反哺回判定"
    )


def test_doc_backedge_backfill_promotes_verified_result() -> None:
    """§L4(5)：PoC 跑通 ⇒ 该 finding 的判定被强制提升为已确认。"""
    from ohos_audit.core import (
        Channel,
        Decision,
        Finding,
        Loc,
        PoCResult,
        PoCStatus,
        Severity,
        TriageVerdict,
    )

    verdict = TriageVerdict(
        finding_id="f-1",
        decision=Decision.UNCERTAIN,
        confidence=0.5,
        reasoning="证据不足",
        suggested_cwe="CWE-862",
    )
    poc = PoCResult(
        finding_id="f-1",
        channel=Channel.B_DIFFERENTIAL,
        status=PoCStatus.VERIFIED,
    )
    assert backfill_mod.backfill([verdict], [poc])[0].confirmed_by_execution is True


# ---------------------------------------------- L7 → L0 回边（§L0(5)/§L7(5)）


def test_doc_backedge_l7_coverage_gaps_reach_l0(tmp_path) -> None:
    """★ §三/§6.2：`l7_report → l0_attack_surface` 覆盖回补必须存在消费方。

    文档的落地方式是「L7 写出 `coverage_gaps` 到状态，由**下一次 run** 读取」。
    因此必须存在一条读取上一轮缺口清单、并把它交给 L0 的路径；否则缺口清单
    只是一份没有任何东西消费的报告，§L0(5) 的回边不成立。

    读那一份的代码在**编排层**（``graph/priors.py`` 按 kind 取 ``l7_coverage_gaps``），
    再由 ``graph/pipeline.py`` 交给 ``l0.run(..., prior)``。L0 自己不认这个
    kind 字符串——让它认就等于让业务层直接 import 上游层的产物布局。
    所以这里断言整条链路：kind 常量 → ``load_prior`` 能读回 → L0 调用点收到它。
    """
    import ohos_audit.graph.pipeline as pipeline
    import ohos_audit.graph.priors as priors
    from ohos_audit.core import ArtifactStore, CoverageGap, Workspace
    from ohos_audit.graph.priors import load_prior
    from ohos_audit.l7_report.schema import CoverageGaps

    assert "l7_coverage_gaps" in inspect.getsource(priors), (
        "没有任何生产代码读上一轮的 l7_coverage_gaps —— L7→L0 回边未接通"
        "（ARCHITECTURE_DETAILED.md §L0(5) 缺口补齐回路）"
    )

    # 端到端：按 L7 的写法写一份缺口产物 → 按回边读法读回 → 非空
    ws = Workspace.create(tmp_path, run_id="prev")
    ArtifactStore(ws).put_json(
        CoverageGaps(
            items=[
                CoverageGap(
                    cwe="CWE-122",
                    has_rule=False,
                    has_query=False,
                    gap_priority=9.0,
                    suggested_source="L0-a",
                    rationale="无规则",
                )
            ]
        ),
        "l7_coverage_gaps",
    )
    prior = load_prior(tmp_path, "prev")
    assert [gap.cwe for gap in prior.coverage_gaps] == ["CWE-122"], (
        "上一轮的缺口清单没能读回来 —— 回边载荷是空的"
    )

    # 且编排层确实把它交给了 L0（不是自己留着）
    assert "l0.run(self.ctx, repos, self._prior)" in inspect.getsource(pipeline), (
        "L0 的调用点没有收到回边载荷 —— 缺口清单读了却没人用"
    )


def test_doc_backedge_gap_workitems_are_structured() -> None:
    """§L0(5) 重点实现项 9：缺口要转成**结构化工作项**，不能烂在 JSON 里。"""
    from ohos_audit.core import CoverageRow, Config
    from ohos_audit.l7_report.coverage import to_gaps

    gaps = to_gaps([CoverageRow(cwe="CWE-362", gap_priority=5.0)], head=1, cfg=Config())
    assert gaps[0].suggested_source in {"L0-a", "L0-b"}
    assert gaps[0].rationale


def test_doc_pipeline_threads_l0_matrix_to_l7() -> None:
    """§L7(5)：L7 的覆盖矩阵以 L0 的矩阵为底座（base_rows）。"""
    import ohos_audit.graph.pipeline as pipeline

    source = inspect.getsource(pipeline)
    assert "coverage_matrix" in source
    assert "coverage_rows" in source


# ------------------------------------------------- §6.9 并发度（可测数字）


def test_doc_concurrency_tiers_match_6_9(cfg) -> None:
    """★ 文档 §6.9：不同节点类型并发度必须分档，且 l4_fuzz < l4_poc。"""
    from ohos_audit.graph.langgraph_runner import CONCURRENCY

    expected = {
        "l1_index": 4,
        "l2_dataflow": 4,
        "l3_triage": 32,
        "l6_patch": 8,
        "l4_poc": 8,
        "l4_fuzz": 4,
    }
    for node, value in expected.items():
        assert CONCURRENCY.get(node) == value, f"{node} 并发度与 §6.9 不符"
    assert CONCURRENCY["l4_fuzz"] < CONCURRENCY["l4_poc"], (
        "§6.9：fuzzing 吃满 CPU，并发必须低于普通执行"
    )
    assert CONCURRENCY["l3_triage"] > CONCURRENCY["l2_dataflow"], (
        "§6.9：LLM 节点 IO 受限可高并发；静态分析节点内存受限必须低并发"
    )


# ------------------------------------------------- §6.8 主图与断点续跑


#: 本机没有安装 langgraph（`pip install 'ohos-audit[llm]'` 未执行）。
#: 注意这个事实**不改变结论**：`langgraph_runner` 的源码里两处
#: `raise NotImplementedError("TODO(step-3)")` 出现在 langgraph 导入之后，
#: 也就是说即使在装了 langgraph 的环境里，调用也只会走到那个 raise。
#: 所以下面用"源码里还有没有存根"作为判据，行为调用只作为旁证。
LANGGRAPH_INSTALLED = False


def _stub_sites(module) -> list[int]:
    return [
        number
        for number, line in enumerate(inspect.getsource(module).splitlines(), 1)
        if "NotImplementedError" in line
    ]


def test_doc_langgraph_build_graph_implemented(cfg, ws, run_ctx) -> None:
    """★ 文档 §6.2/§6.8：主图（含 fan-out、循环子图、checkpointer）必须可组装。"""
    import ohos_audit.graph.langgraph_runner as runner

    stubs = _stub_sites(runner)
    if stubs:
        pytest.fail(
            "build_graph 仍是存根（ARCHITECTURE_DETAILED.md §6.8 主图组装）："
            f"graph/langgraph_runner.py 第 {stubs} 行仍是 `raise NotImplementedError`；"
            f"本机 langgraph 安装状态：{'已安装' if LANGGRAPH_INSTALLED else '未安装'}"
        )
    graph = runner.build_graph(cfg, run_ctx, ws)
    assert graph is not None, "build_graph 返回了空对象"


def test_doc_langgraph_checkpoint_resume_implemented() -> None:
    """★ 文档 §6.8/§6.13：没有断点续跑，几小时的 CodeQL 建库崩一次就要全部重来。"""
    import ohos_audit.graph.langgraph_runner as runner

    source = inspect.getsource(runner)
    body = source.split("def run_with_checkpoint", 1)[-1]
    assert "NotImplementedError" not in body, (
        "run_with_checkpoint 未实现（ARCHITECTURE_DETAILED.md §6.8"
        "「带 checkpointer 实现断点续跑」）；SqliteSaver/thread_id 消费点不存在"
    )


def test_doc_langgraph_module_has_no_stub_raise() -> None:
    """★ 存根密度：§6 的流水线设计不应停留在 `raise NotImplementedError`。"""
    import ohos_audit.graph.langgraph_runner as runner

    stubs = _stub_sites(runner)
    assert not stubs, (
        f"graph/langgraph_runner.py 仍是骨架（第 {stubs} 行），"
        "§6.8 的并发流水线与断点续跑未实现"
    )
