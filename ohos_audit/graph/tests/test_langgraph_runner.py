"""LangGraph 主图的测试。

第一性：这些测试证明的是<b>编排</b>对不对——节点齐不齐、fan-out 有没有
按单元切、断点续跑会不会双计——而不是业务结果。所以层被替换成假的
runner，整组测试不需要任何外部工具链、不需要 API key。

全部 ``importorskip``：没装 langgraph 时顺序版照常工作，这组只是跳过。
"""

from __future__ import annotations

import dataclasses
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("langgraph")

from langgraph.checkpoint.memory import MemorySaver  # noqa: E402

from ohos_audit.core import (  # noqa: E402
    Config,
    Finding,
    LLMError,
    Loc,
    RunContext,
    Severity,
    Workspace,
)
from ohos_audit.graph import langgraph_runner as lgr  # noqa: E402
from ohos_audit.graph.pipeline import STAGES  # noqa: E402


def _cfg(tmp_path: Path) -> Config:
    cfg = Config()
    cfg.paths.data_root = str(tmp_path)
    return cfg


def _run(cfg: Config, repos: list[str]) -> RunContext:
    return RunContext(repos=list(repos), config_hash=cfg.stable_hash())


def _workspace(tmp_path: Path, run_id: str) -> Workspace:
    return Workspace.create(tmp_path, run_id=run_id)


# ============================================================ 图结构


def test_graph_has_every_node(tmp_path: Path) -> None:
    """12 个节点对齐 NODES —— 少一个就是一层被静默跳过。"""
    cfg = _cfg(tmp_path)
    ws = _workspace(tmp_path, "nodes")
    graph = lgr.build_graph(cfg, _run(cfg, ["r"]), ws)
    assert set(graph.get_graph().nodes) >= set(lgr.NODES)
    assert len(lgr.NODES) == 12


def test_every_stage_runs_exactly_once(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    ws = _workspace(tmp_path, "once")
    result = lgr.run_with_checkpoint(
        cfg, _run(cfg, ["r1", "r2"]), ws, "t", checkpointer=MemorySaver()
    )
    assert [s.layer for s in result.steps] == list(STAGES)


# ============================================================ L2 fan-out


def test_l2_fans_out_one_repo_per_unit(tmp_path: Path, monkeypatch) -> None:
    """★ 三仓 ⇒ 三次单元素调用，且并集正确。

    第一性：fan-out 最容易出的错是"切了但每片都拿到全量"——那样
    并发度是假的，建库仍然按仓库数把内存吃满，而且不报错。
    所以断言的是<b>每次调用看到的 repos</b>，不是调用次数。
    """
    seen: list[list[str]] = []
    real = lgr.analyze_repo

    def spy(ctx, repo, inputs, catalog, log, kernel_runner=None):
        seen.append(list(inputs.repos))
        return real(ctx, repo, inputs, catalog, log, kernel_runner)

    monkeypatch.setattr(lgr, "analyze_repo", spy)
    cfg = _cfg(tmp_path)
    ws = _workspace(tmp_path, "fanout")
    repos = ["repo_a", "repo_b", "repo_c"]
    lgr.run_with_checkpoint(
        cfg, _run(cfg, repos), ws, "t", checkpointer=MemorySaver()
    )
    assert sorted(seen) == [[r] for r in repos], seen


def test_l2_batch_records_are_not_duplicated_per_unit(tmp_path: Path) -> None:
    """★ 批级降级只记一次，不是每仓一次。

    第一性：抑制表缺失这条记录由 ``open_batch`` 产生。若按仓库各跑一遍
    ``l2.run``，它会按仓库数重复出现，报告里的降级条数与顺序版对不上——
    而这正是"按仓库 fan-out"看起来最自然、实际会静默改变报告内容的坑。
    """
    cfg = _cfg(tmp_path)
    ws = _workspace(tmp_path, "once-l2")
    result = lgr.run_with_checkpoint(
        cfg, _run(cfg, ["a", "b", "c"]), ws, "t", checkpointer=MemorySaver()
    )
    l2_steps = [s for s in result.steps if s.layer == "L2"]
    assert len(l2_steps) == 1
    lit = [d for d in l2_steps[0].degradations if d.stage == "query_filter"]
    assert len(lit) == 1, [d.error for d in lit]


# ============================================================ L4 fan-out


def test_l4_workers_do_not_share_the_sample_list(
    tmp_path: Path, monkeypatch
) -> None:
    """★ 每个 worker 一份私有 ``dual_version``。

    ``l4.Services`` 是 dataclass，``dual_version`` 是可变 list。共享它
    等于让两个线程同时 append——产物内容依赖调度，而且不会报错。
    断言的是<b>对象身份</b>：值相等不够，值相等恰恰是共享的标志。
    """
    ids: list[int] = []
    real = lgr.l4.verify_finding

    def spy(ctx, finding, deps=None, log=None):
        ids.append(id(deps.dual_version))
        return real(ctx, finding, deps, log)

    monkeypatch.setattr(lgr.l4, "verify_finding", spy)
    monkeypatch.setattr(lgr.l4, "confirmed", lambda f, _v: list(f))
    # 两条 finding 得真的从 L2 出来 —— 直接往 payload 里塞会被 L2 的
    # collector 覆盖掉（那正是"上游说了算"的意思）。
    monkeypatch.setattr(
        lgr, "analyze_repo", lambda *_a, **_k: ([_finding("f1"), _finding("f2")], True)
    )

    cfg = _cfg(tmp_path)
    ws = _workspace(tmp_path, "dual")
    lgr.run_with_checkpoint(
        cfg, _run(cfg, ["r"]), ws, "t", checkpointer=MemorySaver()
    )
    assert len(ids) == 2
    assert len(set(ids)) == 2, "两个 worker 共用了同一个 dual_version list"


def _finding(fid: str) -> Finding:
    return Finding(
        finding_id=fid,
        repo="r",
        query_id="cpp/ohos/test",
        cwe="CWE-787",
        source=Loc(file="a.cpp", line=1, func="f"),
        sink=Loc(file="a.cpp", line=9, func="g"),
        severity=Severity.HIGH,
    )


# ============================================================ 断点续跑


def test_interrupt_then_resume_does_not_double_count(tmp_path: Path) -> None:
    """★ 在 l6_patch 前中断，续跑后八层仍各一次。

    第一性：``steps`` 用 ``operator.add`` 累积。续跑时若拿初始 state 再
    invoke 一次，已完成节点的结果会被追加一遍——报告里"跑了 12 次、
    16 个步骤"，而每一步看起来都正常。所以断言的是<b>计数</b>。
    """
    cfg = _cfg(tmp_path)
    cfg.graph.interrupt_before = ["l6_patch"]
    ws = _workspace(tmp_path, "stop")
    run = _run(cfg, ["r"])
    saver = MemorySaver()

    first = lgr.run_with_checkpoint(cfg, run, ws, "t", checkpointer=saver)
    assert [s.layer for s in first.steps] == list(STAGES[:6])

    second = lgr.run_with_checkpoint(
        cfg, run, ws, "t", resume=True, checkpointer=saver
    )
    assert [s.layer for s in second.steps] == list(STAGES)
    layers = [s.layer for s in second.steps]
    assert len(layers) == len(set(layers)), layers


def test_thread_id_collision_is_loud(tmp_path: Path) -> None:
    """★ 撞车必须报错，不能"重新跑一遍"。

    静默重跑会让 steps 翻倍而没有任何提示——那正是本项目零容忍的失败。
    """
    cfg = _cfg(tmp_path)
    ws = _workspace(tmp_path, "collide")
    run = _run(cfg, ["r"])
    saver = MemorySaver()
    lgr.run_with_checkpoint(cfg, run, ws, "t", checkpointer=saver)
    with pytest.raises(LLMError, match="已有 checkpoint"):
        lgr.run_with_checkpoint(cfg, run, ws, "t", checkpointer=saver)


def test_resume_rebuilds_payload_without_rerunning_layers(
    tmp_path: Path, monkeypatch
) -> None:
    """★ 续跑只重放 collector，不重跑任何一层。

    第一性：重跑已完成层等于放弃续跑的全部意义（CodeQL 建库以小时计），
    而且会因为"重跑了但结果恰好一样"而看不出来。所以断言层执行次数为 0。
    """
    calls = {"n": 0}
    real = lgr._Runtime.l2_inputs

    def counting(self, repos=None):
        calls["n"] += 1
        return real(self, repos)

    monkeypatch.setattr(lgr._Runtime, "l2_inputs", counting)

    cfg = _cfg(tmp_path)
    cfg.graph.interrupt_before = ["l6_patch"]
    ws = _workspace(tmp_path, "rehydrate")
    run = _run(cfg, ["r"])
    saver = MemorySaver()
    lgr.run_with_checkpoint(cfg, run, ws, "t", checkpointer=saver)

    calls["n"] = 0
    stub = lgr._Runtime(cfg, run, ws)
    lgr.run_with_checkpoint(
        cfg, run, ws, "t", resume=True, checkpointer=saver, runtime=stub
    )
    # 只剩 L6/L7 两个节点要用 l2_inputs？不会——L2 已完成，dispatch 不重跑。
    assert calls["n"] == 0, calls["n"]


# ============================================================ checkpoint 内容


def test_checkpoint_holds_only_primitives(tmp_path: Path) -> None:
    """★ checkpoint 里只能是原语。

    ``PipelineState.payload`` 里有 pydantic 对象与注入的服务句柄
    （verifier / l6_services / llm）。它们一旦进 state，SqliteSaver 要么
    序列化失败，要么存进一个不可恢复的 pickle——续跑时才发现，而那时
    错误看起来像是续跑本身的 bug。
    """
    cfg = _cfg(tmp_path)
    ws = _workspace(tmp_path, "prims")
    saver = MemorySaver()
    run = _run(cfg, ["r"])
    lgr.run_with_checkpoint(cfg, run, ws, "t", checkpointer=saver)
    app = lgr.build_graph(cfg, run, ws, checkpointer=saver)
    values = app.get_state({"configurable": {"thread_id": "t"}}).values
    assert _has_model(values) is False, _first_model(values)


def _has_model(value: Any) -> bool:
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return True
    if hasattr(value, "model_dump"):
        return True
    if isinstance(value, dict):
        return any(_has_model(v) for v in value.values())
    if isinstance(value, (list, tuple, set)):
        return any(_has_model(v) for v in value)
    return False


def _first_model(value: Any) -> Any:
    if isinstance(value, dict):
        for k, v in value.items():
            if _has_model(v):
                return k, _first_model(v)
    if isinstance(value, (list, tuple, set)):
        for v in value:
            if _has_model(v):
                return _first_model(v)
    return type(value).__name__


# ============================================================ sqlite


def test_sqlite_checkpointer_writes_under_run_dir(tmp_path: Path) -> None:
    """checkpoint 落 ``<run_dir>/``，<b>不落</b> cache。

    cache 会被 ``--no-cache`` 清、且跨 run 共享：清一次缓存就静默毁掉
    待续跑的步骤，而且不会报错，只是"续跑"变成了"重跑"。
    """
    cfg = _cfg(tmp_path)
    ws = _workspace(tmp_path, "sqlite")
    lgr.run_with_checkpoint(cfg, _run(cfg, ["r"]), ws, "t")
    db = ws.run_dir / cfg.graph.checkpoint_filename
    assert db.is_file()
    assert db.parent == ws.run_dir
    assert ws.cache not in db.parents


def test_llm_is_none_without_credentials(tmp_path: Path, monkeypatch) -> None:
    """无凭据时 L3 拿到 None，走既有「全 uncertain」离线降级。

    **前提必须由测试自己保证**：这台机器上很可能配了凭据（`conda activate`
    会注入、provider 的 base-url 变量也可能在），那样 ``build_llm`` 会正常
    构造出客户端，测的就不是"没有模型可用"这条路径了 —— 这条测试历史上
    因此在任何配了 LLM 的机器上恒红，且失败原因被误读成代码缺陷。
    """
    for var in (
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_AUTH_TOKEN",
        "ANTHROPIC_BASE_URL",
        "DEEPSEEK_API_KEY",
        "DEEPSEEK_API_BASE",
        "DEEPSEEK_BASE_URL",
        "OPENAI_API_KEY",
        "OPENAI_BASE_URL",
        "OPENAI_API_BASE",
    ):
        monkeypatch.delenv(var, raising=False)

    cfg = _cfg(tmp_path)
    ws = _workspace(tmp_path, "llm")
    rt = lgr._Runtime(cfg, _run(cfg, ["r"]), ws)
    assert rt.state.payload["l3_llm"] is None
