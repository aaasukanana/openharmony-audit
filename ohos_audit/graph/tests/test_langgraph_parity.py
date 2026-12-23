"""顺序版 vs 图版：同输入必须同输出。

第一性：LangGraph 带来的是"怎么跑"（并发、断点），不是"跑出什么"。
两条路径的结果若不一致，先怀疑图——但前提是有人<b>真的比过</b>。
这组测试就是那个"比"。

比三样，都是下游报告直接消费的：
  ① 八层的顺序与步数
  ② artifact key 集合（少一个 = 下游拿空输入却不报错）
  ③ 降级内容（接线降级 + 各层降级，逐条比对）

路径字符串里含各自的临时目录，比对前先归一化——那是环境差异，不是行为差异。
"""

from __future__ import annotations

import collections
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("langgraph")

from langgraph.checkpoint.memory import MemorySaver  # noqa: E402

from ohos_audit.core import (  # noqa: E402
    Config,
    Finding,
    Loc,
    RunContext,
    Severity,
    Workspace,
)
from ohos_audit.graph import langgraph_runner as lgr  # noqa: E402
from ohos_audit.graph.pipeline import STAGES, Pipeline, PipelineResult  # noqa: E402

REPOS = ["repo_a", "repo_b", "repo_c"]


@pytest.fixture(autouse=True)
def _no_model(monkeypatch) -> None:
    """整组用例一律不接模型。

    比的是<b>两条路径的接线</b>，不是模型输出——同一次调用喂给两个引擎，
    差异只可能来自图。而默认 ``Config()`` 指向真机（deepseek），不钉死的话
    这一层装配会在 ``ssl.py`` 上 poll 到超时：实测本文件 6 个用例卡过 5 分钟
    仍未跑完（阻塞在 api.deepseek.com:443），而钉掉之后全部 30 秒内通过。
    跑测试不该产生调用费用，也不该依赖外网可达。

    只需打一个点：图版各节点都走 ``rt.pipe`` 的同名方法，两者都在
    ``ohos_audit.graph.pipeline`` 的模块命名空间里解析这个名字。
    （上面 ``analyze_repo`` 要打两次是因为两条路径各自 import 了它。）
    """
    monkeypatch.setattr(
        "ohos_audit.graph.pipeline._build_llm_or_reason",
        lambda _cfg, _tier: (None, "测试：不接模型（比接线，不比模型输出）"),
    )


def _pair(tmp_path: Path, monkeypatch, mode: str = "standard") -> tuple[PipelineResult, PipelineResult]:
    """同一组假层 runner 下跑顺序版与图版，返回两个结果。

    用一个固定的 finding 集喂 L2，这样 L4 的 fan-out 也真的会展开——
    只跑空壳的话，L2/L4 的扇出分支一次都走不到，等于没测。
    """
    findings = [
        Finding(
            finding_id=f"f{i}",
            repo=REPOS[i % len(REPOS)],
            query_id="cpp/ohos/test",
            cwe="CWE-787",
            source=Loc(file="a.cpp", line=i + 1, func="f"),
            sink=Loc(file="a.cpp", line=i + 9, func="g"),
            severity=Severity.HIGH,
        )
        for i in range(4)
    ]
    # 两条路径各自 import 了 ``analyze_repo``，得各打一次——否则只有一条
    # 路径真的拿到了 findings，比出来的差异全是测试的锅。
    def fake_analyze_repo(_ctx, repo, _inputs, _catalog, _log, _kernel_runner=None):
        return [f for f in findings if f.repo == repo], True

    monkeypatch.setattr(lgr, "analyze_repo", fake_analyze_repo)
    monkeypatch.setattr(
        "ohos_audit.l2_dataflow.main.analyze_repo", fake_analyze_repo
    )

    def mk(tag: str) -> tuple[Config, RunContext, Workspace]:
        cfg = Config(audit_mode=mode)
        cfg.paths.data_root = str(tmp_path / tag)
        ws = Workspace.create(tmp_path / tag, run_id=f"{tag}-run")
        run = RunContext(repos=list(REPOS), config_hash=cfg.stable_hash())
        return cfg, run, ws

    cfg1, run1, ws1 = mk("seq")
    sequential = Pipeline(cfg1, run1, ws1).run()
    cfg2, run2, ws2 = mk("graph")
    graphed = lgr.run_with_checkpoint(
        cfg2, run2, ws2, "t", checkpointer=MemorySaver()
    )
    return sequential, graphed


def _norm(res: PipelineResult, tmp_path: Path) -> collections.Counter:
    """降级多重集，路径归一化后。

    两条路径各自的临时目录不同，降级 error 里带着它。那是环境差异，
    不是行为差异——归一化掉，剩下的才是要比的。
    """
    def scrub(text: str) -> str:
        # 两个 run 的目录名不同（seq/ 与 graph/），错误里带着它。
        for tag in ("seq", "graph"):
            text = text.replace(str(tmp_path / tag), "<WS>")
        return text.replace(str(tmp_path), "<TMP>")

    return collections.Counter(
        (d.layer, d.stage, d.fallback, scrub(d.error))
        for d in [
            *res.wiring_degradations,
            *(d for s in res.steps for d in s.degradations),
        ]
    )


@pytest.mark.parametrize("mode", ["standard", "strict"])
def test_stage_sequence_matches(tmp_path: Path, monkeypatch, mode: str) -> None:
    seq, grf = _pair(tmp_path, monkeypatch, mode)
    assert [s.layer for s in seq.steps] == list(STAGES)
    assert [s.layer for s in grf.steps] == list(STAGES)


def test_artifact_keys_match(tmp_path: Path, monkeypatch) -> None:
    """★ artifact key 集合必须一致。

    少一个 key，下游就拿空输入跑，产物看起来像"没有发现"——
    这正是"静默失效"最典型的样子。
    """
    seq, grf = _pair(tmp_path, monkeypatch)
    assert sorted(seq.state.artifacts) == sorted(grf.state.artifacts)


def test_degradations_match(tmp_path: Path, monkeypatch) -> None:
    """★ 降级内容逐条一致（路径归一化后）。

    比条数不够：一条"某仓降级"被换成另一条、总数不变，报告读起来是
    另一回事。所以比的是 (layer, stage, fallback, error) 多重集。
    """
    seq, grf = _pair(tmp_path, monkeypatch)
    ds, dg = _norm(seq, tmp_path), _norm(grf, tmp_path)
    assert ds == dg, {
        "seq_only": ds - dg,
        "graph_only": dg - ds,
    }


def test_wiring_degradations_match(tmp_path: Path, monkeypatch) -> None:
    """接线降级（"某层产物没送达下游"）必须完全一致。"""
    seq, grf = _pair(tmp_path, monkeypatch)

    def key(items: list[Any]) -> collections.Counter:
        return collections.Counter(
            (d.layer, d.stage, d.fallback, d.error.replace(str(tmp_path), "<TMP>"))
            for d in items
        )

    assert key(seq.wiring_degradations) == key(grf.wiring_degradations)


def test_tally_matches(tmp_path: Path, monkeypatch) -> None:
    seq, grf = _pair(tmp_path, monkeypatch)
    assert seq.tally.total == grf.tally.total
    assert seq.manifest.degradations_total == grf.manifest.degradations_total
