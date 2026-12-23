"""``run`` 子命令的引擎开关。

第一性：新增一条能跑整条流水线的路径，最大的风险不是它跑不通，
而是它<b>看起来</b>跑通了——顺序版仍是默认、--resume 用错引擎不静默
忽略、同一个 thread_id 重跑不装作是新的一轮。这三条各一个测试。
"""

from __future__ import annotations

import json

import pytest

from ohos_audit.graph.cli import build_parser, main


def _run_args(tmp_path, *extra: str) -> list[str]:
    return [
        "run",
        "--repos", "r1", "r2",
        "--data-root", str(tmp_path / "data"),
        "--run-id", "g1",
        *extra,
    ]


def test_engine_defaults_to_sequential() -> None:
    """★ 默认必须是顺序版。

    改了默认等于让所有既有跑批静默换引擎——而两条路径的产物在
    测试上是逐条对齐的，在生产上却不保证（fan-out 会改变时序）。
    """
    args = build_parser().parse_args(["run", "--repos", "r"])
    assert args.engine == "sequential"
    assert args.resume is False
    assert args.thread_id is None


def test_resume_without_langgraph_engine_is_rejected(tmp_path, capsys) -> None:
    """★ --resume 配顺序版必须报错，不能静默从头跑一遍。"""
    code = main(_run_args(tmp_path, "--resume"))
    assert code == 2
    assert "--engine=langgraph" in capsys.readouterr().err


def _manifest(tmp_path) -> dict:
    return json.loads(
        (tmp_path / "data" / "runs" / "g1" / "run_manifest.json").read_text(
            encoding="utf-8"
        )
    )


def test_langgraph_engine_runs_and_finalizes_the_manifest(tmp_path, capsys) -> None:
    pytest.importorskip("langgraph")
    assert main(_run_args(tmp_path, "--engine", "langgraph")) == 0
    out = capsys.readouterr().out
    assert "engine      : langgraph" in out
    assert "stages      : 8" in out

    manifest = _manifest(tmp_path)
    # 与顺序版写的是同一份 schema：跑完必须带完成时间与总账，
    # 否则下游（L7 自检、报告）读到的是一份"还在跑"的存档。
    assert manifest["status"] == "finished"
    assert manifest["finished_at"]
    assert manifest["degradations_total"] > 0


def test_same_thread_id_errors_instead_of_rerunning(tmp_path, capsys) -> None:
    """★ 同一 thread_id 重复启动要报错（退出码 1），不是重跑。

    静默重跑会让步骤双计，而 CLI 打印的 stages 数看起来仍然正常。
    """
    pytest.importorskip("langgraph")
    assert main(_run_args(tmp_path, "--engine", "langgraph")) == 0
    before = _manifest(tmp_path)
    capsys.readouterr()

    assert main(_run_args(tmp_path, "--engine", "langgraph")) == 1
    err = capsys.readouterr().err
    assert "已有 checkpoint" in err

    # ★ 被拒绝的那次不能把上一轮的存档改成"还在跑"。
    # 这是回归测试：初始 manifest 一度写在撞车检查之前，于是一次
    # 打字错误就能让几小时前那份 finished 的存档变成 running——
    # 而 CLI 只回了一句错误。
    assert _manifest(tmp_path) == before
