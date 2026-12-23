"""编排层的测试。

第一性：编排可以在八层都还是空壳的时候测——
它测的是"顺序对不对、降级有没有汇总"，不是业务结果。
"""

from __future__ import annotations

import json

import pytest

from ohos_audit.core import (
    ArtifactStore,
    BuildError,
    BuildResult,
    Channel,
    Config,
    CoverageGap,
    CoverageRow,
    Degradation,
    DualVersionSample,
    DualVersionSamples,
    Finding,
    HoldoutLedger,
    Loc,
    PatchResult,
    PoCResult,
    PoCStatus,
    PrecisionCoverage,
    RunContext,
    SecurityTarget,
    StepMetrics,
    StepResult,
    TargetedScanPlan,
    TargetedScanTarget,
    TargetTable,
    Workspace,
    load_manifest,
)
from ohos_audit.graph.cli import build_parser
from ohos_audit.graph.langgraph_runner import CONCURRENCY
from ohos_audit.graph.pipeline import (
    FALLBACK_L5_LLM_UNAVAILABLE,
    FALLBACK_WIRE_FAILED,
    FALLBACK_WIRE_MISSING,
    STAGES,
    Pipeline,
    PipelineState,
    _l4_history_evidence,
)
from ohos_audit.graph.priors import load_prior
from ohos_audit.l0_attack_surface.main import PriorEvidence
from ohos_audit.l0_attack_surface.schema import CoverageMatrix as L0CoverageMatrix
from ohos_audit.l1_build.context import build_context
from ohos_audit.l1_build.schema import BuildLog, BuildResults
from ohos_audit.l4_poc import main as l4main
from ohos_audit.l5_ground.schema import (
    CommitCandidate,
    CommitMatch,
    CommitMatchReport,
    ImpactMatrix,
    SnapshotRecord,
)
from ohos_audit.l6_patch.schema import PatchResults
from ohos_audit.l7_report.schema import CoverageGaps


def test_stage_order() -> None:
    """八层的顺序是契约的一部分，被误改会让依赖关系全乱。"""
    assert STAGES == ("L0", "L1", "L2", "L3", "L4", "L5", "L6", "L7")


def test_pipeline_runs_end_to_end_with_stubs(tmp_path) -> None:
    """★ 空壳也能端到端跑通。

    第一性：这是"空壳优先"开发法的验收标准。
    它证明编排层、artifact 层、埋点层全部就位——
    这些是全系统共用的地基，越早验证越好。
    """
    cfg = Config()
    cfg.paths.data_root = str(tmp_path)
    ws = Workspace.create(tmp_path, run_id="stub-run")
    run = RunContext(repos=["communication_dsoftbus"], config_hash=cfg.stable_hash())

    result = Pipeline(cfg, run, ws).run()

    assert len(result.steps) == 8
    assert [s.layer for s in result.steps] == list(STAGES)
    assert result.manifest.run_id == "stub-run"


def test_manifest_is_written_and_reloadable(tmp_path) -> None:
    cfg = Config()
    cfg.paths.data_root = str(tmp_path)
    ws = Workspace.create(tmp_path, run_id="m-run")
    run = RunContext(repos=["r"], config_hash=cfg.stable_hash())
    Pipeline(cfg, run, ws).run()

    m = load_manifest(ws)
    assert m.status == "finished"
    assert m.config_hash == cfg.stable_hash()
    assert m.python_version


def test_concurrency_is_tiered_by_bottleneck() -> None:
    """★ 不同节点类型的瓶颈不同，并发度必须分档。

    用同一个并发度跑所有节点，要么 L2 OOM（CodeQL 建库吃内存），
    要么 L3 慢得离谱（LLM 是 IO 受限）。
    """
    assert CONCURRENCY["l2_dataflow"] < CONCURRENCY["l3_triage"]
    assert CONCURRENCY["l4_fuzz"] < CONCURRENCY["l4_poc"], "fuzzing 吃满 CPU，须独立且更低"


def test_cli_parses_run_command() -> None:
    args = build_parser().parse_args(["run", "--repos", "a", "b"])
    assert args.repos == ["a", "b"]
    assert args.targets == ["arm64"]
    assert args.rules is None


def test_cli_parses_external_evidence() -> None:
    args = build_parser().parse_args(
        [
            "run",
            "--repos",
            "a",
            "--security-targets",
            "targets.json",
            "--commit-report",
            "a.json",
            "--commit-report",
            "b.json",
            "--snapshots",
            "snapshots.json",
            "--impact-matrix",
            "CVE-2026-1234=impact.json",
        ]
    )
    assert args.security_targets.name == "targets.json"
    assert [item.name for item in args.commit_report] == ["a.json", "b.json"]
    assert args.impact_matrix == ["CVE-2026-1234=impact.json"]


def test_cli_rules_flag() -> None:
    args = build_parser().parse_args(["run", "--repos", "a", "--rules", "L0-a"])
    assert args.rules == "L0-a"


# ============================================================ 层间接线


def _step(layer: str, stage: str, artifacts: dict[str, str]) -> StepResult:
    return StepResult(
        layer=layer,
        stage=stage,
        artifacts=artifacts,
        metrics=StepMetrics(wall_time_s=0.0, peak_rss_mb=0.0),
    )


def _pipeline(tmp_path) -> Pipeline:
    cfg = Config()
    cfg.paths.data_root = str(tmp_path)
    ws = Workspace.create(tmp_path, run_id="wire")
    run = RunContext(repos=["communication_dsoftbus"], config_hash=cfg.stable_hash())
    return Pipeline(cfg, run, ws)


def test_l0_coverage_matrix_is_wired_to_l7(tmp_path) -> None:
    p = _pipeline(tmp_path)
    targets_ref = p.ctx.store.put_json(TargetTable(), "targets")
    matrix_ref = p.ctx.store.put_json(
        L0CoverageMatrix(rows=[CoverageRow(cwe="CWE-787", has_rule=True)]),
        "coverage_matrix",
    )
    state = PipelineState()

    p._collect(
        "L0",
        _step(
            "L0",
            "attack_surface",
            {"targets": targets_ref, "coverage_matrix": matrix_ref},
        ),
        state,
    )

    assert state.payload["coverage_rows"] == [
        CoverageRow(cwe="CWE-787", has_rule=True)
    ]


def test_l7_gets_query_catalog_and_both_callbacks_from_the_pipeline(
    tmp_path, monkeypatch
) -> None:
    """★ L7 的三样输入都必须由编排层给齐：query 目录 + 两个评测回调。

    这三样各自缺一个，L7 就会记一条降级（``coverage_query_catalog_missing``
    / ``calibration_not_run`` / ``suppression_table_unavailable``）。它们
    <b>看着像 L7 本层的缺口，其实是调用方式的问题</b>：直接调
    ``l7_report.main.run`` 而不经过 ``Pipeline._run_l7``，三样全缺——那正是
    每次看到这三条降级的场景。产品路径（``ohos-audit run``）里它们是齐的，
    这条测试把这个事实钉住，免得哪天接线被摘掉而没人发现。

    另外锁住 query 目录的**来源**：它由 ``_collect_l2`` 从默认目录算出来，
    不依赖 L2 是否产出 finding，也不依赖 L2 是否跑成功 —— 所以即使 L2 崩了，
    L7 的覆盖矩阵仍能证明 has_query，而不是悄悄退化成"没有 query"。
    """
    p = _pipeline(tmp_path)

    def crash(_ctx, _inputs):
        raise RuntimeError("模拟 L2 崩溃")

    monkeypatch.setattr("ohos_audit.graph.pipeline.l2.run", crash)
    state = PipelineState()
    # 走 ``run_stage``（= run_unit + _collect）：崩溃被 run_unit 兜成降级，
    # 而 _collect 照常回填 payload —— 这正是产品路径上真实发生的顺序。
    result = p.run_stage("L2", state)

    assert result.degradations[0].fallback == "pipeline_stage_crashed"
    queries = state.payload["queries"]
    assert queries, "L2 崩溃不该让 L7 失去 query 目录"
    assert all(query.language == "cpp" for query in queries)

    captured: dict = {}
    monkeypatch.setattr(
        "ohos_audit.graph.pipeline.l7.run",
        lambda _ctx, **payload: captured.update(payload) or _step("L7", "report", {}),
    )
    p._run_l7(state.payload)

    assert captured["queries"] == queries
    assert callable(captured["suppression_eval_runner"])
    assert callable(captured["evaluate_calibration"])


def test_l1_artifacts_are_wired_into_the_payload(tmp_path) -> None:
    """★ L1 的构建结果必须变成 L2 要的 source_roots / build_commands。

    这条链此前是断的，而且断得毫无声响：`payload` 从来没人写，L2 于是拿到
    空 source-root。空 source-root 不会让 L2 失败——CodeQL 会拿**当前工作
    目录**当源码根，照样建库、照样出 finding，只是分析的是别的代码。

    另外这条也锁住「L1 与 L2 是两个平行的建库者」这个事实：L2 不读 L1 的库，
    它只读 ``BuildResult.source_root`` 这个路径。这个字段不回传，联合建库
    就只修好了 L1 那份，而 L2 的命中数一点都不会变。
    """
    p = _pipeline(tmp_path)
    ref = p.ctx.store.put_json(
        BuildResults(
            by_repo={
                "communication_dsoftbus": BuildResult(
                    status="ok",
                    degraded_to="build_mode_none",
                    source_root="/data/repos",
                ),
                "communication_ipc": BuildResult(
                    status="ok",
                    degraded_to="build_mode_none",
                    source_root="/data/repos",
                    build_command="cd /data/repos/ipc && ./build.sh",
                ),
            }
        ),
        "build_results",
    )
    state = PipelineState()
    p._collect("L1", _step("L1", "build", {"build_results": ref}), state)

    assert state.payload["source_roots"] == {
        "communication_dsoftbus": "/data/repos",
        "communication_ipc": "/data/repos",
    }
    # 没跑成功精度档的仓不该凭空多出 build_command：L2 会据此判断走哪一档
    assert state.payload["build_commands"] == {
        "communication_ipc": "cd /data/repos/ipc && ./build.sh"
    }


def test_l1_breadth_databases_are_offered_to_l2(tmp_path) -> None:
    """★ L1 建成的广度档库必须传给 L2，否则最贵的一步被做两遍。

    广度档下 L1 与 L2 做的是同一件事（同一条
    ``codeql database create --build-mode=none``、同一个 ``db_path``）。
    实测同一个 ``communication_ipc``：L1 **269.8s**，L2 紧接着把同一个目录
    ``rmtree`` 掉、一模一样地重建 **319.6s**。

    只放**建成**的广度档库：``status == "ok"`` 且 ``degraded_to`` 是
    ``build_mode_none``。失败的仓没有库可复用；精度档仓的库内容还取决于
    ``build_command``，复用与否由 L2 自己的闸门判断（见
    ``l2_dataflow.database``），不在这里替它决定。
    """
    p = _pipeline(tmp_path)
    ref = p.ctx.store.put_json(
        BuildResults(
            by_repo={
                "communication_ipc": BuildResult(
                    status="ok",
                    degraded_to="build_mode_none",
                    source_root="/data/repos",
                ),
                "third_party_mksh": BuildResult(
                    status="failed",
                    degraded_to="build_mode_none",
                    source_root="/data/repos",
                ),
                "applications_settings": BuildResult(
                    status="ok",
                    degraded_to="build_mode_none",
                    source_root="/data/repos/applications_settings",
                ),
            }
        ),
        "build_results",
    )
    state = PipelineState()
    p._collect("L1", _step("L1", "build", {"build_results": ref}), state)

    assert state.payload["breadth_databases"] == {
        "communication_ipc": "/data/repos",
        "applications_settings": "/data/repos/applications_settings",
    }


def test_l2_receives_the_breadth_databases(tmp_path, monkeypatch) -> None:
    """★ 上面那条 payload 真的送到了 L2 手上 —— 断了就是白接。"""
    p = _pipeline_for(_runs_dir(tmp_path, "breadth-reuse"))
    seen: list[object] = []

    def fake_run(_ctx, inputs, *_args, **_kwargs):
        seen.append(inputs)
        return _step("L2", "dataflow", {})

    monkeypatch.setattr("ohos_audit.graph.pipeline.l2.run", fake_run)
    p._run_stage(
        "L2",
        PipelineState(payload={"breadth_databases": {"communication_ipc": "/data/repos"}}),
    )

    assert seen and seen[0].breadth_databases == {  # type: ignore[attr-defined]
        "communication_ipc": "/data/repos"
    }


def test_manifest_summary_is_backfilled_from_the_payload(tmp_path) -> None:
    """★ ``findings_total`` / ``poc_verified`` 必须被真的填上。

    ``RunManifest`` 从写下这两个字段起就注释着"跑完回填"，但此前**没有任何
    一行代码给它们赋过值**：每一次运行的 manifest 都写着
    ``findings_total: 0, poc_verified: 0``，包括那些 L2 明明产出了 506 条
    finding、L7 自己数出 506 条的运行。

    manifest 是"这次跑了什么、结果如何"的一页纸摘要。把 506 条报成 0 条，
    与"字段没接线"读者分不出来 —— 真做了的事看起来像没做。
    """
    from ohos_audit.core import Channel, PoCStatus
    from ohos_audit.l2_dataflow.schema import Findings
    from ohos_audit.l4_poc.schema import PoCResults

    p = _pipeline_for(_runs_dir(tmp_path, "summary"))
    l2_ref = p.ctx.store.put_json(Findings(items=[_finding()]), "l2_findings")
    l4_ref = p.ctx.store.put_json(
        PoCResults(
            items=[
                PoCResult(
                    finding_id="a" * 40,
                    channel=Channel.A_FUZZING,
                    status=PoCStatus.VERIFIED,
                ),
                PoCResult(
                    finding_id="b" * 40,
                    channel=Channel.A_FUZZING,
                    status=PoCStatus.GIVE_UP,
                ),
            ]
        ),
        "l4_poc_results",
    )
    original = p._run_stage

    def stubbed(stage, state, **_kwargs):
        if stage == "L2":
            return _step("L2", "dataflow", {"findings_raw": l2_ref})
        if stage == "L4":
            return _step("L4", "poc", {"poc_results": l4_ref})
        return original(stage, state)

    p._run_stage = stubbed  # type: ignore[method-assign]
    result = p.run()

    assert result.manifest.findings_total == 1
    # ``give_up`` 不算验证通过 —— 这一栏要的是**已经执行验证成立**的条数
    assert result.manifest.poc_verified == 1


def _finding() -> Finding:
    return Finding(
        finding_id="c" * 40,
        repo="communication_dsoftbus",
        query_id="cpp/ohos/test",
        cwe="CWE-787",
        source=Loc(file="a.cpp", line=1),
        sink=Loc(file="a.cpp", line=2),
    )


def test_missing_l1_artifact_degrades_instead_of_passing_an_empty_root(
    tmp_path,
) -> None:
    """★ 拿不到 source-root 必须留痕。

    L2 收到空 source-root 不会报错（见上一条），所以降级是唯一能让报告
    读者看出"这次分析的对象可能不对"的地方。

    缺失有两种形态，话术不同、都指向 source-root 这件事：
    产物整个不在（L1 没跑成），与产物在但里面没填 source_root。
    """
    p = _pipeline(tmp_path)

    # 形态一：连 build_results 都没有
    state = PipelineState()
    p._collect("L1", _step("L1", "build", {}), state)
    assert "source_roots" not in state.payload

    # 形态二：产物在，但没填 source_root
    ref = p.ctx.store.put_json(
        BuildResults(by_repo={"r": BuildResult(status="failed")}), "build_results"
    )
    p._collect("L1", _step("L1", "build", {"build_results": ref}), state)
    assert "source_roots" not in state.payload

    wired = [d for d in p._wiring if d.fallback == FALLBACK_WIRE_MISSING]
    assert len(wired) == 2
    assert any("构建结果" in d.error for d in wired)
    assert any("source-root" in d.error for d in wired)
    # 两条都必须说清后果：零命中不等于没有缺陷
    assert all("静默零命中" in d.impact or "零命中" in d.impact for d in wired)


def test_a_broken_artifact_reference_does_not_abort_the_other_layers(
    tmp_path,
) -> None:
    """★ 一条坏引用是局部事故，不该升级成整批失败。

    `Pipeline.run` 没有兜底，而反序列化会抛 `ArtifactNotFound` /
    `SchemaMismatch`——不接住的话，八层里有一层产物坏了就全停。
    """
    p = _pipeline(tmp_path)
    state = PipelineState()
    p._collect(
        "L2",
        _step("L2", "analyze", {"findings_raw": "l2_findings/deadbeef.json"}),
        state,
    )

    failed = [d for d in p._wiring if d.fallback == FALLBACK_WIRE_FAILED]
    assert len(failed) == 1
    assert "本层产物未能传给下游" in failed[0].impact


def test_l6_patch_results_are_wired_to_l7(tmp_path) -> None:
    p = _pipeline(tmp_path)
    ref = p.ctx.store.put_json(
        PatchResults(items=[PatchResult(finding_id="F-1", status="verified")]),
        "l6_patch_results",
    )
    state = PipelineState()

    p._collect("L6", _step("L6", "patch", {"patch_results": ref}), state)

    assert state.payload["patch_results"] == [
        PatchResult(finding_id="F-1", status="verified")
    ]


def _rescan_finding(finding_id: str = "F-1") -> Finding:
    return Finding(
        finding_id=finding_id,
        repo="communication_dsoftbus",
        query_id="ohos/test-query",
        cwe="CWE-787",
        source=Loc(file="src/session.cpp", line=5, func="Handle"),
        sink=Loc(file="src/session.cpp", line=12, func="Handle"),
    )


def test_l6_services_inject_the_l2_rescan_adapter(tmp_path) -> None:
    """标准流水线开启重扫时不能再因 ``rescan_patch`` 缺失而退出。"""
    p = _pipeline(tmp_path)

    services = p._build_patch_services({"findings": [_rescan_finding()]})

    assert services.rescan_patch is not None


def test_l6_services_inject_the_corroboration_level(tmp_path) -> None:
    """复核档位必须由编排层注入 —— 空串就等于整条复核不存在。

    第一性：``verify`` 的复核默认关闭（见那里的复核一节），开关就是这一个
    字段。它漏了，L6 的所有单测仍然全绿，而产物里会重新出现"补丁只在
    ``-O1`` 下有效"这种假验证。所以钉在这里，不钉在 ``verify`` 自己身上。
    """
    from ohos_audit.l4_poc.channel_a.harness import CORROBORATION_OPT_LEVEL

    p = _pipeline(tmp_path)

    services = p._build_patch_services({"findings": [_rescan_finding()]})

    assert services.corroboration_opt_level == CORROBORATION_OPT_LEVEL
    assert services.corroboration_opt_level, "复核档位不得为空"


def test_rebuild_poc_artifact_forwards_the_requested_opt_level(tmp_path, monkeypatch) -> None:
    """``_rebuild_poc_artifact`` 要把调用方给的档位原样转给 L4。

    第一性：L4 的重建默认是判定档位。若编排层这一跳把参数吞掉，"复核"
    就变成"用同一个档位再编一遍"—— 结论永远相同，而账面上看起来做过了。
    """
    from ohos_audit.l4_poc.channel_a.harness import OPT_LEVEL

    p = _pipeline(tmp_path)
    seen: dict[str, str] = {}
    finding = _rescan_finding()
    poc = PoCResult(
        finding_id=finding.finding_id,
        channel=Channel.A_FUZZING,
        status=PoCStatus.VERIFIED,
        poc_dir="l4/poc/f1",
    )

    def fake_rebuild(ctx, finding, deps, poc, *, source_root, workdir, opt_level=OPT_LEVEL):
        seen["opt_level"] = opt_level
        return True, str(tmp_path / "h"), ""

    monkeypatch.setattr(
        "ohos_audit.graph.pipeline.l4.rebuild_poc_artifact", fake_rebuild
    )

    assert p._rebuild_poc_artifact(poc, finding, str(tmp_path))[0]
    assert seen["opt_level"] == OPT_LEVEL

    p._rebuild_poc_artifact(poc, finding, str(tmp_path), "-O0")
    assert seen["opt_level"] == "-O0"


def test_l6_rescan_rejects_only_new_l2_findings(tmp_path, monkeypatch) -> None:
    """补丁前已存在的告警不是回归；补丁后新增的稳定 finding_id 才是。"""
    p = _pipeline(tmp_path)
    source = p.ws.repos / "communication_dsoftbus"
    source.mkdir(parents=True)
    patched = tmp_path / "patched"
    patched.mkdir()
    original = _rescan_finding()
    introduced = _rescan_finding("F-NEW")

    monkeypatch.setattr(
        "ohos_audit.graph.pipeline.apply_patch",
        lambda *_args, **_kwargs: str(patched),
    )
    monkeypatch.setattr(
        "ohos_audit.graph.pipeline.l2.open_batch",
        lambda _inputs, _log: [],
    )
    monkeypatch.setattr(
        "ohos_audit.graph.pipeline.l2.analyze_repo",
        lambda *_args, **_kwargs: ([original, introduced], True),
    )
    monkeypatch.setattr(
        "ohos_audit.graph.pipeline.l2.close_batch",
        lambda *_args, **_kwargs: None,
    )

    clean, detail = p._rescan_patch(
        original,
        "diff --git a/src/session.cpp b/src/session.cpp\n",
        {"findings": [original]},
    )

    assert clean is False
    assert "1 条新告警" in detail
    assert "ohos/test-query@src/session.cpp:12" in detail


def test_l6_rescan_fails_closed_when_l2_did_not_finish(tmp_path, monkeypatch) -> None:
    p = _pipeline(tmp_path)
    source = p.ws.repos / "communication_dsoftbus"
    source.mkdir(parents=True)
    patched = tmp_path / "patched-incomplete"
    patched.mkdir()
    finding = _rescan_finding()

    monkeypatch.setattr(
        "ohos_audit.graph.pipeline.apply_patch",
        lambda *_args, **_kwargs: str(patched),
    )
    monkeypatch.setattr(
        "ohos_audit.graph.pipeline.l2.open_batch",
        lambda _inputs, _log: [],
    )
    monkeypatch.setattr(
        "ohos_audit.graph.pipeline.l2.analyze_repo",
        lambda *_args, **_kwargs: ([], False),
    )
    monkeypatch.setattr(
        "ohos_audit.graph.pipeline.l2.close_batch",
        lambda *_args, **_kwargs: None,
    )

    with pytest.raises(RuntimeError, match="L2 重扫未完成"):
        p._rescan_patch(finding, "diff --git a/x b/x\n", {"findings": [finding]})


def test_wiring_degradations_are_counted_in_the_manifest(tmp_path) -> None:
    """接线降级没有归属层，但**必须**进总账——否则报告里的降级数是假的。"""
    p = _pipeline(tmp_path)
    result = p.run()
    assert result.wiring_degradations, "空 workspace 上应当有任何一项接线降级"
    assert result.manifest.degradations_total >= len(result.wiring_degradations)
    assert set(result.wiring_degradations) <= set(result.degradations)


def test_l7_receives_prior_step_and_wiring_degradations(tmp_path) -> None:
    """The final report must not see only the L7-local step scope."""
    p = _pipeline(tmp_path)
    seen: list[Degradation] = []

    def fake_run(stage: str, state: PipelineState) -> StepResult:
        if stage == "L7":
            seen.extend(state.payload["degradations"])
        degradation = (
            [
                Degradation(
                    layer="L2",
                    stage="query",
                    error="query failed",
                    fallback="lexical",
                    impact="cross-function flow unavailable",
                    repo="communication_ipc",
                )
            ]
            if stage == "L2"
            else []
        )
        return StepResult(
            layer=stage,
            stage="fake",
            degradations=degradation,
            metrics=StepMetrics(wall_time_s=0.0, peak_rss_mb=0.0),
        )

    p._run_stage = fake_run  # type: ignore[method-assign]
    p.run()

    assert any(item.fallback == "lexical" for item in seen)
    assert any(item.fallback == FALLBACK_WIRE_MISSING for item in seen)


def test_l5_history_evidence_seeds_l4_differential_builds() -> None:
    fix = "a" * 40
    vulnerable = "b" * 40
    report = CommitMatchReport(
        source_repo="/repos/r",
        matches=[
            CommitMatch(
                finding_id="F-1",
                repo="r",
                status="matched",
                candidates=[
                    CommitCandidate(
                        repo="r", commit=fix, is_security_fix=True
                    )
                ],
            )
        ],
    )
    snapshot = SnapshotRecord(
        cve_id="CVE-2026-1234",
        repo="r",
        source_repo="/repos/r",
        fix_commit=fix,
        vulnerable_commit=vulnerable,
        snapshot_path="/snap/vulnerable",
        fixed_snapshot_path="/snap/fixed",
        status="created",
    )

    commits, roots = _l4_history_evidence(
        {"commit_reports": [report], "snapshots": [snapshot]}
    )

    assert commits == {"F-1": (vulnerable, fix)}
    assert roots == {"F-1": ("/snap/vulnerable", "/snap/fixed")}


def test_l5_history_evidence_refuses_ambiguous_classification() -> None:
    fix = "a" * 40
    candidates = [
        CommitCandidate(repo="r", commit=fix, is_security_fix=True),
        CommitCandidate(repo="r", commit=fix, is_security_fix=True),
    ]
    report = CommitMatchReport(
        source_repo="/repos/r",
        matches=[
            CommitMatch(
                finding_id="F-1",
                repo="r",
                status="matched",
                candidates=candidates,
            )
        ],
    )

    assert _l4_history_evidence({"commit_reports": [report]}) == ({}, {})


#: 四项外部产物的名字（``ingest-advisories`` 等的产物），用于断言点名与否。
_EXTERNAL_ARTIFACT_NAMES = (
    "公告目标清单（ingest-advisories 的产物）",
    "修复提交匹配报告（match-fix-commits 的产物）",
    "fix^ 易受攻击快照（materialize-snapshots 的产物）",
    "分支影响矩阵（impact-matrix 的产物）",
)


def _seeded_external_artifacts() -> dict[str, object]:
    """四项外部产物的最小可用集合 —— 模拟四个 CLI 都已跑过。

    这四项不在流水线链路上，只能靠 ``initial_payload`` 注入；下面几条测试
    同时覆盖"配齐"与"缺席"两侧，缺一不可：
      * 配齐 → 不得再点名缺失（否则注入形同虚设，L5 永远无公告可比对）；
      * 缺席 → 那四条点名**必须仍在**（删掉它就是在伪造"证据齐全"）。
    """
    fix = "a" * 40
    vulnerable = "b" * 40
    report = CommitMatchReport(
        source_repo="/repos/r",
        matches=[
            CommitMatch(
                finding_id="F-1",
                repo="r",
                status="matched",
                candidates=[
                    CommitCandidate(repo="r", commit=fix, is_security_fix=True)
                ],
            )
        ],
    )
    snapshot = SnapshotRecord(
        cve_id="CVE-2026-1234",
        repo="r",
        source_repo="/repos/r",
        fix_commit=fix,
        vulnerable_commit=vulnerable,
        snapshot_path="/snap/vulnerable",
        fixed_snapshot_path="/snap/fixed",
        status="created",
    )
    return {
        "security_targets": [
            SecurityTarget(cve_id="CVE-2026-1234", repo="r", fix_commit=fix)
        ],
        "commit_reports": [report],
        "snapshots": [snapshot],
        "impact_by_cve": {
            "CVE-2026-1234": ImpactMatrix(
                repo="r", introduced_commit=vulnerable, fix_commit=fix
            )
        },
    }


def test_l5_grounding_is_given_a_model(tmp_path, monkeypatch) -> None:
    """★ L5 的接地判定必须拿到模型，否则整条接地链恒为空。

    第一性：``l5_ground.main._accepted_candidate`` 是**唯一**给候选填
    ``is_security_fix`` 的地方，而那一步的前提是 ``llm is not None``。
    这里装配曾写成 ``llm=payload.get("l5_llm")``，而 ``l5_llm`` 全仓只出现
    那一次、从来没有人往里写 —— 于是候选一条都不被接受，每条 PoC 都落成
    ``grounding_unknown``，且降级文案把根因写成"候选不合格"。

    所以断言的落点是"``l5.run`` 收到的 ``inputs.llm`` 非 None"，
    而不是"装配代码里写了 llm 这两个字"。
    """
    p = _pipeline(tmp_path)
    marker = object()
    seen: dict[str, object] = {}

    monkeypatch.setattr(
        "ohos_audit.graph.pipeline._build_llm_or_reason",
        lambda _cfg, _tier: (marker, ""),
    )
    monkeypatch.setattr(
        "ohos_audit.graph.pipeline.l5.run",
        lambda _ctx, inputs: seen.setdefault("inputs", inputs)
        or _step("L5", "ground", {}),
    )

    payload = _seeded_external_artifacts()
    p._run_l5(payload)

    assert seen["inputs"].llm is marker, "L5 没有拿到模型，接地判定这一步不可达"
    assert not [d for d in p._wiring if d.fallback == FALLBACK_L5_LLM_UNAVAILABLE]


def test_l5_without_a_model_names_the_real_cause(tmp_path, monkeypatch) -> None:
    """★ 拿不到模型时要记成**接线**降级，而不是让候选替它背锅。

    没有模型时 ``_accepted_candidate`` 记的是 ``grounding_unknown``，
    文案是"候选仍为拒绝或未知状态" —— 读起来像候选质量问题。真实原因是
    "这一层没有模型可用"，两者的修法完全不同（配凭据 vs 换候选），
    所以必须另记一条、且指名道姓。
    """
    p = _pipeline(tmp_path)
    seen: dict[str, object] = {}

    monkeypatch.setattr(
        "ohos_audit.graph.pipeline._build_llm_or_reason",
        lambda _cfg, _tier: (None, "fast 未配置凭据：OPENAI_API_KEY 为空"),
    )
    monkeypatch.setattr(
        "ohos_audit.graph.pipeline.l5.run",
        lambda _ctx, inputs: seen.setdefault("inputs", inputs)
        or _step("L5", "ground", {}),
    )

    p._run_l5(_seeded_external_artifacts())

    assert seen["inputs"].llm is None
    named = [
        d for d in p._wiring if d.fallback == FALLBACK_L5_LLM_UNAVAILABLE
    ]
    assert len(named) == 1, [d.fallback for d in p._wiring]
    assert "OPENAI_API_KEY 为空" in named[0].error
    assert named[0].layer == "L5"

    # 反过来：压根没有 commit 报告时不该报这条 —— 那轮没有东西需要判定，
    # 报了就是噪音，久了就没人看降级账本了。
    quiet = _pipeline(tmp_path)
    monkeypatch.setattr(
        "ohos_audit.graph.pipeline.l5.run",
        lambda _ctx, _inputs: _step("L5", "ground", {}),
    )
    quiet._run_l5({})
    assert not [d for d in quiet._wiring if d.fallback == FALLBACK_L5_LLM_UNAVAILABLE]


def _missing_names(p: Pipeline) -> list[str]:
    return [
        item.error
        for item in p._wiring
        if item.fallback == FALLBACK_WIRE_MISSING
    ]


def test_the_four_external_artifacts_stop_the_missing_degradation(tmp_path) -> None:
    """★ 注入四项产物后，L5 的逐项点名必须消失 —— 否则注入是白注的。"""
    p = _pipeline(tmp_path)
    state = PipelineState()
    state.payload.update(_seeded_external_artifacts())

    p._collect("L5", _step("L5", "ground", {}), state)

    named = _missing_names(p)
    assert not [name for name in named if name.endswith("的产物）")], named


def test_the_four_external_artifacts_still_degrade_when_absent(tmp_path) -> None:
    """★ 缺席时四条点名**必须保留**：删掉它等于把"没证据"谎报成"证据齐全"。"""
    p = _pipeline(tmp_path)

    p._collect("L5", _step("L5", "ground", {}), PipelineState())

    named = _missing_names(p)
    for what in _EXTERNAL_ARTIFACT_NAMES:
        assert f"上游没有提供 {what}" in named


def test_seeded_artifacts_reach_the_verifier_and_channel_b_commits(
    tmp_path,
) -> None:
    """★ M2-4 的端到端锁：配齐输入 → ``commits`` 非空 → 通道 B 不再无米下锅。

    只测 ``_l4_history_evidence`` 纯函数是不够的——真正的断点在编排边界：
    ``payload`` 有没有注入、L4 派发那一刻有没有拿 payload 组装
    ``Services.commits``。这里让整条 ``run`` 跑一遍（各层打桩），
    在 **L4 派发的那一刻**抓下当时的 payload，再断言 verifier 手里的
    commits/source_roots 就是 join 出来的那一份。

    抓 payload 而不是断言 ``p._verifier`` 非空：L4 的依赖由
    ``_verifier_for(payload)`` **按需**组装（``run`` 里此前那句预建会让 L4
    看不到 L2 才产出的 ``diff_anchor_roots``，见 ``Pipeline._verifier_for``）。
    ``_run_stage`` 被打桩，L4 的 lambda 根本不会执行，所以"注入了"这件事
    只能靠这里的显式调用复现——预建那条路已不存在，再断言它只会锁住一个
    被删掉的实现。
    """
    p = _pipeline(tmp_path)
    seen: dict[str, Mapping[str, object]] = {}

    def fake_run(stage: str, state: PipelineState) -> StepResult:
        if stage == "L4":
            seen["payload"] = state.payload
        return StepResult(
            layer=stage,
            stage="fake",
            metrics=StepMetrics(wall_time_s=0.0, peak_rss_mb=0.0),
        )

    p._run_stage = fake_run  # type: ignore[method-assign]
    result = p.run(initial_payload=_seeded_external_artifacts())

    assert "payload" in seen, "L4 没有被派发，本用例的前提不成立"
    verifier = p._verifier_for(seen["payload"])
    assert verifier.commits == {"F-1": ("b" * 40, "a" * 40)}
    assert verifier.source_roots == {"F-1": ("/snap/vulnerable", "/snap/fixed")}
    # 注入过的四项不得再出现在接线缺失里
    assert not [
        name for name in _missing_names(p) if name.endswith("的产物）")
    ], result.wiring_degradations


def test_channel_b_passes_the_commit_guard_when_history_is_seeded(
    tmp_path, monkeypatch
) -> None:
    """★ 通道 B 的短路点（``main.py`` 的「缺少 fix^/fix 提交」）必须被真正越过。

    ``commits`` 为空时那条 ``BuildError`` 是对的（不许猜）；有历史证据时
    就**不该**再走它。用哨兵异常证明控制流确实越过了那道闸门——
    不然"注入了 commits"与"commits 被用上了"看起来一模一样。
    """

    class _PastGuardError(Exception):
        pass

    def _boom(*_args, **_kwargs):
        raise _PastGuardError

    monkeypatch.setattr(l4main, "build_variants", _boom)
    finding = _finding()
    ctx = _pipeline(tmp_path).ctx
    history = l4main.Services(
        llm=object(),
        build=object(),
        commits={finding.finding_id: ("b" * 40, "a" * 40)},
    )

    with pytest.raises(_PastGuardError):
        l4main._channel_b(ctx, finding, history, "", 1)

    empty = l4main.Services(llm=object(), build=object())
    with pytest.raises(BuildError, match="缺少"):
        l4main._channel_b(ctx, finding, empty, "", 1)


def test_degradation_tally_splits_wiring_from_layers(tmp_path) -> None:
    """★ 降级总数必须拆得开：缺工具链时几十条接线条目会淹没层业务降级。"""
    p = _pipeline(tmp_path)

    def fake_run(stage: str, _state: PipelineState) -> StepResult:
        return StepResult(
            layer=stage,
            stage="fake",
            degradations=[
                Degradation(
                    layer=stage,
                    stage="fake",
                    error=f"{stage} degraded",
                    fallback="lexical",
                    impact="x",
                )
            ],
            metrics=StepMetrics(wall_time_s=0.0, peak_rss_mb=0.0),
        )

    p._run_stage = fake_run  # type: ignore[method-assign]
    result = p.run()
    tally = result.tally

    assert tally.wiring == len(result.wiring_degradations) > 0
    assert tally.layers == len(STAGES)
    assert tally.total == tally.wiring + tally.layers
    # manifest 与 PipelineResult 用的是同一个口径，不是各自 len() 一遍
    assert result.manifest.degradations_total == tally.total
    assert result.manifest.degradations_wiring == tally.wiring
    assert result.manifest.degradations_layers == tally.layers


def test_l7_selfcheck_reports_the_wiring_layer_split(tmp_path) -> None:
    """自检章节要能分开报：编排层注入拆分，L7 不去猜。"""
    p = _pipeline(tmp_path)
    from ohos_audit.l7_report.selfcheck import build

    seen: dict[str, object] = {}

    def fake_run(stage: str, state: PipelineState) -> StepResult:
        if stage == "L7":
            seen["rows"] = state.payload.get("wiring_degradations_total")
        return StepResult(
            layer=stage,
            stage="fake",
            degradations=[
                Degradation(
                    layer=stage,
                    stage="fake",
                    error="e",
                    fallback="lexical",
                    impact="i",
                )
            ],
            metrics=StepMetrics(wall_time_s=0.0, peak_rss_mb=0.0),
        )

    p._run_stage = fake_run  # type: ignore[method-assign]
    result = p.run()

    assert seen["rows"] == len(result.wiring_degradations)
    selfcheck = build(
        result.degradations,
        p.cfg,
        {"wiring_degradations_total": seen["rows"]},
    )
    assert selfcheck.degradations_total == len(result.degradations)
    assert selfcheck.degradations_wiring == seen["rows"]
    assert (
        selfcheck.degradations_layers
        == selfcheck.degradations_total - selfcheck.degradations_wiring
    )
    # 独立运行 L7（没有注入）时，不存在接线降级，一个数也不能凭空出现
    standalone = build([], p.cfg, {})
    assert standalone.degradations_wiring == 0


# ============================================================ 回边与验收判据
#
# 这一段锁的是 develop_report 里两条"写好了却没人调"的东西：
#   · P1#8 / L7-E —— L7→L0 的回边没有消费者（l0.run 从不传 prior）
#   · §L1 判据 1 / 判据 3 —— 算好了却没有任何一处生产代码调它


def _pipeline_with_prior(tmp_path, prior):
    cfg = Config()
    cfg.paths.data_root = str(tmp_path)
    ws = Workspace.create(tmp_path, run_id="prior")
    run = RunContext(repos=["communication_dsoftbus"], config_hash=cfg.stable_hash())
    return Pipeline(cfg, run, ws, prior)


def test_l0_is_called_with_the_prior_evidence(tmp_path, monkeypatch) -> None:
    """★ 回边的第一半：``l0.run`` 必须真的收到 ``prior``。

    此前这里是 ``l0.run(ctx, repos)`` —— ``PriorEvidence`` 定义好、单测过，
    但流水线从不传它，于是那条边在真实运行里永远是断的。
    """
    prior = PriorEvidence(
        security_targets=[SecurityTarget(cve_id="CVE-2024-0001", repo="r")],
        coverage_gaps=[
            CoverageGap(
                cwe="CWE-122",
                has_rule=False,
                has_query=False,
                gap_priority=10.0,
                suggested_source="L0-a",
                rationale="无规则",
            )
        ],
    )
    p = _pipeline_with_prior(tmp_path, prior)
    seen: dict = {}

    def fake_l0(_ctx, _repos, prior=None):
        seen["prior"] = prior
        return _step("L0", "attack_surface", {})

    monkeypatch.setattr("ohos_audit.graph.pipeline.l0.run", fake_l0)
    p._run_stage("L0", PipelineState())

    assert seen["prior"] is prior


def test_prior_targets_are_offered_to_l5_without_a_missing_degradation(
    tmp_path,
) -> None:
    """★ 回边的第二半：公告目标要一路送到 L5 手里。

    以前 ``security_targets`` 从不进 payload，``_collect_l5`` 每次都记一条
    ``pipeline_input_missing`` —— 那正是"L5 永远无公告可比对"的根因。
    """
    prior = PriorEvidence(
        security_targets=[SecurityTarget(cve_id="CVE-2024-0001", repo="r")]
    )
    result = _pipeline_with_prior(tmp_path, prior).run()

    complaints = [
        d
        for d in result.wiring_degradations
        if d.fallback == FALLBACK_WIRE_MISSING and "公告目标清单" in d.error
    ]
    assert complaints == [], "prior 给了公告目标，不该再报缺失"


def test_prior_is_absent_by_default_without_changing_anything(tmp_path) -> None:
    """不传 ``--prior-run`` 时行为与从前一致：没有公告就照实记缺失。"""
    result = _pipeline(tmp_path).run()

    assert any(
        d.fallback == FALLBACK_WIRE_MISSING and "公告目标清单" in d.error
        for d in result.wiring_degradations
    )


def test_l1_precision_coverage_is_wired_to_l7(tmp_path) -> None:
    """§L1 判据 1 的实测值要从 L1 的 BuildLog 抬进 payload。"""
    p = _pipeline(tmp_path)
    results_ref = p.ctx.store.put_json(
        BuildResults(by_repo={"a": BuildResult(status="failed")}), "build_results"
    )
    log_ref = p.ctx.store.put_json(
        BuildLog(
            coverage=PrecisionCoverage(
                requested=["a", "b"], achieved=["a"], rate=0.5,
                target=0.8, meets_target=False, note="只建出 a",
            )
        ),
        "l1_build_log",
    )
    state = PipelineState()
    p._collect(
        "L1",
        _step("L1", "build", {"build_results": results_ref, "build_log": log_ref}),
        state,
    )

    coverage = state.payload["precision_coverage"]
    assert coverage.rate == 0.5 and coverage.meets_target is False


def test_l4_dual_version_samples_are_turned_into_the_criterion_number(
    tmp_path,
) -> None:
    """★ §L1 判据 3 的<b>运行时调用方</b>：L4 的样本 → 达线结论。

    此前 ``dual_version_rate`` 只有测试在驱动，生产代码里没有任何一处调它
    —— 判据写好了却没人算，等于没有判据。
    """
    p = _pipeline(tmp_path)
    ref = p.ctx.store.put_json(
        DualVersionSamples(
            items=[
                DualVersionSample(label="f1", ok=True),
                DualVersionSample(label="f2", ok=False, reason="两次构建环境不一致"),
            ]
        ),
        "l4_dual_version_samples",
    )
    state = PipelineState()
    p._collect("L4", _step("L4", "poc", {"dual_version_samples": ref}), state)

    rate = state.payload["dual_version_rate"]
    assert (rate.attempted, rate.succeeded) == (2, 1)
    assert rate.rate == 0.5 and rate.meets_target is False
    assert rate.failures == ["f2：两次构建环境不一致"]


def test_no_samples_means_no_criterion_number_not_a_hundred_percent(tmp_path) -> None:
    """没有样本就没有这个数。填一个空集上的 1.0 会被读成"全建成了"。"""
    p = _pipeline(tmp_path)
    state = PipelineState()
    p._collect("L4", _step("L4", "poc", {}), state)
    assert "dual_version_rate" not in state.payload


# ============================================================ 回边端到端
#
# 上面几条是接线单测；这一条是真正跑两轮：第一轮 L7 产出缺口，第二轮
# 拿第一轮的运行目录当 prior，L0 必须因此产出 gap_feedback。


def test_two_runs_connect_the_gap_feedback_back_edge(tmp_path) -> None:
    """★ 两次真实运行，回边必须在第二轮真的生效。

    这正是 develop_report 说的"回边没有消费者"：L0 有 ``gap_feedback``
    这个产物，也有 ``compare_gaps``，但只有把上一轮的运行目录真喂进去，
    它才会出现。这里不 mock 任何一层——跑的是一模一样的生产代码路径。
    """
    cfg = Config()
    cfg.paths.data_root = str(tmp_path)

    # 第一轮：没有任何 prior，L7 照常产出自己的覆盖缺口
    first_ws = Workspace.create(tmp_path, run_id="run-1")
    first = Pipeline(
        cfg,
        RunContext(repos=["communication_dsoftbus"], config_hash=cfg.stable_hash()),
        first_ws,
    ).run()
    assert "coverage_gaps" in first.state.artifacts, "第一轮 L7 应当产出缺口产物"

    # 读第一轮的运行目录 —— 这就是 CLI 里 --prior-run 做的事
    prior = load_prior(tmp_path, "run-1")
    assert prior.coverage_gaps, "第一轮的 L7 缺口应当能读回来"

    # 第二轮：带着 prior 跑，L0 的回边才有东西可处理
    second_ws = Workspace.create(tmp_path, run_id="run-2")
    second = Pipeline(
        cfg,
        RunContext(repos=["communication_dsoftbus"], config_hash=cfg.stable_hash()),
        second_ws,
        prior,
    ).run()

    l0_step = second.steps[0]
    assert l0_step.layer == "L0"
    assert "gap_feedback" in l0_step.artifacts, "回边没有生效：L0 没产出 gap_feedback"


def test_load_prior_rejects_an_unknown_run_id(tmp_path) -> None:
    """run_id 写错要当场报错，不能静默当成"没有上一轮"。"""
    with pytest.raises(ValueError, match="不存在"):
        load_prior(tmp_path, "nope")


def test_load_prior_reads_the_advisory_targets_written_by_ingest(tmp_path) -> None:
    """★ ``ingest-advisories`` 写的是**裸 JSON 数组**，不是类型化产物。

    这条差别必须被加载器记住：``get_json`` 会按 ``_model`` 头校验，而公告
    产物根本没有那个头。走错读取路径的后果是回边载荷永远读空——而"读空"
    与"这一轮没有公告"在产物上无法区分。
    """
    ws = Workspace.create(tmp_path, run_id="advisories")
    store = ArtifactStore(ws)
    target = SecurityTarget(cve_id="CVE-2024-0001", repo="communication_dsoftbus")
    store.put_bytes(
        json.dumps([target.model_dump(mode="json")], ensure_ascii=False).encode(),
        "security_targets",
        suffix=".json",
    )

    prior = load_prior(tmp_path, "advisories")

    assert prior.security_targets == [target]
    assert prior.coverage_gaps == [], "这一轮没有 L7 缺口，不是错误"


def test_load_prior_carries_holdout_ledger_across_an_empty_middle_run(
    tmp_path,
) -> None:
    """没有基准输入的中间轮也不能把已消耗的留出集次数清零。"""
    first_ws = Workspace.create(tmp_path, run_id="evaluated")
    first_store = ArtifactStore(first_ws)
    ledger = HoldoutLedger(
        run_count=1,
        evaluated_split_hashes=["abc"],
        evaluated_cves=["CVE-2024-0001"],
    )
    first_store.put_json(ledger, "l7_holdout_ledger")

    prior = load_prior(tmp_path, "evaluated")
    assert prior.holdout_ledger == ledger

    middle = _pipeline_for(_runs_dir(tmp_path, "empty-middle"), prior)
    state = middle.seed_payload()
    assert state.payload["prior_holdout_ledger"] == ledger

    result = middle._run_stage("L7", state)
    carried = middle.ctx.store.get_json(
        result.artifacts["holdout_ledger"], HoldoutLedger
    )
    assert carried == ledger
    assert load_prior(tmp_path, "empty-middle").holdout_ledger == ledger


def test_load_prior_refuses_to_guess_between_two_copies_of_a_kind(tmp_path) -> None:
    """同 kind 出现多份时抛错，不挑一份——挑一份等于随机选输入。"""
    ws = Workspace.create(tmp_path, run_id="dup")
    store = ArtifactStore(ws)
    store.put_json(CoverageGaps(items=[]), "l7_coverage_gaps")
    # 内容寻址会去重，所以第二份得直接落到目录里（模拟"上一轮自己写重了"）
    (ws.artifacts / "l7_coverage_gaps" / "deadbeef.json").write_text(
        "{}", encoding="utf-8"
    )

    with pytest.raises(ValueError, match="无法确定该用哪一份"):
        load_prior(tmp_path, "dup")


# ============================================================ P1 静默失效接线
#
# 这一段锁的是 develop_report 里 P1 的三条"层间契约没人测"：
#   · #6 —— 抑制表回边三头全断（生产者缺失、指针写侧缺失、两个消费者都没传表）
#   · #7 —— L4→L3 backfill 没有生产调用点
#   · #9 —— 报告只进内容寻址 store，从不落 reports/ 交付目录
# 外加 A4：单层崩溃此前会中断整批。


def _runs_dir(tmp_path, run_id: str) -> Workspace:
    cfg = Config()
    cfg.paths.data_root = str(tmp_path)
    return Workspace.create(tmp_path, run_id=run_id)


def _pipeline_for(ws, prior=None) -> Pipeline:
    cfg = Config()
    cfg.paths.data_root = str(ws.root)
    run = RunContext(repos=["communication_dsoftbus"], config_hash=cfg.stable_hash())
    return Pipeline(cfg, run, ws, prior)


def test_suppression_table_back_edge_round_trip(tmp_path, monkeypatch) -> None:
    """★ #6：抑制表必须能从 L7 发布、被下一轮读回、并送到 L2 与 L3 手上。

    三头断在哪：L7 从不建表（无生产者）、写侧从不发布 ``latest.ref``
    （读侧按它取，永远取不到）、L2/L3 的调用点都不传表。
    """
    from ohos_audit.core import RuleStats, SuppressionTable
    from ohos_audit.l3_triage.suppress import TABLE_KIND, load_table

    # ---- 第一轮：L7 产出并发布抑制表
    first = _pipeline_for(_runs_dir(tmp_path, "run-1"))
    state = PipelineState()
    state.payload["query_stats"] = {"ohos/low": RuleStats(tp=1, fp=9)}
    result = first._run_stage("L7", state)

    assert "suppression_table" in result.artifacts, "L7 没有产出抑制表"
    table = first.ctx.store.get_json(
        result.artifacts["suppression_table"], SuppressionTable
    )
    assert table.disable == ["ohos/low"]
    assert (
        first.ctx.store.get_published_json(TABLE_KIND, SuppressionTable) == table
    ), "写侧没发布跨轮副本"
    assert first.ctx.store.has(f"{TABLE_KIND}/latest.ref"), "写侧没发布 latest.ref"

    # ---- 回边载荷：这正是 CLI 的 --prior-run 做的事
    prior = load_prior(tmp_path, "run-1")
    assert prior.suppression_table is not None, "具名指针没能读回来"

    # ---- 第二轮：L2 与 L3 两条消费者都要拿到
    second = _pipeline_for(_runs_dir(tmp_path, "run-2"), prior)
    second.seed_payload()

    assert load_table(second.ctx).disable == ["ohos/low"], (
        "L3 的 load_table 取不到继承来的表 —— 编排层没有把它写进本轮 store"
    )

    seen: dict = {}

    def fake_l2(_ctx, inputs) -> StepResult:
        seen["inputs"] = inputs
        return _step("L2", "dataflow", {})

    monkeypatch.setattr("ohos_audit.graph.pipeline.l2.run", fake_l2)
    second._run_stage("L2", second.seed_payload())
    assert seen["inputs"].suppression_table is not None, "L2 没收到抑制表"
    assert seen["inputs"].suppression_table.disable == ["ohos/low"]


def test_l2_consumes_targeted_scan_plan(tmp_path, monkeypatch) -> None:
    """L5 的同仓多提交 ready 计划必须逐个变成真实 L2 分析单元。"""
    pipeline = _pipeline_for(_runs_dir(tmp_path, "targeted"))
    seen = []

    monkeypatch.setattr(
        "ohos_audit.graph.pipeline.l2.run",
        lambda *_args, **_kwargs: _step("L2", "dataflow", {}),
    )

    def analyze(_ctx, repo, inputs, _catalog, _log):
        seen.append((repo, inputs.commits[repo], inputs.source_roots[repo]))
        return [
            Finding(
                finding_id=f"targeted-{inputs.commits[repo][0]}",
                repo=repo,
                query_id="cpp/ohos/test",
                cwe="CWE-787",
                source=Loc(file="a.cpp", line=1),
                sink=Loc(file="a.cpp", line=2),
            )
        ], True

    monkeypatch.setattr("ohos_audit.graph.pipeline.l2.analyze_repo", analyze)
    plan = TargetedScanPlan(
        targets=[
            TargetedScanTarget(
                cve_id="CVE-2026-1",
                repo="repo",
                vulnerable_commit="a" * 40,
                fix_commit="b" * 40,
                snapshot_path=str(tmp_path / "fix-parent"),
                status="ready",
            ),
            TargetedScanTarget(
                cve_id="CVE-2026-2",
                repo="repo",
                vulnerable_commit="c" * 40,
                fix_commit="d" * 40,
                snapshot_path=str(tmp_path / "second-fix-parent"),
                status="ready",
            )
        ]
    )

    result = pipeline._run_stage(
        "L2", PipelineState(payload={"targeted_scan_plan": plan})
    )

    assert seen == [
        ("repo", "a" * 40, str(tmp_path / "fix-parent")),
        ("repo", "c" * 40, str(tmp_path / "second-fix-parent")),
    ]
    assert "targeted_scan_findings" in result.artifacts
    assert result.metrics.extra["targeted_scan_units"] == 2


def test_prior_run_loads_l5_targeted_scan_plan(tmp_path) -> None:
    ws = Workspace.create(tmp_path, run_id="prior-targeted")
    plan = TargetedScanPlan(
        targets=[
            TargetedScanTarget(
                cve_id="CVE-2026-1",
                repo="repo",
                vulnerable_commit="a" * 40,
                fix_commit="b" * 40,
                snapshot_path="/snap/fix-parent",
                status="ready",
            )
        ]
    )
    ArtifactStore(ws).put_json(plan, "targeted_scan_plan")

    prior = load_prior(tmp_path, "prior-targeted")

    assert prior.targeted_scan_plan == plan
    pipeline = _pipeline_for(_runs_dir(tmp_path, "next"), prior)
    assert pipeline.seed_payload().payload["targeted_scan_plan"] == plan


def test_l2_names_the_degradation_when_the_table_is_absent(tmp_path) -> None:
    """★ 没有实测表必须是**具名降级**，不是静默退回文献黑名单。

    "用文献黑名单"与"用本仓库实测表"是两句话；不记降级，报告里这两件事
    长得一模一样。repos 为空 ⇒ 不碰任何外部工具，只走到过滤那一步。
    """
    from ohos_audit.core import FALLBACK_SUPPRESSION_LITERATURE
    from ohos_audit.l2_dataflow import main as l2
    from ohos_audit.l2_dataflow.schema import AnalysisInputs

    p = _pipeline_for(_runs_dir(tmp_path, "no-table"))
    assert p._prior.suppression_table is None

    result = l2.run(p.ctx, AnalysisInputs(repos=[]))

    assert FALLBACK_SUPPRESSION_LITERATURE in {
        d.fallback for d in result.degradations
    }, "L2 用文献黑名单却没有记具名降级"


def test_demote_to_seed_band_is_filled_and_honoured() -> None:
    """★ ``demote_to_seed`` 此前从不被填，``apply_filter`` 的 seed_only 分支是死代码。"""
    from ohos_audit.core import RuleStats
    from ohos_audit.l2_dataflow.filter import apply_filter
    from ohos_audit.l2_dataflow.querypack import default_catalog
    from ohos_audit.l7_report.search import build_suppression_table

    table = build_suppression_table(
        {
            "q.disable": RuleStats(tp=1, fp=9),
            "q.demote": RuleStats(tp=4, fp=6),
            "q.keep": RuleStats(tp=9, fp=1),
        },
        threshold=0.8,
        generated_at="2026-10-05T00:00:00Z",
        demote_threshold=0.2,
    )
    assert table.disable == ["q.disable"]
    assert table.demote_to_seed == ["q.demote"]
    assert "q.keep" in table.keep

    queries = [
        q.model_copy(update={"query_id": "q.keep"}) for q in default_catalog()[:1]
    ] + [q.model_copy(update={"query_id": "q.demote"}) for q in default_catalog()[:1]]
    out = {q.query_id: q.role for q in apply_filter(queries, table)}
    assert out["q.demote"] == "seed_only", "降级档没有被 apply_filter 采用"
    assert out["q.keep"] == "finding"


def test_backfill_promotes_executed_findings_into_l7(tmp_path) -> None:
    """★ #7：L4 跑通的 PoC 必须把 L3 的判定翻回 KEEP，并送到 L7。

    回填落在编排层（``_collect_l4``）——架构守卫禁止 l4_poc import l3_triage。
    """
    from ohos_audit.core import (
        Channel,
        Decision,
        PoCResult,
        PoCStatus,
        TriageVerdict,
    )
    from ohos_audit.l4_poc.schema import PoCResults

    p = _pipeline_for(_runs_dir(tmp_path, "backfill"))
    verdicts = [
        TriageVerdict(
            finding_id="f1", decision=Decision.DROP, confidence=0.9, reasoning="剪掉"
        ),
        TriageVerdict(
            finding_id="f2", decision=Decision.KEEP, confidence=0.8, reasoning="保留"
        ),
    ]
    pocs = [
        PoCResult(finding_id="f1", channel=Channel.A_FUZZING, status=PoCStatus.VERIFIED),
        PoCResult(
            finding_id="f2", channel=Channel.A_FUZZING, status=PoCStatus.UNVERIFIED
        ),
    ]
    poc_ref = p.ctx.store.put_json(PoCResults(items=pocs), "l4_poc_results")
    state = PipelineState()
    state.payload["verdicts"] = verdicts

    p._collect("L4", _step("L4", "poc", {"poc_results": poc_ref}), state)

    by_id = {v.finding_id: v for v in state.payload["verdicts"]}
    assert by_id["f1"].confirmed_by_execution is True
    assert by_id["f1"].decision is Decision.KEEP, "跑通就该翻回 KEEP"
    assert by_id["f2"].confirmed_by_execution is False, "没跑通不得篡改判定"
    assert "verdicts_backfilled" in state.artifacts, "回填后的集合要留给 L7"


def test_reports_are_delivered_under_fixed_names(tmp_path) -> None:
    """★ #9：交付件必须有稳定文件名，不能只躺在内容寻址的 store 里。"""
    from ohos_audit.core import ArtifactStore

    ws = _runs_dir(tmp_path, "deliver")
    store = ArtifactStore(ws)
    md_ref = store.put_bytes(b"# \xe6\x8a\xa5\xe5\x91\x8a\n", "l7_report", suffix=".md")
    sarif_ref = store.put_bytes(b"{}", "l7_report", suffix=".sarif")
    store.export(md_ref, ws.reports / "audit-report.md")
    store.export(sarif_ref, ws.reports / "results.sarif")

    assert (ws.reports / "audit-report.md").read_text(encoding="utf-8") == "# 报告\n"
    assert (ws.reports / "results.sarif").is_file()

    # 导出路径必须留在本轮 run_dir 内：越界写会把一次笔误变成"覆盖了别的运行目录"。
    with pytest.raises(Exception, match="越界"):
        store.export(md_ref, tmp_path / "escape.md")


def test_a_crashing_layer_degrades_instead_of_aborting_the_batch(tmp_path) -> None:
    """★ A4：单层崩溃 → 具名降级，其余层继续跑完。"""
    from ohos_audit.core import FALLBACK_PIPELINE_STAGE_CRASHED

    p = _pipeline_for(_runs_dir(tmp_path, "crash"))
    original = p._run_stage

    def flaky(stage, state):
        if stage == "L2":
            raise RuntimeError("建库炸了")
        return original(stage, state)

    p._run_stage = flaky  # type: ignore[method-assign]
    result = p.run()

    assert len(result.steps) == len(STAGES), "崩溃层不该让后面的层消失"
    l2_step = next(s for s in result.steps if s.layer == "L2")
    assert [d.fallback for d in l2_step.degradations] == [
        FALLBACK_PIPELINE_STAGE_CRASHED
    ]
    assert result.manifest.status == "finished"
    # 崩溃记在 L2 自己的 StepResult 上，且被 L7 看见
    l7_payload_degradations = result.steps[-1]
    assert l7_payload_degradations.layer == "L7"


def test_gc_keeps_published_pointers_and_their_targets(tmp_path) -> None:
    """★ 发布指针是回边的依据，gc 不能把它当孤儿删掉。"""
    from ohos_audit.core import RuleStats, SuppressionTable
    from ohos_audit.l3_triage.suppress import TABLE_KIND, load_table

    p = _pipeline_for(_runs_dir(tmp_path, "gc"))
    table = SuppressionTable(disable=["q.low"], generated_at="t")
    ref = p.ctx.store.put_json(table, TABLE_KIND)
    index_ref = p.ctx.store.publish_latest(ref, TABLE_KIND)

    p.ctx.store.gc()

    assert p.ctx.store.has(index_ref), "指针本身被 gc 删了"
    assert p.ctx.store.has(ref), "指针指向的产物被 gc 删了"
    assert load_table(p.ctx).disable == ["q.low"]
    assert isinstance(RuleStats(tp=1), RuleStats)


# ---------------------------------------------------------------- 模型缺席具名化（M1）


def test_build_llm_or_reason_names_the_failure(monkeypatch) -> None:
    """★ 三处注入点的共同持有者：构造失败要带回**具名原因**，不是裸 None。"""
    import ohos_audit.core as core
    from ohos_audit.graph.pipeline import _build_llm_or_reason

    def boom(_cfg, _tier, **_kw):
        raise core.LLMError("anthropic 未配置凭据：ANTHROPIC_API_KEY 均为空")

    monkeypatch.setattr(core, "build_llm", boom)
    client, reason = _build_llm_or_reason(Config(), "fast")
    assert client is None
    assert reason.startswith("no_credentials:"), reason


def test_build_llm_or_reason_has_no_reason_on_success(monkeypatch) -> None:
    import ohos_audit.core as core
    from ohos_audit.graph.pipeline import _build_llm_or_reason

    sentinel = object()
    monkeypatch.setattr(core, "build_llm", lambda _cfg, _tier, **_kw: sentinel)
    client, reason = _build_llm_or_reason(Config(), "fast")
    assert client is sentinel
    assert reason == ""


def test_run_l3_carries_the_llm_reason_into_the_layer(tmp_path, monkeypatch) -> None:
    """★ 现场构造失败时，原因要一路传进 L3（产物 + 降级账本）。"""
    from ohos_audit.core import LLMBinding

    captured: dict = {}

    def fake_run(_ctx, findings, *, bundles=None, llm=None, **_kw):
        del bundles
        captured["findings"] = findings
        captured["binding"] = llm
        return _step("L3", "triage", {})

    p = _pipeline(tmp_path)
    monkeypatch.setattr(
        "ohos_audit.graph.pipeline.l3.build_llm_with_reason",
        lambda _ctx: LLMBinding(reason="no_credentials: 未配置凭据"),
    )
    monkeypatch.setattr("ohos_audit.graph.pipeline.l3.run", fake_run)

    finding = Finding(
        finding_id="f1",
        repo="communication_dsoftbus",
        query_id="q",
        cwe="CWE-862",
        source=Loc(file="a.cpp", line=1),
        sink=Loc(file="a.cpp", line=2),
    )
    p._run_l3({"findings": [finding]})

    binding = captured["binding"]
    assert binding.client is None
    assert binding.reason == "no_credentials: 未配置凭据"


def test_run_l3_skips_client_when_there_are_no_findings(tmp_path, monkeypatch) -> None:
    """没有 finding 时不构造客户端 —— 省一次初始化，也让空跑不连模型。"""
    from ohos_audit.core import LLMBinding

    called = {"n": 0}

    def spy(_ctx):
        called["n"] += 1
        return LLMBinding(reason="不该被调用")

    monkeypatch.setattr("ohos_audit.graph.pipeline.l3.build_llm_with_reason", spy)
    p = _pipeline(tmp_path)
    p._run_l3({"findings": []})
    assert called["n"] == 0


# ---------------------------------------------------------------- 接上 L3 的源码上下文


def _write_repo(tmp_path) -> None:
    """造一棵最小源码树，函数体是真的（``extract_function_body`` 能提出来）。"""
    repo = tmp_path / "repos" / "communication_dsoftbus"
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "a.cpp").write_text(
        "int helper(int x) {\n"
        "  return x;\n"
        "}\n"
        "void Decode(const char *src, int len) {\n"
        "  memcpy(dst, src, len);\n"
        "}\n",
        encoding="utf-8",
    )


def _capturing_l3(captured: dict):
    def fake_run(_ctx, findings, *, bundles=None, llm=None, **_kw):
        captured["bundles"] = bundles
        captured["findings"] = findings
        captured["llm"] = llm
        return _step("L3", "triage", {})

    return fake_run


def _finding(finding_id: str = "f1", **kw) -> Finding:
    return Finding(
        finding_id=finding_id,
        repo="communication_dsoftbus",
        query_id="q",
        cwe="CWE-787",
        source=Loc(file="a.cpp", line=1, func="helper"),
        sink=Loc(file="a.cpp", line=4, func="Decode"),
        **kw,
    )


def test_run_l3_builds_real_source_context_for_each_finding(
    tmp_path, monkeypatch
) -> None:
    """★ L3 的 system prompt 第一句是"推理必须落到具体代码行"，所以编排层必须
    **真的把函数体交进 bundles**。

    此前这里从不传 ``bundles=``，L3 静默兜底成空包，prompt 的 [相关源码] 段
    渲染成 ``(无)``——实测 2026-10-12 三份 run 是 61/61、60/60、64/64。这条
    测试锁的是"那一处断裂不再回来"。
    """
    _write_repo(tmp_path)
    captured: dict = {}
    monkeypatch.setattr(
        "ohos_audit.graph.pipeline.l3.run", _capturing_l3(captured)
    )
    monkeypatch.setattr(
        "ohos_audit.graph.pipeline.l3.build_llm_with_reason",
        lambda _ctx: None,
    )
    p = _pipeline(tmp_path)
    p._run_l3({"findings": [_finding()]})

    bundles = captured["bundles"]
    assert bundles is not None, "L3 收到的 bundles 是 None —— 断裂回来了"
    bundle = bundles["f1"]
    assert bundle.path_funcs, "上下文包是空的：[相关源码] 会渲染成 (无)"
    joined = "\n".join(bundle.path_funcs)
    assert "Decode" in joined and "memcpy" in joined


def test_run_l3_skips_context_for_diff_anchors(tmp_path, monkeypatch) -> None:
    """差分锚点由 ``_anchor_verdict`` 强制 keep、压根不进模型，不必为它读源码。"""
    _write_repo(tmp_path)
    captured: dict = {}
    monkeypatch.setattr("ohos_audit.graph.pipeline.l3.run", _capturing_l3(captured))
    p = _pipeline(tmp_path)
    p._run_l3({"findings": [_finding(tier="diff")]})
    assert captured["bundles"] == {}


def test_run_l3_isolates_a_context_build_failure(tmp_path, monkeypatch) -> None:
    """★ 一条 finding 建包失败不许打死整层，也不许静默 —— 要留痕。

    既有的教训是 L3 没有逐条隔离（一条 LLM 调用出事整层归零）。
    ``build_context`` 要读盘、剥注释、扫函数体，单条抛异常是常态。

    ★ 留痕的**位置**是这条测试的重点：此时在 ``l3.run`` 的 ``step_scope``
    之外，``ctx.degradations`` 是运行级的默认收集器、没有任何读者。往那儿
    记等于静默丢弃 —— 必须进 ``_wiring``（``PipelineResult.degradations``
    只取 wiring + 各层 StepResult）。
    """
    from ohos_audit.core import FALLBACK_CONTEXT_MISSING

    _write_repo(tmp_path)
    real = build_context

    def flaky(_ctx, finding, **kw):
        if finding.finding_id == "boom":
            raise OSError("路径过长无法读取")
        return real(_ctx, finding, **kw)

    monkeypatch.setattr("ohos_audit.graph.pipeline.build_context", flaky)
    captured: dict = {}
    monkeypatch.setattr("ohos_audit.graph.pipeline.l3.run", _capturing_l3(captured))

    p = _pipeline(tmp_path)
    p._run_l3({"findings": [_finding("boom"), _finding("ok")]})

    assert "ok" in captured["bundles"], "一条失败把另一条的上下文也带走了"
    assert "boom" not in captured["bundles"]
    named = [
        d for d in p._wiring if d.fallback == FALLBACK_CONTEXT_MISSING
    ]
    assert any("boom" in d.error and "OSError" in d.error for d in named), (
        "建包失败被静默吞掉 —— 产物里看不出这条 finding 没有上下文"
    )
    # 记进 ``ctx.degradations``（运行级默认收集器）是**没有读者**的写，
    # 是这条测试专门防的退化。
    assert not [
        d for d in p.ctx.degradations.items if d.fallback == FALLBACK_CONTEXT_MISSING
    ], "降级记进了没有读者的运行级收集器"


# ============================================ 差分锚点：L2 → L4/L6 的那条边


def _anchor(tmp_path, repo: str = "third_party_mksh") -> object:
    from ohos_audit.l2_dataflow.schema import DiffAnchor

    vuln = tmp_path / "vuln"
    fixed = tmp_path / "fixed"
    vuln.mkdir(exist_ok=True)
    fixed.mkdir(exist_ok=True)
    return DiffAnchor(
        repo=repo,
        cve="CVE-2025-25218",
        cwe="CWE-476",
        vuln_root=str(vuln),
        fixed_root=str(fixed),
    )


def test_diff_anchors_accepts_models_and_dicts() -> None:
    """载荷里两种形态都认：**只认一种不会报错，是整批锚点被静默丢掉**。

    ``initial_payload`` 从 CLI 来的是模型，从 langgraph checkpoint 反序列化
    回来的是字典。丢掉它们的症状是"这一轮没有锚点"，而报告里既没有 finding
    也没有降级 —— 与"这个仓干净"完全同形。
    """
    from ohos_audit.graph.pipeline import _diff_anchors

    raw = {
        "repo": "r", "cve": "CVE-1", "cwe": "CWE-476",
        "vuln_root": "/v", "fixed_root": "/f",
    }
    assert _diff_anchors({}) == []
    assert [item.repo for item in _diff_anchors({"diff_anchors": [raw]})] == ["r"]
    model = _diff_anchors({"diff_anchors": [raw]})[0]
    assert [item.repo for item in _diff_anchors({"diff_anchors": [model]})] == ["r"]


def test_l4_repo_roots_prefers_the_anchor_snapshot(tmp_path) -> None:
    """锚点在场时，L4 眼里那个仓的源码**就是 fix^ 快照**，不是工作区里的仓。

    第一性：锚点的行号是 fix^ 树里的行号。让 L4 去工作区那棵（可能是别的
    版本、甚至没有被 clone 过）的树上按那个行号编译 harness，编出来的东西
    要么编不过、要么崩在别的函数上，而后者看起来是成功。
    """
    from ohos_audit.graph.pipeline import _l4_repo_roots

    p = _pipeline(tmp_path)
    anchor = _anchor(tmp_path)
    workspace_root = str(p.ws.repos / "third_party_mksh")

    assert _l4_repo_roots(p.ws, p.run_ctx, {}) == {
        "communication_dsoftbus": str(p.ws.repos / "communication_dsoftbus")
    }
    roots = _l4_repo_roots(p.ws, p.run_ctx, {"diff_anchors": [anchor]})
    assert roots["third_party_mksh"] == anchor.vuln_root != workspace_root


def test_l4_repo_roots_ignores_a_snapshot_that_is_not_there(tmp_path) -> None:
    """快照根本身不存在时不改指向 —— 宁可退回工作区，也不要一个空路径。

    ``repo_roots`` 的值会一路变成 ``-I`` 与 ``git -C`` 的实参。空串或不存在
    的路径在那里不是"没找到"，是**当前目录**。
    """
    from ohos_audit.graph.pipeline import _l4_repo_roots

    from ohos_audit.l2_dataflow.schema import DiffAnchor

    p = _pipeline(tmp_path)
    anchor = DiffAnchor(
        repo="third_party_mksh",
        cve="CVE-2025-25218",
        cwe="CWE-476",
        vuln_root=str(tmp_path / "gone"),
        fixed_root=str(tmp_path / "also-gone"),
    )

    roots = _l4_repo_roots(p.ws, p.run_ctx, {"diff_anchors": [anchor]})

    assert "third_party_mksh" not in roots


def test_collect_l2_publishes_anchor_roots_into_the_payload(tmp_path) -> None:
    """L2 产出的对应关系必须回到 payload，L4/L6 才读得到。"""
    from ohos_audit.l2_dataflow.schema import DiffAnchorRoot, DiffAnchorRoots

    p = _pipeline(tmp_path)
    ref = p.ctx.store.put_json(
        DiffAnchorRoots(
            items=[
                DiffAnchorRoot(
                    finding_id="F-9", repo="r",
                    vuln_root="/v", fixed_root="/f",
                )
            ]
        ),
        "l2_diff_anchor_roots",
    )
    state = PipelineState()

    p._collect("L2", _step("L2", "dataflow", {"diff_anchor_roots": ref}), state)

    roots = state.payload["diff_anchor_roots"]
    assert isinstance(roots, DiffAnchorRoots)
    assert (roots.items[0].finding_id, roots.items[0].fixed_root) == ("F-9", "/f")


def test_collect_l2_leaves_anchor_roots_absent_without_the_artifact(tmp_path) -> None:
    """没有那份产物就不放这个 key —— 下游据此走"没有锚点"那一支。"""
    p = _pipeline(tmp_path)
    state = PipelineState()

    p._collect("L2", _step("L2", "dataflow", {}), state)

    assert "diff_anchor_roots" not in state.payload


def test_build_verifier_takes_snapshots_from_the_anchor_roots(tmp_path) -> None:
    """★ 锚点的两棵树走 ``setdefault`` 进 ``source_roots``，不覆盖历史证据。

    第一性：``source_roots`` 是 L4 编 harness 差分的输入。锚点那一路显式给了
    两棵树，而 ``commit_reports`` 那一路要求"恰好一个被判定为安全修复的候选"
    —— 锚点压根没有候选可判。两条来源**可以同时存在**且都合法，所以这里必须
    是"补空缺"而不是"谁后写谁赢"：覆盖会把一条已经有 commit 证据的 finding
    换成锚点的树，而两者指向的未必是同一个版本。
    """
    from ohos_audit.l2_dataflow.schema import DiffAnchorRoot, DiffAnchorRoots

    p = _pipeline(tmp_path)
    payload = {
        # 历史证据（commit_reports + snapshots）与锚点**同时在场**，才能测出
        # "补空缺"与"谁后写谁赢"的差别。
        **_seeded_external_artifacts(),
        "diff_anchor_roots": DiffAnchorRoots(
            items=[
                DiffAnchorRoot(
                    finding_id="anchored", repo="r",
                    vuln_root="/anchor/vuln", fixed_root="/anchor/fixed",
                ),
                DiffAnchorRoot(
                    finding_id="F-1", repo="r",
                    vuln_root="/anchor/loser", fixed_root="/anchor/loser-fixed",
                ),
            ]
        ),
    }

    verifier = p._verifier_for(payload)

    assert verifier.source_roots["anchored"] == ("/anchor/vuln", "/anchor/fixed")
    # F-1 已有 commit_reports 给出的那一份，锚点不得改写它。
    assert verifier.source_roots["F-1"] == ("/snap/vulnerable", "/snap/fixed")


def test_rebuild_poc_artifact_uses_a_fresh_workdir_each_time(tmp_path, monkeypatch) -> None:
    """每次重建换一个输出目录 —— 复用目录会让上一轮的 ``.o`` 冒充这一轮产物。

    ``compile_harness`` 以"退出码 0 且产物存在"判成功，而对象文件是按
    ``<名>.uN.o`` 落在输出目录里的：同一个目录跑第二遍时，第一遍留下的
    ``.o`` 会让"这次其实编译失败了"看起来像成功。
    """
    from ohos_audit.l4_poc import main as l4main

    p = _pipeline(tmp_path)
    seen: list[str] = []

    def fake_rebuild(ctx, finding, deps, poc, *, source_root, workdir, **_kw):
        seen.append(str(workdir))
        return True, str(workdir / "harness"), ""

    monkeypatch.setattr(l4main, "rebuild_poc_artifact", fake_rebuild)
    finding = Finding(
        finding_id="F-9", repo="r", query_id="q", cwe="CWE-476",
        source=Loc(file="a.c", line=1), sink=Loc(file="a.c", line=2),
    )

    for _ in range(2):
        assert p._rebuild_poc_artifact(object(), finding, str(tmp_path))[0]

    assert len(set(seen)) == 2, f"两次重建共用了目录：{seen}"
    assert all(workdir.startswith(str(p.ws.run_dir)) for workdir in seen)


def test_l2_unlimited_results_are_persisted_before_l3_budget(tmp_path) -> None:
    from ohos_audit.core import Severity
    from ohos_audit.l2_dataflow.schema import Findings

    cfg = Config()
    cfg.l2.max_findings = None
    cfg.l3.max_triage_findings = 2
    ws = Workspace.create(tmp_path, "unlimited-l2")
    pipe = Pipeline(cfg, RunContext(repos=[]), ws)
    candidates = [
        Finding(finding_id=str(i), repo="r", query_id="q", cwe="CWE-476",
                source=Loc(file="a.cpp", line=i + 1), sink=Loc(file="a.cpp", line=i + 1),
                severity=Severity.MEDIUM, tier="diff" if i == 3 else "breadth")
        for i in range(4)
    ]
    ref = pipe.ctx.store.put_json(Findings(items=candidates), "l2_findings")
    result = StepResult(layer="L2", stage="dataflow", artifacts={"findings_raw": ref},
                        metrics=StepMetrics(wall_time_s=0, peak_rss_mb=0,
                                            extra={"findings_total": 4, "findings": 4}))
    state = PipelineState()
    pipe._collect("L2", result, state)
    assert len(state.payload["findings"]) == 2
    assert any(f.tier == "diff" for f in state.payload["findings"])
    assert len(pipe.ctx.store.get_json(ref, Findings).items) == 4
    assert "triage_selection" in result.artifacts
    assert result.metrics.extra["triage_selected"] == 2
