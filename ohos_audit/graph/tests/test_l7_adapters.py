from __future__ import annotations

from pathlib import Path

from ohos_audit.core import Config, Finding, Loc, RunContext, StepContext, Workspace
from ohos_audit.graph.l7_adapters import L7BenchmarkAdapters
from ohos_audit.graph.pipeline import Pipeline
from ohos_audit.l2_dataflow.schema import QuerySpec
from ohos_audit.l3_triage.schema import JudgeOutput
from ohos_audit.l7_report.schema import BenchmarkSample


def _query(query_id: str = "q.one") -> QuerySpec:
    return QuerySpec(query_id=query_id, path="one.ql", cwe="CWE-787")


def _ctx(tmp_path) -> StepContext:
    cfg = Config()
    return StepContext.create(
        cfg,
        RunContext(repos=["repo"], config_hash=cfg.stable_hash()),
        Workspace.create(tmp_path / "workspace", run_id="test"),
    )


def _finding(query_id: str = "q.one") -> Finding:
    return Finding(
        finding_id=f"finding-{query_id}",
        repo="repo",
        query_id=query_id,
        cwe="CWE-787",
        source=Loc(
            file="a.cpp", line=10, func="source", code="int n = parcel.ReadInt32();"
        ),
        sink=Loc(
            file="a.cpp", line=20, func="sink", code="memcpy(dst, src, n);"
        ),
    )


def test_query_runner_builds_once_per_sample_and_language(tmp_path, monkeypatch) -> None:
    snapshot = tmp_path / "snapshot"
    snapshot.mkdir()
    (snapshot / "a.cpp").write_text(
        "void source() { int n = 1; }\n"
        "void sink() { char dst[4]; char src[4]; memcpy(dst, src, 1); }\n",
        encoding="utf-8",
    )
    calls = 0

    def analyze(_ctx, _repo, _inputs, _catalog, _log):
        nonlocal calls
        calls += 1
        return [_finding("q.one")], True

    monkeypatch.setattr("ohos_audit.graph.l7_adapters.l2.analyze_repo", analyze)
    queries = [
        QuerySpec(query_id="q.one", path="one.ql", cwe="CWE-787"),
        QuerySpec(query_id="q.two", path="two.ql", cwe="CWE-787"),
    ]
    sample = BenchmarkSample(
        cve_id="CVE-1",
        repo="repo",
        commit="a" * 40,
        snapshot_path=str(snapshot),
    )

    parent = _ctx(tmp_path)
    with L7BenchmarkAdapters(parent, queries, llm=None) as adapters:
        assert adapters.run_query(parent, sample, "q.one") is True
        assert adapters.run_query(parent, sample, "q.two") is False

    assert calls == 1


def test_standard_pipeline_injects_both_l7_adapters(tmp_path, monkeypatch) -> None:
    parent = _ctx(tmp_path)
    pipeline = Pipeline(parent.cfg, parent.run, parent.workspace)
    seen = {}
    sentinel = object()

    def fake_run(_ctx, **payload):
        seen.update(payload)
        return sentinel

    monkeypatch.setattr("ohos_audit.graph.pipeline.l7.run", fake_run)
    result = pipeline._run_l7({"queries": []})

    assert result is sentinel
    assert callable(seen["suppression_eval_runner"])
    assert callable(seen["evaluate_calibration"])


def test_calibration_reuses_raw_llm_output_across_threshold_grid(
    tmp_path, monkeypatch
) -> None:
    snapshot = tmp_path / "snapshot"
    snapshot.mkdir()
    (snapshot / "a.cpp").write_text(
        "void source() { int n = 1; }\n"
        "void sink() { char dst[4]; char src[4]; memcpy(dst, src, 1); }\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(
        "ohos_audit.graph.l7_adapters.l2.analyze_repo",
        lambda *_args, **_kwargs: ([_finding()], True),
    )

    class FakeLLM:
        model_id = "fake"

        def __init__(self) -> None:
            self.calls = 0
            self.prompts = []

        def complete_structured(self, prompt, *_args, **_kwargs):
            self.calls += 1
            self.prompts.append(prompt)
            return JudgeOutput(confidence=0.8, reasoning="由 a.cpp:20 可确认命中")

    llm = FakeLLM()
    query = QuerySpec(query_id="q.one", path="one.ql", cwe="CWE-787")
    sample = BenchmarkSample(
        cve_id="CVE-1",
        repo="repo",
        commit="a" * 40,
        snapshot_path=str(snapshot),
        is_positive=True,
    )
    parent = _ctx(tmp_path)
    high = parent.cfg.model_copy(
        update={"l3": parent.cfg.l3.model_copy(update={"keep_threshold": 0.9})}
    )

    with L7BenchmarkAdapters(parent, [query], llm=llm) as adapters:
        default_report = adapters.evaluate_calibration(parent.cfg, [sample])
        high_report = adapters.evaluate_calibration(high, [sample])

    assert default_report.true_positives == 1
    assert high_report.false_negatives == 1
    assert llm.calls == 1
    assert "void source()" in llm.prompts[0]
    assert "void sink()" in llm.prompts[0]


def test_successful_scan_still_surfaces_the_inner_degradations(
    tmp_path, monkeypatch
) -> None:
    """★ **成功的**扫描也要把层内降级并进父账本。

    第一性：``analyze_repo`` 在一次**成功**的广度档扫描里同样会记
    ``build_mode_none``（impact 原文：「该仓使用免构建提取，宏重度代码精度
    下降，可能漏报；其 finding 不具备 PoC 条件」）。此前那份 log 是 ``_scan``
    的局部变量，成功时随函数返回被回收 —— 于是 L7 的降级账本对「整个基准集
    都跑在免构建提取上」这件事**完全沉默**：报告里数得到 N 条
    ``benchmark_snapshot_unavailable``，却数不到同数量的 ``build_mode_none``。

    这条测试钉三件事：① 成功路径也并；② 缓存命中时**不重复并**；
    ③ 每条降级都带 ``repo``，能定位到具体是哪个仓（这正是"按仓各记一条"
    而不是"汇总成带计数的一条"的理由）。
    """
    snapshot = tmp_path / "snapshot"
    snapshot.mkdir()
    (snapshot / "a.cpp").write_text("void sink() {}\n", encoding="utf-8")

    def analyze(_ctx, repo, _inputs, _catalog, log):
        log.record(
            error="精度档需要 build_command",
            fallback="build_mode_none",
            impact="该仓使用免构建提取，其 finding 不具备 PoC 条件",
            repo=repo,
            stage="codeql_database_create",
        )
        return [_finding("q.one")], True

    monkeypatch.setattr("ohos_audit.graph.l7_adapters.l2.analyze_repo", analyze)
    queries = [QuerySpec(query_id="q.one", path="one.ql", cwe="CWE-787")]
    sample = BenchmarkSample(
        cve_id="CVE-1", repo="repo", commit="a" * 40, snapshot_path=str(snapshot)
    )

    parent = _ctx(tmp_path)
    assert parent.degradations.items == []

    def _merged(items):
        # 只挑从层内并进来的那条。``llm=None`` 时 ``__enter__`` 还会先记一条
        # ``calibration_no_llm_at_start``，那是另一件事（见它自己的测试）——
        # 这条测试问的是"扫描成功时那份 log 有没有被并出来"。
        return [i.fallback for i in items if i.fallback == "build_mode_none"]

    with L7BenchmarkAdapters(parent, queries, llm=None) as adapters:
        adapters.run_query(parent, sample, "q.one")
        after_first = _merged(parent.degradations.items)
        adapters.run_query(parent, sample, "q.one")  # 缓存命中，不重新扫描
        after_second = _merged(parent.degradations.items)

    assert after_first == ["build_mode_none"], "成功路径没有把层内降级并出来"
    assert after_second == after_first, "缓存命中时重复合并了降级"
    merged = [
        item for item in parent.degradations.items if item.fallback == "build_mode_none"
    ]
    assert [item.repo for item in merged] == ["repo"], (
        "降级必须带 repo，否则账本读者定位不到是哪些仓跑在降级档上"
    )


def _ctx_with_data_root(tmp_path) -> StepContext:
    """``Config()`` 的 ``data_root`` 默认是 ``./data``（相对路径）——
    测试必须指到 tmp，否则基准缓存会落在仓库里。"""
    cfg = Config()
    cfg = cfg.model_copy(
        update={"paths": cfg.paths.model_copy(update={"data_root": str(tmp_path / "data")})}
    )
    return StepContext.create(
        cfg,
        RunContext(repos=["repo"], config_hash=cfg.stable_hash()),
        Workspace.create(tmp_path / "workspace", run_id="test"),
    )


def test_benchmark_database_cache_survives_the_context(tmp_path) -> None:
    """★ 基准库落在**持久缓存**，不是临时目录。

    第一性：这些 CodeQL 库内容寻址、完全可复现（键 = repo+commit+language，
    快照是不可变的历史检出），而一次全量建库是**小时级**的。放进
    ``TemporaryDirectory`` 意味着进程一退就全作废 —— 实测踩过：一次 5 小时的
    全量建库因为没配 LLM 凭据在最后一步失败，库同时被清掉。
    """
    parent = _ctx_with_data_root(tmp_path)
    with L7BenchmarkAdapters(parent, [_query()], llm=None) as adapters:
        root = adapters._ctx.workspace.root  # noqa: SLF001 - 就是被测的那处
        assert root.is_dir()
    assert root.is_dir(), "适配器退出后基准缓存被清掉了 —— 又回到了临时目录"
    assert root == Path(parent.cfg.paths.data_root) / "l7_benchmark_cache"


def test_missing_llm_is_reported_at_start_not_after_the_scans(tmp_path) -> None:
    """★ 没有 LLM 这件事在第 1 秒就说清，而不是跑完小时级建库之后。

    阈值搜索需要一个可用的 LLM（``evaluate_calibration`` 用它做 L3 判定），
    而基准评测**先**做一遍小时级的 CodeQL 建库才轮到它。实测踩过：没配凭据时
    跑了 5 小时，最后一步才报 ``calibration_evaluation_failed``。
    这条降级与那条分开 —— "压根没法试"和"试了但失败"的代价不一样。
    """
    parent = _ctx_with_data_root(tmp_path)
    with L7BenchmarkAdapters(parent, [_query()], llm=None):
        pass
    assert [item.fallback for item in parent.degradations.items] == [
        "calibration_no_llm_at_start"
    ]


def test_scan_asks_l2_to_reuse_the_persistent_databases(tmp_path, monkeypatch) -> None:
    """★ ``_scan`` 必须把 ``reuse_databases`` 打开，否则持久缓存白放。"""
    snapshot = tmp_path / "snapshot"
    snapshot.mkdir()
    (snapshot / "a.cpp").write_text("void sink() {}\n", encoding="utf-8")
    seen: list[object] = []

    def analyze(_ctx, _repo, inputs, _catalog, _log):
        seen.append(inputs.reuse_databases)
        return [], True

    monkeypatch.setattr("ohos_audit.graph.l7_adapters.l2.analyze_repo", analyze)
    sample = BenchmarkSample(
        cve_id="CVE-1", repo="repo", commit="a" * 40, snapshot_path=str(snapshot)
    )
    parent = _ctx_with_data_root(tmp_path)
    with L7BenchmarkAdapters(parent, [_query()], llm=None) as adapters:
        adapters.run_query(parent, sample, "q.one")
    assert seen == [True]
