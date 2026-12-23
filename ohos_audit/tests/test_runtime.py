"""降级收集、埋点外壳、性能计量的测试。

这三样是"八层共用外壳"的全部内容，因此它们的正确性直接决定
交付件 5 能不能自动产出、报告里的降级数据可不可信。
"""

from __future__ import annotations

import threading
import time

import pytest

from ohos_audit.core import (
    COST,
    Config,
    CostTracker,
    Degradation,
    DegradationLog,
    MetricsRecorder,
    PeakRSSSampler,
    RunContext,
    StepContext,
    StepMetrics,
    StepResult,
    Timer,
    Workspace,
    empty_result,
    instrument,
    tally_degradations,
)

# ============================================================ 降级


def test_record_appends() -> None:
    log = DegradationLog(layer="L1", stage="compdb")
    log.record(error="exit 1", fallback="build_mode_none", impact="精度下降",
               repo="communication_ipc")
    assert len(log) == 1
    item = log.items[0]
    assert item.layer == "L1"
    assert item.repo == "communication_ipc"


def test_on_error_records_and_swallows() -> None:
    """捕获异常 → 记一条降级 → 继续执行。

    第一性：这个上下文管理器的价值在于强制写出 impact。
    裸 except Exception 的问题是它吞掉了"后果"这个信息，
    而后果恰恰是报告里最需要的。
    """
    log = DegradationLog(layer="L1", stage="build")

    with log.on_error(fallback="lexical", impact="不产出 finding", repo="r1") as h:
        raise RuntimeError("boom")

    assert h.degraded is True
    assert len(log) == 1
    assert "RuntimeError" in log.items[0].error
    assert log.items[0].impact == "不产出 finding"


def test_on_error_can_reraise() -> None:
    log = DegradationLog(layer="L1", stage="build")
    with pytest.raises(RuntimeError):  # noqa: PT012
        with log.on_error(fallback="lexical", impact="x", reraise=True):
            raise RuntimeError("boom")
    # 即使抛出去了，降级记录仍然保留
    assert len(log) == 1


def test_on_error_does_not_record_on_success() -> None:
    log = DegradationLog(layer="L1", stage="build")
    with log.on_error(fallback="lexical", impact="x") as h:
        pass
    assert h.degraded is False
    assert len(log) == 0


def test_items_returns_snapshot() -> None:
    """返回副本而不是内部列表。

    第一性：调用方拿到引用后可能在另一次 fan-out 里被追加内容，
    产生"报告里的降级数还在涨"的灵异现象。
    """
    log = DegradationLog(layer="L1", stage="build")
    log.record(error="a", fallback="f", impact="i")
    snapshot = log.items
    log.record(error="b", fallback="f", impact="i")
    assert len(snapshot) == 1
    assert len(log) == 2


def test_thread_safety() -> None:
    """fan-out 时多个仓库并行跑，各自都可能降级。"""
    log = DegradationLog(layer="L1", stage="build")

    def worker(n: int) -> None:
        for i in range(n):
            log.record(error=str(i), fallback="f", impact="i")

    threads = [threading.Thread(target=worker, args=(50,)) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(log) == 400


def test_summary_groups_by_fallback() -> None:
    log = DegradationLog(layer="L1", stage="build")
    log.record(error="e", fallback="lexical", impact="i", repo="a")
    log.record(error="e", fallback="lexical", impact="i", repo="b")
    log.record(error="e", fallback="build_mode_none", impact="i", repo="a")
    s = log.summary()
    assert s["total"] == 3
    assert s["by_fallback"] == {"lexical": 2, "build_mode_none": 1}
    assert s["affected_repos"] == ["a", "b"]
    # 这个 total 是<b>本 scope</b> 的，不是整次运行的降级总数。
    # 把 scope 写进返回值，是为了让两个同名但不同义的数不再混用。
    assert s["scope"] == "L1/build"


def test_items_is_the_last_state_per_subject() -> None:
    """输出以最后为准：同一 subject 只留最后一条，前面尝试的记录不出现。

    第一性：降级记录同时被当事件流（"发生过什么"）与状态（"现在是什么结果"）
    读。此前两者共用一份列表，于是同一个仓既被记成"只能走广度档"（先试精度档
    失败那一刻）又被记成精度档（后来真编出来了）——两句话都"有出处"，
    合起来自相矛盾。投影按 ``subject`` 做，不按"同一个仓"：
    按仓折叠会把同一个仓里 57 个各不相同的 CVE 跳过原因压成一条。
    """
    log = DegradationLog(layer="L1", stage="build")
    for fallback, subject in [
        ("build_script_missing", "L1/build/r1@HEAD"),
        ("codeql_missing", "L1/build/r1@HEAD"),
        ("lexical_only", "L1/build/r1@HEAD"),
        ("build_script_missing", "L1/build/r2@HEAD"),
    ]:
        log.record(error=fallback, fallback=fallback, impact="i", subject=subject)

    assert [d.fallback for d in log.items] == ["lexical_only", "build_script_missing"]
    # 保留下来的那条落在它最后一次出现的位置上，顺序仍是发生顺序。
    assert log.items[0].subject == "L1/build/r1@HEAD"
    # 事件流全量保留：一条都不能少，否则无法回答"链断在哪一环"。
    assert [d.fallback for d in log.events] == [
        "build_script_missing",
        "codeql_missing",
        "lexical_only",
        "build_script_missing",
    ]
    assert len(log) == 2, "len 跟的是输出口径，报告里的降级数读的就是它"


def test_subjectless_records_are_each_kept() -> None:
    """没有 subject 的记录一律保留。

    第一性：``subject`` 是"同一件事的多次尝试"这件事的显式声明，
    可以由知道语义的调用方给；没有它就只能当作互不相干的事实。
    按字段形状猜（同仓、同 fallback）会误杀：实测一轮里 57 条
    ``targeted_scan_skipped`` 同仓同 fallback，error 里却是不同的 CVE。
    """
    log = DegradationLog(layer="L3", stage="triage")
    log.record(error="CVE-A", fallback="targeted_scan_skipped", impact="i", repo="r1")
    log.record(error="CVE-B", fallback="targeted_scan_skipped", impact="i", repo="r1")
    assert [d.error for d in log.items] == ["CVE-A", "CVE-B"]


def test_same_subject_in_two_layers_does_not_collide() -> None:
    """投影在全层的列表上跑，只比字符串会让两层互相吃掉对方的记录。

    subject 字符串由各层自己起名（``"L1/build/…"``），但
    ``PipelineResult.degradations``、L7 的 payload 都是全层的。
    """
    first = DegradationLog(layer="L1", stage="build")
    first.record(error="l1", fallback="lexical", impact="i", subject="same")
    second = DegradationLog(layer="L2", stage="query")
    second.record(error="l2", fallback="lexical", impact="i", subject="same")
    first.merge(second)
    assert sorted(d.error for d in first.items) == ["l1", "l2"]


def test_retract_marks_instead_of_deleting() -> None:
    """撤销影响输出，不影响诊断——记录留在事件流里并打上标记。

    第一性：从列表里删掉是拿"假话"换"沉默"。这一仓为什么第一次没成，
    是诊断里最要紧的那一句，而它此后在别处没有第二个出处。
    """
    log = DegradationLog(layer="L1", stage="build")
    log.record(error="a", fallback="build_mode_none", impact="i", subject="s")
    log.record(error="b", fallback="lexical_only", impact="i", subject="s")

    assert log.retract(subject="s") == 2
    assert log.items == []
    assert [d.fallback for d in log.events] == ["build_mode_none", "lexical_only"]
    assert all(d.retracted for d in log.events)
    # 幂等：再撤一次没有新条目可撤。
    assert log.retract(subject="s") == 0


def test_retract_leaves_other_subjects_alone() -> None:
    log = DegradationLog(layer="L1", stage="build")
    log.record(error="a", fallback="lexical", impact="i", subject="s1")
    log.record(error="b", fallback="lexical", impact="i", subject="s2")
    log.record(error="c", fallback="lexical", impact="i")  # 无 subject

    assert log.retract(subject="s1") == 1
    assert [d.error for d in log.items] == ["b", "c"]
    assert log.retract(subject="没见过") == 0


def test_merge_keeps_the_raw_events_of_both_sides() -> None:
    """合并走事件流：被取代的与被撤销的记录不能在合并处丢掉。"""
    first = DegradationLog(layer="L1", stage="build")
    first.record(error="a", fallback="lexical", impact="i", subject="s")
    second = DegradationLog(layer="L1", stage="build")
    second.record(error="b", fallback="lexical", impact="i", subject="s")
    second.retract(subject="s")

    first.merge(second)
    assert [d.error for d in first.items] == ["a"], "撤销标记要跟着一起过来"
    assert [d.error for d in first.events] == ["a", "b"]


def test_tally_splits_wiring_from_layer_degradations() -> None:
    """降级总账只有一处算法：接线条数 + 各层条数。"""

    def _deg(layer: str, stage: str) -> Degradation:
        return Degradation(
            layer=layer, stage=stage, error="e", fallback="lexical", impact="i"
        )

    wiring = [_deg("L2", "wire"), _deg("L5", "wire")]
    steps = [
        StepResult(
            layer="L2",
            stage="query",
            degradations=[_deg("L2", "query")],
            metrics=StepMetrics(wall_time_s=0.0, peak_rss_mb=0.0),
        ),
        StepResult(
            layer="L3",
            stage="triage",
            metrics=StepMetrics(wall_time_s=0.0, peak_rss_mb=0.0),
        ),
    ]
    tally = tally_degradations(wiring, steps)
    assert (tally.wiring, tally.layers, tally.total) == (2, 1, 3)


# ============================================================ 埋点外壳


def test_instrument_records_metrics(ctx: StepContext) -> None:
    @instrument("L2", "query")
    def work(ctx: StepContext, n: int) -> int:
        time.sleep(0.01)
        return n * 2

    assert work(ctx, 21) == 42

    records = ctx.recorder.read_all()
    assert len(records) == 1
    assert records[0]["layer"] == "L2"
    assert records[0]["stage"] == "query"
    assert records[0]["wall_time_s"] >= 0.01
    assert records[0]["fn"].endswith("work")


def test_instrument_records_on_failure(ctx: StepContext) -> None:
    """失败的步骤同样消耗资源，必须记账。

    第一性：用 finally 而不是正常路径——"失败的那几次最贵"
    恰恰是性能分析最想知道的。
    """

    @instrument("L4", "compile")
    def boom(ctx: StepContext) -> None:
        time.sleep(0.005)
        raise RuntimeError("compile failed")

    with pytest.raises(RuntimeError):
        boom(ctx)

    records = ctx.recorder.read_all()
    assert len(records) == 1
    assert records[0]["wall_time_s"] >= 0.005


def test_instrument_can_skip_memory_sampling(ctx: StepContext) -> None:
    @instrument("L2", "parse", sample_memory=False)
    def tiny(ctx: StepContext) -> str:
        return "ok"

    tiny(ctx)
    records = ctx.recorder.read_all()
    assert records[0]["peak_rss_mb"] == 0.0


def test_step_scope_isolates_degradations(ctx: StepContext) -> None:
    with ctx.step_scope("L1", "compdb") as log:
        log.record(error="e", fallback="lexical", impact="i")
        assert ctx.degradations.layer == "L1"

    # 出了作用域后恢复外层的收集器
    assert ctx.degradations.layer == "?"
    assert len(log) == 1


def test_step_scope_merges_into_outer_scope(ctx: StepContext) -> None:
    """★ 步骤内的降级必须并入外层，不能丢。

    第一性：``make_result`` 在 ``with`` 之外调用。若 step_scope 只做还原，
    本步骤的降级就全部消失，报告里的 degradations 恒为空 ——
    这正是"静默降级"，比报错更危险。
    """
    with ctx.step_scope("L2", "codeql"):
        ctx.degradations.record(error="no codeql", fallback="build_mode_none",
                                impact="精度下降", repo="r1")

    assert len(ctx.degradations) == 1
    assert ctx.degradations.items[0].repo == "r1"
    assert ctx.degradations.items[0].layer == "L2"


def test_nested_scopes_all_survive(ctx: StepContext) -> None:
    for stage in ("a", "b", "c"):
        with ctx.step_scope("L2", stage):
            ctx.degradations.record(error=stage, fallback="f", impact="i")
    assert {d.stage for d in ctx.degradations.items} == {"a", "b", "c"}


def test_empty_result_is_structurally_valid(ctx: StepContext) -> None:
    """空壳阶段的返回值必须类型正确。

    第一性：这是"空壳优先"开发法的关键道具——有了它，
    第一天的每一层都能返回结构合法的结果，整条流水线立刻能端到端跑通。
    """
    r = empty_result(ctx, layer="L3", stage="stub")
    assert r.layer == "L3"
    assert r.artifacts == {}
    assert r.degradations == []
    assert r.metrics.extra["stub"] == 1.0


# ============================================================ 性能计量


def test_peak_rss_sampler_measures_something() -> None:
    with PeakRSSSampler() as s:
        blob = bytearray(8 * 1024 * 1024)  # 8 MiB
        blob[::4096] = b"\x01" * len(blob[::4096])
        time.sleep(0.1)  # 给采样线程至少一个周期
    peak = s.stop()
    assert peak > 0, "没采到任何内存数据"


def test_peak_rss_sampler_is_non_negative() -> None:
    s = PeakRSSSampler().start()
    assert s.stop() >= 0


def test_cost_tracker_accumulates() -> None:
    """Opus 5 定价 $5/$25，无输出拆分时按 3:1 的输入输出比估。"""
    t = CostTracker()
    assert t.add("claude-opus-5", 1_000_000) == pytest.approx(10.0)
    t.add("claude-haiku-4-5", 1_000_000)
    tokens, spent = t.snapshot()
    assert tokens == 2_000_000
    assert spent == pytest.approx(12.0)
    assert t.calls == 2


def test_cost_tracker_uses_split_when_available() -> None:
    """拿得到输入输出拆分时按真实单价算，不估。"""
    t = CostTracker()
    # 1M 输出、0 输入 → 全按 $25/Mtok
    assert t.add("claude-opus-5", 1_000_000, output_tokens=1_000_000) == pytest.approx(25.0)


def test_cost_tracker_reset() -> None:
    t = CostTracker()
    t.add("claude-sonnet-5", 500)
    t.reset()
    assert t.snapshot() == (0, 0.0)
    assert t.calls == 0


def test_metrics_recorder_roundtrip(tmp_path) -> None:
    rec = MetricsRecorder(tmp_path / "m.jsonl")
    rec.write(
        StepMetrics(wall_time_s=1.5, peak_rss_mb=128.0),
        layer="L2", stage="codeql_db_create",
    )
    rec.write(StepMetrics(wall_time_s=0.5, peak_rss_mb=64.0), layer="L3", stage="triage")
    rows = rec.read_all()
    assert [r["layer"] for r in rows] == ["L2", "L3"]
    assert rows[0]["peak_rss_mb"] == 128.0


def test_metrics_recorder_missing_file_is_empty(tmp_path) -> None:
    assert MetricsRecorder(tmp_path / "nope.jsonl").read_all() == []


def test_timer() -> None:
    with Timer() as t:
        time.sleep(0.01)
    assert t.wall >= 0.01
    assert t.cpu >= 0.0


# ============================================================ 上下文


def test_step_context_create(tmp_path, cfg: Config, run_ctx: RunContext) -> None:
    ws = Workspace.create(tmp_path, run_id="r1")
    ctx = StepContext.create(cfg, run_ctx, ws)
    assert ctx.workspace.run_id == "r1"
    assert ctx.store is not None
    assert (ws.logs).is_dir()


def test_global_cost_tracker_is_singleton() -> None:
    """LLM 调用可能发生在任意层，必须是全局的才能做全局熔断。"""
    before, _ = COST.snapshot()
    COST.add("claude-haiku-4-5-20251001", 1000)
    after, _ = COST.snapshot()
    assert after == before + 1000
    COST.reset()


def test_step_scope_is_per_thread(ctx: StepContext) -> None:
    """★ 并发 fan-out 下，每个线程的 ``step_scope`` 只能动自己的槽位。

    第一性：``step_scope`` 是"换掉当前收集器 → 退出时并回外层"。
    如果换的是一个共享字段，两个线程同时进来就变成抢同一个槽位：
    先进的那个退出时会把降级并进<b>后进那个的层</b>，
    或者干脆随槽位一起丢掉。而丢掉的降级不会报错——报告里只是少了一条
    "某仓降级了"，覆盖率自检于是算出一个偏高的数字。
    """
    barrier = threading.Barrier(2)
    mismatched: list[str] = []

    def worker(name: str, repo: str) -> None:
        with ctx.step_scope("L0", name) as log:
            # 两个线程都进来之后再各自读——此时另一个线程必然也已经换过了
            barrier.wait(timeout=5)
            if ctx.degradations is not log:
                mismatched.append(name)
            log.record(error="x", fallback="f", impact="i", repo=repo)
            if ctx.degradations is not log:
                mismatched.append(f"{name}(记录后)")

    threads = [
        threading.Thread(target=worker, args=("a", "repo_a")),
        threading.Thread(target=worker, args=("b", "repo_b")),
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5)
        assert not t.is_alive(), "线程没退出"

    # 块内读到的必须是<b>自己那个对象</b>。用层名、条数去判都不行——
    # 两个 scope 的层名一样、条数一样，串号了也看不出来；
    # 只有对象身份能确定性地抓到"槽位被别人换走了"。
    assert mismatched == [], f"ctx.degradations 不是本线程的收集器：{mismatched}"
    # 两条降级都并回来了，一条不少
    repos = sorted(d.repo for d in ctx.degradations.items if d.repo)
    assert repos == ["repo_a", "repo_b"]
    # 并回之后，stage 的标注仍是各自 step_scope 里那个
    assert {d.stage for d in ctx.degradations.items} == {"a", "b"}


def test_step_scope_restores_an_empty_collector_without_replacing_it(
    ctx: StepContext,
) -> None:
    """★ 空收集器不能被当成"没有收集器"。

    第一性：``DegradationLog.__bool__`` 是"有没有条目"，空的时候是 False。
    用 ``getattr(...) or default`` 取当前收集器，会在它<b>恰好为空</b>时
    悄悄换成一个默认的——于是同一段代码"有没有降级过"会改变它写到哪里。
    """
    with ctx.step_scope("L3", "empty"):
        first = ctx.degradations
        assert not first, "这个 scope 里本来就没有降级"
        assert ctx.degradations is first, "空收集器被换掉了"
        ctx.degradations.record(error="e", fallback="f", impact="i")
        assert ctx.degradations is first, "记了一条之后又被换掉了"
        assert len(ctx.degradations) == 1
