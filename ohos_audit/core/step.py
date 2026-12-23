"""统一执行外壳 —— 八层共用的运行时环境与埋点。

第一性：八层的主入口签名完全一致，都是
``run(ctx: StepContext, ...) -> StepResult``。
统一了外壳，埋点、降级收集、产物落盘这三件事就只写一次，
而不是在八个地方各写一遍、各漏一点。

用法：

    @instrument("L2", "codeql_query")
    def run_query(ctx: StepContext, db: str, query: str) -> list[Finding]:
        ...

装饰器把第一次参数 ``ctx`` 摘出来（里面有时钟、采样器、记录器），
其余的按原样透传。
"""

from __future__ import annotations

import functools
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, TypeVar

from .artifacts import ArtifactStore, Workspace
from .config import Config
from .degradation import DegradationLog
from .metrics import COST, MetricsRecorder, PeakRSSSampler
from .schemas import RunContext, StepMetrics, StepResult

T = TypeVar("T")


@dataclass
class StepContext:
    """一次运行中传给每个步骤的运行时环境。

    第一性：把 cfg / workspace / store / recorder <b>显式传递</b>，
    不做成全局单例或隐式上下文。
    理由很实际：fan-out 并发下，隐式全局状态是串数据的头号来源，
    而且单测时没法注入假的 store。
    """

    cfg: Config
    run: RunContext
    workspace: Workspace
    store: ArtifactStore
    recorder: MetricsRecorder

    #: 没有进入任何 ``step_scope`` 时的收集器（也是各线程的并入口）。
    _default_degradations: DegradationLog = field(
        default_factory=lambda: DegradationLog(layer="?", stage="?"), repr=False
    )

    #: 每线程当前的收集器。用 thread-local 而不是一个普通字段：
    #: ``step_scope`` 是"换掉当前收集器 → 退出时并回外层"，
    #: 换成普通字段就是一个共享槽位——两个线程各自进入 step_scope 时，
    #: 后进的那个会把先进的挤出槽位，先进的那些降级在退出时并进了
    #: 错误的层，或者干脆随槽位一起丢掉。
    _scope_state: threading.local = field(default_factory=threading.local, repr=False)

    @property
    def degradations(self) -> DegradationLog:
        """本线程当前的降级收集器。

        读它拿到的一定是<b>本线程</b>正在用的那个。跨线程并发跑时，
        每个线程各自 step_scope、各自并回默认收集器；默认收集器自己的
        ``merge`` 是加锁的，所以合起来不丢条目。

        <b>注意</b>：出了 scope 之后它读到的是<b>运行级</b>的累积收集器
        （L0 到当前步的全部）。要拿"本步自己的降级"，用 ``last_step``。
        """
        current = getattr(self._scope_state, "log", None)
        # 不能用 ``or``：空收集器的 ``__bool__`` 是 False，
        # 那会让"当前明明是空的"变成"换一个默认的来"。
        return self._default_degradations if current is None else current

    @property
    def last_step(self) -> DegradationLog | None:
        """本线程最近一次<b>最外层</b> ``step_scope`` 的收集器。

        第一性：``make_result`` 在 ``with`` 之外调用，只能拿到运行级的
        累积收集器。用累积值填 ``StepResult.degradations`` 会让每一步都
        把前面所有步的降级重列一遍——于是"八层降级总数"变成三角数，
        报告里的降级条数与实际条数差一个数量级，而没有任何地方报错。
        本属性让每步只带自己的那一份。

        为 None 表示本线程还没进过最外层 scope（例如直接调用
        ``empty_result``），此时调用方应退回 ``degradations``。
        """
        return getattr(self._scope_state, "step", None)

    @classmethod
    def create(
        cls, cfg: Config, run: RunContext, workspace: Workspace
    ) -> StepContext:
        return cls(
            cfg=cfg,
            run=run,
            workspace=workspace,
            store=ArtifactStore(workspace),
            recorder=MetricsRecorder(workspace.logs / "metrics.jsonl"),
        )

    @contextmanager
    def step_scope(self, layer: str, stage: str) -> Iterator[DegradationLog]:
        """在一个步骤内重置降级收集器。

        按步骤隔离，是为了让每条降级都带上"发生在哪一层哪一步"。
        但退出时是<b>并入</b>外层而不是丢弃 —— ``make_result`` 通常在
        ``with`` 之外调用，只做还原会让所有降级从报告里消失。

        换进来与换回去都只动<b>本线程</b>的槽位（见
        ``_scope_state`` 上的说明）：同一个 ``ctx`` 被两个线程同时
        ``step_scope`` 时，各自换各自的，互不覆盖。``ctx.degradations``
        读到的也永远是本线程正在用的那个——降级不会记到别层名下。
        """
        log = DegradationLog(layer=layer, stage=stage)
        previous = self.degradations
        #: 最外层 = 上一层就是运行级的默认收集器。嵌套 scope 不覆盖
        #: ``last_step``——否则内层的部分降级会被当成整步的结果。
        outermost = previous is self._default_degradations
        if outermost:
            self._scope_state.step = None
        self._scope_state.log = log
        try:
            yield log
        finally:
            previous.merge(log)
            self._scope_state.log = previous
            if outermost:
                self._scope_state.step = log


# ============================================================ 埋点装饰器


def instrument(
    layer: str,
    stage: str | None = None,
    *,
    sample_memory: bool = True,
) -> Callable[[Callable[..., T]], Callable[..., T]]:
    """记录单次调用的墙钟 / CPU / 峰值 RSS / LLM 成本，并写进 JSONL。

    ``sample_memory=False`` 用于高频小函数（几千次调用的解析器之类）——
    为它们各起一个采样线程的开销会超过收益。
    """

    def decorator(fn: Callable[..., T]) -> Callable[..., T]:
        @functools.wraps(fn)
        def wrapper(ctx: StepContext, *args: Any, **kwargs: Any) -> T:
            stage_name = stage or fn.__name__
            tokens0, cost0 = COST.snapshot()

            sampler = PeakRSSSampler().start() if sample_memory else None
            wall0, cpu0 = time.perf_counter(), time.process_time()

            try:
                return fn(ctx, *args, **kwargs)
            finally:
                # 用 finally 而不是正常路径：失败的步骤同样消耗了资源，
                # 而"失败的那几次最贵"恰恰是性能分析最想知道的。
                wall = time.perf_counter() - wall0
                cpu = time.process_time() - cpu0
                peak_mb = sampler.stop() if sampler else 0.0
                tokens1, cost1 = COST.snapshot()

                # ctx 为 None 时只跳过记账：这让纯函数也能被装饰，
                # 单测不必为了调一个纯函数而造一整套运行环境。
                # 注意这里不能用 return —— finally 里的 return 会吞掉异常。
                if ctx is not None:
                    ctx.recorder.write(
                        StepMetrics(
                            wall_time_s=round(wall, 4),
                            peak_rss_mb=round(peak_mb, 2),
                            cpu_time_s=round(cpu, 4),
                            llm_tokens=tokens1 - tokens0,
                            llm_cost_usd=round(cost1 - cost0, 6),
                        ),
                        layer=layer,
                        stage=stage_name,
                        fn=fn.__qualname__,
                    )

        return wrapper

    return decorator


# ============================================================ 结果组装


def make_result(
    ctx: StepContext,
    *,
    layer: str,
    stage: str,
    artifacts: dict[str, str] | None = None,
    metrics: StepMetrics | None = None,
) -> StepResult:
    """组装 StepResult，自动带上<b>本步骤</b>收集到的降级。

    第一性：让降级<b>自动</b>进 StepResult，而不是让每层手动传。
    手动传的接口一定会有人忘，而忘了的后果是"降级消失在报告里"——
    正是我们最想避免的那种失败。

    但"自动"必须是<b>本步的</b>那一份。``ctx.degradations`` 出了 scope
    之后是运行级的累积值，用它会让每一步把前面所有步的降级重列一遍：
    八层总降级数变成三角数（1+2+…+8 倍），报告里那个数就比实际大一个
    数量级，而且不报错。所以优先取 ``last_step``。
    """
    step = ctx.last_step
    degradations = (
        step.items
        if step is not None and step.layer == layer
        else ctx.degradations.items
    )
    return StepResult(
        layer=layer,
        stage=stage,
        artifacts=artifacts or {},
        degradations=degradations,
        metrics=metrics
        or StepMetrics(wall_time_s=0.0, peak_rss_mb=0.0),
    )


def empty_result(ctx: StepContext, *, layer: str, stage: str) -> StepResult:
    """空壳阶段用：结构合法、内容为空的返回值。

    第一性：这是"空壳优先"开发法的关键道具。
    有了它，第一天的每一层都能返回一个<b>类型正确</b>的结果，
    整条流水线立刻可以端到端跑通，而不必等任何一层实现完。
    """
    return make_result(
        ctx,
        layer=layer,
        stage=stage,
        metrics=StepMetrics(
            wall_time_s=0.0,
            peak_rss_mb=0.0,
            extra={"stub": 1.0},
        ),
    )
