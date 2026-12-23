"""性能与成本埋点。

第一性：交付件 5（工具性能说明）是硬性要求。
把埋点做进公共外壳，它就<b>自动产出</b>；靠每层自觉记录，一定会漏。

关于内存的一个具体工程决定：
``resource.getrusage(RUSAGE_SELF).ru_maxrss`` 给的是<b>进程生命周期</b>的峰值，
单调不减。所以用它在步骤前后做差，得到的永远是 0——
"步骤 A 的峰值内存"用 rusage 是<b>算不出来</b>的。

而交付件 5 要的恰恰是分步骤的数据。所以这里自己采样 ``/proc/self/statm``。
"""

from __future__ import annotations

import json
import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .schemas import StepMetrics

# ============================================================ 内存采样


def _page_size() -> int:
    try:
        return os.sysconf("SC_PAGE_SIZE")
    except (ValueError, OSError, AttributeError):
        return 4096


class PeakRSSSampler:
    """后台线程采样 RSS，得到<b>某个区间内</b>的峰值。

    采样间隔 20ms 是个折中：构建类任务动辄数分钟，
    20ms 的采样密度足以抓住峰值；解析一次 statm 的开销可以忽略。
    """

    _INTERVAL_S = 0.02

    def __init__(self) -> None:
        self._peak_pages = 0
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._supported = Path("/proc/self/statm").exists()

    def start(self) -> PeakRSSSampler:
        self._peak_pages = self._read_pages()
        if self._supported:
            self._thread = threading.Thread(
                target=self._loop, daemon=True, name="peak-rss-sampler"
            )
            self._thread.start()
        return self

    def stop(self) -> float:
        """停止采样并返回区间内的峰值 MB。"""
        if self._thread is not None:
            self._stop.set()
            self._thread.join(timeout=1.0)
            self._thread = None
        peak = self._peak_pages * _page_size()
        return peak / (1024 * 1024)

    def _loop(self) -> None:
        while not self._stop.wait(self._INTERVAL_S):
            self._peak_pages = max(self._peak_pages, self._read_pages())

    @staticmethod
    def _read_pages() -> int:
        try:
            # statm 各字段单位为页；索引 1 是 resident。
            with open("/proc/self/statm", encoding="ascii") as fh:
                return int(fh.read().split()[1])
        except (OSError, IndexError, ValueError):
            return 0

    def __enter__(self) -> PeakRSSSampler:
        return self.start()

    def __exit__(self, *exc: object) -> None:
        self.stop()


# ============================================================ 成本累计


@dataclass
class CostTracker:
    """LLM 成本累计。

    第一性：长跑批必须有成本上限。一次跑飞的 prompt 循环
    就能烧掉整个赛季的预算，而这类问题在账单出来之前完全不可见。
    """

    tokens: int = 0
    cost_usd: float = 0.0
    calls: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    #: 每百万 token 的 (输入, 输出) 单价，美元。
    #: 来源：Anthropic 官方定价表（2026-06 缓存）。
    PRICES: dict[str, tuple[float, float]] = field(
        default_factory=lambda: {
            "claude-haiku-4-5": (1.0, 5.0),
            "claude-sonnet-5": (3.0, 15.0),
            "claude-opus-5": (5.0, 25.0),
            # Conservative peak, cache-miss rates from DeepSeek's live pricing.
            "deepseek:deepseek-flash": (0.30, 1.20),
            "deepseek:deepseek-v4-pro": (1.32, 3.96),
        },
        repr=False,
    )

    def add(self, model: str, tokens: int, *, output_tokens: int | None = None) -> float:
        """记一次调用，返回本次的花费。

        分开计价而不是取一个混合单价：输入输出差价可达 5 倍
        （Opus 5 是 $5/$25），用混合价会让成本预算偏得离谱。
        """
        price_in, price_out = self.PRICES.get(model, (5.0, 25.0))
        if output_tokens is None:
            # 拿不到拆分时按 3:1 的输入输出比粗估（审计类任务的典型形态）
            price = (price_in * 3 + price_out) / 4
            cost = tokens / 1_000_000 * price
        else:
            cost = (
                (tokens - output_tokens) * price_in + output_tokens * price_out
            ) / 1_000_000
        with self._lock:
            self.tokens += tokens
            self.cost_usd += cost
            self.calls += 1
        return cost

    def snapshot(self) -> tuple[int, float]:
        with self._lock:
            return self.tokens, self.cost_usd

    def reset(self) -> None:
        with self._lock:
            self.tokens = 0
            self.cost_usd = 0.0
            self.calls = 0


#: 进程级单例。LLM 调用可能发生在任意层，用全局的才能做全局熔断。
COST = CostTracker()


# ============================================================ 埋点记录器


class MetricsRecorder:
    """把每次步骤的代价写进 JSONL。

    第一性：用 JSONL 而不是单个 JSON，是为了<b>崩溃安全</b>——
    长跑批中途挂掉时，已完成的步骤数据必须还在。
    写一个聚合 JSON 的话，崩一次全丢。
    """

    def __init__(self, log_path: Path) -> None:
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def write(self, metrics: StepMetrics, *, layer: str, stage: str, **extra: Any) -> None:
        record = {
            "ts": time.time(),
            "layer": layer,
            "stage": stage,
            **metrics.model_dump(mode="json"),
            **extra,
        }
        line = json.dumps(record, ensure_ascii=False)
        with self._lock, open(self.log_path, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")

    def read_all(self) -> list[dict[str, Any]]:
        """读回全部记录。供 L7 汇总成交付件 5。"""
        if not self.log_path.exists():
            return []
        out: list[dict[str, Any]] = []
        with open(self.log_path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    out.append(json.loads(line))
        return out


# ============================================================ 计时外壳

class Timer:
    """``with Timer() as t: ...`` → ``t.wall`` / ``t.cpu``。"""

    wall: float = 0.0
    cpu: float = 0.0

    def __enter__(self) -> Timer:
        self._wall0 = time.perf_counter()
        self._cpu0 = time.process_time()
        return self

    def __exit__(self, *exc: object) -> None:
        self.wall = time.perf_counter() - self._wall0
        self.cpu = time.process_time() - self._cpu0
