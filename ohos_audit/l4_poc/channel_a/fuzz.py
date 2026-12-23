"""fuzzing 执行与熔断。

crash input 天然就是 PoC：自带 sanitizer 签名、可复现、跑 N 次都崩即是稳定性证据。
"""

from __future__ import annotations

import re
import time
from collections.abc import Sequence
from pathlib import Path

from pydantic import Field

from ohos_audit.core import (
    FALLBACK_HARNESS_NO_COVERAGE,
    IMPACT_HARNESS_NO_COVERAGE,
    Base,
    Signature,
    StepContext,
    instrument,
)

from ..errors import HarnessInvalid
from ..sandbox import Executor, container_path, run_in_sandbox
from .corpus import seed_corpus
from .signature import parse_sanitizer_output

_COV = re.compile(r"cov:\s*(\d+)")
#: 每个 finding 最多复现这么多条 crash，避免批量复现把预算吃光
_REPLAY_LIMIT = 5


class CrashReport(Base):
    """一次 crash 的复现结果。"""

    input_path: str
    stderr: str = ""
    signature: Signature | None = None


class FuzzOutcome(Base):
    crashes: list[str] = Field(default_factory=list)
    reports: list[CrashReport] = Field(default_factory=list)
    coverage: float = 0.0
    #: libFuzzer ``INITED`` 那一行报出来的 cov —— 也就是"喂完种子语料时"的边数。
    #: 它与 ``coverage`` 的差就是这一轮**探索到的新覆盖**。单看 ``coverage``
    #: 分不出"跑了 622 条边"和"一条没跑到"（后者只是因为没崩才走到这里）。
    initial_coverage: float = 0.0
    #: 输出里到底有没有 ``cov:`` 统计行。没有 ≠ 覆盖率为 0：
    #: 那多半是 fuzzer 根本没跑起来 / 没跑到打统计的那一刻，两者要分开报。
    coverage_seen: bool = False
    corpus_dir: str = ""
    elapsed_s: float = 0.0
    exhausted_budget: bool = False

    @property
    def coverage_stalled(self) -> bool:
        """跑完整轮却没有任何新覆盖边 —— 这一轮**什么都没探索到**。

        这是"harness 被 -O1 优化成空操作"的现成指纹（见
        ``core.degradation.FALLBACK_HARNESS_NO_COVERAGE``）：真实目标上实测
        ``cov`` 恒为 1，而同一份源码把目标函数的返回/写出结果消费掉之后
        立刻从 2 涨到 6 并在 15 秒内崩出真 crash。

        判据只用"没长"，不用绝对数值：边数的量级与 harness 复杂度有关，
        拿它做阈值就是把一个仓库的数字硬编码进判据。
        """
        return not self.crashes and self.coverage <= self.initial_coverage


#: libFuzzer 的"比较指令引导"。默认开。
#:
#: 第一性：OpenHarmony 的入口是 ``memberFuncMap_.find(code)``——**要先精确命中
#: 一个整数常量**才谈得上走到后面的处理函数。不开这个，libFuzzer 只能瞎猜那个
#: 常量（2⁻³² 量级），于是永远卡在第一层分发上，然后被判"harness 无效"。
#: 开了之后它能"看见"程序里的比较指令，直接学到常量。
#:
#: 这就是 RedQueen（NDSS'19）那套 input-to-state correspondence 的内置版。
VALUE_PROFILE_FLAG = "-use_value_profile=1"


@instrument("L4", "fuzz")
def run_fuzzer(
    ctx: StepContext,
    harness_dir: str,
    engine: str = "libfuzzer",
    max_time_s: int | None = None,
    corpus_dir: str | None = None,
    *,
    binary: str = "",
    image: str = "",
    executor: Executor | None = None,
    dict_path: str = "",
    seed_dirs: Sequence[Path] = (),
    extra_flags: Sequence[str] = (),
) -> FuzzOutcome:
    """跑 fuzz 到 crash 或熔断，并把 crash input 复现成签名。

    覆盖率与时间双重熔断：跑完预算既没 crash 也没覆盖增量，说明 harness 无效，
    直接判定耗尽预算，不要空转白烧 CPU。**并且记一条具名降级**
    （``harness_no_coverage``）——"熔断"此前只体现为 ``exhausted_budget``
    这个布尔量，最终在报告里退化成"未产生 crash：覆盖率 1"，而
    "harness 被优化成空操作"与"目标没有缺陷"在那一行上是同一个样子。

    三种输入素材都是"让试得快一点"，不影响判定对不对：
      · ``dict_path``   常量字典（来自污点路径上的字面量）
      · ``seed_dirs``   种子语料（仓库自带的 fuzz 语料，或定向那一遍捞到的）
      · ``extra_flags`` 调用方追加的 fuzzer 参数
    """
    if engine != "libfuzzer":
        raise HarnessInvalid(f"暂不支持的 fuzz 引擎：{engine}")

    budget = max_time_s or ctx.cfg.l4.fuzz_time_budget_s
    corpus = Path(corpus_dir or Path(harness_dir) / "corpus")
    corpus.mkdir(parents=True, exist_ok=True)

    # 种子的复制必须发生在**容器挂载之后、fuzzer 启动之前**——
    # 这里先做，因为它写的是宿主路径；fuzzer 看到的是 /work 下的同一份。
    if seed_dirs:
        seed_corpus(corpus, list(seed_dirs))

    mount = str(Path(harness_dir).resolve())

    # 容器内只有挂载点 /work 存在，三处路径都得换算 ——
    # 直接塞宿主路径的结果是 exec 目标根本不存在，整个通道静默失败。
    inside = lambda p: container_path(p, image, mount)  # noqa: E731
    argv = [
        VALUE_PROFILE_FLAG,
        f"-max_total_time={budget}",
        f"-artifact_prefix={inside(mount).rstrip('/')}/",
    ]
    if dict_path:
        argv.append(f"-dict={inside(dict_path)}")
    argv.extend(extra_flags)
    argv.append(inside(str(corpus)))

    started = time.perf_counter()
    result = run_in_sandbox(
        ctx,
        image,
        inside(binary),
        argv,
        timeout_s=budget + 15,
        workdir=mount,       # fuzzer 要往这里写 crash 产物，故挂载为可写
        writable=True,
        executor=executor,
    )
    elapsed = time.perf_counter() - started

    crashes = sorted(str(p) for p in Path(harness_dir).glob("crash-*"))
    samples = _cov_samples(result.stderr or result.stdout)
    coverage = samples[-1] if samples else 0.0
    reports = [
        _replay(ctx, image, inside(binary), path, mount, executor)
        for path in crashes[:_REPLAY_LIMIT]
    ]
    outcome = FuzzOutcome(
        crashes=crashes,
        reports=reports,
        coverage=coverage,
        initial_coverage=samples[0] if samples else 0.0,
        coverage_seen=bool(samples),
        corpus_dir=str(corpus),
        elapsed_s=round(elapsed, 3),
    )
    # 熔断口径沿用两条：没崩 且（没探索到东西 或 跑满预算）。
    # 「没探索到东西」必须是 ``coverage_stalled``（覆盖率零增长），
    # 不是原来的 ``coverage <= 0``——后者把"覆盖率恰好为 0"和"一条都没长"
    # 混成一件事，而真实目标上被优化掉的 harness 报的是 ``cov: 1``（不是 0），
    # 于是正好从原来的判据里漏出去。
    outcome = outcome.model_copy(
        update={
            "exhausted_budget": not crashes
            and (outcome.coverage_stalled or elapsed >= budget)
        }
    )
    _record_if_stalled(ctx, outcome, binary=binary, budget=budget, exit_code=result.exit_code)
    return outcome


def _record_if_stalled(
    ctx: StepContext, outcome: FuzzOutcome, *, binary: str, budget: int, exit_code: int
) -> None:
    """覆盖率零增长 ⇒ 记一条具名降级。

    记在 ``run_fuzzer`` 里而不是各调用方：这条缺口一旦靠调用方自觉，
    早晚有一个调用点漏掉，而漏掉的表现正是"报告把空跑读成没有漏洞"——
    本轮反复在打的就是这一种。三个调用点（普通 fuzz / 定向第一段 /
    定向第二段）都在 L4 通道 A 上，语义一致，没有哪个需要例外。

    成因写四种（而不是一口咬定"被优化掉了"）：cov 零增长这一条信号
    分不开它们，而硬把成因写成其中一种，就成了"拿一个猜的结论当证据"。
    impact 才是四者共同、且确实是测出来的后果。
    """
    if not outcome.coverage_stalled:
        return
    ctx.degradations.record(
        error=(
            f"fuzz 跑完 {outcome.elapsed_s:.0f}s（预算 {budget}s，退出码 {exit_code}）"
            f"没有任何新覆盖：cov {outcome.initial_coverage:.0f} → {outcome.coverage:.0f}"
            f"（{'未产出统计行' if not outcome.coverage_seen else '统计行有，但一条新边都没探索到'}）。"
            f"这一条信号分不开四种成因，别当成结论：① harness 对目标的调用被 -O1 整段"
            f"优化掉（目标函数纯读、返回值未被消费时 clang 有权删掉整个调用）；"
            f"② harness 够不着目标（输入到不了那条路径）；③ 目标实现没随 harness 编进"
            f"二进制（只 include 了声明）；④ 输入根本没影响执行路径（每个输入走同一条路，"
            f"cov 自然不会涨）。四者的共同后果见 impact"
        ),
        fallback=FALLBACK_HARNESS_NO_COVERAGE,
        impact=IMPACT_HARNESS_NO_COVERAGE,
        stage="fuzz",
    )


def _replay(
    ctx: StepContext,
    image: str,
    binary: str,
    crash_path: str,
    workdir: str,
    executor: Executor | None,
) -> CrashReport:
    """把 crash input 单独跑一遍，拿到稳定的签名。"""
    result = run_in_sandbox(
        ctx, image, binary, [container_path(crash_path, image, workdir)],
        timeout_s=ctx.cfg.l4.sandbox_timeout_s,
        workdir=workdir, executor=executor,
    )
    stderr = result.stderr or result.stdout
    return CrashReport(
        input_path=crash_path,
        stderr=stderr,
        signature=parse_sanitizer_output(stderr),
    )


def _cov_samples(output: str) -> Sequence[float]:
    """按出现顺序取出所有 ``cov: N``。libFuzzer 的覆盖率是边数，不是百分比。

    两头都要：**第一个**是 ``INITED`` 那一行（喂完种子语料时的边数），
    **最后一个**是跑完时的边数。二者相等就说明这一轮一条新边都没探索到——
    这个指纹此前被丢掉了（原实现只留最后一个数，于是"恒为 1"与"从 1 涨到 600"
    在产物里长得一样）。
    """
    return [float(v) for v in _COV.findall(output or "")]
