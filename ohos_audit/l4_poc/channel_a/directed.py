"""把「到达 sink」变成 fuzzing 的目标 —— 从盲搜改为定向。

## 为什么需要这个

libFuzzer 的目标是**最大化全局覆盖**，而我们要的是**到达某一个特定点**
（静态分析报出来的那个 sink）。这两件事不是一回事，差别在最深的那几层
入口上会被放大到不可逾越：

    Stub::OnRemoteRequest(code, data, reply, ...)
      └─ memberFuncMap_.find(code)      ← 先精确命中一个整数常量
         └─ (this->*memberFunc)(data, reply)
            └─ 目标 sink

从零字节起步去"猜中"那个常量，期望上是 2⁻³² 次尝试。fuzzer 会永远卡在
第一层分发上，然后在熔断里被判"harness 无效"——**而 harness 很可能完全正确**。
这不是参数没调好，是范式错了。

## 两段式

    第一段：目标 = 到达 sink
      把探针插进 sink 的真实实现，编译期展开成 __builtin_trap()
      → libFuzzer 眼里的"崩溃"就等于"到达了目标点"
      → 它的覆盖反馈立刻变成"离 sink 还有多远"的有效信号

    第二段：目标 = 触发真实 bug
      拿第一段捞到的输入当种子，探针展开成空操作
      → 在"已经够得着"的前提下找真正的 sanitizer 崩溃

背后的工作叫 sanitizer-guided fuzzing（ParmeSan, USENIX Security 2020）——
核心洞察正是"把检查本身当作 fuzzing 的优化目标"。本项目架构文档引用的
POC-GYM 也得出同一结论：不做动态可达性验证时，被判"成功"的 PoC 里
71.5% 经人工复核无效，而该工作最终改用 sink 插桩做可达性验证。

## 第一段的副产品比第二段还值钱

"第一段真的崩了" = **harness 确实够得着 sink**。这给了 harness 一个
客观判据——而现在只有"编译过了"这一条，编译通过完全不代表够得着。
第一段跑完没有任何 crash，就该说"harness 够不着目标"，而不是含混的
"耗尽预算"。这正是本项目最在意的那条线：不能让"没做到"看起来像"没有漏洞"。

## 失败时不猜

插桩位置定位不到（``ProbeLost``）、探针编进二进制后丢了
（``verify_probe_present`` 为假）、或编译不过，一律**退回普通 fuzz 并留痕**，
不假装定向成功了。猜错的代价是"探针插到别人身上"，比退化危险得多。
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from ohos_audit.core import CompileUnit, Finding, StepContext

from ..channel_b.instrument import (
    SINK_REACHED,
    insert_probe,
    stage_instrumented_copy,
    verify_probe_present,
)
from ..errors import HarnessInvalid, ProbeLost
from ..sandbox import Executor
from .harness import compile_harness, harness_includes, sanitizers_for

#: 到达 sink 就崩。展开成 trap 而不是 abort()：trap 不依赖 libc，
#: 在只链了 fuzzer 运行时的 harness 里也一定可用。
TRAP = "__builtin_trap()"

#: 找真 bug 那一遍：探针退化成空操作，只留 [SINK_HIT] 打印。
NOOP = "((void)0)"


@dataclass(frozen=True)
class DirectedPlan:
    """两段式 fuzz 的两个二进制，以及它们共用的暂存目录。"""

    reach_binary: str
    bug_binary: str
    staged_root: str
    probe_file: str
    probe_line: int
    #: 非空 = 定向没做成，调用方应退回首段即普通 fuzz，并把这句话记进降级
    reason: str = ""

    @property
    def usable(self) -> bool:
        return not self.reason and bool(self.reach_binary) and bool(self.bug_binary)


def prepare(
    ctx: StepContext,
    finding: Finding,
    harness_source: str,
    harness_dir: str | Path,
    *,
    repo_root: str | None,
    sanitizers: tuple[str, ...] | None = None,
    image: str = "",
    executor: Executor | None = None,
    extra_flags: tuple[str, ...] = (),
    units: tuple[CompileUnit, ...] = (),
    language: str = "cpp",
) -> DirectedPlan:
    """编译出「到达即崩」与「真实检查」两个 harness。

    任何一步做不成都不抛给调用方，而是把 ``reason`` 填上——定向是**增益**，
    不是前提；做不成也要能退回普通 fuzz 继续跑。

    ``extra_flags`` / ``units`` / ``language`` 见 ``compile_harness``：被测
    源码在这两个二进制里同样要按它自己构建系统的预处理器配置展开、按它自己
    的语言编译、缺的兄弟翻译单元同样要补编，否则会出现"首编译过得去、
    定向版过不去"（或反过来）的漂移——同一个 harness，两套编译参数。
    """
    sans = sanitizers or sanitizers_for(finding.cwe)
    out = Path(harness_dir)
    staged = out / "staged"
    name = f"harness_{finding.finding_id[:8]}"

    if not repo_root:
        return _fallback("没有本地仓库根，无法定位并插桩 sink 实现")

    try:
        probe = insert_probe(
            ctx,
            finding.repo,
            finding.sink.file,
            finding.sink.line,
            finding.sink.func,
            repo_root=repo_root,
        )
        stage_instrumented_copy(repo_root, probe, staged)
    except (ProbeLost, OSError) as e:
        return _fallback(f"sink 插桩未能落地：{type(e).__name__}: {e}")

    # 暂存目录必须排在仓库根**之前**：harness 里若写
    # #include "core/foo/bar.cpp"，编译器先搜到的是插桩过的那一份。
    # 顺序规则只有一份定义（``harness_includes``），首编译与这里共用它——
    # 两处各写一套的下场是"定向阶段搜得到、首编译搜不到"这种静默漂移。
    includes = harness_includes(repo_root, str(staged))

    reach_ok, reach_bin, reach_err = compile_harness(
        harness_source, out, f"{name}_reach", sanitizers=sans,
        include_dirs=includes, defines={f"{SINK_REACHED}()": TRAP},
        ctx=ctx, image=image, executor=executor, extra_flags=extra_flags,
        units=units, language=language,
    )
    if not reach_ok:
        return _fallback(f"到达版 harness 编译失败：{reach_err[-600:]}")

    # 探针丢失与"没打中"必须分开（通道 B 已立的规矩）：
    # 探针没进二进制时，第一段的"没崩溃"什么都说明不了。
    if not verify_probe_present(reach_bin):
        return _fallback(
            "探针没编进二进制：sink 的实现没有随 harness 一起编译"
            "（harness 可能只 include 了声明，或实现另在别的翻译单元里）"
        )

    bug_ok, bug_bin, bug_err = compile_harness(
        harness_source, out, f"{name}_bug", sanitizers=sans,
        include_dirs=includes, defines={f"{SINK_REACHED}()": NOOP},
        ctx=ctx, image=image, executor=executor, extra_flags=extra_flags,
        units=units, language=language,
    )
    if not bug_ok:
        return _fallback(f"检查版 harness 编译失败：{bug_err[-600:]}")

    return DirectedPlan(
        reach_binary=reach_bin,
        bug_binary=bug_bin,
        staged_root=str(staged),
        probe_file=probe.file,
        probe_line=probe.line,
    )


def require_usable(plan: DirectedPlan) -> None:
    """调用方想走定向路径时用它把关；不可用则抛，由调用方决定怎么退。"""
    if not plan.usable:
        raise HarnessInvalid(f"定向 fuzz 不可用：{plan.reason}")


def _fallback(reason: str) -> DirectedPlan:
    return DirectedPlan(
        reach_binary="", bug_binary="", staged_root="",
        probe_file="", probe_line=0, reason=reason,
    )
