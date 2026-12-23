"""L4 主入口与循环：双通道 PoC 验证。

全系统唯一一个必须写成循环的地方。三条控制性质写错任何一条都会出问题：
  1. 判据通过 → 进稳定性验证（而不是直接成功）
  2. 超次数   → 显式 give_up（绝不返回 success）
  3. 其余     → 按通道回到各自入口重试
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from ohos_audit.core import (
    FALLBACK_FLAKY,
    FALLBACK_GIVE_UP,
    FALLBACK_KERNEL_NO_POC,
    FALLBACK_LLM_CALL_FAILED,
    FALLBACK_LLM_UNAVAILABLE,
    FALLBACK_NO_POC,
    FALLBACK_POC_INPUT_INSUFFICIENT,
    FALLBACK_POC_SHAPE,
    IMPACT_FLAKY,
    IMPACT_KERNEL,
    IMPACT_LLM_CALL_FAILED,
    IMPACT_LLM_UNAVAILABLE,
    IMPACT_POC_INPUT_INSUFFICIENT,
    IMPACT_POC_SHAPE,
    BuildError,
    BuildService,
    Channel,
    CompileConfig,
    CompileUnit,
    ContextBundle,
    Decision,
    DegradationLog,
    DifferentialVerdict,
    DualVersionSample,
    DualVersionSamples,
    Finding,
    HarnessDifferential,
    Instrument,
    LLMClient,
    LLMError,
    PoCResult,
    PoCShape,
    PoCStatus,
    SandboxError,
    Signature,
    SignatureCheck,
    StepContext,
    StepMetrics,
    StepResult,
    TriageVerdict,
    estimate_tokens,
    is_kernel_repo,
    make_result,
    read_function,
)

from .channel_a.corpus import build_dictionary, find_seed_corpora, write_dictionary
from .channel_a.differential import check_harness_differential, reroot_units
from .channel_a.directed import prepare
from .channel_a.fuzz import CrashReport, FuzzOutcome, run_fuzzer
from .channel_a.harness import (
    OPT_LEVEL,
    compile_harness,
    generate_harness,
    harness_language,
    require_compiled,
    sanitizers_for,
)
from .channel_a.signature import (
    accepted_errors,
    compare_signature,
    error_type_accepted,
    expected_signature,
)
from .channel_a.symbols import locate_definitions, render_hint, unresolved_symbols
from .channel_b.carrier import build_poc_carriers
from .channel_b.differential import check_differential
from .channel_b.generate import generate_poc
from .channel_b.instrument import insert_probe
from .channel_b.variants import build_variants
from .dispatch import dispatch, shape_of
from .errors import HarnessInvalid, MockedSink, ProbeLost
from .impact import (
    ImpactEvidence,
    check_impact,
    impact_from_signature,
    impact_kind,
    render,
)
from .repair import build_feedback, next_status
from .sandbox import Executor, container_path, run_in_sandbox
from .schema import AttemptRecord, Attempts, AttemptTrace, PoCResults, PoCSource
from .stability import signature_of, verify_stability

LAYER = "L4"
STAGE = "poc"

#: 内核与驱动仓库的判据本体在 ``core.schemas.is_kernel_repo``（此处从 core
#: 引入，见 imports）。上移的理由：L2 要给内核仓换一条静态分析路径，
#: 两边必须用<b>同一份前缀表</b>——各自维护会漂移成"L2 认定为内核仓、
#: L4 不认定"，而这只在跑批时才以"某些 finding 既没 PoC 也没静态分析"的形式暴露。
#: 内核态"稳定可复现 PoC"需要可引导镜像 + 匹配驱动 + 可重现时序，
#: 工程量与用户态不在同一量级，且最容易退化成不计分的 panic，故显式放弃。

#: SINK_HIT 探针没插上 → 判据退化为纯差分。差分是主判据，但少了"路径确实经过 sink"
#: 这一重证据，必须在报告里看得见（静默退化是本层最该避免的失败）。
FALLBACK_SINK_UNVERIFIED = "sink_probe_unavailable"
IMPACT_SINK_UNVERIFIED = (
    "SINK_HIT 探针未生效，判定只依据行为差分；打中根因的证据弱于有探针的情形"
)

#: 定向 fuzz 没启用 → 退回普通（盲搜）fuzz。
#:
#: 第一性：盲搜在深入口上基本等于必败（要先猜中一个整数常量才谈得上走到
#: 目标函数），所以"这次其实是盲搜"必须进报告——否则"没找到 PoC"会被
#: 读成"这个漏洞不存在"，而真实原因可能是我们压根没搜到地方。
FALLBACK_DIRECTED_UNAVAILABLE = "directed_fuzz_unavailable"
IMPACT_DIRECTED_UNAVAILABLE = (
    "本次 fuzzing 未启用定向引导（退化为盲搜），在需要先命中协议常量的深入口上"
    "大概率够不到目标函数；其未产出 PoC 不能作为「该漏洞不存在」的证据"
)

#: ★ 已移除（M1 × M2 合并裁决）：``FALLBACK_SIGNATURE_ANCHOR_MISSING`` /
#: ``IMPACT_SIGNATURE_ANCHOR_MISSING`` 曾在此处定义，由一条"只记不拦"的守卫
#: 在 ``verify_finding`` 里发射，描述"sink 没有函数名 ⇒ 签名比对降级"。
#: 合并后该条件由 M1 的输入闸门 ``_poc_input_gap`` 统一拦截（同一条件，
#: 但直接 give_up 而不是继续烧预算），故这条降级码不再有任何发射点——
#: 留着一个永不发射的降级码，本身就是本项目最痛的那类假证据（报告里
#: 看不出"没做到"与"做到了"的差别）。
#:
#: 概念本身没有丢：位置锚点不全的**留痕**仍在 ``channel_a/signature.py`` 的
#: ``ANCHOR_INCOMPLETE``——那条路径服务于 ``compare_signature``，在期望签名
#: 有函数名、而实际栈帧未符号化时照常写入 ``detail``。

#: 归入"模型侧失败"的异常：调用没打通，或打通了但返回物不可用。
#:
#: 第一性：这两件事对 L4 的后果完全相同 —— **编译与执行从未发生**。
#: 而它们与编译失败的排查方向相反（一个查模型/配置，一个查目标仓库），
#: 所以在这里就分成两条路，而不是等报告出来再靠人猜。
_MODEL_SIDE_FAILURE: tuple[type[BaseException], ...] = (LLMError, ValidationError)


@dataclass
class Services:
    """L4 的外部依赖，全部由编排层注入。

    层内不 import 其他层的实现，所以构建服务、LLM、执行器都从这里进——
    这也是 L4 能在没有容器、没有模型的环境里被单测的原因。
    """

    llm: LLMClient | None = None
    #: 没有模型时的具名原因（``unavailable_reason`` 的产物，见 core.llm）。
    #:
    #: 第一性：``llm is None`` 是四个修法完全不同的故障的并集——没配凭据、
    #: 没装 langchain、模型名错、配额/网络——它们在本层的行为一模一样
    #: （通道 A 生成不出 harness、通道 B 直接抛），不带上原因的话报告里
    #: 只剩"L4 全 give_up"这一个既真又没用的结论。编排层构造 LLM 失败时
    #: 把原因塞在这里，``run`` 开跑即记一条整层降级；调用方自己没提供模型
    #: （单测、离线跑）时留空，不误报。
    llm_unavailable_reason: str = ""
    build: BuildService | None = None
    executor: Executor | None = None
    #: finding_id → (fix^ , fix)。由 L5 的公告库给出，L4 自己造不出来。
    commits: dict[str, tuple[str, str]] = field(default_factory=dict)
    #: finding_id → (fix^ 快照, fix 快照)。与 commits 同源并按完整 SHA 校验。
    source_roots: dict[str, tuple[str, str]] = field(default_factory=dict)
    #: 仓库名 → 本地检出路径。缺省用 workspace.repos/<repo>。
    repo_roots: dict[str, str] = field(default_factory=dict)
    contexts: dict[str, ContextBundle] = field(default_factory=dict)
    #: finding → 该 finding 的源文件在**它自己的构建系统里**的预处理器配置
    #: （``core.CompileConfig``）。缺省 None = 没有编译参数可用（广度档、
    #: 或 L1 未跑）——那是"缺配置"，如实不带 flag，不编一份通用参数糊上去。
    #:
    #: 为什么由编排层注入而不是 L4 自己去读 compdb：compdb 是 L1 的产物，
    #: 而"读别的层的产物"这件事在 L4 只有 ``BuildService`` 这一个既有入口；
    #: 直接按目录约定去翻文件会让 L4 依赖 L1 的落盘布局。见
    #: ``l1_build.context.compile_config``。
    compile_config: Callable[[Finding], CompileConfig | None] | None = None
    #: finding → 同仓里**其它**翻译单元（``core.CompileUnit``）。与
    #: ``compile_config`` 同源（L1 的 compdb），只是它给的是"这一个文件怎么编"，
    #: 这里给的是"这个仓还有哪些文件、各自怎么编"。
    #:
    #: 为什么需要：目标函数引用的东西大半不在它自己那个文件里，而把它们
    #: ``#include`` 进来在无 include guard 的仓里会撞 ``redefinition``。
    #: 补编再链接是真实构建一直在做的事。缺省空元组 = 只走单翻译单元老路。
    compile_units: Callable[[Finding], tuple[CompileUnit, ...]] | None = None
    image: str = ""
    #: §L1 判据 3 的样本：每次通道 B 的 fix^/fix 双版本构建各记一条。
    #:
    #: 收集点放在这里（而不是让 L7 事后去翻 attempt 记录）是因为判定
    #: 只有通道 B 做得出来——``build_variants`` 手里同时有两侧的
    #: ``BuildResult``，而"两侧都真的建出二进制、且建的是不同提交"
    #: 这条判定在它内部已经执行（失败即抛 ``BuildError``）。
    #: 这里只把它的结论转成一条可计数的样本，不重新判定一遍。
    dual_version: list[DualVersionSample] = field(default_factory=list)
    # Strict mode requires a real product-entry replay supplied by the host integration.
    product_entry_check: Callable[[Finding, str], tuple[bool, str]] | None = None

    def repo_root(self, repo: str) -> str:
        return self.repo_roots.get(repo, "")


@dataclass
class _Attempt:
    """一次迭代的全部产物，供状态机与落盘使用。"""

    passed: bool
    record: AttemptRecord
    rerun: Callable[[], Any] | None = None
    evidence: dict[str, Any] = field(default_factory=dict)
    impact: ImpactEvidence | None = None
    files: dict[str, str] = field(default_factory=dict)
    #: 需要逐字节原样落盘的产物（crash input）。走文本会把它毁掉 ——
    #: 通道 A 的 PoC 就是那个 crash input，不是旁边的 harness 源码。
    binaries: dict[str, str] = field(default_factory=dict)
    #: 判据那一次的签名，稳定性验证的第一项（只比对复跑会漏掉一次性 flaky）
    signature: str = ""


def record_llm_absence(
    log: DegradationLog, deps: Services, *, has_work: bool
) -> None:
    """「有活干却没有模型」时记一条**整层**具名降级。

    第一性：本层两条通道都要模型（A 写 harness、B 写触发代码），没有模型时
    逐条 finding 各自 give_up，账本里是 N 条同形的"模型调用失败/编译没发生"，
    读起来像"这 N 条各自有问题"，而真相是"这一层根本没接上模型"。记一条
    整层的、带原因的降级，让报告能一眼分清"逐条判定失败"与"整层从未开工"。
    只在真有验证对象（``has_work``）时记：没有验证对象的跑批里，缺模型没有代价。

    顺序版（``run``）与 langgraph 版（``_node_l4_join``）共用这一处 ——
    两条引擎各写一份的话，"记没记、记在哪"迟早会漂开，而这两条路径的
    降级账本必须逐条一致。
    """
    if has_work and deps.llm is None and deps.llm_unavailable_reason:
        log.record(
            error=f"L4 未接入 LLM（{deps.llm_unavailable_reason}）",
            fallback=FALLBACK_LLM_UNAVAILABLE,
            impact=IMPACT_LLM_UNAVAILABLE,
            stage="gen_harness",
        )


def _verify_all(
    ctx: StepContext,
    ordered: list[tuple[int, Finding]],
    deps: Services,
    log: DegradationLog,
) -> dict[int, tuple[PoCResult, AttemptTrace]]:
    """按 ``l4.max_concurrency`` 逐条验证，返回值按**原索引**对齐。

    第一性：这一层的墙钟几乎全花在等模型上——实测单次 ``gen_harness`` 154s，
    而一次沙箱执行只有 0.2～2.6s。它是 I/O 密集而不是 CPU 密集，串行跑
    等于把等模型的时间一条条排队。

    并发是安全的，而且不是"大概安全"，逐项有据：
      · ``DegradationLog`` 自带锁（其 docstring 即写明"fan-out 时并行跑"）；
      · ``MetricsRecorder`` 落盘在锁内；
      · 沙箱是 ``docker run --rm`` 且<b>不带</b> ``--name``，容器名由 runtime 生成；
      · ``CachedLLM`` 的缓存文件写入受 ``_CACHE_WRITE_LOCK`` 保护；
      · ``ctx.store.put_json`` 只在本函数返回**之后**由 ``run`` 调用，
        不在并发区内；
      · ``_emit_poc`` 每条 finding 只写自己的 ``poc/<finding_id>/``；
      · 单条 finding 的任何异常由 ``verify_finding`` 自己的两条 ``except``
        兜住（模型侧一条、其余一条），所以不存在"一条炸掉整批"。
    仍然共享的只有 ``deps.dual_version`` 这一个 list 的 ``append``——
    CPython 下是原子操作。

    结果按索引装回字典而不是按完成顺序追加：产物里 finding 的顺序必须与
    L3 给的顺序一致，否则下游按位置做的 join 会错位。
    """
    workers = min(ctx.cfg.l4.max_concurrency, len(ordered))
    if workers <= 1:
        return {
            index: verify_finding(ctx, finding, deps, log)
            for index, finding in ordered
        }
    done: dict[int, tuple[PoCResult, AttemptTrace]] = {}
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {
            pool.submit(verify_finding, ctx, finding, deps, log): index
            for index, finding in ordered
        }
        for future in as_completed(futures):
            done[futures[future]] = future.result()
    return done


def run(
    ctx: StepContext,
    findings: list[Finding],
    verdicts: list[TriageVerdict] | None = None,
    deps: Services | None = None,
) -> StepResult:
    """对 L3 确认的 finding 逐条生成并验证 PoC。

    ``verdicts`` 为空时不产出任何 PoC —— 没有 L3 的确认就没有验证对象。
    产出 PoCResult 列表 → L5/L6/L7。

    本层<b>不</b>回填 ``confirmed_by_execution``。回填是 L4→L3 的跨层数据回边，
    实现在编排层 ``graph/pipeline.py::_collect_l4``（调 ``l3_triage.backfill``）——
    架构守卫禁止 ``l4_poc`` import ``l3_triage``。这里只产执行结果，
    至于是不是"跑通的 PoC 推翻了 L3 的剪枝"，由编排层据结果判定。
    """
    deps = deps or Services()
    targets = confirmed(findings, verdicts or [], mode=ctx.cfg.audit_mode)
    started = time.perf_counter()
    # Spend the model budget on findings that can reach an executable oracle
    # before generating single-version source drafts. Restore the original
    # finding order in artifacts so downstream joins remain stable.
    ordered = sorted(
        enumerate(targets),
        key=lambda entry: (_verification_priority(entry[1], deps), entry[0]),
    )
    completed: dict[int, tuple[PoCResult, AttemptTrace]] = {}

    with ctx.step_scope(LAYER, STAGE) as log:
        record_llm_absence(log, deps, has_work=bool(targets))
        completed.update(_verify_all(ctx, ordered, deps, log))
        if not targets and findings:
            log.record(
                error=f"{len(findings)} 条 finding 全部被 L3 剪掉",
                fallback=FALLBACK_NO_POC,
                impact="本层无验证对象，报告中不出现任何 PoC",
            )

    results = [completed[index][0] for index in range(len(targets))]
    traces = [completed[index][1] for index in range(len(targets))]
    artifacts: dict[str, str] = {}
    if results:
        artifacts["poc_results"] = ctx.store.put_json(
            PoCResults(items=results), "l4_poc_results"
        )
    if traces:
        artifacts["attempts"] = ctx.store.put_json(
            Attempts(items=traces), "l4_attempts"
        )
    if deps.dual_version:
        # §L1 判据 3 的原始样本落盘。空集不落盘：没有通道 B 就没有双版本
        # 构建，"这份报告没有这个数"比"这个数是 100%"诚实得多——后者会被
        # 读成"构建全成了"。（判据本身的算法在 core.dual_version_rate，
        # 由 L7 拿着这份样本调用。）
        artifacts["dual_version_samples"] = ctx.store.put_json(
            DualVersionSamples(items=deps.dual_version), "l4_dual_version_samples"
        )

    return make_result(
        ctx,
        layer=LAYER,
        stage=STAGE,
        artifacts=artifacts,
        metrics=StepMetrics(
            wall_time_s=round(time.perf_counter() - started, 3),
            peak_rss_mb=0.0,
            extra=_summary(results),
        ),
    )


def _verification_priority(finding: Finding, deps: Services) -> int:
    """Give scarce model calls to executable comparisons before draft-only work."""
    roots = deps.source_roots.get(finding.finding_id, ())
    if finding.finding_id in deps.commits and len(roots) == 2 and all(roots):
        return 0
    if dispatch(finding) is Channel.A_FUZZING:
        return 1
    return 2


def confirmed(
    findings: list[Finding], verdicts: list[TriageVerdict], *, mode: str = "strict"
) -> list[Finding]:
    """标准档让 L2 候选接受动态检验；严格档保留 L3 的入口剪枝。"""
    if mode == "standard":
        return list(findings)
    keep = {v.finding_id for v in verdicts if v.decision is not Decision.DROP}
    return [f for f in findings if f.finding_id in keep]


def rebuild_poc_artifact(
    ctx: StepContext,
    finding: Finding,
    deps: Services,
    poc: PoCResult,
    *,
    source_root: str,
    workdir: str | Path,
    opt_level: str = OPT_LEVEL,
) -> tuple[bool, str, str]:
    """把这条 PoC 的**执行产物**在另一棵源码树上重建，返回 ``(成功, 二进制, 错误)``。

    ## 为什么 L6 不能靠 L1 的构建服务做这件事

    L6 验证补丁的流程是"打补丁 → 编译 → 用原判据复跑补丁后的二进制"。它
    默认走 ``BuildService``——那建的是**仓库自己的产品**。而通道 A 的判据
    跑在一个 harness 二进制上：仓库的产品与它既不是同一个程序，也未必存在
    （广度档压根没有构建）。所以拿仓库产品的"没崩"去说 PoC 被修掉了，
    证明的其实是另一件事。

    这条通道里唯一知道"当初那份 harness 长什么样"的地方是产物目录
    （``poc_dir``，``_emit_poc`` 写的），所以重建就在这里做：读出当初那份
    harness 源码，按**同一批参数**编到新的源码根上。

    ## 参数必须与原判据一致，否则"没崩"可以来自换了个程序

    sanitizer 取 ``sanitizers_for(poc.cwe)``（与原判据同源），语言取 harness
    落盘时的后缀（``_emit_poc`` 按语言命名，见 ``_channel_a``），``-I`` 指到
    新的源码根，兄弟翻译单元按相对路径**重挂**过去（``reroot_units``：直接
    用原树里的绝对路径会把旧树的实现链进来，于是"补丁后仍崩"——错杀）；
    只搬与路径无关的宏开关（``CompileConfig.macro_flags``），路径类开关指向
    的是工作区检出，搬进快照树里会让声明混在一起且编译照样成功。

    ``source_root`` 不存在、``poc_dir`` 缺失、harness 源码不在目录里时返回
    失败并说明原因 —— 调用方（L6）据此判 ``compile_failed``，**不能**在
    重建不出产物时退回"没有崩溃报告所以补丁通过了"。

    ``opt_level`` 只在补丁复核时被覆盖（见 ``harness.CORROBORATION_OPT_LEVEL``）：
    同一个判据在两个优化档上跑，"不崩"才算数。

    **只适用于通道 A。** 通道 B 的判据载体是仓库产品本身（``poc_dir`` 里没有
    harness），对它调用本函数必然失败——分流由 ``l6_patch.verify`` 负责，
    见那里的 ``_rebuilds_poc_artifact``。
    """
    if not source_root or not Path(source_root).is_dir():
        return False, "", f"补丁后的源码根不存在：{source_root or '（空）'}"
    if not poc.poc_dir:
        return False, "", "PoCResult 没有 poc_dir，无从取出当初那份 harness"

    poc_root = (Path(ctx.workspace.run_dir) / poc.poc_dir).resolve()
    if not poc_root.is_relative_to(Path(ctx.workspace.run_dir).resolve()) or not poc_root.is_dir():
        return False, "", f"PoC 目录不存在或越界：{poc.poc_dir}"

    harness = next(
        (poc_root / name for name in ("harness.c", "harness.cpp") if (poc_root / name).is_file()),
        None,
    )
    if harness is None:
        return False, "", f"{poc.poc_dir} 里没有 harness 源码（harness.c / harness.cpp）"

    language = "c" if harness.suffix == ".c" else "cpp"
    config = _compile_config(deps, finding)
    units = reroot_units(
        _compile_units(deps, finding), deps.repo_root(finding.repo), source_root
    )
    return compile_harness(
        harness.read_text(encoding="utf-8"),
        workdir,
        "harness_patched",
        sanitizers=sanitizers_for(poc.cwe or finding.cwe),
        include_dirs=(source_root,),
        extra_flags=config.macro_flags if config else (),
        language=language,
        units=units,
        ctx=ctx,
        image=deps.image,
        executor=deps.executor,
        opt_level=opt_level,
    )


def _poc_input_gap(finding: Finding) -> str:
    """通道 A 的输入闸门：这条 finding 能不能构造出**可锚定**的期望签名？

    第一性：通道 A 的判据不是"程序崩了"，而是"崩在我们指的那个 sink 上"
    （见 ``channel_a/signature.py`` 开篇）。判定这件事靠期望签名
    ``Signature(error_type, func, line)``——其中 ``func`` 是**唯一的函数级锚点**，
    ``line`` 只是 ±容差的辅助。``sink.func`` 为空时，这条签名的函数半段是空的：

      · ``compare_signature`` 直接跳过函数名比对，只剩"错误类型对 + 行号在
        容差内"。同一文件里任何一处同类崩溃都会被认成打中了 sink——锚不住。
      · 定向 fuzz（本层把"到达 sink"变成优化目标的那套机制）需要把探针插进
        ``sink.func`` 的实现；没有函数名连探针都插不进去（``insert_probe``
        抛 ``ProbeLost``），只能退化成盲搜。
      · harness 生成也没法把调用瞄准一个函数，只能漫无目的地喂输入。

    于是这种输入**渡不过判据**，却会老老实实烧掉 ``max_poc_attempts`` 次
    fuzz 预算（真实语料上 56 条全 give_up，账本里却看不出"是输入不合法"）。

    ★ 判据<b>刻意不</b>用 ``path_complete`` / ``path`` 是否为空：``missing-null-test``
    一类问题类查询天生没有数据流路径（source == sink），``path_complete=False``
    对它完全正常，拿它当闸门会把一整类合法 finding 误杀。闸门只问一件事——
    **能不能构造出可锚定的期望签名**。

    通道 B 不走这个闸门：它的判据是 fix^/fix 两版行为差分（SINK_HIT 只是增强），
    没有函数名时 ``_probe_for`` 已经如实退化为纯差分，仍有可能验证成功。

    返回非空字符串 = 输入不足的原因（进降级账本）；空串 = 可以继续。
    """
    if not finding.sink.func:
        return (
            f"sink 没有函数名（{finding.sink.file}:{finding.sink.line}）："
            "期望签名锚不到具体函数，定向 fuzz 插不进探针、harness 也无从瞄准"
        )
    if not finding.sink.file:
        return f"sink 没有文件（行 {finding.sink.line}，函数 {finding.sink.func}）：无法定位"
    return ""


def _hardcoded_impact_proof(files: dict[str, str]) -> bool:
    """Reject an obvious fixed IMPACT_PROOF line with no runtime value."""
    for body in files.values():
        for marker in re.finditer(r"IMPACT_PROOF:", body):
            start = body.rfind(";", 0, marker.start()) + 1
            end = body.find(";", marker.start())
            statement = body[start:end if end >= 0 else marker.start() + 400]
            without_literals = re.sub(r'"(?:\\.|[^"\\])*"', '""', statement)
            dynamic = set(re.findall(r"[A-Za-z_]\w*", without_literals)) - {
                "std", "endl", "cout", "cerr", "printf", "fprintf", "puts",
            }
            if not dynamic:
                return True
    return False


def _unsafe_registration_volume(files: dict[str, str]) -> bool:
    """Guard the obvious high-volume observer loops in unexecuted CWE-20 drafts."""
    for body in files.values():
        for match in re.finditer(r"\b(?:const\s+)?(?:int|size_t|uint32_t)\s+\w+\s*=\s*(\d{4,})\s*;", body):
            if int(match.group(1)) > 256:
                return True
        for match in re.finditer(r"\bfor\s*\([^;]*;[^;]*<\s*(\d+)\s*;", body):
            if int(match.group(1)) > 256:
                return True
    return False


def _single_version_candidate(
    ctx: StepContext, finding: Finding, deps: Services,
    result: PoCResult, trace: AttemptTrace, log: DegradationLog,
) -> tuple[PoCResult, AttemptTrace]:
    """Save a real-source PoC draft when there is no fix version to compare."""
    if deps.llm is None:
        raise SandboxError("缺少 LLM，无法生成单版本 PoC 候选")
    source: PoCSource = generate_poc(
        ctx, finding, context_for(ctx, finding, deps), deps.llm,
        single_version=True,
    )
    if not source.files or not source.build_script.strip():
        raise BuildError("模型未给出触发源码和 build.sh")
    if _hardcoded_impact_proof(source.files):
        raise BuildError("模型把 IMPACT_PROOF 写成固定字符串，缺少运行时观测")
    if finding.cwe == "CWE-20" and _unsafe_registration_volume(source.files):
        raise BuildError("观察者注册次数超过 256，不能保存高内存压力草案")
    root = Path(ctx.workspace.run_dir) / "poc" / finding.finding_id
    root.mkdir(parents=True, exist_ok=True)
    for name, body in source.files.items():
        (root / Path(name).name).write_text(body, encoding="utf-8")
    script = root / "build.sh"
    script.write_text(source.build_script, encoding="utf-8")
    script.chmod(0o755)
    (root / "status.json").write_text(json.dumps({
        "finding_id": finding.finding_id,
        "status": "unverified",
        "reason": "没有修复版本；源码已生成，尚未构建或执行",
    }, ensure_ascii=False, indent=2), encoding="utf-8")
    (root / "README.md").write_text(
        f"# 单版本 PoC 候选 — {finding.finding_id}\n\n"
        f"CWE: {finding.cwe}\n\n"
        "仅生成触发源码；尚未构建、执行或确认漏洞。"
        "需在隔离的目标环境复核调用可达性、影响证明及补丁前后差异。\n\n"
        f"预期影响断言：{source.impact_assertion}\n",
        encoding="utf-8",
    )
    log.record(
        error="缺少修复版本，仅生成单版本 PoC 源码；尚未执行验证",
        fallback="single_version_poc_unverified",
        impact="该 PoC 只能作为候选结论，不计入已验证漏洞或补丁数量",
        repo=finding.repo,
        stage="gen_poc",
    )
    trace.attempts.append(AttemptRecord(
        attempt=1, compiled=False,
        feedback="源码已生成；无修复版本，未执行差分验证",
    ))
    return result.model_copy(update={
        "status": PoCStatus.UNVERIFIED,
        "attempts": 1,
        "poc_dir": str(root.relative_to(ctx.workspace.run_dir)),
    }), trace


def verify_finding(
    ctx: StepContext,
    finding: Finding,
    deps: Services | None = None,
    log: DegradationLog | None = None,
) -> tuple[PoCResult, AttemptTrace]:
    """单条 finding 的完整闭环：生成 → 执行 → 判据 → 稳定性。"""
    deps = deps or Services()
    log = log if log is not None else ctx.degradations
    channel = dispatch(finding)
    shape = shape_of(finding)
    max_attempts = ctx.cfg.l4.max_poc_attempts
    attempt_fn = _channel_a if channel is Channel.A_FUZZING else _channel_b

    trace = AttemptTrace(finding_id=finding.finding_id, channel=channel.value)
    result = PoCResult(
        finding_id=finding.finding_id,
        # CWE 必须落进产物：L6 复跑补丁后二进制时按它取可接受的错误类型集合。
        # 不填的话那条判据只能退回"只认 expected_signature 里那一种"，
        # 于是一个 CWE 下有多种合法 sanitizer 类型的情形会被误判为"没触发"。
        cwe=finding.cwe,
        channel=channel,
        shape=shape,
        status=PoCStatus.UNVERIFIED,
    )
    if shape is not PoCShape.UNIT:
        # 形态不是通道的别名：一条 IPC/SA 上的越界读走通道 A（签名 oracle），
        # 但它<b>需要</b>形态 2 才能证明真实调用者关系；一条提权类走通道 B，
        # 需要形态 3 才能跨权限边界。本工具实际只能交付形态 1（单元级）。
        # 不说出来的后果是"优先形态 1"这条资源分配在报告里无从检验，
        # 读者会把单元级 PoC 读成"这就是应有的形态"。
        log.record(
            error=f"该 finding 需要形态 {shape.value}，本工具只能交付单元级",
            fallback=FALLBACK_POC_SHAPE,
            impact=IMPACT_POC_SHAPE,
            repo=finding.repo,
            stage="poc_shape",
        )

    if is_kernel_repo(finding.repo):
        log.record(
            error=f"内核态仓库：{finding.repo}",
            fallback=FALLBACK_KERNEL_NO_POC,
            impact=IMPACT_KERNEL,
            repo=finding.repo,
        )
        return result.model_copy(update={"status": PoCStatus.GIVE_UP}), trace

    if channel is Channel.A_FUZZING and (gap := _poc_input_gap(finding)):
        # 闸门放在循环**之前**：这类输入注定渡不过判据，放进 _loop 只会
        # 把 max_poc_attempts 次 fuzz 预算烧干净，最后给出一条与"试过、
        # 没成功"同形的 give_up。记一条具名降级再 give_up，账本与报告里
        # 就能把"输入不合法"和"验证过但没成功"分开——这正是本项目的
        # 第一原则：降级必须具名。（通道 B 不走这里，理由见 _poc_input_gap。）
        #
        # ★ 合并说明（M1 × M2 冲突的裁决）：M2 在此处曾另设一条只记不拦的
        # 守卫（``anchor_incomplete(expected_signature(...))`` → 记
        # ``signature_anchor_missing`` 后照常进 ``_loop``）。两者判的是
        # **同一个条件**（``expected_signature`` 把 ``sink.func`` 原样带出，
        # 所以 ``not expected.func`` ⟺ ``not finding.sink.func``），但处置相反。
        # 裁决保留本闸门，理由有二：
        #   1. M2 的降级只描述了**判据**变弱，没描述**瞄准**已经失效——
        #      没有函数名时 ``insert_probe`` 插不进探针，定向 fuzz 退化成盲搜，
        #      5 次预算在一个 5761 行的文件里碰不到 sink。放宽判据救不回瞄准。
        #   2. 真实语料 56/56 都是这一形态，只记不拦等于把 280 次注定失败的
        #      尝试写进账本，读者仍分不出"试过"与"没试"。
        # M2 在 ``channel_a/signature.py`` 的符号化/降级留痕（``symbolized`` /
        # ``raw_frame`` / ``ANCHOR_INCOMPLETE``）全部保留——那条路径服务于
        # ``compare_signature``，在期望签名**有**函数名而实际栈帧无符号时仍然生效。
        log.record(
            error=gap,
            fallback=FALLBACK_POC_INPUT_INSUFFICIENT,
            impact=IMPACT_POC_INPUT_INSUFFICIENT,
            repo=finding.repo,
            stage="gen_harness",
        )
        return result.model_copy(update={"status": PoCStatus.GIVE_UP}), trace

    try:
        if channel is Channel.B_DIFFERENTIAL and finding.finding_id not in deps.commits:
            return _single_version_candidate(ctx, finding, deps, result, trace, log)
        return _loop(ctx, finding, deps, log, result, trace, attempt_fn, max_attempts)
    except _MODEL_SIDE_FAILURE as e:
        # 模型侧失败单独一条路：它和"编译失败"是两种东西，混记的后果是
        # 报告读反 —— 一个 harness 都没生成出来的 finding 会被读成
        # "生成的 harness 编译不过"，排查方向从"模型不可用"偏到"仓库头文件"。
        # ValidationError 也归这里：调用发生了，但返回物不可用，编译同样没开始。
        log.record(
            error=f"{type(e).__name__}: {e}",
            fallback=FALLBACK_LLM_CALL_FAILED,
            impact=IMPACT_LLM_CALL_FAILED,
            repo=finding.repo,
            stage="gen_harness" if attempt_fn is _channel_a else "build_both",
        )
        trace.attempts.append(
            AttemptRecord(attempt=len(trace.attempts) + 1, compiled=False,
                          llm_error=f"{type(e).__name__}: {e}")
        )
        return result.model_copy(
            update={"status": PoCStatus.GIVE_UP,
                    "attempts": max(len(trace.attempts), 1)}
        ), trace
    except Exception as e:
        # 单条 finding 的任何意外都不许带走整批 —— 但必须留痕，不能静默吞掉。
        # 这里剩下的是**非模型、非编译**的意外（本层缺陷、外部服务怪返回）。
        # 关键在于：它也不许写进 compiled_errors，否则同样是在把缺口
        # 记成另一种东西。
        log.record(
            error=f"{type(e).__name__}: {e}",
            fallback=FALLBACK_GIVE_UP,
            impact="该 finding 拿不到可执行验证，报告中只能标注未验证",
            repo=finding.repo,
        )
        trace.attempts.append(
            AttemptRecord(attempt=len(trace.attempts) + 1, compiled=False,
                          unexpected_error=f"{type(e).__name__}: {e}")
        )
        return result.model_copy(
            update={"status": PoCStatus.GIVE_UP,
                    "attempts": max(len(trace.attempts), 1)}
        ), trace


def _loop(
    ctx: StepContext,
    finding: Finding,
    deps: Services,
    log: DegradationLog,
    result: PoCResult,
    trace: AttemptTrace,
    attempt_fn: Callable[..., _Attempt],
    max_attempts: int,
) -> tuple[PoCResult, AttemptTrace]:
    """判据 → 稳定性 → 修复回灌的循环本体。"""
    feedback = ""
    for attempt in range(1, max_attempts + 1):
        outcome = attempt_fn(ctx, finding, deps, feedback, attempt)
        trace.attempts.append(outcome.record)
        status = next_status(attempt, max_attempts, outcome.passed)
        if status is PoCStatus.VERIFIED:
            return _finalize(ctx, finding, result, outcome, log, attempt), trace
        if route_after_check(status, attempt, max_attempts) == "give_up":
            return result.model_copy(
                update={"status": PoCStatus.GIVE_UP, "attempts": attempt}
            ), trace
        feedback = build_feedback(outcome.record)

    return result.model_copy(
        update={"status": PoCStatus.GIVE_UP, "attempts": max_attempts}
    ), trace


# ---------------------------------------------------------------- 判据通过之后


def _finalize(
    ctx: StepContext,
    finding: Finding,
    result: PoCResult,
    outcome: _Attempt,
    log: DegradationLog,
    attempt: int,
) -> PoCResult:
    """稳定性验证 + 落盘。判据通过不等于 verified，N 次一致才算。"""
    stable, runs, signatures = verify_stability(
        ctx, outcome.rerun or (lambda: ""), ctx.cfg.l4.poc_stable_runs,
        first=outcome.signature,
    )
    status = (
        PoCStatus.VERIFIED if outcome.evidence.get("product_entry_verified")
        else PoCStatus.CRASH_OBSERVED if result.channel is Channel.A_FUZZING
        else PoCStatus.VERIFIED
    ) if stable else PoCStatus.FLAKY
    if not stable:
        log.record(
            error=f"签名不一致：{signatures}",
            fallback=FALLBACK_FLAKY,
            impact=IMPACT_FLAKY,
            repo=finding.repo,
        )

    poc_dir = _emit_poc(ctx, finding, outcome, status, runs)

    return result.model_copy(
        update={
            "status": status,
            "attempts": attempt,
            "stable_runs": runs,
            "poc_dir": poc_dir,
            "impact_proof": render(outcome.impact) if outcome.impact else None,
            "evidence_level": status.value,
            **outcome.evidence,
        }
    )


def _emit_poc(
    ctx: StepContext,
    finding: Finding,
    outcome: _Attempt,
    status: PoCStatus,
    stable_runs: int,
) -> str:
    """落成 ``poc/<finding_id>/`` —— 这是交付件 4 的一部分，必须是人能直接看的目录。"""
    root = Path(ctx.workspace.run_dir) / "poc" / finding.finding_id
    root.mkdir(parents=True, exist_ok=True)
    impact, evidence = outcome.impact, outcome.evidence

    for name, text in outcome.files.items():
        path = root / Path(name).name  # 文件名取 basename，挡住目录穿越
        path.write_text(text, encoding="utf-8")
        if path.suffix == ".sh":
            path.chmod(0o755)

    for name, source in outcome.binaries.items():
        try:
            (root / Path(name).name).write_bytes(Path(source).read_bytes())
        except OSError:
            continue

    _write_json(root / "status.json", {
        "finding_id": finding.finding_id,
        "channel": dispatch(finding).value,
        "status": status.value,
        "stable_runs": stable_runs,
        "product_entry_verified": bool(evidence.get("product_entry_verified")),
        "product_entry_detail": evidence.get("product_entry_detail", ""),
    })
    if impact is not None and impact.is_meaningful:
        (root / "impact_proof.txt").write_text(render(impact), encoding="utf-8")
    if (signature := evidence.get("expected_signature")) is not None:
        _write_json(root / "expected_signature.json", _signature_json(signature))
    (root / "README.md").write_text(_readme(finding, status, evidence), encoding="utf-8")
    return str(root.relative_to(ctx.workspace.run_dir))


#: 两个通道的复现方式不同 —— crash input 就是 PoC 本身，语义类的是源码
_REPRODUCE = {
    "A_fuzzing": (
        "```sh\n"
        "clang++ -g -O1 -fsanitize=fuzzer,address harness.cpp -o harness\n"
        "./harness crash_input        # 复现：应当触发内存错误\n"
        "```\n"
        "判据：同一份 harness 在 fix^ / fix 快照上各编一遍，重放本 crash_input —— "
        "漏洞版崩、修复版不崩即成立（见 `harness_differential`）。行号比对"
        "（`signature_check`）另行记录，**崩点不要求落在 ±容差内**：同一根因可以"
        "有多个可达越界点，±5 容差表达不了「同根因、不同点」。"
    ),
    "B_differential": (
        "```sh\n"
        "sh build.sh && ./poc\n"
        "```\n"
        "两次构建（fix^ 与 fix）分别执行本 PoC，行为必须不同。"
    ),
}


def _readme(finding: Finding, status: PoCStatus, evidence: dict[str, Any]) -> str:
    channel = dispatch(finding).value
    lines = [
        f"# PoC — {finding.finding_id}",
        "",
        f"- 仓库：{finding.repo}",
        f"- CWE：{finding.cwe or '未标注'}",
        f"- 通道：{channel}",
        f"- 状态：{status.value}",
        f"- sink：{finding.sink.file}:{finding.sink.line} {finding.sink.func}",
        "",
        "## 运行",
        "",
        "**必须在容器内执行**，隔离参数见 `ohos_audit/l4_poc/sandbox.py`"
        "（`--network=none` + 只读根文件系统 + 资源限额 + 硬超时）。",
        "",
        ("仅证实目标源码在 harness 中稳定崩溃；产品入口尚未证明。"
         if status is PoCStatus.CRASH_OBSERVED else _REPRODUCE.get(channel, "")),
        "",
        f"判据：{json.dumps(evidence, ensure_ascii=False, default=str)}",
    ]
    return "\n".join(line for line in lines if line is not None) + "\n"


# ---------------------------------------------------------------- 通道 A


def _channel_a(
    ctx: StepContext, finding: Finding, deps: Services, feedback: str, attempt: int
) -> _Attempt:
    """内存类：LLM 写 harness → fuzz → **差分（一级判据）** + 行容差（辅助）。

    差分在这里的位置：把同一份 harness 分别编到 fix^ 与 fix 快照上，
    重放判据那一次的同一个 crash input。它证明的是"这个修复关掉了这个崩溃"
    ——同根因的多个可达越界点（行号偏离 > 容差）因此不再被错杀。

    但它**不**证明"崩溃点就是 finding 描述的那个 sink"，所以行容差照旧计算、
    照旧记录（``SignatureCheck``），只是不再单独决定 verified。
    """
    workdir = Path(ctx.workspace.run_dir) / "poc" / finding.finding_id / "fuzz"
    bundle = context_for(ctx, finding, deps)
    config = _compile_config(deps, finding)
    units = _compile_units(deps, finding)
    # 目标文件的编译语言由**它自己的后缀**决定（见 harness_language）：
    # C 目标被 C++ 编译不是风格问题，是硬错误。
    language = harness_language(finding.sink.file)
    # 落盘的源码名跟着语言走：叫 harness.cpp 的 C 源码会让复现的人
    # 直接按 C++ 编，然后重新踩一遍我们刚修掉的那个坑。
    source_name = f"harness{'.c' if language == 'c' else '.cpp'}"
    harness = generate_harness(
        ctx, finding, bundle, deps.llm, feedback=feedback,
        repo_root=deps.repo_root(finding.repo) or None, out_dir=str(workdir),
        sanitizers=sanitizers_for(finding.cwe),
        # 被测源码得按它自己构建系统的预处理器配置展开：mksh 的 sh.h 靠
        # ``#if HAVE_TERMIOS_H`` 在两个系统头之间选，缺了宏会去 include
        # 一个 glibc 上不存在的 ``<termio.h>``，而报错看着像环境缺头文件。
        extra_flags=config.flags if config else (),
        # 目标文件自足时用不上它们（先试单翻译单元那条路）；只有链接期
        # 真的缺符号才补编——见 compile_harness 的顺序说明。
        units=units, language=language,
        # 编译必须与执行同一个 libc：harness 随后是在 deps.image 里跑的，
        # 宿主编出来的二进制进去只会 GLIBC 版本不匹配。
        image=deps.image, executor=deps.executor,
    )
    try:
        binary = require_compiled(harness)
    except HarnessInvalid as e:
        # 编译错误回灌给模型重新生成，而不是当场放弃
        return _Attempt(
            passed=False,
            record=AttemptRecord(
                attempt=attempt, compiled=False, compiled_errors=str(e),
                feedback=_link_feedback(str(e), deps.repo_root(finding.repo)),
            ),
            files={source_name: harness.source},
        )

    repo_root = deps.repo_root(finding.repo) or None
    outcome, note = _fuzz_directed(
        ctx, finding, deps, harness.source, workdir, binary, repo_root, bundle,
        extra_flags=config.flags if config else (), units=units, language=language,
    )
    expected = expected_signature(finding.cwe, finding.sink.func, finding.sink.line)
    tolerance = ctx.cfg.l4.signature_line_tolerance
    accepted = accepted_errors(finding.cwe)

    # 严格签名比对（错误类型 + 函数名 + 行容差）——**始终算、始终记**。
    matched = _match_crash(outcome.reports, expected, tolerance, accepted)
    # 差分重放的必须是"我们准备拿来交差的那一个输入"，不另挑：
    # 严格命中就用它，否则退而取第一条错误类型合格的 crash ——
    # 同根因多可达点（行号超出容差）正是差分要救回来的那一类。
    candidate = matched or _first_of_accepted(outcome.reports, accepted)
    check = _signature_check(candidate, expected, tolerance, accepted)
    actual = candidate.signature if candidate else _first_signature(outcome)

    diff = (
        check_harness_differential(
            ctx, finding, harness.source, candidate.input_path,
            # 与 L5 的公告库同源：L4 自己造不出 fix^/fix 快照。
            snapshots=deps.source_roots.get(finding.finding_id) or (None, None),
            workdir=workdir, sanitizers=sanitizers_for(finding.cwe),
            accepted=accepted, image=deps.image, executor=deps.executor,
            # 两侧编的是快照树，只搬与路径无关的宏/方言开关
            # （见 CompileConfig.macro_flags）。
            extra_flags=config.macro_flags if config else (),
            units=units, language=language,
        )
        if candidate
        else None
    )
    caller_gap = _unproven_nullable_parameter(finding, diff)
    target_crash = bool(candidate) and _target_source_crash(finding, candidate)
    strict_oracle = bool(candidate) and _judge(diff, check) and not caller_gap
    entry_ok, entry_note = (False, "标准档跳过产品入口审查")
    if ctx.cfg.audit_mode == "strict" and target_crash:
        if deps.product_entry_check is not None:
            entry_ok, entry_note = deps.product_entry_check(finding, candidate.input_path)
        else:
            entry_note = "未配置产品入口执行适配器；不能证明产品可达"
    passed = target_crash
    judgement = _judgement_text(diff, check) + f"；目标源码崩溃={target_crash}；{entry_note}"
    if caller_gap:
        judgement += "；仅证明直接传 NULL 会崩，未证明真实调用方可传 NULL"
    record = AttemptRecord(
        attempt=attempt,
        compiled=True,
        expected_signature=_render_signature(expected),
        actual_signature=_render_signature(actual),
        behavior=f"{_fuzz_summary(outcome)}\n{judgement}",
        # 没通过时要说清是**哪一半**没过（差分失败 / 行容差不符），
        # 否则回灌会一律说成"签名不匹配"，模型就会去调行号而不是调打点。
        feedback=(note if passed else (
            "请找到真实调用方可传 NULL 的路径，或提供修复前后差分；不要只在 harness 中直接注入 NULL"
            if caller_gap else (note or _feedback_for(diff, check))
        )),
        differential_verdict=diff.verdict.value if diff else "",
    )
    if not passed:
        return _Attempt(
            passed=False, record=record,
            files={source_name: harness.source},
        )

    rerun = _crash_rerun(ctx, deps, binary, workdir, candidate.input_path)
    return _Attempt(
        passed=True,
        record=record,
        rerun=rerun,
        evidence={
            "expected_signature": expected,
            "actual_signature": candidate.signature,
            "signature_check": check,
            "harness_differential": diff,
            "product_entry_verified": bool(entry_ok and strict_oracle),
            "product_entry_detail": entry_note,
        },
        impact=impact_from_signature(candidate.signature, finding.cwe, candidate.stderr),
        signature=signature_of(candidate.signature),
        files={source_name: harness.source},
        binaries={"crash_input": candidate.input_path},
    )


def _target_source_crash(finding: Finding, report: CrashReport) -> bool:
    """Exclude sanitizer faults in the generated harness or runtime itself."""
    if not report.signature.func or report.signature.func in {"LLVMFuzzerTestOneInput", "main"}:
        return False
    stack = report.stderr.split("LLVMFuzzerTestOneInput", 1)[0]
    source = Path(finding.sink.file).name
    return bool(source and re.search(r"(?<![\w.])" + re.escape(source) + r":\d+", stack))


def _first_of_accepted(
    reports: list[CrashReport], accepted: tuple[str, ...]
) -> CrashReport | None:
    """第一条**错误类型**属于该 CWE 的 crash（完全不看位置）。

    差分放松的是位置归因，不是漏洞类别：候选必须类别合格，否则一条 UBSan
    整数溢出就能靠"修复版不崩"冒充 CWE-787 的越界写。
    """
    for report in reports:
        if error_type_accepted(report.signature, accepted):
            return report
    return None


def _signature_check(
    candidate: CrashReport | None,
    expected: Signature,
    tolerance: int,
    accepted: tuple[str, ...],
) -> SignatureCheck:
    """行容差那一半的结论 —— 无论差分成不成立，都要算出来、记下来。"""
    if candidate is None:
        return SignatureCheck(
            matched=False, tolerance=tolerance,
            detail="没有任何 crash 的错误类型属于该 CWE 的可接受集合",
        )
    matched, detail = compare_signature(
        candidate.signature, expected, line_tolerance=tolerance, accepted=accepted
    )
    return SignatureCheck(matched=matched, tolerance=tolerance, detail=detail)


def _unproven_nullable_parameter(
    finding: Finding, diff: HarnessDifferential | None
) -> bool:
    """A direct NULL call into an unguarded API is not caller reachability.

    The breadth parameter query alone asserts no nullable caller. Require a
    source path beyond that parameter, or a differential fix oracle, before
    treating a harness-only SEGV as a verified vulnerability.
    """
    return (
        finding.cwe == "CWE-476"
        and finding.query_id in {
            "cpp/ohos/unchecked-pointer-parameter",
            "cpp/ohos/unguarded-pointer-helper-call",
            "cpp/missing-null-test",
            "cpp/inconsistent-nullness-testing",
        }
        and not finding.path_complete
        and finding.source.func == finding.sink.func
        and (diff is None or diff.verdict is not DifferentialVerdict.PASSED)
    )


def _judge(diff: HarnessDifferential | None, check: SignatureCheck) -> bool:
    """通道 A 的一级判据：**差分决定**；无差分可比时才退回行容差。

    三态各自的方向都是刻意的：``failed``（修复版也崩）判不通过，
    而不是"退回行容差"——退回等于用一条更松的判据推翻一条更严的证据。
    """
    if diff is not None and diff.verdict is DifferentialVerdict.PASSED:
        return True
    if diff is not None and diff.verdict is DifferentialVerdict.FAILED:
        return False
    return check.matched


def _judgement_text(diff: HarnessDifferential | None, check: SignatureCheck) -> str:
    """一行里把两半都写清楚：谁也不能把谁盖掉。"""
    head = (
        f"差分={diff.verdict.value}"
        if diff is not None
        else "差分=未运行（没有错误类型合格的 crash 可重放）"
    )
    return f"{head}；行容差={'匹配' if check.matched else '不匹配'}（{check.detail}）"


def _feedback_for(diff: HarnessDifferential | None, check: SignatureCheck) -> str:
    """判据没通过时给模型的话 —— 按失败的那一半分流。"""
    if diff is not None and diff.verdict is DifferentialVerdict.FAILED:
        return (
            f"{diff.detail}。请让 harness 打到 finding 描述的那个 sink 上"
            f"（{check.detail}）"
        )
    if diff is not None and diff.verdict is DifferentialVerdict.NOT_APPLICABLE:
        return f"本次没有可比对的差分，判定只依据行容差：{check.detail}"
    return check.detail


def _link_feedback(error: str, repo_root: str) -> str:
    """编译失败时补一句「缺的符号在哪个文件」——查不到就返回空串。

    单独做这一步的理由见 ``channel_a.symbols``：模型看不见仓库树，
    只给它 ``undefined reference to 'X'`` 等于让它猜；猜的两条路（写桩、
    胡乱多 include）都会把预算烧光，而前者还会让产物看起来像
    "目标没有缺陷"。查一次的成本是几百个文件的正则扫，远低于一轮重试。
    """
    if not repo_root:
        return ""
    names = unresolved_symbols(error)
    if not names:
        return ""
    return render_hint(names, locate_definitions(repo_root, names))


def _compile_config(deps: Services, finding: Finding) -> CompileConfig | None:
    """取该 finding 的编译配置；编排层没注入就返回 None。

    单独包一层是为了让"没注入"与"注入方查不到"在这里合流成同一个 None ——
    调用方只关心"有没有配置可传"，不关心它为什么没有。真正做到不猜，
    是因为这条链的每一环都只返回确定的答案（见 ``l1_build.context.compile_config``
    的"同一个仓有多个 commit 的库时返回 None"）。
    """
    if deps.compile_config is None:
        return None
    return deps.compile_config(finding)


def _compile_units(deps: Services, finding: Finding) -> tuple[CompileUnit, ...]:
    """取该 finding 所在仓的兄弟翻译单元；编排层没注入就返回空元组。

    空元组的语义是"没有补编可用"，不是"这个仓只有一个文件"——两者在
    行为上都会退回单翻译单元那条路，而那条路失败时会由
    ``_link_feedback`` 把"缺的符号在哪"如实告诉模型。
    """
    if deps.compile_units is None:
        return ()
    return deps.compile_units(finding)


def _fuzz_directed(
    ctx: StepContext,
    finding: Finding,
    deps: Services,
    harness_source: str,
    workdir: Path,
    binary: str,
    repo_root: str | None,
    bundle: ContextBundle,
    *,
    extra_flags: tuple[str, ...] = (),
    units: tuple[CompileUnit, ...] = (),
    language: str = "cpp",
) -> tuple[FuzzOutcome, str]:
    """跑 fuzz，能定向就定向。返回（结果, 回灌给模型的话）。

    定向不可用时**退回普通 fuzz 并留痕**——定向是增益不是前提，
    但"没做成定向"必须进降级，否则报告会以为这次是定向跑的。

    两个阶段的失败含义完全不同，回灌话术必须分开：
      · 第一段没崩 → **harness 够不着 sink**（比"没有 bug"强得多的结论）
      · 第一段崩了、第二段没崩 → 够得着，但触发不了真正的内存错误
    """
    dict_path = write_dictionary(
        build_dictionary(ctx, bundle), workdir / "fuzz.dict"
    )
    seeds = find_seed_corpora(repo_root)
    total = ctx.cfg.l4.fuzz_time_budget_s
    ratio = ctx.cfg.l4.reach_budget_ratio

    plan = prepare(
        ctx, finding, harness_source, workdir,
        repo_root=repo_root, sanitizers=sanitizers_for(finding.cwe),
        image=deps.image, executor=deps.executor, extra_flags=extra_flags,
        units=units, language=language,
    )
    if not plan.usable:
        ctx.degradations.record(
            repo=finding.repo,
            error=f"定向 fuzz 未能启用：{plan.reason}",
            fallback=FALLBACK_DIRECTED_UNAVAILABLE,
            impact=IMPACT_DIRECTED_UNAVAILABLE,
        )
        outcome = run_fuzzer(
            ctx, str(workdir), binary=binary, image=deps.image,
            executor=deps.executor, dict_path=dict_path, seed_dirs=seeds,
        )
        return outcome, _plain_feedback(outcome)

    reach_budget = max(1, int(total * ratio))
    reached = run_fuzzer(
        ctx, str(workdir), binary=plan.reach_binary, image=deps.image,
        executor=deps.executor, max_time_s=reach_budget,
        corpus_dir=str(workdir / "corpus"), dict_path=dict_path, seed_dirs=seeds,
    )
    if not reached.crashes:
        # 够不着就到此为止：这一步的结论（"harness 到不了目标"）已经够
        # 定位问题了，再花剩下的预算去 fuzz 一个注定到不了的地方没有意义。
        #
        # 但"够不着"和"压根没跑"必须分开说：覆盖率零增长时，harness 很可能
        # 什么都没执行（调用被 -O1 删了），回灌"请检查喂输入的路径"会让模型
        # 在一条根本没执行的 harness 上瞎调参。（降级留痕已由 run_fuzzer 记出。）
        if reached.coverage_stalled:
            return reached, (
                f"定向 fuzz 第一段跑完 {reach_budget}s，**覆盖率一步没涨**"
                f"（cov {reached.initial_coverage:.0f} → {reached.coverage:.0f}），"
                f"也没有输入到达 {finding.sink.func}。"
                f"这更像 harness 根本没执行到任何目标代码（-O1 可能把对目标函数的"
                f"调用整段优化掉了），而不是「路径难走」——"
                f"请先让目标函数的返回值/出参被真正消费掉，再重试"
            )
        return reached, (
            f"定向 fuzz 第一段（目标＝到达 sink）跑完 {reach_budget}s 没有任何输入"
            f"能到达 {finding.sink.func}（覆盖率 {reached.coverage:.0f}）。"
            f"这说明 harness 够不着目标函数，而不是目标没有缺陷——"
            f"请检查 harness 是否真的把输入喂进了通往该函数的路径"
        )

    # 第一段捞到的输入**已经到达过 sink**，正是第二段最该从那里出发的种子。
    outcome = run_fuzzer(
        ctx, str(workdir), binary=plan.bug_binary, image=deps.image,
        executor=deps.executor, max_time_s=max(1, total - reach_budget),
        corpus_dir=str(workdir / "corpus"), dict_path=dict_path,
        seed_dirs=[Path(p).parent for p in reached.crashes] + list(seeds),
    )
    if not outcome.crashes:
        return outcome, (
            f"已有 {len(reached.crashes)} 个输入到达了 {finding.sink.func}，"
            f"但在这些输入附近没能触发内存错误（覆盖率 {outcome.coverage:.0f}）。"
            f"说明路径走得到、触发条件还没满足——请让 harness 更大范围地变异"
            f"进入该函数的参数内容，而不是只调整外围调用"
        )
    return outcome, ""


def _plain_feedback(outcome: FuzzOutcome) -> str:
    """普通 fuzz 没捞到东西时回灌给模型的话。

    只说 "harness 无效，请重写" 是不够的：模型改不动它看不见的成因。
    覆盖率零增长有两种可区分的表现，各自指向一个具体的改法。
    """
    if not outcome.coverage_stalled:
        return ""
    if not outcome.coverage_seen:
        return (
            "fuzzer 跑完预算没有产出任何统计行（一条 cov: 都没有），也 0 crash："
            "先确认 harness 能被编译并启动，再谈覆盖率"
        )
    return (
        f"harness 跑完预算：cov {outcome.initial_coverage:.0f} → "
        f"{outcome.coverage:.0f}，**一条新边都没探索到**，0 crash。"
        "最可能是 -O1 把对目标函数的调用整段优化掉了（目标函数纯读、返回值没被消费）——"
        "编译能过、跑起来什么都没有，与'目标没有缺陷'完全同形。"
        "请让目标函数的结果被真正消费：返回值喂回 LLVMFuzzerTestOneInput 的返回值，"
        "或对出参做一次 volatile 读；并确认 harness 真的调用了目标函数"
        "（而不是只 include 了声明）"
    )


def _match_crash(
    reports: list[CrashReport],
    expected: Signature,
    tolerance: int,
    accepted: tuple[str, ...] | None = None,
) -> CrashReport | None:
    """挑第一条签名匹配的 crash —— "崩了"不算数，崩在预期 sink 上才算。"""
    for report in reports:
        ok, _ = compare_signature(
            report.signature, expected, line_tolerance=tolerance, accepted=accepted
        )
        if ok:
            return report
    return None


def _first_signature(outcome: FuzzOutcome) -> Signature | None:
    return outcome.reports[0].signature if outcome.reports else None


def _fuzz_summary(outcome: FuzzOutcome) -> str:
    """没有匹配上的 crash 时，给模型的是覆盖率与原始输出，不是一句"失败了"。

    覆盖率写成**区间**（初始 → 结束）而不是一个数：一个孤零零的
    "覆盖率 1" 读起来像"跑过了、只是没崩"，而 "cov 1 → 1" 才是这一轮
    真实发生的事——什么都没探索到。
    """
    if not outcome.reports:
        span = (
            f"覆盖率 {outcome.initial_coverage:.0f} → {outcome.coverage:.0f}"
            + ("（零增长，未探索到任何新覆盖边）" if outcome.coverage_stalled else "")
        )
        return (
            f"未产生 crash：{span}，用时 {outcome.elapsed_s:.0f}s，"
            f"语料目录 {outcome.corpus_dir}"
        )
    return outcome.reports[0].stderr[:1500]


def _crash_rerun(
    ctx: StepContext, deps: Services, binary: str, workdir: Path, crash: str
) -> Callable[[], Any]:
    """稳定性验证的复跑：同一个 crash input 再跑一遍，签名应当完全一致。"""
    return lambda: run_in_sandbox(
        ctx, deps.image, container_path(binary, deps.image, workdir),
        [container_path(crash, deps.image, workdir)],
        workdir=str(workdir), executor=deps.executor,
    )


# ---------------------------------------------------------------- 通道 B


def _channel_b(
    ctx: StepContext, finding: Finding, deps: Services, feedback: str, attempt: int
) -> _Attempt:
    """语义类：LLM 写触发代码 → fix^/fix 双构建 → 差分 + SINK_HIT。"""
    if deps.llm is None:
        raise SandboxError("通道 B 需要 LLM 生成触发代码，但未注入 LLM")
    if deps.build is None:
        raise BuildError("通道 B 需要 build_service 构建 fix^/fix，但未注入")

    commits = deps.commits.get(finding.finding_id)
    if not commits:
        raise BuildError(
            f"缺少 {finding.finding_id} 的 fix^/fix 提交（Services.commits），无法差分验证"
        )

    sink = _probe_for(ctx, finding, deps)

    try:
        pair = build_variants(
            ctx, deps.build, finding.repo, commits[0], commits[1], _target(ctx), sink,
            image=deps.image,
            source_root_vuln=(deps.source_roots.get(finding.finding_id) or (None, None))[0],
            source_root_fixed=(deps.source_roots.get(finding.finding_id) or (None, None))[1],
        )
    except Exception as e:  # noqa: BLE001 - 见下：任何失败都必须成为一条可计数样本
        # §L1 判据 3 的样本，一次构建请求记一条（重试各算一次——每次
        # 都是一次独立的 fix^/fix 双构建请求，"成功率"问的正是它）。
        #
        # 这里<b>故意捕宽</b>：判据的分母若只包含 ``build_variants`` 自己
        # 枚举出来的那几种失败，最难的一批（工具链缺失、镜像不可用、
        # 校验不过）就会被静默排除在分母之外，90% 这条线于是永远虚高。
        # 记完样本立刻重抛——本函数的职责是验证，不是消化构建失败；
        # 消化在 ``verify_finding`` 的兜底处，那里会记降级。
        deps.dual_version.append(
            DualVersionSample(
                label=finding.finding_id,
                ok=False,
                reason=f"{type(e).__name__}: {e}",
            )
        )
        raise
    deps.dual_version.append(
        DualVersionSample(label=finding.finding_id, ok=True)
    )

    # A product binary is not the generated PoC. In a real run the source must
    # be built into an executable carrier; otherwise a product-only difference
    # could be misreported as proof for code that was never compiled or run.
    if not deps.image and deps.executor is None:
        raise BuildError("未配置 PoC 沙箱镜像；拒绝将产品二进制差分冒充生成 PoC 的执行结果")

    try:
        source = generate_poc(
            ctx, finding, context_for(ctx, finding, deps), deps.llm, feedback
        )
    except MockedSink as e:
        # 模型写了 sink 的替代实现 —— 这是可修的，带反馈回到重试循环，
        # 而不是一次就 give_up（那等于放弃了本层最关键的一道闸）
        return _Attempt(
            passed=False,
            record=AttemptRecord(
                attempt=attempt, compiled=True,
                feedback=f"{e}\n必须真正调用被测代码，不得提供 sink 的替代实现。",
            ),
        )

    if deps.image:
        try:
            pair = build_poc_carriers(
                ctx, source, pair,
                deps.source_roots.get(finding.finding_id, ("", "")),
                finding_id=finding.finding_id, attempt=attempt, executor=deps.executor,
            )
        except BuildError as e:
            return _Attempt(
                passed=False,
                record=AttemptRecord(attempt=attempt, compiled=False, compiled_errors=str(e)),
            )

    diff = check_differential(ctx, pair, executor=deps.executor)
    judged = diff.differs and (diff.sink_hit or not pair.instrumented)

    # 纯崩溃/纯触发不计分，所以影响证明是判据的一部分，必须带着它回修复循环
    impact = (
        check_impact(ctx, diff.behavior_vulnerable, impact_kind(finding.cwe))
        if judged
        else None
    )
    passed = judged and impact is not None and impact.is_meaningful

    if passed:
        note = ""
    elif not judged:
        note = "两次行为相同：触发代码没有打中根因（或这本来就不是漏洞）"
    else:
        note = "缺少 IMPACT_PROOF 影响证明：仅触发/仅崩溃在赛题中不计分"

    record = AttemptRecord(
        attempt=attempt,
        compiled=True,
        behavior=f"{diff.detail}\n--- fix^ 输出 ---\n{diff.behavior_vulnerable[:1500]}",
        feedback=note,
    )
    return _Attempt(
        passed=passed,
        record=record,
        rerun=(lambda: check_differential(ctx, pair, executor=deps.executor)),
        evidence={"differential": diff},
        impact=impact,
        signature=signature_of(diff),
        files={**source.files, "build.sh": source.build_script},
    )


def _probe_for(ctx: StepContext, finding: Finding, deps: Services) -> Instrument | None:
    """定位 SINK_HIT 探针位置。插不上就退化为纯差分 —— 但必须留痕。

    静默退化是最危险的一种：报告里看不出判据少了"路径确实经过 sink"这一重证据。
    """
    if not finding.sink.func:
        ctx.degradations.record(
            error=f"sink 没有函数名：{finding.sink.file}:{finding.sink.line}",
            fallback=FALLBACK_SINK_UNVERIFIED,
            impact=IMPACT_SINK_UNVERIFIED,
            repo=finding.repo,
        )
        return None

    try:
        return insert_probe(
            ctx, finding.repo, finding.sink.file, finding.sink.line,
            finding.sink.func, repo_root=deps.repo_root(finding.repo) or None,
        )
    except ProbeLost as e:
        ctx.degradations.record(
            error=f"{type(e).__name__}: {e}",
            fallback=FALLBACK_SINK_UNVERIFIED,
            impact=IMPACT_SINK_UNVERIFIED,
            repo=finding.repo,
        )
        return None


# ---------------------------------------------------------------- 上下文


def context_for(
    ctx: StepContext, finding: Finding, deps: Services | None = None
) -> ContextBundle:
    """给生成环节组装源码上下文：路径上每个函数的完整函数体。

    路径缺失时退化为 source/sink 两端的函数体 —— 生成质量会下降，
    但比给片段强，片段会诱使模型臆造调用方式。
    """
    deps = deps or Services()
    if finding.finding_id in deps.contexts:
        return deps.contexts[finding.finding_id]
    root = deps.repo_root(finding.repo) or str(ctx.workspace.repos / finding.repo)
    locs = finding.path or [finding.source, finding.sink]
    if finding.sink not in locs:
        locs = [*locs, finding.sink]

    funcs: list[str] = []
    for loc in locs:
        body = read_function(root, loc.file, loc.line)
        if body and body not in funcs:
            funcs.append(body)
    return ContextBundle(
        finding_id=finding.finding_id,
        source=finding.source,
        sink=finding.sink,
        path_funcs=funcs,
        token_estimate=estimate_tokens("\n".join(funcs)),
    )


# ---------------------------------------------------------------- 循环控制


def route_after_check(status: PoCStatus, attempt: int, max_attempts: int) -> str:
    """条件边路由 —— 两条通道共用的控制中枢。

    >>> route_after_check(PoCStatus.VERIFIED, 1, 5)
    'verify_stability'
    >>> route_after_check(PoCStatus.GIVE_UP, 5, 5)
    'give_up'
    >>> route_after_check(PoCStatus.UNVERIFIED, 1, 5)
    'repair'

    两条通道的 status 语义必须统一，这个函数才是通道无关的——
    判据的差异全部封装在各自的 check 节点里。
    """
    if status is PoCStatus.VERIFIED:
        return "verify_stability"
    if attempt >= max_attempts:
        return "give_up"
    return "repair"


def channel_entry(channel: Channel) -> str:
    """修复回边按通道回到各自的入口。

    >>> channel_entry(Channel.A_FUZZING)
    'gen_harness'
    >>> channel_entry(Channel.B_DIFFERENTIAL)
    'build_both'
    """
    return "gen_harness" if channel is Channel.A_FUZZING else "build_both"


# ---------------------------------------------------------------- 工具


def _target(ctx: StepContext) -> str:
    return (ctx.run.targets or ["arm64"])[0]


def _summary(results: list[PoCResult]) -> dict[str, float]:
    """按状态与通道计数，直接进交付件 5 的性能说明。"""
    counts: dict[str, float] = {"in": float(len(results))}
    for status in PoCStatus:
        counts[status.value] = float(sum(r.status is status for r in results))
    for channel in Channel:
        counts[channel.value] = float(sum(r.channel is channel for r in results))
    return counts


def _render_signature(signature: Signature | None) -> str:
    if signature is None:
        return ""
    if not signature.symbolized:
        # 交付物里必须看得出"这份签名没符号"，而不是印成 ``heap-buffer-overflow
        # in :None`` —— 后者读起来像"崩在一个没有名字的函数里"。
        return (
            f"{signature.error_type}（无符号：栈帧只有地址"
            f"{f' {signature.raw_frame}' if signature.raw_frame else ''}）"
        )
    return f"{signature.error_type} in {signature.func}:{signature.line}"


def _signature_json(signature: Any) -> dict[str, Any]:
    return {
        "error_type": signature.error_type,
        "func": signature.func,
        "line": signature.line,
        # 下面两项让落盘的证据能自证"有没有符号"：缺了它们，一份
        # func="" 的签名看不出是没符号还是崩在无名处。
        "symbolized": getattr(signature, "symbolized", True),
        "raw_frame": getattr(signature, "raw_frame", ""),
    }


def _write_json(path: Path, payload: dict[str, Any]) -> None:
    path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, default=str), encoding="utf-8"
    )


__all__ = [
    "Services",
    "channel_entry",
    "confirmed",
    "is_kernel_repo",
    "context_for",
    "route_after_check",
    "run",
    "verify_finding",
]
