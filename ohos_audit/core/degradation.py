"""降级收集 —— 让"降级"变成一等公民。

第一性：赛题对"误报"和"虚假覆盖率声明"都是负分。
一条降级如果只写在日志里，它就到不了报告；到不了报告，
报告里那句"覆盖了 100+ 仓库"就是假的。

所以降级必须是<b>类型化对象</b>，跟着 StepResult 一路传导到 L7 的覆盖率自检章节。

本模块提供两种记录姿势，覆盖两种常见写法：

    # 显式记录（你已经 catch 住了异常）
    log.record(repo=r, error=str(e), fallback="build_mode_none", impact="…")

    # 上下文管理器（让异常自己触发记录，然后按你的决定继续或抛出）
    with log.on_error(repo=r, fallback="lexical", impact="…") as d:
        build(repo)          # 抛异常 → 自动记录，默认吞掉
        if d.degraded:       # 块内是否降级过，块内就能知道
            ...

    # 记录之后还要把异常放出去（调用方自己要处理，但降级必须留痕）
    with log.on_error(repo=r, fallback="lexical", impact="…", reraise=True):
        build(repo)

也就是说，"继续还是抛出"由 ``reraise`` 决定，不需要一个额外的
``mark_handled()`` 去标记——有这个标记的年代，默认行为是抛出。
"""

from __future__ import annotations

import threading
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any

from .schemas import Degradation, StepResult


@dataclass(frozen=True)
class DegradationTally:
    """一次运行的降级总账 —— 全系统唯一的"本次降级共几条"口径。

    第一性：这个数此前有三处算法 —— ``RunManifest.degradations_total``、
    L7 覆盖率自检的 ``degradations_total``、以及 ``DegradationLog.summary``。
    前两处算的是同一件事（接线 + 各层），第三处算的却是<b>某一个
    step_scope 内</b>的条数；三者共用一个名字，于是"清单说 59、报告说 61"
    这种差没人能解释，唯一的处置办法是把口径写死在一处。

    拆成两段而不是一个整数：缺工具链的环境里，降级总数会被几十条"某层产物
    没送达下游"的接线条目淹没，真正要紧的层业务降级（工具缺失、构建降级、
    PoC 只做到单元级）反而看不见。报告要能说"其中接线 N 条"，就必须在
    计数时就分开。
    """

    #: 接线降级：某层产物没送达下游，没有归属的层。
    wiring: int = 0
    #: 各层自己 step_scope 内记录的降级。
    layers: int = 0

    @property
    def total(self) -> int:
        return self.wiring + self.layers


def final_degradations(items: Iterable[Degradation]) -> list[Degradation]:
    """输出口径：同一 subject 只留<b>最后一条</b>，前面尝试时的记录不出现在输出里。

    第一性：降级记录同时被当成两样东西用，而这两件事的读法相反。

      · <b>事件流</b> —— "这一轮发生了什么"。L1 的降级链一步一条、
        链外还有一次精度档重试；哪一步断的链是诊断信息，一条都不能少。
      · <b>状态</b> —— "现在这件事是什么结果"。报告、控制台、降级总账
        读的都是这个，而它们要的是<b>每件事的最后状态</b>。

    此前两者共用一份列表，于是同一个仓既被记成"只能走广度档"（第一次尝试），
    又被记成精度档（重试做成了）——两句话都"没错"，合起来却自相矛盾。
    本函数就是这两个读法之间的那道投影：事件流照旧全量留在
    ``DegradationLog`` 里（诊断用），**输出**一律走这里。

    投影的判据是 ``Degradation.subject``，不是"同一个仓"或"同一个 fallback"：

      · 按仓折叠会误杀。实测一轮 smoke 里 462 条降级只有 128 个
        (layer, stage, repo)，其中 57 条是同一个仓的
        ``targeted_scan_skipped``——但它们各自的 ``error`` 里是<b>不同的 CVE</b>，
        折叠就是丢掉 56 个 CVE 的跳过原因。
      · 按 (layer, stage, repo, fallback) 折叠同理：实测仍会丢掉 332 条唯一的
        ``error`` 文本。
      · 所以"同一件事"必须由知道语义的调用方显式说出来（L1 构建侧说的是
        "这个仓这次检出落在哪一档"），而不是从字段形状里猜。

    位置：保留下来的那条落在它**最后一次出现的位置**，其余记录的相对顺序不变。
    这样输出的顺序仍是发生顺序，只是被取代的那些不再出现。

    ``subject`` 为 None 的记录一律保留：它们是各自独立的事实，
    "重复"只说明同一件事在不同对象上确实各发生了一次。

    已被 :meth:`DegradationLog.retract` 撤销的记录（``retracted``）直接不出现在
    输出里：那件事最终做成了，账上不该留一句"它没成"。

    与 :attr:`DegradationLog.events` 的关系：这里是**状态**（每件事的最终结论），
    那里是**事件**（发生过什么，含撤掉的与被取代的）。
    """
    materialised = [item for item in items if not item.retracted]
    last_index: dict[tuple[str, str, str], int] = {}
    for index, item in enumerate(materialised):
        key = _subject_key(item)
        if key is not None:
            last_index[key] = index
    return [
        item
        for index, item in enumerate(materialised)
        if (key := _subject_key(item)) is None or last_index[key] == index
    ]


def _subject_key(item: Degradation) -> tuple[str, str, str] | None:
    """subject 的比较键。

    带上 layer / stage：subject 字符串由各层自己起名（``"L1/build/…"``），
    但投影会在**跨层**的列表上跑（``PipelineResult.degradations``、L7 的
    payload 都是全层的）。只比字符串的话，将来两层各自起了一个同名 subject，
    就会互相把对方的记录吃掉，而且是在输出里悄悄发生。
    """
    if item.subject is None:
        return None
    return (item.layer, item.stage, item.subject)


def tally_degradations(
    wiring: Iterable[Degradation], steps: Iterable[StepResult]
) -> DegradationTally:
    """把"接线降级"与"各层降级"分别计数。

    ``steps`` 传 ``StepResult`` 序列即可；函数只读 ``degradations`` 字段，
    因此顺序版流水线与图版流水线可以共用同一条口径。
    """
    return DegradationTally(
        wiring=sum(1 for _ in wiring),
        layers=sum(len(step.degradations) for step in steps),
    )


class DegradationLog:
    """一次步骤内的降级收集器。

    线程安全：fan-out 时多个仓库并行跑，各自都可能降级。
    """

    def __init__(self, layer: str, stage: str) -> None:
        self.layer = layer
        self.stage = stage
        self._items: list[Degradation] = []
        self._lock = threading.Lock()

    # ---------------------------------------------------------- 记录

    def record(
        self,
        *,
        error: str,
        fallback: str,
        impact: str,
        repo: str | None = None,
        stage: str | None = None,
        subject: str | None = None,
    ) -> Degradation:
        """显式记一条降级。

        ``impact`` 必须写<b>人话</b>——它会原样出现在交付报告里，
        给评委看的是"精度下降，该仓 findings 不具备 PoC 条件"，
        不是 ``BuildError: exit 1``。

        ``subject`` 见 :class:`~ohos_audit.core.schemas.Degradation`：
        给了就表示这条是"某件事的第若干次尝试"，输出时同 subject 只留最后一条。
        """
        item = Degradation(
            layer=self.layer,
            stage=stage or self.stage,
            repo=repo,
            error=error,
            fallback=fallback,
            impact=impact,
            subject=subject,
        )
        with self._lock:
            self._items.append(item)
        return item

    def retract(self, *, subject: str) -> int:
        """撤销某件事已记的全部降级 —— **后续的尝试把它做成了**。

        第一性：``final_degradations`` 能处理"同一件事记了多条、最后一条说了算"，
        处理不了"最后这件事成了、于是没有最后一条可留"。而后者恰恰是最容易
        留下假话的一种：L1 先按产品名构建失败（记了一条"该仓只能走广度档"），
        再由模型建议的组件构建在同一次运行里真编出来——那条降级留在账上，
        而同一个仓的 ``actual_tier`` 是 precision。读者看到的是自相矛盾，
        且矛盾的两半都"有出处"。

        所以做成的那一方要负责把话说回去。这是<b>唯一</b>该调它的场合：
        一件已经成功的事不该在能力账上留一条"它没成"。

        ``subject`` 的比较只按字符串（不按 layer/stage）：调用方在自己的
        ``step_scope`` 里撤销自己那件事，作用域天然是这一层。
        返回<b>新</b>撤销掉的条数（已是撤销态的不重复计），便于调用方与测试
        核对"确实撤到了东西"。

        <b>撤的是输出，不是记录</b>：记录留在 :attr:`events` 里并打上
        ``retracted`` 标记。"第一次为什么没成"是排查时最要紧的一句话，
        把它一起抹掉等于用一个新的沉默换掉一个旧的假话。
        """
        count = 0
        with self._lock:
            for index, item in enumerate(self._items):
                if item.subject == subject and not item.retracted:
                    self._items[index] = item.model_copy(update={"retracted": True})
                    count += 1
        return count

    @contextmanager
    def on_error(
        self,
        *,
        fallback: str,
        impact: str,
        repo: str | None = None,
        stage: str | None = None,
        reraise: bool = False,
        catch: tuple[type[BaseException], ...] = (Exception,),
    ) -> Iterator[_Handler]:
        """捕获异常 → 记一条降级 → 由调用方决定是否继续。

        第一性：这个上下文管理器的价值在于<b>强制你写出 impact</b>。
        裸 ``except Exception`` 的问题是它吞掉了"后果"这个信息，
        而这个信息恰恰是报告里最需要的。
        """
        handler = _Handler()
        try:
            yield handler
        except catch as e:
            self.record(
                error=f"{type(e).__name__}: {e}",
                fallback=fallback,
                impact=impact,
                repo=repo,
                stage=stage,
            )
            handler._degraded = True
            if reraise:
                raise

    # ---------------------------------------------------------- 读取

    @property
    def items(self) -> list[Degradation]:
        """返回<b>输出口径</b>的快照副本：同一 subject 只留最后一条。

        第一性（两半，别只读一半）：

          · 返回副本而不是内部列表——调用方拿到引用后可能在
            另一次 fan-out 里被追加内容，产生"报告里的降级数还在涨"的灵异现象。
          · 返回的是 :func:`final_degradations` 投影过的视图，<b>不是</b>原始事件流。
            本属性是八层、控制台、报告、总账<b>共用的唯一读出点</b>，
            投影放在这里就等于"所有输出自动以最后为准"，而不是让十几处
            输出各写一遍过滤（那种写法迟早有几处漏掉，而漏掉的那处
            正好会把一条"该仓只能走广度档"与 precision 的覆盖率并排印出来）。

        要看原始事件流（诊断"链条断在哪一环"）读 :meth:`events`。
        """
        with self._lock:
            return final_degradations(self._items)

    @property
    def events(self) -> list[Degradation]:
        """原始事件流：每条尝试都在，含已被取代的与被撤销的。

        第一性：``items`` 是状态（输出用），这个是事件（诊断用）。
        两者分开是因为它们的读法相反——而此前只有一份列表，
        于是"一步一条的链条记录"与"每件事的最后状态"被同一批读者按各自
        的理解去读，读出来的东西互相矛盾。诊断入口显式给出来，
        免得有人为了拿全量而绕开 ``items`` 直接摸 ``_items``。
        """
        with self._lock:
            return list(self._items)

    def merge(self, other: DegradationLog) -> None:
        """把另一个收集器的记录并入本收集器。

        第一性：``step_scope`` 退出时如果只是"还原"外层收集器，
        本步骤收集到的降级就全丢了 —— 而 ``make_result`` 通常在
        ``with`` 之外调用，于是报告里的 degradations 恒为空。
        这正是"静默降级"，是本项目最想避免的那种失败。

        并的是 ``other.events``（原始事件流）而不是它的输出视图：
        父收集器是运行级的累积账，投影留给自己的 :attr:`items` 做。
        投影是可以跨层复合的——同一个 subject 在两处各留一条时，
        父层的自身投影仍会把它们收成一条，所以这里不需要先压一遍。
        """
        with self._lock:
            self._items.extend(other.events)

    def __len__(self) -> int:
        """输出口径的条数（同一 subject 只算最后一条）。"""
        return len(self.items)

    def __bool__(self) -> bool:
        """输出口径下"还有没有降级"。

        与 :attr:`items` 同一个口径：一个已经被 :meth:`retract` 撤销干净的
        收集器是空的。用原始事件流判真假会让"这件事最终做成了"在
        ``if log:`` 这种写法里仍然成立，而那正是本模块要消掉的自相矛盾。
        """
        return bool(self.items)

    def summary(self) -> dict[str, Any]:
        """按 fallback 类型聚合，供报告用。

        ``total`` 是<b>本 scope</b>（这一个 layer/stage）内的条数，
        <b>不是</b>整次运行的降级总数——那个数由 :func:`tally_degradations`
        统一定义。``scope`` 字段把这个区别写进返回值里，免得同一个
        ``total`` 在两个地方被当成同一个量。
        """
        by_fallback: dict[str, int] = {}
        for d in self.items:
            by_fallback[d.fallback] = by_fallback.get(d.fallback, 0) + 1
        return {
            "scope": f"{self.layer}/{self.stage}",
            "total": len(self),
            "by_fallback": by_fallback,
            "affected_repos": sorted({d.repo for d in self.items if d.repo}),
        }


class _Handler:
    """``on_error`` 交给调用方的小句柄。"""

    _degraded = False

    @property
    def degraded(self) -> bool:
        """本次 with 块内是否发生过降级。"""
        return self._degraded


# ============================================================ 常用降级定义

#: 全局共用的降级话术。
#:
#: 第一性：把这些写成常量而不是在各层随手编字符串，
#: 是为了让 L7 的覆盖率自检能<b>按类型聚合</b>。
#: 同一件事在 L1 叫 "build_mode_none"、在 L2 叫 "no_compdb"，
#: 报告里就成了两件事。

FALLBACK_BUILD_NONE = "build_mode_none"
FALLBACK_LEXICAL = "lexical_only"
FALLBACK_RULES_L0A = "rules_l0a_only"
FALLBACK_NO_POC = "no_poc_available"
FALLBACK_KERNEL_NO_POC = "kernel_no_poc_by_design"
FALLBACK_FLAKY = "poc_flaky"
FALLBACK_GIVE_UP = "poc_give_up"

#: L4 里**模型调用本身失败**（provider 报错、结构化输出拿不到）。
#:
#: 第一性：这与"编译失败"是两种东西，混记的后果是报告直接读反——
#: 一个 harness 都没生成出来的 finding，会被读成"生成的 harness 编译不过"，
#: 于是排查方向从"模型不可用"偏到"目标仓库的头文件"。所以它必须有
#: 自己的名字、自己的字段，并且在自己的 impact 里说清"尝试次数没跑满"。
FALLBACK_LLM_CALL_FAILED = "llm_call_failed"

#: 本层所需的 LLM **压根没接上**（构造期就失败），与上一条是两种东西。
#:
#: 第一性：``llm_call_failed`` 说的是"客户端建起来了、某次调用失败"；
#: 这一条说的是"客户端根本没建起来、本层凡依赖模型的能力整层没执行"。
#: 混记的后果与 L4 那对同构：一次"没配 key"的运行，报告里只会看到
#: "调用失败 N 次"，而真实的规模是"整个第二级漏斗（L3）、整层 harness 生成
#: （L4）、整层补丁生成（L6）从未运行"。
#:
#: 它同时是"降级必须具名"在 LLM 接入点上的落地：此前三处注入点都是
#: ``except Exception: llm = None``，把"没 key / 没装 langchain / 模型名错 /
#: 配额或网络失败"四种修法完全不同的故障压成同一个 ``model_id: "none"``。
#: 细类由 ``core.llm.unavailable_reason`` 判定并写进本条降级的 ``error`` 字段
#: （形如 ``"no_credentials: …"``）；本降级码只收口"这一层没接上模型"这件事。
FALLBACK_LLM_UNAVAILABLE = "llm_unavailable"

#: L3：这条 finding 进模型时**一行源码都没有**，prompt 的 ``[相关源码]`` 段是空的。
#:
#: 第一性：L3 的 system prompt 第一句是"推理必须落到具体代码行"，而
#: ``l3_triage/context.py`` 的 ``render_source`` 在 ``path_funcs`` 为空时
#: 渲染成 ``(无)``。两者同时成立时，模型是在**没有任何源码**的情况下被要求
#: 逐行推理 —— 它给出的低 confidence 与 drop 反映的是上下文缺席，不是代码安全。
#: 这与"跑过、结论是误报"在 ``l3_verdicts`` 里逐字段同形，正是本项目最忌讳的
#: 那种失败，所以必须有一条具名降级把它分开。
#:
#: 本降级码只收口"这条 finding 没拿到源码"；**是编排层压根没建包，还是建了包
#: 但提不出函数体**，写进 ``error`` 字段（两者的修法不同）。
#:
#: 实测（2026-10-12，三份 run）：生产路径上 `graph/pipeline.py` 从未把
#: ``build_context`` 的结果传给 L3，于是 61/61、60/60、64/64 条 prompt 的
#: ``[相关源码]`` 全是 ``(无)``。
FALLBACK_CONTEXT_MISSING = "l3_context_missing"

#: L4 通道 A：fuzz 跑完预算，**覆盖率一步没长**（``cov`` 与初始值相同）。
#:
#: 第一性：这条降级守的是"0 crash 与 harness 被优化成空操作完全同形"。
#: harness 里那句对目标函数的调用，在目标函数是纯读、返回值又没被消费时
#: 是**死代码**，``-O1`` 有权把整段调用删掉（本机实测：删完后
#: ``LLVMFuzzerTestOneInput`` 只剩 ``addb; xor eax,eax; ret``，调用指令 0 条，
#: 真实目标上的 cov 恒为 ``1``）。这时"fuzz 跑满预算 0 crash"说的是
#: **什么都没跑**，而报告读起来却是"这个 finding 没问题"。
#:
#: 名字只描述**测到的事实**（覆盖率零增长），不写死成因：同一条 cov 指纹
#: 至少有三种成因（调用被优化掉 / harness 够不着目标 / 目标代码根本没链进来），
#: 靠一行 cov 分不开。成因写进 ``error`` 字段，impact 说的是三者共同的后果。
FALLBACK_HARNESS_NO_COVERAGE = "harness_no_coverage"

IMPACT_BUILD_NONE = "该仓使用免构建提取，宏重度代码精度下降，可能漏报；其 finding 不具备 PoC 条件"
IMPACT_LEXICAL = "该仓降级为词法扫描，仅作上下文种子，不产出 finding"
IMPACT_RULES_L0A = "L0-b 推断已关闭，规则覆盖范围收窄到 Top-10 攻击面仓库"
IMPACT_KERNEL = "内核态执行环境超出本工具验证范围，主动放弃 PoC 提供"
IMPACT_FLAKY = "PoC 运行结果不稳定，已标记为 flaky，不计入已验证"
IMPACT_LLM_CALL_FAILED = (
    "模型调用失败，尚未进入编译/执行阶段，该 finding 得不到可执行验证；"
    "本次为模型失败后的立即中止，**未跑满 max_poc_attempts 次尝试**——"
    "尝试次数少不代表已尝试过的都被判据拒绝"
)
IMPACT_LLM_UNAVAILABLE = (
    "该层所需的模型未接入（具体成因见 error 字段：没配凭据 / 未安装 AI 框架 / "
    "模型名错误 / 配额或网络失败）。本层凡依赖模型的能力整层未执行："
    "L3 的全 uncertain 不是剪枝结论、L4 不会生成 harness、L6 不会产出补丁——"
    "这些空结果反映的是模型缺席，报告中不得据此下任何「无漏洞」或「未发现」的结论"
)
IMPACT_CONTEXT_MISSING = (
    "该 finding 进入模型时未附带任何源码（prompt 的 [相关源码] 段为空），"
    "模型是在看不到代码的情况下被要求逐行推理。它给出的 drop / 低 confidence "
    "反映的是上下文缺席，**不得当作「已核实为误报」**；这批 finding 的 triage "
    "结论整体不可用，须先补齐上下文再重判"
)
IMPACT_HARNESS_NO_COVERAGE = (
    "本次 fuzz 未真正执行到被测代码（跑完预算未发现任何新覆盖边），"
    "该 finding 的「未触发 crash」不构成任何证据，不得据此判定无漏洞"
)

# ------------------------------------------------------------ L0 攻击面

#: 没装 tree-sitter，接口提取改用内置扫描器。
#: 这是<b>能力下降而不是失败</b>：扫描器仍能跑完，只是宏展开生成的
#: 类声明可能整段找不到。所以它进的是降级记录，不是异常。
FALLBACK_SCANNER = "scanner_only"

#: 仓库目录不在本地 —— 100+ 仓的跑批里这是常态，不是错误。
FALLBACK_REPO_ABSENT = "repo_not_available"

#: 单个文件解析失败。粒度是文件而不是仓库：一个仓里坏一个文件，
#: 不该把整个仓都算成"没覆盖"。
FALLBACK_EXTRACT = "extraction_failed"

#: 整个 L0 没跑完（外层兜底）。
FALLBACK_L0_INCOMPLETE = "l0_stage_incomplete"

#: L0-b 推断这一整段没跑起来（没配 key、LLM 报错等）。
FALLBACK_L0B_UNAVAILABLE = "l0b_unavailable"

#: 推断出了候选规则，但缺正负样本、没通过准入。
FALLBACK_L0B_UNADMITTED = "l0b_candidates_unadmitted"

#: 模型回的不是调用名（填成了 ipc/napi 这类类别词），该条推断作废。
FALLBACK_L0B_VAGUE = "l0b_vague_kind"

IMPACT_SCANNER = "未安装 tree-sitter，接口提取改用内置扫描器；经宏展开生成的类声明可能被漏掉，攻击面召回下降"
IMPACT_REPO_ABSENT = "该仓库不在本地 repos/ 目录下，本层未提取其任何接口；报告中不得声称已覆盖该仓库"
IMPACT_EXTRACT = "该文件未能完成接口提取，其中的 IPC 分支未进入本层产物；对应的攻击面入口缺失"
IMPACT_L0_INCOMPLETE = "L0 未能产出全部产物，攻击面建模不完整；后续各层仍会运行，但其覆盖结论的可信度以本次缺失为准"
IMPACT_L0B_UNAVAILABLE = "L0-b 推断未能运行，规则库只有 L0-a 的手工规则；未写进手工规则的类型不会有检出能力"
IMPACT_L0B_UNADMITTED = "L0-b 推断出的候选规则因缺少正负样本而未通过准入，未进规则库；候选本身已留存，补齐公告样本后可复核入网"
IMPACT_L0B_VAGUE = "模型给出的不是调用名（如填成 ipc/napi 这类类别词），该条推断作废；这类规则若放进规则库会永远匹配不到调用点，属于虚假覆盖，故不产出"

# ------------------------------------------------------------ L1 构建服务

#: 目录里放的不是请求的那个提交 —— <b>硬失败，不进降级链</b>。
#:
#: 第一性：这不是"精度档没成、退到广度档"那种能力切换。两种档位构建的
#: 都是同一个目录，所以换档位解决不了这件事。更要紧的是它的后果：
#: 拿 HEAD 的产物贴上 fix^ 的标签，L4 通道 B 就会在两份<b>完全相同</b>的
#: 代码上比行为，得出"有差异"的结论 —— 假验证通过，而全程没有一处报错。
FALLBACK_COMMIT_MISMATCH = "commit_mismatch"

#: 无法证明工作树停在请求的提交上（环境里没有 git / 不是仓库 / git 报错）。
#: 可以继续构建，但产物不能当差分锚点用 —— 见 ``IMPACT_COMMIT_UNVERIFIED``。
FALLBACK_COMMIT_UNVERIFIED = "commit_unverified"

#: 工作树有未提交修改，内容不对应任何一个提交。
FALLBACK_COMMIT_DIRTY = "checkout_dirty"

#: 配了构建镜像，但解析不出它的 digest（没有容器运行时 / inspect 失败）。
#: 此时<b>不能</b>退回宿主机构建再声称环境一致，那条路正是假验证。
FALLBACK_IMAGE_UNRESOLVED = "image_digest_unresolved"

IMPACT_COMMIT_MISMATCH = (
    "目录里的代码不是请求的那个提交，本层拒绝为它产出构建结果；"
    "该提交本次零覆盖，且其产物不得进入任何差分验证"
)
IMPACT_COMMIT_UNVERIFIED = (
    "无法证明构建的就是请求的那个提交，产物不带提交锚点；"
    "差分验证缺少这一重证据，必须自行拒绝而不是当作通过"
)
IMPACT_COMMIT_DIRTY = (
    "工作树有未提交修改，构建出的代码不对应任何提交；"
    "本次产物只反映当下这一份工作树，不可复现、不可作差分锚点"
)
IMPACT_IMAGE_UNRESOLVED = (
    "配了构建镜像却拿不到它的 digest，无法证明两次构建环境同源；"
    "本仓降为广度档，其 finding 不具备 PoC 条件"
)

# ------------------------------------------------------------ 精度档建库自检（L2）

#: 建库命令跑完了、CodeQL 也自报 ``finalised: true``，但它的 C++ 抽取器
#: 一个 TU 都没抽成 —— 即"构建命令没编过任何东西"。
#:
#: 第一性：``database create`` 的退出码、``codeql-database.yml`` 的
#: ``finalised``、乃至 L2 记的 tier，在**真建成的精度库**与**什么都没编
#: 出来的空库**上完全一样。实测：给一条所有 TU 都编译失败的合成命令，
#: 退出码 0、``finalised: true``、零降级，L2 于是把 52 条广度级的 finding
#: 全部标成 precision。"编了"与"没编"唯一分得开的判据是 CodeQL 自己写的
#: ``diagnostic/extractors/cpp/summary.jsonl`` 里的 ``extractor-successes``
#: （实测：真构建 16/0，空构建 0/17）。
FALLBACK_PRECISION_NO_EXTRACTION = "precision_no_extraction"

#: 上一条判据读不到（旧版 CodeQL 没写这个文件）。
#:
#: 不判失败：这是**测量**缺口，不是失败的证据；拿它判失败会让"CodeQL 换了
#: 个内部文件名"变成"整个精度档静默停摆"，那是比缺口更大的风险。
#: 但必须留痕——"这次没法自证"与"这次自证通过"在报告里不能长得一样。
FALLBACK_PRECISION_SELFCHECK_UNAVAILABLE = "precision_selfcheck_unavailable"

#: 包装脚本的路径交不到 CodeQL 手上（含空白，而 ``--command`` 按空白切词）。
FALLBACK_BUILDWRAP_PATH_UNUSABLE = "buildwrap_path_unusable"

#: 精度档采纳了**交付包拆出的** compdb，而它与本次校验的检出**是不是同一棵树
#: 证明不了**。
#:
#: 第一性：``build_precision`` 的判据是"这个仓**被真实编译过**"，交付的整产品
#: compdb 完全满足它——它就是那次真实构建的原始产物，比本机跑一次组件级
#: ``Build.sh`` 更接近真实。但两份编译参数描述的是**两棵树**，而这条降级说的
#: 是：交付的那棵树不在本机上（真机交付常常只留 compdb 与 manifest），
#: 或者它没有 git / 不是仓库 / 有未提交修改，于是"同一棵树"这句话无从核对。
#:
#: 与 :data:`FALLBACK_COMPDB_PROVENANCE_MISMATCH` **必须分开**：那条是"查过了，
#: 确实不是一个提交"，这条是"查不了"。合成一条会让下游分不清该不该去修导入，
#: 而这两者的处置完全不同——后者补一份 git 历史或一次 ``git rev-parse`` 就没了，
#: 前者是导入时就记错了提交、修的是 ``split_product_compdb(commit=...)``。
#:
#: 不判失败（那会把交付包的价值抹掉，覆盖率恒为 0），但必须留痕：否则
#: "已在精度档验证"这个声明会覆盖到一份提交不明的构建上——正是本层最不能
#: 接受的那种静默失效。
FALLBACK_COMPDB_PROVENANCE = "compdb_provenance_unverified"
IMPACT_COMPDB_PROVENANCE = (
    "精度档采纳的是交付包拆出的 compdb，它与本次校验的检出是不是同一棵树"
    "证明不了（交付的源码树不在本机、或不是可读的 Git 工作树）；"
    "函数级信息与跨过程路径据它得出，而这份编译参数描述的那棵树"
    "未必是被分析的这一棵。能力的**有无**不受影响，"
    "但报告不得据此声称'编译参数与本次检出逐位对齐'"
)

#: 同一件事，但**查过了、确实不是一个提交**：交付的 compdb 出自一棵停在其他
#: 提交上的树。
#:
#: 第一性：这比"证明不了"严重，不是同一个量级。证明不了只说明本地缺证据；
#: 这条是**有证据说明这批编译参数不是给这份代码的**——拿 fix 那棵树的
#: ``-I`` 与宏定义去编 fix^ 的源码，两棵树都能编出东西、都不报错，而 CodeQL
#: 建出来的库描述的是另一个版本的调用图。它不会以任何形式报错。
#:
#: 为什么仍然只记录、不拒绝这次采纳：拒绝在这里**除不掉那份坏输入**。
#: ``l1_build.context._compdb_file`` 照样会把它拿给 L4 编 harness（那边的
#: 采纳判据不看 ``BuildResult``），于是拒绝的唯一后果是 L2 白白失去跨过程
#: 数据流，而坏输入原样还在。该修的地方在导入时——``split_product_compdb``
#: 的 ``commit`` 要填**交付件真正对应的提交**，而不是默认的 ``HEAD``。
#: 这里负责让它在报告里无处可藏。
FALLBACK_COMPDB_PROVENANCE_MISMATCH = "compdb_provenance_mismatch"
IMPACT_COMPDB_PROVENANCE_MISMATCH = (
    "精度档采纳的交付 compdb 出自另一棵停在其他提交上的源码树；"
    "据它得到的函数级信息与跨过程路径描述的是那个版本的代码。"
    "能力的**有无**不受影响，但本次该仓的一切函数级结论都不得声称"
    "对应本次检出的代码；交付侧应按 compdb 真正对应的提交重新拆分交付包"
)

#: 本次构建请求带了 SINK_HIT 探针，而 L1 没有把它插进被编译的源码。
#:
#: 第一性：``BuildRequest.instrument`` 是一条**声明**，不是一个已经发生的事实。
#: 它进了缓存 key（``service._cache_key``），却没有任何一处把它变成被编译的源码
#: 上的那一行 —— 于是产物里没有探针，而 ``VariantPair.instrumented`` 是调用方
#: 按"我请求了探针"填的 True。两者一起构成最坏的那种组合：**请求方以为有探针，
#: 产物里没有，而"探针不在"与"没走到 sink"在产物上完全一样**。
#:
#: 为什么不能只在 L4 那一侧拦：L4 手上有二进制，但它分不清"探针被内联吃掉了"
#: 与"这次根本没插桩"，而这两者的处置一个是换优化级别、一个是接上插桩这条线。
#: 说清是哪一种，只能在**构建侧**说 —— 因为只有构建侧知道自己做过什么。
#: 所以这条降级由 L1 每次"带着 instrument 建成了东西"时记下。
#:
#: 与 ``FALLBACK_COMPDB_PROVENANCE`` 的关系：那条说的是"编译参数描述的是另一棵树"，
#: 这条说的是"这次构建里根本没有探针"。两条可以同时成立（采纳 + 请求探针），
#: 而且那时通道 B 是**双缺**：既没有本机构建的载体，也没有探针。
FALLBACK_INSTRUMENT_NOT_APPLIED = "instrument_not_applied"
IMPACT_INSTRUMENT_NOT_APPLIED = (
    "本次构建请求带了 SINK_HIT 探针，而 L1 没有把它插进被编译的源码，"
    "产物里没有探针——通道 B 少掉'触发路径确实经过 sink'这一重证据，"
    "只剩行为差分；而探针丢失与'没打中 sink'在产物上完全一样，"
    "报告不得把'没有 SINK_HIT'读成'没走到 sink'"
)

#: 同一个仓在 ``<data_root>/compdb/`` 下有多份 ``<repo>__*`` 目录，而本次要的
#: 那一份（``<repo>__<commit>``）不在其中。
#:
#: 精度档**不猜**（与 ``l1_build.context._compdb_file`` 同一条纪律）：拿 fix 的
#: 编译参数去编 fix^ 的 PoC 是错的，而两份 compdb 都合法、都能编出东西、都不报错。
#: 这与 :data:`FALLBACK_COMPDB_PROVENANCE` 不是同一件事——那条是"标签对不上但
#: 只有一份"，这条是"有几份，不知道哪一份是本次要的"，所以它的处置是**不采纳**。
FALLBACK_COMPDB_AMBIGUOUS = "compdb_ambiguous"
IMPACT_COMPDB_AMBIGUOUS = (
    "同一个仓存在多份编译数据库而本次要的那一份缺席，精度档不敢挑一份来用；"
    "该仓只能走广度档，其 finding 不具备 PoC 条件"
)

IMPACT_PRECISION_NO_EXTRACTION = (
    "构建命令跑完了但没有任何一个翻译单元编译成功，CodeQL 库是空的；"
    "它看起来与真建成的精度库完全一样，但不能支撑跨过程数据流，"
    "本仓降为广度档，其 finding 不具备 PoC 条件"
)
IMPACT_PRECISION_SELFCHECK_UNAVAILABLE = (
    "无法读取 CodeQL 的抽取器自检记录，本次精度档建库是否真的编过代码缺少"
    "独立证据；下游不得仅凭 tier=precision 认定该库具备跨过程数据流能力"
)
IMPACT_BUILDWRAP_PATH_UNUSABLE = (
    "交给 CodeQL 的构建脚本路径含空白，而 --command 按空白切词后直接 exec，"
    "它会找不到脚本；本仓降为广度档，其 finding 不具备 PoC 条件"
)

# ------------------------------------------------------------ 抑制表回边（L7 → L3/L2）

#: L7 没有可用的逐 query 实测统计，抑制表未产出。
#:
#: 第一性：这张表是"规则级剪枝"的全部依据。它没产出时 L3 会读回一张空表，
#: 表现为"抑制率 0%"——与"规则都很准、没有可抑制的"在产物上无法区分。
FALLBACK_SUPPRESSION_UNAVAILABLE = "suppression_table_unavailable"

#: 抑制表存在但本轮没经回边送到消费者手上，L2 退回内置文献黑名单。
FALLBACK_SUPPRESSION_LITERATURE = "suppression_table_literature_only"

#: L7 基准评测开工时就没有可用的 LLM。
#: 与 ``calibration_evaluation_failed`` 分开：那条是"试了、失败了"，这条是
#: "压根没法试"。分开的理由是**代价不同** —— 基准评测要先做一遍小时级的
#: CodeQL 建库才轮到 L3 判定，而"没有 LLM"在第 1 秒就能判定。实测踩过一次：
#: 没配凭据时整整跑了 5 小时，最后一步才报失败。
FALLBACK_CALIBRATION_NO_LLM = "calibration_no_llm_at_start"

IMPACT_SUPPRESSION_UNAVAILABLE = (
    "L7 未产出实测抑制表，L3 本轮读到空表：规则级剪枝实际未生效，"
    "报告中的抑制率不得当作实测值引用"
)
IMPACT_SUPPRESSION_LITERATURE = (
    "L2 使用文献经验黑名单而非 OpenHarmony 实测表；"
    "被关掉的 query 是文献上的低精度规则，不是本仓库实测结论"
)

# ------------------------------------------------------------ 编排层

#: 单层运行崩溃，本层零产物，其余层继续。
#:
#: 第一性：一层崩溃不该让整批停摆——八层里有六层不依赖崩溃层也能产出
#: 有意义的结论（覆盖矩阵、缺口清单等）。但"继续"必须留痕：
#: 没有这条降级，崩溃层与"跑过但零命中"在产物上无法区分。
FALLBACK_PIPELINE_STAGE_CRASHED = "pipeline_stage_crashed"

IMPACT_PIPELINE_STAGE_CRASHED = (
    "该层本次未产出任何产物，下游各层据此的结论缺少这一层输入；"
    "报告中的相关数字只反映其余各层，不得读作全流水线结论"
)

# ------------------------------------------------------------ L2 内核静态分析

#: 内核/驱动仓要用的 smatch / Coccinelle 不在 PATH 上。
#:
#: 第一性：内核仓走不了 CodeQL 数据流（跨内核态的数据流要内核构建库）。
#: 若把"工具没装"静默处理成"这个仓没有 finding"，报告里就会把
#: <b>零覆盖</b>写成<b>零漏洞</b>。所以缺哪件工具必须逐件留痕，
#: 并把该仓的覆盖结论标成"未分析"而不是"干净"。
FALLBACK_KERNEL_TOOL_MISSING = "kernel_tool_missing"

IMPACT_KERNEL_TOOL_MISSING = (
    "该内核/驱动仓所需的内核静态分析工具未安装，本仓未经分析；"
    "报告不得把它计作已覆盖，也不得据其零命中判断该仓无漏洞"
)

# ------------------------------------------------------------ L2 多语言（ArkTS/JS）

#: 本轮声明了 javascript 语言，却<b>一个仓都没分析成</b>。
#:
#: 第一性：这与"该语言的代码没有漏洞"必须分开。ArkTS 仓要么靠 CodeQL 的
#: JS 前端建库、要么根本没分析；把后者记成零命中，报告里的"已覆盖 ArkTS 仓 N 个"
#: 就是假的。触发条件是「请求了 JS 仓 ∧ 成功建库数 == 0」，可核对、不可绕过。
FALLBACK_JS_ENGINE_UNAVAILABLE = "js_engine_unavailable"

IMPACT_JS_ENGINE_UNAVAILABLE = (
    "声明了 JavaScript/ArkTS 语言但没有任何仓库完成建库，该语言本轮零覆盖；"
    "报告不得声称已分析 ArkTS 代码，其零命中不得读作该语言无缺陷"
)

# ------------------------------------------------------------ L4 输入闸门

#: 喂给 L4 的 finding **结构上就构造不出可锚定的期望签名**，进 harness 生成
#: 之前就注定失败。
#:
#: 第一性：判据落在"能不能锚住崩点"，而不是 ``path_complete``。区别很要紧：
#: ``missing-null-test`` 是 problem-kind query，**本来就不产生数据流路径**，
#: ``path_complete=False`` 对它是常态 —— 拿它当闸门会误杀一整类合法告警。
#: 真正的硬伤是 ``sink.func`` 为空：那时 (1) 定向 fuzz 无从瞄准 sink、
#: (2) SINK_HIT 探针插不上、(3) 期望签名的函数名那一半落空，只剩一个行号，
#: 而宏展开/内联会把行号挪走。这样的输入无论花多少算力都验证不出东西，
#: 却会烧掉 ``max_poc_attempts`` 的预算与对应的模型调用。
#:
#: 它必须**具名**给出来而不是静默跳过：跳过会让报告里的 PoC 分母凭空缩小，
#: 读者看到"没验证出东西"却看不到"这批输入本就无法验证"。
FALLBACK_POC_INPUT_INSUFFICIENT = "poc_input_insufficient"

IMPACT_POC_INPUT_INSUFFICIENT = (
    "该 finding 缺少可锚定的函数级位置信息（sink.func 为空），无法生成"
    "能锚住崩点的 harness、也无法插入 SINK_HIT 探针；本层主动放弃验证，"
    "**未消耗任何 fuzz/模型尝试**。它不是「验证后未发现漏洞」，报告中"
    "不得把它读作该处无缺陷"
)

# ------------------------------------------------------------ L4 形态（形态 1/2/3 与通道正交）

#: 该 finding 需要形态 2/3（组件级/整机级），但本工具只能交付形态 1（单元级）。
FALLBACK_POC_SHAPE = "poc_shape_degraded"

IMPACT_POC_SHAPE = (
    "PoC 只做到单元级：证明了函数本身可利用，但未证明真实调用者关系或跨权限边界的影响；"
    "报告的'影响证明'一栏不得据此声称已达到组件级或整机级验证"
)

# ------------------------------------------------------------ 覆盖矩阵一致性（L0 ↔ L7）

#: L0 的规则覆盖矩阵与 L7 的最终矩阵对同一 CWE 给出了不同答案。
#:
#: 第一性：这两张矩阵用<b>两个独立定义的类</b>表达同一张事实表（L0 的
#: ``l0_attack_surface.schema.CoverageMatrix`` 与 L7 的
#: ``l7_report.schema.CoverageMatrix``，行都是 ``core.CoverageRow``）。
#: L7 的行是从 L0 行构造出来的，因此二者本该逐格相等；一旦某个 CWE 的
#: ``has_rule`` 在两侧不一致、或 L7 丢了 L0 有的一行，就说明构造过程里
#: 有人"重新推导"了本该照抄的事实。它不抛异常、报告照样生成——只是规则
#: 覆盖率悄悄变成了两个互相矛盾的数。
FALLBACK_COVERAGE_MATRIX_MISMATCH = "coverage_matrix_mismatch"

IMPACT_COVERAGE_MATRIX_MISMATCH = (
    "L0 与 L7 对同一 CWE 的规则覆盖给出了不同结论；报告中的规则覆盖率"
    "不得引用，须先查明是 L7 覆盖重建覆盖了 L0 的权威事实，还是 L0 矩阵缺失"
)
