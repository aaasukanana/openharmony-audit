"""build_service —— 全系统最重要的一个函数签名。

第一性：这个模块只暴露<b>一个</b>方法。
它被 L2/L4/L6/L7 四处调用，每多一个入口，
缓存就无法共享，历史 commit 的构建坑就要多踩一遍。

## 缓存 key 里为什么必须有工具链指纹

升级 CodeQL 会改变分析结果。如果 key 里没有工具链版本，
升级之后会命中旧缓存——"缓存命中了，但结果是上个版本的"，
而且它<b>看起来完全正常</b>。这是最隐蔽的一类错误，
所以 ``_probe_toolchain`` 的结果是 key 的一等成分，不是诊断信息。

## 历史 commit 是本层最容易低估的坑

``commit`` 可以是几年前的。那时候的构建脚本、依赖、工具链
都可能与 HEAD 不同。所以本层对每个 ``(repo, commit)`` 独立构建、
独立缓存、独立降级——绝不复用 HEAD 的结果。
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from ohos_audit.core import (
    FALLBACK_COMMIT_DIRTY,
    FALLBACK_COMMIT_MISMATCH,
    FALLBACK_COMMIT_UNVERIFIED,
    FALLBACK_IMAGE_UNRESOLVED,
    FALLBACK_INSTRUMENT_NOT_APPLIED,
    IMPACT_COMMIT_DIRTY,
    IMPACT_COMMIT_MISMATCH,
    IMPACT_COMMIT_UNVERIFIED,
    IMPACT_IMAGE_UNRESOLVED,
    IMPACT_INSTRUMENT_NOT_APPLIED,
    BuildRequest,
    BuildResult,
    CommandRunner,
    StepContext,
    SubprocessRunner,
    instrument,
)

from .checkout import (
    Checkout,
    find_runtime,
    resolve_image_digest,
    verify_checkout,
)
from .compdb import build_breadth, build_precision
from .degradation import (
    CHAIN,
    build_subject,
    mark_unverifiable,
    next_tier,
    to_degradation,
)
from .schema import BuildAttempt

#: 探指纹时看的四个工具。顺序固定，因为它决定指纹字符串的字节。
_TOOLCHAIN_TOOLS: tuple[str, ...] = ("gn", "ninja", "clang", "codeql")

#: 探版本命令。不是每个工具都认 ``--version``；认不了的走 ``which`` 路径。
_VERSION_ARGS: dict[str, tuple[str, ...]] = {
    "gn": ("--version",),
    "ninja": ("--version",),
    "clang": ("--version",),
    "codeql": ("version",),
}


@dataclass(frozen=True)
class _Plan:
    """一次构建的"料"：建哪一份代码、在哪个环境里建。

    做成一个对象而不是往 ``_attempt`` 上挂五个参数，是因为这几项
    <b>必须同时成立</b>：源目录、它的提交锚点、镜像、运行时、镜像 digest。
    拆成散参数时，最容易犯的错是某个分支只更新了其中几项——
    于是结果里带着一个提交锚点，而它描述的是另一个目录。
    """

    source_root: Path
    #: 工作树校验的结果。``commit`` 为 None = 证明不了。
    checkout: Checkout
    #: 调用方**显式**指定的 checkout（``BuildRequest.source_root``），没指定时为 None。
    #:
    #: 与 ``source_root`` 的区别很重要：后者已经回落到了工作树，永远非空。
    #: ``companions``（依赖仓）的合并规则要看的是**这一个**——把回落后的路径
    #: 当成显式指定，会让声明了依赖仓的构建悄悄退回单仓建库，
    #: 而后果是跨仓规则安静地零命中。见 ``compdb.resolve_source_root``。
    explicit_root: Path | None = None
    image: str | None = None
    runtime: str | None = None
    #: 镜像解析出的 digest。``image`` 为空时保持 None —— 宿主机构建。
    image_digest: str | None = None
    #: 镜像解析失败的原因。非空时精度档直接判失败，不退回宿主机构建。
    image_error: str = ""

    @property
    def verified(self) -> bool:
        return self.checkout.verified


@instrument("L1", "build", sample_memory=False)
def _timed_build(
    ctx: StepContext,  # noqa: ARG001 - @instrument 契约，理由见本函数 docstring
    service: OHOSBuildService,
    req: BuildRequest,
) -> BuildResult:
    """给一次构建计时并记进 metrics。

    做成模块级函数而不是类的方法：``instrument`` 的契约是
    「第一个位置参数是 ctx」，方法上的第一个参数却是 ``self``。
    写成方法能跑（Python 不拦），但埋点会去 ``self.recorder`` 上找记录器，
    抛 AttributeError——而那个异常会被 ``build`` 的 except 捕获，
    于是"埋点坏了"在报告里表现为"构建失败"。这个坑值得写下来。
    """
    return service._do_build(req)  # noqa: SLF001 - 同模块内的内部协作


class OHOSBuildService:
    """统一构建入口 —— ``core.BuildService`` 协议的本项目实现。

    第一性：类的名字里带 ``OHOS`` 是有意的。上层依赖的是 core 里的
    <b>协议</b>，不是这个具体类；将来如果换成远程构建机，
    只需新写一个实现类，L4/L6/L7 一行都不用改。
    """

    def __init__(self, ctx: StepContext, *, runner: CommandRunner | None = None) -> None:
        self.ctx = ctx
        # runner 可注入：单测用假 runner 走完整个降级链，不需要真工具链。
        self.runner = runner or SubprocessRunner()
        self._toolchain_version = self._probe_toolchain()
        #: 本次运行的全部构建尝试。**只记缓存未命中的那些**——
        #: 命中缓存意味着这次没有真的尝试过什么，编一条尝试记录进去
        #: 会让"这个仓为什么构建不过"的诊断指向一次并不存在的执行。
        self.attempts: list[BuildAttempt] = []
        #: 工作树校验与镜像解析的进程内备忘，键是 (源目录, 提交, 镜像)。
        #:
        #: 这两件事都要在<b>缓存之外</b>做（它们的结论进缓存 key），
        #: 没有备忘的话，每一次 ``build()``——包括每一次缓存命中——
        #: 都要重新敲三下 git 和一个 ``image inspect``。
        self._plans: dict[tuple[str, str, str], _Plan] = {}
        #: 已经记过的降级，键是 (仓, 提交, fallback)。
        #: 一条降级链会按档位重复走到同一处校验，不去重的话
        #: 报告里同一个原因会按档位数重复出现，把真正的降级淹掉。
        self._noted: set[tuple[str, str, str]] = set()

    @property
    def toolchain_version(self) -> str:
        """本次运行的工具链指纹。进缓存 key，也进报告。"""
        return self._toolchain_version

    # ---------------------------------------------------------- 唯一入口

    def build(self, req: BuildRequest) -> BuildResult:
        """构建任意 ``(repo, commit, target)`` 组合。

        调用方：
          L2   ：compdb + codeql_db
          L4 通道 A：sanitizers=["address"]
          L4 通道 B：commit=fix^ 与 fix，各一次，instrument=[sink]
          L6   ：patch=生成的补丁
          L7   ：基准集的约 225 个 fix^ 快照

        ``sanitizers`` / ``instrument`` / ``patch`` 是**声明**，不是已经发生的事实：
        它们进缓存 key（:meth:`_cache_key`），用来保证"两次构建的唯一差别是被测代码"
        这个性质——一次带 ASan、一次不带的两次构建，指纹本来就该不同。谁把它们
        变成命令行上的开关是**另一件事**：目前 L4 的 harness 与 L6 的补丁复验各自
        在编译自己那份产物时加开关（``channel_a.harness`` / ``RebuildArtifact``），
        而 L1 这条路线只认 ``build.sh`` 里写了什么。带 ``instrument`` 的请求建成的
        产物里**没有探针**，这一条由 :meth:`_note_instruments` 如实记录。

        <b>本方法不抛异常。</b>它是服务层，抛一次的代价是调用它的四层
        全部停摆，而"这个仓构建不了"恰恰是最常见的情况之一。

        计时走模块级的 ``_timed_build`` 而不是给本方法加装饰器：
        ``instrument`` 把<b>第一个位置参数</b>当作 ``ctx``，
        在方法上它会拿到 ``self``——于是埋点去 ``self.recorder`` 上找记录器，
        抛 AttributeError，而且这个异常还会被下面的 except 吃掉，
        伪装成"构建服务内部异常"。**埋点本身坏了，但报告里看起来像构建坏了。**
        """
        try:
            result = _timed_build(self.ctx, self, req)
        except Exception as e:  # noqa: BLE001 - 服务层契约：失败也必须是一个 BuildResult
            self.ctx.degradations.record(
                repo=req.repo,
                error=f"构建服务内部异常：{type(e).__name__}: {e}",
                fallback="build_service_error",
                impact="该仓没有构建结果，调用方须按'无构建'处理；"
                "不要把它当作'构建成功但无发现'",
                # 带 subject：这条与链条上那些说的是同一件事——"这个仓本次
                # 落没落到精度档"，而它的 impact 断言的是这个仓的能力状态。
                # 后续尝试真建成了，这句"该仓没有构建结果"就成了假话。
                subject=build_subject(req.repo, req.commit),
            )
            return BuildResult(status="failed", poc_capable=False)
        # 建成了才有资格谈"探针在不在产物里"：失败的结果本来就没人会去查
        # （``channel_b.variants`` 直接抛 BuildError）。放在**唯一入口**上，
        # 缓存命中也算——命中意味着"本次没有重新插桩"，而请求方拿到的仍是
        # 一个自称带探针的请求对应的产物。
        if result.status == "ok":
            self._note_instruments(req)
        # 精度档做成了 = "这个仓落在哪一档"这件事有了结论，把此前那些
        # "它没做成"的记录撤掉。
        #
        # 第一性：这里<b>不是</b>在粉饰。链条一层层往下走时每一步都记（哪一步断的
        # 是诊断信息，留在 build_log.attempts 与 events 里），但只要最后真编出来了，
        # 账上再留一条"该仓只能走广度档"就是**假话**——而这个仓的
        # ``actual_tier`` 同时写着 precision。最要紧的是：这不是假设。
        # 实测一轮里 L1 先按产品名构建失败、再被模型建议的组件构建救回来，
        # 于是报告同时印出这两种说法，两边都"有出处"。
        #
        # 判据用 ``poc_capable`` 而不是 ``status == "ok"``：广度档成功也是 ok，
        # 而"只有精度档具备 PoC 条件"正是本项目对两个档位的定义
        # （见 l1_build.degradation 的模块 docstring）。用 ok 判会让一次广度档
        # 成功把"没到精度档"这条真话也撤掉。
        if result.poc_capable:
            self.ctx.degradations.retract(
                subject=build_subject(req.repo, req.commit)
            )
        return result

    # ---------------------------------------------------------- 内部

    def _do_build(self, req: BuildRequest) -> BuildResult:
        """带缓存的构建。

        缓存的是<b>整条降级链的最终结果</b>，不是某一次尝试——
        否则一个必然失败的仓每次调用都要把 precision → breadth → lexical
        重走一遍，而它恰恰是最费时的那种。

        "建的是哪一份代码、在哪个环境里建"这两件事在<b>缓存之外</b>算，
        因为它们的结论要进缓存 key。放在里面算的后果是：key 只能表达
        "请求了什么"，而缓存里存的却是"实际建了什么"——两者一旦不一致，
        缓存就会把 A 目录的产物交给一个问 B 目录的调用方。
        """
        plan = self._plan(req)
        if plan.checkout.mismatch:
            # 硬失败，且不进缓存：这不是"这一档没成"，是"这一份代码不是
            # 请求的那一份"。把它缓存起来，等于让后面每一个问同一个提交的
            # 调用方都拿到一份不属于它的产物。
            return mark_unverifiable(self._build_with_chain(req, plan))

        memo = self.ctx.store.memoize(
            kind="build_result",
            key=self._cache_key(req, plan),
            model=BuildResult,
            compute=lambda: self._build_with_chain(req, plan),
        )
        return mark_unverifiable(memo.value)

    # ---------------------------------------------------------- 建什么

    def _plan(self, req: BuildRequest) -> _Plan:
        """算清楚这次建哪一份代码、用哪个环境。**进程内只算一次。**"""
        key = (str(self._source_root(req)), req.commit, req.image or "")
        cached = self._plans.get(key)
        if cached is None:
            cached = self._make_plan(req)
            self._plans[key] = cached
        return cached

    def _make_plan(self, req: BuildRequest) -> _Plan:
        root = self._source_root(req)
        explicit = Path(req.source_root) if req.source_root else None
        checkout = verify_checkout(self.ctx, self.runner, root, req.commit)
        image = req.image or None
        if not image:
            # 宿主机构建：没有镜像可比，也就没有环境锚点。
            # 这不是失败，但它意味着产物<b>不能</b>用来做差分——由
            # ``BuildResult.image_digest is None`` 如实表达，下游自己拒绝。
            return _Plan(source_root=root, explicit_root=explicit, checkout=checkout)
        runtime = find_runtime(self.runner)
        digest, error = resolve_image_digest(self.runner, image, runtime)
        return _Plan(
            source_root=root,
            explicit_root=explicit,
            checkout=checkout,
            image=image,
            runtime=runtime,
            image_digest=digest,
            image_error=error,
        )

    def _source_root(self, req: BuildRequest) -> Path:
        """要建的那份代码放在哪。

        ``repo`` 说的是"哪个仓库"，不是"哪一份代码"：历史提交与 L5 物化出的
        fix^ 快照根本不在 ``repos/<repo>`` 下。所以显式给了就用显式的，
        没给才回落到工作树。回落之后是不是真的停在 ``commit`` 上，
        由 ``verify_checkout`` 说了算——这里不做假设。
        """
        if req.source_root:
            return Path(req.source_root)
        return self.ctx.workspace.repos / req.repo

    def _note(
        self,
        req: BuildRequest,
        fallback: str,
        error: str,
        impact: str,
        *,
        tier_subject: bool = False,
    ) -> None:
        """记一条关于"建了什么"的降级，同一个原因只记一次。

        ``tier_subject=True`` 用于<b>本身就在断言这个仓落在哪一档</b>的那几条
        （目前只有"镜像 digest 拿不到 → 本仓降为广度档"）：它们要和链条上的
        记录一起参与"以最后为准"，否则同一个仓会同时被说成广度档与词法档。
        其余几条（提交脏 / 提交证明不了 / 没插桩）说的是产物的另一重性质，
        构建成功也不改变它们，所以各自独立、不折叠。
        """
        key = (req.repo, req.commit, fallback)
        if key in self._noted:
            return
        self._noted.add(key)
        self.ctx.degradations.record(
            repo=req.repo,
            error=error,
            fallback=fallback,
            impact=impact,
            subject=build_subject(req.repo, req.commit) if tier_subject else None,
        )

    def _note_instruments(self, req: BuildRequest) -> None:
        """请求里带探针时，说清这次**没有**插桩。

        第一性：``BuildRequest.instrument`` 是调用方的一条**声明**，而 L1 把它
        当成了已经发生的事实——它进缓存 key（:meth:`_cache_key`），却没有任何
        一处把它变成被编译源码上的那一行。于是产物里没有探针，而
        ``channel_b.VariantPair.instrumented`` 是调用方按"我请求了"填的 True。
        这个组合的后果不是"少一条证据"，是**把噪声读成证据**：探针不在二进制里，
        于是每次运行都没有 SINK_HIT，而"没有 SINK_HIT"与"没走到 sink"在产物上
        完全一样。

        所以在这里出声，而不是等 L4 在二进制上查不到探针再猜。L4 那边
        （``channel_b.differential._check_probe_intact``）只看得见"探针不在"，
        看不见"是没插、还是被内联吃掉"，而这两件事的处置一个在构建侧、一个在
        编译开关——只有构建侧知道自己做过什么。
        """
        if not req.instrument:
            return
        names = "、".join(sorted(item.symbol for item in req.instrument))
        self._note(
            req,
            FALLBACK_INSTRUMENT_NOT_APPLIED,
            f"本次构建请求了 {len(req.instrument)} 个 SINK_HIT 探针（{names}），"
            f"而 L1 没有把探针插进被编译的源码：探针只进了缓存 key 与请求记录。"
            f"产物里不含探针，通道 B 的'路径确实经过 sink'这一重证据本轮拿不到",
            IMPACT_INSTRUMENT_NOT_APPLIED,
        )

    def _build_with_chain(self, req: BuildRequest, plan: _Plan) -> BuildResult:
        """从请求的档位开始，沿降级链往下走，直到某一档成功。

        每一步都记 ``BuildAttempt``：诊断"这个仓为什么构建不过"时，
        只看最终结果是不够的——需要知道链条断在哪一环。
        """
        if plan.checkout.mismatch:
            # ★ 目录里的代码不是请求的那一份。
            #
            # 这里<b>不进降级链</b>，直接判失败。理由：两种档位构建的是
            # 同一个目录，广度档照样会把这个目录建出来，照样产出产物，
            # 照样被贴上 ``commit`` 的标签——换档位一点忙都帮不上。
            #
            # 后果有多严重值得写下来：L4 通道 B 在 fix^ 与 fix 各建一次，
            # 若两次都建的是工作树当下那一份，它比较的其实是<b>同一份代码</b>，
            # 于是"行为不同"这个结论完全来自噪声或非确定性，而判据会判通过。
            self._note(
                req,
                FALLBACK_COMMIT_MISMATCH,
                plan.checkout.detail,
                IMPACT_COMMIT_MISMATCH,
            )
            return mark_unverifiable(
                BuildResult(
                    status="failed",
                    degraded_to="lexical",
                    poc_capable=False,
                    toolchain_fingerprint=self._toolchain_version,
                    flags=[f"tier={req.tier}", "checkout=mismatch"],
                )
            )

        if not plan.verified:
            # 证明不了 ≠ 不是。可以建，但产物不带提交锚点，
            # 并且必须留痕——"这次建的东西我说不清是哪一份"要能在报告里看见。
            fallback, impact = (
                (FALLBACK_COMMIT_DIRTY, IMPACT_COMMIT_DIRTY)
                if "未提交修改" in plan.checkout.detail
                else (FALLBACK_COMMIT_UNVERIFIED, IMPACT_COMMIT_UNVERIFIED)
            )
            self._note(req, fallback, plan.checkout.detail, impact)

        tier: str | None = req.tier if req.tier in CHAIN else "breadth"
        last_error = ""
        #: 到这一跳为止，每一档各是因为什么没成的。
        #: 跟着跳数一起往记录里传——输出只留最后一条，不带上它们的话，
        #: "为什么到不了精度档"会随被取代的记录一起从报告里消失。
        failures: list[tuple[str, str]] = []
        log_ref: str | None = None

        while tier is not None and tier != "lexical":
            attempt, result = self._attempt(req, tier, plan)
            if result.status == "ok":
                return result.model_copy(
                    update={
                        "toolchain_fingerprint": self._toolchain_version,
                        "log_ref": log_ref or result.log_ref,
                        # 两个锚点各管一半：built_commit 管"代码是哪一份"，
                        # image_digest 管"环境是哪一个"。差分验证要的是
                        # "除被测代码外完全一致"，两半都得有。
                        "built_commit": plan.checkout.commit,
                        "image_digest": plan.image_digest,
                    }
                )
            last_error = attempt.error_class
            log_ref = log_ref or result.log_ref
            floor = next_tier(tier)
            if floor is None:
                break
            # 记降级：从这一档掉到下一档。话术按<b>目标档</b>选，
            # 因为报告读者关心的是"现在拿到了什么能力"。
            #
            # 掉进词法档这一步<b>也要记</b>。它是最要紧的一档——
            # 意味着这个仓本次零覆盖——而它恰恰最容易被漏掉：
            # 末档看起来"没有下一档可去"，于是顺手写在 break 之后。
            # 漏掉它的后果是降级记录里只有"精度档没成"，读的人会以为
            # 至少还有广度档兜着，而实际上连数据库都没有。
            step = to_degradation(
                repo=req.repo,
                commit=req.commit,
                from_tier=tier,
                to_tier=floor,
                error=last_error,
                prior_failures=tuple(failures),
            )
            failures.append((tier, last_error))
            self.ctx.degradations.record(
                repo=req.repo,
                error=step.error,
                fallback=step.fallback,
                impact=step.impact,
                subject=step.subject,
            )
            if floor == "lexical":
                break
            tier = floor

        # 走到词法档 = 连 CodeQL 数据库都没有了
        return mark_unverifiable(
            BuildResult(
                status="failed",
                log_ref=log_ref,
                degraded_to="lexical",
                poc_capable=False,
                toolchain_fingerprint=self._toolchain_version,
                flags=[f"tier={req.tier}", f"failed_because={last_error[:120]}"],
            )
        )

    def _attempt(
        self, req: BuildRequest, tier: str, plan: _Plan
    ) -> tuple[BuildAttempt, BuildResult]:
        """跑一档。返回这次尝试的记录与它的结果。

        ``target`` 的取值有讲究：precision 档用的是配置里的<b>产品名</b>，
        不是 ``req.target``——后者是 CPU 架构（arm64），在 OpenHarmony 里
        两者不是一回事。拿架构当产品名会构建出一个别的东西，
        而它会"成功"——那比构建失败更糟，因为产物与被测代码无关。

        镜像解析不出来时 precision 档直接判失败，由链条降到广度档。
        这是<b>降级</b>而不是硬失败：广度档本来就不建二进制，不需要镜像，
        它的产物不会被拿去差分。硬失败会把这个仓本次的覆盖直接抹成零，
        而"这次没能拿到精度档"仍有可用的产出。
        """
        result: BuildResult
        if tier == "precision" and plan.image_error:
            self._note(
                req,
                FALLBACK_IMAGE_UNRESOLVED,
                plan.image_error,
                IMPACT_IMAGE_UNRESOLVED,
                # 它的 impact 断言"本仓降为广度档"——链条往下走一步，
                # 这句话就不再是最终状态了。
                tier_subject=True,
            )
            result = BuildResult(
                status="failed",
                poc_capable=False,
                flags=[f"tier={tier}", "image=unresolved"],
            )
        elif tier == "precision":
            result = build_precision(
                self.ctx,
                req.repo,
                req.commit,
                self.ctx.cfg.l1.product_name,
                # 同 breadth：传 explicit_root，让 companions 的合并规则
                # 能区分"调用方指定了 checkout"与"回落到工作树"。
                # 构建目录仍是 `explicit_root or repos/<repo>`，与
                # plan.source_root 等价。
                source_root=plan.explicit_root,
                image=plan.image,
                runtime=plan.runtime,
                runner=self.runner,
                companions=req.companions,
                build_script=self._effective_build_script(req),
            )
        else:
            result = build_breadth(
                self.ctx,
                req.repo,
                req.commit,
                # 传 explicit_root 而不是 plan.source_root：后者已经回落到
                # 工作树、永远非空，传它会让 resolve_source_root 误判成
                # "调用方显式指定"，于是 companions 被跳过、静默退回单仓。
                source_root=plan.explicit_root,
                runner=self.runner,
                companions=req.companions,
            )

        ok = result.status == "ok"
        attempt = BuildAttempt(
            repo=req.repo,
            commit=req.commit,
            target=req.target,
            tier=tier,
            ok=ok,
            error_class="" if ok else _failure_note(self.ctx, req.repo),
            log_ref=result.log_ref,
        )
        self.attempts.append(attempt)
        return attempt, result

    def _effective_build_script(self, req: BuildRequest) -> str | None:
        """这次精度档实际会用的构建命令文本。

        **缓存 key 与真正构建必须都从这一个函数取值**：两处各写一遍
        ``req.build_script or cfg...`` 的话，它们迟早会在某次修改里
        分成两个值，而后果是"缓存里的产物是用另一条命令建的，
        却顶替了这一条"——产物有效、格式合法、没有任何报错，
        只有 L4 差分与 L6 复验拿到的二进制来自别的构建方式。

        调用方显式给的最优先；没给才看配置里按仓声明的。
        两者都没有时返回 ``None``，由 ``build_precision`` 走默认形态。
        """
        return req.build_script or self.ctx.cfg.l1.build_scripts.get(req.repo)

    def _cache_key(self, req: BuildRequest, plan: _Plan | None = None) -> str:
        """缓存 key。

        第一性：toolchain_version 必须进 key —— 工具链升级会改变结果，
        不进的话会出现"缓存命中了，但结果是旧工具链的"。

        ``product_name`` 同理必须进 key：它是 GN 的 ``--product-name``，
        决定编译数据库落在 ``out/<product_name>/`` 下的哪一份。换产品名
        而 key 不变，就会命中<b>为另一个产品构建的</b>编译数据库——
        那份产物与被测目标不是同一个东西，但它是有效的、构建是成功的，
        因此不会有任何报错，只有结果悄悄错掉。这正是本项目最想避免的
        那类静默失效。

        ``instrument`` 与 ``sanitizers`` 先排序再进 key：探针的书写顺序
        不影响构建语义，让它影响缓存等于白白拉低命中率
        （既有测试 ``test_build_cache_key_is_instrument_order_independent``
        锁着这条性质）。

        ## 后加的三项，理由都是同一个

        ``commit`` 进 key 说的是"请求的是哪一份代码"，而缓存里存的
        却是"实际建出来的那一份"。中间那段空当正是本层最容易出事的
        地方，所以把实际值也写进 key：

          · ``source_root`` —— 同一个 ``(repo, commit)`` 可以来自不同的
            目录（工作树、L5 的 fix^ 快照）。目录不同就不是同一次构建，
            即使两边都停在同一个提交上。
          · ``built_commit`` —— 校验通过时是解析出的 sha；证明不了时是
            空串。于是"有提交锚点的产物"与"没有的"天然落在两个 key 上，
            一个说不清自己建了什么的产物不会去顶替一个说得清的。
          · ``image`` / ``image_digest`` —— 换了构建镜像而 key 不变，
            会命中<b>为另一个环境构建的</b>二进制。它在差分验证里
            代表"环境一致"，而它其实来自别的环境；这和上面 product_name
            那条是同一类静默失效，只是换了个字段。

        ``plan`` 缺省时现场算一个，而不是退回"只用请求里的字段"那条捷径：
        两条路径算出来的 key 迟早会在某次修改里变成两个值，
        而后果是缓存查询永远命不中却也没有任何报错。这里宁可多敲三下 git。
        """
        plan = plan or self._plan(req)
        return self.ctx.store.key(
            precision_policy=2 if req.tier == "precision" else 0,
            imported_compdb=self._imported_inputs(req, plan),
            repo=req.repo,
            commit=req.commit,
            target=req.target,
            tier=req.tier,
            product_name=self.ctx.cfg.l1.product_name,
            sanitizers=sorted(req.sanitizers),
            instrument=sorted(i.symbol for i in req.instrument),
            patch=req.patch or "",
            source_root=str(plan.source_root),
            built_commit=plan.checkout.commit or "",
            image=plan.image or "",
            image_digest=plan.image_digest or "",
            #: 依赖仓集合必须进 key：库的内容随 source-root 变化，而库路径
            #: 不含这一维度（``db_path`` 只有 repo + commit）。不进 key 的
            #: 话，换了 companions 会静默命中"用另一套 source-root 建的库"
            #: ——产物有效、格式合法，只有命中数是错的。
            companions=sorted(set(req.companions)),
            #: 构建命令必须进 key —— 与 ``image`` / ``product_name`` 同一类
            #: 静默失效：换了构建方式而 key 不变，就会命中<b>用另一条命令
            #: 建出来的</b>二进制与 compdb。它们会被 L4 通道 B 当成"除被测
            #: 代码外完全一致"的一侧，而两次构建其实连编译参数都不同。
            #:
            #: 只在精度档并入：广度档是 ``--build-mode=none``，压根不跑
            #: 构建命令，把它并进去只会让"改了配置但结果不受影响"也全部
            #: 缓存失效。``tier`` 本来就在 key 里，两个档位不会互相命中。
            build_script=(
                self._effective_build_script(req) or ""
                if req.tier == "precision"
                else ""
            ),
            #: 覆盖闸门的判据也要进 key —— 与 ``product_name`` 同一条理由。
            #: 闸门判"这份 compdb 有没有编到被测仓"用的是
            #: ``l1.repo_paths`` / ``l1.repo_manifest``；改了其中之一而
            #: key 不变，就会命中<b>按旧判据裁定的</b>那次结果：原先被
            #: 判 0 的仓继续吃旧的 ``compdb_no_coverage``（丢精度档），
            #: 或者更糟——判据收紧后仍命中原先放行的 ``ok``，
            #: 于是这条闸门被缓存悄悄绕过去了。
            #:
            #: 只进精度档：广度档不查覆盖（``--build-mode=none`` 没有
            #: compdb 可查），并进去只会造成无谓的缓存失效。
            repo_paths=(
                sorted(self.ctx.cfg.l1.repo_paths.items())
                if req.tier == "precision"
                else []
            ),
            repo_manifest=(
                self.ctx.cfg.l1.repo_manifest if req.tier == "precision" else ""
            ),
            tool="ohos_build",
            tool_version=self._toolchain_version,
        )

    def _imported_inputs(self, req: BuildRequest, plan: _Plan) -> list[tuple[str, int, int]]:
        """补齐或替换导入件后，不能继续命中补齐前的降档结果。

        自建路线不加入其输出文件，避免一次构建改变自己的缓存键。
        导入件可能超过百 MB，用路径、大小和纳秒修改时间记录输入版本。
        """
        if req.tier != "precision":
            return []
        script = self._effective_build_script(req)
        if (script and script.strip()) or (
            self.ctx.cfg.l1.product_name.strip()
            and (plan.source_root / "build.sh").is_file()
        ):
            return []
        root = self.ctx.workspace.root / "compdb"
        inputs: list[tuple[str, int, int]] = []
        for path in sorted(root.glob(f"{req.repo}__*/compile_commands.json")):
            try:
                stat = path.stat()
            except OSError:
                continue
            inputs.append((str(path), stat.st_size, stat.st_mtime_ns))
        return inputs

    def _probe_toolchain(self) -> str:
        """探测工具链指纹，进缓存 key。

        指纹取「工具名=版本号」的固定顺序拼接，<b>不含绝对路径</b>——
        路径会随安装位置变化，把它写进去会让同一台机器换个安装目录
        就全部缓存失效，而结果其实完全一样。

        探测失败不记降级：这一层是元数据，缺了它只是缓存粒度变粗，
        不影响任何结论。为它刷屏会让真正的降级淹没在噪声里。

        同理，探测<b>本身</b>也不得抛异常：它在 ``__init__`` 里跑，
        抛出去等于构造不出服务对象，而那样整个 L1 会直接中断。
        "工具链版本没探到"与"这一层干不了活"之间的差距很大，
        不该由一次版本探测抹平。
        """
        parts: list[str] = []
        for tool in _TOOLCHAIN_TOOLS:
            try:
                if self.runner.which(tool) is None:
                    parts.append(f"{tool}=absent")
                    continue
                probe = self.runner.run([tool, *_VERSION_ARGS[tool]], timeout=30)
                parts.append(f"{tool}={_version_token(probe.stdout or probe.stderr)}")
            except Exception:  # noqa: BLE001 - 元数据探测不许影响可用性
                parts.append(f"{tool}=unknown")
        return ";".join(parts)


def _version_token(text: str) -> str:
    """从版本输出里取一个稳定的短串。

    第一性：版本输出里常带构建时间、主机名、许可证段落——那些每次都变。
    原样进指纹会让缓存<b>永远不命中</b>，而失效是静默的（只是变慢），
    没人会去查。所以只取第一行里第一个含数字的词。
    """
    for line in (text or "").splitlines():
        for token in line.replace("(", " ").replace(")", " ").split():
            if any(ch.isdigit() for ch in token):
                return token.strip(",")[:32]
    return "unknown"


def _failure_note(ctx: StepContext, repo: str) -> str:
    """把这一仓最后一条降级的话术取来当失败原因。

    直接复用降级记录，而不是在两条路径上各写一遍措辞——
    两处措辞不一致时，"为什么失败"在日志与报告里会是两个故事。
    """
    for item in reversed(ctx.degradations.items):
        if item.repo == repo:
            return item.error
    return "未记录原因"


def build_service(ctx: StepContext, *, runner: CommandRunner | None = None) -> OHOSBuildService:
    """便捷构造。返回类型满足 ``core.BuildService`` 协议。"""
    return OHOSBuildService(ctx, runner=runner)
