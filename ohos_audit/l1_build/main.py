"""L1 主入口。

第一性：本层是<b>服务层</b>，不是流水线中间的一站。
L4 通道 A/B、L6 补丁重编译、L7 的约 225 个基准快照都直接调
``build_service()``。所以这里的 ``run`` 只做一件事：
把 L0 建议的靶标表变成<b>实际构建出来的东西</b>，并如实回填每一仓
真正落在了哪一档。

## 回填 actual_tier 是这一层最重要的产出

L0 只会说"建议这个仓进精度档"。它不知道这个仓有没有 build.sh、
GN 能不能跑通、依赖齐不齐。这些只有真构建过才知道。
把结果回填，报告才能回答"我们承诺的精度档覆盖率是多少、实际做到了多少"——
这两个数之间的差额，就是本次审计最该被质疑的地方。
"""

from __future__ import annotations

from pydantic import BaseModel

from ohos_audit.core import (
    FALLBACK_L0_INCOMPLETE,
    IMPACT_L0_INCOMPLETE,
    BuildRequest,
    BuildResult,
    CommandRunner,
    StepContext,
    StepResult,
    TargetPlan,
    make_result,
    # §L1 判据 1 的实现。定义在 core 而不是本层：它的消费者是 L7（见下方
    # ``BuildLog.coverage`` 的落盘链路），放本层会让 L7 跨层 import。
    precision_coverage,
)

from .coarse import SeedHit, scan_breadth, scan_precision
from .schema import (
    BuildLog,
    BuildResults,
    CompdbIndex,
    CompdbTier,
    SeedTable,
    TargetPlans,
)
from .service import OHOSBuildService, build_service

LAYER = "L1"
STAGE = "build"

KEY_BUILD_RESULTS = "build_results"
KEY_COMPDB_INDEX = "compdb_index"
KEY_TARGETS_ACTUAL = "targets_actual"
KEY_BUILD_LOG = "build_log"
KEY_SEEDS = "coarse_seeds"

#: 广度档的默认 commit。历史 commit 由调用方显式给出（见 ``run_historical``）。
HEAD = "HEAD"


def run(ctx: StepContext, plans: list[TargetPlan]) -> StepResult:
    """执行本层。**任何情况下都不抛异常**。

    产出：
      · ``build_results``   → L2 / L4 / L6 / L7
      · ``compdb_index``    → L4（编译 PoC 用）
      · ``targets_actual``  → L7 报告（建议档 vs 实际档）
      · ``build_log``       → L7 报告（构建侧摘要）
      · ``coarse_seeds``    → 上下文选择器的种子（**不是 finding**）
    """
    with ctx.step_scope(LAYER, STAGE) as log:
        artifacts: dict[str, str] = {}
        try:
            _collect(ctx, plans, artifacts)
        except Exception as e:  # noqa: BLE001 - 本层同样守着"永不抛"
            log.record(
                error=f"L1 编排中断：{type(e).__name__}: {e}",
                fallback=FALLBACK_L0_INCOMPLETE,
                impact=IMPACT_L0_INCOMPLETE,
            )
        return make_result(ctx, layer=LAYER, stage=STAGE, artifacts=artifacts)


def run_historical(
    ctx: StepContext,
    repo: str,
    commit: str,
    *,
    source_root: str | None = None,
    image: str | None = None,
    runner: CommandRunner | None = None,
) -> StepResult:
    """历史快照构建 —— L7 基准集用（约 225 个 fix^ 快照）。

    第一性：单独给出这个入口是为了让"批量构建历史快照"有一个
    明确的调用点，便于和 L5 的 snapshot 模块对接。

    ``source_root`` 是 L5 物化出的 fix^ worktree 路径。**不传它就等于
    不建历史快照**：``commit`` 只用于命名产物目录，构建读的仍是
    ``repos/<repo>`` 这份工作树，而这会产出一份贴着历史提交标签的
    HEAD 产物。服务层会当场判失败（见 ``l1_build.checkout``），
    不会让它悄悄流下去——但那属于事后拦截，调用方本就该把路径给对。

    <b>它和 ``run`` 走的是同一条构建通路</b>，只是不带靶标表：
    历史 commit 不参与选靶，它只是"把那个版本的代码建出来"。
    复用 ``OHOSBuildService`` 而不是另写一条路径，是因为历史构建
    最容易踩的坑（依赖缺失、GN 参数变化）恰恰是缓存与降级链要处理的事，
    另写一条路径等于把这些坑重新踩一遍。

    ``runner`` 可注入，与 ``build_precision`` / ``build_breadth`` 同一个理由：
    这条路径此前"从未真实跑过"（§L1 风险表自己列为最容易低估的风险），
    而它能不能把 ``source_root`` 与 ``commit`` 正确地交给服务层，
    假 Runner 看得比真构建更清楚——真构建跑绿了也只说明"某一次建成了"，
    看不出它建的是哪一份代码。
    """
    with ctx.step_scope(LAYER, "build_historical") as log:
        artifacts: dict[str, str] = {}
        try:
            service = build_service(ctx, runner=runner)
            result = service.build(
                BuildRequest(
                    repo=repo,
                    commit=commit,
                    tier="breadth",
                    source_root=source_root,
                    image=image,
                    companions=list(ctx.cfg.l1.companion_repos),
                )
            )
            artifacts[KEY_BUILD_RESULTS] = ctx.store.put_json(
                BuildResults(by_repo={repo: result}), "build_results"
            )
            if result.compdb:
                artifacts[KEY_COMPDB_INDEX] = ctx.store.put_json(
                    CompdbIndex(by_repo={repo: result.compdb}), "compdb_index"
                )
            artifacts[KEY_BUILD_LOG] = ctx.store.put_json(
                BuildLog(
                    attempts=service.attempts,
                    toolchain_version=service.toolchain_version,
                    tiers=[CompdbTier(tier="breadth", repos=[repo])],
                ),
                "build_log",
            )
        except Exception as e:  # noqa: BLE001
            log.record(
                repo=repo,
                error=f"历史快照构建中断（{commit}）：{type(e).__name__}: {e}",
                fallback=FALLBACK_L0_INCOMPLETE,
                impact=IMPACT_L0_INCOMPLETE,
            )
        return make_result(ctx, layer=LAYER, stage="build_historical", artifacts=artifacts)


# ============================================================ 编排


def _collect(ctx: StepContext, plans: list[TargetPlan], artifacts: dict[str, str]) -> None:
    service = build_service(ctx)
    # plans 为空（L0 没产出靶标）时退回本次运行的仓库列表：广度档的语义
    # 本来就是"全部仓库"，不该因为没有靶标表就不干活。合成 TargetPlan
    # 而不是另写一条循环，是为了让下游只有<b>一条</b>代码路径——
    # 两条路径的差别迟早会在某次修改里变成不一致。
    targets = plans or [
        TargetPlan(repo=repo, priority_score=0.0, precision_tier=False, breadth_only=True)
        for repo in sorted(set(ctx.run.repos))
    ]

    results: dict[str, BuildResult] = {}
    compdbs: dict[str, str] = {}
    actual: list[TargetPlan] = []
    seeds: list[SeedHit] = []

    for plan in targets:
        result, tier = _build_repo(ctx, service, plan)
        results[plan.repo] = result
        if result.compdb:
            compdbs[plan.repo] = result.compdb
        actual.append(_with_actual_tier(plan, tier))
        seeds.extend(_coarse(ctx, plan.repo, result.compdb))

    artifacts[KEY_BUILD_RESULTS] = ctx.store.put_json(
        BuildResults(by_repo=results), "build_results"
    )
    artifacts[KEY_TARGETS_ACTUAL] = ctx.store.put_json(
        TargetPlans(plans=actual), "targets_actual"
    )
    artifacts[KEY_BUILD_LOG] = ctx.store.put_json(
        BuildLog(
            attempts=service.attempts,
            toolchain_version=service.toolchain_version,
            tiers=_tiers(actual, compdbs, results),
            # §L1 判据 1 在这里变成两个数。**必须由 actual 算**——
            # 拿 L0 的建议当分母、拿建议本身当分子，这个比例恒为 100%，
            # 正好把"一个精度档都没建出来"报成"完全达标"。
            coverage=precision_coverage(actual),
        ),
        "build_log",
    )
    if compdbs:
        artifacts[KEY_COMPDB_INDEX] = ctx.store.put_json(
            CompdbIndex(by_repo=compdbs), "compdb_index"
        )
    if seeds:
        artifacts[KEY_SEEDS] = ctx.store.put_json(
            SeedTable(items=seeds), "coarse_seeds"
        )


def _build_repo(ctx: StepContext, service: OHOSBuildService, plan: TargetPlan):
    """构建一个仓，返回（结果, 实际落在的档）。

    精度档<b>先试</b>：它是唯一能出 PoC 的档，能成就成。
    失败则 ``OHOSBuildService`` 内部已经沿降级链走到了广度档，
    并把每一步都记进了降级——这里不重复记。
    """
    # An explicit per-repo build command is stronger evidence than L0's
    # filename-based entry classification. CLI components such as mksh have
    # a real executable and build path even when L0 marks them breadth_only.
    has_component_build = bool(ctx.cfg.l1.build_scripts.get(plan.repo))
    tier = "precision" if plan.precision_tier or has_component_build else "breadth"
    req = BuildRequest(
        repo=plan.repo,
        commit=HEAD,
        tier=tier,
        target=ctx.run.targets[0],
        companions=list(ctx.cfg.l1.companion_repos),
    )
    try:
        result = service.build(req)
    except Exception as e:  # noqa: BLE001 - 服务层已兜底，这里是双保险
        ctx.degradations.record(
            repo=plan.repo,
            error=f"构建服务异常：{type(e).__name__}: {e}",
            fallback="build_service_error",
            impact="该仓没有构建结果，L2 对它零覆盖",
        )
        return BuildResult(status="failed", poc_capable=False), "lexical"

    if tier == "precision" and not result.poc_capable and not has_component_build:
        advised = _precision_retry(ctx, service, plan)
        if advised is not None and advised.poc_capable:
            result = advised

    if result.status == "ok":
        actual = "precision" if result.poc_capable else "breadth"
    elif result.degraded_to == "lexical" or result.status == "failed":
        actual = "lexical"
    else:
        actual = "breadth"
    return result, actual


class PrecisionBuildAdvice(BaseModel):
    command: str
    reason: str


PRECISION_BUILD_PROMPT = """你是 OpenHarmony 构建工程师。仓库 {repo} 已被选入精度档，
精度档必须实际编译目标源码并产出能覆盖该仓的编译数据库。
请先根据仓库根目录现有文件 {files} 想办法跑精度档；不要因为默认产品构建失败就建议广度档。
只能从以下确实存在对应入口文件的命令中选一个：sh Build.sh -r、sh build.sh、make、cmake --build build。
若这些入口都不存在，返回空 command 并在 reason 中说明缺少什么；不得杜撰命令、绕过真实编译，
不得建议调整内存上限或并行度。最多给一次可执行建议，失败后如实降级。
"""


def _precision_retry(ctx: StepContext, service: OHOSBuildService, plan: TargetPlan) -> BuildResult | None:
    """A bounded model-assisted retry, restricted to checked-in build entrypoints."""
    root = ctx.workspace.repos / plan.repo
    if not root.is_dir():
        return None
    allowed = {
        "sh Build.sh -r": root / "Build.sh",
        "sh build.sh": root / "build.sh",
        "make": root / "Makefile",
        "cmake --build build": root / "build" / "CMakeCache.txt",
    }
    available = {cmd: path for cmd, path in allowed.items() if path.is_file()}
    if not available:
        return None
    try:
        from ohos_audit.core import build_llm
        llm = build_llm(ctx.cfg, "strong")
        advice = llm.complete_structured(
            PRECISION_BUILD_PROMPT.format(repo=plan.repo, files=", ".join(str(p.relative_to(root)) for p in available.values())),
            PrecisionBuildAdvice,
            system="优先实际精度构建；只能选择已存在的构建入口，不能编造成功。",
        )
        command = advice.command.strip()
        if command not in available:
            ctx.degradations.record(repo=plan.repo, error=f"L1 构建建议未通过入口白名单：{command[:80]}", fallback="precision_advice_rejected", impact="维持原构建降级结果")
            return None
        return service.build(BuildRequest(repo=plan.repo, commit=HEAD, tier="precision", target=ctx.run.targets[0], companions=list(ctx.cfg.l1.companion_repos), build_script=command))
    except Exception as exc:
        ctx.degradations.record(repo=plan.repo, error=f"L1 精度构建建议失败：{type(exc).__name__}: {exc}", fallback="precision_advice_failed", impact="维持原构建降级结果")
        return None


def _with_actual_tier(plan: TargetPlan, tier: str) -> TargetPlan:
    """回填实际档位。**不修改建议值**——两者的差值本身就是证据。"""
    return plan.model_copy(update={"actual_tier": tier})


def _tiers(
    plans: list[TargetPlan],
    compdbs: dict[str, str],
    results: dict[str, BuildResult] | None = None,
) -> list[CompdbTier]:
    """按实际档位分组，供报告直接引用。"""
    buckets: dict[str, list[str]] = {}
    for plan in plans:
        buckets.setdefault(plan.actual_tier or "lexical", []).append(plan.repo)
    return [
        CompdbTier(
            tier=tier,
            repos=sorted(repos),
            precision_note=_tier_note(tier, repos, compdbs, results),
        )
        for tier, repos in sorted(buckets.items())
    ]


def _was_adopted(result: BuildResult | None) -> bool:
    """这一仓的 compdb 是"采纳交付导入的"，还是"本机刚编出来的"？

    判据是 ``flags`` 里那一条，与 ``compdb._adopt_imported_compdb`` 写进去的
    逐字对应。写死字符串是刻意的：这个标记会进 ``BuildResult`` 并被报告引用，
    不是内部实现细节——改它就该连带改这里和那条测试。
    """
    return bool(result) and "compdb=imported" in (result.flags or [])


def _was_replayed(result: BuildResult | None) -> bool:
    """这一仓的构建命令是不是"把导入的 compdb 重放一遍"？

    判据同上：``compdb._adopt_imported_compdb`` 写进 ``flags`` 的那一条。
    必须与"采纳"分开判，因为报告里那句话要分开说：采纳**没有**重放时本机
    确实一行都没编，而重放了就是真编过了（代码是被 CodeQL 抽取过的），
    只是编译器换成了宿主的、还有开关被丢弃。合成一句，报告必然在其中一种
    情况下说假话——而"这次到底编没编"正是读者据以判断结论有多少本地证据的
    那句话。
    """
    return bool(result) and "build_command=replay" in (result.flags or [])


def _provenance_of(result: BuildResult | None) -> str:
    """``compdb._provenance_verdict`` 的判定（``verified``/``mismatch``/``unverified``）。

    取不到就给空串——那意味着这个 ``BuildResult`` 不是从采纳那条路来的
    （手工构造的、或本机真编的），调用方据此不必声称任何溯源结论。
    """
    for flag in (result.flags or ()) if result else ():
        if flag.startswith("compdb_provenance="):
            return flag.split("=", 1)[1]
    return ""


#: 采纳交付 compdb 的三种溯源判定 → 报告里那句话。
#:
#: 分三句而不是一句，是因为这三件事要读者做的事完全不同：``verified`` 是
#: 好消息（可以照常引用这次构建），``mismatch`` 要求本次该仓的结论**降级措辞**
#: 并去修导入侧，``unverified`` 只是本地缺证据、补一份 git 历史就没了。
#: 合成一句"其提交标签与本次检出的对应关系未经证明"会把 mismatch 也说成
#: 无从证明，而它恰恰是**查明了的坏消息**——报告里把坏消息说轻，
#: 比不说更坏。
_PROVENANCE_NOTES: dict[str, str] = {
    "verified": (
        "本机未重新构建，但那份编译数据库指向的源码树与本次检出是同一个提交"
        "（build_results 里 compdb_provenance=verified）"
    ),
    "mismatch": (
        "本机未重新构建，且那份编译数据库出自另一棵停在其他提交上的树，"
        "本次该仓的函数级结论不对应本次检出的代码"
        "（降级明细 compdb_provenance_mismatch）"
    ),
    "unverified": (
        "本机未重新构建，其提交标签与本次检出的对应关系未经证明"
        "（降级明细 compdb_provenance_unverified）"
    ),
}


def _tier_note(
    tier: str,
    repos: list[str],
    compdbs: dict[str, str],
    results: dict[str, BuildResult] | None = None,
) -> str:
    """一句话说清这一档意味着什么。会进报告，所以要说人话、不带标记语言。

    ``results`` 只用来分辨"本机编出来的"与"采纳交付导入的"——两者在
    ``tier`` 上都是 precision，但报告读者对"这次到底编没编"有知情权。
    不给（``None``）时按"全都编过"说，与历史行为一致。
    """
    if tier == "precision":
        imported = [r for r in repos if _was_adopted((results or {}).get(r))]
        note = (
            f"{len(repos)} 个仓库具备产出 PoC 的条件"
            f"（其中 {sum(1 for r in repos if r in compdbs)} 个拿到了编译数据库）"
        )
        # 不点名具体仓库：名单可能很长，而"哪几个"在 build_results 与降级明细
        # 里逐条可查。这里要的是让读者知道**不是全都本机编的**。
        #
        # 采纳与重放分开说（:func:`_was_replayed`）：两者都是"编译数据库来自
        # 交付导入"，但一个本机一行没编、另一个真编过。合成一句就必然在其中
        # 一种情况下说假话。
        replayed = [r for r in imported if _was_replayed((results or {}).get(r))]
        untouched = [r for r in imported if r not in replayed]
        # 未重放的那些再按溯源判定分桶：三句话各说各的，见 _PROVENANCE_NOTES。
        by_verdict: dict[str, int] = {}
        for repo_name in untouched:
            verdict = _provenance_of((results or {}).get(repo_name))
            by_verdict[verdict] = by_verdict.get(verdict, 0) + 1
        for verdict in ("verified", "mismatch", "unverified"):
            count = by_verdict.get(verdict, 0)
            if count:
                note += f"；其中 {count} 个的编译数据库来自交付导入，{_PROVENANCE_NOTES[verdict]}"
        # 空串：拿不到判定（手工构造的 BuildResult、或本机真编的走不到这里）。
        # 这时**不能**替它声称"对上了"，所以退回最保守的那句。
        if by_verdict.get("", 0):
            note += (
                f"；其中 {by_verdict['']} 个的编译数据库来自交付导入，"
                f"本机未重新构建，其提交标签与本次检出的对应关系未经证明"
            )
        if replayed:
            note += (
                f"；其中 {len(replayed)} 个的编译数据库来自交付导入、并由本机"
                f"按它重放了一遍构建（代码确实被编译并抽取过，但编译器换成了"
                f"宿主的、部分开关被丢弃，见降级明细 compdb_replayed）"
            )
        return note
    if tier == "breadth":
        return (
            f"{len(repos)} 个仓库使用免构建提取（--build-mode=none），"
            f"精度下降、无二进制，其 finding 不具备 PoC 条件"
        )
    return (
        f"{len(repos)} 个仓库连 CodeQL 数据库都没有建成，"
        f"本次对其零覆盖；报告中不得声称已检查这些仓库"
    )


def _coarse(ctx: StepContext, repo: str, compdb: str | None) -> list[SeedHit]:
    """粗筛。**结果只当种子**，绝不进 finding 流（有测试守着这条）。"""
    repo_root = str(ctx.workspace.repos / repo)
    seeds = scan_breadth(ctx, repo_root)
    if compdb:
        seeds.extend(scan_precision(ctx, repo_root, compdb))
    return seeds
