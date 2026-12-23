"""L0 主入口 —— 攻击面建模与靶标规划的编排。

签名与其余七层完全一致：``run(ctx, repos) -> StepResult``。

## 这一层是"稳定度"最吃紧的地方

L0 是整个流水线的第一步：它崩了，后面七层连输入都没有。而它偏偏是
最可能崩的那一层——它要碰文件系统（仓库可能不在）、碰可选依赖
（tree-sitter 可能没装）、碰 LLM（可能没配 key）、碰 git（可能没装）。
这些全都不是"错误"，是**本层的常态工作条件**。

所以这里的每一个环节都按"先假设它会失败"来写：

  · 逐仓 try —— 一仓缺失不影响其余仓
  · 规则加载 try —— 规则库坏了也不能让整条流水线停在这里
  · L0-b 整段 try —— 推断是<b>增强</b>，不是前置依赖
  · 冒烟不通过 → 回落 L0-a 重试 → 仍不过则记降级继续
  · 最外层再兜一层 try —— 保证 ``run`` 永不抛异常

### 降级不等于失败，但必须留痕

降级链走到哪一档，产物里就要说到哪一档。一份"跑完了、报告说覆盖
100+ 仓库、但实际只解析了 0 个文件"的结果，比直接报错有害得多——
它让人不再去找那个缺口。所以每条降级都带 ``impact``。
"""

from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from ohos_audit.core import (
    FALLBACK_EXTRACT,
    FALLBACK_L0_INCOMPLETE,
    FALLBACK_L0B_UNADMITTED,
    FALLBACK_L0B_UNAVAILABLE,
    FALLBACK_RULES_L0A,
    FALLBACK_SCANNER,
    IMPACT_EXTRACT,
    IMPACT_L0_INCOMPLETE,
    IMPACT_L0B_UNADMITTED,
    IMPACT_L0B_UNAVAILABLE,
    IMPACT_RULES_L0A,
    IMPACT_SCANNER,
    ConfigError,
    CoverageGap,
    HoldoutLedger,
    SecurityTarget,
    StepContext,
    StepResult,
    SubprocessRunner,
    SuppressionTable,
    TargetedScanPlan,
    TargetTable,
    build_llm,
    make_result,
)

from . import coverage, rank
from .admit import admit_all
from .collector import ScannerStats, backend_name, fallback_reason, scan_repo
from .infer import infer_specs
from .rules import RuleSet, load_rules, manual_root
from .schema import (
    CoverageGaps,
    CoverageMatrix,
    InterfaceTable,
    ParserBackend,
    RuleCandidates,
)
from .smoke import check_smoke

LAYER = "L0"
STAGE = "attack_surface"

#: 落盘时用的 artifact 键名。集中定义，因为 L1 会按键名取 `targets`。
KEY_RULES = "rules"
KEY_INTERFACES = "interfaces"
KEY_TARGETS = "targets"
KEY_MATRIX = "coverage_matrix"
KEY_GAPS = "coverage_gaps"
KEY_BACKEND = "parser_backend"
KEY_CANDIDATES = "rule_candidates"
KEY_GAP_FEEDBACK = "gap_feedback"


@dataclass(frozen=True)
class PriorEvidence:
    """上一轮/外部证据 —— 让 L0 的回边有输入。

    两样都不是 L0 自己能算出来的：

      ``security_targets`` —— L5 的公告库。有了它 ``rank_repos`` 才用
          **历史 CVE 密度**而不是人工先验排序（否则记 ``rank_prior_only``），
          ``build_target_plans`` 也才用真实 CVE 而不是冒烟三条兜底。
      ``coverage_gaps``    —— L7 上一轮实测出的缺口（``CoverageGap`` 的
          docstring 里写明它就是"L7 → L0 的回边载荷"）。

    这是<b>数据回边</b>：本轮 L0 读上一轮的结果，不自动改写规则库。
    写成自动控制流会变成"补规则 → 重扫 → 又发现缺口"的无限循环。

    ``suppression_table`` 严格说不是 L0 的输入（L0 不做规则级剪枝，那是
    L2/L3 的事），但它是<b>同一类东西</b>：上一轮 L7 的实测产物，由编排层
    在同一个回边载荷里一起带进来。放进这个容器而不是各层自建一个，
    是为了让"本轮继承了上一轮哪些结论"只有一个答案。
    """

    security_targets: list[SecurityTarget] = field(default_factory=list)
    coverage_gaps: list[CoverageGap] = field(default_factory=list)
    suppression_table: SuppressionTable | None = None
    targeted_scan_plan: TargetedScanPlan | None = None
    holdout_ledger: HoldoutLedger | None = None


def run(
    ctx: StepContext, repos: list[str], prior: PriorEvidence | None = None
) -> StepResult:
    """执行本层。**任何情况下都不抛异常**——失败一律转成 Degradation。

    产出：
      · ``rules``           → L2 消费（含实际生效的 mode）
      · ``targets``         → L1 消费（TargetTable，另镜像一份可读 targets.json）
      · ``interfaces``      → L0-b 的证据留存（本次提取到了什么）
      · ``coverage_matrix`` → L7 报告
      · ``coverage_gaps``   → L0(5) 闭环的工作项
      · ``gap_feedback``    → L7→L0 回边的处理结果（仅在有 prior 缺口时）
      · ``parser_backend``  → 覆盖率声明的可信度证据（含扫描器损失量化）
      · ``rule_candidates`` → L0-b 推断出但未过准入的候选（仅在有候选时）

    ``prior`` 为 None 时行为与从前完全一致：没有公告库就退回人工先验，
    没有实测缺口就不产 ``gap_feedback``。**不传不等于降级**，只是
    "这一轮没有上一轮的数据可用"。
    """
    with ctx.step_scope(LAYER, STAGE) as log:
        # artifacts 用可变字典逐个填，而不是等 _collect 全部跑完再赋值：
        # 中途失败时，已经产出的部分仍然要留在 StepResult 里。
        artifacts: dict[str, str] = {}
        try:
            _collect(ctx, repos, artifacts, prior)
        except Exception as e:  # noqa: BLE001 - 本层的硬纪律：永不抛
            log.record(
                error=f"L0 编排中断：{type(e).__name__}: {e}",
                fallback=FALLBACK_L0_INCOMPLETE,
                impact=IMPACT_L0_INCOMPLETE,
            )
        return make_result(ctx, layer=LAYER, stage=STAGE, artifacts=artifacts)


# ============================================================ 编排


def _collect(
    ctx: StepContext,
    repos: list[str],
    artifacts: dict[str, str],
    prior: PriorEvidence | None,
) -> None:
    """按固定顺序跑完各环节，边走边把产物写进 ``artifacts``。

    顺序有讲究：接口提取在前（L0-b 拿它当输入），规则加载次之
    （覆盖矩阵由规则库推导），靶标规划最后——它只需要仓库列表。
    """
    mode = ctx.cfg.l0.rules_mode
    prior = prior or PriorEvidence()

    interfaces = _scan(ctx, repos, artifacts)
    rules = _load_rules(ctx, artifacts, mode)
    rules = _augment_with_l0b(ctx, rules, interfaces, artifacts, mode)
    rules = _enforce_smoke(ctx, rules, artifacts)
    _plan_targets(ctx, repos, artifacts, prior.security_targets)
    _build_matrix(ctx, rules, artifacts, prior.coverage_gaps)


# ------------------------------------------------------------ 1) 接口提取


def _scan(ctx: StepContext, repos: list[str], artifacts: dict[str, str]) -> list:
    """逐仓提取接口。每仓独立 try：一仓失败不带走其余仓。"""
    backend = backend_name()
    # 用了哪个后端是<b>证据</b>而不是调试信息：报告里"提取覆盖了 N 个仓库"
    # 这句话的可信度取决于它。降级到扫描器不算失败，但必须说出来。
    available = backend == "tree-sitter"
    stats = ScannerStats()

    items: list = []
    for repo in sorted(set(repos)):
        # 逐仓单独统计再带仓库名前缀合并：``scan_repo`` 记的是仓库内相对路径
        # （``stub_file`` 的约定），而 ParserBackend 是跨仓汇总的——
        # 两个仓都有 ``generated_stub.cpp`` 时，不带前缀就分不清是谁漏了。
        repo_stats = ScannerStats()
        try:
            items.extend(scan_repo(ctx, repo, stats=repo_stats))
        except Exception as e:  # noqa: BLE001 - 单仓失败不得带走整批
            ctx.degradations.record(
                repo=repo,
                error=f"{repo} 接口提取异常：{type(e).__name__}: {e}",
                fallback=FALLBACK_EXTRACT,
                impact=IMPACT_EXTRACT,
            )
        stats.files_scanned += repo_stats.files_scanned
        stats.unresolved_stub_files.extend(
            f"{repo}/{rel}" for rel in repo_stats.unresolved_stub_files
        )

    artifacts[KEY_BACKEND] = ctx.store.put_json(
        ParserBackend(
            backend=backend,
            tree_sitter_available=available,
            fallback_reason="" if available else fallback_reason(),
            scanned_files=stats.files_scanned,
            unresolved_stub_files=sorted(set(stats.unresolved_stub_files)),
        ),
        "parser_backend",
    )
    if not available:
        # 把"召回下降"这句形容词换成可核对的数：漏了几个文件、是哪些。
        # 报告里"提取覆盖了 N 个仓库"这句话，从此有一个分母能对上。
        missed = sorted(set(stats.unresolved_stub_files))
        detail = (
            f"；本次扫描 {stats.files_scanned} 个候选文件，"
            f"其中 {len(missed)} 个含 OnRemoteRequest 却未提取到任何分支"
            f"（疑似宏展开生成的类声明），这些文件的攻击面未进入产物"
            if missed
            else f"；本次扫描 {stats.files_scanned} 个候选文件，未发现疑似漏提取的 stub 文件"
        )
        ctx.degradations.record(
            error="tree-sitter 不可用，接口提取回落内置扫描器",
            fallback=FALLBACK_SCANNER,
            impact=IMPACT_SCANNER + detail,
        )

    # 排序理由同规则库：顺序会影响下游 prompts 与 findings 的字节，
    # 不排序就等着"同一份输入跑两次得到不同产物"。
    items.sort(key=_iface_key)
    artifacts[KEY_INTERFACES] = ctx.store.put_json(
        InterfaceTable(items=items, backend=backend), "interfaces"
    )
    return items


def _iface_key(iface) -> tuple:
    return (
        iface.repo,
        iface.class_name,
        iface.method_name,
        iface.code if iface.code is not None else -1,
        iface.stub_file,
    )


# ------------------------------------------------------------ 2) 规则加载


def _load_rules(ctx: StepContext, artifacts: dict[str, str], mode: str) -> RuleSet:
    """读规则库。坏规则 → 记降级 + 空规则库，而不是让本层崩掉。

    注意这里与 ``rules.py`` 的纪律并不矛盾：``load_rules`` 自身
    <b>必须</b>为坏规则报错（静默跳过一条规则等于虚假覆盖声明），
    而"报错之后怎么办"是编排层的事——编排层的答案是"记下来、继续跑、
    让报告如实说出规则库这次不可用"。
    """
    try:
        rules = load_rules(manual_root(), mode)
    except ConfigError as e:
        ctx.degradations.record(
            error=f"规则库加载失败：{e}",
            fallback=FALLBACK_RULES_L0A,
            impact="本次运行没有任何规则，检出能力为零；须先修好规则文件再重跑",
        )
        artifacts[KEY_RULES] = ctx.store.put_json(RuleSet(mode=mode), "rules")
        return RuleSet(mode=mode)
    artifacts[KEY_RULES] = ctx.store.put_json(rules, "rules")
    return rules


# ------------------------------------------------------------ 3) L0-b 增强


def _augment_with_l0b(
    ctx: StepContext,
    rules: RuleSet,
    interfaces: list,
    artifacts: dict[str, str],
    mode: str,
) -> RuleSet:
    """跑 L0-b 推断 + 三条准入闸门，通过的并进规则库。

    <b>整段是增强，不是前置依赖。</b>任何一步失败都只是让规则库停在
    L0-a 的规模——这正是 ``--rules=L0-a`` 能独立跑通整条流水线的原因，
    也是冒烟测试要守住的那条纪律。
    """
    if "L0-b" not in mode.split(","):
        return rules
    if not interfaces:
        # 没有接口就没有推断的输入。不记降级：这不是失败，
        # 是"没东西可推"，和"推了但没通过"是两回事。
        return rules

    try:
        llm = build_llm(ctx.cfg, "fast")
    except Exception as e:  # noqa: BLE001 - 缺 key/缺依赖都走这条
        ctx.degradations.record(
            error=f"L0-b 无法构造 LLM 客户端：{type(e).__name__}: {e}",
            fallback=FALLBACK_L0B_UNAVAILABLE,
            impact=IMPACT_L0B_UNAVAILABLE,
        )
        return rules

    by_repo: dict[str, list] = defaultdict(list)
    for iface in interfaces:
        by_repo[iface.repo].append(iface)

    runner = SubprocessRunner()
    approved: list = []
    review: list = []
    for repo in sorted(by_repo):
        try:
            specs = infer_specs(ctx, by_repo[repo], llm)
        except Exception as e:  # noqa: BLE001 - 推断层内部已吞单条异常，这里是兜底
            ctx.degradations.record(
                repo=repo,
                error=f"L0-b 推断异常：{type(e).__name__}: {e}",
                fallback=FALLBACK_L0B_UNAVAILABLE,
                impact=IMPACT_L0B_UNAVAILABLE,
            )
            continue
        if not specs:
            continue
        # 样本来自公告库（正/负 commit），那是 L5 的产物；L0 阶段拿不到，
        # 所以传空表。空表不等于"跳过准入"——闸门①照样跑，
        # 幻觉 API 会被就地拒掉（见 admit.admit_all 的注释）。
        ok, pending, _report = admit_all(
            specs,
            repo_root=str(ctx.workspace.repos / repo),
            samples={},
            runner=runner,
        )
        approved.extend(ok)
        review.extend(pending)

    if approved:
        rules = _merge(rules, approved)
        artifacts[KEY_RULES] = ctx.store.put_json(rules, "rules")
    if review:
        artifacts[KEY_CANDIDATES] = ctx.store.put_json(
            RuleCandidates(
                items=sorted(review, key=lambda s: s.id),
                reason="缺少正负样本（公告库由 L5 产出），未通过准入闸门②③",
            ),
            "rule_candidates",
        )
        ctx.degradations.record(
            error=f"L0-b 推断出 {len(review)} 条候选，无一通过准入",
            fallback=FALLBACK_L0B_UNADMITTED,
            impact=IMPACT_L0B_UNADMITTED,
        )
    return rules


def _merge(rules: RuleSet, extra: list) -> RuleSet:
    """把 L0-b 推断出的 spec 并进规则库，并按 id 重排。

    在内存里合并而不是落盘再 ``load_rules(generated_root=...)`` 读回：
    多一次序列化就多一个"读回来的和刚算出来的不一样"的机会，
    而这批规则马上就要被冒烟闸门判定。
    """
    from ohos_audit.core import PatternSpec, SinkSpec

    patterns = list(rules.patterns)
    sources = list(rules.sources)
    sinks = list(rules.sinks)
    for spec in extra:
        if isinstance(spec, SinkSpec):
            sinks.append(spec)
        elif isinstance(spec, PatternSpec):
            patterns.append(spec)
        else:
            sources.append(spec)
    return RuleSet(
        patterns=sorted(patterns, key=lambda s: s.id),
        sources=sorted(sources, key=lambda s: s.id),
        sinks=sorted(sinks, key=lambda s: s.id),
        mode=rules.mode,
    )


# ------------------------------------------------------------ 4) 冒烟闸门


def _enforce_smoke(ctx: StepContext, rules: RuleSet, artifacts: dict[str, str]) -> RuleSet:
    """冒烟不通过 → 回落 L0-a 重试 → 仍不通过则记降级继续，**不抛**。

    为什么最后是"继续"而不是"抛"：L0 不合格确实不该进 L2，
    但这条闸门守的是"保底能力有没有被改坏"，它<u>不是</u>本次扫描的
    有效性判据——规则库缺一条，其余的检出仍然有效。让整条流水线停在这里，
    代价是七层的工作全部作废，收益只是"早一点知道"。而报告里的那条
    降级已经把话说清楚了：这是一次如实披露，不是一次放行。
    """
    missing = check_smoke(rules.patterns, mode=rules.mode)
    if missing and rules.mode != "L0-a":
        # L0-b 并进来的规则可能把冒烟搞坏（新增的 spec 与手工规则同 id 之类）。
        # 保底能力必须与 L0-b 无关，所以先退到纯 L0-a 再判一次。
        ctx.degradations.record(
            error=f"冒烟未通过（mode={rules.mode}）：{missing}",
            fallback=FALLBACK_RULES_L0A,
            impact=IMPACT_RULES_L0A,
        )
        try:
            rules = load_rules(manual_root(), "L0-a")
        except ConfigError as e:
            ctx.degradations.record(
                error=f"回落 L0-a 时规则库加载失败：{e}",
                fallback=FALLBACK_RULES_L0A,
                impact="本次运行没有任何规则，检出能力为零",
            )
            rules = RuleSet(mode="L0-a")
        artifacts[KEY_RULES] = ctx.store.put_json(rules, "rules")
        missing = check_smoke(rules.patterns, mode="L0-a")

    if missing:
        ctx.degradations.record(
            error=f"回落到 L0-a 后冒烟仍未通过：{missing}",
            fallback=FALLBACK_RULES_L0A,
            impact="本层保底能力已受损，三条冒烟 CVE 的覆盖声明不成立",
        )
    return rules


# ------------------------------------------------------------ 5) 靶标规划


def _plan_targets(
    ctx: StepContext,
    repos: list[str],
    artifacts: dict[str, str],
    security_targets: list[SecurityTarget],
) -> None:
    """打分 → 分级 → 落盘，并镜像一份人可读的 targets.json。

    ``security_targets`` 为空 = 本轮没有公告库可用（L5 在本层的下游，
    首次运行时它的产物还不存在）。这时 ``rank_repos`` 会记一条
    ``rank_prior_only`` 降级并改用人工先验——"这次排序没有数据支撑"
    必须说出来。拿到公告库时不记降级，且 ``build_target_plans`` 用的是
    真实 CVE 而不是冒烟三条兜底。
    """
    targets = list(security_targets) or None
    scores = rank.rank_repos(ctx, repos, targets=targets)
    plans = rank.build_target_plans(
        scores, targets, top_n=ctx.cfg.l1.precision_tier_top_n
    )
    artifacts[KEY_TARGETS] = ctx.store.put_json(TargetTable(plans=plans), "targets")
    _mirror_targets(ctx, plans)


def _mirror_targets(ctx: StepContext, plans: list) -> None:
    """在运行目录下写一份可读的 targets.json。

    产物 store 里那份是内容寻址的哈希路径，排查时打不开；
    这份是给人看的。**不带时间戳**——时间戳会让每次运行的字节都不同，
    内容寻址与 diff 立刻失效。
    """
    try:
        path = Path(ctx.workspace.run_dir) / "targets.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = [p.model_dump(mode="json") for p in plans]
        path.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True),
            encoding="utf-8",
        )
    except OSError as e:
        ctx.degradations.record(
            error=f"写 targets.json 镜像失败：{e}",
            fallback=FALLBACK_L0_INCOMPLETE,
            impact="靶标规划的结果仍以 artifact 形态存在，但缺少人可读的副本",
        )


# ------------------------------------------------------------ 6) 覆盖矩阵


def _build_matrix(
    ctx: StepContext,
    rules: RuleSet,
    artifacts: dict[str, str],
    measured_gaps: list[CoverageGap],
) -> None:
    """覆盖矩阵 + 缺口工作项 + L7→L0 回边的处理结果。

    ``queries`` / ``benchmark`` / ``findings`` 一律不传：它们分别是 L2、L7
    和本次扫描的事实。传空让矩阵说的是实话——"规则层覆盖了这些，
    别的我不知道"。唯一能打破这句限制的是 ``measured_gaps``：L7 上一轮
    实测过，它把 ``has_query`` 这一列的事实带了回来，所以回填。

    没有 ``measured_gaps`` 时不产 ``gap_feedback``——不是"回边失败"，
    是"这一轮没有上一轮的数据"。
    """
    rows = coverage.build_coverage_matrix(
        ctx,
        patterns=rules.patterns,
        sources=rules.sources,
        sinks=rules.sinks,
    )
    if measured_gaps:
        rows = coverage.apply_measured_gaps(rows, measured_gaps)
    artifacts[KEY_MATRIX] = ctx.store.put_json(CoverageMatrix(rows=rows), "coverage_matrix")
    gaps = coverage.select_gaps(rows, ctx.cfg)
    artifacts[KEY_GAPS] = ctx.store.put_json(CoverageGaps(items=gaps), "coverage_gaps")
    if measured_gaps:
        artifacts[KEY_GAP_FEEDBACK] = ctx.store.put_json(
            coverage.compare_gaps(rows, measured_gaps), "gap_feedback"
        )
