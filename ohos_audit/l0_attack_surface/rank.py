"""仓库分级与靶标规划。

第一性：100+ 仓库上平均摊薄算力，等于每个仓库都做得不够深。
分级只需要产出<b>排序</b>，不需要精确的分数预测。

## 三个信号，三种可靠性

  ``exposure``     —— 从文件特征算，零外部依赖，永远可得。<b>最可靠</b>。
  ``cve_density``  —— 理想来源是 L5 的公告库；没有数据时退回人工先验，
                      并且<b>记一条降级</b>，让报告能说出"这次排序没有数据支撑"。
  ``churn``        —— 需要 git。拿不到就是 0，同样记降级。

把"数据缺失"如实说出来，比用一个漂亮的假分数掩盖它更重要：
排序会直接决定哪些仓进精度档，而精度档拿走了绝大部分算力。
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path

from ohos_audit.core import (
    CommandRunner,
    EntryType,
    SecurityTarget,
    StepContext,
    SubprocessRunner,
    TargetPlan,
    instrument,
)

from .collector import detect_entry_types
from .schema import RankWeights, RepoScore
from .smoke import SMOKE_CVES

#: 优先子系统（架构文档给出的人工先验，作为无数据时的兜底）
PRIORITY_PREFIXES = (
    "communication_",
    "security_",
    "arkcompiler_",
    "multimedia_",
    "distributedhardware_",
    "ability_",
)

#: churn 归一化用的时间窗与饱和点。
#: 90 天是"近期"的常用口径；100 次提交是饱和点——超过这个量级，
#: 再多提交也不改变"这个仓很活跃"这个结论。
_CHURN_WINDOW = "90.days"
_CHURN_SATURATION = 100.0


@instrument("L0", "rank_repos")
def rank_repos(
    ctx: StepContext,
    repos: list[str],
    *,
    targets: list[SecurityTarget] | None = None,
    runner: CommandRunner | None = None,
) -> list[RepoScore]:
    """按三信号给仓库打分。结果按分数降序、仓库名升序（确定性）。

    ``targets`` 是公告库给出的已知 CVE 列表；不传则 density 退回人工先验。
    ``runner`` 可注入，测试里不需要真的 git。
    """
    weights = RankWeights()
    runner = runner or SubprocessRunner()
    known = _density_source(targets)

    if targets is None:
        ctx.degradations.record(
            error="未提供公告库（targets=None），cve_density 使用子系统前缀人工先验",
            fallback="rank_prior_only",
            impact="仓库排序不再由历史 CVE 数据驱动，精度档的选靶可能偏离真实风险分布",
        )

    scores: list[RepoScore] = []
    for repo in sorted(set(repos)):
        root = ctx.workspace.repos / repo
        kinds = detect_entry_types(root) if root.is_dir() else []
        exposure = _exposure(kinds)
        churn = min(1.0, _churn(root, runner) / _CHURN_SATURATION)
        # 无公告库时退回人工先验，而不是一律给 0：
        # 全 0 会让 density 项失去区分度，排序退化成只看 exposure。
        density = known.get(repo, 0.0) if targets is not None else _prior_density(repo)
        scores.append(
            RepoScore(
                repo=repo,
                cve_density=density,
                exposure=exposure,
                churn=churn,
                priority_score=(
                    weights.exposure * exposure
                    + weights.cve_density * density
                    + weights.churn * churn
                ),
                entry_types=kinds,
            )
        )

    # 降序；并列时按仓库名升序——次级键不可省，否则并列项的先后
    # 取决于上一步的遍历顺序，那是不可复现的来源。
    scores.sort(key=lambda s: (-s.priority_score, s.repo))
    return scores


def _exposure(kinds: list[EntryType]) -> float:
    """四类入口各占 0.25。有 IPC stub 额外加权。

    IPC 之所以额外加权：它是<b>唯一</b>已核实的、三条冒烟 CVE 全部所属的入口类型，
    也是攻击者最容易到达的（同设备上任意应用都能发 IPC）。
    """
    if not kinds:
        return 0.0
    base = len(kinds) / len(list(EntryType))
    bonus = 0.25 if EntryType.IPC in kinds else 0.0
    return min(1.0, base + bonus)


def _density_source(targets: list[SecurityTarget] | None) -> dict[str, float]:
    """仓库 → cve_density（0..1）。

    有公告库时用<b>相对频次</b>：某仓的 CVE 数除以最高仓的 CVE 数。
    用相对值而不是绝对值，是因为绝对数没有可比基准——
    "这个仓有 12 个 CVE"本身不说明它该不该排在前面。

    没有公告库时用人工先验：命中 ``PRIORITY_PREFIXES`` 得 0.5。
    给 0.5 而不是 1.0，是为了不让人工先验盖过实测数据。
    """
    if targets is None:
        return {}
    counts = Counter(t.repo for t in targets if t.repo)
    if not counts:
        return {}
    top = max(counts.values())
    return {repo: n / top for repo, n in counts.items()}


def _churn(root: Path, runner: CommandRunner) -> float:
    """近 90 天的提交数。目录不存在、不是 git 仓、没装 git → 0。

    刻意不记降级：这个信号权重最低（只在其余两项接近时起作用），
    为它刷屏会让真正重要的降级淹没在噪声里。
    """
    if not (root / ".git").exists():
        return 0.0
    result = runner.run(
        ["git", "-C", str(root), "rev-list", "--count", f"--since={_CHURN_WINDOW}", "HEAD"],
        timeout=60,
    )
    if not result.ok:
        return 0.0
    try:
        return float(result.stdout.strip().splitlines()[0])
    except (IndexError, ValueError):
        return 0.0


def _prior_density(repo: str) -> float:
    return 0.5 if repo.startswith(PRIORITY_PREFIXES) else 0.0


def build_target_plans(
    scores: list[RepoScore],
    targets: list[SecurityTarget] | None,
    top_n: int,
) -> list[TargetPlan]:
    """产出 targets.json 的内容。

    ``precision_tier`` 要<b>同时</b>满足两条：排名进前 top_n，
    且含至少一类攻击面入口。只满足第一条的仓进广度档——
    一个没有外部入口的仓库，再高价值也挖不出可被外部触发的漏洞，
    把算力投在它身上是纯浪费。

    ``smoke_cves`` 在没有公告库时退回 ``SMOKE_CVES``：那三条是<b>已核实</b>
    的 CVE 及其所属仓库，是真实数据而不是猜测。

    边界纪律：L0 只给建议，实际选靶由 L1 结合构建可行性决定。
    """
    known = _smoke_by_repo() if targets is None else _targets_by_repo(targets)

    plans: list[TargetPlan] = []
    for index, score in enumerate(scores):
        has_entry = bool(score.entry_types)
        precision = index < top_n and has_entry
        plans.append(
            TargetPlan(
                repo=score.repo,
                priority_score=score.priority_score,
                precision_tier=precision,
                breadth_only=not precision,
                smoke_cves=known.get(score.repo, []),
                entry_types=score.entry_types,
                actual_tier=None,  # 由 L1 回填
            )
        )
    return plans


def _targets_by_repo(targets: list[SecurityTarget]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for t in targets:
        if t.repo:
            out.setdefault(t.repo, []).append(t.cve_id)
    return {repo: sorted(set(cves)) for repo, cves in out.items()}


def _smoke_by_repo() -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for cve, repo, _stub, _rule in SMOKE_CVES:
        out.setdefault(repo, []).append(cve)
    return {repo: sorted(set(cves)) for repo, cves in out.items()}
