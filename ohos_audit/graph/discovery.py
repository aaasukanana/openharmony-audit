"""目标仓自动发现 —— 从交付清单里挑出"高可疑且编得动"的仓。

## 为什么需要它

在此之前，"跑哪些仓"只能由使用者在命令行上手写（``--repos``）。这让
每一轮结论的代表性都**取决于手选了哪几个仓**，而产物里看不出这件事——
"这个结论是不是因为我专挑了好仓"无从回答。本模块把这一步变成可复现、
可解释的一步。

## 为什么住在编排层

发现同时要用 **L1 的 manifest 解析**（仓名 → 树路径，那是唯一准确的
来源）和 **L0 的入口识别与打分**（``detect_entry_types`` / ``rank_repos``）。
而 ``tests/test_architecture.py`` 规定各层之间不许互相 import、只有编排层
可以向下依赖各层。所以能合法同时持有这两者的位置**只有这里**。

## 打分只用现成的

可疑度**原样来自** `rank.rank_repos`（``3·exposure + 2·cve_density + 1·churn``），
本模块不新造公式、不改权重。而"编得动"**不进分数**，只当一个独立闸门：

  · 折进分数就再也没法在报告里说"这个仓高价值但本地编不了"——那是
    信息丢失，而本项目最忌讳的就是把两类不同的事实压成一个数；
  · ``RankWeights`` 的 docstring 明说那三个权重是"本层局部决策、刻意
    不放进 core 配置"，给它加一项会破坏这条分层纪律。

排序键 ``(buildable 降序, priority 降序, 仓名升序)``：仓名升序是**次级键**，
不可省——并列项的先后若取决于目录遍历顺序，候选名单就不可复现。
"""

from __future__ import annotations

import hashlib
import shutil
from collections.abc import Sequence
from pathlib import Path

from pydantic import Field

from ohos_audit.core import (
    Base,
    CommandRunner,
    Config,
    Degradation,
    EntryType,
    StepContext,
    SubprocessRunner,
    instrument,
)
from ohos_audit.core.artifacts import COMPDB_DIRNAME
from ohos_audit.l0_attack_surface.rank import rank_repos
from ohos_audit.l1_build.compdb import manifest_projects
from ohos_audit.l1_build.intake import load_report

#: 本模块在降级账本里的归属。
LAYER = "L0"
STAGE = "discover"

#: 发现源的名字。``sources`` 参数与配置 ``l0.discover_sources`` 只认这些。
SOURCE_MANIFEST = "manifest"
SOURCE_COMPDB = "compdb"
SOURCE_CHECKOUT = "checkout"
SOURCE_BUILDWRAP = "buildwrap"
ALL_SOURCES: tuple[str, ...] = (
    SOURCE_MANIFEST,
    SOURCE_COMPDB,
    SOURCE_CHECKOUT,
    SOURCE_BUILDWRAP,
)

#: replay 脚手架的落盘名。``<data_root>/buildwrap/<repo>__<commit>/replay.sh``。
_REPLAY_NAME = "replay.sh"


class DiscoveryCandidate(Base):
    """一个候选仓，连同"它为什么在这里"。

    第一性：候选名单与人给的理由**必须是同一条记录**。分开存的话，
    报告里那份理由迟早和实际名单对不上，而两者都不会报错。
    """

    repo: str
    #: 哪些发现源提到了它（``ALL_SOURCES`` 的子集）。
    sources: list[str] = Field(default_factory=list)
    #: 本地是否有源码检出（软链算有——语料就是软链过去的）。
    checkout: bool = False
    #: 已导入的编译条目数。0 表示没有导入报告提到它。
    compdb_entries: int = 0
    buildable: bool = False
    #: ``build_script`` / ``build.sh`` / ``compdb`` / ``none``。
    buildable_how: str = "none"
    entry_types: list[EntryType] = Field(default_factory=list)
    exposure: float = 0.0
    cve_density: float = 0.0
    churn: float = 0.0
    priority_score: float = 0.0
    selected: bool = False
    #: 人话：为什么进/没进本轮。
    reason: str = ""


class DiscoveryReport(Base):
    """一次发现的全部产出。进产物也进报告，两边同源。"""

    #: 实际生效的发现源（配置或参数说了算）。
    sources_used: list[str] = Field(default_factory=list)
    #: 用的哪份 manifest、哪份的 sha256。**"这轮结果对应哪份清单"要说得清**。
    manifest_path: str = ""
    manifest_sha256: str = ""
    #: 全量候选，**含未入选**——可解释性的本体。
    candidates: list[DiscoveryCandidate] = Field(default_factory=list)
    #: 最终交给流水线的仓（有序）。
    selected: list[str] = Field(default_factory=list)
    #: 仓名 → 未入选的原因。进不了名单的每一个都要有话说。
    skipped: dict[str, str] = Field(default_factory=dict)
    #: manifest 里有、但本地没有检出的仓。**单列**，不混进 skipped。
    missing_checkout: list[str] = Field(default_factory=list)
    fetched: list[str] = Field(default_factory=list)
    fetch_failed: dict[str, str] = Field(default_factory=dict)
    #: 发现期自己的降级（例如"没有 manifest"、"磁盘不够所以没拉取"）。
    degradations: list[Degradation] = Field(default_factory=list)


def _dir_repos(root: Path) -> set[str]:
    """``<root>/<repo>__<commit>/`` 形态的目录名 → 仓名集合。

    仓名可能含 ``__``（罕见但合法），所以**从右边**切第一个 ``__``。
    """
    out: set[str] = set()
    if not root.is_dir():
        return out
    for child in root.iterdir():
        head, sep, _ = child.name.rpartition("__")
        if sep and head:
            out.add(head)
    return out


def _collect_sources(
    ctx: StepContext,
    cfg: Config,
    data_root: Path,
    sources: Sequence[str],
) -> tuple[dict[str, set[str]], str, str, dict[str, int]]:
    """并集出候选，并逐个记住是谁贡献的。

    :returns: ``(repo → sources, manifest 路径, manifest sha256, 条目数)``
    """
    found: dict[str, set[str]] = {}

    def add(repo: str, source: str) -> None:
        found.setdefault(repo, set()).add(source)

    manifest_path = ""
    manifest_sha = ""
    if SOURCE_MANIFEST in sources:
        raw = cfg.l1.repo_manifest
        if raw:
            path = Path(raw).expanduser()
            projects = manifest_projects(path)
            if projects:
                manifest_path = str(path)
                if path.is_file():
                    manifest_sha = hashlib.sha256(path.read_bytes()).hexdigest()
                for name in projects:
                    add(name, SOURCE_MANIFEST)
            else:
                ctx.degradations.record(
                    error=f"manifest 解析不出任何 <project>：{path}",
                    fallback="discover_manifest_unreadable",
                    impact="候选范围只剩本地已有检出的仓，"
                    "'高可疑但本地没有'的仓不会出现在名单里",
                )
        else:
            ctx.degradations.record(
                error="未配置 l1.repo_manifest，自动发现拿不到全量仓名",
                fallback="discover_no_manifest",
                impact="候选范围会显著变小，只覆盖本地已 checkout 或已有 "
                "compdb 的仓，无法从交付清单里发现新的高价值目标",
            )

    #: 导入报告：既贡献仓名，也给出每个仓的编译条目数（"编得动"的硬证据）。
    entries: dict[str, int] = {}
    report = load_report(data_root)
    if report is not None:
        entries = {k: int(v) for k, v in (report.by_repo or {}).items()}

    if SOURCE_COMPDB in sources:
        for repo in _dir_repos(data_root / COMPDB_DIRNAME) | set(entries):
            add(repo, SOURCE_COMPDB)

    if SOURCE_CHECKOUT in sources:
        repos_dir = ctx.workspace.repos
        if repos_dir.is_dir():
            for child in repos_dir.iterdir():
                # ``Workspace.create`` 会先建一个**空** repos/，"空目录里的
                # 条目"不能当成发现源；只认真的能进去的目录（软链也算）。
                if child.is_dir() or (child.is_symlink() and child.exists()):
                    add(child.name, SOURCE_CHECKOUT)

    if SOURCE_BUILDWRAP in sources:
        wrap_root = data_root / "buildwrap"
        if wrap_root.is_dir():
            for child in wrap_root.iterdir():
                if (child / _REPLAY_NAME).is_file():
                    head, sep, _ = child.name.rpartition("__")
                    if sep and head:
                        add(head, SOURCE_BUILDWRAP)

    return found, manifest_path, manifest_sha, entries


def _buildability(
    ctx: StepContext, cfg: Config, repo: str, entries: int
) -> tuple[bool, str]:
    """这个仓编得动吗，凭什么？

    判据与 `compdb.build_precision` 里那条 ``buildable`` **同源**：
    有 ``build_script`` 或仓内有 ``build.sh`` 就是真编；否则若已导入过
    compdb，则走 `_adopt_imported_compdb` 那条路——它同样会判
    ``poc_capable=True``。**不另写一份判据**：两份的下场是"发现说能编、
    L1 说编不了"，而两边都不报错。
    """
    checkout = ctx.workspace.repos / repo
    if not checkout.is_dir():
        return False, "none"
    if cfg.l1.build_scripts.get(repo):
        return True, "build_script"
    if (checkout / "build.sh").is_file():
        return True, "build.sh"
    if entries > 0:
        return True, "compdb"
    return False, "none"


def _free_gb(path: Path) -> float:
    try:
        return shutil.disk_usage(path).free / (1024**3)
    except OSError:
        return 0.0


def _fetch_one(
    ctx: StepContext,
    repo: str,
    url: str,
    revision: str,
    runner: CommandRunner,
) -> str | None:
    """把缺失的仓浅拉到本地。**绝不覆盖任何已存在的东西**。

    返回 ``None`` 表示成功；否则返回人话的失败原因。

    落点先用 ``<repo>.fetching`` 暂存、成功再改名，是为了让"拉了一半"的
    目录有一个自解释的名字，而**不是**为了在失败时删掉它——本仓有一条
    教训：算出来的路径一旦为空就会退化成 ``Path(".")``，所以这里不做
    任何自动清理；失败留下的暂存目录在报告里点名，交给人处置。
    """
    dest = ctx.workspace.repos / repo
    if dest.exists() or dest.is_symlink():
        # 软链也算"已存在"。语料就是软链过去的，clobber 它等于删掉真源码。
        return "目标已存在（含软链），按纪律不覆盖"
    if not url:
        return "manifest 里查不到该仓的 remote/fetch，拼不出克隆地址"
    if not revision:
        return "manifest 里该仓没有 revision，无法定位到具体提交"
    staging = ctx.workspace.repos / f"{repo}.fetching"
    if staging.exists():
        return f"暂存目录已存在（上次拉到一半？）：{staging}"
    steps = [
        ["git", "init", str(staging)],
        ["git", "-C", str(staging), "remote", "add", "origin", url],
        ["git", "-C", str(staging), "fetch", "--depth", "1", "origin", revision],
        ["git", "-C", str(staging), "checkout", "FETCH_HEAD"],
    ]
    for argv in steps:
        result = runner.run(argv, timeout=1800)
        if not result.ok:
            return (
                f"`{' '.join(argv[:3])} …` 失败（rc={result.returncode}）："
                f"{result.stderr.strip()[:200]}"
            )
    try:
        staging.rename(dest)
    except OSError as exc:
        return f"暂存目录改名失败：{exc}"
    return None


def _admission(
    cand: DiscoveryCandidate,
    require_buildable: bool,
    require_entry: bool,
    taken: int,
    max_repos: int,
) -> str | None:
    """这个候选能不能进本轮。返回 ``None`` = 能；否则是人话的原因。"""
    if taken >= max_repos:
        return f"排名在 l0.discover_max_repos({max_repos}) 之外"
    if require_buildable and not cand.buildable:
        return (
            "本地编不动（无 build_script / 仓内无 build.sh / 无导入 compdb）"
            "——进了精度档也会在 L1 降到广度档"
        )
    if require_entry and not cand.entry_types:
        return "未识别出攻击面入口（IPC/NAPI/NET/CONFIG 一个都没有）"
    return None


def _admitting_reason(cand: DiscoveryCandidate) -> str:
    kinds = "/".join(str(k) for k in cand.entry_types) or "无入口"
    if cand.buildable_how == "compdb":
        how = f"已有导入 compdb（{cand.compdb_entries} 条）"
    elif cand.buildable_how == "build_script":
        how = "配置了 build_script"
    elif cand.buildable_how == "build.sh":
        how = "仓内有 build.sh"
    else:
        how = "不可编（本轮未要求可编）"
    return (
        f"可疑度 {cand.priority_score:.3f}"
        f"（exposure {cand.exposure:.2f} / density {cand.cve_density:.2f}"
        f" / churn {cand.churn:.2f}），入口 {kinds}，{how}；"
        f"来源 {'+'.join(cand.sources)}"
    )


@instrument(LAYER, STAGE)
def discover_repos(
    ctx: StepContext,
    cfg: Config,
    *,
    sources: Sequence[str] | None = None,
    require_buildable: bool | None = None,
    require_entry: bool | None = None,
    max_repos: int | None = None,
    fetch_missing: bool | None = None,
    runner: CommandRunner | None = None,
) -> DiscoveryReport:
    """发现候选仓、按可疑度排序、挑出本轮要跑的。

    参数一律 ``None`` = 取配置默认。**参数优先于配置**，因为 CLI 上的显式
    开关是使用者的即时意图。

    可疑度沿用 `rank_repos`：它自己的降级（例如"没有公告库，density 退回
    人工先验"）会记进 ``ctx.degradations``，并随本函数的 scope 一起进
    ``report.degradations``——让"这次排序有没有数据支撑"跟着名单一起走。
    """
    runner = runner or SubprocessRunner()
    data_root = ctx.workspace.root
    if sources is None:
        sources = list(cfg.l0.discover_sources)
    if require_buildable is None:
        require_buildable = cfg.l0.discover_require_buildable
    if require_entry is None:
        require_entry = cfg.l0.discover_require_entry
    if max_repos is None:
        max_repos = cfg.l0.discover_max_repos
    if fetch_missing is None:
        fetch_missing = cfg.l0.discover_fetch_missing

    with ctx.step_scope(LAYER, STAGE) as log:
        found, manifest_path, manifest_sha, entries = _collect_sources(
            ctx, cfg, data_root, sources
        )

        def present() -> set[str]:
            return {r for r, srcs in found.items() if SOURCE_CHECKOUT in srcs}

        #: manifest 点名了、本地却没有检出的仓。**收集但不静默丢弃**。
        missing: list[str] = []
        if manifest_path:
            here = present()
            missing = sorted(
                r for r, srcs in found.items()
                if SOURCE_MANIFEST in srcs and r not in here
            )

        fetched: list[str] = []
        fetch_failed: dict[str, str] = {}
        if fetch_missing and missing:
            free = _free_gb(data_root)
            if free < cfg.l0.discover_min_free_gb:
                ctx.degradations.record(
                    error=f"可用空间 {free:.1f}G < 闸门 "
                    f"{cfg.l0.discover_min_free_gb}G，放弃拉取",
                    fallback="discover_fetch_disk_low",
                    impact=f"{len(missing)} 个高可疑仓因无本地检出被排除在本轮之外",
                )
            else:
                #: 交付清单里绝大多数 ``<project>`` 不带 ``remote=``，
                #: 根节点也没有 ``default-remote``——"从哪儿取"只能由配置给。
                projects = manifest_projects(
                    Path(manifest_path),
                    default_remote=cfg.l0.discover_fetch_remote,
                )
                for repo in missing:
                    proj = projects.get(repo)
                    if proj is None:
                        continue
                    reason = _fetch_one(ctx, repo, proj.fetch_url, proj.revision, runner)
                    if reason is None:
                        fetched.append(repo)
                        found.setdefault(repo, set()).add(SOURCE_CHECKOUT)
                    else:
                        fetch_failed[repo] = reason

        # ------------------------------------------------------------ 打分
        repos = sorted(found)
        #: 入口识别与打分都只认 ``ctx.workspace.repos/<repo>``。没有检出的仓
        #: ``detect_entry_types`` 拿不到东西 → exposure=0，本来也进不了精度档。
        scores = {s.repo: s for s in rank_repos(ctx, repos, runner=runner)}

        here = present()
        candidates: list[DiscoveryCandidate] = []
        for repo in repos:
            score = scores.get(repo)
            entries_n = entries.get(repo, 0)
            buildable, how = _buildability(ctx, cfg, repo, entries_n)
            candidates.append(
                DiscoveryCandidate(
                    repo=repo,
                    sources=sorted(found[repo]),
                    checkout=repo in here,
                    compdb_entries=entries_n,
                    buildable=buildable,
                    buildable_how=how,
                    entry_types=[] if score is None else list(score.entry_types),
                    exposure=0.0 if score is None else score.exposure,
                    cve_density=0.0 if score is None else score.cve_density,
                    churn=0.0 if score is None else score.churn,
                    priority_score=0.0 if score is None else score.priority_score,
                )
            )

        #: 次级键 ``repo`` 不可省：并列项的先后若取决于遍历顺序就不可复现。
        candidates.sort(key=lambda c: (not c.buildable, -c.priority_score, c.repo))

        #: ``Base`` 是冻结的（``core/schemas.py:12`` 明说改数据一律走
        #: ``model_copy(update=...)``），所以"入选/理由"这两个后定的字段
        #: 靠复制补上，而不是原地赋值——原地赋值在冻结模型上是直接抛错。
        selected: list[str] = []
        skipped: dict[str, str] = {}
        decided: list[DiscoveryCandidate] = []
        for cand in candidates:
            why = _admission(
                cand, require_buildable, require_entry, len(selected), max_repos
            )
            if why is None:
                reason = _admitting_reason(cand)
                decided.append(cand.model_copy(update={"selected": True, "reason": reason}))
                selected.append(cand.repo)
            else:
                decided.append(cand.model_copy(update={"reason": why}))
                skipped[cand.repo] = why

        #: 全部攒齐了一次性造，构造后不再赋值。
        return DiscoveryReport(
            sources_used=list(sources),
            manifest_path=manifest_path,
            manifest_sha256=manifest_sha,
            candidates=decided,
            selected=selected,
            skipped=skipped,
            missing_checkout=missing,
            fetched=fetched,
            fetch_failed=fetch_failed,
            degradations=log.items,
        )
