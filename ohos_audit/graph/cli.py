"""命令行入口。

第一性：把每一层的运行都收敛到一个 CLI 上，而不是让开发人员记住
八个 py 文件的调用姿势。这也是交付件 3（使用说明书）的素材。
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

from ohos_audit import __version__
from ohos_audit.core import (
    Config,
    RunContext,
    RunManifest,
    StepResult,
    Workspace,
    load_manifest,
)


def _record_single_step_degradations(
    manifest: RunManifest, result: StepResult
) -> None:
    """单层 CLI 子命令（非八层流水线）的降级口径，写在一处。

    这些子命令没有编排层，也就不存在"接线降级"——``result.degradations``
    全部是层业务降级。集中成一句是为了不让某个子命令只填 ``total``
    而漏填两栏拆分，那样 manifest 里就会出现"总数 5、拆分 0/0"。
    """
    manifest.degradations_total = len(result.degradations)
    manifest.degradations_wiring = 0
    manifest.degradations_layers = len(result.degradations)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ohos-audit", description="OpenHarmony 自动化漏洞审计系统"
    )
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="执行完整流水线")
    p_run.add_argument("--config", type=Path, help="YAML 配置文件")
    p_run.add_argument("--mode", choices=["standard", "strict"], help="审计档位；默认标准")
    #: 目标仓必须给一个：手写 ``--repos``、单仓 ``--repo``，或让系统发现。
    #:
    #: 两边都放进一个互斥组并 ``required=True``，是为了让"一个都没给"由
    #: argparse 直接拒掉（退出码 2），而不是跑进一个空的仓列表——后者会
    #: 一路跑到 L2 才产出"零 finding"，而"零 finding"和"真的没有漏洞"
    #: 在产物上无法区分。这正是本项目最忌讳的失败形状。
    #:
    #: **默认不自动发现**：发现可能触发网络拉取，把一次裸 ``run`` 悄悄
    #: 变成"会联网、会写盘"的 run，违背"不擅自扩大动作"的纪律。
    picker = p_run.add_mutually_exclusive_group(required=True)
    picker.add_argument("--repos", nargs="+", help="目标仓库（手工指定）")
    picker.add_argument("--repo", help="单个 Git 仓库 URL 或本地路径，自动独立检出")
    p_run.add_argument("--revision", help="--repo 检出的分支、标签或提交；默认远程 HEAD")
    picker.add_argument(
        "--discover",
        action="store_true",
        help=(
            "自动发现目标仓：从 l1.repo_manifest 取全量仓名，并上本地已有的 "
            "compdb/检出/replay 脚手架，按可疑度排序后选靶。发现结果落 "
            "discovery.json，逐仓写明入选或落选的理由。"
        ),
    )
    p_run.add_argument(
        "--discover-max",
        type=int,
        default=None,
        help="发现后交给流水线的仓数上限（覆盖 l0.discover_max_repos）",
    )
    p_run.add_argument(
        "--discover-fetch",
        action="store_true",
        default=None,
        help="发现到缺失检出时去 clone（默认只发现、不拉取）",
    )
    p_run.add_argument(
        "--discover-sources",
        default=None,
        help="逗号分隔的发现源，可选 manifest,compdb,checkout,buildwrap",
    )
    p_run.add_argument("--branch", default="master")
    p_run.add_argument("--targets", nargs="+", default=["arm64"])
    p_run.add_argument("--run-id", default=None, help="默认按 UTC 时间戳生成")
    p_run.add_argument("--data-root", default=None, help="覆盖配置里的数据根目录")
    p_run.add_argument(
        "--prior-run",
        default=None,
        help=(
            "上一轮的 run_id，提供 L7→L0 的回边载荷：该轮的覆盖缺口"
            "（l7_coverage_gaps）用于修正 L0 选靶，公告目标（security_targets，"
            "由 ingest-advisories 产出）同时供 L0 按 CVE 密度选靶与 L5 接地。"
            "省略即本轮没有上一轮可用。"
        ),
    )
    p_run.add_argument("--no-cache", action="store_true", help="清空缓存后重跑")
    p_run.add_argument(
        "--security-targets", type=Path, help="L5 公告目标 JSON 或类型化产物"
    )
    p_run.add_argument(
        "--commit-report",
        type=Path,
        action="append",
        default=[],
        help="L5 commit 匹配报告；多仓库可重复传入",
    )
    p_run.add_argument(
        "--snapshots", type=Path, help="L5 fix^/fix 快照报告"
    )
    p_run.add_argument(
        "--impact-matrix",
        action="append",
        default=[],
        metavar="CVE-ID=PATH",
        help="L5 影响矩阵；每个 CVE 可重复传入一次",
    )
    p_run.add_argument(
        "--query-stats", type=Path, help="L7 抑制表所需的 query_id 实测统计 JSON"
    )
    p_run.add_argument(
        "--targeted-scan-plan",
        type=Path,
        help="L5 产出的 fix^ 定向扫描计划；省略时可从 --prior-run 自动继承",
    )
    p_run.add_argument(
        "--rules",
        choices=["L0-a", "L0-a,L0-b", "L0-b"],
        help="规则来源模式。--rules=L0-a 时关闭 L0-b 推断。",
    )
    p_run.add_argument(
        "--engine",
        choices=["sequential", "langgraph"],
        default="sequential",
        help=(
            "编排引擎。sequential（默认）按固定顺序跑八层；langgraph 用 LangGraph "
            "主图跑，支持 --thread-id 断点续跑（需要 [llm] 额外依赖）。"
            "两条件路径的产物与降级记录逐条一致，由 test_langgraph_parity.py 保证。"
        ),
    )
    p_run.add_argument(
        "--thread-id",
        default=None,
        help=(
            "langgraph 引擎的续跑标识。缺省用 run_id —— 同一个 thread_id 重复启动"
            "会报错而不是重跑一遍（重跑会让步骤双计而被静默接受）。"
        ),
    )
    p_run.add_argument(
        "--resume",
        action="store_true",
        help=(
            "从 --thread-id 的 checkpoint 接着跑未完成的节点。"
            "只能与 --engine=langgraph 同用；不带它时遇到已有 checkpoint 会报错。"
        ),
    )
    p_run.add_argument(
        "--diff-anchors",
        type=Path,
        default=None,
        help=(
            "差分锚点 JSON（DiffAnchor 数组，或带 anchors/items 键的对象）："
            "每条给出 repo/cve/cwe 与 fix^、fix 两棵快照根，L2 据此产出"
            'tier="diff" 的 finding（标着"复现已知 CVE"，不是发现）。'
            "这是不依赖 CodeQL 覆盖的靶子来源。"
        ),
    )

    p_serve = sub.add_parser("serve", help="启动本地审计工作台")
    p_serve.add_argument("--data-root", default="./data")
    p_serve.add_argument("--port", type=int, default=8787)
    p_serve.add_argument("--config", type=Path, help="工作台任务使用的 YAML 配置")

    p_cfg = sub.add_parser("show-config", help="打印生效的配置")
    p_cfg.add_argument("--config", type=Path)

    p_man = sub.add_parser("show-manifest", help="打印某次运行的 run_manifest")
    p_man.add_argument("--run-id", required=True)
    p_man.add_argument("--data-root", default="./data")

    p_ingest = sub.add_parser(
        "ingest-advisories", help="离线解析公告并导出 L5 目标清单"
    )
    p_ingest.add_argument(
        "--root", type=Path, required=True, help="公告目录或 security checkout"
    )
    p_ingest.add_argument("--config", type=Path)
    p_ingest.add_argument("--data-root", default=None)
    p_ingest.add_argument("--run-id", default=None)
    p_ingest.add_argument(
        "--include-third-party", action="store_true", help="纳入三方库公告"
    )

    p_impact = sub.add_parser(
        "impact-matrix", help="按 Git 可达性导出 L5 分支与标签影响矩阵"
    )
    p_impact.add_argument("--repo", type=Path, required=True, help="本地 Git 仓库")
    p_impact.add_argument("--introduced", required=True, help="漏洞引入提交或 ref")
    p_impact.add_argument("--fix", default=None, help="修复提交或 ref；未知时省略")
    p_impact.add_argument("--config", type=Path)
    p_impact.add_argument("--data-root", default=None)
    p_impact.add_argument("--run-id", default=None)

    p_resolve = sub.add_parser(
        "resolve-advisory-fixes",
        help="将 L5 公告里的 GitHub/Gitee PR 解析为可追溯修复提交",
    )
    p_resolve.add_argument(
        "--targets",
        type=Path,
        required=True,
        help="ingest-advisories 输出的 security_targets JSON 或类型化公告产物",
    )
    p_resolve.add_argument(
        "--timeout", type=float, default=15.0, help="单次 API 请求超时秒数"
    )
    p_resolve.add_argument(
        "--refresh", action="store_true", help="忽略已合并 PR 的本地缓存"
    )
    p_resolve.add_argument("--config", type=Path)
    p_resolve.add_argument("--data-root", default=None)
    p_resolve.add_argument("--run-id", default=None)

    p_snapshot = sub.add_parser(
        "materialize-snapshots",
        help="从已解析修复提交构造 L5 fix^ 易受攻击快照",
    )
    p_snapshot.add_argument(
        "--targets",
        type=Path,
        required=True,
        help="resolve-advisory-fixes 输出的目标 JSON 或类型化产物",
    )
    p_snapshot.add_argument(
        "--repos-root",
        type=Path,
        required=True,
        help="本地完整仓库根目录；每个子目录名须与 target.repo 一致",
    )
    p_snapshot.add_argument("--config", type=Path)
    p_snapshot.add_argument("--data-root", default=None)
    p_snapshot.add_argument("--run-id", default=None)

    p_match = sub.add_parser(
        "match-fix-commits",
        help="在本地完整 Git 历史中为 L2 finding 检索 L5 修复候选",
    )
    p_match.add_argument("--repo", type=Path, required=True, help="本地完整 Git 仓库")
    p_match.add_argument(
        "--findings",
        type=Path,
        required=True,
        help="Finding JSON 数组或类型化 L2 产物",
    )
    p_match.add_argument(
        "--repo-name",
        default=None,
        help="finding 中使用的仓库名；默认取本地目录名",
    )
    p_match.add_argument("--config", type=Path)
    p_match.add_argument("--data-root", default=None)
    p_match.add_argument("--run-id", default=None)

    p_accept = sub.add_parser(
        "accept-l5",
        help="用锁定的官方公告 checkout 与实时 Gitee PR 执行 L5 验收",
    )
    p_accept.add_argument(
        "--security-root", type=Path, required=True, help="官方 security Git checkout"
    )
    p_accept.add_argument(
        "--git", default="git", help="Git 可执行文件；默认从 PATH 查找 git"
    )
    p_accept.add_argument(
        "--timeout", type=float, default=20.0, help="Gitee API 请求超时秒数"
    )
    p_accept.add_argument("--config", type=Path)
    p_accept.add_argument("--data-root", default=None)
    p_accept.add_argument("--run-id", default=None)

    p_history = sub.add_parser("evaluate-history", help="历史 CVE 查询与线索覆盖矩阵")
    p_history.add_argument("--security-targets", type=Path, required=True)
    p_history.add_argument("--snapshots", type=Path, required=True)
    p_history.add_argument("--output", type=Path, required=True)
    p_history.add_argument("--query-findings", type=Path)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "show-config":
        print(Config.load(args.config).model_dump_json(indent=2))
        return 0

    if args.command == "show-manifest":
        ws = Workspace(Path(args.data_root), args.run_id)
        print(load_manifest(ws).model_dump_json(indent=2))
        return 0

    if args.command == "evaluate-history":
        from ohos_audit.l2_dataflow.history import run_cli
        return run_cli(args.security_targets, args.snapshots, args.output, args.query_findings)

    if args.command == "run":
        return _cmd_run(args)

    if args.command == "serve":
        from ohos_audit.graph.console import serve

        serve(Path(args.data_root), args.port, args.config)
        return 0

    if args.command == "ingest-advisories":
        return _cmd_ingest(args)

    if args.command == "impact-matrix":
        return _cmd_impact(args)

    if args.command == "resolve-advisory-fixes":
        return _cmd_resolve_fixes(args)

    if args.command == "materialize-snapshots":
        return _cmd_materialize_snapshots(args)

    if args.command == "match-fix-commits":
        return _cmd_match_fix_commits(args)

    if args.command == "accept-l5":
        return _cmd_accept_l5(args)

    return 1


def _cmd_ingest(args: argparse.Namespace) -> int:
    from ohos_audit.core import StepContext, build_manifest, save_manifest
    from ohos_audit.l5_ground.ingest import ingest

    cfg = Config.load(args.config)
    if args.data_root:
        cfg.paths.data_root = args.data_root
    if args.include_third_party:
        cfg.l5.enable_third_party_scan = True
    ws = Workspace.create(cfg.paths.data_root, run_id=args.run_id)
    run = RunContext(repos=[], config_hash=cfg.stable_hash())
    ctx = StepContext.create(cfg, run, ws)
    manifest = build_manifest(run, cfg, ws)
    save_manifest(manifest, ws)
    try:
        result = ingest(ctx, args.root)
    except (OSError, ValueError) as exc:
        manifest.status = "failed"
        manifest.finished_at = datetime.now(UTC).isoformat()
        save_manifest(manifest, ws)
        print(f"公告导入失败：{exc}", file=sys.stderr)
        return 1
    (ws.run_dir / "advisory_step.json").write_text(
        result.model_dump_json(indent=2), encoding="utf-8"
    )
    _record_single_step_degradations(manifest, result)
    manifest.status = "finished" if result.metrics.extra["targets"] else "failed"
    manifest.finished_at = datetime.now(UTC).isoformat()
    save_manifest(manifest, ws)
    print(f"run_dir: {ws.run_dir}")
    for kind, ref in result.artifacts.items():
        print(f"{kind}: {ctx.store.path_of(ref)}")
    print(
        f"targets: {int(result.metrics.extra['targets'])}; warnings: {len(result.degradations)}"
    )
    return 0 if result.metrics.extra["targets"] else 1


def _cmd_impact(args: argparse.Namespace) -> int:
    from ohos_audit.core import StepContext, build_manifest, save_manifest
    from ohos_audit.l5_ground.impact import analyze_impact
    from ohos_audit.l5_ground.schema import ImpactMatrix

    cfg = Config.load(args.config)
    if args.data_root:
        cfg.paths.data_root = args.data_root
    ws = Workspace.create(cfg.paths.data_root, run_id=args.run_id)
    repo = args.repo.expanduser().resolve()
    run = RunContext(repos=[str(repo)], config_hash=cfg.stable_hash())
    ctx = StepContext.create(cfg, run, ws)
    manifest = build_manifest(run, cfg, ws)
    save_manifest(manifest, ws)
    try:
        result = analyze_impact(ctx, repo, args.introduced, args.fix)
    except (OSError, ValueError) as exc:
        manifest.status = "failed"
        manifest.finished_at = datetime.now(UTC).isoformat()
        save_manifest(manifest, ws)
        print(f"影响矩阵生成失败：{exc}", file=sys.stderr)
        return 1

    (ws.run_dir / "impact_step.json").write_text(
        result.model_dump_json(indent=2), encoding="utf-8"
    )
    manifest.status = "finished"
    manifest.finished_at = datetime.now(UTC).isoformat()
    save_manifest(manifest, ws)
    matrix_ref = result.artifacts["impact_matrix"]
    matrix = ctx.store.get_json(matrix_ref, ImpactMatrix)
    print(f"run_dir: {ws.run_dir}")
    print(f"impact_matrix: {ctx.store.path_of(matrix_ref)}")
    print(
        f"refs: {len(matrix.rows)}; affected: "
        f"{sum(row.affected for row in matrix.rows)}"
    )
    return 0


def _cmd_resolve_fixes(args: argparse.Namespace) -> int:
    from ohos_audit.core import StepContext, build_manifest, save_manifest
    from ohos_audit.l5_ground.pr_resolver import (
        load_targets,
        resolve_advisory_fixes,
    )

    cfg = Config.load(args.config)
    if args.data_root:
        cfg.paths.data_root = args.data_root
    ws = Workspace.create(cfg.paths.data_root, run_id=args.run_id)
    manifest = None
    try:
        targets = load_targets(args.targets)
        run = RunContext(
            repos=sorted({target.repo for target in targets}),
            config_hash=cfg.stable_hash(),
        )
        ctx = StepContext.create(cfg, run, ws)
        manifest = build_manifest(run, cfg, ws)
        save_manifest(manifest, ws)
        result = resolve_advisory_fixes(
            ctx,
            targets,
            refresh=args.refresh,
            timeout_s=args.timeout,
        )
    except (OSError, ValueError) as exc:
        if manifest is not None:
            manifest.status = "failed"
            manifest.finished_at = datetime.now(UTC).isoformat()
            save_manifest(manifest, ws)
        print(f"修复提交解析失败：{exc}", file=sys.stderr)
        return 1

    assert manifest is not None
    (ws.run_dir / "fix_resolution_step.json").write_text(
        result.model_dump_json(indent=2), encoding="utf-8"
    )
    _record_single_step_degradations(manifest, result)
    manifest.status = "finished"
    manifest.finished_at = datetime.now(UTC).isoformat()
    save_manifest(manifest, ws)
    print(f"run_dir: {ws.run_dir}")
    for kind, ref in result.artifacts.items():
        print(f"{kind}: {ctx.store.path_of(ref)}")
    metrics = result.metrics.extra
    print(
        f"targets: {int(metrics['targets'])}; resolved: {int(metrics['resolved'])}; "
        f"unresolved: {int(metrics['unresolved'])}; cache_hits: {int(metrics['cache_hits'])}"
    )
    return 0


def _cmd_materialize_snapshots(args: argparse.Namespace) -> int:
    from ohos_audit.core import StepContext, build_manifest, save_manifest
    from ohos_audit.l5_ground.pr_resolver import load_targets
    from ohos_audit.l5_ground.snapshot import materialize_vulnerable_snapshots

    cfg = Config.load(args.config)
    if args.data_root:
        cfg.paths.data_root = args.data_root
    ws = Workspace.create(cfg.paths.data_root, run_id=args.run_id)
    manifest = None
    try:
        targets = load_targets(args.targets)
        repos_root = args.repos_root.expanduser().resolve()
        run = RunContext(
            repos=sorted({target.repo for target in targets}),
            config_hash=cfg.stable_hash(),
        )
        ctx = StepContext.create(cfg, run, ws)
        manifest = build_manifest(run, cfg, ws)
        save_manifest(manifest, ws)
        result = materialize_vulnerable_snapshots(ctx, targets, repos_root)
    except (OSError, ValueError) as exc:
        if manifest is not None:
            manifest.status = "failed"
            manifest.finished_at = datetime.now(UTC).isoformat()
            save_manifest(manifest, ws)
        print(f"易受攻击快照构造失败：{exc}", file=sys.stderr)
        return 1

    assert manifest is not None
    (ws.run_dir / "snapshot_step.json").write_text(
        result.model_dump_json(indent=2), encoding="utf-8"
    )
    _record_single_step_degradations(manifest, result)
    available = int(result.metrics.extra["available"])
    manifest.status = "finished" if available else "failed"
    manifest.finished_at = datetime.now(UTC).isoformat()
    save_manifest(manifest, ws)
    report_ref = result.artifacts["snapshot_report"]
    metrics = result.metrics.extra
    print(f"run_dir: {ws.run_dir}")
    print(f"snapshot_report: {ctx.store.path_of(report_ref)}")
    print(
        f"targets: {int(metrics['targets'])}; available: {available}; "
        f"created: {int(metrics['created'])}; reused: {int(metrics['reused'])}; "
        f"failed: {int(metrics['failed'])}"
    )
    return 0 if available else 1


def _cmd_match_fix_commits(args: argparse.Namespace) -> int:
    from ohos_audit.core import StepContext, build_manifest, save_manifest
    from ohos_audit.l5_ground.commit_match import load_findings, match_commit_history

    cfg = Config.load(args.config)
    if args.data_root:
        cfg.paths.data_root = args.data_root
    ws = Workspace.create(cfg.paths.data_root, run_id=args.run_id)
    manifest = None
    try:
        findings = load_findings(args.findings)
        repo = args.repo.expanduser().resolve()
        run = RunContext(repos=[str(repo)], config_hash=cfg.stable_hash())
        ctx = StepContext.create(cfg, run, ws)
        manifest = build_manifest(run, cfg, ws)
        save_manifest(manifest, ws)
        result = match_commit_history(ctx, repo, findings, repo_name=args.repo_name)
    except (OSError, ValueError) as exc:
        if manifest is not None:
            manifest.status = "failed"
            manifest.finished_at = datetime.now(UTC).isoformat()
            save_manifest(manifest, ws)
        print(f"修复提交检索失败：{exc}", file=sys.stderr)
        return 1

    assert manifest is not None
    (ws.run_dir / "commit_match_step.json").write_text(
        result.model_dump_json(indent=2), encoding="utf-8"
    )
    _record_single_step_degradations(manifest, result)
    manifest.status = "finished"
    manifest.finished_at = datetime.now(UTC).isoformat()
    save_manifest(manifest, ws)
    report_ref = result.artifacts["commit_match_report"]
    metrics = result.metrics.extra
    print(f"run_dir: {ws.run_dir}")
    print(f"commit_match_report: {ctx.store.path_of(report_ref)}")
    print(
        f"findings: {int(metrics['findings'])}; matched: {int(metrics['matched'])}; "
        f"unmatched: {int(metrics['unmatched'])}; "
        f"failed: {int(metrics['failed'])}; "
        f"candidates: {int(metrics['candidates'])}"
    )
    return 0


def _cmd_accept_l5(args: argparse.Namespace) -> int:
    from ohos_audit.core import StepContext, build_manifest, save_manifest
    from ohos_audit.l5_ground.acceptance import run_l5_acceptance
    from ohos_audit.l5_ground.schema import L5AcceptanceReport

    cfg = Config.load(args.config)
    if args.data_root:
        cfg.paths.data_root = args.data_root
    ws = Workspace.create(cfg.paths.data_root, run_id=args.run_id)
    run = RunContext(
        repos=["openharmony/security", "openharmony/communication_dsoftbus"],
        config_hash=cfg.stable_hash(),
    )
    ctx = StepContext.create(cfg, run, ws)
    manifest = build_manifest(run, cfg, ws)
    save_manifest(manifest, ws)
    try:
        result = run_l5_acceptance(
            ctx,
            args.security_root,
            git_executable=args.git,
            timeout_s=args.timeout,
        )
    except (OSError, ValueError) as exc:
        manifest.status = "failed"
        manifest.finished_at = datetime.now(UTC).isoformat()
        save_manifest(manifest, ws)
        print(f"L5 真实验收失败：{exc}", file=sys.stderr)
        return 1

    (ws.run_dir / "l5_acceptance_step.json").write_text(
        result.model_dump_json(indent=2), encoding="utf-8"
    )
    report_ref = result.artifacts["l5_acceptance_report"]
    report = ctx.store.get_json(report_ref, L5AcceptanceReport)
    _record_single_step_degradations(manifest, result)
    manifest.status = "finished" if report.passed else "failed"
    manifest.finished_at = datetime.now(UTC).isoformat()
    save_manifest(manifest, ws)
    print(f"run_dir: {ws.run_dir}")
    print(f"l5_acceptance_report: {ctx.store.path_of(report_ref)}")
    for check in report.checks:
        status = "PASS" if check.passed else "FAIL"
        print(
            f"[{status}] {check.name}: expected={check.expected}; actual={check.actual}"
        )
    return 0 if report.passed else 1


def _stray_discover_flags(args: argparse.Namespace) -> list[str]:
    """给了 ``--repos`` 却又带了 ``--discover-*`` 的那些开关。"""
    stray: list[str] = []
    if args.discover_max is not None:
        stray.append("--discover-max")
    if args.discover_fetch:
        stray.append("--discover-fetch")
    if args.discover_sources:
        stray.append("--discover-sources")
    return stray


def _mirror_discovery(ws: Workspace, report: object) -> None:
    """在运行目录下写一份可读的 ``discovery.json``。

    产物 store 里那份是内容寻址的哈希路径，排查时打不开；这份是给人看的。
    **不带时间戳**——时间戳会让每次运行的字节都不同，内容寻址与 diff
    立刻失效。（与 ``l0_attack_surface.main._mirror_targets`` 同一条纪律。）
    """
    path = Path(ws.run_dir) / "discovery.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            report.model_dump(mode="json"),  # type: ignore[attr-defined]
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
        ),
        encoding="utf-8",
    )


def _resolve_repos(
    args: argparse.Namespace, cfg: Config, ws: Workspace
) -> tuple[list[str], str | None]:
    """定稿本轮跑哪些仓。返回 ``(repos, 拒绝原因)``，原因非空即退出码 2。

    第一性：**必须在这里、在 ``RunContext`` 构造之前定稿**。``RunContext``
    是不可变的（见 ``core/schemas.py`` 的 docstring），在流水线里改它、或
    给某一层单传一份覆盖名单，会让 L1 的 ``ctx.run.repos`` 回退分支与 L2
    的切片看到**两份不同的仓列表**——两侧都不报错，只是结果对不上。
    """
    if args.repos:
        # ``--discover-*`` 只在 ``--discover`` 下有意义。静默忽略会让使用者
        # 以为它们生效了，而实际跑的是手写名单。
        stray = _stray_discover_flags(args)
        if stray:
            return [], (
                f"{'、'.join(stray)} 只能与 --discover 同用（当前用的是 --repos）"
            )
        return list(args.repos), None

    from ohos_audit.core import StepContext
    from ohos_audit.graph.discovery import ALL_SOURCES, discover_repos

    sources = None
    if args.discover_sources:
        sources = [s.strip() for s in args.discover_sources.split(",") if s.strip()]
        unknown = [s for s in sources if s not in ALL_SOURCES]
        if unknown:
            return [], (
                f"未知的发现源：{'、'.join(unknown)}；"
                f"可选 {'、'.join(ALL_SOURCES)}"
            )

    ctx0 = StepContext.create(
        cfg, RunContext(repos=[], config_hash=cfg.stable_hash()), ws
    )
    report = discover_repos(
        ctx0,
        cfg,
        sources=sources,
        max_repos=args.discover_max,
        fetch_missing=True if args.discover_fetch else None,
    )
    ctx0.store.put_json(report, "discovery")
    _mirror_discovery(ws, report)
    print(
        f"发现：候选 {len(report.candidates)} 个 / 入选 {len(report.selected)} 个"
        f"（缺检出 {len(report.missing_checkout)}、已拉取 {len(report.fetched)}、"
        f"拉取失败 {len(report.fetch_failed)}）"
    )
    print(f"discovery: {ws.run_dir / 'discovery.json'}")
    if not report.selected:
        # 空发现**不能**当成"跑通了、只是没找到漏洞"——两者的产物完全一样，
        # 而后者会被读成"这批代码很干净"。
        return [], (
            "自动发现没有选出任何仓，本轮不该继续跑。常见原因：未配置 "
            "l1.repo_manifest、没有可编的候选仓、或 l0.discover_require_buildable "
            "太严。逐仓理由见上面的 discovery.json。"
        )
    return list(report.selected), None


def _cmd_run(args: argparse.Namespace) -> int:
    cfg = Config.load(args.config)

    # CLI 参数覆盖配置 —— 跑批时最常调的
    if args.mode:
        cfg.audit_mode = args.mode
    if args.rules:
        cfg.l0.rules_mode = args.rules  # type: ignore[assignment]
    if args.data_root:
        cfg.paths.data_root = args.data_root

    from ohos_audit.graph.repository import prepare_repository, validate_run_id

    base_data_root = Path(cfg.paths.data_root).resolve()
    run_id = args.run_id or datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    try:
        validate_run_id(run_id)
        if args.prior_run:
            validate_run_id(args.prior_run)
        if args.revision and not args.repo:
            raise ValueError("--revision 需要与 --repo 同用")
        if args.repo:
            # 每轮独立的源码和数据库，页面同时提交不同版本也不会相互覆盖。
            cfg.paths.data_root = str(Path(cfg.paths.data_root).resolve() / "workspaces" / run_id)
        ws = Workspace.create(cfg.paths.data_root, run_id=run_id)
        if args.repo:
            if (ws.run_dir / "run_manifest.json").exists() and not args.resume:
                raise ValueError("该 run-id 已执行，请使用新的 run-id 或 LangGraph --resume")
            print("[repository] 正在检出仓库…", flush=True)
            repository = prepare_repository(args.repo, ws, args.revision)
            args.repos = [repository["name"]]
            args.branch = repository["commit"]
            print(f"[repository] {repository['name']} @ {repository['commit'][:12]}", flush=True)
    except (OSError, ValueError) as exc:
        print(f"仓库输入无效：{exc}", file=sys.stderr)
        return 2
    if args.no_cache:
        from ohos_audit.core.artifacts import clear_cache

        clear_cache(cfg.paths.data_root)

    repos, refusal = _resolve_repos(args, cfg, ws)
    if refusal is not None:
        print(refusal, file=sys.stderr)
        return 2

    run = RunContext(
        repos=repos,
        branch=args.branch,
        targets=args.targets,
        config_hash=cfg.stable_hash(),
    )

    from ohos_audit.graph.inputs import load_pipeline_inputs

    try:
        inputs = load_pipeline_inputs(
            security_targets=args.security_targets,
            commit_reports=args.commit_report,
            snapshots=args.snapshots,
            impact_matrices=args.impact_matrix,
            query_stats=args.query_stats,
            targeted_scan_plan=args.targeted_scan_plan,
            diff_anchors=args.diff_anchors,
        )
    except ValueError as exc:
        print(f"流水线输入无效：{exc}", file=sys.stderr)
        return 2

    prior = None
    if args.prior_run:
        from ohos_audit.graph.priors import load_prior

        try:
            prior_root = base_data_root
            isolated_prior = base_data_root / "workspaces" / args.prior_run
            if args.repo and (isolated_prior / "runs" / args.prior_run).is_dir():
                prior_root = isolated_prior
            prior = load_prior(prior_root, args.prior_run)
        except (OSError, ValueError) as exc:
            # 回边载荷读不进来是"run_id 写错了"或"产物坏了"，不是可降级的
            # 常态：静默当作"没有上一轮"会让本轮照常跑出一个看不出差别的
            # 结果，而使用者以为自己接上了回边。
            print(f"回边载荷加载失败：{exc}", file=sys.stderr)
            return 1

    if args.resume and args.engine != "langgraph":
        # 顺序版没有 checkpoint 概念。静默忽略 --resume 会让使用者以为
        # "没跑的部分被跳过了"，实际是整条流水线从头跑了一遍。
        print("--resume 只能与 --engine=langgraph 同用", file=sys.stderr)
        return 2

    if args.engine == "langgraph":
        from ohos_audit.core import LLMError
        from ohos_audit.graph.langgraph_runner import run_with_checkpoint

        # thread_id 缺省用 run_id：同一轮重跑必须撞上同一个 checkpoint
        # 并报错，而不是不知不觉地新开一条。
        try:
            result = run_with_checkpoint(
                cfg,
                run,
                ws,
                args.thread_id or ws.run_id,
                resume=args.resume,
                prior=prior,
                initial_payload=inputs.payload(),
                progress=True,
            )
        except LLMError as exc:
            # 只接这一种：thread_id 撞车是使用者可以立刻纠正的操作错误，
            # 打成 traceback 只会把"该传 --resume 还是换 id"这条信息淹掉。
            print(f"引擎启动失败：{exc}", file=sys.stderr)
            return 1
    else:
        from ohos_audit.graph.pipeline import run_pipeline

        result = run_pipeline(cfg, run, ws, prior, initial_payload=inputs.payload(), progress=True)

    print(f"engine      : {args.engine}")
    print(f"run_id      : {ws.run_id}")
    print(f"run_dir     : {ws.run_dir}")
    print(f"config_hash : {cfg.stable_hash()}")
    print(f"rules_mode  : {cfg.l0.rules_mode}")
    print(f"stages      : {len(result.steps)}")
    print(f"artifacts   : {len(result.state.artifacts)}")
    tally = result.tally
    print(
        f"degradations: {tally.total}"
        f"（接线 {tally.wiring} / 各层 {tally.layers}）"
    )

    # 判断跑没跑通**不能看退出码**，要看每层拿到了多少输入。
    # 退出码为 0 只说明八层都返回了结构合法的 StepResult——层间产物没接线时
    # 它们照样会返回，而每一层的输入都是空的。所以把输入计数直接打出来。
    print("  —— 各层拿到的输入/产出（'跑通了'看这里）——")
    for step in result.steps:
        extra = dict(step.metrics.extra)
        if extra:
            detail = ", ".join(f"{k}={v:g}" for k, v in sorted(extra.items()))
            print(f"  {step.layer:<3} {detail}")
        else:
            print(f"  {step.layer:<3} （本层未上报计数）")

    if result.degradations:
        print("  —— 降级明细（会进报告的覆盖率自检章节）——")
        for d in result.degradations[:10]:
            print(f"  [{d.layer}/{d.stage}] {d.fallback}: {d.impact}")
        if len(result.degradations) > 10:
            print(f"  （其余 {len(result.degradations) - 10} 条见 run_manifest.json）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
