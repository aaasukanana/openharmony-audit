#!/usr/bin/env python3
"""把交付的整产品 compdb 拆成系统约定的一仓一份 —— L1/L3/L4 的编译参数来源。

## 为什么需要它

系统读 compdb 只有**一个**约定路径：``<data_root>/compdb/<repo>__<commit>/
compile_commands.json``（``core.artifacts.compdb_path``）。产品交付过来的却是
**一整份**：一次 ``./build.sh --product-name rk3568`` 产出 16 万条命令覆盖 456 个仓，
全堆在一个文件里。中间没有转换步骤，于是交付包躺在机器上、系统一个字也用不上。

这个脚本就是那一步。逻辑全在 ``ohos_audit.l1_build.intake``（有测试），
这里只是把参数接到命令行上，按 ``tools/build_nvd_db.py`` 的样子。

## 用法

``--data-root`` 必须给**运行时的 workspace 根**，也就是配置里的 ``paths.data_root``
（``graph/cli.py`` 每一处都是 ``Workspace.create(cfg.paths.data_root, …)``）。
给成别的目录，文件是写下去了，而 L3/L4 永远不会去那里找 —— 与没导入一样。

**在交付机上**（源码树就在 ``/opt/ohos/ohos-v6.0``，compdb 里的绝对路径本来就
指得到）——这正是交付包 ``ohos_audit_rk3568.yaml`` 里 ``data_root`` 的取值：

    python3 tools/import_product_compdb.py \\
        --compdb   /opt/ohos/ohos-v6.0/out/rk3568/compile_commands.json \\
        --manifest /opt/ohos/build-metadata/ohos-v6.0-rk3568/repo_manifest.xml \\
        --repos    corpus.txt \\
        --data-root /opt/ohos/ohos-audit-v6-data \\
        --commit   HEAD

**在别的机器上**要先 ``--dry-run`` 看清要花多少盘，再用 ``--rewrite-root``
把构建机前缀换成源码树在本机的落点：

    python3 tools/import_product_compdb.py ... --dry-run
    python3 tools/import_product_compdb.py ... \\
        --rewrite-root /opt/ohos/ohos-v6.0 /srv/ohos-v6.0

``--repos`` 是文本文件、一行一个仓名（``--repo`` 可重复给单个）。**要的仓**，
不是产品编过的全部仓：交付的 compdb 覆盖 456 个，而语料只有几十个。

``--commit`` 是整批共用的版本串，**通常就该是 ``HEAD``**：L1 自己那条路
（``main.py`` 的 ``HEAD`` 常量）就是按 ``<repo>__HEAD/`` 落盘的，导入与 L1
落在同一个目录上才对 —— 两者描述的是同一份代码的同一套编译参数。

同一仓一旦有了两个 ``<repo>__*`` 目录，下游就**读不到了**：
``context._compdb_entries`` 匹配到多个时返回 None（"不猜"，因为拿 fix 的编译
参数去编 fix^ 的 PoC 是错的）。于是"导入了另一个版本"的真实后果是这个仓从
"有编译参数"变成"没有"，且不报错。所以本脚本**默认拒绝**写出会造成遮蔽的目录；
确实要留两份时用 ``--allow-shadow``。

## 内存

交付的 compdb 是 GB 级（rk3568 那份 2.8 GB / 164,391 条）。``intake`` 流式读、
边读边写，峰值内存与条目数无关 —— 攒条目那条路会把这台机器打爆（2026-10-11 实测）。
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ohos_audit.l1_build.intake import REPORT_NAME, split_product_compdb  # noqa: E402


def _read_repos(args: argparse.Namespace) -> list[str]:
    repos = list(args.repo)
    if args.repos is not None:
        text = args.repos.read_text(encoding="utf-8")
        repos += [ln.strip() for ln in text.splitlines() if ln.strip()]
    # 去重且保序：同一个仓在文件里出现两次不该让它被导入两次。
    return list(dict.fromkeys(repos))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="把整产品 compdb 拆成 <data_root>/compdb/<repo>__<commit>/compile_commands.json",
    )
    parser.add_argument(
        "--compdb",
        type=Path,
        required=True,
        help="产品构建产出的 compile_commands.json",
    )
    parser.add_argument(
        "--manifest", type=Path, required=True, help="产品交付的 repo_manifest.xml"
    )
    parser.add_argument("--repos", type=Path, help="仓名清单，一行一个")
    parser.add_argument("--repo", action="append", default=[], help="单个仓名；可重复")
    parser.add_argument(
        "--data-root",
        type=Path,
        required=True,
        help="系统的数据根（compdb 落在它下面）",
    )
    parser.add_argument(
        "--commit",
        default="HEAD",
        help="整批共用的版本串；默认 HEAD，与 L1 自己的落盘目录一致（见模块 docstring）",
    )
    parser.add_argument(
        "--allow-shadow",
        action="store_true",
        help="允许写出第二个 <repo>__* 目录（那会让下游读不到该仓的 compdb）",
    )
    parser.add_argument(
        "--rewrite-root",
        nargs=2,
        metavar=("OLD", "NEW"),
        help="构建机绝对前缀 → 本机前缀（只改 directory 与绝对 file）",
    )
    parser.add_argument("--dry-run", action="store_true", help="只统计不落盘")
    parser.add_argument(
        "--report",
        type=Path,
        help=f"落盘报告路径（默认 <data-root>/compdb/{REPORT_NAME}）",
    )
    args = parser.parse_args(argv)

    for label, path in (("compdb", args.compdb), ("manifest", args.manifest)):
        if not path.is_file():
            print(f"{label} 不存在：{path}", file=sys.stderr)
            return 1

    repos = _read_repos(args)
    if not repos:
        print("没有要导入的仓：给 --repos 或至少一个 --repo", file=sys.stderr)
        return 1

    report_path = args.report
    if report_path is None:
        report_path = args.data_root / "compdb" / REPORT_NAME

    try:
        report = split_product_compdb(
            compdb=args.compdb,
            manifest=args.manifest,
            repos=repos,
            data_root=args.data_root,
            commit=args.commit,
            rewrite_root=tuple(args.rewrite_root) if args.rewrite_root else None,
            dry_run=args.dry_run,
            allow_shadow=args.allow_shadow,
            report_path=report_path,
        )
    except ValueError as exc:
        print(f"导入中止：{exc}", file=sys.stderr)
        return 2

    print(f"要的仓 {len(repos)} 个；compdb 共 {report.entries_total} 条")
    print(
        f"命中并写出 {report.entries_written} 条，落进 {len(report.by_repo)} 个仓；"
        f"没有归属的 {report.unmatched} 条"
    )
    for repo, count in report.by_repo.items():
        print(f"  {count:>8}  {repo}")
    if report.missing_repos:
        print(
            f"\n★ 一条都没命中的仓（{len(report.missing_repos)} 个）—— 这个产品不编它们，"
            f"或 manifest 里没有它："
        )
        for repo in report.missing_repos:
            print(f"  {repo}")
    if report.shadowed:
        print(
            f"\n★ 被遮蔽的仓（{len(report.shadowed)} 个）—— 这些仓现在有多个 "
            f"`<repo>__*` 目录，下游会**读不到**它们的 compdb："
        )
        for repo, names in sorted(report.shadowed.items()):
            print(f"  {repo}: {', '.join(names)}")
    if report.dry_run:
        print("\n（--dry-run：没有落盘）")
    else:
        print(f"\n报告：{report_path}")
        print(f"compdb sha256：{report.sources[str(args.compdb)]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
