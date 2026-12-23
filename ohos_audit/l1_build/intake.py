"""把交付的**整产品**编译数据库拆成系统约定的**每仓** compdb。

## 为什么需要它

系统里 compdb 的落盘布局是**每仓一份**：``<data_root>/compdb/<repo>__<commit>/
compile_commands.json``（``core.artifacts.compdb_path``）。L3 组装 prompt 时给模型
看的整行编译命令（``l1_build.context._compdb_entry``）、L4 给 harness 的
``-I``/``-D``（``compile_config``）、以及"补编兄弟翻译单元"（``compile_units``）
**全都**从这个目录读，而且是按目录约定读的——读不到就是"这个仓没有编译参数"。

而真实交付过来的是一份**整产品**的 compdb：一次 ``./build.sh --product-name rk3568``
产出的 164,391 条命令，覆盖 456 个仓，全都堆在一个文件里。两者之间没有任何
转换步骤，于是**交付包放在机器上，系统一个字也用不上**——26 个只有 ``BUILD.gn``
的语料仓依旧是"没有编译参数"，L4 只能退回单翻译单元 + 仓库根当唯一 ``-I``。

这个模块补的就是这一步。

## 判据必须是同一条

"这条命令属于哪个仓"用的判据就是覆盖闸门那条（``compdb.entry_hits_repo``），
**不是**另写一份。两份实现的下场是"闸门说这个仓被编过、而导入进去的条目里
却没有它的那条"，而两边都不报错。所以：

* 一条命令**命中几个仓就写进几个仓**，不做"一entry 一仓"的归属切分。
  切分要给每个仓各算一种口径，而闸门是按仓独立数的（``compdb_coverage``）；
  只有"命中即写入"能让两边的数逐条对上。
* manifest 给的树路径是权威判据，manifest 里查不到的仓才退回"任意连续段"启发式
  （``l1_build.compdb._looks_like_repo_tree_path``）。

## 内存

交付的 compdb 是 GB 级（rk3568 那份 2.8 GB / 164,391 条），``json.loads`` 连同
Python 对象要放大到十几 GB。这里用增量 ``raw_decode`` **流式**读，并且**边读边写**——
每个仓一个文件句柄，命中一条写一条。峰值内存是"59 个句柄 + 当前这一条"，
与实际条目数无关。（2026-10-11 实测：先攒后写的写法在这台 15 GB 的机器上被 OOM 杀掉。）

## 改路径

产品 compdb 的 ``directory`` 是**构建机的绝对路径**（``/opt/ohos/ohos-v6.0/out/rk3568``），
``file`` 与 ``-I`` 都是相对它的。换一台机器，这些路径一律指不到东西。
``rewrite_root=(旧前缀, 新前缀)`` 把 ``directory`` 与绝对 ``file`` 的前缀换掉；
相对路径**不动**（它们跟着 ``directory`` 走，这正是产品 compdb 的形态）。
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ohos_audit.core import compdb_path

from .compdb import (
    COMPDB_DIRNAME,
    COMPDB_NAME,
    entry_hits_repo,
    iter_compdb_entries,  # noqa: F401 - 有意再导出（测试与调用方按旧路径导入它）
    manifest_repo_paths,
)

#: 导入报告的落盘名。放在 ``<data_root>/compdb/`` 下，与各仓目录同级。
#: ``context._compdb_file`` 只 glob ``<repo>__*/``，这个文件不会被它看见。
REPORT_NAME = "import_report.json"


@dataclass
class IntakeReport:
    """一次导入的结果。进报告也进落盘，两边同源。"""

    compdb: str
    manifest: str
    commit: str
    data_root: str
    entries_total: int = 0
    entries_written: int = 0
    unmatched: int = 0
    #: 仓名 → 写进去的条目数。
    by_repo: dict[str, int] = field(default_factory=dict)
    #: 要的仓里一条都没命中的（manifest 里没有它，或这个产品根本不编它）。
    missing_repos: list[str] = field(default_factory=list)
    #: 溯源：``{路径: sha256}``。交付产物必须能说清是哪一份。
    sources: dict[str, str] = field(default_factory=dict)
    #: 仓名 → 本次写下去会/已遮蔽掉的那些 ``<repo>__*`` 目录名。
    #: 默认非空就中止；``allow_shadow=True`` 时这里就是"明知故犯"的留痕。
    shadowed: dict[str, list[str]] = field(default_factory=dict)
    rewrite: list[str] = field(default_factory=list)
    dry_run: bool = False
    #: 仓名 → 写出的 compdb 路径（dry_run 时为空）。
    written: dict[str, str] = field(default_factory=dict)

    def as_json(self) -> str:
        return json.dumps(self.__dict__, ensure_ascii=False, indent=2, sort_keys=False)


def load_report(data_root: str | Path) -> IntakeReport | None:
    """读回 :func:`split_product_compdb` 落下的 ``import_report.json``。

    第一性：这份报告此前**只有生产者没有读者** —— 导入跑完，里面那份
    "哪些仓真的拿到了编译条目、各拿到多少"就再没人看过。而选靶恰恰需要它：
    一个仓值不值得占精度档名额，取决于它<b>编得动</b>，而"编得动"最硬的
    证据就是这里已经有它的条目。

    读不回来一律返回 ``None``（文件不在、JSON 坏了、字段缺了），**不抛**：
    调用方据此说"没有导入报告"并退回其它发现源，而不是把一次可选信息的
    缺失升级成整轮失败。``None`` 与"导入了但一个仓都没命中"是两件事，
    别把后者也归成 ``None`` —— 那会掩盖一次真实的、值得报出来的空导入。
    """
    path = Path(data_root) / COMPDB_DIRNAME / REPORT_NAME
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(raw, dict):
        return None
    known = set(IntakeReport.__dataclass_fields__)
    try:
        return IntakeReport(**{k: v for k, v in raw.items() if k in known})
    except TypeError:
        # 字段类型对不上（例如 by_repo 存成了 list）时按"没有报告"处理。
        return None


#: 流式读取器住在 :mod:`ohos_audit.l1_build.compdb`（那里也是 ``_read_entries``
#: 与 ``extract_compdb`` 的家）。导入只是它的一个调用方，而 ``context`` 也要
#: 用它读同一个文件——**不在这里再定义一份**，两份迟早对不上。


def _rewrite_entry(entry: dict, old_root: str, new_root: str) -> dict:
    """把条目里那个**构建机绝对前缀**换成本机的。

    不是"改 ``directory`` 字段"这么简单：产品 compdb 把同一个前缀散在五处，
    而且**它是粘在开关后面的**——

    * ``directory``：整个字段就是那个前缀（``/opt/ohos/ohos-v6.0/out/rk3568``）；
    * ``file`` / ``output``：绝对时同一个前缀；
    * ``command``：一条**整串**命令，前缀粘在 ``-I``/``-isystem``/``--sysroot=``
      后面，机器边一条命令里有几十个（``-I/opt/ohos/ohos-v6.0/third_party/icu``）;
    * ``arguments``：同上，只是已经分好词。

    所以按 ``startswith(old_root)`` 逐字段比是**拦不住** ``-I<前缀>`` 的——
    ``"-I/disk2/…".startswith("/disk2/…")`` 是 ``False``，静默漏掉，而漏掉的
    那一堆 ``-I`` 正是 L4 编译 PoC 要用的东西。

    改成在字符串里做一次**有边界**的替换：前缀前面不能是 ``/``（不能是某个
    更长路径的中段），后面必须是 ``/`` 或串尾（不能是 ``ohos-v6.0-backup``
    这种"看着像但不是"的同级目录）。相对路径一个字节都不动——把相对路径
    改成绝对会让"同一份 compdb 在两台机器上"彻底不可复现。
    """
    if not old_root or old_root == new_root:
        return entry
    pattern = re.compile(rf"(?<!/){re.escape(old_root)}(?=/|$)")

    def fix(value: object) -> object:
        if isinstance(value, str):
            return pattern.sub(new_root, value)
        return value

    patched = dict(entry)
    for key in ("directory", "file", "output", "command"):
        if key in patched:
            patched[key] = fix(patched[key])
    arguments = patched.get("arguments")
    if isinstance(arguments, list):
        patched["arguments"] = [fix(a) for a in arguments]
    return patched


def _find_shadowed(
    data_root: Path, repos: Sequence[str], commit: str
) -> dict[str, list[str]]:
    """哪些仓已经有一份**名字不同**的 compdb —— 写下去就会遮蔽下游读取。

    名字相同不算：那是覆盖上一次导入，本来就该幂等。
    """
    root = Path(data_root) / COMPDB_DIRNAME
    if not root.is_dir():
        return {}
    shadowed: dict[str, list[str]] = {}
    for repo in repos:
        others = sorted(
            hit.parent.name
            for hit in root.glob(f"{repo}__*/{COMPDB_NAME}")
            if hit.parent.name != f"{repo}__{commit}"
        )
        if others:
            shadowed[repo] = others
    return shadowed


def split_product_compdb(
    *,
    compdb: Path,
    manifest: Path,
    repos: Sequence[str],
    data_root: Path,
    commit: str,
    rewrite_root: tuple[str, str] | None = None,
    dry_run: bool = False,
    allow_shadow: bool = False,
    report_path: Path | None = None,
) -> IntakeReport:
    """把 ``compdb`` 拆到 ``<data_root>/compdb/<repo>__<commit>/compile_commands.json``。

    ``repos`` 是**要的仓**——不是产品编过的全部仓。交付的 compdb 覆盖 456 个仓，
    而语料只有几十个；把 456 份都写出来既没有用，又让"这个仓有没有编译参数"
    这个问题失去信号。

    ``commit`` 是**这一个交付**的版本串。对一个"工作区就停在某个 tag"的交付，
    该填的通常是 ``"HEAD"`` —— 这与 L1 自己那条路一致（``main.py`` 的 ``HEAD``
    常量，``_build_repo`` 与 ``run_historical`` 都按它落盘），而 L1 建出来的
    compdb 与导入进来的 compdb 落在**同一个目录**上才是对的结果：它们描述的是
    同一份代码的同一套编译参数。

    反过来，**同一个仓一旦存在两个 ``<repo>__*`` 目录，下游就读不到了**：
    ``context._compdb_entries`` 匹配到多个时返回 None ——"不猜"，因为拿 fix 的
    编译参数去编 fix^ 的 PoC 是错的。于是"导入了新版本"的真实后果是**这个仓
    从'有编译参数'变成'没有编译参数'**，且不报错。所以默认**拒绝**写出会造成
    这种遮蔽的目录（``allow_shadow=True`` 才继续，用于"我确实要留两份"）。

    ``dry_run`` 只统计不落盘：先看清"这个产品到底编了哪些仓、拆出来多大"，
    再决定要不要花那几个 GB。
    """
    wanted = list(dict.fromkeys(repos))
    repo_paths = manifest_repo_paths(manifest)
    # 每条 entry 都要对每个仓问一次"你命中了吗"，所以 (仓, 树路径) 先算好；
    # 留在循环里就是 16 万 × 29 次 manifest 查表。树路径为 None 表示
    # manifest 里没这个仓，``entry_hits_repo`` 会退回启发式。
    plan = [(repo, repo_paths.get(repo)) for repo in wanted]

    out_dir = {repo: compdb_path(data_root, repo, commit) for repo in wanted}
    shadowed = _find_shadowed(data_root, wanted, commit)
    if shadowed and not (allow_shadow or dry_run):
        lines = "\n".join(
            f"  {repo}：已有 {', '.join(names)}，本次要写 {repo}__{commit}"
            for repo, names in sorted(shadowed.items())
        )
        raise ValueError(
            "会遮蔽下游读取，已停止（没有写任何文件）：\n"
            f"{lines}\n"
            f"``context._compdb_entries`` 在同一个仓有多个 ``<repo>__*`` 目录时"
            f"返回 None——写下去的真实后果是这个仓从'有编译参数'变成'没有'，"
            f"且不报错。要么用 --commit HEAD（与 L1 落盘的那一份同目录），"
            f"要么删掉旧目录，要么显式 --allow-shadow。"
        )
    if not dry_run:
        (Path(data_root) / COMPDB_DIRNAME).mkdir(parents=True, exist_ok=True)

    hasher = hashlib.sha256()
    handles: dict[str, Any] = {}
    counts: dict[str, int] = {}

    def open_for(repo: str):
        handle = handles.get(repo)
        if handle is None:
            directory = out_dir[repo]
            directory.mkdir(parents=True, exist_ok=True)
            # 句柄活到整个导入结束（见末尾的统一收尾），不能就地 with 掉：
            # 每条 entry 都可能落在任意一个仓上，逐条开关文件会把这条路变成
            # "每条都 open/close 一次"——几万条 entry 就是几万次系统调用。
            handle = (directory / COMPDB_NAME).open(  # noqa: SIM115
                "w", encoding="utf-8"
            )
            handle.write("[")
            handles[repo] = handle
        return handle

    report = IntakeReport(
        compdb=str(compdb),
        manifest=str(manifest),
        commit=commit,
        data_root=str(data_root),
        dry_run=dry_run,
        shadowed=shadowed,
    )
    if rewrite_root:
        report.rewrite = [rewrite_root[0], rewrite_root[1]]

    for entry in iter_compdb_entries(compdb, hasher=hasher):
        report.entries_total += 1
        hits = [
            repo for repo, repo_path in plan if entry_hits_repo(entry, repo, repo_path)
        ]
        if not hits:
            report.unmatched += 1
            continue
        for repo in hits:
            report.entries_written += 1
            counts[repo] = counts.get(repo, 0) + 1
            if dry_run:
                continue
            handle = open_for(repo)
            if counts[repo] > 1:
                handle.write(",\n")
            payload = (
                _rewrite_entry(entry, *rewrite_root)
                if rewrite_root and isinstance(entry, dict)
                else entry
            )
            handle.write(json.dumps(payload, ensure_ascii=False))

    for repo, handle in handles.items():
        handle.write("\n]\n")
        handle.close()
        report.written[repo] = str(out_dir[repo] / COMPDB_NAME)

    report.by_repo = dict(sorted(counts.items(), key=lambda kv: -kv[1]))
    report.missing_repos = sorted(set(wanted) - set(counts))
    report.sources = {
        str(compdb): hasher.hexdigest(),
        str(manifest): hashlib.sha256(manifest.read_bytes()).hexdigest(),
    }
    if report_path is not None and not dry_run:
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(report.as_json(), encoding="utf-8")
    return report
