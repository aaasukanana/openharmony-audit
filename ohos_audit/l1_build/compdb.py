"""编译数据库的两档产出。

第一性：分两档而不是"一档 + 降级"，是因为在 100+ 仓库的规模上
全量真实构建根本跑不完。把它当默认路径，等于把 L1 建成一个必然失败的地基。

## 两档各自的产物与用途

  breadth  —— CodeQL 数据库（``--build-mode=none``）。给 L2 做数据流分析用，
              **不产出 compdb**：没有真实编译，编译器不会告诉你每个
              TU 的编译参数，而那正是 compdb 的定义。
  precision —— 真实构建出的 out/ 目录 + 从 ninja 导出的 compdb。
              给 L4 出二进制、给 clang-tidy 出编译参数。

## 精度档有两道闸门，缺一个就会有假阳性

``build_precision`` 成功返回意味着 ``poc_capable=True``，而这个值决定
``actual_tier``、进而决定报告里的精度档覆盖率。所以它不能只说
"构建跑通了"：

  · **产品名闸门** —— 默认产品构建没配 ``l1.product_name`` 就判失败。不配的话
    ``out/<target>/`` 会塌缩成 ``out/``，``_find_compdb`` 的通配仍能
    找到别的产品的 compdb，不报错、只是编错了东西。
  · **覆盖闸门** —— compdb 里必须有条目指向被测仓，见
    :func:`compdb_coverage`。"构建成功 + compdb 非空"曾经就够盖章，
    于是 ``ohos-sdk`` 那种"编的是 SDK 宿主工具、命中语料仓 0 条"的
    交付也会被报成精度档。

两道闸门都走 :func:`_failed`，于是自动接上 ``service`` 的降级链，
落到广度档并留痕——**编错代码就失败**取代**编错代码不报错**。

覆盖闸门还有一层：**"怎么判一条命令指向哪个仓"本身会写错**。
第一版按"仓名用 ``_`` 拆开对上源码树路径"判，在真设备交付上变成一台
假阴性机器（29 个语料仓只放行 1 个，而真值覆盖 9 个）——因为 OHOS 的
仓名与树路径**没有函数关系**（``ability_ability_runtime`` →
``foundation/aafwk/standard``）。现在的判据分层：``l1.repo_paths``
显式覆盖 > repo manifest > :func:`_looks_like_repo_tree_path` 启发式。

## 工具缺失不是异常，是本层的常态

本层<b>不抛异常</b>：缺 codeql、缺 build.sh、构建失败、compdb 为空，
全部表达成 ``BuildResult(status="failed"|"degraded")`` 加一条 ``Degradation``。
理由很直接——L1 是服务层，L4/L6/L7 四处都要调它，
任何一处让它抛，代价都是整条流水线停摆。
"""

from __future__ import annotations

import codecs
import json
import os
import shlex
import stat
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

import yaml

from ohos_audit.core import (
    COMPDB_DIRNAME,  # noqa: F401 - 有意再导出，见下方注释；本模块自身不直接用
    DB_DIRNAME,  # noqa: F401 - 同上
    FALLBACK_BUILDWRAP_PATH_UNUSABLE,
    FALLBACK_COMPDB_AMBIGUOUS,
    FALLBACK_COMPDB_PROVENANCE,
    FALLBACK_COMPDB_PROVENANCE_MISMATCH,
    IMPACT_COMPDB_AMBIGUOUS,
    IMPACT_COMPDB_PROVENANCE,
    IMPACT_COMPDB_PROVENANCE_MISMATCH,
    BuildError,
    BuildResult,
    CommandRunner,
    StepContext,
    SubprocessRunner,
    codeql_db_path,
    compdb_path,
    instrument,
)

from .buildwrap import BuildWrapper, collect_compdb, read_shim_log, write_wrapper
from .checkout import container_argv, verify_checkout
from .degradation import build_subject
from .replay import ReplayCommand, write_replay

#: 编译数据库的固定文件名（clang 工具链的事实标准）。
COMPDB_NAME = "compile_commands.json"

#: 空 compdb 判定用的下界。一条都没有 = 构建没真正编译过任何东西。
MIN_COMPDB_ENTRIES = 1

#: 流式读取的分块大小。4 MiB 在"少切几次"与"不占内存"之间；再大也只是
#: 让单次 decode 更贵，对吞吐没有帮助（瓶颈在 ``raw_decode`` 的增量重试）。
_CHUNK = 1 << 22

#  ``DB_DIRNAME`` / ``COMPDB_DIRNAME`` 由 core 导入后再导出：``context.py``
#  与本模块的测试都用它们，而它们的<b>唯一定义</b>在 core（``core.artifacts``）。
#  跨层契约只留一份，层内再拼一次路径就是"迟早对不上"的开始
#  （见 ``core.codeql_db_path`` 与 ``core.compdb_path``）。


def db_path(ctx: StepContext, repo: str, commit: str) -> Path:
    """CodeQL 数据库路径：``<workspace.root>/codeql_db/<repo>__<commit>/``。

    直接委托 ``core.codeql_db_path`` —— 路径的唯一定义在那里，
    L2 读的是同一个函数。此前这里独立拼装、且与 L2 的拼接规则不同
    （根目录 + commit 截断两处都不一致），是"构建成功但分析找不到库"
    的根因。
    """
    return codeql_db_path(ctx.workspace.root, repo, commit)


def source_root_for(ctx: StepContext, repo: str, companions: Sequence[str]) -> Path:
    """选定建库用的 ``--source-root``。

    <b>CodeQL 不跟随符号链接。</b> 这条是实测踩出来的：把依赖仓软链进一个
    staging 目录、指给 ``--source-root``，看起来是最干净的联合建库做法，
    实际会得到

        Indexed folder ".../build_src/xxx", found 0 source files, 0 header files
        Extraction failed: No source files found.

    然后整仓建库失败——而失败的表象是"该仓零命中"，与"该仓干净"在产物上
    无法区分。所以那条路走不通，别再试。

    可行的做法只有一条：把**包含这些仓库的父目录**整个交给它——也就是
    ``<data_root>/repos``。这也是本项目手工验证时用的形状
    （``cd ~/ohos_repos && codeql database create ... --source-root=.``，
    ``combined-db`` 的 ``sourceLocationPrefix`` 就是那个父目录）。

    代价是父目录下的每个仓都会被索引。对广度档而言这不算代价——广度档的
    定位本来就是"全部 100+ 仓库，保召回"；而 CodeQL 的 ``--source-root``
    是<b>单值参数</b>，喂不了目录列表，也没有"只索引这几家"的表达方式。

    声明了 ``companions`` 却缺席时**不静默**：记一条 ``companion_missing``，
    把后果写死在话术里（跨仓规则会安静地零命中，而零命中不等于零缺陷）。
    """
    repos_root = ctx.workspace.repos
    if not companions:
        return repos_root / repo

    missing = [r for r in companions if not (repos_root / r).is_dir()]
    if missing:
        ctx.degradations.record(
            repo=repo,
            error=f"依赖仓不在本地 repos/ 下：{', '.join(sorted(missing))}",
            fallback="companion_missing",
            impact="这些仓的类型定义对 CodeQL 不可见，依赖跨仓类型的规则会"
            "安静地一条都不命中；本次零命中不等于该仓无缺陷，"
            "报告不得据此宣称已覆盖",
        )
    return repos_root


def resolve_source_root(
    ctx: StepContext,
    repo: str,
    explicit: Path | None,
    companions: Sequence[str],
) -> Path:
    """决定这次建库真正交给 CodeQL 的 ``--source-root``。

    两个来源，优先级明确：

    1. **显式指定的 checkout**（``BuildRequest.source_root``）——历史 commit
       与 L5 物化出的 fix^ 快照走这条。它是一个<b>具体检出</b>，此时
       ``companions`` 不适用：把它的父目录当 source-root 会把无关目录一并
       索引，而不动它就看不见依赖仓。两头都不能静默——所以记一条降级，
       让"这次跨仓类型看不见"进报告，而不是安静地少几条命中。
    2. **按 companions 推导**（:func:`source_root_for`）——没显式指定时用。
       声明了依赖仓就用 repos 父目录，否则就是该仓自己的工作树。
    """
    if explicit is not None:
        if companions:
            ctx.degradations.record(
                repo=repo,
                error=f"显式指定了 checkout（{explicit}），本次无法并入依赖仓："
                f"{', '.join(sorted(set(companions)))}",
                fallback="companion_skipped_explicit_root",
                impact="显式 checkout 是一个具体检出，它的父目录不是 repos 根，"
                "无法在不索引无关目录的前提下并入依赖仓；依赖跨仓类型的规则"
                "本次会安静地零命中，而零命中不等于该仓无缺陷",
            )
        return explicit
    return source_root_for(ctx, repo, companions)


def _reusable_breadth_db(db: Path, source_root: Path) -> bool:
    """Reuse only CodeQL-finalised databases for this exact source tree."""
    try:
        meta = yaml.safe_load((db / "codeql-database.yml").read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        return False
    return (
        isinstance(meta, dict)
        and meta.get("finalised") is True
        and isinstance(meta.get("sourceLocationPrefix"), str)
        and Path(meta["sourceLocationPrefix"]).resolve() == source_root.resolve()
    )


@instrument("L1", "compdb_breadth")
def build_breadth(
    ctx: StepContext,
    repo: str,
    commit: str,
    *,
    source_root: Path | None = None,
    runner: CommandRunner | None = None,
    companions: Sequence[str] = (),
) -> BuildResult:
    """广度档：全部 100+ 仓库，保召回。

    ``codeql database create --build-mode=none`` 不执行构建，
    只做源码索引。代价是宏重度代码会掉精度——宏展开不了，
    工具就看不见那些代码，这不是精度问题，是"看得见 / 看不见"的区别。

    产出<b>不承诺</b> PoC：没有二进制，就没有可观测的行为差异。

    ``source_root`` 是<b>要建哪一份代码</b>。留空时取 ``repos/<repo>``，
    也就是工作树当下那一份；历史提交与 L5 快照必须显式传进来。
    这里只负责建，不负责证明它停在 ``commit`` 上——那是
    ``l1_build.checkout`` 的事，由服务层统一做，免得两条路径各证一遍。

    ``companions`` 是"还要让 CodeQL 看见哪些仓"。没显式指定 ``source_root``
    且声明了依赖仓时，改用 repos 父目录当 source-root（见
    :func:`source_root_for`），让跨仓类型解析得到。
    """
    runner = runner or SubprocessRunner()
    target_dir = db_path(ctx, repo, commit)
    effective_root = resolve_source_root(ctx, repo, source_root, companions)

    if runner.which("codeql") is None:
        return _failed(
            ctx,
            repo=repo,
            commit=commit,
            tier="breadth",
            error="缺可执行文件 codeql，无法建库",
            fallback="codeql_missing",
            impact="该仓没有 CodeQL 数据库，L2 对它零覆盖；报告不得把它算进已分析范围",
        )
    if not effective_root.is_dir():
        return _failed(
            ctx,
            repo=repo,
            commit=commit,
            tier="breadth",
            error=f"源码目录不存在：{effective_root}",
            fallback="source_missing",
            impact="该仓无法建库，本层对其无产出",
        )

    if _reusable_breadth_db(target_dir, effective_root):
        return BuildResult(
            status="ok", compdb=None, degraded_to="build_mode_none",
            poc_capable=False, toolchain_fingerprint=None,
            source_root=str(effective_root), flags=["--build-mode=none"],
        )

    # codeql 要求目标库的**父目录**已存在，否则直接退出码 2：
    # "Cannot create database at <db> because <parent> does not exist."
    # 全新 data_root 上没人建过这个目录，所以少了这一行，广度档
    # 在第一次跑批时会**稳失败**——而它失败的方式是每条规则都不命中，
    # 与"代码干净"在产物上无法区分。单测用假 Runner 跑，掩盖了这一点。
    target_dir.parent.mkdir(parents=True, exist_ok=True)

    result = runner.run(
        [
            "codeql",
            "database",
            "create",
            str(target_dir),
            "--language=cpp",
            "--build-mode=none",
            *([f"--ram={ctx.cfg.l1.codeql_ram_mb}"] if ctx.cfg.l1.codeql_ram_mb > 0 else []),
            "--source-root",
            str(effective_root),
            "--overwrite",
        ],
        timeout=float(ctx.cfg.l1.build_timeout_s),
    )
    if not result.ok:
        return _failed(
            ctx,
            repo=repo,
            commit=commit,
            tier="breadth",
            error=f"codeql database create 失败：{result.describe()}",
            fallback="build_mode_none",
            impact="该仓建库失败，L2 对其零覆盖",
            log=result.stderr or result.stdout,
        )

    # degraded_to 填 build_mode_none 是有意的：这次调用"成功"了，
    # 但它成功的方式是<b>跳过编译</b>，而下游必须知道这一点。
    return BuildResult(
        status="ok",
        compdb=None,
        degraded_to="build_mode_none",
        poc_capable=False,  # 广度档没有二进制，不具备 PoC 条件
        toolchain_fingerprint=None,
        source_root=str(effective_root),
        flags=["--build-mode=none"],
    )


@instrument("L1", "compdb_precision")
def build_precision(
    ctx: StepContext,
    repo: str,
    commit: str,
    target: str,
    *,
    source_root: Path | None = None,
    image: str | None = None,
    runtime: str | None = None,
    runner: CommandRunner | None = None,
    companions: Sequence[str] = (),
    build_script: str | None = None,
) -> BuildResult:
    """精度档：Top-N 仓库的真实构建。

    判据：**任何需要产出 PoC 的 finding，其所在仓库必须落在精度档。**
    这条判据是"precision 档为什么值得花小时级成本"的全部理由。

    ``image`` 给了就在容器里构建。这是<b>唯一</b>能让
    ``BuildResult.image_digest`` 说实话的途径：没在镜像里跑过，
    就没有资格说这次构建的环境是那个镜像。所以：
    ``image`` 与 ``runtime`` 必须成对出现（服务层保证），给不出运行时
    时不退回宿主机构建，而是把这一档判失败、记降级，由链条降档。

    ``companions`` 与上面两个<b>各管一件事</b>，别把它们混起来：
    构建必须在**具体检出**里跑（``build.sh`` 与 ``out/`` 都在那儿），
    那是 ``checkout``；而 ``--source-root`` 是为了让 L2 建自己的库时
    能看见依赖仓，那是 ``analysis_root``。声明了依赖仓时这两者不是
    同一个目录——构建在 ``repos/<repo>`` 里，分析根是 ``repos`` 父目录。
    """
    runner = runner or SubprocessRunner()
    #: 构建在哪份代码上跑：显式 checkout 优先，否则该仓的工作树。
    checkout = source_root or ctx.workspace.repos / repo

    if not checkout.is_dir():
        return _failed(
            ctx,
            repo=repo,
            commit=commit,
            tier="precision",
            error=f"源码目录不存在：{checkout}",
            fallback="source_missing",
            impact="该仓无法构建，只能降档",
        )

    # 交付导入的 compdb：本地编不动时，采纳**别人编好的**那一份。
    #
    # 两个事实决定了这一段的位置与形状：
    #
    #   · 落盘位置**同一个**。``l1_build.intake`` 把交付的整产品 compdb 拆到
    #     ``<data_root>/compdb/<repo>__<commit>/compile_commands.json``，正是
    #     ``compdb_path()`` 这里 L1 自己写的那一处。该模块的 docstring 写明了
    #     这是有意的：两者描述的是同一份代码的同一套编译参数，就该落在一起。
    #   · 但 L1 此前只认"自己刚编出来的那一份"，压根不看这个目录。于是同一份
    #     compdb"**L4 用得、L1 不认**"——``context._compdb_file`` 一直在读它
    #     给 L4 编 harness，而精度档照样判"没有产品名/没有 build.sh"降档。
    #     交付包放在机器上，精度档覆盖率仍然是 0。
    #
    # 只在**本地编不动**时采纳（下两行算出来的 ``buildable``），不是无条件优先：
    # 真编一遍除了 compdb 还给出 ``BuildResult.binary``（L4 通道 B 与 L6 复验的
    # 载体），且编译参数与被分析的那棵树逐位对齐，没有下面那条溯源缺口。
    # 有得编就别拿导入件顶替。
    #
    # **构建跑失败时不采纳**，那是另一件事：``build_failed`` 是可诊断的事实，
    # 拿一份导入件把它盖过去，就成了本项目最忌讳的那种静默失效。别把这里
    # 扩成"编不动或编失败都算"。
    component_build = bool(build_script and build_script.strip())
    target = target.strip()
    buildable = component_build or (target and (checkout / "build.sh").is_file())
    if not buildable:
        adopted = _adopt_imported_compdb(
            ctx,
            repo,
            commit,
            checkout=checkout,
            target=target,
            source_root=source_root,
            companions=companions,
            runner=runner,
        )
        if adopted is not None:
            return adopted

    # 产品名只约束默认 OHOS 产品命令。显式组件命令不使用产品名，
    # 未给产品名时，compdb 与二进制只能取本次编译器桩记录，不能扫描 out/。
    if not target and not component_build:
        return _failed(
            ctx,
            repo=repo,
            commit=commit,
            tier="precision",
            error="没有配置产品名（l1.product_name / GN 的 --product-name）",
            fallback="product_name_missing",
            impact="未配置产品名时 L1 会编出与被测代码无关的产物，"
            "而构建仍会成功、报告仍会说'已在精度档验证'；"
            "为保证这个声明是真的，这里直接判失败，该仓只能走广度档，"
            "其 finding 不具备 PoC 条件",
        )

    # 构建命令：外部注入优先。OHOS 产品构建的 ``./build.sh --product-name``
    # 只是**默认形态**，不是精度档的定义。定义是"这个仓被真实编译过"——
    # 组件级自建（``sh Build.sh``）、``make``、别的构建系统同样满足，
    # 而把默认形态当定义，正是精度档此前对绝大多数仓恒不可达的原因。
    if component_build:
        command = build_script
    else:
        if not (checkout / "build.sh").is_file():
            # 这条降级在真实环境里会非常高频：100+ 仓里只有一部分是
            # 可独立构建的 OpenHarmony 组件。所以话术要说清处置方式。
            return _failed(
                ctx,
                repo=repo,
                commit=commit,
                tier="precision",
                error=f"仓库内没有 build.sh：{checkout}",
                fallback="build_script_missing",
                impact="该仓无法独立构建，只能走广度档；其 finding 不具备 PoC 条件",
            )
        script = checkout / "build.sh"
        # 上游**就是把 build.sh 提交成 100644 的**（实测 ``applications_settings``：
        # ``git ls-files -s`` 给 100644、工作树干净），于是 ``./build.sh`` 退 126
        # ``Permission denied``。那句话指的是 ``observe.sh: 7`` —— 我们生成的
        # 那一行，读的人会去查我们的包装脚本坏在哪，真因却在仓里那个文件的
        # 权限位上。
        #
        # 处置：**照它自己的 shebang 用解释器跑**（``bash ./build.sh``）。权限位
        # 管的是 ``execve``，解释器读的是普通文件，本来就是两条路，所以这不算
        # "绕过权限"。只在这一条分支上换形态 —— 有执行位的仓仍旧 ``./build.sh``，
        # 其余仓的构建命令一个字节都不动。
        shell = ""
        if not os.access(script, os.X_OK):
            shell = f"{_shebang_interpreter(script)} "
            ctx.degradations.record(
                repo=repo,
                error=f"仓内 build.sh 没有执行位（模式 "
                f"{stat.S_IMODE(script.stat().st_mode):04o}），改用 "
                f"{shell.strip()} 执行它；上游就是这么提交的，不是本地解包"
                f"丢了权限位",
                fallback="build_script_via_interpreter",
                impact="构建命令的形态与默认那份（``./build.sh``）不同，报告"
                "不得宣称两者一致；若这个仓本来就依赖可执行位（例如脚本里又"
                "``./`` 了别的 644 脚本），构建会在那里失败并留下日志",
            )
        command = f"{shell}./build.sh --product-name {target} --ccache"

    # 构建命令写进脚本再执行，而不是直接交给 CodeQL：``database create
    # --command`` 不经过 shell，见 ``buildwrap`` 的模块说明。L1 自己
    # 跑 ``observe.sh``（带编译器桩），交给 L2 的是 ``build.sh``（不带）。
    wrapper = write_wrapper(ctx, repo, commit, checkout=checkout, command=command)
    if (reason := _unusable_command_path(wrapper.build)) is not None:
        return _failed(
            ctx,
            repo=repo,
            commit=commit,
            tier="precision",
            error=f"包装脚本路径无法交给 CodeQL：{reason}（{wrapper.build}）",
            fallback=FALLBACK_BUILDWRAP_PATH_UNUSABLE,
            impact="CodeQL 的 --command 按空白切词后直接 exec，路径里的空白会让它"
            "找不到脚本；该仓只能走广度档，其 finding 不具备 PoC 条件",
        )

    argv = [str(wrapper.observe)]
    if image and runtime:
        argv = container_argv(
            runtime, image, checkout, argv, extra_mounts=[wrapper.root]
        )
    built = runner.run(
        argv,
        cwd=str(checkout),
        timeout=float(ctx.cfg.l1.build_timeout_s),
    )
    if not built.ok:
        return _failed(
            ctx,
            repo=repo,
            commit=commit,
            tier="precision",
            error=f"构建失败：{built.describe()}",
            fallback="build_failed",
            impact="该仓构建失败，只能降档；其 finding 不具备 PoC 条件",
            log=built.stderr or built.stdout,
        )

    destination = compdb_path(ctx.workspace.root, repo, commit) / COMPDB_NAME
    compdb = _compdb_for(checkout, target, wrapper, destination)
    if compdb is None:
        return _failed(
            ctx,
            repo=repo,
            commit=commit,
            tier="precision",
            error=f"构建跑完但拿不到编译数据库：{checkout} 下既没有 "
            f"out/{target}/{COMPDB_NAME}，编译器桩也没记到任何一次"
            f"成功编译（-c 且退出码为 0）",
            fallback="compdb_empty",
            impact="构建产物里没有可用的编译数据库，"
            "clang 系列工具与 PoC 编译都无法进行；该仓只能降档",
        )

    # 覆盖闸门：这份 compdb 真的编到被测仓了吗？
    #
    # 上面那条 ``compdb_empty`` 只保证"文件存在且非空"。而一份**构造完全
    # 合法、编的却是别的代码树**的 compdb 能原样通过它——``ohos-sdk`` 那次
    # 交付就是：2530 条、退出码 0、``out/<product>/`` 布局全对，命中被测仓
    # 0 条。判据与两个信号见 :func:`compdb_coverage`。
    entries = _read_entries(compdb)
    repo_path = _repo_tree_path(ctx, repo, checkout, target)
    if compdb_coverage(entries, repo, repo_path=repo_path) == 0:
        return _failed(
            ctx,
            repo=repo,
            commit=commit,
            tier="precision",
            error=f"编译数据库里 0 条命令指向被测仓 {repo}"
            f"（共 {len(entries)} 条；{_tree_path_expectation(repo_path)}）。"
            f"构建成功、compdb 非空，但它编的是别的代码树",
            fallback="compdb_no_coverage",
            impact="这份编译数据库不代表被测仓，据它得到的函数级信息与"
            "跨过程路径都不可信；该仓只能走广度档，其 finding 不具备 "
            "PoC 条件",
        )

    # 记录给 L2 的 source-root：声明了依赖仓时它是 repos 父目录，
    # 而不是这次构建所在的 checkout——两者用途不同（见 docstring）。
    analysis_root = resolve_source_root(ctx, repo, source_root, companions)
    return BuildResult(
        status="ok",
        binary=_binary_for(checkout, target, wrapper),
        compdb=str(compdb),
        degraded_to=None,
        poc_capable=True,
        source_root=str(analysis_root),
        # 交给 L2 的是**脚本路径**，不是带 cd 与 && 的命令行：CodeQL 的
        # --command 不经过 shell，带 shell 语法的字符串它一条都跑不起来。
        build_command=str(wrapper.build),
        flags=["build_script"] if component_build else ["--ccache"],
    )


def _shebang_interpreter(script: Path) -> str:
    """仓内 ``build.sh`` 自己声明的解释器名；读不出来给 ``sh``。

    只读第一行、只取 ``#!`` 后面那个路径的尾段（OHOS 的仓普遍写
    ``#!/bin/bash``；``#!/usr/bin/env bash`` 也归到 ``bash``）。不复刻内核的
    shebang 解析 —— 这里要的只是"用哪个解释器跑这个文件"。

    读不出来给 ``sh`` 而不是"放弃"：上游连 ``#!`` 都没写时，``sh`` 是 POSIX
    规定的默认，而这里给一个猜得出的名字，失败也会以"解释器说它不懂这一行"
    的形式留在日志里，比在调用方那里返回 ``None`` 好诊断。
    """
    try:
        first = script.read_text(encoding="utf-8", errors="replace").split("\n", 1)[0]
    except OSError:
        return "sh"
    if not first.startswith("#!"):
        return "sh"
    tokens = first[2:].split()
    if not tokens:
        return "sh"
    name = Path(tokens[0]).name
    if name == "env" and len(tokens) > 1:
        name = Path(tokens[1]).name
    return name or "sh"


def _tree_path_expectation(repo_path: str | None) -> str:
    """覆盖闸门那句"期望什么"的措辞。

    抽出来只为一件事：精度档的两处覆盖判据（刚编出来的那份、交付导入的
    那一份）必须说**同一句话**。两处各写一份措辞的下场是同一份 compdb 在
    两条路上给出两种解释，而读的人得先猜哪个是真的。
    """
    if repo_path:
        return f"期望源码树路径含 {repo_path!r}"
    return (
        "没找到 repo manifest，只能按仓名猜：期望某段连续目录名"
        "用 _ 连起来等于仓名（配 l1.repo_manifest / l1.repo_paths "
        "可让这条判据变精确）"
    )


def compdb_coverage_in_file(
    compdb: Path, repo: str, *, repo_path: str | None = None
) -> int:
    """数一份**磁盘上**的 compdb 覆盖了被测仓多少条。

    判据与 :func:`compdb_coverage` 是同一个（``entry_hits_repo``），区别只在
    读法：交付导入的每仓 compdb 可以有 204 MB（``arkui_ace_engine``），
    :func:`_read_entries` 的 ``json.loads`` 在这台 15 GB 的机器上会被 OOM
    杀掉（见 :func:`iter_compdb_entries` 的说明）。所以这里流式数。

    读不动时返回 0（保守方向），理由与 :func:`_read_entries` 相同：让调用方
    按"未覆盖"处理，而不是拿半份 compdb 当依据。
    """
    try:
        return sum(
            1
            for entry in iter_compdb_entries(compdb)
            if entry_hits_repo(entry, repo, repo_path)
        )
    except (OSError, ValueError):
        return 0


def _imported_compdb(
    ctx: StepContext, repo: str, commit: str
) -> tuple[Path, str] | None:
    """交付导入的 compdb 在哪：``(文件, 目录里的提交标签)``；只有一份时才给。

    判据与 ``l1_build.context._compdb_file`` **逐字一致**：按 ``<repo>__*``
    通配，**不是唯一一份就返回 None**——不猜。挑一份"最像的"会让 L1 拿着
    fix 的编译参数去编 fix^ 的 PoC，而两份都合法、都能编出东西、都不报错。

    这条纪律必须两处相同：L4 从 ``context._compdb_file`` 读它编 harness，
    L1 从这里读它算精度档。两处判据一旦分叉，"L1 采纳的那份"与"L4 用到的那份"
    就不是同一个文件。

    多份候选**要出声**：那种情况下 ``_compdb_file`` 也返回 None，于是 L4 与
    L1 同时失去编译参数，而下游只会看到"这个仓没有编译参数"——与"这个产品
    本来就不编它"一模一样。所以这里记一条降级把真实原因留在报告里。
    """
    root = Path(ctx.workspace.root) / COMPDB_DIRNAME
    if not root.is_dir():
        return None
    candidates = sorted(root.glob(f"{repo}__*/{COMPDB_NAME}"))
    if len(candidates) == 1:
        # 目录名是 ``<repo>__<tag>``（``core.artifacts.compdb_path``）。仓名里
        # 本来就可能带 ``__``，所以从**右边**切一次，剩下的才是 tag。
        return candidates[0], candidates[0].parent.name.rsplit("__", 1)[-1]
    if len(candidates) > 1:
        wanted = compdb_path(ctx.workspace.root, repo, commit).name
        ctx.degradations.record(
            repo=repo,
            error=f"compdb 有多份候选，而本次要的 {wanted} 不在其中："
            f"{', '.join(sorted(c.parent.name for c in candidates))}；"
            f"L4 侧同样按'不猜'处理，这个仓本轮没有编译参数",
            fallback=FALLBACK_COMPDB_AMBIGUOUS,
            impact=IMPACT_COMPDB_AMBIGUOUS,
        )
    return None


#: 从 compdb 指的那个源文件往上找 ``.git`` 时最多走几层。
_PROVENANCE_WALK = 12


def _delivery_tree(source: str | None, directory: str | None) -> Path | None:
    """交付的 compdb 是**在哪棵树里**跑出来的：从源文件往上找 ``.git``。

    ``.git`` 是目录还是文件都算：worktree 与 submodule 里它是个文件。
    找不到就给 ``None`` —— 那不等于"来源不明就作废"，只等于**这一条证据不在
    本机上**（真机交付常常只留 compdb 与 manifest，源码树早删了）。

    取的是**最深**的那个祖先：产品交付的影子里每个组件仓自己就带 ``.git``，
    于是一找就找到被测仓本身，而不是整棵源码树。反过来，如果交付的影子树
    一个 ``.git`` 都没留，这个走法可能一路走到某个**不相干**的祖先仓库上
    （比如把 ``data_root`` 放在本项目里时，找到的是本项目的 ``.git``）。
    那种情况下判定会是 mismatch/unverified——但它错得**看得见**：
    :func:`_provenance_verdict` 的话里带着它实际看的是哪棵树，读者一眼能认出
    那不是被测仓。宁可给一条自带反证的消息，也不要给一条无法复核的"已验证"。
    """
    if not source and not directory:
        return None
    start = Path(source or directory or "")
    current = start if start.is_dir() else start.parent
    for _ in range(_PROVENANCE_WALK):
        if (current / ".git").exists():
            return current
        if current.parent == current:
            return None
        current = current.parent
    return None


def _same_working_tree(one: Path, other: Path) -> bool:
    """这两条路径是不是**同一棵工作树**（同一物理目录，或一个套在另一个里面）。

    必须比**解析软链之后**的路径：导入交付 compdb 时会把记录里的
    ``directory`` 重根到影子树上（``--rewrite-root``），而影子树里被测仓
    那一层往往就是一条指回交付盘或指回检出本身的软链。字面上两条路径毫无
    关系，``realpath`` 之后是同一个目录 —— 那时候"两边是同一棵树"是**重根
    造出来的**，不是查出来的。

    用 ``startswith`` 兜住"一个套在另一个里面"：交付侧记录的是仓根，检出可能是
    它的子目录（或反过来），提交当然一样，但那是包含关系，不是两个独立副本。
    """
    left = os.path.realpath(one)
    right = os.path.realpath(other)
    return (
        left == right
        or left.startswith(right + os.sep)
        or right.startswith(left + os.sep)
    )


def _first_delivery_command(
    compdb: Path, repo: str, repo_path: str | None
) -> tuple[str | None, str | None] | None:
    """第一条指向被测仓的命令的 ``(源文件绝对路径, directory)``。

    **停在第一条**：拆到各仓的 compdb 是逐条命中的，第一条就是。整份文件可以
    是 GB 级（见 :func:`iter_compdb_entries`），为了一条证据再全量读一遍不划算
    —— 覆盖闸门已经全量读过一遍了。
    """
    for entry in iter_compdb_entries(compdb):
        if not isinstance(entry, dict) or not entry_hits_repo(entry, repo, repo_path):
            continue
        directory = str(entry.get("directory") or "") or None
        return _absolute(str(entry.get("file") or ""), directory), directory
    return None


def _provenance_verdict(
    ctx: StepContext,
    runner: CommandRunner,
    compdb: Path,
    repo: str,
    repo_path: str | None,
    checkout: Path,
    commit: str,
    tag: str,
) -> tuple[str, str]:
    """交付的 compdb 与本次检出**是不是同一棵树**？给 ``(判定, 说明)``。

    ## 为什么不比标签字符串

    compdb 的目录标签是**导入时人手写的一个词**，交付方给的是 ``HEAD``，
    而本次校验的检出是个具体 sha —— 拿这两个字符串比，结论永远是"对不上"，
    于是"对不上"这条降级天天为真、谁也不再读它。而它们**是不是同一棵树**
    是个有答案的问题，答案在磁盘上：交付的那棵树自己知道自己停在哪。

    所以这里换个比法：**各自解析出提交，再比提交**——与
    :func:`l1_build.checkout.verify_checkout` 处理 ``HEAD``/``HEAD~1`` 的
    口径一致（那个函数存在的理由就是"符号名要在这个目录里解析"）。

    ## 三态，与 ``Checkout`` 的三态一一对应

      · ``verified``   —— 两棵树解析出的提交相同、都干净；
      · ``mismatch``   —— 两棵**确实**不是同一个提交（比"证明不了"严重得多，
        它意味着这批编译参数不是给这份代码的）；
      · ``unverified`` —— 证明不了：交付的那棵树不在本机上、没有 git、不是
        仓库、或者有未提交修改。

    只看交付侧是不够的（``verify_checkout(tree, "HEAD")`` 永远是自洽的），
    所以**两边都解析**：本次检出按调用方给的 ``commit`` 解析（历史提交与
    fix^ 快照走这条），交付侧解析它自己的 ``HEAD``。

    ## 自比自不算证据

    两边**物理上是同一棵树**时（见 :func:`_same_working_tree`）这里一律给
    ``unverified``：把那棵树自己跟自己对一遍，得到的"提交相同、工作树干净"
    是它自己的属性，与"这批编译参数是不是给这份代码的"无关。2026-10-12 在
    真实交付上就是这么翻车的——影子树里被测仓那一层是软链回检出本身，
    于是 25/27 个仓都"verified"，其中 ``foundation/communication/ipc`` 记录
    的源文件在检出里大面积不存在，两件事并存。真凭据只能来自**交付侧留下
    它自己的**检出（哪怕只有 ``.git`` 与工作树），或者在导入时把真实提交写进
    目录标签（``split_product_compdb(commit=...)``）。

    ## 证据不在时不作废

    ``mismatch`` 只记录、不拒绝这次采纳。拒绝在这里**除不掉那份坏输入**
    —— ``l1_build.context._compdb_file`` 照样会把它拿给 L4 编 harness，
    于是拒绝的唯一后果是 L2 白白失去跨过程数据流。该修的地方在**导入时**
    （``split_product_compdb(commit=...)`` 要填真实提交），这里负责让它在
    报告里无处可藏。
    """
    ours = verify_checkout(ctx, runner, checkout, commit)
    found = _first_delivery_command(compdb, repo, repo_path)
    tree = _delivery_tree(*(found or (None, None)))
    if tree is None:
        return "unverified", (
            f"交付的编译数据库（目录标签 {tag!r}）指向的源码树不在本机上，"
            f"无从核对它与本次检出（{commit!r}）是不是同一棵树"
        )
    if _same_working_tree(tree, checkout):
        return "unverified", (
            f"交付的编译数据库顺着一路找上去，落在**本次检出本身**"
            f"（{tree}，解析软链后是 {os.path.realpath(tree)}，与本次检出 "
            f"{checkout} 是同一棵工作树）：两边是同一棵树这件事是导入时重根"
            f"写出来的，不是比出来的，拿它跟自己对一遍得不出“这批编译参数是"
            f"给这份代码的”。要拿到真凭据，交付侧得留下**它自己的**检出（哪怕"
            f"只是 ``.git`` 与工作树），或者在导入时把真实提交填进目录标签"
            f"（``split_product_compdb(commit=...)``）"
        )
    theirs = verify_checkout(ctx, runner, tree, "HEAD")
    if ours.verified and theirs.verified:
        if ours.commit == theirs.commit:
            return "verified", (
                f"交付的编译数据库出自 {tree}，停在 {theirs.commit}；"
                f"本次检出也停在同一个提交"
            )
        return "mismatch", (
            f"交付的编译数据库出自 {tree}，停在 {theirs.commit}；"
            f"而本次检出停在 {ours.commit}（{commit!r} 解析出来的就是它）"
            f"——这批编译参数不是给这份代码的"
        )
    unproven = ours if not ours.verified else theirs
    return "unverified", (
        f"交付的编译数据库指向 {tree}，但它与本次检出（{commit!r}）是不是"
        f"同一个提交证明不了：{unproven.detail}"
    )


def _entry_argv(entry: dict) -> tuple[str, ...] | None:
    """一条编译命令的参数表；取不出来给 ``None``。

    compdb 有两种写法，都要认：``arguments``（已经分好词的数组）与
    ``command``（一整串）。ninja 导出的两份 OHOS 交付各用了一种，只认一种
    会让另一种的整份 compdb 一条命令都重放不出来 —— 而那条路的表现是
    "这个仓又回落广度档了"，与"交付包没带编译参数"长得一样。

    ``command`` 里的 shell 语法（``&&``、``|``、``$()``）**不解释**：按空白
    切完原样当 argv。这与 CodeQL 自己处理 ``--command`` 的口径一致，差别只在
    它会连这些字符一起当参数。真遇上这种条目，重放时会以非 0 退出被记进
    ``fail`` 计数 —— 出声，而不是安静地少编一个 TU。
    """
    arguments = entry.get("arguments")
    if isinstance(arguments, list) and all(isinstance(a, str) for a in arguments):
        return tuple(arguments) or None
    command = entry.get("command")
    if isinstance(command, str) and command.strip():
        try:
            return tuple(shlex.split(command)) or None
        except ValueError:
            # 引号不配对。这种命令 CodeQL 也一样解析不了，别在这里猜。
            return None
    return None


def _absolute(path: str, directory: str | None) -> str | None:
    """把 compdb 里的路径按 ``directory`` 补成绝对路径；补不出来给 ``None``。

    ``file`` 可能是相对的（相对 ``directory``，ninja 的约定），也可能是绝对的。
    产品 compdb 两种都有，所以两种都得认。
    """
    if not path:
        return None
    candidate = Path(path)
    if not candidate.is_absolute():
        if not directory:
            return None
        candidate = Path(directory) / candidate
    return os.path.normpath(str(candidate))


def _source_index(argv: Sequence[str], source: str, directory: str | None) -> int:
    """``source`` 在 ``argv`` 里是第几个；找不到给 -1。

    比两次：原样相等，以及"各自按 ``directory`` 解析后相等"。只比原样会漏掉
    "``file`` 记的是绝对路径、而命令行里写的是相对路径"那种条目 —— 漏掉的
    后果是这个 TU 仍然编**影子树**里那一份，于是它落在 ``source_root`` 之外，
    CodeQL 给它记绝对路径，L2 解析不出函数名，且**不报错**。
    """
    for index, token in enumerate(argv):
        if token.startswith("-"):
            continue
        if token == source or _absolute(token, directory) == source:
            return index
    return -1


def _mirror_source(
    source: str, *, tree: Path, repo_path: str | None, repo: str
) -> str | None:
    """把 compdb 指的那个源文件映射到 ``tree`` 里对应的那一份；找不到给 ``None``。

    ## 为什么必须映射

    compdb 里的 ``file`` 指的是**交付方那棵树**里的文件：导入时
    ``intake._rewrite_entry`` 只把构建机的前缀换成了本机的，换出来的是一个
    影子树的根，而不是 ``BuildResult.source_root``（``repos/<repo>``，
    见 :func:`resolve_source_root`）。两者不是一棵树。

    这不能不管：CodeQL 只给 ``--source-root`` 之下的文件记相对路径，落在外面的
    记绝对路径，于是 SARIF 里的位置与 ``l2_dataflow.runner`` 按 ``source_root``
    解析出的函数名对不上 —— 而"解析不出函数名"在这里的表现是**安静地少几条
    命中**，不是报错。所以重放的源文件必须落在被分析的那棵树里。

    ## 判据（精度从高到低）

      ① 已经在 ``tree`` 下 —— 原样返回。显式 checkout / 快照走这条。
      ② manifest 或 ``l1.repo_paths`` 给的树路径（``third_party/mksh``）：
         取它右边那一段接到 ``tree`` 上。
      ③ 仓名（``third_party_mksh``）：同②。OHOS 里仓名与树路径**没有**函数
         关系（见 :func:`compdb_coverage`），所以这条只是兜底。
      ④ 从最深往浅逐个后缀试，取第一个在 ``tree`` 里真实存在的。

    ④ 不是多余的：真机交付里树路径既不在 manifest 里、也没配
    ``l1.repo_paths``，②③ 全落空，而影子树是检出的一份逐字节拷贝（实测
    mksh：``diff -rq`` 无差异、同一个 commit sha），后缀匹配这时是**唯一**
    能把两边对上的办法。

    它与 ``l4_poc.channel_a.differential._reroot_source`` 是同一条规则的两个
    落点（那边把兄弟 TU 从 fix^ 搬到 fix，这边把源文件从影子树搬进检出）。
    **两处要一起改** —— 判据本身没有第二份抽象，是因为两边"哪一侧是祖先"
    这件事不同，硬抽一个通用件反而要把 ④ 的兜底藏进一个不该管路径的地方。
    """
    path = Path(source)
    if not path.is_absolute():
        return None
    try:
        path.relative_to(tree)
    except ValueError:
        pass
    else:
        return str(path) if path.is_file() else None

    parts = path.parts
    for anchor in (repo_path, repo):
        tail = _after_anchor(parts, anchor)
        if tail is None:
            continue
        candidate = tree.joinpath(*tail)
        if candidate.is_file():
            return str(candidate)
    for depth in range(len(parts) - 1, 0, -1):
        candidate = tree.joinpath(*parts[-depth:])
        if candidate.is_file():
            return str(candidate)
    return None


def _after_anchor(parts: Sequence[str], anchor: str | None) -> tuple[str, ...] | None:
    """``parts`` 里 ``anchor``（可含 ``/``）之后的那一段；没有那个锚给 ``None``。

    按**连续子序列**匹配而不是 ``str.find``：树路径里可能带正则/通配字符
    （``third_party/libc++`` 之类），拼进正则或做前缀比较都会在真仓名上翻车。
    """
    if not anchor:
        return None
    wanted = tuple(p for p in anchor.strip("/").split("/") if p)
    if not wanted or len(wanted) >= len(parts):
        return None
    for start in range(len(parts) - len(wanted) + 1):
        if tuple(parts[start : start + len(wanted)]) == wanted:
            return tuple(parts[start + len(wanted) :])
    return None


def _replay_commands(
    compdb: Path,
    repo: str,
    repo_path: str | None,
    *,
    tree: Path,
) -> Iterator[ReplayCommand]:
    """把 compdb 里指向被测仓的命令**流式**产出成可重放的命令。

    流式不是优化而是必需：交付的整产品 compdb 可以有 GB 级（见
    :func:`iter_compdb_entries`），攒成 list 会在这台机器上被 OOM 杀掉。

    覆盖判据用 :func:`entry_hits_repo` —— 与覆盖闸门、与交付导入**同一个**。
    这里换成"路径前缀"之类的快判据，就会出现"闸门说这个仓被编过、而重放
    出来的命令里一条都不指向它"，且不报错。
    """
    for entry in iter_compdb_entries(compdb):
        if not isinstance(entry, dict) or not entry_hits_repo(entry, repo, repo_path):
            continue
        argv = _entry_argv(entry)
        if not argv:
            continue
        directory = str(entry.get("directory") or "") or None
        recorded = str(entry.get("file") or "")
        source = _absolute(recorded, directory)
        if source is None:
            continue
        index = _source_index(argv, recorded, directory)
        if index >= 0:
            mirrored = _mirror_source(
                source, tree=tree, repo_path=repo_path, repo=repo
            )
            if mirrored is not None:
                argv = (*argv[:index], mirrored, *argv[index + 1 :])
                source = mirrored
        yield ReplayCommand(argv=argv, cwd=directory, source=source)


def _adopt_imported_compdb(
    ctx: StepContext,
    repo: str,
    commit: str,
    *,
    checkout: Path,
    target: str,
    source_root: Path | None,
    companions: Sequence[str],
    runner: CommandRunner | None = None,
) -> BuildResult | None:
    """采纳交付包拆出的那一份 compdb，冒充精度档的产物。取不到就返回 None。

    三道闸门，与"自己刚编出来的那一份"**逐条相同**——这不是巧合，是要求：
    同一个位置上的同一个文件，不该因为"谁写下的"而受两套判据。

      ① 找得到（唯一一份，见 :func:`_imported_compdb`）；
      ② 它真的编到被测仓（:func:`compdb_coverage_in_file`，判据同覆盖闸门）；
      ③ 采纳了就留痕（:func:`_provenance_verdict` 的三态，各记各的降级）。

    ③ **不是拿标签字符串比出来的**。导入件的目录标签是**导入时**记下的一个词
    （``intake`` 默认 ``HEAD``），而本次校验的检出是个具体 sha —— 拿这两个比，
    结论恒为"对不上"，于是"对不上"这条降级天天为真、谁也不再读它。改成两边
    **各自解析出提交再比提交**之后，"对不上"才重新变成一个信息：它现在意味着
    "查过了，交付件确实出自另一棵树"，而不再是"我没法比"。这不是失败——交付的
    整产品 compdb 就是那次真实产品构建的原始产物，比本机跑一次组件级
    ``Build.sh`` 更接近真实——但它必须能被报告看见，且必须说清是哪一种不确定。

    **``binary=None``，如实说**：这次没有构建，就没有二进制。
    ``_binary_for`` 找的是 ``out/<product>/`` 与编译器桩的日志，两者都不存在，
    所以这里不去调它（调了也只会拿到 None，徒增"是不是找错地方了"的疑问）。
    影响面写清楚：L4 通道 B 与 L6"重建仓产物"复验拿不到载体，而 L4 通道 A
    与 L6 的 harness 重建路线（``RebuildArtifact``）不受影响——它们自己编。

    ## ``build_command``：把导入的编译数据库**重放**一遍

    采纳时手里就只有编译参数，"怎么把它们跑一遍"要现造 —— 而
    ``BuildResult.build_command`` 是 L2 走真编译建库（``--command=<脚本>``，
    而不是 ``--build-mode=none``）的**唯一**入口。没有它，这个仓在 L2 完整地
    失去跨过程分析（``interprocedural=False``），而它明明有一份真实的产品
    编译数据库。所以这里交给 :func:`ohos_audit.l1_build.replay.write_replay`
    去生成重放脚本：换宿主编译器、试编摘掉不认的开关、
    :func:`_mirror_source` 把源文件落进被分析的那棵树。

    造不出来（宿主没编译器、第一条命令试编不过）时**照旧给 None**，由
    ``replay`` 记一条降级说明是哪一条 —— 交一条跑不动的 ``build_command``
    比不交更坏：CodeQL 会建出一个空库，而空库与"这个仓真干净"在产物上一样。

    ``binary=None`` 则始终如实说：这次没有构建，就没有二进制。
    ``_binary_for`` 找的是 ``out/<product>/`` 与编译器桩的日志，两者都不存在，
    所以这里不去调它（调了也只会拿到 None，徒增"是不是找错地方了"的疑问）。
    影响面写清楚：L4 通道 B 与 L6"重建仓产物"复验拿不到载体，而 L4 通道 A
    与 L6 的 harness 重建路线（``RebuildArtifact``）不受影响——它们自己编。
    """
    found = _imported_compdb(ctx, repo, commit)
    if found is None:
        return None
    compdb, tag = found

    repo_path = _repo_tree_path(ctx, repo, checkout, target)
    if compdb_coverage_in_file(compdb, repo, repo_path=repo_path) == 0:
        # 有文件、但不编这个仓。交付的产品未必编了每一个语料仓（rk3568 就
        # 不编 liteos 那两个），所以这可能是**合法结论**；但 L1 采纳不了它，
        # 而且必须出声：否则"交付包里没有这个仓"会伪装成"没配产品名"。
        ctx.degradations.record(
            repo=repo,
            error=f"交付导入的编译数据库里 0 条命令指向被测仓 {repo}"
            f"（{compdb}；{_tree_path_expectation(repo_path)}）",
            fallback="compdb_no_coverage",
            impact="这份编译数据库不代表被测仓，据它得到的函数级信息与"
            "跨过程路径都不可信；该仓只能走广度档，其 finding 不具备 "
            "PoC 条件",
        )
        return None

    # 溯源判定。**在采纳之前算**：它的结论要进 flags，而 flags 是调用方
    # 唯一能读到"这批编译参数出自哪棵树"的地方（降级明细是全局的、按仓过滤
    # 之后才看得出归属）。mismatch 不在这里拒绝采纳，理由见
    # ``core.degradation.FALLBACK_COMPDB_PROVENANCE_MISMATCH`` 的注释：
    # 拒绝除不掉那份坏输入（L4 走 ``context._compdb_file``，不看这里）。
    verdict, why = _provenance_verdict(
        ctx,
        runner or SubprocessRunner(),
        compdb,
        repo,
        repo_path,
        checkout,
        commit,
        tag,
    )
    if verdict == "mismatch":
        ctx.degradations.record(
            repo=repo,
            error=why,
            fallback=FALLBACK_COMPDB_PROVENANCE_MISMATCH,
            impact=IMPACT_COMPDB_PROVENANCE_MISMATCH,
        )
    elif verdict == "unverified":
        ctx.degradations.record(
            repo=repo,
            error=f"精度档采纳的是交付包拆出的 compdb（{compdb}），"
            f"其目录标签为 {tag!r}；{why}",
            fallback=FALLBACK_COMPDB_PROVENANCE,
            impact=IMPACT_COMPDB_PROVENANCE,
        )

    # 分析根与重放目标**不是一回事**，别把它们合成一个变量：
    #   · ``analysis_root`` 是交给 L2 的 ``--source-root``（声明了依赖仓时是
    #     ``repos`` 父目录，见 ``resolve_source_root``）；
    #   · ``checkout`` 是这个仓的工作树，也就是**源文件该落到的地方**。
    # 声明了 companions 时前者是后者的父目录，合成一个会让源文件被映射到
    # ``repos/<repo>/<仓名>/…`` 这种不存在的路径上。
    analysis_root = resolve_source_root(ctx, repo, source_root, companions)
    replay = write_replay(
        ctx,
        repo,
        commit,
        _replay_commands(compdb, repo, repo_path, tree=checkout),
        runner=runner,
    )
    return BuildResult(
        status="ok",
        binary=None,
        compdb=str(compdb),
        degraded_to=None,
        poc_capable=True,
        source_root=str(analysis_root),
        build_command=str(replay.script) if replay is not None else None,
        flags=[
            "compdb=imported",
            f"compdb_commit={tag}",
            # 凭证：这份编译参数与本次检出**是不是同一棵树**。三个值都写出来
            # （不是只写坏消息），报告才好区分"对上了"与"这一项没查"。
            f"compdb_provenance={verdict}",
            *(("build_command=replay",) if replay is not None else ()),
            # 试编的覆盖率：交付 compdb 里前 8 条命令过了几条。**不是**可有可无
            # 的细节 —— 试编过 1 条与过 8 条，建出来的库差着一整个数量级的
            # TU，而两者的 ``build_command`` 长得一模一样。
            *(
                (f"replay_probe={replay.probed[0]}/{replay.probed[1]}",)
                if replay is not None
                else ()
            ),
            # 重放为了让交付那套参数在宿主 clang 上成立而动过什么（丢掉的开关
            # 记在降级明细里；这里记**补上的**，它是"参数不逐位一致"的另一半）。
            *(
                (f"replay_adapted={'+'.join(replay.adaptations.labels)}",)
                if replay is not None and replay.adaptations.labels
                else ()
            ),
        ],
    )


def _binary_for(checkout: Path, target: str, wrapper: BuildWrapper) -> str | None:
    """这次构建产出的可执行文件在哪。**不知道就返回 None，不猜。**

    两个来源，都要求路径**确实存在**：

      ① gn/ninja 的 ``out/<product>/`` —— 构建系统的约定产物目录。
      ② 编译器桩记下的链接命令里的 ``-o`` 目标 —— 构建自己说的，
         对任何构建系统都成立。

    第一性：``BuildResult.binary`` 是 L4 通道 B 差分与 L6 补丁复验
    **唯一**的运行目标。给它一条不存在的路径，L4 的执行会失败，
    而失败的表现是"没有观测到行为差异"—— 与"补丁真的修好了"一模一样。
    宁可返回 None（下游 ``channel_b.variants`` 会据此跳过该仓）。
    """
    out_dir = checkout / "out" / target
    if target and out_dir.is_dir():
        return str(out_dir)
    for candidate in read_shim_log(wrapper, checkout).binaries:
        if Path(candidate).is_file():
            return candidate
    return None


def _unusable_command_path(path: Path) -> str | None:
    """交给 CodeQL 的脚本路径能不能用。不能就返回原因，能就返回 None。

    只有一条：**不能含空白**。``database create --command`` 把字符串按
    空白切成 argv 后直接 exec，路径里的空白会把一个路径切成两个参数，
    而失败信息只会说"找不到 XXX" —— 与"脚本没生成出来"长得一样。
    """
    if any(ch.isspace() for ch in str(path)):
        return "路径含空白"
    return None


def _compdb_for(
    checkout: Path,
    target: str,
    wrapper: BuildWrapper,
    destination: Path,
) -> Path | None:
    """这次构建的编译数据库。

    两个来源，按可信度排序：

      ① ``out/<product>/compile_commands.json`` —— gn/ninja 全产品构建的
         副产物。它是构建系统**自己**导出的，参数最全（含生成的响应文件）。
      ② 编译器桩的记录 —— 任何构建系统都适用，但对"没走 PATH 的编译器"
         （绝对路径调用、或构建系统内置了 cc 路径）会漏。

    先①后②：有①时不必赌桩的覆盖率。两个都没有才判失败。
    """
    if target:
        try:
            return extract_compdb(checkout / "out" / target, destination)
        except BuildError:
            pass
    return collect_compdb(
        wrapper,
        checkout=checkout,
        destination=destination,
        min_entries=MIN_COMPDB_ENTRIES,
    )


def _looks_like_repo_tree_path(path: str, repo: str) -> bool:
    """**启发式**：源码树里的这个路径，是否可能落在该仓里。

    只在拿不到 manifest 时用。判法：把路径按 ``/`` 切开，看**有没有哪一段
    连续目录名**用 ``_`` 连起来等于仓名。

    为什么不是"下划线全换成斜杠"：``third_party_mksh`` 那样切会得到
    ``third/party/mksh``，而真实的树路径是 ``third_party/mksh``——那个
    顶层目录名本身就带下划线，切了就再也对不上。

    为什么是"任意连续段"而不是"前缀"：``third_party/mksh/edit.c`` 命中
    靠的是第 1–2 段（前缀也能中），但真实工作区里路径前面还有源码树
    的顶层分类（``foundation/communication/dsoftbus/...``），仓名对应的
    是**中间**那两段。只认前缀会把它们全漏掉。

    为什么不能"取末段"：末段会撞车——``arkui_ace_engine`` 的末段
    ``engine`` 会捞进 ``third_party/openssl/crypto/engine/eng_all.c``，
    实测 44 条假命中。

    **这个启发式只是兜底**：OHOS 的仓名与树路径没有函数关系
    （``ability_ability_runtime`` → ``foundation/aafwk/standard``），
    所以它必然漏掉一部分仓。有 manifest 时一律以 manifest 为准，
    见 :func:`manifest_repo_paths`。
    """
    parts = [
        seg for seg in path.replace("\\", "/").split("/") if seg not in ("", ".", "..")
    ]
    wanted = repo.casefold()
    n = len(parts)
    return any(
        "_".join(parts[i:j]).casefold() == wanted
        for i in range(n)
        for j in range(i + 1, n + 1)
    )


@dataclass(frozen=True)
class ManifestProject:
    """manifest 里一条 ``<project>``，**字段一个不丢**。

    第一性：仓名 → 树路径只是这份清单能回答的<b>一个</b>问题。选靶还需要
    "这个仓钉在哪个 revision"（"这轮结果对应哪个版本"要说得清）和
    "从哪个 remote 取它"（补齐缺失检出）。只留 ``name``/``path`` 的话，
    后两个问题只能去重新解析一遍 XML —— 于是解析逻辑出现第二份，
    而两份解析器的分歧不会有任何地方报错。
    """

    name: str
    path: str
    revision: str = ""
    remote: str = ""
    #: 由 ``<remote fetch=>`` 与 ``name`` 拼出的可克隆地址；remote 未知时为空。
    fetch_url: str = ""


def manifest_projects(
    manifest: Path | str, *, default_remote: str = ""
) -> dict[str, ManifestProject]:
    """从 repo manifest 读全量 ``<project>`` 条目（按仓名索引）。

    这是**唯一准确**的来源。manifest 是 android-repo 的清单格式::

        <manifest>
          <remote name="gitcode" fetch="https://gitcode.com/openharmony"/>
          <project name="communication_dsoftbus"
                   path="foundation/communication/dsoftbus"
                   revision="..." remote="gitcode"/>
        </manifest>

    ``default_remote`` 是**清单没写 ``remote=`` 时**退回的 remote 名。
    真实的 OHOS 交付清单里，绝大多数 ``<project>`` 并不带 ``remote=``
    （本机那份 456 条里只有 103 条带），而 ``<manifest>`` 根节点也没有
    ``default-remote``——所以"这些仓该从哪儿取"这个信息**不在清单里**，
    只能由调用方给出。留空 = 不猜，``fetch_url`` 保持空串。

    解析失败一律返回空 dict —— 这是"不知道"，调用方会退回启发式，
    而不是把"没读到"当成"没覆盖"。缺 ``name``/``path`` 的条目跳过
    （本机那份有 3 条如此：``build`` / ``docs`` / ``napi_generator``）。
    """
    try:
        root = ElementTree.parse(str(manifest)).getroot()
    except (OSError, ElementTree.ParseError):
        return {}
    #: remote 名 → fetch 前缀。``<project remote=>`` 指向它。
    remotes: dict[str, str] = {}
    for remote in root.iter("remote"):
        rname, fetch = remote.get("name"), remote.get("fetch")
        if rname and fetch:
            remotes[rname] = fetch
    projects: dict[str, ManifestProject] = {}
    for project in root.iter("project"):
        name, path = project.get("name"), project.get("path")
        if not (name and path):
            continue
        remote = project.get("remote") or default_remote
        prefix = remotes.get(remote, "")
        projects[name] = ManifestProject(
            name=name,
            path=path,
            revision=project.get("revision") or "",
            remote=remote,
            fetch_url=f"{prefix.rstrip('/')}/{name}" if prefix else "",
        )
    return projects


def manifest_repo_paths(manifest: Path | str) -> dict[str, str]:
    """``仓名 → 源码树路径``。:func:`manifest_projects` 的投影。

    保留这个名字是因为它是 L1 覆盖闸门与导入用惯了的入口。判据只有一处：
    本函数**委托**全量解析，不再自己走一遍 XML。
    """
    return {name: p.path for name, p in manifest_projects(manifest).items()}


#: ``{(manifest 绝对路径, mtime_ns): mapping}``。一个 run 里
#: ``build_precision`` 会被逐个仓调用，而 manifest 是同一份。
_MANIFEST_CACHE: dict[tuple[str, int], dict[str, str]] = {}


def _cached_manifest_repo_paths(manifest: Path) -> dict[str, str]:
    try:
        mtime = manifest.stat().st_mtime_ns
    except OSError:
        return {}
    key = (str(manifest), mtime)
    if key not in _MANIFEST_CACHE:
        _MANIFEST_CACHE.clear()  # 工作区变了就整个换掉，不做 LRU
        _MANIFEST_CACHE[key] = manifest_repo_paths(manifest)
    return _MANIFEST_CACHE[key]


def find_repo_manifest(checkout: Path, target: str) -> Path | None:
    """在工作区里找 repo manifest。

    候选按可信度排序，第一个存在的返回。命名都是各自的**事实标准**，
    不是我们发明的：

      · ``.repo/manifest.xml`` —— ``repo init`` 的产物，任何
        android-repo 工作区都有（OHOS 的工作区没有 ``.repo``，
        所以这条常落空）；
      · ``out/<product>/delivery_docs/repo_manifest.xml`` —— 交付方
        冻结的副本。工作区交付到别处时这是唯一还在的证据；
      · ``repo_manifest.xml`` / ``.repo/manifests/default.xml`` ——
        手工导出或自建布局。
    """
    for candidate in (
        checkout / ".repo" / "manifest.xml",
        checkout / "out" / target / "delivery_docs" / "repo_manifest.xml",
        checkout / "repo_manifest.xml",
        checkout / ".repo" / "manifests" / "default.xml",
    ):
        if candidate.is_file():
            return candidate
    return None


def _repo_tree_path(
    ctx: StepContext,
    repo: str,
    checkout: Path,
    target: str,
) -> str | None:
    """被测仓在源码树里的路径；无从得知时返回 None。

    优先级：``l1.repo_paths`` 显式覆盖 > manifest（显式配置的或自动发现的）
    > None（调用方退回启发式）。

    自动发现要**找两处**：单个仓的 ``checkout``，再退到工作区根
    （``<data_root>/repo_manifest.xml``）。交付包给的 manifest 是**工作区
    级**的，它就落在 ``repos/`` 的上一层，而 :func:`find_repo_manifest`
    只看得到传进去的那一个目录——少了这一步，"compdb 与 manifest 一起
    导进 data_root" 就仍然要人手写一行 ``l1.repo_manifest``，而漏写**不
    报错**：启发式少认一个仓（如真树路径是 ``applications/standard/settings``
    的 ``applications_settings``），只在 degradations 里留一条痕迹。

    **"manifest 里没有这个仓"返回 None，而不是当成"没覆盖"**：manifest
    可能是被裁剪过的、或这个仓根本不在该工作区。这两种情况的处置不同——
    前者该放行，后者会由启发式判 0 而拦下，所以让启发式去决定比在这里
    一口咬死更不容易误杀。
    """
    explicit = ctx.cfg.l1.repo_paths.get(repo)
    if explicit:
        return explicit
    configured = ctx.cfg.l1.repo_manifest
    if configured:
        manifest = Path(configured)
    else:
        manifest = find_repo_manifest(checkout, target) or find_repo_manifest(
            Path(ctx.workspace.root), target
        )
    if manifest is None:
        return None
    return _cached_manifest_repo_paths(manifest).get(repo)


def compdb_coverage(
    entries: Sequence[object],
    repo: str,
    *,
    repo_path: str | None = None,
) -> int:
    """这份编译数据库里，有多少条编译命令指向被测仓。

    ## 为什么必须查这件事

    "构建成功 + compdb 非空"不等于"被测仓被编译过"。``ohos-sdk`` 那次
    交付就是反例：3282/3282 退出码 0、compdb 2530 条、路径布局与 L2
    对得上，而 2530 条里命中语料仓 **0 条**——编的全是 SDK 宿主工具的
    依赖（third_party / ark / utils / developtools）。报告却会说
    "已在精度档验证"。

    ## 判据：有 manifest 就精确匹配，没有才启发式

    ``repo_path`` 是 manifest（或 ``l1.repo_paths``）给出的**权威**树
    路径。给了它就只认 ``/{repo_path}/``，不做任何猜测——这是唯一能
    正确处理 ``ability_ability_runtime`` → ``foundation/aafwk/standard``
    这类任意映射的办法。**注意它和启发式是两种口径**：实测某真实设备
    工作区里，真值覆盖 9/29 个语料仓，"任意连续段"启发式只放行 6/29。

    ``repo_path`` 为 None 时退回 :func:`_looks_like_repo_tree_path`。

    ## 两个信号，对应两种真实构建方式

      ① <b>产品构建</b>（gn/ninja 导出的 compdb）：``file`` 是源码树
         相对路径，按上面的路径判。
      ② <b>逐仓自建 / 快照构建</b>（编译器桩记录的 compdb）：
         ``directory`` 是构建发生的那份检出、``file`` 是它下面的绝对
         路径（见 :func:`buildwrap.read_shim_log` 与 ``_source_of``），
         所以解析后天然含 ``/<repo>/``。真实快照按
         ``<snapshots>/<repo>/<cve>/<sha>`` 物化
         （``l5_ground.snapshot._destination``），同样含仓名。

    两个信号取<b>或</b>。只留①会误杀 ``l1.build_scripts`` 与通道 B 的
    fix^/fix 快照——它们的路径里没有 OHOS 树的那一段。

    **不能**改成"条目落在 ``source_root`` 下"：交付方把 ``source_root``
    设成了工作区根，于是那份毫不相干的 SDK compdb 2530/2530 条全部
    "落在它下面"，一条都拦不住。必须按仓名匹配。
    """
    # 判据只有一处实现（``entry_hits_repo``），这里只是数数。交付导入
    # （``l1_build.intake``）要按同一条判据把整产品 compdb 拆到各仓名下，
    # 两处各写一份的话，"闸门放行的"与"导入进去的"迟早不是同一批条目。
    return sum(1 for entry in entries if entry_hits_repo(entry, repo, repo_path))


def entry_hits_repo(entry: object, repo: str, repo_path: str | None) -> bool:
    """单条编译命令是否指向 ``repo`` —— :func:`compdb_coverage` 的判据本体。

    抽出来是为了让**判据只有一处实现**：覆盖闸门数它，交付导入
    （``l1_build.intake.split_product_compdb``）也用它决定一条命令该
    落到哪个仓。两份实现的下场是"闸门说这个仓被编过、而导入进去的
    条目里没有它的那条"，且两边都不报错。

    两个信号取<b>或</b>，与 :func:`compdb_coverage` 的 docstring 同义：

      ① 源码树路径（``file``）落在本仓的树路径下 —— 产品构建；
      ② ``normpath(directory / file)`` 里含 ``/<repo>/`` —— 逐仓自建或快照。

    ① 的判据来源有优先级：给了 ``repo_path``（manifest / ``l1.repo_paths``）
    就只认它，不给才退回 :func:`_looks_like_repo_tree_path` 的启发式。
    """
    if not isinstance(entry, dict):
        return False
    path = str(entry.get("file", "") or "")
    if not path:
        return False
    # ① 产品构建：源码树相对路径属于本仓
    if repo_path:
        if f"/{repo_path.strip('/')}/" in f"/{path.replace('\\', '/')}/":
            return True
    elif _looks_like_repo_tree_path(path, repo):
        return True
    # ② 逐仓 / 快照构建：相对 directory 解析后含 /<repo>/
    directory = str(entry.get("directory", "") or "")
    if directory:
        resolved = os.path.normpath(Path(directory) / path)
        if f"/{repo}/" in f"/{resolved}/":
            return True
    return False


def _read_entries(compdb: Path | str) -> list[object]:
    """读 compdb 的条目。读不出来就返回空表。

    走到这里时 :func:`extract_compdb` 已经验过"文件合法且非空"，所以读失败
    只可能是竞态。返回空表让覆盖闸门按"未覆盖"处理——方向是保守的。

    **只在刚建出来的文件上用**（覆盖闸门那处）：那是 ninja 为**一个仓**导出的
    compdb，几 MB，全读进来是合算的。要读交付过来的产品 compdb（GB 级）用
    :func:`iter_compdb_entries`，别在这里 ``json.loads``。
    """
    try:
        loaded = json.loads(Path(compdb).read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return []
    return loaded if isinstance(loaded, list) else []


def iter_compdb_entries(path: Path, *, hasher: Any | None = None) -> Iterator[object]:
    """流式产出顶层 JSON 数组里的每个元素。

    **为什么不是 ``json.loads``**：交付过来的产品 compdb 是 GB 级
    （rk3568 那份 2.8 GB / 164,391 条），全读进来光 Python 对象就要十几 GB，
    在这台机器上会被 OOM 杀掉。而读它的目的通常只是**找其中一条**
    （``context._compdb_lookup`` 找 sink 文件那条编译命令）。流式的峰值内存是
    "一个块 + 当前这一条"，与实际条目数无关。

    **为什么不用手写分片器**：那要在字符串转义、嵌套深度、边界补齐上把每一件
    事做对，而那正是最容易静默出错的地方——一个漏掉的转义会把后面的对象切错，
    而结果只是"少了几条"，不报错。这里用标准库的 ``raw_decode`` 增量解析。

    给了 ``hasher`` 就在**同一次读取**里 update 原始字节——2.8 GB 的文件不该为了
    算个 sha256 再读一遍。字节先哈希、再解码：UTF-8 的多字节字符会跨块边界，
    所以解码走 ``codecs`` 的增量解码器，不能用 ``bytes.decode`` 逐块解。

    **摘要覆盖"读过的字节"**：消费到结尾（``for`` 跑完 / ``list``）得到的就是
    整份文件的摘要；中途 ``break`` 或丢弃生成器，剩下那些块根本没读，摘要
    也就只剩前半段——它看起来完全正常，所以别在半途上拿它当凭证。

    **解析出错时是"截断"，不是"报错"**：半条 entry 只会让这一轮少几条，
    不抛异常。想确认读全了就用摘要对，或者看条目数。

    文件顶层不是数组时**抛错**，不返回空。空手而归是最坏的结果：它看起来与
    "这个产品确实没编任何仓"一模一样，而后者是个合法结论（rk3568 就不编
    liteos 那两个）。所以宁可炸。:func:`extract_compdb` 对同一件事的判据也是这条。
    """
    decoder = json.JSONDecoder()
    text = codecs.getincrementaldecoder("utf-8")("replace")
    with path.open("rb") as fh:
        buf = ""
        started = False
        while True:
            chunk = fh.read(_CHUNK)
            if not chunk:
                break
            if hasher is not None:
                hasher.update(chunk)
            buf += text.decode(chunk)
            if not started:
                index = buf.find("[")
                if index < 0:
                    # 整个 chunk 都是 '[' 之前的空白，丢掉继续读。
                    buf = ""
                    continue
                buf = buf[index + 1 :]
                started = True
            while True:
                buf = buf.lstrip()
                if buf.startswith(","):
                    buf = buf[1:].lstrip()
                if not buf:
                    break
                if buf.startswith("]"):
                    return
                try:
                    obj, end = decoder.raw_decode(buf)
                except ValueError:
                    # 这一条还没读全，等下一块。
                    break
                buf = buf[end:]
                yield obj
    if not started:
        raise ValueError(
            f"{path} 顶层不是 JSON 数组——整份文件里一个 '[' 都没有。"
            f"产品 compdb 是 ``[{{...}}, …]``；拿到 JSONL 或单个对象时，"
            f"拆出来的仓数会是 0，而那看起来与'这个产品没编任何仓'一样。"
        )


def extract_compdb(out_dir: Path, destination: Path) -> Path:
    """从 ninja 的产物目录提取编译数据库。

    <b>校验条数 > 0。</b>一个空的 compdb 比没有 compdb 更危险——
    下游看到"文件存在"会以为构建成功了，然后在零个翻译单元上跑分析，
    得到"零发现"并把它当成"没有问题"。这正是本项目最不能接受的那种
    静默失效，所以这里宁可抛 ``BuildError``（调用方会把它转成降级）。

    抛异常而不是返回 None：这是本模块唯一的"失败即异常"，
    因为它是一个<b>低层纯函数</b>，没有 ctx 可记降级；
    让调用方在知道上下文的地方决定怎么披露，是正确的分工。
    """
    source = _find_compdb(out_dir)
    if source is None:
        raise BuildError(
            f"{out_dir} 下找不到 {COMPDB_NAME}；"
            f"构建可能没跑到 compdb 目标（ninja -t compdb cxx cc）"
        )
    try:
        entries = json.loads(source.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError) as e:
        raise BuildError(f"{source} 不是合法的 {COMPDB_NAME}：{e}") from e
    if not isinstance(entries, list):
        raise BuildError(f"{source} 的顶层不是数组，形状不对")
    if len(entries) < MIN_COMPDB_ENTRIES:
        raise BuildError(
            f"{source} 里 0 条编译命令——构建没有真正编译过任何源文件。"
            f"空 compdb 会让下游在零个翻译单元上分析并报出'零发现'"
        )

    destination.parent.mkdir(parents=True, exist_ok=True)
    # 重写而不是复制：源文件是 ninja 生成的，带的可能是绝对路径与
    # 机器的临时目录；原样搬运会让产物不可复现。
    destination.write_text(
        json.dumps(entries, ensure_ascii=False, sort_keys=True, indent=1),
        encoding="utf-8",
    )
    return destination


def _find_compdb(out_dir: Path) -> Path | None:
    """在构建产物目录里找 compdb。先看常见位置，再退到有界搜索。"""
    for candidate in (
        out_dir / COMPDB_NAME,
        out_dir / "build" / COMPDB_NAME,
    ):
        if candidate.is_file():
            return candidate
    if not out_dir.is_dir():
        return None
    # 有界：只下探两层。ninja out 目录可以是几万个文件，
    # 无界 rglob 在这里会变成一次分钟级的目录扫描。
    for depth in ("*", "*/*"):
        for hit in sorted(out_dir.glob(f"{depth}/{COMPDB_NAME}")):
            if hit.is_file():
                return hit
    return None


def _failed(
    ctx: StepContext,
    *,
    repo: str,
    commit: str,
    tier: str,
    error: str,
    fallback: str,
    impact: str,
    log: str = "",
) -> BuildResult:
    """记一条降级并返回失败结果。各失败路径共用，保证话术一致。

    记录<b>本身</b>仍然只到仓为止（``Degradation.repo``），``commit`` 不进错误
    话术——"哪个仓建不出来"是这条降级在报告里的粒度。

    但 ``commit`` 要进 ``subject``（见 :func:`l1_build.degradation.build_subject`），
    因为同一件事还可能有下一次尝试：这一档失败了、链条走到下一档、
    链外再来一次模型建议的精度档构建。它们在<b>输出</b>里必须只留最后一条状态，
    否则报告会同时印出"该仓只能走广度档"和"该仓在精度档"。而历史快照构建
    （同一个仓的 225 个 fix^）必须各算各的，靠的就是 commit 这一维。
    """
    ctx.degradations.record(
        repo=repo,
        error=error,
        fallback=fallback,
        impact=impact,
        subject=build_subject(repo, commit),
    )
    log_ref = (
        ctx.store.put_bytes(log.encode("utf-8", errors="replace"), "build_log")
        if log.strip()
        else None
    )
    return BuildResult(
        status="failed",
        log_ref=log_ref,
        degraded_to=None,
        poc_capable=False,  # 没构建出来，当然不具备 PoC 条件
        flags=[f"tier={tier}"],
    )
