"""构建包装脚本 —— 让"注入的构建命令"同时满足两个消费者。

第一性：CodeQL 的 ``database create --command`` **不经过 shell**。实测把
``"cd /x && ./build.sh"`` 交给它，它按空白切成
``[cd, /x, &&, ./build.sh]`` 直接 exec，报 ``Runner failed to start 'cd'``，
退出码 2。所以任何带 ``&&`` / 管道 / 环境赋值的构建命令都活不过这一步 ——
而 L1 此前产出的 ``build_command`` 恰好就是那个形状（见
``compdb.build_precision`` 的历史注释）。

出路只有一条：把命令写进一个**无参数的可执行脚本**，把脚本的绝对路径
交给 CodeQL。这个模块生成那个脚本，顺带解决第二件事。

## 第二件事：compdb

精度档此前要求 ``out/<product>/compile_commands.json`` —— 那是 gn/ninja
全产品构建的副产物。组件自建（``sh Build.sh``）永远不会产出它，于是
即便构建真的成功也只能降档。实测：mksh 用自带 ``Build.sh`` 构建出
336KB 的二进制，仓内既无 ``out/`` 也无 compdb。

所以 ``observe.sh`` 还会在 PATH 最前面插一组**编译器桩**：每个桩记下
自己的 argv 与退出码，然后 exec 真正的编译器；构建结束后把这些记录
转成 compdb。这就是 ``bear`` 的做法，对所有构建系统一视同仁，不要求
被测仓库用 gn/ninja。

## 为什么桩不能进 CodeQL 那一份脚本

CodeQL 追踪构建靠的是把编译器 mimic 插到 PATH 前面。我们的桩若也插在
PATH 前面，就会盖掉它的 mimic，让抽取器什么都看不到 —— 而
``database create`` 照样**退出 0**，产出一个"合法"的空库。所以两份脚本
分开，由同一段构建命令文本生成，不存在"建的不是同一份东西"：

  ``observe.sh`` —— L1 自己跑。带桩，产出二进制与 compdb。
  ``build.sh``   —— 交给 CodeQL。不带桩，只 ``cd`` + 执行构建命令。
"""

from __future__ import annotations

import json
import os
import shlex
import shutil
from dataclasses import dataclass
from pathlib import Path

from ohos_audit.core import StepContext

# 本模块**不**从 ``compdb`` 取任何东西：``compdb`` 要调本模块，反向依赖
# 会成环。compdb 的文件名与最小条数由调用方传进来，那边才是它们的定义处。

#: 包装脚本的根目录名。放在 workspace 根下，**不在被测仓内** ——
#: 写进仓里会让 ``verify_checkout`` 判定工作树脏（``checkout_dirty``），
#: 而那会让本次产物失去提交锚点，比拿不到 compdb 严重得多。
BUILDWRAP_DIRNAME = "buildwrap"

#: 要插桩的编译器名字。只覆盖 C/C++ 的常见入口；漏掉的那个不会报错，
#: 只是它的 TU 不会进 compdb（表现为 compdb 条数偏少，而不是构建失败）。
SHIM_NAMES: tuple[str, ...] = ("cc", "gcc", "g++", "c++", "clang", "clang++")

#: 桩的日志目录名（在包装目录下）。
SHIM_LOG_DIRNAME = "shimlog"

#: 认作"编译了一个 TU"的源文件后缀。``-c`` 之外还要看它，是因为
#: 链接命令也带源文件路径；只按 ``-c`` 过滤会漏掉隐含编译的驱动。
_SOURCE_SUFFIXES: tuple[str, ...] = (".c", ".cc", ".cpp", ".cxx", ".c++", ".m", ".mm")

#: 桩脚本的正文。**不用 ``exec``**：要拿到真实退出码才能判断这个 TU
#: 到底编成了没有 —— "调用了编译器"与"编译成功"是两件事，而
#: 只有后者能让 compdb 条数有意义（这正是 ``MIN_COMPDB_ENTRIES`` 想守的东西）。
_SHIM_TEMPLATE = """#!/bin/sh
# 编译器桩：记一笔再跑真身。记日志的任何失败都不许影响构建本身。
d=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd) || d=""
new=""
oldifs=$IFS
IFS=:
for p in $PATH; do
  [ "$p" = "$d" ] && continue
  new=${new:+$new:}$p
done
IFS=$oldifs
name=$(basename -- "$0")
real=$(PATH="$new" command -v -- "$name" 2>/dev/null) || real=""
[ -n "$real" ] || real="/usr/bin/$name"
logf=""
if [ -n "$ABS3_SHIM_LOG" ] && [ -d "$ABS3_SHIM_LOG" ]; then
  logf=$(mktemp "$ABS3_SHIM_LOG/XXXXXX" 2>/dev/null) || logf=""
fi
if [ -n "$logf" ]; then
  { printf '%s\\0' "$name" "real=$real" "$@"; } >"$logf" 2>/dev/null || logf=""
fi
"$real" "$@"
rc=$?
if [ -n "$logf" ]; then printf 'rc=%s' "$rc" >>"$logf" 2>/dev/null || :; fi
exit $rc
"""


@dataclass(frozen=True)
class BuildWrapper:
    """一个仓的包装脚本组。三个路径在 :func:`write_wrapper` 里一次定好。"""

    root: Path
    #: 交给 CodeQL ``--command`` 的脚本。<b>无参数、绝对路径、不含空白</b>，
    #: 这三条都是 CodeQL 那侧的要求。
    build: Path
    #: L1 自己跑的脚本：带编译器桩，产出二进制与 compdb 记录。
    observe: Path
    #: 桩的日志目录。每次写包装时清空，避免上一轮的记录混进来。
    log_dir: Path


def wrapper_dir(ctx: StepContext, repo: str, commit: str) -> Path:
    """包装目录：``<workspace.root>/buildwrap/<repo>__<commit>/``。

    与 ``codeql_db_path`` 同样的理由用 workspace 根而不是 artifacts：
    ``BuildResult.build_command`` 会被 ``build_result`` 缓存带进后续运行，
    产物路径必须是**跨运行稳定**的，否则缓存命中时交给 L2 的是一个
    上一次运行留下的、可能已被清理的路径。
    """
    return ctx.workspace.root / BUILDWRAP_DIRNAME / f"{repo}__{commit}"


def write_wrapper(
    ctx: StepContext,
    repo: str,
    commit: str,
    *,
    checkout: Path,
    command: str,
    shim: bool = True,
) -> BuildWrapper:
    """生成包装脚本组。``command`` 是**在 checkout 里**要跑的构建命令。

    ``command`` 是唯一允许带 shell 语法的地方 —— 它写进脚本文件、由
    ``sh`` 执行，绕开了 CodeQL 的无 shell 限制。这也是外部注入构建方式的
    落点：``BuildRequest.build_script`` 的内容原样进到这里。
    """
    root = wrapper_dir(ctx, repo, commit)
    # 只删自己算出来的、且带 BUILDWRAP_DIRNAME 的那一层。**不删 root 本身**：
    # 空 repo / 空 commit 会让路径退化到 workspace 根（2026-10-08 删空过工作树）。
    if root.is_dir() and root.parent.name == BUILDWRAP_DIRNAME:
        shutil.rmtree(root)
    (root / "bin").mkdir(parents=True, exist_ok=True)
    log_dir = root / SHIM_LOG_DIRNAME
    log_dir.mkdir(parents=True, exist_ok=True)

    if shim:
        for name in SHIM_NAMES:
            path = root / "bin" / name
            path.write_text(_SHIM_TEMPLATE, encoding="utf-8")
            path.chmod(0o755)

    cd = shlex.quote(str(checkout))
    build = root / "build.sh"
    build.write_text(
        f"#!/bin/sh\ncd {cd} || exit 1\n{command}\n",
        encoding="utf-8",
    )
    build.chmod(0o755)

    observe = root / "observe.sh"
    observe.write_text(
        "#!/bin/sh\n"
        f"cd {cd} || exit 1\n"
        f"ABS3_SHIM_LOG={shlex.quote(str(log_dir))}\n"
        "export ABS3_SHIM_LOG\n"
        f"PATH={shlex.quote(str(root / 'bin'))}:\"$PATH\"\n"
        "export PATH\n"
        f"{command}\n",
        encoding="utf-8",
    )
    observe.chmod(0o755)

    return BuildWrapper(root=root, build=build, observe=observe, log_dir=log_dir)


@dataclass(frozen=True)
class ShimLog:
    """桩记录解析出来的两样东西。

    一次构建同时告诉我们两件事，分两个字段而不是一个：**编译参数**
    （给 clang-tidy 与 PoC 编译）与**链接产物**（给 L4 差分/L6 复验）。
    前者来自带 ``-c`` 的调用，后者来自不带 ``-c`` 的那一条 —— 混在一个
    列表里，调用方就得自己按 ``-c`` 再筛一遍，而漏筛的表现是 compdb
    里混进一条链接命令（clang-tidy 会拿它去"编译"一个 .o）。
    """

    #: compdb 条目，已按 (file, arguments) 去重。
    entries: list[dict[str, object]]
    #: 成功链接出来的可执行文件绝对路径。拿不到就是空表 —— **不猜**。
    binaries: list[str]


def read_shim_log(wrapper: BuildWrapper, checkout: Path) -> ShimLog:
    """读桩日志。只认**退出码为 0** 的调用，见 :func:`collect_compdb`。"""
    if not wrapper.log_dir.is_dir():
        return ShimLog(entries=[], binaries=[])
    seen: set[tuple[str, tuple[str, ...]]] = set()
    entries: list[dict[str, object]] = []
    binaries: list[str] = []
    for path in sorted(wrapper.log_dir.iterdir()):
        if not path.is_file():
            continue
        try:
            fields = [f for f in path.read_bytes().split(b"\0") if f]
        except OSError:
            continue
        rc = _pop_rc(fields)
        if rc != "0" or len(fields) < 3:
            continue
        name = fields[0].decode("utf-8", "replace")
        real = fields[1].decode("utf-8", "replace")
        argv = [f.decode("utf-8", "replace") for f in fields[2:]]
        if "-c" in argv:
            source = _source_of(argv, checkout)
            if source is None:
                continue
            compiler = real.removeprefix("real=") or name
            arguments = [compiler, *argv]
            key = (source, tuple(arguments))
            if key in seen:
                continue
            seen.add(key)
            entries.append(
                {
                    "directory": str(checkout),
                    "arguments": arguments,
                    "file": source,
                }
            )
            continue
        if (output := _link_output(argv, checkout)) is not None:
            binaries.append(output)
    return ShimLog(entries=entries, binaries=binaries)


def collect_compdb(
    wrapper: BuildWrapper,
    *,
    checkout: Path,
    destination: Path,
    min_entries: int,
) -> Path | None:
    """把桩日志转成 compdb。没有可用的记录时返回 ``None``。

    ``None`` 而不是抛异常：调用方（``build_precision``）要在"有 ninja 的
    compdb"与"有桩记录"之间做选择，把"没有"表达成异常会逼它写 try/except，
    而异常路径上的分支最容易漏测。

    只收**退出码为 0 且带 ``-c``** 的调用 —— 编不过的 TU 没有可用的
    编译参数，把它写进 compdb 等于让下游拿一条不存在的编译命令去跑
    clang-tidy，表现为"这个文件查不出问题"，与"这个文件没问题"无法区分。
    """
    entries = read_shim_log(wrapper, checkout).entries
    if len(entries) < min_entries:
        return None
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(
        json.dumps(entries, ensure_ascii=False, sort_keys=True, indent=1),
        encoding="utf-8",
    )
    return destination


def _link_output(argv: list[str], checkout: Path) -> str | None:
    """从不带 ``-c`` 的调用里取 ``-o`` 的目标，即链接产物。

    这条是 L4 差分与 L6 复验**唯一**能拿到的、有证据的二进制路径：
    "构建跑完了"不等于"产出了可执行文件"，而一个猜出来的路径会让
    L4 的差分在"文件不存在"上失败 —— 那与"行为没有差异"长得一样。
    """
    for index, token in enumerate(argv):
        if token == "-o" and index + 1 < len(argv):
            target = Path(argv[index + 1])
            if not target.is_absolute():
                target = Path(os.path.normpath(str(checkout / target)))
            return str(target)
        if token.startswith("-o") and len(token) > 2:
            target = Path(token[2:])
            if not target.is_absolute():
                target = Path(os.path.normpath(str(checkout / target)))
            return str(target)
    return None


def _pop_rc(fields: list[bytes]) -> str | None:
    """取出并移除末尾的 ``rc=N`` 字段。形状不对时返回 ``None``。"""
    if not fields:
        return None
    last = fields[-1]
    if not last.startswith(b"rc="):
        return None
    fields.pop()
    return last[3:].decode("ascii", "replace")


def _source_of(argv: list[str], checkout: Path) -> str | None:
    """从 argv 里找被编译的源文件，返回绝对路径（相对路径按 checkout 解）。"""
    for token in argv:
        if token.startswith("-"):
            continue
        if token.lower().endswith(_SOURCE_SUFFIXES):
            path = Path(token)
            if not path.is_absolute():
                path = Path(os.path.normpath(str(checkout / path)))
            return str(path)
    return None
