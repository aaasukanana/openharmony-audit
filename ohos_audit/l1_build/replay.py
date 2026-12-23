"""把导入的编译数据库**重放**成一条 CodeQL 跑得动的构建命令。

## 这一步补的是哪个洞

精度档采纳交付导入的 compdb 时，手里只有编译参数，没有"怎么把它们跑一遍"。
``BuildResult.build_command`` 因此是 ``None``，于是 L2
（``l2_dataflow.database``）判"精度档需要 build_command"、记一条 ``缺工具链``、
回落到 ``--build-mode=none`` —— ``interprocedural=False``。这个仓于是在 L2
完整地失去跨过程分析，而它<b>明明有一份真实的产品编译数据库</b>。

CodeQL 建库只有两条路：``--build-mode=none``（不调用编译器，只扫源码）与
``--command=<脚本>``（真跑一遍构建，在编译过程中抽取）。缺的那一环就是
"把 compdb 里的每条命令重放一遍"。

## 为什么不能原样重放

四条都是实测踩出来的，缺一条这条路都跑不通：

  ① **命令前面压着启动器，编译器不是 ``argv[0]``。** 交付的那一份长这样::

       /disk2/…/ccache  ../../prebuilts/clang/ohos/…/clang -MMD -MF … -c edit.c -o edit.o

     把宿主 clang 放在 ``argv[0]`` 上，``argv[1]`` 那个相对路径的交叉编译器
     就原样留在参数里 —— clang 把它当输入文件，报 "no such file or
     directory"，每一条都失败。见 :func:`_compiler_index`。

  ② **编译器要换成宿主的，而且只能用裸名字。** 记录里那个本机没有。宿主
     clang 配上交付包里的 sysroot 能编同一份代码（实测 mksh 16/16 个 TU 全过）。
     但脚本里必须写 ``clang`` 而**不是** ``/usr/bin/clang``：CodeQL 的
     ``--command`` 拦截编译器靠的是往 PATH 前面塞桩，绝对路径会整个绕过它
     —— 建出来的库 TRAP 全空，而 ``database create`` 照样退出 0。这是一条
     "失败即静默"的路，所以名字的取法写死在 :func:`_host_compilers`。

  ③ **宿主编译器不认构建机那一代的开关**，而且 OHOS 的命令普遍带
     ``-Wall -Werror`` —— 一个警告就让整条命令失败。前者用"拿前几条命令
     逐条试编、从报错里逐个摘掉它不认的开关"定一份丢弃表
     （:func:`probe_dropped_flags`）；后者一律补一个 ``-Wno-error``
     （:data:`_REPLAY_TAIL`）。两者都写进降级记录：重放出来的编译参数与交付的
     那一份**不逐位一致**，报告得知道。

     试编**不是只试第一条**，也不是"第一条不过就整仓放弃"：交付 compdb 的
     第一条未必代表这个仓，而"这个仓的参数在宿主编译器上成立不成立"本来就不是
     第一条命令的性质（见 :data:`PROBE_COMMANDS`）。实测 2026-10-12：只试第一条
     时 27 个仓只成 17 个，改成"前 8 条里任意一条过即采纳"后成 22 个，多出来的
     5 个全是**被第一条的运气误杀**的。

     试编最后**仍然**失败时，编译器那句话也要进降级记录（见
     :func:`_diagnostic`）。只写"试编失败"的报告等于没写：2026-10-12 拿 27 个仓
     实测，齐刷刷全是这一条，读的人分不清是缺依赖、开关不认、还是路径不可达 ——
     得另写脚本手工复现才知道是 vmhgfs 的 ``File name too long``。

     还有一类开关要摘，但**不是**因为宿主不认：``-MMD -MF <路径>`` 这类依赖
     文件开关，留着试编就会去写 ``obj/…/x.o.d`` —— 那个目录是构建系统建的，
     影子树上未必有，于是报 ``error opening 'obj/…/x.o.d'``，与"这个 TU 编不过"
     长得一模一样。摘 ``-o`` 而留着 ``-MF`` 等于只摘了一半：2026-10-12 实测，
     前几个仓**全部**因此误判成"重放这条路不成立"（见 :func:`probe_argv`）。

  ④ **源文件要落在被分析的那棵树里。** 这一条不在这里做：调用方
     （:mod:`ohos_audit.l1_build.compdb`）负责把每条命令的源文件映射到检出
     里对应的那一份，这里只负责"照跑"。理由见 ``ReplayCommand`` 的说明。

  ⑤ **换掉编译器之后，有两件事要替它补上**（2026-10-12 实测，28 份交付
     compdb 里 27 份卡在这两件上，见 :class:`Adaptations`）：

       · 记录的命令带 ``-no-canonical-prefixes``，而宿主 ``clang++`` 在 PATH
         上通常是软链 —— 驱动于是把自己的 resource dir 算到
         ``/usr/lib/clang/<版本>``（那儿只有 ``include``/``lib`` 两个软链，
         没有 ``share/``），``-fsanitize=cfi`` 要的 ``cfi_ignorelist.txt``
         找不到，每条 C++ 命令都死在 ``missing sanitizer ignorelist``；
       · ``-target arm-linux-ohos`` 下宿主 clang 没有 C++ 标准库可找
         （``'string' file not found``），而交付自带的 libc++ 就在**记录里那个
         编译器旁边**，版本与语义都对得上。

     两条都只是"把记录里那份编译参数重新指向交付自带的东西"，不改变被编译
     的代码，但**必须写进报告**：重放出来的参数与交付的那一份不逐位一致。

## 失败就说失败

试编不过、一条命令都挑不出来、宿主没有编译器 —— 一律返回 ``None``，
**不写脚本**，并在这里记一条降级说明是哪一条。宁可让 L2 老实回落广度档，
也不要交出一条跑不动的 ``build_command``：那会建出一个空库，而空库与
"这个仓真干净"在产物上完全一样。
"""

from __future__ import annotations

import collections.abc as cabc
import os
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from ohos_audit.core import CommandResult, CommandRunner, SubprocessRunner

from .buildwrap import wrapper_dir

if TYPE_CHECKING:  # pragma: no cover - 只为类型，运行时不需要
    from ohos_audit.core import StepContext

#: 重放脚本的落盘名（在包装目录里，与 ``build.sh`` / ``observe.sh`` 同级）。
REPLAY_NAME = "replay.sh"

#: 降级话术用的标记。本模块与 ``compdb`` 的其它采纳路径一样用裸字符串
#: （``compdb_no_coverage`` / ``companion_missing`` 都是这么写的），
#: 不进 ``core.degradation`` 的常量表：那一张表是**跨层**共用的词表。
FALLBACK_REPLAY_UNAVAILABLE = "compdb_replay_unavailable"
FALLBACK_REPLAY_FAILED = "compdb_replay_failed"

#: 宿主编译器的候选，按顺序取第一个在 PATH 上的。分 C / C++ 两组是因为
#: 用 C 驱动去解 ``.cpp`` 会把标准库头解错，抽出来的 AST 是错的 —— 而
#: CodeQL 只做前端抽取，那种错误不会在编译期暴露出来。
_HOST_C: tuple[str, ...] = ("clang", "gcc", "cc")
_HOST_CXX: tuple[str, ...] = ("clang++", "g++", "c++")

#: 认作 C++ 的源文件后缀（取法与 ``buildwrap._SOURCE_SUFFIXES`` 一致，
#: 只是这里只关心"是不是 C++"）。
_CXX_SUFFIXES: tuple[str, ...] = (".cc", ".cpp", ".cxx", ".c++", ".C", ".mm")

#: 编译驱动的名字。命令里扫到这几个之一就当它是真编译器，
#: 它前面的都是启动器。见 :func:`_compiler_index`。
_DRIVERS = frozenset({"clang", "clang++", "gcc", "g++", "cc", "c++"})

#: 找驱动时只看前几个 token。启动器链再长也只是 ccache / distcc / sccache
#: 那几种，都在最前面；扫太远会把某个恰好叫 ``cc`` 的**输入文件**当成编译器。
_LAUNCHER_SCAN = 4

#: 每条重放命令尾巴上补的开关。见模块说明③：OHOS 的命令普遍带 ``-Werror``，
#: 一条警告就让整条命令失败，而 CodeQL 的抽取在前端就完成了，根本不需要
#: 警告升级为错误。放在**最后**才有用（同族开关后来者胜）。
#:
#: 只降级、不静音（不用 ``-Wno-everything``）：真正的错误仍然报出来、
#: 仍然被 :func:`write_replay` 数进 ``fail``，而"这个 TU 编不过"必须出声。
_REPLAY_TAIL: tuple[str, ...] = ("-Wno-error",)

#: 一条命令最多试摘几个开关。真机实测只丢 1 个；给余量，但不给无限 ——
#: 试摘到一个都跑不动时说明这不是"某几个开关不认识"，而是这条路不成立。
MAX_DROPPED_FLAGS = 12

#: 单次试编的超时。前端解析一个 TU 是秒级的，120 秒是给超大 TU 留的余量。
PROBE_TIMEOUT_S = 120.0

#: 试编从**前几条**命令里挑，而不是只试第一条。实测 2026-10-12：交付 compdb 的
#: 第一条常常不是这个仓的代表（``resourceschedule_background_task_mgr`` 的第一条
#: 是个单元测试 TU、``third_party_musl`` 的第一条编的是一份生成出来的 C 文件），
#: 只试第一条就是**拿一条命令的运气给整仓定罪**：实测 10 个被判"这条路不成立"
#: 的仓里，有 5 个前 8 条中另有能编过的（``communication_wifi`` 是 7/8）。
#: 前 ``PROBE_COMMANDS`` 条里**任意一条**通过即采纳 —— 采纳的是"这个仓的参数在
#: 宿主编译器上成立"这个结论，而它不是第一条命令的性质。
PROBE_COMMANDS = 8

#: "编译器不认识这个开关"的三种说法。clang 一种、部分版本第二种、
#: gcc 一种（注意 gcc 用弯引号 ``‘…’``，别只写直引号）。抓不到就当成
#: "不是开关的问题"，直接放弃重放 —— 猜下去只会把真正的错误盖住。
_UNKNOWN_ARG = re.compile(
    r"unknown argument: '([^']+)'"
    r"|unsupported option '([^']+)'"
    r"|unrecognized command[- ]line option ['‘]([^'’]+)['’]"
)

#: 试编时要摘掉的开关（``-c`` / ``-S`` / ``-E`` / ``-o`` 都要摘，见
#: :func:`probe_argv`）。
_COMPILE_ONLY = ("-c", "-S", "-E", "-fsyntax-only")

#: 试编时还要摘掉的**依赖文件**开关：它们的值也是产物路径，留着驱动就会去写
#: ``obj/…/x.o.d``，而那个目录是构建系统建的、重放时才由 ``mkdir -p`` 现补
#: （:func:`output_dirs`）。摘不干净的表现极难归因：报错是
#: ``error opening 'obj/…/x.o.d': No such file or directory``，看着像"这个
#: TU 编不过"。实测 2026-10-12：28 份交付 compdb 里，只摘 ``-o`` 不摘 ``-MF``
#: 时头几个仓**全部**误判成"重放这条路不成立"，补上之后同一批仓逐条通过。
_WRITE_WITH_VALUE = ("-MF", "-MJ", "-MT", "-MQ")
#: 同上，但这几个不带值：``-MD``/``-MMD`` 让驱动去写 .d，``-MP``/``-MG``
#: 只改 .d 的内容 —— 都会让试编写它本不该写的东西。
_WRITE_BARE = ("-MD", "-MMD", "-MP", "-MG")

#: 试编失败时从编译器输出里带回去**几行**、最多几个字符。
#:
#: 取尾部若干行，而不是 ``CommandResult.describe()`` 的最后一行：clang 的
#: 最后一行是 ``1 error generated.``，真正说明问题的那句
#: （``fatal error: …``）在它上面。实测 2026-10-12：只记最后一行时，
#: 27 个仓的降级记录里只有"试编失败"，得另写脚本手工复现才查出是
#: vmhgfs 的 ``File name too long``。
_DIAGNOSTIC_LINES = 4
_DIAGNOSTIC_CHARS = 400

#: 收尾的统计行（``8 warnings generated.``）不含信息，却总是压在最后，
#: 会把上面那几行有用的话挤出窗口。
_SUMMARY_LINE = re.compile(r"^\d+ (?:warning|error)s? generated\.$")

#: 交付的命令里带 ``-fcolor-diagnostics``，stderr 里全是 ANSI 转义。
#: 它们进报告只会让那句话更难读 —— 降级记录的 ``error`` 是给人读的纯文本。
_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


@dataclass(frozen=True)
class ReplayCommand:
    """一条要重放的编译命令：在 ``cwd`` 里跑 ``argv``，编译 ``source``。

    ``source`` 单列一个字段，而不是让重放自己去 argv 里猜哪个 token 是源文件：
    调用方（``compdb``）**已经**为了把源文件落进检出而解析过它了，重放再猜
    一次就是同一件事的第二份实现。它也决定用 C 还是 C++ 的驱动。
    """

    argv: tuple[str, ...]
    cwd: str | None = None
    source: str = ""


@dataclass(frozen=True)
class ProbeOutcome:
    """一次试编的结论：丢掉了哪些开关，以及**通没通过**。

    ``diagnostic`` 为空即通过。失败时它必须非空，理由见
    :func:`probe_dropped_flags` —— 只说"试编失败"的降级记录，读的人无从
    判断该去修哪一头，而这条记录是"重放这条路为什么不成立"的唯一证据。
    """

    dropped: tuple[str, ...] = ()
    diagnostic: str = ""

    @property
    def ok(self) -> bool:
        return not self.diagnostic


@dataclass(frozen=True)
class Adaptations:
    """换了宿主编译器之后，为了让**交付那套参数**仍然成立而必须补的两件东西。

    两条都是实测踩出来的（见模块说明⑤），都不是"顺手加的优化"：

      · ``resource_dir``：记录的命令普遍带 ``-no-canonical-prefixes``，而宿主
        驱动在 PATH 上通常是软链（``/usr/bin/clang++`` →
        ``/usr/lib/llvm-21/bin/clang++``）。那个开关让它拒绝解析自己这条路径，
        于是把 resource dir 算成 ``/usr/bin/../lib/clang/21`` =
        ``/usr/lib/clang/21`` —— 目录在，但只有 ``include``/``lib`` 两个软链，
        ``share/cfi_ignorelist.txt`` 不在。把驱动**不带那个开关时**自报的
        resource dir（``-print-resource-dir``）显式写回去，等于告诉它"你的家
        在这"，而不是动它的语义。

      · ``stdlib``：交付的 clang 是改过驱动的 OHOS 版本，它按自己的位置找
        ``include/libcxx-ohos/…`` 那份 libc++；宿主 clang 没有这份搜索表。
        补一条 ``-isystem`` 指向**记录里那个编译器旁边**的 libc++，用的还是
        交付自带的头（只有它带 ``__config_site``；``include/c++/v1`` 那一份
        实测报 ``'__config_site' file not found``）。

    两条都取不到（宿主问不出 resource dir、交付的 libc++ 不在本机）时留空，
    于是重放行为与从前完全一样 —— "没补上"不是错误，但失败时会由
    :func:`write_replay` 如实记进降级。
    """

    resource_dir: str = ""
    stdlib: str = ""

    @property
    def labels(self) -> tuple[str, ...]:
        """进报告用的短标签。报告要能一眼看出"这次重放动过什么"。"""
        return tuple(
            name
            for name, value in (
                ("resource-dir", self.resource_dir),
                ("ohos-libcxx", self.stdlib),
            )
            if value
        )

    def flags(
        self, argv: cabc.Sequence[str], source: str, recorded: str
    ) -> tuple[str, ...]:
        """这条命令该补的开关。

        libc++ 只补给 C++ 命令，而且**记录里已经自己选了标准库时不补**：
        那种命令的语义由它自己定，再塞一个 ``-isystem`` 就是两个标准库打架。
        """
        out: list[str] = []
        if self.resource_dir:
            out.append(f"-resource-dir={self.resource_dir}")
        if (
            self.stdlib
            and _is_cxx(source, recorded)
            and not any(arg.startswith("-stdlib=") for arg in argv)
        ):
            out.extend(("-isystem", self.stdlib))
        return tuple(out)


@dataclass(frozen=True)
class ReplayBuild:
    """重放脚本的产物。"""

    script: Path
    commands: int
    #: 为了让它跑起来而丢掉的开关。**必须能被报告看见**：丢掉的每一个都是
    #: "这一次的编译参数与交付的那一份不完全一致"。
    dropped: tuple[str, ...]
    #: 为了让它跑起来而**补上**的东西（:class:`Adaptations`）。与 ``dropped``
    #: 同理，也是"参数与交付那一份不逐位一致"的一部分。
    adaptations: Adaptations = field(default_factory=Adaptations)
    #: 试编的战果：``(过的条数, 试过的条数)``。见 :data:`PROBE_COMMANDS` ——
    #: 前 8 条里过 1 条与前 8 条全过，建出来的库不是一个东西，读报告的
    #: 人必须看得见这个差别，否则"重放可用"就成了一句盖住覆盖率的话。
    probed: tuple[int, int] = (0, 0)


def _compiler_index(argv: cabc.Sequence[str]) -> int:
    """记录下来的那条命令里，**真编译器**是第几个参数。

    见模块说明①。交付的产品 compdb 前面压着一层 ccache::

        /disk2/…/ccache  ../../prebuilts/clang/ohos/…/clang -MMD … -c edit.c -o edit.o

    找不到驱动就返回 0（当作没有启动器）—— 那种情况下 ``argv[0]`` 本来
    就该是编译器，猜一个更靠后的位置只会吃掉一个真实参数。
    """
    for index, token in enumerate(argv[:_LAUNCHER_SCAN]):
        if Path(token).name in _DRIVERS:
            return index
    return 0


def _host_compilers(runner: CommandRunner) -> dict[str, str | None]:
    """宿主上 C / C++ 驱动各叫什么（**裸名字**）；一组都没有时给 ``None``。

    "裸名字"不是风格问题，是功能问题：见模块说明②。所以这里 ``which`` 过，
    返回一个 PATH 上真能找到的名字 —— 返回一个不存在的名字，等于把失败推给
    CodeQL，而那边的失败是静默的（空库、退出码 0）。

    走 ``runner.which`` 而不是 ``shutil.which``：``CommandRunner`` 是"这台
    机器上有哪些工具"的**唯一**入口（见它的协议说明），绕过去会让"测试里
    没有编译器"与"生产里没有编译器"这两件事走不同的代码路径 ——
    而测试要测的恰恰是后者。
    """
    return {
        "c": next((name for name in _HOST_C if runner.which(name)), None),
        "cxx": next((name for name in _HOST_CXX if runner.which(name)), None),
    }


def _is_cxx(source: str, recorded: str) -> bool:
    """这条命令是 C++ 吗。按驱动名与源文件后缀两处判断，取或。

    只看驱动名会漏掉"同一个 ``clang`` 编 ``.cpp``"的构建；只看后缀会漏掉
    "源文件后缀被生成器改过"的构建。两处都不贵，都留着。
    """
    return Path(recorded).name in _HOST_CXX or Path(source).suffix in _CXX_SUFFIXES


def _pick(table: dict[str, str | None], source: str, recorded: str) -> str | None:
    """这一条该用哪个宿主驱动。两组都空时给 ``None``（调用方据此放弃）。

    偏好那一组为空时**退回另一组**，不跳过这条命令：``clang`` 编 C++ 只是
    方言选择不理想，而悄悄少编一个 TU 会让 CodeQL 少一整片调用图 —— 后者
    坏得多。两侧都空在 :func:`write_replay` 入口就拦下了，这里不会是"两台
    都缺"。
    """
    if _is_cxx(source, recorded):
        return table["cxx"] or table["c"]
    return table["c"] or table["cxx"]


def probe_argv(
    argv: cabc.Sequence[str], extra: cabc.Sequence[str] = ()
) -> list[str]:
    """试编用的参数表：摘掉 ``-c`` / ``-o``，尾巴补 ``-fsyntax-only``。

    ``argv[0]`` 必须是**已经换好的宿主编译器**（调用方保证）。``extra`` 是
    :class:`Adaptations` 补的开关 —— 必须与真实重放补的**逐字一致**，否则
    试编会栽在一个真实重放不会遇到的错误上，而调用方据此判"这条路不成立"。

    试编只想问"这个前端认不认这些开关"，所以**不写产物**：
      · ``-c`` 与 ``-o <目标>`` 摘掉——它们要求写 .o，而输出目录在重放时是
        由 ``mkdir -p`` 现补的（见 :func:`output_dirs`），与"开关认不认"无关，
        留着会让试编因为一个无关的原因失败；
      · ``-MMD -MF <路径>`` 这一类依赖文件开关一并摘掉（见
        :data:`_WRITE_WITH_VALUE`）：摘 ``-o`` 而留着 ``-MF``，试编照样去写
        ``obj/…/x.o.d``，照样栽在"目录不存在"上——只摘一半等于没摘；
      · ``-fsyntax-only`` 是唯一能让它跑完前端又不写 .o 的开关。
    """
    out = [argv[0]]
    skip_next = False
    for arg in argv[1:]:
        if skip_next:
            skip_next = False
            continue
        if arg in _COMPILE_ONLY:
            continue
        if arg == "-o":
            skip_next = True
            continue
        if arg.startswith("-o") and len(arg) > 2:
            # ``-oobj/x.o`` 的连写形态。注意是**小写 o**：``-O2`` 不受影响。
            continue
        if arg in _WRITE_BARE:
            continue
        if arg in _WRITE_WITH_VALUE:
            skip_next = True
            continue
        if any(
            arg.startswith(flag) and len(arg) > len(flag)
            for flag in _WRITE_WITH_VALUE
        ):
            # ``-MFobj/x.o.d`` 的连写形态。与 ``-o`` 同样只认小写那一支。
            continue
        out.append(arg)
    # 尾巴必须与真实重放**逐字一致**（:func:`write_replay` 里那一条），否则
    # 试编会栽在 ``-Werror`` 上、报出一个与开关无关的失败，而调用方据此
    # 判定"这条路不成立" —— 一条能走通的路被自己挡掉。
    out.extend(extra)
    out.extend(_REPLAY_TAIL)
    out.append("-fsyntax-only")
    return out


def _unknown_argument(stderr: str) -> str | None:
    """从编译器输出里挑出"它不认识的那个开关"；挑不出给 ``None``。"""
    for line in stderr.splitlines():
        match = _UNKNOWN_ARG.search(line)
        if match:
            return next(group for group in match.groups() if group)
    return None


def _diagnostic(result: CommandResult) -> str:
    """试编失败时，把**说明问题的那几行**带回去。

    这是降级记录里"这条路为什么不成立"的唯一证据（模块说明第③条）。所以
    规则不是"随便抓一句"，而是按"读的人拿它去修哪一头"来定：

      · ``CommandResult.describe()`` 不够用 —— 它只留最后一行非空输出，而
        clang 的最后一行是 ``1 error generated.``；
      · 尾部若干行里，**最后一句含 ``error`` 的**放最前面：那才是决定性的
        一句（``fatal error: cannot open file …: File name too long``），
        截断是按前若干个字符切的，把它放前面就不会被切掉；
      · 统计行（``8 warnings generated.``）先摘掉 —— 它总是压在最后，会把
        有用的话挤出窗口；
      · ANSI 转义先剥掉 —— 交付的命令带 ``-fcolor-diagnostics``，不剥的话
        报告里那句话中间嵌着一串控制字符。
    """
    if result.missing:
        return result.describe()
    stream = _ANSI.sub("", result.stderr.strip() or result.stdout.strip())
    lines = [line.strip() for line in stream.splitlines() if line.strip()]
    while lines and _SUMMARY_LINE.match(lines[-1]):
        lines.pop()
    if not lines:
        return result.describe()
    decisive = next((line for line in reversed(lines) if "error" in line.lower()), "")
    tail = lines[-_DIAGNOSTIC_LINES:]
    chosen = [decisive, *tail] if decisive and decisive not in tail else tail
    text = " | ".join(chosen)
    if len(text) > _DIAGNOSTIC_CHARS:
        text = f"{text[:_DIAGNOSTIC_CHARS]}…（已截断，原长 {len(text)} 字符）"
    return text


def probe_dropped_flags(
    command: ReplayCommand,
    *,
    runner: CommandRunner,
    extra: cabc.Sequence[str] = (),
    presets: cabc.Sequence[str] = (),
) -> ProbeOutcome:
    """试编一条命令，逐个摘掉宿主编译器不认的开关。

    ``command.argv[0]`` 必须是已经换好的宿主编译器。``extra`` 是
    :class:`Adaptations` 补上的开关（试编与真实重放补同一份）。
    ``presets`` 是**已经从前几条命令上量到的**不认开关：认不认是驱动级的
    判断（同一个开关在哪条命令上都不认），所以后续几条直接按已知结果摘掉，
    不必各自再跑一遍试错循环 —— 试编最多 :data:`PROBE_COMMANDS` 条，
    每条都从头试错就是最多 8 轮。
    返回 :class:`ProbeOutcome`：丢掉的开关 + **失败时编译器自己说的那句话**
    （:func:`_diagnostic`）。那句话必须留着 —— 它进降级记录，是"这条路为什么
    不成立"的唯一证据。

    那句诊断是**最后一轮**的，不是第一轮的：第一轮挡路的通常就是
    ``unknown argument: …``，而那一类正是本函数已经处理掉的。留着它，报告
    会把读的人引到错的一头（"换个开关就行了"），而真正挡路的是别的东西。
    实测 2026-10-12：摘掉 ``-enable-trivial-auto-var-init-…`` 之后，挡路的是
    ``fatal error: cannot open file …: File name too long``。

    判定成功的标准是**退出码 0**（``CommandResult.ok`` 还会捎带排除"可执行
    文件根本没找到"）。不去解析"有没有 error:"：那种词表与编译器版本耦合，
    而这里的成败本来就有退出码这个权威来源。
    """
    probe = [arg for arg in probe_argv(command.argv, extra) if arg not in presets]
    dropped: list[str] = list(presets)
    diagnostic = ""
    for _ in range(MAX_DROPPED_FLAGS + 1):
        result = runner.run(probe, cwd=command.cwd, timeout=PROBE_TIMEOUT_S)
        if result.ok:
            return ProbeOutcome(dropped=tuple(dropped))
        # 每轮覆盖：要带回去的是"把不认的开关都摘掉之后仍然挡路的那一句"。
        diagnostic = _diagnostic(result)
        bad = _unknown_argument(result.stderr)
        if bad is None or bad not in probe:
            return ProbeOutcome(tuple(dropped), diagnostic)
        dropped.append(bad)
        probe = [arg for arg in probe if arg != bad]
    return ProbeOutcome(tuple(dropped), diagnostic)


def _host_resource_dir(runner: CommandRunner, compiler: str) -> str:
    """宿主驱动自报的 resource dir；问不出来或那个目录不在，给空串。

    刻意**不用** ``shutil.which`` 去推路径：那会重演一次"软链算错"的老路。
    问驱动自己是唯一权威的来源，而且不带记录里那个
    ``-no-canonical-prefixes``（本条命令只有这一个开关），所以它算得对。
    """
    result = runner.run([compiler, "-print-resource-dir"], timeout=PROBE_TIMEOUT_S)
    if not result.ok:
        return ""
    lines = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    directory = lines[-1] if lines else ""
    return directory if directory and Path(directory).is_dir() else ""


def _ohos_libcxx(recorded: str, cwd: str | None) -> str:
    """记录里那个编译器**旁边**的 libc++（libcxx-ohos 那一份）；没有给空串。

    交付里**就是**这么写的：``../../prebuilts/clang/ohos/linux-x86_64/llvm/bin/clang++``
    （实测 ability_ability_runtime 的 5134 条命令条条如此），所以要按命令自己的
    ``cwd`` 补成绝对；没有 ``cwd`` 就宁可空手而归，别拿**当前进程**的目录去猜 ——
    那会找一棵根本不在那儿的树，然后静悄悄地不补标准库。

    补完再 ``normpath``：``<cwd>/../../prebuilts/…`` 与 ``<影子树>/prebuilts/…``
    是同一棵树，但把 ``..`` 留在参数里，读报告的人得自己在脑子里解析一遍。
    **只做词法规范化，不做 symlink 解析** —— 影子树那层就是软链，``resolve()``
    会把交付盘那条 176 字符的长路径拽进参数，正好撞上 vmhgfs 的长度墙。

    只认 ``libcxx-ohos`` 那一份：``include/c++/v1`` 缺 ``__config_site``，
    拿它当标准库会让每条命令报一个与交付无关的错。
    """
    if not recorded:
        return ""
    path = Path(recorded)
    if not path.is_absolute():
        if not cwd:
            return ""
        path = Path(cwd) / path
    candidate = os.path.normpath(
        path.parent.parent / "include" / "libcxx-ohos" / "include" / "c++" / "v1"
    )
    return candidate if (Path(candidate) / "string").is_file() else ""


def adaptations_for(
    runner: CommandRunner, command: ReplayCommand, recorded: str
) -> Adaptations:
    """这一批重放要补的东西。在 :func:`write_replay` 里算**一次**、全体共用。

    "算一次"不是省事：这两条都只取决于"哪个宿主驱动 + 记录里哪个编译器"，
    逐条命令重算一遍就是每个 TU 起两个子进程，而 16 万条命令的 compdb 上
    那是十几次 fork 的差别变成三十几万次。
    """
    return Adaptations(
        resource_dir=_host_resource_dir(runner, command.argv[0]),
        stdlib=_ohos_libcxx(recorded, command.cwd),
    )


def output_dirs(argv: cabc.Sequence[str], cwd: str | None) -> tuple[str, ...]:
    """`-o` 与依赖文件开关（`-MF`/`-MJ`）的产物目录（绝对路径），按出现顺序去重。

    重放要 ``mkdir -p`` 它们：原构建里这些目录是构建系统建好的，而重放发生在
    一棵**影子树**上，``out/rk3568/obj/…`` 未必都在。实测踩过：不建目录时
    clang 报 ``error opening 'obj/third_party/mksh/sh/edit.o.d': No such file
    or directory`` —— 而这条错误与"这个 TU 编不过"长得一样，会让人去查源码。

    ``-o`` 与 ``-MF`` 在 OHOS 的 gn 构建里同处 ``obj/<路径>/<目标>/``，
    但**不能因此只建一个**：两者的值都可以是任意路径，各建各的才与命令
    逐字对应。输出到 stdout（``-o -``）或没给这些开关的，什么都不建。
    """
    found: list[str] = []
    for index, arg in enumerate(argv):
        target: str | None = None
        if arg == "-o" and index + 1 < len(argv):
            target = argv[index + 1]
        elif arg.startswith("-o") and len(arg) > 2:
            target = arg[2:]
        elif arg in _WRITE_WITH_VALUE and index + 1 < len(argv):
            target = argv[index + 1]
        else:
            joined = next(
                (
                    flag
                    for flag in _WRITE_WITH_VALUE
                    if arg.startswith(flag) and len(arg) > len(flag)
                ),
                "",
            )
            if joined:
                target = arg[len(joined) :]
        if not target or target == "-":
            continue
        path = Path(target)
        if not path.is_absolute() and cwd:
            path = Path(cwd) / path
        directory = os.path.normpath(path.parent)
        if directory not in found:
            found.append(directory)
    return tuple(found)


def _take(
    commands: cabc.Iterable[ReplayCommand], limit: int
) -> tuple[list[ReplayCommand], cabc.Iterator[ReplayCommand]]:
    """取出最前面的 ``limit`` 条，同时把**还没消费完**的迭代器交回去。

    交付的整产品 compdb 是 GB 级的（rk3568 那份 164,391 条），
    ``list(commands)`` 会在这台 15 GB 的机器上被 OOM 杀掉。试编只看前
    ``limit`` 条（见 :data:`PROBE_COMMANDS`），剩下的必须继续流式走。
    """
    iterator = iter(commands)
    head: list[ReplayCommand] = []
    for command in iterator:
        head.append(command)
        if len(head) >= limit:
            break
    return head, iterator


def _host_swapped(
    table: dict[str, str | None], command: ReplayCommand
) -> ReplayCommand | None:
    """把一条记录下来的命令的编译器换成宿主的；换不了给 ``None``。

    试编要跑 :data:`PROBE_COMMANDS` 条，每条都要换一次，所以抽出来 ——
    换法必须和 :func:`write_replay` 写脚本时**逐字一致**，否则试编过的那些
    与写进脚本的那些就不是同一批命令了。

    挑驱动用**这条命令自己的** ``source`` 与记录值：同一个仓的 compdb 里
    C 与 C++ 是混着的（``third_party/openssl`` 就是），拿第一条的记录去挑
    第二条的驱动，会把 ``clang++`` 用在 ``.c`` 上。
    """
    index = _compiler_index(command.argv)
    if index >= len(command.argv):
        return None
    driver = _pick(table, command.source, command.argv[index])
    if driver is None:
        return None
    return ReplayCommand(
        argv=(driver, *command.argv[index + 1 :]),
        cwd=command.cwd,
        source=command.source,
    )


def _header(note: str) -> list[str]:
    return [
        "#!/bin/sh",
        f"# 由 {__name__} 生成 —— 把交付导入的编译数据库逐条重放。",
        "# 不要手改：下一次采纳会重新生成。两条纪律见该模块的模块说明：",
        "#   · 编译器只写裸名字，CodeQL 的 --command 靠 PATH 前置桩拦截它，",
        "#     写成绝对路径会建出一个 TRAP 全空的库，而 database create 退出 0；",
        "#   · 单条失败继续往下跑（部分抽取好过零抽取），但**全失败时以 1 退出**，",
        "#     否则「这条路根本不成立」会伪装成「这个仓很干净」。",
        f"# {note}",
        "fail=0",
        "total=0",
        "run() {",
        "  total=$((total + 1))",
        '  "$@" || fail=$((fail + 1))',
        "}",
    ]


def _chain(
    head: cabc.Sequence[ReplayCommand], rest: cabc.Iterator[ReplayCommand]
) -> cabc.Iterator[ReplayCommand]:
    """试编过的那几条 + 剩下的，拼成一个迭代器。

    抽出来只为一件事：``itertools.chain`` 在这里要多一个 import，而这个函数
    把"前几条已经被 :func:`_take` 消费掉了"写进了签名 —— 漏掉它们，
    重放出来的脚本会**少编几个 TU**，而少的恰恰是用来试编的那几个，且不报错。
    """
    yield from head
    yield from rest


def write_replay(
    ctx: StepContext,
    repo: str,
    commit: str,
    commands: cabc.Iterable[ReplayCommand],
    *,
    runner: CommandRunner | None = None,
) -> ReplayBuild | None:
    """把 ``commands`` 写成 ``<buildwrap>/<repo>__<commit>/replay.sh``。

    写不出来时返回 ``None`` **并在这里记一条降级**：原因（宿主没有编译器 /
    前 :data:`PROBE_COMMANDS` 条命令试编全不过 / 一条命令都没有）只有本模块
    知道，让它一路 ``None`` 传回调用方，调用方就只能写一句"重放不可用" ——
    那正是本项目最忌讳的、让人无从下手的报告。

    脚本**逐条流式写出**，不先在内存里拼成整串：GB 级 compdb 拆出来的命令
    可以有十几万条，拼成字符串再写就是几百 MB 的峰值内存（见
    :func:`_take` 的同一条理由）。
    """
    runner = runner or SubprocessRunner()
    table = _host_compilers(runner)
    if not (table["c"] or table["cxx"]):
        ctx.degradations.record(
            repo=repo,
            error=f"宿主上没有可用的 C/C++ 编译器（找过 "
            f"{', '.join((*_HOST_CXX, *_HOST_C))}），无法重放交付导入的编译命令",
            fallback=FALLBACK_REPLAY_UNAVAILABLE,
            impact="L2 无法按精度档建库，这个仓只能走广度档"
            "（interprocedural=False），其 finding 的跨过程路径不可信",
        )
        return None

    head, rest = _take(commands, PROBE_COMMANDS)
    if not head:
        ctx.degradations.record(
            repo=repo,
            error="交付导入的编译数据库里挑不出任何一条可重放的编译命令",
            fallback=FALLBACK_REPLAY_UNAVAILABLE,
            impact="L2 无法按精度档建库，这个仓只能走广度档"
            "（interprocedural=False），其 finding 的跨过程路径不可信",
        )
        return None

    first = head[0]
    recorded = first.argv[_compiler_index(first.argv)] if first.argv else ""
    compiler = _pick(table, first.source, recorded)
    first_host = _host_swapped(table, first)
    if compiler is None or first_host is None:  # pragma: no cover - 上面已拦过
        return None
    # 补什么由"哪个宿主驱动 + 记录里哪个编译器"决定，与具体哪条命令无关，
    # 所以在这里算一次（见 :func:`adaptations_for`）。
    adaptations = adaptations_for(runner, first_host, recorded)

    # **任意一条过即采纳**：试的是"这个仓的参数在宿主编译器上成立不成立"，
    # 而这不是第一条命令的性质（见 :data:`PROBE_COMMANDS`）。过的条数与试过的
    # 条数一起进报告 —— 交付 compdb 的覆盖本来就是二八开，"8 条里 1 条能过"
    # 建出来的库与"8 条全能过"的不是一个东西，只写一句"重放可用"会把这个
    # 差别抹掉，而下一步（L2）正是拿这个库当依据。
    presets: list[str] = []
    passed = 0
    tried = 0
    failed = first
    diagnostic = ""
    for candidate in head:
        swapped = _host_swapped(table, candidate)
        if swapped is None:
            continue
        tried += 1
        outcome = probe_dropped_flags(
            swapped,
            runner=runner,
            extra=adaptations.flags(swapped.argv, swapped.source, recorded),
            presets=tuple(presets),
        )
        # 认不认是驱动级的判断，量到就全脚本适用；攒起来给后面几条省掉试错循环。
        for flag in outcome.dropped:
            if flag not in presets:
                presets.append(flag)
        if outcome.ok:
            passed += 1
        else:
            failed, diagnostic = candidate, outcome.diagnostic
    if not passed:
        ctx.degradations.record(
            repo=repo,
            error=f"宿主编译器（{compiler}）试编交付导入的前 {tried} 条命令"
            f"**全部**失败，重放这条构建的路不成立；"
            f"最后一条试的是 {failed.source or '（无源文件）'}；"
            f"编译器说：{diagnostic}",
            fallback=FALLBACK_REPLAY_FAILED,
            impact="L2 无法按精度档建库，这个仓只能走广度档"
            "（interprocedural=False），其 finding 的跨过程路径不可信；"
            "这条编译数据库本身仍然有效，L4 的 harness 编译照用。"
            "上面那句编译器诊断决定了该去修哪一头：认不出的开关、缺依赖、"
            "还是路径不可达",
        )
        return None
    dropped = tuple(presets)

    root = wrapper_dir(ctx, repo, commit)
    # **不 rmtree**：那一步属于 ``buildwrap.write_wrapper``（它要重建 bin/ 与
    # shimlog/），重放只是往同一个目录里加一个脚本。这个目录也可能装着一次
    # 真实构建留下的 build.sh —— 删掉它就是删掉别人的产物。
    root.mkdir(parents=True, exist_ok=True)
    script = root / REPLAY_NAME

    note = (
        f"编译器：{compiler}（记录里的是 {recorded or '（空）'}，本机没有）"
        f"；试编了前 {tried} 条，过 {passed} 条"
        f"；试编时丢掉了 {len(dropped)} 个开关"
        + (f"：{' '.join(dropped)}" if dropped else "")
        + (
            f"；并补上了：{'、'.join(adaptations.labels)}"
            f"（{adaptations.resource_dir or adaptations.stdlib}）"
            if adaptations.labels
            else ""
        )
    )
    count = 0
    current: str | None = None
    with script.open("w", encoding="utf-8") as handle:
        for line in _header(note):
            handle.write(line + "\n")
        for command in _chain(head, rest):
            argv = tuple(arg for arg in command.argv if arg not in dropped)
            if not argv:
                continue
            index = _compiler_index(argv)
            driver = _pick(table, command.source, argv[index])
            if driver is None:  # pragma: no cover - 同上一处
                continue
            argv = (driver, *argv[index + 1 :])
            argv += adaptations.flags(argv, command.source, recorded)
            argv += _REPLAY_TAIL
            if command.cwd and command.cwd != current:
                handle.write(f"cd {shlex.quote(command.cwd)} || exit 1\n")
                current = command.cwd
            for out in output_dirs(argv, command.cwd):
                handle.write(f"mkdir -p {shlex.quote(out)}\n")
            handle.write("run " + " ".join(shlex.quote(a) for a in argv) + "\n")
            count += 1
        handle.write('echo "replay: $((total - fail))/$total 条命令成功" >&2\n')
        handle.write('[ "$fail" -lt "$total" ] || exit 1\n')
        handle.write("exit 0\n")
    script.chmod(0o755)

    ctx.degradations.record(
        repo=repo,
        error=f"精度档的构建命令是把交付导入的编译数据库**重放**出来的"
        f"（{script}，{count} 条命令），宿主编译器为 {compiler}，"
        f"前 {tried} 条里试编过 {passed} 条，"
        f"试编时丢掉了 {len(dropped)} 个开关"
        + (f"（{' '.join(dropped)}）" if dropped else "（无）")
        + (f"，并补上了 {'、'.join(adaptations.labels)}" if adaptations.labels else ""),
        fallback="compdb_replayed",
        impact="L2 这次是在真编译中抽取的，跨过程数据流可用；但编译器换了、"
        f"还补了 {' '.join(_REPLAY_TAIL)}"
        + (f" 与 {'、'.join(adaptations.labels)}" if adaptations.labels else "")
        + "，据它得到的编译参数与交付的那次"
        "产品构建不逐位一致，报告不得宣称两者一致",
    )
    return ReplayBuild(
        script=script,
        commands=count,
        dropped=dropped,
        adaptations=adaptations,
        probed=(passed, tried),
    )
