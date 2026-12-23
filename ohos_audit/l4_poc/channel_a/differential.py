"""通道 A 的差分判据 —— 同一份 harness 编两遍，重放同一个 crash input。

## 为什么通道 A 需要差分

本层别的判据早就在用差分：通道 B 比 fix^/fix 的行为，L6 的第一条验证是
"补丁后重跑 PoC 必须不再触发"。只有通道 A 用的是行容差（±5），而那个容差
是为**内联与宏展开导致的行号漂移**设计的，它表达不了另一件事：

    同一根因可以有多个可达越界点。

真实语料上实测（CVE-2023-43756，``communication_dsoftbus``）：fuzzer 命中的
崩溃在 ``client_trans_proxy_file_manager.c:742``，而 finding 报的 sink 是 765。
两者都是 ``dataLen`` 与 ``frameLength`` 不对账导致的读越界，同一处修复把它
一起关掉了；但 23 > 5，机械判 ``unverified``。**判据在这里错杀了一个真 PoC。**

## 判据

把**同一份 harness 源码**分别针对 fix^ 与 fix 快照编译（同镜像、同 sanitizers、
同 flags、除快照外参数完全一致），再把**同一个 crash input** 分别喂进去：

    漏洞版死掉（退出码非 0，且 sanitizer 报告的错误类型属于该 CWE）
      + 修复版没死                                                ⇒ passed
    修复版仍然死掉                                                ⇒ failed
    编不出可比对的二进制，或漏洞版没复现                          ⇒ not_applicable

``not_applicable`` 是**三态里最要紧的一态**：它意味着差分给不出结论，判据
退回行容差并显式标注强度较低。静默把它读成"通过"正是本层最该避免的失败。

它有两种来源（见下面的常量与 ``_unavailable``），**两种都绝不是"差分通过"**：
没有快照是本来就没有可比对象，有快照但没跑成是本可更强却没做到 —— 前者只
写在结果里，后者还要进降级表，但两者在判据上的取值完全一样，都是
``NOT_APPLICABLE``，都退回行容差由它定夺。

## 与通道 B 的 ``check_differential`` 为什么不共用一个实现

两者都叫"差分"，但比的东西不同，硬套会丢证据：

  · 通道 B 比的是**行为**（stdout 归一化后的指纹 + 退出码），且依赖
    ``identical_env`` 校验与 ``SINK_HIT`` 探针语义（判据要的是"路径确实
    经过 sink"）；它的两侧二进制由 L1 的构建服务产出。
  · 通道 A 比的是**同一个输入在两侧崩不崩**，两侧二进制由这份 harness 自己
    编出来，没有探针、没有资产指纹，但有 sanitizer 报告作为崩溃的客观信号。

所以这里另写一条实现，不修改也不复用 ``channel_b.differential``。

## 前提：harness 得**经由快照根**解析到被测源码

这里只把 ``-I`` 指到快照根，不去改 harness 的源码。所以这条判据成立的前提是：
harness 用仓库**相对路径** include 目标文件（``#include "src/foo.cpp"``），
于是两侧编到的是各自快照里的那一份代码。

若 harness 写的是**工作树里的绝对路径**（``#include "/…/repos/<repo>/src/foo.cpp"``），
两侧都会编到同一个工作树、拿到同一份代码，那么"修复版也崩"就是必然的 ——
结论会变成 ``failed``，而真实原因与修复无关。这是**假阴性**方向（不会把
不成立的 PoC 判成通过），但理由会写错。

``vuln_snapshot`` / ``fixed_snapshot`` 两个字段就是为了让这种情形可复核：
报告里能看见"到底比了哪两份代码"。真正的处置（把 harness 源码里的工作树根
按侧替换成快照根）尚未实现，见交付说明的遗留项。
"""

from __future__ import annotations

import re
from pathlib import Path

from ohos_audit.core import (
    CompileUnit,
    DifferentialVerdict,
    Finding,
    HarnessDifferential,
    Signature,
    StepContext,
    instrument,
)

from ..sandbox import Executor, SandboxResult, container_path, run_in_sandbox
from .harness import compile_harness
from .signature import error_type_accepted, parse_sanitizer_output

#: "有 fix 快照，但差分没跑成" —— 这是**能力下降**（本可更强却没做到），
#: 必须进降级表。与之相对，"压根没有 fix 快照"（新发现漏洞 / 无 CVE）是
#: 本来就没有的东西，只记在结果里，不进降级表 —— 否则每一条没有 CVE 的
#: finding 都会往降级总数里灌一条噪声，把真正的能力下降淹掉。
FALLBACK_DIFFERENTIAL_UNAVAILABLE = "harness_differential_unavailable"
IMPACT_DIFFERENTIAL_UNAVAILABLE = (
    "通道 A 本次只依据行容差判定，缺少「修复确实关掉了这个崩溃」这一重证据；"
    "同根因多可达点（行号偏离 > 容差）的情形会被错杀"
)

#: 没有快照时的说明。措辞要把"判据强度较低"明写出来，不能只说"跳过"。
#: 补丁的**新增行**里出现的条件编译守卫：``+#ifdef X`` / ``+#if defined(X)``。
#: 见 :func:`fix_guard_macros`。
_GUARD_RE = re.compile(
    r"^\+[ \t]*#[ \t]*(?:ifdef|if[ \t]+defined[ \t]*\(?)[ \t]*([A-Za-z_]\w*)",
    re.MULTILINE,
)


def fix_guard_macros(fix_hunk: str) -> tuple[str, ...]:
    """补丁新增行里的条件编译守卫宏，去重保序。

    ## 为什么必须处理它（实测踩到过）

    OHOS 的补丁常常把修复包在自家适配宏里，**并且同一个提交里改构建文件
    打开它**。mksh CVE-2025-25218 的修复就是：

        exec.c:1170      +#ifdef MKSH_OH_ADAPT
                         +  if (name == NULL) return NULL;
                         +#endif
        BUILD.gn:248     +    defines = [ "MKSH_OH_ADAPT" ]

    于是"修复版快照"这棵树里，**源码文本带着修复、但编出来的二进制没有**。
    按原样编，修复侧照样崩在 ``hash`` 上，差分如实判 ``failed``
    （"这个 PoC 命中的不是该修复关闭的缺陷"）—— 结论是**错的**，而错的方向
    是错杀真 PoC。

    ## 判据的边界（不是"试到通过为止"）

    只认**补丁新增行**里写明的守卫宏，绝不遍历候选宏去凑一个通过的组合。
    补丁文本是差分锚点这一路本来就有的输入（``tier == "diff"``），从它读出
    "这段修复在哪个宏下才生效"是**读补丁**，不是调参。

    ## 只加在修复侧

    两侧的编译参数因此**不完全一致**——这一点与模块顶部"除快照外参数完全
    一致"的说法相冲突，是**故意的**：那个宏是随修复一起引入的，漏洞版树上
    压根不存在（实测：漏洞树里 ``MKSH_OH_ADAPT`` 出现 0 次）。把它加到漏洞
    侧反而离开了"漏洞版本该编出来的样子"。

    方向是安全的：万一认错了宏，修复侧要么编不过、要么照样崩，差分退回
    ``not_applicable``/``failed``——都不会把不成立的 PoC 判成通过。

    已知不覆盖：``#ifndef``、``#if !defined``，以及补丁只改构建文件而源码里
    没有守卫的情形。
    """
    seen: list[str] = []
    for match in _GUARD_RE.finditer(fix_hunk or ""):
        name = match.group(1)
        if name not in seen:
            seen.append(name)
    return tuple(seen)


NO_SNAPSHOT_DETAIL = (
    "没有 fix^/fix 双快照（新发现漏洞或无 CVE）：差分不适用，"
    "本次仅依据行容差判定 —— **无差分可比，判据强度较低**"
)


@instrument("L4", "harness_differential")
def check_harness_differential(
    ctx: StepContext,
    finding: Finding,
    harness_source: str,
    crash_input: str,
    *,
    snapshots: tuple[str | None, str | None],
    workdir: str | Path,
    sanitizers: tuple[str, ...],
    accepted: tuple[str, ...],
    image: str = "",
    executor: Executor | None = None,
    extra_flags: tuple[str, ...] = (),
    units: tuple[CompileUnit, ...] = (),
    language: str = "cpp",
) -> HarnessDifferential:
    """编两遍、重放同一个 crash input，给出通道 A 的差分结论。

    ``snapshots`` 是 ``(fix^ 快照, fix 快照)``，与 ``Services.source_roots``
    同源（L5 物化，L4 造不出来）。``accepted`` 是该 CWE 下可接受的错误类型。

    ``extra_flags`` 只该传**与路径无关**的那部分（``CompileConfig.macro_flags``）：
    两侧编的是快照树，而 compdb 记的 ``-I`` 指向工作区检出，搬进来会让两个
    版本的声明混在一棵树里，且编译照样成功。缺了它，条件编译没走对分支的
    仓库（mksh 的 ``#if HAVE_TERMIOS_H``）会在两侧**同样**编不过 ⇒ 差分判
    无结论、退回行容差——不误判，但那把更严的判据丢掉了。

    任何一步做不成都不抛给调用方 —— 差分是判据不是前提，做不成要能退回
    行容差继续，但必须把"没做成"留痕（见模块顶部）。
    """
    vuln_root, fixed_root = (snapshots[0] or ""), (snapshots[1] or "")
    if not vuln_root or not fixed_root:
        return HarnessDifferential(
            verdict=DifferentialVerdict.NOT_APPLICABLE, detail=NO_SNAPSHOT_DETAIL
        )
    if Path(vuln_root) == Path(fixed_root):
        # 两侧指到同一个目录时"都崩"是必然的，而那不代表修复没生效 ——
        # 记成 failed 会错杀。保守方向是判无结论、退回行容差。
        return _unavailable(
            ctx, finding,
            reason=(
                f"fix^ 与 fix 快照是同一个目录（{vuln_root}）：两侧的代码不可能不同，"
                f"差分没有可比对象"
            ),
            vuln_snapshot=vuln_root, fixed_snapshot=fixed_root,
        )

    # 修复被条件编译守卫包住时，只有加上补丁自带的那个宏，修复侧才**真的**
    # 含修复（见 fix_guard_macros）。只加在修复侧。
    guards = fix_guard_macros(finding.fix_hunk)
    guard_note = (
        f"（修复侧额外带了补丁自带的守卫宏 {'、'.join(guards)}，"
        f"漏洞侧不带 —— 该宏随修复一同引入）"
        if guards
        else ""
    )

    binaries: dict[str, str] = {}
    for side, root in (("vuln", vuln_root), ("fixed", fixed_root)):
        side_flags = tuple(extra_flags)
        if side == "fixed":
            side_flags += tuple(f"-D{name}" for name in guards)
        ok, binary, error = compile_harness(
            harness_source, Path(workdir) / "diff" / side, f"diff_{side}",
            sanitizers=sanitizers, include_dirs=(root,),
            extra_flags=side_flags, language=language,
            units=reroot_units(units, vuln_root, root),
            ctx=ctx, image=image, executor=executor,
        )
        if not ok:
            return _unavailable(
                ctx, finding,
                reason=(
                    f"同一份 harness 在 {side} 侧快照（{root}）上编译不过，"
                    f"两侧无法比对：{error[-600:]}{guard_note}"
                ),
                vuln_snapshot=vuln_root, fixed_snapshot=fixed_root,
            )
        binaries[side] = binary

    # 复用现成的沙箱执行，喂进去的是**判据那一次用的同一个 crash input**。
    # 另挑一个输入就变成"换了个 PoC 再验一遍"，与 finding 的归因无关了。
    crash_arg = container_path(crash_input, image, workdir)
    vuln = _replay(ctx, image, binaries["vuln"], workdir, crash_arg, executor)
    fixed = _replay(ctx, image, binaries["fixed"], workdir, crash_arg, executor)

    vuln_sig = _signature(vuln)
    fixed_sig = _signature(fixed)

    if not (_died(vuln) and error_type_accepted(vuln_sig, accepted)):
        # 漏洞版没复现 ⇒ 差分给不出结论（不是判不通过）：可能是两侧快照与
        # 当初 fuzz 的工作树不一致，也可能这个 crash 本来就不可复现。
        return _unavailable(
            ctx, finding,
            reason=(
                f"漏洞版没能在 fix^ 快照上复现该崩溃（{_describe(vuln_sig, vuln)}），"
                f"没有可比对的基准，差分给不出结论{guard_note}"
            ),
            vuln_snapshot=vuln_root, fixed_snapshot=fixed_root,
        )

    if _died(fixed):
        return HarnessDifferential(
            verdict=DifferentialVerdict.FAILED,
            vuln_snapshot=vuln_root, fixed_snapshot=fixed_root,
            vuln_crashed=True, fixed_crashed=True, fixed_signature=fixed_sig,
            detail=(
                f"修复版仍然触发（{_describe(fixed_sig, fixed)}）——"
                f"这个 PoC 命中的不是该修复关闭的缺陷{guard_note}"
            ),
        )

    return HarnessDifferential(
        verdict=DifferentialVerdict.PASSED,
        vuln_snapshot=vuln_root, fixed_snapshot=fixed_root,
        vuln_crashed=True, fixed_crashed=False,
        detail=(
            f"fix^ 上崩（{_describe(vuln_sig, vuln)}）、fix 上不崩 ——"
            f"该修复确实关掉了这个崩溃{guard_note}"
        ),
    )


def reroot_units(
    units: tuple[CompileUnit, ...], vuln_root: str, side_root: str
) -> tuple[CompileUnit, ...]:
    """把兄弟翻译单元从漏洞树**重挂到这一侧的树**上。

    兄弟单元的 ``source`` 是漏洞树里的绝对路径（``compile_units`` 按 compdb
    的 ``directory`` 解析出来的）。直接拿它去编修复侧，修复侧的二进制里就会
    混着**漏洞版的**那份实现 —— 于是"修复版也崩"，差分判 ``failed``，一个
    真 PoC 被错杀。方向是假阴性（不会把假的说成真的），但错杀真 PoC 正是
    本层最贵的错误（见模块注释里 CVE-2023-43756 那段）。

    所以按**相对路径**在两侧各取一份。这一侧没有这个文件就**丢掉这个单元**，
    不退回漏洞版那份：丢掉最坏让链接报缺符号 ⇒ 差分记 ``not_applicable``
    退回行容差（诚实的能力下降），而退回漏洞版会得出一个**错的**结论。

    ## 相对谁？—— ``vuln_root`` 未必是 unit.source 的祖先

    ``unit.source`` 是 compdb 的 ``directory`` 那棵树里的绝对路径，而
    ``vuln_root`` 是**另一棵树**（L5 物化出的快照，或工作区检出）。交付场景
    下两者根本不同源：unit 来自整机影子树
    （``…/ohos6_intake/shadow/third_party/mksh/edit.c``），而 ``vuln_root``
    是 ``…/snapshots/third_party_mksh/CVE-…/<sha>``。此时
    ``relative_to(vuln_root)`` 抛 ``ValueError``，**16 个兄弟单元一个不剩**
    ——差分于是判 ``not_applicable``，退回行容差，L6 短路，一个本该
    ``passed`` 的判据被读成"给不出结论"。实测（2026-10-11，mksh
    CVE-2025-25218）正是如此，而手工复刻那条差分判据本来是绿的。

    所以够不着时退回**路径后缀匹配**：从长到短试
    ``side_root/third_party/mksh/edit.c``、``side_root/mksh/edit.c``、
    ``side_root/edit.c``，取第一个真实存在的。只用 basename 不够——
    多目录仓里同名的 ``var.c`` 很常见，取错一个不报错，只会链进一份
    不相干的实现。这条规则与 ``l1_build.context._unit_source`` 逐字同源
    （那里解决的是同一个问题：``file`` 与 ``directory`` 不同树）。

    ## 搬过去还得把**路径类开关**留下

    单元自带的 ``config.flags`` 是按 compdb 的 ``directory`` 解析出来的，
    里面那几条 ``-I`` 指回**原来那棵树**。搬了源文件却留着它们，就会拿
    外树的头文件去编本树的代码 —— 实测（2026-10-11，mksh）：那条
    ``-I…/out/rk3568/obj/third_party/musl/usr/include/arm-linux-ohos``
    让 ``size_t`` 变成 musl 的 32 位版本，而宿主 ``void *`` 是 8 字节，
    ``main.c`` 里的 ``cta(sizet_voidptr_same_size, …)`` 静态断言当场炸掉
    ⇒ 该单元被跳过 ⇒ 链接缺符号 ⇒ 差分记 ``not_applicable``。整条判据
    死在一个"两棵树混着编"上，而那个二进制崩不崩证明的都不是被测快照。

    所以搬动时只保留 ``macro_flags``（``-D``/``-U``/``-std=``，与路径无关），
    搜索路径交给调用方的 ``include_dirs``（两侧都传的是**这一侧的快照根**）。
    这与 harness 那一侧的做法一致 —— 那边拿到的本来就是 ``macro_flags``；
    单元这一侧此前漏了，于是同一份 harness 在一侧编得过、另一侧编不过。

    这一步治的是**宿主**那条编译路（``harness._compile_and_link`` 把
    ``unit.config.flags`` 原样交给编译器）。容器那条路本来就只摘 ``-I``
    （``_link_in_container``），收敛到 ``macro_flags`` 对它只是把这件事
    提前做掉，不改变结果。

    ## "没搬动"这一判据是**按串**的 —— 什么时候它会答错

    上面那条搬运只在"目标路径字面不等于原路径"时才生效。交付件那种写法
    （``unit.source = <交付树>/out/rk3568/../../third_party/mksh/main.c``）
    有可能让后缀规则拼回**与原件逐字相同**的串：只要 ``side_root`` 是
    ``unit.source`` 的字面前缀（把交付树本身、或 ``<out>/../../<仓树>`` 这种
    拼法当侧树传进来），拼出来的就是同一个串 ⇒ 判成"没搬动" ⇒ 原样保留 ⇒
    它那份按 ``directory`` 解析出来的 ``-I`` 跟着进宿主编译（2026-10-12 手工
    复现过：``main.c`` 死在 ``cta(sizet_voidptr_same_size, …)`` 上）。

    **管道里现在到不了这里**：L5 的快照是
    ``<data_root>/snapshots/<repo>/<CVE>/<sha>``（``l5_ground.snapshot._destination``
    里 ``.resolve()`` 过），既不是交付树也不是它的前缀，所以后缀规则拼出的
    是 ``<快照根>/third_party/mksh/main.c`` —— 与原件不同串，走的是"搬动"
    那条路。2026-10-12 在真交付 compdb（mksh 16 条）+ 真 clang 上复验：
    15/15 单元保住、flags 只剩宏开关、15 个都编得过，``main.c`` rc=0
    （带上那条 musl 的 ``-I`` 则 rc=1，正是上面那个静态断言）。

    真要把这条判据改成"按文件判同一个文件"，还得同时判"这份 flags 是不是
    这一棵树编的"（``config.directory`` 在不在侧树里）—— 只改前半句，
    "交付树当侧树"那种配置下照样原样保留。

    ``vuln_root`` 传空串时（调用方没有漏洞树可比）原样返回 —— 那种情形
    上面已经因为两侧快照不全而提前返回了，这里只做防御。
    """
    if not units or not vuln_root:
        return units
    rerooted: list[CompileUnit] = []
    for unit in units:
        target = _reroot_source(unit.source, vuln_root, side_root)
        if target is None:
            continue
        if target == unit.source:
            rerooted.append(unit)
            continue
        rerooted.append(
            unit.model_copy(
                update={
                    "source": target,
                    "config": unit.config.model_copy(
                        update={"flags": unit.config.macro_flags}
                    ),
                }
            )
        )
    return tuple(rerooted)


def _reroot_source(source: str, vuln_root: str, side_root: str) -> str | None:
    """把 ``source`` 换成它在 ``side_root`` 那一侧对应的文件；找不到给 ``None``。

    两条路，顺序是**语义**：先按相对路径（``source`` 真在 ``vuln_root`` 下时
    这是唯一正确的答案），够不着再按路径后缀从长到短找。反过来会让
    "source 在 vuln_root 下、但侧树里恰好有个同名文件"被后缀规则抢先命中。
    """
    src = Path(source)
    if vuln_root:
        try:
            relative = src.relative_to(vuln_root)
        except ValueError:
            pass
        else:
            candidate = Path(side_root) / relative
            return str(candidate) if candidate.is_file() else None
    parts = src.parts[1:]
    side = Path(side_root)
    for depth in range(len(parts), 0, -1):
        candidate = side.joinpath(*parts[-depth:])
        if candidate.is_file():
            return str(candidate)
    return None


def _replay(
    ctx: StepContext,
    image: str,
    binary: str,
    workdir: str | Path,
    crash_arg: str,
    executor: Executor | None,
) -> SandboxResult:
    return run_in_sandbox(
        ctx, image, container_path(binary, image, workdir), [crash_arg],
        workdir=str(workdir), executor=executor,
    )


def _signature(result: SandboxResult) -> Signature | None:
    """两侧的崩溃信号都从 sanitizer 报告取 —— 与通道 A 其余部分同一口径。"""
    return parse_sanitizer_output(f"{result.stderr}\n{result.stdout}")


def _died(result: SandboxResult) -> bool:
    """进程是否真的死了 —— 以退出码为准，不以"有没有报告"为准。

    第一性：UBSan 的整数类报告默认是**可恢复**的（打印完继续跑、退出码 0）。
    把"有报告"当崩溃，会在 CWE-190 上把两侧都判成崩；而"退出码非 0"没有
    这个问题：ASan 中止、裸 SIGSEGV、超时（本层记 -1）全都落在里面。
    """
    return result.exit_code != 0


def _describe(signature: Signature | None, result: SandboxResult) -> str:
    text = f"退出码 {result.exit_code}"
    if result.timed_out:
        text += "（超时）"
    if signature is None:
        return f"无 sanitizer 报告，{text}"
    return f"{signature.error_type} in {signature.func}:{signature.line}，{text}"


def _unavailable(
    ctx: StepContext,
    finding: Finding,
    *,
    reason: str,
    vuln_snapshot: str,
    fixed_snapshot: str,
) -> HarnessDifferential:
    """有快照却没得出差分结论 —— 记降级，然后如实返回 ``not_applicable``。"""
    ctx.degradations.record(
        error=f"通道 A 差分未能成立：{reason}",
        fallback=FALLBACK_DIFFERENTIAL_UNAVAILABLE,
        impact=IMPACT_DIFFERENTIAL_UNAVAILABLE,
        repo=finding.repo,
        stage="harness_differential",
    )
    return HarnessDifferential(
        verdict=DifferentialVerdict.NOT_APPLICABLE,
        vuln_snapshot=vuln_snapshot, fixed_snapshot=fixed_snapshot,
        detail=reason,
    )
