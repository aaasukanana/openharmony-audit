"""双验证器 —— 复用 L4 的执行器与沙箱。

第一性：<b>编译通过必须作为前置条件，而不是并列条件。</b>
不这么写会出现"编译失败但 PoC 恰好没触发 → 判通过"的假验证。

而且这个双验证不仅验证补丁，还<b>反向验证了漏洞本身</b>——
如果补丁让 PoC 失效了，说明你对"哪一行是根因"的理解是对的。
"""

from __future__ import annotations

import shutil
import tempfile
from pathlib import Path
from typing import Protocol

from ohos_audit.core import (
    ArtifactRef,
    BuildRequest,
    BuildService,
    Channel,
    CommandRunner,
    Finding,
    PatchFailure,
    PoCResult,
    PoCStatus,
    SubprocessRunner,
    VerificationResult,
)

from .schema import PoCReplayResult


class ReplayPoC(Protocol):
    """Injected adapter that reuses L4's sandbox and vulnerability oracle."""

    def __call__(
        self, poc: PoCResult, *, patched_binary: str
    ) -> PoCReplayResult: ...


class RebuildArtifact(Protocol):
    """在**打补丁后的源码树**上重建这条 PoC 的执行产物。

    第一性：L6 要复跑的二进制必须是"当初那条判据跑的那个程序"。通道 A 的
    判据跑在一个 harness 二进制上，而 ``BuildService`` 建的是仓库自己的产品
    ——两者既不是同一个程序，广度档下后者还压根不存在。拿仓库产品的行为去
    说"PoC 被补丁关掉了"，证明的是另一件事，而产物上完全看不出来。

    只有 L4 知道那份 harness 长什么样（它在 ``poc_dir`` 里），所以重建归
    L4，由编排层从这里注入。返回 ``(是否成功, 二进制路径, 编译错误)``。

    ``opt_level`` 是这一趟编译用的优化档位；不给就用适配器自己的判定档位
    （见 ``verify`` 里复核那一节）。
    """

    def __call__(
        self,
        poc: PoCResult,
        finding: Finding,
        source_root: str,
        opt_level: str = ...,
    ) -> tuple[bool, str, str]: ...


class PatchApplyError(RuntimeError):
    """A patch could not be materialized in an isolated checkout."""


def verify(
    patch: str,
    poc: PoCResult,
    svc: BuildService,
    *,
    repo: str,
    commit: str,
    target: str,
    replay_poc: ReplayPoC,
    source_root: str | None = None,
    finding: Finding | None = None,
    rebuild_artifact: RebuildArtifact | None = None,
    corroboration_opt_level: str = "",
    allow_crash_only: bool = False,
) -> VerificationResult:
    """跑双验证。

    流程（顺序不可换）：
      ① 前置——编译必须通过。不通过直接算失败。
      ② 验证 1——应用补丁后重跑 PoC，必须不再触发
      ③ 可选——重跑 L2 query 集，检查是否引入新告警。由编排层注入的
        ``Services.rescan_patch`` 提供（``l6_patch/main.py`` 的
        ``rescan_after_patch`` 分支），本模块只负责"重扫不干净就判失败"。
        此前这里挂着 ``TODO(step-3)``，与 main.py 里的已实现状态不符——
        读代码的人会以为功能缺失，于是重复实现一遍。

    第一性：先做本模块、再做生成器。
    验证器没做对，你会看着一个正确的补丁被判失败，
    然后去改本来没问题的生成 prompt。

    ``rebuild_artifact`` 是"编译什么"那一半的可替换点（见
    :class:`RebuildArtifact`）：给了它就按它重建 PoC 的执行产物，没给才退回
    ``svc.build`` 建仓库产品。它只在 ``source_root`` 有效时可用——补丁必须
    先落到一棵具体的树上，重建才有对象。

    ## 复核档位：为什么"补丁后不崩"要再确认一次

    ``corroboration_opt_level`` 非空时，②通过之后会**再重建一次**（换成这个
    优化档位）并重放同一份输入；那次仍然触发就判失败。

    第一性：**在优化档位上"不崩"可以来自编译器，而不是补丁。** 判据档位
    （``harness.OPT_LEVEL``）是 ``-O1``，补丁改的又是被判据调用的那条路径，
    于是一个"把空值判断写在 ``hash(name)`` 之后"的补丁会被判成修好了——
    ``hash`` 在 mksh 里声明为 ``ATTRIBUTE_PURE``，早退让它的返回值成了死值，
    clang 直接把整个 ``findcom(NULL, …)`` 调用删了。实测（2026-10-10，
    mksh CVE-2025-25218）：同一棵打补丁的树在 ``-O1``/``-O2`` 下不崩，
    在 ``-O0`` 下与漏洞版**逐字节相同**地崩在 ``hash var.c:1755 ←
    findcom exec.c:1171``。反汇编证实漏洞版的判据函数里有**两次**
    ``call findcom``，打补丁后只剩一次——常量 NULL 那次被删了。

    真实触发（``exec -a0``）传的是运行期算出来的名字，``hash(name)`` 删不掉，
    所以那个补丁在真实产品里什么都没修，而"已验证"是真的写进了产物。

    档位字符串由编排层注入（L6 不 import L4 的实现，见
    ``schema.PoCReplayResult``），空串 = 不做复核（旧行为，只该出现在
    没接重建适配器的调用里）。**重建不出来时失败关闭**：复核跑不成，
    "不崩"就仍然只有一个档位的证据，不能当成通过。
    """
    if not patch.strip():
        return VerificationResult(ok=False, detail="补丁为空，拒绝执行验证")
    if not (poc.is_verified or (allow_crash_only and poc.status is PoCStatus.CRASH_OBSERVED and poc.poc_dir and poc.actual_signature)):
        return VerificationResult(
            ok=False,
            detail=(
                f"原始 PoC 状态为 {poc.status.value}，不是 verified；"
                "无法用未成立的漏洞判据验证补丁"
            ),
        )

    try:
        if source_root:
            # BuildRequest.patch 是跨层契约，但外部构建适配器未必会实际应用它。
            # L6 自己先在隔离克隆里预检并应用，随后把明确的源码目录交给 L1；
            # 这样验证对象不依赖某个 BuildService 的隐式行为。
            with tempfile.TemporaryDirectory(prefix="ohos-audit-l6-verify-") as parent:
                patched_root = apply_patch(
                    patch,
                    source_root,
                    destination=str(Path(parent) / "checkout"),
                )
                if _rebuilds_poc_artifact(poc, rebuild_artifact, finding):
                    ok, binary, error = rebuild_artifact(poc, finding, patched_root)
                    if not ok:
                        return VerificationResult(
                            ok=False,
                            failure=PatchFailure.COMPILE_FAILED,
                            detail=(
                                "补丁后重建 PoC 的执行产物失败："
                                f"{_salient(error)}"
                            ),
                        )
                    verdict = _check_binary(binary, poc, replay_poc)
                    if not verdict.ok or not corroboration_opt_level:
                        return verdict
                    return _corroborate(
                        verdict,
                        poc,
                        finding,
                        patched_root,
                        replay_poc,
                        rebuild_artifact,
                        corroboration_opt_level,
                    )
                built = svc.build(
                    BuildRequest(
                        repo=repo,
                        commit=commit,
                        target=target,
                        source_root=patched_root,
                    )
                )
                return _check_built(built, poc, replay_poc)
        built = svc.build(
            BuildRequest(repo=repo, commit=commit, target=target, patch=patch)
        )
    except PatchApplyError as exc:
        return VerificationResult(
            ok=False,
            failure=PatchFailure.COMPILE_FAILED,
            detail=f"补丁无法干净应用：{exc}",
        )
    except Exception as exc:  # BuildService implementations are external adapters.
        return VerificationResult(
            ok=False,
            detail=f"补丁构建服务异常：{type(exc).__name__}: {exc}",
        )

    return _check_built(built, poc, replay_poc)


_ERROR_MARKERS = ("error:", "undefined reference", "multiple definition", "fatal error")


def _rebuilds_poc_artifact(
    poc: PoCResult,
    rebuild_artifact: RebuildArtifact | None,
    finding: Finding | None,
) -> bool:
    """这次验证该不该走"按 PoC 自己的产物重建"那条路。

    第一性：重建适配器存在的理由是**通道 A 的判据载体不是仓库产品**，而是一个
    harness 二进制（见 :class:`RebuildArtifact`）。通道 B 的判据载体**就是**
    仓库产品本身，"按 PoC 产物重建"对它无从下手：``poc_dir`` 里放的是触发源码，
    没有 harness —— 于是重建必然失败，而失败会被报成 ``COMPILE_FAILED``。
    那是个纯粹的误判：一个本来能过 ``svc.build`` 验证的通道 B 补丁，会被
    "补丁后重建 PoC 的执行产物失败：… 里没有 harness 源码"判死。

    所以按通道分流，而不是"凡有回调就用"。回调在场只说明这条路**可用**，
    不等于对这条 PoC **适用**。
    """
    return (
        rebuild_artifact is not None
        and finding is not None
        and poc.channel is Channel.A_FUZZING
    )


def _salient(error: str) -> str:
    """编译错误里最该被读到的**第一句**，而不是最后一行。

    编译器的最后一行往往是没有主语的总结（``clang++: error: no input files``、
    ``clang: error: linker command failed with exit code 1``），把真正的
    ``undefined reference to 'shf_iob'`` 压在它前面。所以按**编译器打印的
    顺序**取第一句带 error 标记的行——根因在前、总结在后，这是编译器输出
    的结构，不是巧合。

    不能反过来"先按标记种类挑"（先找所有 ``error:`` 行）：链接失败时
    ``ld: ... undefined reference`` 在前、``clang: error: linker command
    failed`` 在后，按种类挑会稳定地挑中后面那句没用的。与
    ``harness._salient_error`` 同一取舍，理由见那里。
    """
    lines = [line.strip() for line in (error or "").splitlines() if line.strip()]
    if not lines:
        return "（编译器没有输出）"
    for line in lines:
        if any(marker in line for marker in _ERROR_MARKERS):
            return line[-300:]
    return lines[-1][-300:]


def _corroborate(
    verdict: VerificationResult,
    poc: PoCResult,
    finding: Finding,
    patched_root: str,
    replay_poc: ReplayPoC,
    rebuild_artifact: RebuildArtifact,
    opt_level: str,
) -> VerificationResult:
    """在第二个优化档位上重建并重放，确认"不崩"不是编译器让出来的。

    只在判定档位已经判通过之后调用（见 ``verify`` 的复核那一节）。三种返回：

    · 复核也**不**触发 → 把复核写进 ``detail`` 放行，原判据的字段原样保留；
    · 复核**仍然**触发 → 判 ``POC_STILL_TRIGGERS``，话术点名"补丁只在优化后
      有效"——这正是重试循环需要的反馈，否则生成器只会看到一句
      "补丁后不触发"，无从知道自己写错了哪一半；
    · 复核**跑不成**（重建失败、复跑抛异常、返回类型不对）→ 失败关闭。
      第一性：复核的全部意义是"再多一条独立证据"，拿不到证据时唯一诚实的
      结论是"还没有"，而不是"那就当原来的算数"。
    """
    ok, binary, error = rebuild_artifact(poc, finding, patched_root, opt_level)
    if not ok:
        return VerificationResult(
            ok=False,
            failure=PatchFailure.COMPILE_FAILED,
            detail=(
                f"{opt_level} 复核重建失败，无法确认「补丁后不触发」不是编译器"
                f"删掉触发路径的结果：{_salient(error)}"
            ),
            compile_log_ref=verdict.compile_log_ref,
        )
    try:
        replay = replay_poc(poc, patched_binary=binary)
    except Exception as exc:  # The adapter may wrap a sandbox or remote executor.
        return VerificationResult(
            ok=False,
            detail=f"{opt_level} 复核复跑失败：{type(exc).__name__}: {exc}",
            compile_log_ref=verdict.compile_log_ref,
        )
    if not isinstance(replay, PoCReplayResult):
        return VerificationResult(
            ok=False,
            detail=(
                f"{opt_level} 复核复跑器返回类型错误："
                f"期望 PoCReplayResult，实际 {type(replay).__name__}"
            ),
            compile_log_ref=verdict.compile_log_ref,
        )
    if replay.triggered:
        return VerificationResult(
            ok=False,
            failure=PatchFailure.POC_STILL_TRIGGERS,
            detail=(
                f"补丁只在优化后有效：{opt_level} 重建后同一输入仍然触发"
                f"（{replay.detail or '命中原始判据'}）⇒ 补丁没有在源头阻断，"
                "只是让编译器把触发路径删掉了；请把校验放到真正解引用的那一步之前"
            ),
            compile_log_ref=verdict.compile_log_ref,
            error_type=replay.error_type,
            location_check=replay.location_check,
        )
    return VerificationResult(
        ok=True,
        detail=f"{verdict.detail}（并在 {opt_level} 重建下复核：同样不触发）",
        compile_log_ref=verdict.compile_log_ref,
        error_type=verdict.error_type,
        location_check=verdict.location_check,
    )


def _check_built(
    built,
    poc: PoCResult,
    replay_poc: ReplayPoC,
) -> VerificationResult:
    """检查构建结果并复跑 PoC；隔离工作区由调用方保持存活。"""

    if built.status != "ok":
        return VerificationResult(
            ok=False,
            failure=PatchFailure.COMPILE_FAILED,
            detail=(
                f"应用补丁后的构建状态为 {built.status}"
                + (f"（降级到 {built.degraded_to}）" if built.degraded_to else "")
            ),
            compile_log_ref=built.log_ref,
        )
    if not built.binary:
        return VerificationResult(
            ok=False,
            failure=PatchFailure.COMPILE_FAILED,
            detail="构建状态为 ok，但没有可供 PoC 复跑的二进制",
            compile_log_ref=built.log_ref,
        )

    return _check_binary(built.binary, poc, replay_poc, log_ref=built.log_ref)


def _check_binary(
    binary: str,
    poc: PoCResult,
    replay_poc: ReplayPoC,
    *,
    log_ref: ArtifactRef | None = None,
) -> VerificationResult:
    """用原判据复跑一个**已经建出来的**二进制。

    ``_check_built`` 与"按 PoC 自己的 harness 重建产物"那条路（见
    :class:`RebuildArtifact`）在这一步合流：两条路对"补丁算不算修好"的判据
    必须逐字一致，否则同一份补丁换个 PoC 通道就会得到两个结论。

    这里只查"有没有给到路径"，**不查它在不在这个文件系统上**：``svc.build``
    返回的二进制可能活在容器/远端执行器的命名空间里（见
    ``graph.pipeline`` 里 L4 落沙箱的 ``container_path``），在主机的
    ``Path.is_file()`` 下必然为假。把"可达性"当成"构建失败"，会把一整套
    本来能跑的沙箱配置判成编译失败——而那正是本模块最不该产生的误判。
    """
    if not binary:
        return VerificationResult(
            ok=False,
            failure=PatchFailure.COMPILE_FAILED,
            detail="没有可供 PoC 复跑的二进制：（空）",
            compile_log_ref=log_ref,
        )

    try:
        replay = replay_poc(poc, patched_binary=binary)
    except Exception as exc:  # The adapter may wrap a sandbox or remote executor.
        return VerificationResult(
            ok=False,
            detail=f"PoC 复跑失败：{type(exc).__name__}: {exc}",
            compile_log_ref=log_ref,
        )
    if not isinstance(replay, PoCReplayResult):
        return VerificationResult(
            ok=False,
            detail=(
                "PoC 复跑器返回类型错误："
                f"期望 PoCReplayResult，实际 {type(replay).__name__}"
            ),
            compile_log_ref=log_ref,
        )
    # 两个判据分别落到产物里，不合并成一句话：``error_type`` 决定 ok，
    # ``location_check`` 只作复核。合起来写会让读报告的人以为
    # "位置对上了"也是判通过的依据之一 —— 而它恰恰不是。
    if replay.triggered:
        return VerificationResult(
            ok=False,
            failure=PatchFailure.POC_STILL_TRIGGERS,
            detail=replay.detail or "补丁后二次执行仍满足原始 PoC 判据",
            compile_log_ref=log_ref,
            error_type=replay.error_type,
            location_check=replay.location_check,
        )
    return VerificationResult(
        ok=True,
        detail=replay.detail or "补丁后编译通过，原始 PoC 不再触发",
        compile_log_ref=log_ref,
        error_type=replay.error_type,
        location_check=replay.location_check,
    )


def verify_against_official(
    official_patch: str, poc: PoCResult, svc: BuildService, **kw
) -> VerificationResult:
    """用官方修复 commit 当"标准答案"校准验证器。

    第一性：如果双验证器判官方补丁不通过，是<b>验证器错了</b>，
    不是补丁错了。这条校准是验证器正确性的唯一锚点。
    """
    return verify(official_patch, poc, svc, **kw)


def apply_patch(
    patch: str,
    repo_root: str,
    *,
    destination: str | None = None,
    runner: CommandRunner | None = None,
) -> str:
    """在隔离克隆中应用补丁并返回新的源码路径。

    原仓库永远不被修改。调用方显式传入 ``destination`` 时，失败现场会
    保留供排查；默认临时目标在失败时自动清理。成功路径由调用方在使用完
    后删除。补丁先经过 ``git apply --check``，再真正应用。
    """
    if not patch.strip():
        raise PatchApplyError("补丁为空")

    root = Path(repo_root).resolve()
    if not root.is_dir():
        raise PatchApplyError(f"源码目录不存在：{root}")

    command = runner or SubprocessRunner()
    git = command.which("git")
    if not git:
        raise PatchApplyError("找不到 git，无法建立隔离补丁工作区")

    owned_parent: Path | None = None
    if destination is None:
        owned_parent = Path(tempfile.mkdtemp(prefix="ohos-audit-l6-"))
        target = owned_parent / "checkout"
    else:
        target = Path(destination).resolve()
        if target.exists():
            raise PatchApplyError(f"目标路径已存在，拒绝覆盖：{target}")
        target.parent.mkdir(parents=True, exist_ok=True)

    patch_file = target.parent / f".{target.name}.patch"
    try:
        resolved = command.run([git, "-C", str(root), "rev-parse", "HEAD"])
        source_head = (resolved.stdout or "").strip().splitlines()[0] if resolved.ok and resolved.stdout.strip() else ""
        if not source_head:
            raise PatchApplyError("无法解析输入源码目录的 HEAD，拒绝猜测要打补丁的版本")
        cloned = command.run(
            [git, "clone", "--quiet", "--no-hardlinks", str(root), str(target)]
        )
        if not cloned.ok:
            raise PatchApplyError(f"建立隔离克隆失败：{cloned.describe()}")
        if not target.is_dir():
            raise PatchApplyError("git clone 报告成功，但目标目录不存在")
        checked_out = command.run(
            [git, "checkout", "--quiet", "--detach", source_head], cwd=target
        )
        if not checked_out.ok:
            raise PatchApplyError(
                f"隔离克隆无法切到输入目录的 HEAD {source_head}: "
                f"{checked_out.describe()}"
            )

        patch_file.write_text(patch, encoding="utf-8", newline="\n")
        checked = command.run(
            [git, "apply", "--check", "--whitespace=error-all", str(patch_file)],
            cwd=target,
        )
        if not checked.ok:
            raise PatchApplyError(f"补丁预检失败：{checked.describe()}")
        applied = command.run([git, "apply", str(patch_file)], cwd=target)
        if not applied.ok:
            raise PatchApplyError(f"补丁应用失败：{applied.describe()}")
        return str(target)
    except Exception:
        if destination is None and owned_parent is not None:
            shutil.rmtree(owned_parent, ignore_errors=True)
        raise
    finally:
        patch_file.unlink(missing_ok=True)
