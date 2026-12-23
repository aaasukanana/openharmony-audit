"""沙箱执行 —— 先于一切功能实现。

PoC 是攻击代码，隔离失效是安全事故，不是 bug。所以这里在任何 PoC 逻辑之前就位。
"""

from __future__ import annotations

import shutil
import subprocess
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Protocol, runtime_checkable

from ohos_audit.core import Base, SandboxError, StepContext, instrument

#: 无容器运行时时本地执行的降级标记。默认禁止，见 L4Config.allow_local_execution。
FALLBACK_LOCAL_EXEC = "sandbox_local_exec"
IMPACT_LOCAL_EXEC = "PoC 未在隔离容器中执行，隔离强度下降；该结论仅作开发自测，不用于交付"

#: 沙箱的强制约束。任何一条放宽都要有明确理由并写进报告。
DEFAULT_LIMITS = {
    "network": "none",      # 攻击代码绝不能联网
    "read_only": True,      # 根文件系统只读
    "pids_limit": 256,
    "memory": "2g",
    "cpus": "2",
    "timeout_s": 30,
}

_OOM_EXIT = 137


class SandboxResult(Base):
    stdout: str = ""
    stderr: str = ""
    exit_code: int = -1
    timed_out: bool = False
    oom: bool = False
    image_digest: str = ""


@runtime_checkable
class Executor(Protocol):
    """执行接缝。测试注入假实现，从而不依赖容器。"""

    def run(self, argv: Sequence[str], *, timeout_s: int) -> SandboxResult: ...


class SubprocessExecutor:
    """真实执行器：一切都走子进程 + 硬超时。"""

    def run(self, argv: Sequence[str], *, timeout_s: int) -> SandboxResult:
        try:
            proc = subprocess.run(
                list(argv), capture_output=True, text=True,
                timeout=timeout_s, check=False, errors="replace",
            )
        except subprocess.TimeoutExpired as e:
            # 超时是按设计返回结果，不抛异常：挂死本身就是要判定的现象
            return SandboxResult(
                stdout=_text(e.stdout), stderr=_text(e.stderr), timed_out=True
            )
        except FileNotFoundError as e:
            raise SandboxError(f"执行失败：找不到 {argv[0]}") from e
        return SandboxResult(
            stdout=proc.stdout,
            stderr=proc.stderr,
            exit_code=proc.returncode,
            oom=proc.returncode == _OOM_EXIT,
        )


def find_runtime() -> str | None:
    return shutil.which("podman") or shutil.which("docker")


def sanitizer_env(symbolizer_path: str) -> dict[str, str]:
    """执行 harness 时注入 sanitizer 运行时的环境变量。

    第一性：判据是"崩在预期的 sink 上"，而它要求 ASan 报告里出现
    ``func:line``。ASan 自己**不带**符号化器 —— 拿不到外部 llvm-symbolizer
    时，栈帧只剩 ``#0 0x... (/out/harness+0x...)``，``parse_sanitizer_output``
    于是只能返回一个没有函数名、没有行号的残缺签名（G5）。这份残缺签名还有
    第二重后果：没有符号时，**不同的崩溃点长得一模一样**，稳定性判定
    （``poc_stable_runs``）随之失去意义。

    只钉 ``ASAN_SYMBOLIZER_PATH`` 还不够 —— 镜像里若有人给了个
    ``symbolize=0`` 的 ``__asan_default_options``，命令行这一层是唯一能覆盖
    它的地方，所以 ``ASAN_OPTIONS`` / ``UBSAN_OPTIONS`` 一并显式写上。

    留空 ``symbolizer_path`` 时返回空表：那是"镜像自己保证符号化"的部署，
    此时解析侧（``Signature.symbolized``）仍会把没符号的签名标出来。
    """
    if not symbolizer_path:
        return {}
    return {
        "ASAN_SYMBOLIZER_PATH": symbolizer_path,
        "ASAN_OPTIONS": "symbolize=1",
        "UBSAN_OPTIONS": "symbolize=1",
    }


def container_path(
    path: str, image: str, workdir: str | Path | None = None
) -> str:
    """宿主路径 → 容器内路径。

    ``workdir`` 挂载在 ``/work``，所以它之下的路径按<b>相对路径</b>映射，
    保留子目录结构；之外的一律退化为文件名。

    本地执行（无镜像）时原样返回 —— 换算错了会变成"文件不存在"，
    而"文件不存在"看起来和"没触发"一模一样。
    """
    if not image:
        return str(path)
    resolved = Path(path).resolve()
    if workdir:
        mount = Path(workdir).resolve()
        if resolved == mount:
            return "/work"
        if resolved.is_relative_to(mount):
            return f"/work/{resolved.relative_to(mount)}"
    return f"/work/{resolved.name}"


def container_argv(
    runtime: str,
    image: str,
    binary: str,
    args: Sequence[str] = (),
    *,
    workdir: str | None = None,
    writable: bool = False,
    limits: dict | None = None,
    extra_mounts: Sequence[tuple[str, str]] = (),
    env: Mapping[str, str] | None = None,
) -> list[str]:
    """拼装容器命令行。

    ``writable`` 只作用于挂载进去的工作目录（fuzzer 要写 crash 产物），
    根文件系统恒为只读。

    ``extra_mounts`` 是 ``(宿主目录, 容器内路径)`` 列表，一律**只读**挂载。
    容器内编译需要它：harness 得 ``#include`` 到工作目录之外的仓库源码，
    而只读是这类挂载唯一需要的能力——编译器只读源码，产物写回工作目录。

    ``env`` 逐个变成 ``--env K=V``。第一性：容器内**看不见宿主环境**，
    而 sanitizer 运行时只从环境变量认符号化器路径 —— 不显式传进去，
      镜像里装没装 llvm-symbolizer 就成了一件靠 PATH 运气的事。
    """
    lim = limits or DEFAULT_LIMITS
    argv = [
        runtime, "run", "--rm",
        f"--network={lim['network']}",
        "--read-only" if lim["read_only"] else "--read-write",
        f"--pids-limit={lim['pids_limit']}",
        f"--memory={lim['memory']}",
        f"--cpus={lim['cpus']}",
        "--tmpfs=/tmp:rw,size=64m",
    ]
    for key, value in (env or {}).items():
        argv += ["--env", f"{key}={value}"]
    if workdir:
        argv += ["-v", f"{Path(workdir).resolve()}:/work:{'rw' if writable else 'ro'}",
                 "-w", "/work"]
    for host, guest in extra_mounts:
        argv += ["-v", f"{Path(host).resolve()}:{guest}:ro"]
    return [*argv, image, binary, *args]


@instrument("L4", "sandbox_run")
def run_in_sandbox(
    ctx: StepContext,
    image: str,
    binary: str,
    args: list[str] | None = None,
    *,
    timeout_s: int | None = None,
    workdir: str | None = None,
    writable: bool = False,
    executor: Executor | None = None,
    extra_mounts: Sequence[tuple[str, str]] = (),
    env: Mapping[str, str] | None = None,
) -> SandboxResult:
    """在隔离容器中执行。没有容器运行时且未显式放行时<b>拒绝执行</b>。

    容器分支**总是**注入 :func:`sanitizer_env`（``ctx.cfg.l4.symbolizer_path``），
    调用方可再用 ``env`` 追加/覆盖。放在这里而不是各调用点：符号化器路径是
    "执行 harness"这件事的固有前提，靠调用方自觉，早晚会有一个执行点漏掉 ——
    而漏掉的表现正是"签名没有函数名"这种看不出成因的残缺（G5）。
    对非 sanitizer 命令（``sh -c`` 探针、容器内编译）这些变量是无害的。
    """
    argv_args = list(args or [])
    timeout = timeout_s or ctx.cfg.l4.sandbox_timeout_s
    run = (executor or SubprocessExecutor()).run

    runtime = find_runtime()
    if image and runtime:
        container_env = {**sanitizer_env(ctx.cfg.l4.symbolizer_path), **(env or {})}
        return run(
            container_argv(runtime, image, binary, argv_args,
                           workdir=workdir, writable=writable,
                           extra_mounts=extra_mounts, env=container_env),
            timeout_s=timeout,
        )

    if not ctx.cfg.l4.allow_local_execution:
        # 区分两种原因：报成"没有运行时"会把排查方向带偏
        reason = (
            "未配置沙箱镜像（l4.sandbox_image）"
            if not image
            else "找不到容器运行时（podman/docker）"
        )
        raise SandboxError(f"{reason}，且未放行本地执行。拒绝在宿主机上跑攻击代码。")

    ctx.degradations.record(
        error=f"no container runtime, image={image or 'none'}",
        fallback=FALLBACK_LOCAL_EXEC,
        impact=IMPACT_LOCAL_EXEC,
    )
    return run([binary, *argv_args], timeout_s=timeout)


#: 自检探针：联网成功打 NET_OK，写根目录成功打 FS_OK。两者都不该出现。
_PROBE = (
    "wget -q -O /dev/null -T 3 http://1.1.1.1 && echo NET_OK; "
    "touch /probe_write && echo FS_OK; "
    "echo PROBE_DONE"
)


def assert_isolated(
    ctx: StepContext, image: str, *, executor: Executor | None = None
) -> SandboxResult:
    """自检：确认隔离确实生效。CI 里对每个镜像跑一次。

    完成判据：沙箱内的程序尝试访问网络、写宿主文件系统，全部失败。
    """
    result = run_in_sandbox(
        ctx, image, "/bin/sh", ["-c", _PROBE], executor=executor
    )
    leaked = [m for m in ("NET_OK", "FS_OK") if m in result.stdout]
    if leaked:
        raise SandboxError(f"隔离失效：{' / '.join(leaked)} 在沙箱内成功（镜像 {image}）")
    if "PROBE_DONE" not in result.stdout:
        raise SandboxError(
            f"隔离自检未执行（镜像起不来或没有 sh）：{result.stderr[-300:]}"
        )
    return result


def _text(raw: bytes | str | None) -> str:
    if raw is None:
        return ""
    return raw if isinstance(raw, str) else raw.decode("utf-8", errors="replace")
