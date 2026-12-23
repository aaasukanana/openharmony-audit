"""外部命令的真实实现 —— ``SubprocessRunner``。

第一性：这是整条降级链的<b>地基</b>，而地基的第一要求不是"能跑命令"，
是"<b>永不抛异常</b>"。

L0/L1 的每一次降级判断都建立在「调用方会拿到一个 CommandResult」之上。
只要这里抛出来，降级链就退化成异常传播链，而异常传播的终点是
整批流水线停摆——偏偏这正是「工具没装」这种常态最不该导致的后果。
一台没装 gn/ninja/codeql 的评分机上，正确的行为是「记一条降级、
换一档继续跑」，不是「炸掉」。

所以本模块把异常都转成结果：

  · ``FileNotFoundError``      → ``missing=True``（工具没装）
  · ``TimeoutExpired``         → 非 0 退出码（跑了但没跑完）
  · 其他 ``OSError``（无执行权限、参数过长等）→ ``missing=True``
  · 参数本身非法（``ValueError`` / ``OverflowError`` / ``UnicodeError``）
    → 非 0 退出码，**不**记 ``missing``

最后那条要靠一个兜底的 ``except Exception`` 保证；它不是偷懒，
是契约本身的要求——"永不抛"只能由"接住一切"来实现。

为什么"参数非法"不能并进 ``missing``：``missing`` 的语义是
「这台机器没有该能力」，上层据此降档是**合理**的。而参数非法是
**输入数据坏了**——记成 missing 会让报告说"该仓库缺少构建工具",
把一条脏数据伪装成一次环境缺失。两者都必须不抛，但话术不能混。

参数非法的来源不是理论推演：``argv`` 来自 ``compile_commands.json``，
那是一份**外部输入**的文件，里面的 NUL 字节会让 ``subprocess`` 抛
``ValueError``；``timeout=inf`` 抛 ``OverflowError``；C locale 下
``text=True`` 传非 ASCII 参数抛 ``UnicodeEncodeError``。这三条都在
``OSError`` 之外——只 catch ``OSError`` 的实现会让它们一路窜到
``_collect`` 的循环外，于是整批 L1 停摆，而不是这一条命令记降级。

``stdout`` / ``stderr`` 一律按文本取，解码错误用替换字符兜住：
一条已经跑完的命令不该因为输出了非法字节而白跑，
而那种字节在 sanitizer 日志里很常见。
"""

from __future__ import annotations

import shutil
import subprocess
from collections.abc import Sequence
from pathlib import Path

from .schemas import CommandResult

#: 超时用的退出码。取 ``timeout(1)`` 的约定值 124，
#: 这样 ``describe()`` 里的"退出码 124"对读过 coreutils 的人是自明的，
#: 也不会和「进程自己返回 124」混淆成一件需要解释的事。
_TIMEOUT_RC = 124

#: 参数非法时的退出码。取 shell 的 126（"找到了但执行不了"），
#: 与 124（超时）区分开：读报告的人能一眼看出这条命令
#: <b>根本没跑起来</b>，不是跑了之后失败。
_BAD_ARGS_RC = 126


class SubprocessRunner:
    """``CommandRunner`` 的生产实现。

    零参可构造：调用方到处写 ``runner or SubprocessRunner()``，
    多一个必填参数就会让这个默认值没法用。
    """

    def which(self, name: str) -> str | None:
        """工具在不在 ``PATH`` 上。

        直接转 ``shutil.which``：它已经处理了 PATHEXT、可执行位、
        以及 Windows 上的 ``.exe`` 后缀，自己重写一遍只会更差。
        """
        return shutil.which(name)

    def run(
        self,
        argv: Sequence[str],
        *,
        cwd: str | Path | None = None,
        timeout: float | None = None,
        env: dict[str, str] | None = None,
    ) -> CommandResult:
        """跑一条命令。**本方法不抛异常** —— 失败一律编码进返回值。

        空 ``argv`` 单独挡一道：``subprocess`` 对空参数表抛
        ``IndexError``，那是唯一一条会漏过下面几个 ``except`` 的路径。

        ``argv`` 的字符串化也在 ``try`` 之内：``str(a)`` 会调用对象自己的
        ``__str__``，那是别人的代码，抛不抛不由这里决定。放在外面等于
        在"永不抛"的门口留了一条没上锁的通道，而门口那条恰恰是最不该
        漏的——调用方还没拿到任何返回值。
        """
        if not argv:
            return CommandResult(argv=(), missing=True)
        # 先占位：``str(a)`` 若抛，下面的 ``except`` 里还要用 ``args``。
        args: tuple[str, ...] = ()
        try:
            args = tuple(str(a) for a in argv)
            if not args:
                return CommandResult(argv=(), missing=True)
            proc = subprocess.run(  # noqa: S603
                list(args),
                cwd=str(cwd) if cwd is not None else None,
                timeout=timeout,
                env=env,
                capture_output=True,
                text=True,
                errors="replace",
                check=False,
            )
        except FileNotFoundError:
            # PATH 上没有这个工具 —— 降级链最常见的入口。
            return CommandResult(argv=args, missing=True)
        except subprocess.TimeoutExpired as exc:
            # 超时不是"工具不存在"：它跑了，只是没跑完。
            # 记成 missing 会让上层以为「这台机器没有该能力」而错误降档。
            stderr = _as_text(exc.stderr) or f"超时（{timeout}s 未结束）"
            return CommandResult(
                argv=args,
                returncode=_TIMEOUT_RC,
                stdout=_as_text(exc.stdout),
                stderr=stderr,
            )
        except OSError as exc:
            # 无执行权限、参数表过长、cwd 不存在等。
            # 归到 missing 侧：调用方对这类情况的处理与"没装工具"相同——
            # 重试同一条命令不会有不同结果。
            return CommandResult(argv=args, missing=True, stderr=str(exc))
        except (ValueError, OverflowError, UnicodeError) as exc:
            # 参数本身非法：argv/cwd/env 含 NUL 字节（ValueError）、
            # timeout 是 inf/nan（OverflowError / ValueError）、
            # C locale 下传了非 ASCII 参数（UnicodeEncodeError）。
            # 重试多少次都一样，但**不**记 missing —— 见模块注释。
            return CommandResult(
                argv=args,
                returncode=_BAD_ARGS_RC,
                stderr=f"命令未运行，参数非法：{type(exc).__name__}: {exc}",
            )
        except Exception as exc:
            # 兜底。契约是"永不抛"，而"永不抛"只能由"接住一切"实现，
            # 所以这个宽 catch 是<b>设计</b>而不是图省事。
            # 走到这里说明遇到了没预料到的异常类型；仍要变成一条
            # 可记录的失败，而不是让整批流水线在这里停摆。
            return CommandResult(
                argv=args,
                returncode=_BAD_ARGS_RC,
                stderr=f"命令未运行，未预期的错误：{type(exc).__name__}: {exc}",
            )
        return CommandResult(
            argv=args,
            returncode=proc.returncode,
            stdout=proc.stdout or "",
            stderr=proc.stderr or "",
        )


def _as_text(raw: bytes | str | None) -> str:
    """把 ``TimeoutExpired`` 带回来的部分输出统一成文本。

    它是少见的「类型取决于调用参数」的字段：``text=True`` 时是 str，
    超时提前返回时可能仍是 bytes。这里两种都认，省得调用方判类型。
    """
    if raw is None:
        return ""
    if isinstance(raw, bytes):
        return raw.decode("utf-8", errors="replace")
    return raw
