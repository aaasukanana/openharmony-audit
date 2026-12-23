"""``core.exec`` 与 ``CommandResult`` 测试。

第一性：``SubprocessRunner`` 是整条降级链的地基，而地基的第一要求不是
"能跑命令"，是"<b>永不抛异常</b>"。L0/L1 的每一次降级判断都建立在
「调用方会拿到一个 CommandResult」之上；这里抛出来，降级链就退化成
异常传播链，而异常传播的终点是整批流水线停摆。

下面这些输入都不是理论推演——``argv`` 来自 ``compile_commands.json``，
那是一份外部输入的文件。
"""

from __future__ import annotations

import sys

import pytest

from ohos_audit.core import CommandResult, CommandRunner, SubprocessRunner

PY = sys.executable


@pytest.fixture
def runner() -> SubprocessRunner:
    return SubprocessRunner()


# ------------------------------------------------------------ 永不抛


@pytest.mark.parametrize(
    ("name", "kwargs"),
    [
        ("argv 里有 NUL 字节", {"argv": ["/bin/echo", "a\x00b"]}),
        ("argv[0] 里有 NUL 字节", {"argv": ["/bin/ec\x00ho", "x"]}),
        ("cwd 里有 NUL 字节", {"argv": ["/bin/echo", "x"], "cwd": "/tmp\x00bad"}),
        ("env 值里有 NUL 字节", {"argv": ["/bin/echo", "x"], "env": {"A": "b\x00c"}}),
        ("timeout 是 inf", {"argv": ["/bin/echo", "x"], "timeout": float("inf")}),
        ("timeout 是 nan", {"argv": ["/bin/echo", "x"], "timeout": float("nan")}),
        (
            "timeout 是 nan 且负数",
            {"argv": ["/bin/echo", "x"], "timeout": -float("nan")},
        ),
        ("timeout 大到溢出", {"argv": ["/bin/echo", "x"], "timeout": 1e308}),
        ("cwd 不存在", {"argv": ["/bin/echo", "x"], "cwd": "/no/such/dir/xyzzy"}),
        ("空 argv", {"argv": []}),
        ("可执行文件不存在", {"argv": ["/no/such/bin/xyzzy", "a"]}),
    ],
)
def test_run_never_raises(runner: SubprocessRunner, name: str, kwargs: dict) -> None:
    """★ 任何输入都只能换来一个 ``CommandResult``，不能是异常。

    第一性：``OSError`` 兜不住这些。``ValueError``（NUL 字节）、
    ``OverflowError``（inf/nan 超时）、``UnicodeEncodeError``（C locale
    下的非 ASCII 参数）都不在 ``OSError`` 的继承线上——
    只 catch ``OSError`` 的实现会让它们一路窜到调用方的循环外。
    """
    try:
        res = runner.run(**kwargs)
    except BaseException as exc:  # noqa: BLE001 - 这条测试就是要抓一切异常
        pytest.fail(f"{name}：run() 抛了 {type(exc).__name__}: {exc}")
    assert isinstance(res, CommandResult)
    assert not res.ok, f"{name}：没能执行的调用不该被判成成功"


def test_bad_arguments_are_not_reported_as_missing_tools(
    runner: SubprocessRunner,
) -> None:
    """★ 参数非法 ≠ 工具没装，两者的话术不能混。

    第一性：``missing`` 的语义是「这台机器没有该能力」，上层据此降档是
    合理的。而参数非法是<b>输入数据坏了</b>——记成 missing 会让报告说
    "该仓库缺少构建工具"，把一条脏数据伪装成一次环境缺失。
    """
    res = runner.run(["/bin/echo", "a\x00b"])
    assert res.missing is False
    assert res.returncode != 0
    assert "参数非法" in res.stderr or "未预期" in res.stderr


def test_missing_tool_is_reported_as_missing(runner: SubprocessRunner) -> None:
    """工具真没装时才是 missing —— 降级链最常见的入口。"""
    res = runner.run(["/no/such/bin/xyzzy"])
    assert res.missing is True
    assert not res.ok


def test_argv_accepts_any_iterable(runner: SubprocessRunner) -> None:
    """``argv`` 先转成 tuple 再交出去，所以生成器/迭代器也吃得下。

    第一性：调用方常常现拼参数表（``[tool, *flags]`` 或生成器表达式），
    在这里拒收只会逼出一堆 ``list(...)`` 样板。

    注意这是<b>运行时的宽容</b>，不是契约：协议上写的是
    ``Sequence[str]``（真实输入永远来自 ``compile_commands.json`` 的数组）。
    传生成器的人会在这里被 mypy 拦下——那是<b>响的</b>，不是静默的：
    他补一个 ``list(...)`` 就对了，而运行时本来也不在乎。
    """
    res = runner.run(iter([PY, "-c", "print('it')"]))  # type: ignore[arg-type]
    assert res.ok
    assert res.stdout.strip() == "it"


# ------------------------------------------------------------ 正常路径


def test_successful_command(runner: SubprocessRunner) -> None:
    res = runner.run([PY, "-c", "print('hi')"])
    assert res.ok
    assert res.stdout.strip() == "hi"
    assert res.returncode == 0


def test_nonzero_exit_is_not_missing(runner: SubprocessRunner) -> None:
    """跑了但失败 ≠ 工具没装：换参数重试仍可能成功，不该被降档。"""
    res = runner.run([PY, "-c", "import sys; sys.stderr.write('diag\\n'); sys.exit(3)"])
    assert res.missing is False
    assert res.returncode == 3
    assert "diag" in res.stderr


def test_timeout_is_not_missing(runner: SubprocessRunner) -> None:
    """超时同理：它跑了，只是没跑完。记成 missing 会误判成"没这个能力"。"""
    res = runner.run([PY, "-c", "import time; time.sleep(30)"], timeout=0.5)
    assert res.missing is False
    assert res.returncode == 124
    assert res.describe()


def test_invalid_utf8_output_does_not_lose_the_run(runner: SubprocessRunner) -> None:
    """一条已经跑完的命令不该因为输出了非法字节而白跑。

    第一性：sanitizer 日志里非法字节很常见，正是最需要那一段输出的时候。
    """
    res = runner.run([PY, "-c", r"import sys; sys.stdout.buffer.write(b'\xff\xfe ok')"])
    assert res.returncode == 0
    assert "ok" in res.stdout


def test_which_finds_and_misses(runner: SubprocessRunner) -> None:
    assert runner.which("definitely-not-a-real-tool-xyzzy") is None
    assert runner.which(PY) is not None


def test_satisfies_the_command_runner_protocol(runner: SubprocessRunner) -> None:
    """``CommandRunner`` 是 runtime_checkable 协议——生产实现要能过 isinstance。"""
    assert isinstance(runner, CommandRunner)


# ------------------------------------------------------------ describe()


def test_describe_does_not_discard_stdout_when_stderr_is_blank() -> None:
    """★ 只有空白的 stderr 不许盖掉 stdout 里的真实诊断。

    第一性：``self.stderr or self.stdout`` 里，一个只含空白的 stderr
    是真值，它会胜出、再 strip 成空串，最后报成"（无输出）"——
    而 stdout 里的那条诊断被丢掉了。降级记录说"无输出"而实际有输出，
    是报告里最坏的一种谎话：它让人不去查。
    """
    res = CommandResult(
        argv=("cc",), returncode=1, stdout="real diagnostic here", stderr="   \n"
    )
    assert "real diagnostic here" in res.describe()


def test_describe_is_bounded() -> None:
    """★ 超长输出必须截断：它会原样进 ``Degradation.error``、进交付报告。

    第一性：编译器/sanitizer 的输出可以是一整行几十万字符
    （超长的模板报错就是这样）。不设上限，报告会从"能看"变成"打不开"。
    """
    res = CommandResult(argv=("cc",), returncode=1, stderr="x" * 2_000_000)
    out = res.describe()
    assert len(out) < 400, f"describe() 产出了 {len(out)} 字符"
    assert "已截断" in out


def test_describe_says_no_output_only_when_there_is_none() -> None:
    assert "无输出" in CommandResult(argv=("cc",), returncode=1).describe()


def test_describe_missing_uses_its_own_wording() -> None:
    """``missing`` 的话术要能自证是"没找到工具"，不能和退出码混。"""
    out = CommandResult(argv=("gn",), missing=True).describe()
    assert "未找到可执行文件" in out
    assert "gn" in out


def test_ok_excludes_missing_even_when_returncode_is_zero() -> None:
    """★ 找不到的可执行文件也会让 returncode 停在默认值 0。

    只看退出码会把「没跑」读成「跑成功了」——这正是本项目最想避免的静默失效。
    """
    assert not CommandResult(argv=("gn",), missing=True).ok
    assert not CommandResult(argv=("gn",), missing=True, returncode=0).ok
    assert CommandResult(argv=("gn",), returncode=0).ok


def test_unstringifiable_argv_entry_is_never_raised(runner: SubprocessRunner) -> None:
    """★ ``str()`` 会调用别人的 ``__str__``，所以它也在 ``try`` 之内。

    第一性：``argv`` 来自 ``compile_commands.json``——一份外部文件。
    "永不抛"的契约如果在这里破一个口，调用方连一个 ``CommandResult``
    都拿不到，降级链直接退化成异常传播。而这条通道最容易被漏掉，
    因为它在函数最上面、看起来只是"把参数规整一下"。
    """

    class Unprintable:
        def __str__(self) -> str:
            raise RuntimeError("__str__ 炸了")

    res = runner.run(["/bin/echo", Unprintable()])  # type: ignore[list-item]
    assert isinstance(res, CommandResult)
    assert not res.ok
    assert not res.missing, "参数问题不是工具没装"
    assert "Unprintable" in res.stderr or "RuntimeError" in res.stderr


def test_empty_iterator_is_treated_as_empty_argv(runner: SubprocessRunner) -> None:
    """空迭代器和空列表一样：工具没得跑，而不是抛出去。

    第一性：生成器没有 ``__len__``，``not argv`` 判不出来——
    这条路径必须由 ``str()`` 之后的那道检查兜住。
    """
    res = runner.run(iter([]))  # type: ignore[arg-type]
    assert isinstance(res, CommandResult)
    assert res.missing
