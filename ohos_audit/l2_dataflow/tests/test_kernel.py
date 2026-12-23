"""内核静态分析路径（#14）—— smatch / Coccinelle。

不依赖真的装了 smatch/spatch：``CommandRunner`` 协议就是为了让这条路径
在没有内核工具链的机器上也能被端到端测出来。测的要点不是"能跑"，而是
<b>缺工具时零命中和未分析可区分</b>——这正是它此前缺失的原因。
"""

from __future__ import annotations

import pytest

from ohos_audit.core import (
    FALLBACK_KERNEL_TOOL_MISSING,
    CommandResult,
    Config,
    RunContext,
    Severity,
    StepContext,
    Workspace,
)
from ohos_audit.l2_dataflow.kernel import (
    COCCINELLE_RULES,
    KERNEL_RULES_DIR,
    analyze_kernel,
    classify_smatch,
    parse_coccinelle,
    parse_smatch,
)


class FakeRunner:
    """按预置脚本回话的 Runner（与 L0/L1 测试同构）。"""

    def __init__(self, *, present: set[str] | None = None,
                 responses: dict[str, CommandResult] | None = None) -> None:
        self.present = set(present or set())
        self.responses = responses or {}
        self.calls: list[tuple[str, ...]] = []

    def which(self, name: str) -> str | None:
        return f"/fake/bin/{name}" if name in self.present else None

    def run(self, argv, *, cwd=None, timeout=None, env=None) -> CommandResult:  # noqa: ANN001, ARG002
        argv = tuple(str(a) for a in argv)
        self.calls.append(argv)
        if argv and argv[0] not in self.present:
            return CommandResult(argv=argv, missing=True)
        return self.responses.get(
            argv[0] if argv else "", CommandResult(argv=argv, returncode=0)
        )


@pytest.fixture
def ctx(tmp_path) -> StepContext:
    ws = Workspace.create(tmp_path, run_id="l2-kernel-test")
    run = RunContext(repos=["kernel_linux_5.10"], targets=["arm64"])
    return StepContext.create(Config(), run, ws)


# ---------------------------------------------------------------- 归类

@pytest.mark.parametrize(
    ("msg", "rule_id", "cwe"),
    [
        ("possible memory leak of 'buf'", "OHOS-KERNEL-SMATCH-LEAK", "CWE-401"),
        ("variable dereferenced before check 'x'", "OHOS-KERNEL-SMATCH-NULL", "CWE-476"),
        ("double free of 'p'", "OHOS-KERNEL-SMATCH-DFREE", "CWE-415"),
        ("use after free of 'obj'", "OHOS-KERNEL-SMATCH-UAF", "CWE-416"),
        ("buffer overflow in foo()", "OHOS-KERNEL-SMATCH-OOB", "CWE-125"),
        ("integer overflow", "OHOS-KERNEL-SMATCH-INT", "CWE-190"),
        # 未知说法不猜 CWE —— 猜一个会让它走错验证通道
        ("something entirely odd", "OHOS-KERNEL-SMATCH", ""),
    ],
)
def test_classify_smatch(msg, rule_id, cwe) -> None:
    assert classify_smatch(msg) == (rule_id, cwe)


def test_integer_overflow_not_misread_as_buffer_overflow() -> None:
    """缓冲区溢出的关键词比整数溢出宽，顺序反了就会归错 CWE。"""
    assert classify_smatch("buffer overflow")[1] == "CWE-125"
    assert classify_smatch("integer overflow")[1] == "CWE-190"


# ---------------------------------------------------------------- 解析

SMATCH_OUT = """\
drivers/net/foo.c:42 bar() warn: possible memory leak of 'skb'
drivers/net/foo.c:88 baz() error: variable dereferenced before check 'cfg'
some unrelated progress line
drivers/net/foo.c:42 bar() warn: possible memory leak of 'skb'
"""


def test_parse_smatch_finds_and_dedups() -> None:
    findings = parse_smatch(SMATCH_OUT, "kernel_linux_5.10")
    assert [(f.sink.file, f.sink.line, f.sink.func) for f in findings] == [
        ("drivers/net/foo.c", 42, "bar"),
        ("drivers/net/foo.c", 88, "baz"),
    ]
    assert [f.cwe for f in findings] == ["CWE-401", "CWE-476"]
    assert [f.severity for f in findings] == [Severity.MEDIUM, Severity.HIGH]
    # 内核 finding 没有污点路径 —— 标成完整会让 L3 顺着空 path 去取上下文
    assert all(f.path_complete is False for f in findings)
    assert all(f.query_id.startswith("OHOS-KERNEL-") for f in findings)


SPATCH_OUT = """\
diff -u -p a/drivers/net/foo.c b/drivers/net/foo.c
--- a/drivers/net/foo.c
+++ b/drivers/net/foo.c
@@ -37,6 +37,8 @@ static int foo(void)
 copy_from_user(dst, src, n);
@@ -90,4 +92,6 @@ static int bar(void)
 copy_from_user(dst, src, n);
"""


def test_parse_coccinelle_one_finding_per_hunk() -> None:
    findings = parse_coccinelle(SPATCH_OUT, "kernel_linux_5.10", "OHOS-KERNEL-USER-COPY", "CWE-20")
    assert [(f.sink.file, f.sink.line) for f in findings] == [
        ("drivers/net/foo.c", 37),
        ("drivers/net/foo.c", 92),
    ]
    assert all(f.query_id == "OHOS-KERNEL-USER-COPY" for f in findings)
    assert all(f.cwe == "CWE-20" for f in findings)


def test_parse_coccinelle_ignores_hunks_before_any_file_header() -> None:
    assert parse_coccinelle("@@ -1,1 +1,1 @@\n", "r", "q", "CWE-20") == []


# ---------------------------------------------------------------- 执行

def test_analyze_kernel_parses_both_tools(ctx, tmp_path) -> None:
    runner = FakeRunner(
        present={"smatch", "spatch"},
        responses={
            "smatch": CommandResult(argv=("smatch",), returncode=2, stdout=SMATCH_OUT),
            "spatch": CommandResult(argv=("spatch",), returncode=0, stdout=SPATCH_OUT),
        },
    )
    findings = analyze_kernel(ctx, "kernel_linux_5.10", runner, source_root=str(tmp_path))

    assert {f.query_id for f in findings} == {
        "OHOS-KERNEL-SMATCH-LEAK",
        "OHOS-KERNEL-SMATCH-NULL",
        "OHOS-KERNEL-USER-COPY",
    }
    # spatch 必须拿到规则文件；smatch 必须拿到完整路径
    smatch_argv = next(c for c in runner.calls if c[0] == "smatch")
    assert "--full-path" in smatch_argv
    spatch_argv = next(c for c in runner.calls if c[0] == "spatch")
    assert "--sp-file" in spatch_argv
    assert any(str(KERNEL_RULES_DIR) in a for a in spatch_argv)
    assert not ctx.degradations.items


def test_analyze_kernel_missing_tools_records_named_degradation(ctx, tmp_path) -> None:
    """★ 缺工具必须留痕：否则"未分析"会被报告读成"没有漏洞"。"""
    runner = FakeRunner(present=set())
    findings = analyze_kernel(ctx, "kernel_linux_5.10", runner, source_root=str(tmp_path))

    assert findings == []
    items = ctx.degradations.items
    assert [d.fallback for d in items] == [FALLBACK_KERNEL_TOOL_MISSING] * 2
    assert {d.repo for d in items} == {"kernel_linux_5.10"}
    assert all("未经分析" in d.impact for d in items)


def test_analyze_kernel_partial_tool_presence(ctx, tmp_path) -> None:
    """只装了 smatch：仍产 smatch 结果，并为 spatch 记一条降级。"""
    runner = FakeRunner(
        present={"smatch"},
        responses={"smatch": CommandResult(argv=("smatch",), returncode=0, stdout=SMATCH_OUT)},
    )
    findings = analyze_kernel(ctx, "kernel_linux_5.10", runner, source_root=str(tmp_path))

    assert findings
    assert [d.fallback for d in ctx.degradations.items] == [FALLBACK_KERNEL_TOOL_MISSING]
    assert "spatch" in ctx.degradations.items[0].error


def test_analyze_kernel_empty_source_root_is_noop(ctx) -> None:
    """空 source_root 绝不落到工具手里 —— 那会让它扫描当前目录。"""
    runner = FakeRunner(present={"smatch", "spatch"})
    assert analyze_kernel(ctx, "kernel_linux_5.10", runner, source_root="") == []
    assert runner.calls == []
    assert not ctx.degradations.items


def test_coccinelle_rule_files_shipped() -> None:
    """规则文件随包发布 —— 缺了就是打包错误，不是环境缺失。"""
    for _rule_id, _cwe, filename in COCCINELLE_RULES:
        assert (KERNEL_RULES_DIR / filename).is_file()
