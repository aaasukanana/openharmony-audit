"""内核 / 驱动仓的静态分析路径 —— smatch 与 Coccinelle。

第一性：内核仓不是"难一点的目标"，而是<b>换了一套验证手段的目标</b>。
CodeQL 要在内核态追跨过程数据流，得有内核构建产出（本工具不建），
所以把内核仓硬塞进 CodeQL 只会产出走不通的路径，再到 L4 被显式放弃——
整条链上没有一个环节说得出"这个仓到底分析过没有"。

本模块给它一条名实相符的路径：内核社区自己在用的 smatch 与
Coccinelle（``scripts/coccicheck``）。规则以 CWE 映射落地，
产出与 CodeQL 同构的 ``Finding``，因此 L3 之后的下游一行都不用改。

工具不在 PATH 上时逐件记 ``kernel_tool_missing``：
内核仓的"零命中"必须能区分为「分析过、确实没有」与「根本没分析」，
否则报告里的覆盖率是把未分析仓当成干净仓算出来的。
"""

from __future__ import annotations

import re
from pathlib import Path

from ohos_audit.core import (
    FALLBACK_KERNEL_TOOL_MISSING,
    IMPACT_KERNEL_TOOL_MISSING,
    CommandRunner,
    Finding,
    Loc,
    Severity,
    StepContext,
    SubprocessRunner,
    instrument,
)

from .sarif import finding_id

# ---------------------------------------------------------------- 规则表

#: smatch 输出里 ``warn: <msg>`` 的关键词 → (rule_id, cwe)。
#:
#: 顺序即优先级：smatch 的告警是自然语言，必须<b>先匹配更具体的说法</b>。
#: 把 "overflow" 放在 "buffer overflow" 前面，缓冲区溢出就会被算成整数溢出，
#: 于是 CWE 归错、通道也跟着分错——这类错误不会报错，只会让报告里的
#: CWE 分布慢慢偏离真实值。
SMATCH_CHECKS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("OHOS-KERNEL-SMATCH-DFREE", "CWE-415", ("double free",)),
    ("OHOS-KERNEL-SMATCH-UAF", "CWE-416", ("use after free", "use-after-free")),
    ("OHOS-KERNEL-SMATCH-UNINIT", "CWE-457", ("uninitialized", "uninitialised")),
    ("OHOS-KERNEL-SMATCH-LEAK", "CWE-401", ("memory leak", "leak of")),
    (
        "OHOS-KERNEL-SMATCH-OOB",
        "CWE-125",
        ("buffer overflow", "out of bounds", "array index", "beyond the end"),
    ),
    ("OHOS-KERNEL-SMATCH-INT", "CWE-190", ("integer overflow", "truncat")),
    (
        "OHOS-KERNEL-SMATCH-NULL",
        "CWE-476",
        ("null pointer", "dereferenced before check", "passing null", "null deref"),
    ),
    (
        "OHOS-KERNEL-SMATCH-USER",
        "CWE-20",
        ("user data", "user-controlled", "copy_from_user", "user controlled"),
    ),
    ("OHOS-KERNEL-SMATCH-LOCK", "CWE-667", ("sleeping function", "lock held")),
)

#: 归不进任何已知类别的 smatch 告警。<b>刻意不给 CWE</b>：
#: 猜一个 CWE 会让它进 L4 的通道分派并走错验证手段，
#: 而空 CWE 在下游会保守地走通道 B 并留在报告里等人工归类。
SMATCH_DEFAULT_RULE = "OHOS-KERNEL-SMATCH"
SMATCH_DEFAULT_CWE = ""

#: 严重级偏高的 CWE：内存写坏 / 释放类，评审要优先看。
_HIGH_CWES = frozenset({"CWE-787", "CWE-416", "CWE-415", "CWE-120", "CWE-190"})

# ---------------------------------------------------------------- smatch 解析

#: ``path:line [func()] {warn,error,info}: message``。
#: 行号后的 ``func()`` 在 smatch 的输出里可缺（有的检查不带），
#: 所以整个函数名段是可选的。
_SMATCH_LINE = re.compile(
    r"^(?P<file>.+?):(?P<line>\d+)(?::\d+)?"
    r"\s*(?:(?P<func>[A-Za-z_]\w*)\(\))?"
    r"\s*(?P<level>warn|error|info):\s*(?P<msg>.*)$"
)

_LEVEL_SEVERITY = {
    "error": Severity.HIGH,
    "warn": Severity.MEDIUM,
    "info": Severity.LOW,
}


def classify_smatch(msg: str) -> tuple[str, str]:
    """把 smatch 的一句话告警归到 (rule_id, cwe)。

    >>> classify_smatch("possible memory leak of 'buf'")
    ('OHOS-KERNEL-SMATCH-LEAK', 'CWE-401')
    >>> classify_smatch("something odd happened")[1]
    ''
    """
    low = msg.lower()
    for rule_id, cwe, keywords in SMATCH_CHECKS:
        if any(k in low for k in keywords):
            return rule_id, cwe
    return SMATCH_DEFAULT_RULE, SMATCH_DEFAULT_CWE


def parse_smatch(stdout: str, repo: str) -> list[Finding]:
    """把 smatch 的 stdout 展开成 Finding。

    只收有物理位置的告警：没有位置的告警既进不了 L3 的上下文选择，
    也进不了报告，留着只会让"命中数"虚高。
    """
    findings: list[Finding] = []
    for raw in stdout.splitlines():
        m = _SMATCH_LINE.match(raw.strip())
        if m is None:
            continue
        rule_id, cwe = classify_smatch(m.group("msg"))
        sink = Loc(file=m.group("file"), line=int(m.group("line")), func=m.group("func") or "")
        findings.append(
            _make_finding(repo, sink, rule_id=rule_id, cwe=cwe,
                          severity=_LEVEL_SEVERITY.get(m.group("level"), Severity.MEDIUM))
        )
    return _dedup(findings)


# ------------------------------------------------------------ Coccinelle 解析

#: spatch 的输出是 unified diff（内核 coccicheck 读的就是它）。
#: 目标文件取 ``+++ b/<path>`` 那一行，命中位置取紧随其后的
#: ``@@ -a,b +c,d @@`` 里<b>新文件</b>的起始行。
_SPATCH_FILE = re.compile(r"^\+\+\+\s+(?:b/)?(?P<file>\S+)")
_SPATCH_HUNK = re.compile(r"^@@\s+-\d+(?:,\d+)?\s+\+(?P<line>\d+)(?:,\d+)?\s+@@")


def parse_coccinelle(stdout: str, repo: str, rule_id: str, cwe: str) -> list[Finding]:
    """把 spatch 的 diff 输出展开成 Finding（每条 hunk 一条）。"""
    findings: list[Finding] = []
    current: str | None = None
    for raw in stdout.splitlines():
        f = _SPATCH_FILE.match(raw)
        if f is not None:
            current = f.group("file")
            continue
        h = _SPATCH_HUNK.match(raw)
        if h is None or current is None:
            continue
        sink = Loc(file=current, line=int(h.group("line")))
        findings.append(
            _make_finding(repo, sink, rule_id=rule_id, cwe=cwe, severity=Severity.MEDIUM)
        )
    return _dedup(findings)


# ---------------------------------------------------------------- 执行

#: spatch 规则文件所在目录。规则随代码走，不依赖运行环境里预装什么。
KERNEL_RULES_DIR = Path(__file__).parent / "kernel_rules"

#: (rule_id, cwe, .cocci 文件名)。每条规则一次 spatch 调用，
#: 调用与规则一一对应，所以输出不需要自带规则标识（spatch 也不给）。
COCCINELLE_RULES: tuple[tuple[str, str, str], ...] = (
    ("OHOS-KERNEL-USER-COPY", "CWE-20", "OHOS-KERNEL-USER-COPY.cocci"),
)


def _make_finding(
    repo: str,
    sink: Loc,
    *,
    rule_id: str,
    cwe: str,
    severity: Severity,
) -> Finding:
    """内核 finding 的统一构造。

    ``path_complete=False`` 是<b>诚实</b>而非保守：smatch/Coccinelle 报的是
    单点，没有污点路径。标成完整会让 L3 以为能顺着 path 取上下文，
    取到的却是空的——那时它只能猜。
    """
    return Finding(
        finding_id=finding_id(repo, sink.file, sink.line, rule_id),
        repo=repo,
        query_id=rule_id,
        cwe=cwe,
        source=sink,
        sink=sink,
        path=[sink],
        severity=severity,
        tier="breadth",
        path_complete=False,
    )


def _dedup(findings: list[Finding]) -> list[Finding]:
    """同一 (file, line, rule) 只留一条 — smatch 会对一处代码报多遍。"""
    best: dict[str, Finding] = {}
    for f in findings:
        best.setdefault(f.finding_id, f)
    return list(best.values())


def _missing(log, tool: str, repo: str) -> None:
    log.record(
        error=f"PATH 上没有内核静态分析工具 {tool}",
        fallback=FALLBACK_KERNEL_TOOL_MISSING,
        impact=IMPACT_KERNEL_TOOL_MISSING,
        repo=repo,
        stage=f"kernel_{tool}",
    )


@instrument("L2", "kernel_analyze")
def analyze_kernel(
    ctx: StepContext,
    repo: str,
    runner: CommandRunner | None = None,
    *,
    source_root: str,
    log=None,
) -> list[Finding]:
    """内核/驱动仓的静态分析。缺工具时记降级、返回已得到的部分。

    ``source_root`` 为空时直接返回空集：smatch/Coccinelle 对空路径会
    扫描<b>当前工作目录</b>，产出的是对项目自身代码的"发现"——
    比零命中危险得多，因为它看起来像查到了。这与 ``database.py`` 对
    ``--source-root=`` 的处理是同一条纪律。
    """
    log = log if log is not None else ctx.degradations
    if not source_root.strip():
        return []
    runner = runner or SubprocessRunner()
    timeout = ctx.cfg.l1.build_timeout_s
    findings = _run_smatch(repo, runner, source_root, timeout, log)
    findings.extend(_run_coccinelle(repo, runner, source_root, timeout, log))
    return findings


def _run_smatch(repo, runner, source_root, timeout, log) -> list[Finding]:
    if runner.which("smatch") is None:
        _missing(log, "smatch", repo)
        return []
    res = runner.run(
        ["smatch", "--full-path", source_root], cwd=source_root, timeout=timeout
    )
    if res.missing:
        _missing(log, "smatch", repo)
        return []
    # 有告警时 smatch 的退出码非 0 是正常的（它用退出码表示"报了几类"），
    # 所以只看 stdout 里有没有可解析的行，不按退出码判失败。
    return parse_smatch(res.stdout, repo)


def _run_coccinelle(repo, runner, source_root, timeout, log) -> list[Finding]:
    if runner.which("spatch") is None:
        _missing(log, "spatch", repo)
        return []
    findings: list[Finding] = []
    for rule_id, cwe, filename in COCCINELLE_RULES:
        rule_file = KERNEL_RULES_DIR / filename
        if not rule_file.is_file():
            # 规则文件缺失是<b>打包错误</b>，不是环境缺失，必须看得见。
            _missing(log, f"spatch 规则 {filename}", repo)
            continue
        res = runner.run(
            [
                "spatch",
                "--sp-file", str(rule_file),
                "--dir", source_root,
                "--very-quiet",
                "--no-includes",
                "--include-headers",
            ],
            cwd=source_root,
            timeout=timeout,
        )
        if res.missing:
            _missing(log, "spatch", repo)
            return findings
        findings.extend(parse_coccinelle(res.stdout, repo, rule_id, cwe))
    return findings
