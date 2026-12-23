"""补丁生成（LLM + RAG 接地）。"""

from __future__ import annotations

import re
from pathlib import PurePosixPath

from ohos_audit.core import Finding, LLMClient, StepContext, instrument

from .minimal import count_changed_lines
from .schema import PatchCandidate, PatchDraft, RetrievalHit

PROMPT = """为下面这个漏洞生成一个<b>最小修复</b>。

漏洞：{semantics}（{cwe}）
位置：{sink_file}:{sink_line}
源码上下文：
{source_context}
{poc_evidence}
这个项目过去的同类修复（请沿用它们的风格）：
{examples}

约束：
1. 只改必要的行，**不做重构**
2. 不做无关注释 / 格式调整
3. 优先采用项目已有模式（如已有 `if (len > MAX)` 校验风格就沿用）
4. patch 字段只输出从 `diff --git` 开始的 unified diff，不要 Markdown 围栏
5. 对空指针、边界或长度的校验必须放在该值第一次被解引用、传给函数或参与计算之前；先逐行找出第一次使用，再选择插入位置
6. 不要依赖优化器删除危险调用来让 PoC 停止触发；补丁在 -O0 和 -O1 下都必须消除根因
7. commit_message 使用一行祈使句，不要伪造作者、CVE 或测试结果
8. `diff --git`、`---`、`+++` 中的仓库相对路径必须与“位置”给出的文件路径完全相同；不要添加 CodeQL 查询包的目录前缀

{strategy}
{feedback}
"""


@instrument("L6", "generate_patch", sample_memory=False)
def generate_patch(
    ctx: StepContext,
    finding: Finding,
    examples: list[RetrievalHit],
    llm: LLMClient,
    feedback: str = "",
    *,
    source_context: str = "",
    poc_context: str = "",
    evidence_sources: tuple[str, ...] = (),
    attempt: int = 1,
) -> PatchCandidate:
    """生成补丁。

    完成判据：生成的补丁能过双验证，且可 git am 干净应用。

    ``poc_context`` 是**已验证 PoC 的触发证据**（见 ``main._poc_context``），
    不是参考补丁：它回答"这个缺陷是怎么被证明确实存在的"，而不是"该怎么修"。
    """
    del ctx  # 由 @instrument 消费；生成逻辑只依赖显式输入。
    examples_text = "\n\n".join(
        f"示例 {i}：{hit.repo}@{hit.commit}\nCWE: {hit.cwe or 'unknown'}\n{hit.diff}"
        for i, hit in enumerate(examples, start=1)
    ) or "（没有可靠的历史示例；只依据当前源码生成保守最小修复。）"
    context = source_context.strip() or _fallback_context(finding)
    retry = f"上一次验证反馈：\n{feedback.strip()}" if feedback.strip() else ""
    strategies = (
        "先在危险值首次使用前做局部校验，并沿用函数现有错误返回约定。",
        "重新检查调用者与返回值契约；若局部早退破坏契约，改为向上游传播错误。",
        "检查长度、边界和初始化前提；选择能消除根因且保留正常路径的最小改动。",
    )
    strategy = ("本轮修复策略：" + strategies[(attempt - 1) % len(strategies)]
                if attempt > 1 else "")
    if "crash_only" in evidence_sources:
        poc_context = ("证据级别：仅 harness 触发目标源码崩溃，尚未证实产品入口；"
                       "请修复可复现的源码崩溃，勿声称已证明真实产品漏洞。\n" + poc_context)
    prompt = PROMPT.format(
        semantics=finding.query_id,
        cwe=finding.cwe,
        sink_file=finding.sink.file,
        sink_line=finding.sink.line,
        source_context=context,
        poc_evidence=poc_context.strip(),
        examples=examples_text,
        strategy=strategy,
        feedback=retry,
    )
    draft = llm.complete_structured(
        prompt,
        PatchDraft,
        system=(
            "你是 OpenHarmony C/C++ 安全修复工程师。只根据给定证据生成最小补丁；"
            "修复必须让给定的触发方式不再触发，而不是绕开它；"
            "不得声称未执行的测试已经通过。"
        ),
        cache_system=True,
    )
    diff, recounted = _extract_diff(draft.patch)
    diff = _normalize_sink_path(diff, finding.sink.file)
    patch = format_patch(draft.commit_message, diff)
    return PatchCandidate(
        finding_id=finding.finding_id,
        patch=patch,
        rationale=draft.rationale.strip(),
        line_count=count_changed_lines(diff),
        attempt=attempt,
        retrieved_examples=[hit.commit for hit in examples],
        evidence_sources=list(evidence_sources),
        recounted_hunks=recounted,
    )


def _normalize_sink_path(diff: str, sink_file: str) -> str:
    """Correct one model-invented directory prefix when the sink basename is unique.

    The SARIF sink file is the repository-relative authority. Keep multi-file
    patches and ambiguous paths untouched so verification can reject them.
    """
    blocks = list(re.finditer(r"^diff --git a/(.+) b/(.+)$", diff, re.MULTILINE))
    if len(blocks) != 1:
        return diff
    old, new = blocks[0].group(1, 2)
    expected = PurePosixPath(sink_file)
    if old != new or old == sink_file or expected.is_absolute() or ".." in expected.parts:
        return diff
    if PurePosixPath(old).name != expected.name:
        return diff
    old_header = f"--- a/{old}\n+++ b/{old}"
    if diff.count(old_header) != 1:
        return diff
    return (
        diff.replace(blocks[0].group(0), f"diff --git a/{sink_file} b/{sink_file}", 1)
        .replace(old_header, f"--- a/{sink_file}\n+++ b/{sink_file}", 1)
    )


def format_patch(commit_message: str, diff: str) -> str:
    """用确定性信封包装 unified diff，避免模型伪造元数据。"""
    subject = " ".join(commit_message.split()).strip()
    subject = re.sub(r"^\[PATCH\]\s*", "", subject, flags=re.IGNORECASE)
    if not subject:
        subject = "fix: address verified vulnerability"
    if len(subject) > 120:
        subject = subject[:117].rstrip() + "..."
    return (
        "From 0000000000000000000000000000000000000000 Mon Sep 17 00:00:00 2001\n"
        "From: OpenHarmony Audit <noreply@localhost>\n"
        "Date: Thu, 1 Jan 1970 00:00:00 +0000\n"
        f"Subject: [PATCH] {subject}\n\n"
        "---\n"
        f"{diff.rstrip()}\n"
        "-- \n"
        "2.39.0\n"
    )


def _extract_diff(raw: str) -> tuple[str, int]:
    """取出可应用的 unified diff，返回 ``(diff, 重算过几个 hunk 头)``。

    第二个返回值不是统计用的：它说明"模型给出的账不对、这里按正文改过"，
    见 :func:`_recount_hunks`。不记下来的话，产物里看不出被测的补丁与模型
    原样输出的补丁在记账上不同。
    """
    text = raw.strip()
    fenced = re.search(r"```(?:diff|patch)?\s*\n(.*?)```", text, re.DOTALL | re.IGNORECASE)
    if fenced:
        text = fenced.group(1).strip()
    start = text.find("diff --git ")
    if start < 0:
        raise ValueError("模型输出不含 `diff --git`，不是可应用的 unified diff")
    text = text[start:]
    if "\n--- " not in text or "\n+++ " not in text or "\n@@" not in text:
        raise ValueError("模型输出缺少 unified diff 的文件头或 hunk")
    if "GIT binary patch" in text or "Binary files " in text:
        raise ValueError("L6 不接受二进制补丁")
    text = re.sub(r"\n-- \n\S[^\n]*\n?\Z", "\n", text)
    text, recounted = _recount_hunks(text.rstrip("\n"))
    for raw_path in re.findall(r"^\+\+\+ b/(.+)$", text, re.MULTILINE):
        path = PurePosixPath(raw_path)
        if path.is_absolute() or ".." in path.parts:
            raise ValueError(f"补丁路径越界：{raw_path}")
    return text.rstrip() + "\n", recounted


#: hunk 头。``-a,b +c,d`` 里的 ``,b`` / ``,d`` 可省（省略 = 1），``@@`` 之后
#: 是可选的小节标题（`` findcom(...)``），原样保留。
_HUNK_HEADER = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$")

#: hunk 正文行的合法前缀。``\`` 是 ``\ No newline at end of file``，不计入行数。
_BODY_PREFIXES = (" ", "+", "-", "\\")


def _recount_hunks(diff: str) -> tuple[str, int]:
    """按 hunk 的**正文**重算 ``@@`` 头里的行数，返回 ``(diff, 改了头的个数)``。

    ## 为什么必须重算

    第一性：unified diff 头里那两行数（``-a,b`` / ``+c,d``）**完全由正文决定**，
    是冗余记账，而模型经常写错。``git apply`` 对错账的容忍度**不对称**，两头都
    实测过（2026-10-10，mksh CVE-2025-25218 全链路）：

    · 头比正文**大** ⇒ git 顺着正文往下多读几行，读到 diff 之外（信封的
      ``-- `` / ``2.39.0``）就报 ``error: 补丁在第 N 行损坏``。一条**语义
      正确**的补丁因此被判 ``COMPILE_FAILED``；更糟的是重试循环把这条反馈读成
      "我这份 diff 语法坏了"，于是**退回**上一版的写法 —— 第 2 次尝试已经写对了
      （把 ``if (name == NULL)`` 放到 ``hash(name)`` **之前**，正是第 1 次的反馈
      要求的），头却声明 ``-1167,6 +1167,9``、正文只有 ``4/6``，于是被丢掉；
      第 3 次收到"补丁损坏"，把校验挪回了 ``hash`` **之后**。
    · 头比正文**小** ⇒ git 走**启发式**，结果看上下文：同一株 mksh 树上实测到
      整份照常应用（正文被一起用上），最小例子里则报 ``error: 打补丁失败``。
      也就是说账不对时，"能不能应用、应用出来的是不是模型写的那一份"由 git
      的启发式决定 —— 而产物上完全看不出来。

    注意第 2 条不是"静默丢弃"：它可能是整份应用、也可能是硬失败，**两种都
    没有把模型的账当真**。这也正是不能靠"反正 git 会兜住"的理由。

    所以这里按正文重算。**这不是编内容**：正文一个字不动，改的是它的账。
    行号（``a``/``c``）也原样保留 —— 那要对着目标文件才算得出来，而
    ``git apply`` 本来就会按上下文搜索落点，落点不对它会报错。

    ``git apply --recount`` 是同一件事的官方版。这里自己算，是因为
    ``--recount`` 只在 apply 那一刻生效，而我们要的是**产物里存着的那份 diff
    本身就是自洽的**（``format_patch`` 之后还要过 ``git am``、还要给人看）。

    正文里出现 ``+``/``-``/空格/``\\`` 以外的**非空**行 ⇒ 这份正文不可信，
    行数无从谈起：**整份 diff 原样返回**，交给 git 去报错。宁可响亮地失败，
    也不要按一份读不懂的正文改账。
    """
    lines = diff.split("\n")
    out: list[str] = []
    fixed = 0
    index = 0
    while index < len(lines):
        header = _HUNK_HEADER.match(lines[index])
        if header is None:
            out.append(lines[index])
            index += 1
            continue
        start_old, start_new, tail = header.group(1), header.group(3), header.group(5)
        body: list[str] = []
        old = new = 0
        index += 1
        readable = True
        while index < len(lines):
            line = lines[index]
            if _HUNK_HEADER.match(line) or line.startswith("diff --git "):
                break  # 下一个 hunk / 下一个文件，本次正文到此为止
            prefix = line[:1]
            if line and prefix not in _BODY_PREFIXES:
                readable = False  # 正文里夹了读不懂的行，行数无从谈起
                break
            body.append(line)
            if prefix == "+":
                new += 1
            elif prefix == "-":
                old += 1
            elif prefix == " ":
                old += 1
                new += 1
            index += 1
        if not readable or not body:
            # 正文读不懂或压根是空的 ⇒ 不碰它，原样吐出，让 ``git apply``
            # 去报错。见 docstring 末段。
            out.append(header.string)
            out.extend(body)
            continue
        rebuilt = f"@@ -{start_old},{old} +{start_new},{new} @@{tail}"
        if rebuilt != header.string:
            fixed += 1
        out.append(rebuilt)
        out.extend(body)
    return "\n".join(out), fixed


def _fallback_context(finding: Finding) -> str:
    locs = finding.path or [finding.source, finding.sink]
    rows = []
    for loc in locs:
        rows.append(f"{loc.file}:{loc.line} {loc.func}\n{loc.code}".rstrip())
    return "\n\n".join(rows)
