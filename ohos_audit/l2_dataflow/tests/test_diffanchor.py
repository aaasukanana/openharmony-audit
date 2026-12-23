"""差分锚点 → finding 的测试。

这一层最容易出的一类错不是"崩了"，是**悄悄产出错的锚点**：行号落在别的函数里、
或者干脆落到 fix 树的行号上。那种产物一路走到 L4，会编出一个能跑、能崩、
但崩在别的函数上的 PoC —— 看起来是成功。所以下面的用例大多在钉"锚在哪"。
"""

from __future__ import annotations

from pathlib import Path

import pytest

from ohos_audit.l2_dataflow.diffanchor import (
    DIFF_ANCHOR_QUERY_ID,
    anchor_findings,
)
from ohos_audit.l2_dataflow.schema import DiffAnchor

VULN_SRC = """\
int helper(int x) {
	return x + 1;
}

struct tbl *
findcom(const char *name, int flags)
{
	static struct tbl temp;
	uint32_t h = hash(name);
	return NULL;
}
"""

#: 修复版：在 ``hash(name)`` 之前补一个空值判断 —— 与 mksh CVE-2025-25218
#: 的补丁形状一致（那一条实测就锚在 findcom 的 ``{`` 之后第一个语句上）。
FIXED_SRC = """\
int helper(int x) {
	return x + 1;
}

struct tbl *
findcom(const char *name, int flags)
{
	if (name == NULL) {
		return NULL;
	}
	static struct tbl temp;
	uint32_t h = hash(name);
	return NULL;
}
"""


def _trees(tmp_path, vuln: str, fixed: str, name: str = "exec.c"):
    vuln_root = tmp_path / "vuln"
    fixed_root = tmp_path / "fixed"
    for root, text in ((vuln_root, vuln), (fixed_root, fixed)):
        root.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8")
    return str(vuln_root), str(fixed_root)


def _spec(tmp_path, vuln: str, fixed: str, name: str = "exec.c") -> DiffAnchor:
    vuln_root, fixed_root = _trees(tmp_path, vuln, fixed, name)
    return DiffAnchor(
        repo="third_party_mksh",
        cve="CVE-2025-25218",
        cwe="CWE-476",
        vuln_root=vuln_root,
        fixed_root=fixed_root,
    )


def test_anchor_lands_in_the_patched_function(tmp_path) -> None:
    """★ 补丁在 ``findcom`` 里插空值判断 ⇒ 锚点必须落在 ``findcom`` 里。

    落在 ``helper`` 里（前一个函数）是这类实现最自然的错法：差分给的行号是
    插入点，而插入点正好在函数头附近，差一行就出界。
    """
    found = anchor_findings(_spec(tmp_path, VULN_SRC, FIXED_SRC))

    assert len(found) == 1
    assert found[0].sink.func == "findcom"
    assert found[0].sink.file == "exec.c"
    # 1 基行号，落在 fix^ 树里：``{`` 在第 7 行，插入点在第 8 行。
    assert found[0].sink.line == 8


def test_anchor_code_shows_the_callee_signature(tmp_path) -> None:
    """``sink.code`` 不能只有一行 —— L4 的 harness prompt 只喂它。

    单行会是一句 ``{``，模型看不到 ``const char *name`` 就不知道该拿什么参数
    调它，于是编出一个调不通的 harness。
    """
    found = anchor_findings(_spec(tmp_path, VULN_SRC, FIXED_SRC))

    code = found[0].sink.code
    assert "findcom(const char *name, int flags)" in code
    assert "hash(name)" in code


def test_anchored_findings_are_labelled_as_reproduction(tmp_path) -> None:
    """★ 产物上必须能分辨"复现"与"发现"，否则基准的意义就没了。

    两个标记都要在：``tier`` 把 L7 的"精度档覆盖率"这类统计隔开，
    ``query_id`` 进 SARIF 的 ruleId 供人读机器读。
    """
    found = anchor_findings(_spec(tmp_path, VULN_SRC, FIXED_SRC))

    assert found[0].tier == "diff"
    assert found[0].query_id == DIFF_ANCHOR_QUERY_ID
    assert found[0].query_id != "cpp/missing-null-test"


def test_anchored_finding_has_no_dataflow_path(tmp_path) -> None:
    """没有路径就如实报没有：``path_complete=False``，不编一条空路径充数。"""
    found = anchor_findings(_spec(tmp_path, VULN_SRC, FIXED_SRC))

    assert found[0].path == []
    assert found[0].path_complete is False
    assert found[0].source == found[0].sink


def test_deleted_lines_anchor_on_the_deleted_line(tmp_path) -> None:
    """删掉一整行的修复（如删掉一处越界读）⇒ 锚在**被删的那一行**。"""
    vuln = "int f(void) {\n\tchar *p = get();\n\treturn p[0];\n}\n"
    fixed = "int f(void) {\n\tchar *p = get();\n\treturn p ? p[0] : 0;\n}\n"
    found = anchor_findings(_spec(tmp_path, vuln, fixed))

    assert [f.sink.line for f in found] == [3]
    assert found[0].sink.func == "f"


def test_identical_trees_produce_nothing(tmp_path) -> None:
    """两份快照一样 ⇒ 空表。**不许编一条 finding 顶上** —— 那会让 L4 去追一个
    不存在的靶子，而产物上看起来和"真找到了一条"一样。"""
    assert anchor_findings(_spec(tmp_path, VULN_SRC, VULN_SRC)) == []


def test_headers_are_excluded_by_default(tmp_path) -> None:
    """补丁只落在头文件上 ⇒ 默认不出锚点。

    头文件里的改动（加声明、挪宏）极少是漏洞点本身，而行号漂移更大。
    真要包含它，调用方显式改 ``suffixes``。
    """
    spec = _spec(tmp_path, VULN_SRC, FIXED_SRC, name="sh.h")
    assert anchor_findings(spec) == []
    spec = spec.model_copy(update={"suffixes": (".h",)})
    assert len(anchor_findings(spec)) == 1


def test_a_file_the_fix_deletes_produces_nothing(tmp_path) -> None:
    """修复整份删掉一个文件 ⇒ 不产锚点（行级锚点无从谈起）。"""
    vuln_root, fixed_root = _trees(tmp_path, VULN_SRC, FIXED_SRC)
    (Path(fixed_root) / "exec.c").unlink()

    found = anchor_findings(
        DiffAnchor(
            repo="r",
            cve="CVE-0000-00000",
            cwe="CWE-476",
            vuln_root=vuln_root,
            fixed_root=fixed_root,
        )
    )
    assert found == []


def test_missing_roots_do_not_raise() -> None:
    """快照没落盘 / 路径为空时返回空表而不是抛 —— 这一步是增强，不是前置。"""
    for vuln_root, fixed_root in (("", ""), ("/nope", "/nope2")):
        assert (
            anchor_findings(
                DiffAnchor(
                    repo="r",
                    cve="CVE-0000-00000",
                    cwe="CWE-476",
                    vuln_root=vuln_root,
                    fixed_root=fixed_root,
                )
            )
            == []
        )


def test_build_output_trees_are_skipped(tmp_path) -> None:
    """``out/`` 里常有整份源码拷贝，在那里命中会把锚点引向**另一棵树**。"""
    vuln_root, fixed_root = _trees(tmp_path, VULN_SRC, FIXED_SRC)
    for root, text in ((vuln_root, VULN_SRC), (fixed_root, FIXED_SRC)):
        copy = Path(root) / "out" / "copy"
        copy.mkdir(parents=True)
        (copy / "exec.c").write_text(text, encoding="utf-8")

    found = anchor_findings(
        DiffAnchor(
            repo="r",
            cve="CVE-0000-00000",
            cwe="CWE-476",
            vuln_root=vuln_root,
            fixed_root=fixed_root,
        )
    )
    assert [f.sink.file for f in found] == ["exec.c"]


def test_finding_ids_are_stable_and_source_specific(tmp_path) -> None:
    """主键必须跨次运行稳定（L3/L4/L6 全靠它关联），且不与同一行上的
    CodeQL finding 撞 —— 后者靠 ``query_id`` 进哈希。"""
    spec = _spec(tmp_path, VULN_SRC, FIXED_SRC)
    first = anchor_findings(spec)
    second = anchor_findings(spec)

    assert [f.finding_id for f in first] == [f.finding_id for f in second]
    from ohos_audit.l2_dataflow.sarif import finding_id

    assert first[0].finding_id != finding_id(
        "third_party_mksh", "exec.c", 8, "cpp/missing-null-test"
    )


@pytest.mark.parametrize("count", [1, 3])
def test_site_count_is_capped(tmp_path, count) -> None:
    """补丁横扫多处时截断 —— 这种提交是"改一批风格"，不该当靶子。"""
    vuln = "".join(f"int f{i}(void) {{\n\treturn g{i}();\n}}\n" for i in range(6))
    fixed = "".join(
        f"int f{i}(void) {{\n\tif (x) {{ return 0; }}\n\treturn g{i}();\n}}\n"
        for i in range(6)
    )
    found = anchor_findings(_spec(tmp_path, vuln, fixed), max_sites=count)
    assert len(found) == count


def test_fix_hunk_carries_the_patch_that_states_the_precondition(tmp_path) -> None:
    """★ 补丁原文必须随 finding 走到 L4。

    差分锚点的定义是"复现**已知** CVE"，而补丁本身写着触发前提。少了它，
    L4 只能看着 ``findcom(const char *name, int flags)`` 的签名猜要喂什么；
    实测（mksh CVE-2025-25218）模型写了个很合理的 harness——把输入拷进非空
    缓冲再调——于是崩在 ``ktenter`` 的空哈希表上，签名与 sink 对不上，
    5 次尝试全废。它缺的不是能力，是那一条前提。
    """
    found = anchor_findings(_spec(tmp_path, VULN_SRC, FIXED_SRC))

    assert found, "夹具本身应当产出锚点"
    hunk = found[0].fix_hunk
    assert hunk.startswith("--- a/exec.c\n+++ b/exec.c\n")
    assert "+\tif (name == NULL) {" in hunk
    assert "\treturn NULL;" in hunk


def test_fix_hunk_is_empty_when_there_is_nothing_to_carry(tmp_path) -> None:
    """没有补丁可读时如实给空串 —— L4 据此不加那段话术。"""
    vuln = "int f(void) {\n\treturn 1;\n}\n"
    fixed = "int f(void) {\n\treturn 2;\n}\n"
    found = anchor_findings(_spec(tmp_path, vuln, fixed))

    assert found
    # 这一处是**替换**：删掉的和新增的都带出来。
    assert "-	return 1;" in found[0].fix_hunk
    assert "+	return 2;" in found[0].fix_hunk


def test_fix_hunk_absent_by_default() -> None:
    """默认值是空串：别的档（precision/breadth/lexical）没有补丁可给。"""
    from ohos_audit.core import Finding, Loc

    loc = Loc(file="a.c", line=1)
    assert Finding(
        finding_id="x", repo="r", query_id="q", cwe="CWE-476",
        source=loc, sink=loc,
    ).fix_hunk == ""


# ================================================== 锚点 → 它那两份快照的落盘


def test_run_emits_anchor_roots_keyed_by_finding_id(tmp_path) -> None:
    """★ 下游按 ``finding_id`` 取快照，而不是拿 ``(repo, cve)`` 反推。

    第一性：``DiffAnchor`` 是**输入**里的一份，下游（L4 的 harness 差分、
    L6 的补丁重建）手里只有一条 finding，要问"它的 fix^/fix 在哪"。让它们
    拿 repo+cve 再走一遍差分去反推是能写出来的，但那意味着**第二次**计算
    行号：两处一旦漂开，下游会安静地编译另一条 finding 的快照，而产物上
    完全看不出来。所以对应关系必须由算过差分的那一次落盘。
    """
    from ohos_audit.core import Config, RunContext, StepContext, Workspace
    from ohos_audit.l2_dataflow import main as l2main
    from ohos_audit.l2_dataflow.schema import (
        AnalysisInputs,
        DiffAnchorRoots,
        Findings,
    )

    spec = _spec(tmp_path, VULN_SRC, FIXED_SRC)
    cfg = Config()
    cfg.paths.data_root = str(tmp_path)
    ws = Workspace.create(tmp_path, run_id="anchor")
    run = RunContext(repos=[], config_hash=cfg.stable_hash())
    ctx = StepContext.create(cfg, run, ws)

    result = l2main.run(ctx, AnalysisInputs(repos=[], diff_anchors=[spec]))

    ref = result.artifacts.get("diff_anchor_roots")
    assert ref is not None, "有锚点就必须落这份对应关系"
    roots = ctx.store.get_json(ref, DiffAnchorRoots)
    findings = ctx.store.get_json(result.artifacts["findings_raw"], Findings)

    assert [item.finding_id for item in roots.items] == [
        item.finding_id for item in findings.items
    ]
    assert roots.items[0].vuln_root == spec.vuln_root
    assert roots.items[0].fixed_root == spec.fixed_root


def test_run_without_anchors_writes_no_roots_artifact(tmp_path) -> None:
    """没有锚点就没有这个 key —— 它是条件产物，不是"空的一份"。

    第一性：写一份空表会让下游的"有没有锚点"变成"表在不在"，而下游多半只
    读 ``items``，于是空表与"没有锚点"在使用处同形；一旦哪天有人把
    ``setdefault`` 换成 ``update``，空表还会把别的来源的快照覆盖掉。
    """
    from ohos_audit.core import Config, RunContext, StepContext, Workspace
    from ohos_audit.l2_dataflow import main as l2main
    from ohos_audit.l2_dataflow.schema import AnalysisInputs

    cfg = Config()
    cfg.paths.data_root = str(tmp_path)
    ws = Workspace.create(tmp_path, run_id="anchor")
    run = RunContext(repos=[], config_hash=cfg.stable_hash())
    ctx = StepContext.create(cfg, run, ws)

    result = l2main.run(ctx, AnalysisInputs(repos=[]))

    assert "diff_anchor_roots" not in result.artifacts
