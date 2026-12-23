"""L0 规则库 ↔ L2 query 目录的一致性契约。

第一性：同一个缺陷在两个地方各被声明了一次 ——

    L0 的 ``manual/patterns/*.yaml``   说「我要抓什么、它属于哪个 CWE」
    L2 的 ``querypack.py`` + ``.ql``   说「用哪个查询去抓、它属于哪个 CWE」

两处都不报错，各自都有测试，**合起来却可以是错的**。这不是假想：2026-09-29
核这六条规则时，OHOS-IPC-002 的 CWE 在四处被归了三个不同的类
（规则 787 / 查询 190 / 公告 CVE-2025-26474 自己是 20），
OHOS-IPC-003 则是规则停在 416、查询与文档早已改成 911。

为什么单列一个文件而不是塞进 ``l2_dataflow/tests/test_querypack.py``：
那个文件守着的是「querypack ↔ .ql」这一<b>对</b>，本文件守的是
「L0 规则 ↔ query」那一<b>对</b>。两条缝都要有人看着，
而找"规则和查询对不对得上"的人不会去 L2 的测试目录里翻。

``tests/`` 之间互相 import 别层的包是允许的：架构守卫只约束
<b>随包发布</b>的依赖方向，测试搭便车不产生运行时耦合。
"""

from __future__ import annotations

from ohos_audit.l0_attack_surface.rules import load_rules, manual_root
from ohos_audit.l2_dataflow import querypack as qp

#: L0-a 手工规则库。L0-b 是推断产物、可以不存在，不在本契约的范围里。
RULES = load_rules(root=manual_root(), mode="L0-a")
PATTERNS = {p.id: p for p in RULES.patterns}


def test_every_pattern_has_a_query() -> None:
    """★ 每条 L0 规则都要有一个 query 去实现它 —— 否则它只是一句话。

    第一性：规则库是给评分看的「覆盖声明」。一条没有实现的规则会让
    覆盖矩阵报 `has_rule=True`，而没有任何查询会产出它声明的那个 CWE ——
    这就是本项目最不能接受的那类失败：**一份没有证据的覆盖声明**。
    它比已知的缺口更糟，因为它让人不再去找那个缺口。
    """
    implemented = {q.pattern_id for q in qp.CUSTOM_QUERIES}
    orphans = sorted(set(PATTERNS) - implemented)
    assert not orphans, f"这些规则没有任何 query 实现：{orphans}"


def test_every_custom_query_points_at_a_real_pattern() -> None:
    """反向：query 的 ``pattern_id`` 必须真的指到一条规则。

    指空时 L3 派生不出 ``pattern_id``，抑制表按 pattern 配置的部分
    会静默失效 —— 抑制看起来配了，实际一条都没生效。
    """
    missing = [
        q.query_id
        for q in qp.CUSTOM_QUERIES
        if q.pattern_id and q.pattern_id not in PATTERNS
    ]
    assert not missing, f"这些 query 的 pattern_id 指向了不存在的规则：{missing}"


def test_every_custom_query_declares_a_pattern_id() -> None:
    """自研 query 必须反向指回规则 —— 靠命名猜会在任一侧改名时静默失配。"""
    blank = [q.query_id for q in qp.CUSTOM_QUERIES if not q.pattern_id]
    assert not blank, f"这些自研 query 没有 pattern_id：{blank}"


def test_pattern_cwe_matches_its_query() -> None:
    """★ 规则的 CWE 必须等于实现它的 query 的 CWE。

    两个值都会进覆盖矩阵（``coverage.build_coverage_matrix`` 分别从
    ``patterns`` 和 ``queries`` 取），所以不一致会**同时**制造两个假事实：

      · 规则那侧的 CWE 显示「有规则覆盖」，却没有任何 query 产出它；
      · query 那侧的 CWE 显示「有 query、没有规则」，于是进入缺口待办 ——
        然后有人去为同一个缺陷写第二条规则。

    实测（OHOS-IPC-002 的 787/190 漂移）：矩阵里 CWE-787 与 CWE-190
    各错一半，两条都在 CWE Top 25 里。两边看起来都"有依据"。
    """
    bad: list[str] = []
    for q in qp.CUSTOM_QUERIES:
        pattern = PATTERNS.get(q.pattern_id)
        if pattern is not None and pattern.cwe != q.cwe:
            bad.append(
                f"{pattern.id}: 规则写 {pattern.cwe}，"
                f"query {q.query_id} 写 {q.cwe}（{pattern.cwe} 会显示"
                f"「有规则无 query」，{q.cwe} 会显示「有 query 无规则」）"
            )
    assert not bad, "L0 规则与 query 的 CWE 不一致：\n  " + "\n  ".join(bad)


def test_cwe_references_use_the_canonical_form() -> None:
    """CWE 一律写 ``CWE-NNN``。

    第一性：这两个值会被字符串直接比对（上面那条测试、覆盖矩阵的分组、
    抑制表）。写成 ``787`` 或 ``cwe-787`` 不会报错，只会让比对永远不相等 ——
    而那看起来和"真的不一致"一模一样，排查方向会整个偏掉。
    """
    import re

    bad: list[str] = []
    for q in qp.CUSTOM_QUERIES:
        pattern = PATTERNS.get(q.pattern_id)
        for label, value in (
            (f"query {q.query_id}", q.cwe),
            (f"规则 {pattern.id}" if pattern else "", pattern.cwe if pattern else ""),
        ):
            if label and not re.fullmatch(r"CWE-\d+", value):
                bad.append(f"{label}: {value!r}")
    assert not bad, "CWE 写法不规范（应为 CWE-NNN）：\n  " + "\n  ".join(bad)
