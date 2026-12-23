"""NVD 结构化来源的测试。

这一组守的是一件具体的事：**官方公告一条 CWE 都没有**（实测 225 条中 0 条），
所以"CWE 分类准确性"这一项在接入 NVD 之前，公告侧贡献恒为零。接入之后，
它要么真的填上这个空白，要么明确报出为什么填不上——**不能安静地什么都不做**。

建库 schema 直接从 ``tools/build_nvd_db.py`` 加载，不是抄一份：
抄一份的话，测试会在"schema 已经改了但测试还用旧的那份"时继续绿，
而那正是"测试通过但线上打不开"的最常见成因。
"""

from __future__ import annotations

import importlib.util
import sqlite3
from pathlib import Path

import pytest

from ohos_audit.core import Config, Loc, RunContext, StepContext, Workspace
from ohos_audit.l5_ground import nvd
from ohos_audit.l5_ground.cwe_arbiter import arbitrate

#: 从建库脚本加载真实 schema —— 见模块 docstring 里为什么不抄一份。
_BUILDER = Path(__file__).resolve().parents[3] / "tools" / "build_nvd_db.py"


def _schema() -> str:
    spec = importlib.util.spec_from_file_location("_build_nvd_db", _BUILDER)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.SCHEMA


def make_db(path: Path, *, cves: dict, meta: dict | None = None) -> Path:
    """造一个最小 NVD 库。

    ``cves`` = ``{cve_id: [条目, ...]}``，条目可以是裸 CWE 串（默认 Primary），
    也可以是 ``(cwe_id, type, source)`` 三元组——要测 Primary/Secondary
    的分流就必须能控制 type。
    """
    conn = sqlite3.connect(path)
    conn.executescript(_schema())
    rows = []
    for cve, entries in cves.items():
        for entry in entries:
            if isinstance(entry, str):
                rows.append((cve, "nvd@nist.gov", "Primary", entry))
            else:
                cwe, typ, *rest = entry
                rows.append((cve, rest[0] if rest else "nvd@nist.gov", typ, cwe))
    with conn:
        conn.executemany(
            "INSERT OR REPLACE INTO cves VALUES (?,?,?,?,?,?)",
            [(cve, "", "", "", "", "[]") for cve in cves],
        )
        conn.executemany(
            "INSERT INTO weaknesses (cve_id,source,type,cwe_id) VALUES (?,?,?,?)", rows,
        )
        if meta:
            conn.executemany("INSERT OR REPLACE INTO meta VALUES (?,?)", meta.items())
    conn.close()
    return path


# ============================================================ 只读与可用性


def test_open_db_is_read_only(tmp_path) -> None:
    """★ 分析过程绝不写外部数据源。

    ``mode=ro`` 下写操作当场失败。少了这个约束，一份"只读"的代码路径
    出问题时会把上游数据改坏，而那是拿不回来的。
    """
    db = make_db(tmp_path / "cve.db", cves={"CVE-2021-0001": ["CWE-787"]})
    conn = nvd.open_db(db)
    try:
        with pytest.raises(sqlite3.OperationalError):
            conn.execute("DELETE FROM weaknesses")
    finally:
        conn.close()


def test_open_db_rejects_a_missing_file(tmp_path) -> None:
    with pytest.raises(nvd.NvdUnavailable) as err:
        nvd.open_db(tmp_path / "nope.db")
    assert "不存在" in str(err.value)


def test_open_db_rejects_a_sqlite_that_is_not_ours(tmp_path) -> None:
    """★ "文件存在、也能打开"不等于"这是我们那个库"。

    只判存在性的话，指向一个无关的 .db 会一路跑到第一次查询才炸——
    而那时代码已经走在"以为有数据"的分支上了。
    """
    alien = tmp_path / "alien.db"
    sqlite3.connect(alien).execute("CREATE TABLE t(x)").connection.close()

    with pytest.raises(nvd.NvdUnavailable):
        nvd.open_db(alien)


def test_provenance_requires_a_digest_to_count_as_pinned(tmp_path) -> None:
    """★ 没有摘要的库只能说"某个版本"，不能说"可复现"。"""
    db = make_db(
        tmp_path / "cve.db", cves={},
        meta={"source": "fkie-cad/nvd-json-data-feeds", "feed_sha256": "abc"},
    )
    conn = nvd.open_db(db)
    try:
        info = nvd.provenance(conn)
    finally:
        conn.close()
    assert info.source
    assert not info.pinned, "摘要长度不足 64 位不该被当成可核验"

    db2 = make_db(tmp_path / "cve2.db", cves={}, meta={"feed_sha256": "a" * 64})
    conn2 = nvd.open_db(db2)
    try:
        assert nvd.provenance(conn2).pinned
    finally:
        conn2.close()


# ============================================================ 查询语义


def test_placeholder_is_not_a_cwe(tmp_path) -> None:
    """★ ``NVD-CWE-noinfo`` / ``NVD-CWE-Other`` 是占位符，不是分类结果。

    把它们当成 CWE 传下去，等于把"我们没有信息"报成"这是 CWE-Other"——
    而 CWE 分类准确性是计分项。
    """
    db = make_db(
        tmp_path / "cve.db",
        cves={"CVE-2021-0002": ["NVD-CWE-noinfo"]},
    )
    conn = nvd.open_db(db)
    try:
        info = nvd.lookup_weakness(conn, "CVE-2021-0002")
    finally:
        conn.close()

    assert info.cwe_ids == ()
    assert info.known_cve is True, "占位符说明 CVE 在库里，只是没有有效分类"
    assert info.placeholders == ("NVD-CWE-noinfo",)


def test_unknown_cve_is_distinguishable_from_unknown_cwe(tmp_path) -> None:
    """★ "库里没这条 CVE" 与 "有这条但没有 CWE" 是两件事。

    混成一件，就没法回答"到底是 NVD 没收录，还是收录了但没分类"——
    而这两种情况该采取的行动完全不同。
    """
    db = make_db(tmp_path / "cve.db", cves={"CVE-2021-0003": ["NVD-CWE-noinfo"]})
    conn = nvd.open_db(db)
    try:
        absent = nvd.lookup_weakness(conn, "CVE-2020-9999")
        present = nvd.lookup_weakness(conn, "CVE-2021-0003")
    finally:
        conn.close()

    assert absent.known_cve is False and absent.cwe_ids == ()
    assert present.known_cve is True and present.cwe_ids == ()


def test_multiple_cwes_mark_the_entry_ambiguous(tmp_path) -> None:
    """★ 连权威来源自己都给了不止一个 CWE——挑一个就是把不确定伪装成确定。"""
    db = make_db(tmp_path / "cve.db", cves={"CVE-2021-0004": ["CWE-787", "CWE-119"]})
    conn = nvd.open_db(db)
    try:
        info = nvd.lookup_weakness(conn, "CVE-2021-0004")
    finally:
        conn.close()

    assert info.cwe_ids == ("CWE-119", "CWE-787")
    assert info.ambiguous


def test_duplicate_cwes_are_not_a_conflict(tmp_path) -> None:
    """同一个 CWE 被两个来源各写一遍，不是分歧。误判成分歧会让它白白退化成未知。"""
    db = make_db(tmp_path / "cve.db", cves={"CVE-2021-0005": ["CWE-787", "CWE-787"]})
    conn = nvd.open_db(db)
    try:
        info = nvd.lookup_weakness(conn, "CVE-2021-0005")
    finally:
        conn.close()

    assert info.cwe_ids == ("CWE-787",)
    assert not info.ambiguous


# ============================================================ 接入仲裁


def test_nvd_fills_the_gap_the_advisory_leaves() -> None:
    """★ 这条就是本次接入的全部理由。

    官方公告 225 条里 0 条写了 CWE，所以 ``advisory_cwe`` 对整份语料恒为 None。
    没有 NVD 时只能退到 query tag / L3 建议；有 NVD 才有权威分类。
    """
    got = arbitrate("", "", None, nvd_cwe="CWE-787", finding_id="f1")
    assert got.cwe == "CWE-787"
    assert got.cwe_source == "nvd"


def test_advisory_still_outranks_nvd() -> None:
    """公告是本项目直接对标的上游，优先级不能被 NVD 顶掉。

    但两者不一致时必须留痕——那说明其中一份错了，或 CVE 接地接错了。
    """
    got = arbitrate("", "", "CWE-862", nvd_cwe="CWE-787", finding_id="f1")
    assert got.cwe == "CWE-862"
    assert got.cwe_source == "advisory"
    assert got.needs_human_review, "两份权威来源不一致，不能静默选一个"


def test_nvd_outranks_query_tag_and_llm() -> None:
    """按 CVE 查到的权威分类，强于我们自己规则的 tag 与模型的建议。"""
    got = arbitrate("CWE-119", "CWE-416", None, nvd_cwe="CWE-787", finding_id="f1")
    assert got.cwe == "CWE-787"
    assert got.cwe_source == "nvd"
    assert got.needs_human_review, "与本地来源不一致，应当可见"


def test_absence_of_nvd_changes_nothing() -> None:
    """回归护栏：没接 NVD / 查不到时，原来的三级行为必须逐字不变。"""
    without = arbitrate("CWE-119", "CWE-416", None, finding_id="f1")
    empty = arbitrate("CWE-119", "CWE-416", None, nvd_cwe=None, finding_id="f1")
    assert without == empty
    assert without.cwe_source == "query_tag"


def test_illegal_nvd_value_is_rejected_not_adopted() -> None:
    """★ 任何源头给的非法值都不许进结果——占位符与垃圾串一视同仁。"""
    got = arbitrate("CWE-119", "", None, nvd_cwe="NVD-CWE-noinfo", finding_id="f1")
    assert got.cwe == "CWE-119"
    assert got.cwe_source == "query_tag"


# ============================================================ 会话与降级
#
# 这一组守的是"无人值守下也必须看得见"：CWE 是独立计分项，而 NVD 是它唯一的
# 权威来源。库没配或打不开时如果什么都不说，报告里"CWE 覆盖率低"会看起来像
# "这些漏洞确实没有 CWE"，而不是"我们没查"。


def _ctx(tmp_path, *, nvd_db: str = "") -> StepContext:
    cfg = Config()
    cfg.paths.data_root = str(tmp_path)
    cfg.l5.nvd_db = nvd_db
    ws = Workspace.create(tmp_path, run_id="nvd")
    return StepContext.create(
        cfg, RunContext(repos=["r"], config_hash=cfg.stable_hash()), ws
    )


def test_unconfigured_nvd_is_reported_not_silent(tmp_path) -> None:
    """★ 没配也要说。

    "没配 NVD" 与 "这些漏洞没有 CWE" 在产物上长得一样，而前者是部署疏漏、
    后者是事实。报告要能分清。
    """
    from ohos_audit.l5_ground.main import FALLBACK_NVD_ABSENT, _nvd_session

    ctx = _ctx(tmp_path)
    assert _nvd_session(ctx) is None

    hits = [d for d in ctx.degradations.items if d.fallback == FALLBACK_NVD_ABSENT]
    assert len(hits) == 1
    assert "0 条" in hits[0].impact, "话术要点明公告侧本来就是空的"


def test_broken_nvd_db_is_a_different_failure_than_unconfigured(tmp_path) -> None:
    """★ 配了却打不开 = 数据源坏了，与"没配"是两回事，不能并成一种降级。"""
    from ohos_audit.l5_ground.main import (
        FALLBACK_NVD_ABSENT,
        FALLBACK_NVD_UNAVAILABLE,
        _nvd_session,
    )

    ctx = _ctx(tmp_path, nvd_db=str(tmp_path / "missing.db"))
    assert _nvd_session(ctx) is None

    kinds = {d.fallback for d in ctx.degradations.items}
    assert FALLBACK_NVD_UNAVAILABLE in kinds
    assert FALLBACK_NVD_ABSENT not in kinds, "配了就不该再报'没配'"


def test_unpinned_db_is_usable_but_flagged(tmp_path) -> None:
    """★ 库能用，但说不清对应哪份上游数据——"可复现"这一条不成立，必须留痕。"""
    from ohos_audit.l5_ground.main import FALLBACK_NVD_UNPINNED, _nvd_session

    db = make_db(tmp_path / "cve.db", cves={}, meta={"source": "x", "feed_sha256": "short"})
    ctx = _ctx(tmp_path, nvd_db=str(db))
    conn = _nvd_session(ctx)
    try:
        assert conn is not None, "没有摘要不该导致整个来源不可用"
    finally:
        conn.close()
    assert any(d.fallback == FALLBACK_NVD_UNPINNED for d in ctx.degradations.items)


def test_ambiguous_nvd_entry_falls_back_instead_of_picking(tmp_path) -> None:
    """★ 与仲裁层同一条纪律：来源内部就不唯一时，不挑，退回去。"""
    from ohos_audit.core import Finding
    from ohos_audit.l5_ground.main import FALLBACK_NVD_CONFLICT, _nvd_cwe

    db = make_db(tmp_path / "cve.db", cves={"CVE-2021-0009": ["CWE-787", "CWE-119"]})
    ctx = _ctx(tmp_path, nvd_db=str(db))
    conn = nvd.open_db(db)
    finding = Finding(
        finding_id="f", repo="r", query_id="q", cwe="CWE-862",
        source=Loc(file="a", line=1), sink=Loc(file="a", line=2),
    )
    try:
        assert _nvd_cwe(ctx, conn, "CVE-2021-0009", finding) is None
    finally:
        conn.close()

    hits = [d for d in ctx.degradations.items if d.fallback == FALLBACK_NVD_CONFLICT]
    assert len(hits) == 1
    assert "CWE-119" in hits[0].error and "CWE-787" in hits[0].error


def test_lookup_error_does_not_abort_the_batch(tmp_path) -> None:
    """★ 单条查询失败是局部事故，不该让整批 L5 停摆——而且必须留痕。"""
    from ohos_audit.core import Finding
    from ohos_audit.l5_ground.main import FALLBACK_NVD_QUERY_FAILED, _nvd_cwe

    ctx = _ctx(tmp_path)
    finding = Finding(
        finding_id="f", repo="r", query_id="q", cwe="CWE-862",
        source=Loc(file="a", line=1), sink=Loc(file="a", line=2),
    )

    class _Boom:
        def execute(self, *_a, **_k):
            raise sqlite3.OperationalError("数据库损坏")

    assert _nvd_cwe(ctx, _Boom(), "CVE-2021-0001", finding) is None
    assert any(
        d.fallback == FALLBACK_NVD_QUERY_FAILED for d in ctx.degradations.items
    )


def test_no_cve_means_no_nvd_lookup(tmp_path) -> None:
    """没接地到 CVE 就没有可查的键——不该去查，也不该因此记降级。"""
    from ohos_audit.core import Finding
    from ohos_audit.l5_ground.main import _nvd_cwe

    db = make_db(tmp_path / "cve.db", cves={"CVE-2021-0001": ["CWE-787"]})
    ctx = _ctx(tmp_path, nvd_db=str(db))
    conn = nvd.open_db(db)
    finding = Finding(
        finding_id="f", repo="r", query_id="q", cwe="CWE-862",
        source=Loc(file="a", line=1), sink=Loc(file="a", line=2),
    )
    try:
        assert _nvd_cwe(ctx, conn, None, finding) is None
    finally:
        conn.close()
    assert not ctx.degradations.items


# ============================================================ Primary / Secondary
#
# 实测发现：OpenHarmony 那 225 条里有 32 条在 NVD 上"有多个 CWE"，而逐条打开
# 原始行看清，绝大部分是 nvd@nist.gov 的 Primary 与 scy@openharmony.io 的
# Secondary 各给一个——不是两个平等来源打架，是 NVD 自己标了哪个是主判定。


def test_primary_wins_over_secondary_instead_of_being_discarded(tmp_path) -> None:
    """★ 读 NVD 明写的 ``type`` 字段，不等于"在两个候选之间挑一个"。

    把它当成分歧直接丢掉，等于因为"提交方给得更细"而两个都不要。
    """
    db = make_db(tmp_path / "cve.db", cves={"CVE-2022-38064": [
        ("CWE-287", "Primary", "nvd@nist.gov"),
        ("CWE-305", "Secondary", "scy@openharmony.io"),
    ]})
    conn = nvd.open_db(db)
    try:
        info = nvd.lookup_weakness(conn, "CVE-2022-38064")
    finally:
        conn.close()

    assert info.cwe_ids == ("CWE-287",)
    assert not info.ambiguous


def test_two_primary_entries_are_still_ambiguous(tmp_path) -> None:
    """★ 但 Primary 里也不唯一时，就没有"NVD 说以哪个为准"可读了——退回未知。

    实测确实有这样的（同一 CVE 两条 Primary 分别是 CWE-125 与 CWE-787）。
    这时候任何选择都是我们自己挑的，不是读字段读出来的。
    """
    db = make_db(tmp_path / "cve.db", cves={"CVE-2022-41686": [
        ("CWE-125", "Primary", "nvd@nist.gov"),
        ("CWE-787", "Primary", "nvd@nist.gov"),
    ]})
    conn = nvd.open_db(db)
    try:
        info = nvd.lookup_weakness(conn, "CVE-2022-41686")
    finally:
        conn.close()

    assert info.cwe_ids == ("CWE-125", "CWE-787")
    assert info.ambiguous


def test_secondary_only_entry_is_still_usable(tmp_path) -> None:
    """没有 Primary 标注的条目不该因此变成未知——退回全体有效值判唯一性。"""
    db = make_db(tmp_path / "cve.db", cves={"CVE-2021-0010": [
        ("CWE-787", "Secondary", "scy@openharmony.io"),
    ]})
    conn = nvd.open_db(db)
    try:
        info = nvd.lookup_weakness(conn, "CVE-2021-0010")
    finally:
        conn.close()

    assert info.cwe_ids == ("CWE-787",)
    assert not info.ambiguous


def test_placeholder_in_secondary_does_not_create_a_conflict(tmp_path) -> None:
    """★ 提交方填 ``NVD-CWE-noinfo``（"没信息"）不该把主判定拖成分歧。

    这是占位符那一条纪律在分流之后仍然成立的证据——过滤要发生在判歧义之前。
    """
    db = make_db(tmp_path / "cve.db", cves={"CVE-2021-0011": [
        ("CWE-787", "Primary", "nvd@nist.gov"),
        ("NVD-CWE-noinfo", "Secondary", "scy@openharmony.io"),
    ]})
    conn = nvd.open_db(db)
    try:
        info = nvd.lookup_weakness(conn, "CVE-2021-0011")
    finally:
        conn.close()

    assert info.cwe_ids == ("CWE-787",)
    assert not info.ambiguous
    assert "NVD-CWE-noinfo" in info.placeholders
