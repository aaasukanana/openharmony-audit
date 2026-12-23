"""Query 目录与 .ql 文件的元数据校验。

第一性：query 的元数据（``@id`` / ``@tags``）在运行期被当作 key 使用 ——
SARIF 的 ``ruleId`` 来自 ``@id``，CWE 来自 ``@tags``。
写错一个字符不会报错，只会让抑制表匹配不上、CWE 归类落空。
这类错误只有对着文件核才看得出来，所以用测试守住。
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from ohos_audit.l2_dataflow import querypack as qp

QL_FILES = sorted(qp.PACK_ROOT.glob("*.ql"))

#: CodeQL 查询必需的元数据注释
REQUIRED_TAGS = ("@name", "@description", "@kind", "@id", "@tags")
VALID_KINDS = {"problem", "path-problem", "metric", "diagnostic", "table"}


def metadata(text: str) -> dict[str, str]:
    """从 /* ... */ 头注释里抽 @key value。

    必须处理<b>续行</b>：官方风格把 ``@tags`` 的值折成多行——

        @tags security
              external/cwe/cwe-862

    只认带 @ 的行会漏掉 CWE，而 CWE 恰恰是评分项要的东西。

    <b>空行（`` *``）必须结束当前键</b>。查询头注释在元数据之后还有大段说明文字，
    那些行同样匹配"``*`` 后面有非空白"，会被无差别地续接到最后一个键上。
    实测后果：`@tags` 吸进整段说明文，于是
    `test_catalog_cwe_matches_file_tags` 只要说明文里**碰巧提到**某个 CWE
    就会误判为一致 —— 检查被架空，而它看上去是通过的。
    """
    head = text.split("*/", 1)[0]
    out: dict[str, str] = {}
    current: str | None = None
    for line in head.splitlines():
        m = re.match(r"\s*\*\s*@(\w[\w-]*)\s*(.*)", line)
        if m:
            current = m.group(1)
            out[current] = m.group(2).strip()
        elif not line.strip().strip("*").strip():
            current = None  # 段落结束，后面的说明文不属于任何键
        elif current and re.match(r"\s*\*\s+\S", line):
            out[current] += " " + re.sub(r"^\s*\*\s*", "", line).strip()
    return out


# ============================================================ 解析器自检


def test_metadata_stops_at_paragraph_break() -> None:
    """★ 自检：空行必须结束当前键，否则说明文会被吸进 @tags。

    第一性：查询头注释在元数据之后有大段说明文，它们同样匹配"``*`` 后有非空白"。
    不拦住的话 `@tags` 会吸进整段说明，而
    `test_catalog_cwe_matches_file_tags` 只做子串匹配 ——
    说明文里**碰巧提到**某个 CWE 就会被判为一致，检查被架空却显示通过。
    （这不是假想：本次改 OHOS-IPC-003 时就真的踩到了。）
    """
    text = """/**
 * @name x
 * @tags security
 *       external/cwe/cwe-862
 *
 * 说明文里碰巧写着 CWE-999，还有别的 @id 之类字样。
 */
"""
    got = metadata(text)
    assert got["tags"] == "security external/cwe/cwe-862", got["tags"]
    assert "CWE-999" not in got["tags"]


def test_metadata_keeps_folded_continuation() -> None:
    """续行仍然要认 —— 官方风格把 @tags 的值折到下一行。"""
    text = "/**\n * @tags security\n *       external/cwe/cwe-287\n */\n"
    assert metadata(text)["tags"] == "security external/cwe/cwe-287"


# ============================================================ 文件级


def test_pack_manifest_exists() -> None:
    """查询集必须是一个合法的 CodeQL pack，否则 codeql 不认。"""
    manifest = qp.PACK_ROOT / "qlpack.yml"
    assert manifest.exists(), "缺少 qlpack.yml，CodeQL 无法把 querypack 当包加载"
    text = manifest.read_text(encoding="utf-8")
    assert "name:" in text and "dependencies:" in text
    # 库依赖必须对上，否则 import cpp 解析不了
    assert qp.OFFICIAL_LIB in text


def test_every_catalog_entry_has_a_file() -> None:
    for q in qp.CUSTOM_QUERIES:
        assert Path(q.path).is_file(), f"{q.query_id} 指向的文件不存在：{q.path}"


def test_no_orphan_ql_files() -> None:
    """目录里的 .ql 必须都被目录项引用 —— 否则它不会被跑，也不会被维护。"""
    catalogued = {Path(q.path).resolve() for q in qp.CUSTOM_QUERIES}
    orphans = [f.name for f in QL_FILES if f.resolve() not in catalogued]
    assert not orphans, f"这些 .ql 未被目录引用：{orphans}"


@pytest.mark.parametrize("path", QL_FILES, ids=lambda p: p.name)
def test_required_metadata_present(path: Path) -> None:
    meta = metadata(path.read_text(encoding="utf-8"))
    missing = [t for t in REQUIRED_TAGS if t.lstrip("@") not in meta]
    assert not missing, f"{path.name} 缺少元数据：{missing}"


@pytest.mark.parametrize("path", QL_FILES, ids=lambda p: p.name)
def test_kind_is_valid(path: Path) -> None:
    kind = metadata(path.read_text(encoding="utf-8")).get("kind", "")
    assert kind in VALID_KINDS, f"{path.name} 的 @kind 非法：{kind}"


@pytest.mark.parametrize("path", QL_FILES, ids=lambda p: p.name)
def test_query_id_is_valid_codeql_id(path: Path) -> None:
    """@id 用 CodeQL 的 kebab-case 命名，且必须是 cpp/ 前缀。

    第一性：SARIF 的 ruleId 直接取这个值。写成下划线或中文，
    抑制表就永远匹配不上。
    """
    qid = metadata(path.read_text(encoding="utf-8")).get("id", "")
    assert qid.startswith("cpp/"), f"{path.name} 的 @id 应以 cpp/ 开头：{qid}"
    # 允许 cpp/group/name 两段；每段都必须是 kebab-case
    assert re.fullmatch(r"cpp/([a-z0-9]+(-[a-z0-9]+)*/)*[a-z0-9]+(-[a-z0-9]+)*", qid), (
        f"{path.name} 的 @id 不是 kebab-case：{qid}"
    )


@pytest.mark.parametrize("path", QL_FILES, ids=lambda p: p.name)
def test_ohos_rules_declare_a_cwe(path: Path) -> None:
    """每条自定义规则必须挂 CWE —— 这是 CWE 评分项的直接来源。"""
    tags = metadata(path.read_text(encoding="utf-8")).get("tags", "")
    assert re.search(r"external/cwe/cwe-\d+", tags), (
        f"{path.name} 的 @tags 里没有 external/cwe/cwe-NNN：{tags}"
    )


# ============================================================ 目录级


def test_catalog_query_id_matches_file_id() -> None:
    """★ 目录项的 query_id 必须等于文件里的 @id。

    两者不一致时，抑制表按目录项的 ID 配置，而 SARIF 按文件的 @id 上报，
    抑制**静默失效**。
    """
    mismatched: list[str] = []
    for q in qp.CUSTOM_QUERIES:
        file_id = metadata(Path(q.path).read_text(encoding="utf-8")).get("id", "")
        if file_id != q.query_id:
            mismatched.append(f"{q.query_id} ≠ {file_id} ({Path(q.path).name})")
    assert not mismatched, "目录项与文件 @id 不一致：\n  " + "\n  ".join(mismatched)


def test_catalog_cwe_matches_file_tags() -> None:
    """目录里声明的 CWE 必须与文件 @tags 里的一致。"""
    bad: list[str] = []
    for q in qp.CUSTOM_QUERIES:
        tags = metadata(Path(q.path).read_text(encoding="utf-8")).get("tags", "")
        if q.cwe.lower() not in tags.lower():
            bad.append(f"{q.query_id}: 目录写 {q.cwe}，文件 @tags 是 {tags}")
    assert not bad, "\n  ".join(bad)


def test_custom_queries_are_not_in_the_disable_list() -> None:
    """自研规则不能同时出现在关闭名单里 —— 那是配置错误。"""
    custom_ids = {q.query_id for q in qp.CUSTOM_QUERIES}
    assert not (custom_ids & qp.DISABLE)
    assert not (custom_ids & qp.DEMOTE_TO_SEED)


def test_disable_and_demote_are_disjoint() -> None:
    assert not (qp.DISABLE & qp.DEMOTE_TO_SEED)


def test_official_paths_look_like_pack_references() -> None:
    """官方 query 必须用 `包名:相对路径` 的形式，否则 codeql 解析不了。"""
    bad = [
        q.query_id
        for q in qp.OFFICIAL_QUERIES
        if not q.path.startswith(f"{qp.OFFICIAL_PACK}:")
    ]
    assert not bad, f"这些官方 query 的路径格式不对：{bad}"


def test_default_catalog_has_both_kinds() -> None:
    catalog = qp.default_catalog()
    kinds = {q.pack for q in catalog}
    assert kinds == {"custom", "official"}
    assert len(catalog) == len(qp.CUSTOM_QUERIES) + len(qp.OFFICIAL_QUERIES)


def test_default_catalog_can_exclude_official() -> None:
    assert len(qp.default_catalog(include_official=False)) == len(qp.CUSTOM_QUERIES)


# ============================================================ 勘误记录


def test_id_corrections_map_to_no_old_ids_in_use() -> None:
    """★ 被记入勘误的旧 ID 不得再出现在任何生效的配置里。

    第一性：旧 ID 在 CodeQL 里不存在，用它做抑制是静默失效。
    勘误表存在的意义就是让这条约束可被检查。
    """
    in_use = qp.DISABLE | qp.DEMOTE_TO_SEED | {q.query_id for q in qp.default_catalog()}
    stale = set(qp.ID_CORRECTIONS) & in_use
    assert not stale, f"这些 ID 已被勘误为不存在，却仍在使用：{stale}"


def test_corrected_ids_are_the_ones_actually_used() -> None:
    """勘误后的真实 ID 必须真的在生效配置里。"""
    assert qp.ID_CORRECTIONS["cpp/uninitialized-local"] in qp.DISABLE


def test_precision_numbers_are_flagged_unverified() -> None:
    """带实测数字但 ID 曾对不上的规则，必须保留"待重测"标记。"""
    for qid in qp.UNVERIFIED_PRECISION:
        spec = next((q for q in qp.default_catalog() if q.query_id == qid), None)
        if spec is not None:
            assert spec.measured_precision is None, (
                f"{qid} 的精度数字来自 ID 对不上的文献，不能直接继承"
            )
