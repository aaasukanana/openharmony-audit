"""离线格式回归，以及可选的官方公告全集验收。"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from ohos_audit.core import SecurityTarget
from ohos_audit.l5_ground import nvd
from ohos_audit.l5_ground.acceptance import (
    EXPECTED_FILES,
    EXPECTED_TARGETS,
    EXPECTED_THIRD_PARTY_ROWS,
    EXPECTED_WITHOUT_CVE,
)
from ohos_audit.l5_ground.advisory import (
    FALLBACK_NVD_TARGET_AMBIGUOUS,
    FALLBACK_NVD_TARGET_NO_CWE,
    FALLBACK_NVD_TARGET_UNKNOWN,
    map_description_to_cwe,
    parse_advisories,
    parse_markdown_table,
)
from ohos_audit.l5_ground.ingest import ingest
from ohos_audit.l5_ground.main import (
    FALLBACK_NVD_ABSENT,
    FALLBACK_NVD_UNAVAILABLE,
)
from ohos_audit.l5_ground.schema import AdvisoryCorpus

# 造 NVD 库的 helper 复用 test_nvd 的那份：它从 tools/build_nvd_db.py 加载**真实
# schema**，不是抄一份。这里再抄一次，就等于把"测试绿但线上打不开"重新引进来。
from ohos_audit.l5_ground.tests.test_nvd import make_db

# 对应官方 2023-01 公告的列布局与链接，描述用短合成文本。
# https://github.com/openharmony/security/blob/ceaf1b4fbe38e46cd18bfcffd7353516bdc34227/zh/security-disclosure/2023/2023-01.md
_HEADERS = [
    "漏洞编号",
    "相关漏洞",
    "漏洞描述",
    "漏洞影响",
    "CVSS3.1基础得分",
    "受影响的版本",
    "受影响的仓库",
    "修复链接",
    "参考链接",
]
_VALUES = [
    "OpenHarmony-SA-2023-0101",
    "CVE-2023-0035",
    "认证绕过",
    "提权",
    "6.5",
    "OpenHarmony-v3.0-LTS到OpenHarmony-v3.0.5-LTS",
    "communication_dsoftbus",
    "[3.0.x](https://gitee.com/openharmony/communication_dsoftbus/pulls/2140)",
    "本项目组上报",
]


def table(headers=None, values=None) -> str:
    headers = _HEADERS if headers is None else headers
    values = _VALUES if values is None else values
    return (
        "\n".join(
            "| " + " | ".join(row) + " |"
            for row in (headers, ["---"] * len(headers), values)
        )
        + "\n"
    )


def write_advisory(tmp_path: Path, text: str) -> Path:
    root = tmp_path / "advisories"
    root.mkdir(exist_ok=True)
    (root / "2023-01.md").write_text(text, encoding="utf-8")
    return root


def test_official_layout_preserves_pr_evidence(ctx, tmp_path):
    corpus = parse_advisories(ctx, write_advisory(tmp_path, table()))
    (target,) = corpus.targets
    assert isinstance(target, SecurityTarget)
    assert target.cve_id == "CVE-2023-0035"  # 不是 OpenHarmony-SA 编号
    assert target.repo == "communication_dsoftbus"
    assert target.fix_commit is None  # pulls/2140 不是提交
    assert target.fix_urls == [
        "https://gitee.com/openharmony/communication_dsoftbus/pulls/2140"
    ]
    assert target.advisory_files == ["2023-01.md"]
    assert target.cwe is None
    assert target.cvss == 6.5
    assert corpus.synced_at == ""  # 本地读取不能冒充远端同步
    assert len(corpus.file_hashes["2023-01.md"]) == 64
    assert not corpus.parse_warnings


def test_reordered_columns_and_new_columns(ctx, tmp_path):
    pairs = list(zip(_HEADERS, _VALUES, strict=True))[::-1]
    headers, values = map(list, zip(*pairs, strict=True))
    headers.insert(1, "新增列")
    values.insert(1, "ignore")
    corpus = parse_advisories(ctx, write_advisory(tmp_path, table(headers, values)))
    assert corpus.targets[0].cve_id == "CVE-2023-0035"
    assert corpus.targets[0].cvss == 6.5


def test_english_layout_and_multiline_versions(ctx, tmp_path):
    headers = [
        "CVE",
        "Vulnerability Description",
        "CVSS3.1 Base Score",
        "affected versions",
        "affected projects",
        "fix link",
    ]
    values = [
        "CVE-2024-12345",
        "explicit CWE-416",
        "8.1",
        "v1 through v2<br />v3",
        "[repo](https://gitee.com/openharmony/repo)",
        "https://gitee.com/openharmony/repo/pulls/1",
    ]
    (target,) = parse_advisories(
        ctx, write_advisory(tmp_path, table(headers, values))
    ).targets
    assert target.affected_versions == ["v1 through v2", "v3"]
    assert target.repo == "repo"
    assert target.cwe == "CWE-416"


@pytest.mark.parametrize(
    "url,expected",
    [
        (
            "https://github.com/openharmony/communication_dsoftbus/commit/" + "a" * 40,
            "a" * 40,
        ),
        (
            "https://gitee.com/openharmony/communication_dsoftbus/commits/" + "b" * 40,
            "b" * 40,
        ),
        ("https://gitee.com/openharmony/communication_dsoftbus/pulls/123", None),
        ("https://gitee.com/openharmony/communication_dsoftbus/commit/abc1234", None),
        ("https://github.com/other/communication_dsoftbus/commit/" + "a" * 40, None),
        ("https://github.com/openharmony/other_repo/commit/" + "a" * 40, None),
    ],
)
def test_commit_requires_full_hash_and_matching_repository(
    ctx, tmp_path, url, expected
):
    values = _VALUES.copy()
    values[7] = url
    (target,) = parse_advisories(
        ctx, write_advisory(tmp_path, table(values=values))
    ).targets
    assert target.fix_commit == expected


def test_duplicates_merge_evidence_and_do_not_choose_between_branch_fixes(
    ctx, tmp_path
):
    values = _VALUES.copy()
    values[7] = (
        "https://github.com/openharmony/communication_dsoftbus/commit/" + "a" * 40
    )
    root = write_advisory(tmp_path, table(values=values))
    values[5] = "v4"
    values[7] = (
        "https://github.com/openharmony/communication_dsoftbus/commit/" + "b" * 40
    )
    (root / "2023-02.md").write_text(table(values=values), encoding="utf-8")
    (target,) = parse_advisories(ctx, root).targets
    assert len(target.fix_urls) == len(target.advisory_files) == 2
    assert "v4" in target.affected_versions
    assert target.fix_commit is None


def test_mixed_commit_and_unresolved_pr_stays_unknown(ctx, tmp_path):
    values = _VALUES.copy()
    values[7] += (
        "<br/>https://github.com/openharmony/communication_dsoftbus/commit/" + "a" * 40
    )
    (target,) = parse_advisories(
        ctx, write_advisory(tmp_path, table(values=values))
    ).targets
    assert target.fix_commit is None
    assert len(target.fix_urls) == 2


@pytest.mark.parametrize("repo", ["..", ".", "../other", "repo/path"])
def test_repository_must_be_a_single_name(ctx, tmp_path, repo):
    values = _VALUES.copy()
    values[6] = repo
    corpus = parse_advisories(ctx, write_advisory(tmp_path, table(values=values)))
    assert not corpus.targets
    assert "repository" in corpus.parse_warnings[0]


def test_same_fix_url_does_not_merge_different_cves(ctx, tmp_path):
    values = _VALUES.copy()
    values[1] = "CVE-2023-0036"
    corpus = parse_advisories(
        ctx, write_advisory(tmp_path, table() + "\n" + table(values=values))
    )
    assert [t.cve_id for t in corpus.targets] == ["CVE-2023-0035", "CVE-2023-0036"]


def test_conflicting_score_is_disclosed(ctx, tmp_path):
    values = _VALUES.copy()
    values[4] = "8.0"
    corpus = parse_advisories(
        ctx, write_advisory(tmp_path, table() + "\n" + table(values=values))
    )
    assert corpus.targets[0].cvss == 6.5
    assert "conflicting cvss" in corpus.parse_warnings[0]


@pytest.mark.parametrize("score", ["not a score", "nan", "inf", "-1", "10.1"])
def test_invalid_cvss_stays_unknown_and_is_disclosed(ctx, tmp_path, score):
    values = _VALUES.copy()
    values[4] = score
    corpus = parse_advisories(ctx, write_advisory(tmp_path, table(values=values)))
    assert corpus.targets[0].cvss is None
    assert "invalid CVSS" in corpus.parse_warnings[0]
    assert ctx.degradations.items[0].fallback == "advisory_incomplete"


def test_third_party_explicit_opt_in_even_for_non_third_party_repo_name(ctx, tmp_path):
    third = table(
        ["CVE", "严重程度", "受影响的OpenHarmony版本", "修复链接"],
        [
            "CVE-2022-3046",
            "高",
            "v3.1",
            "https://gitee.com/openharmony/web_webview/pulls/349",
        ],
    )
    root = write_advisory(tmp_path, table() + "\n" + third)
    corpus = parse_advisories(ctx, root)
    assert len(corpus.targets) == 1
    assert corpus.skipped_third_party_rows == 1
    ctx.cfg.l5.enable_third_party_scan = True
    corpus = parse_advisories(ctx, root)
    assert len(corpus.targets) == 2
    assert corpus.targets[0].repo == "web_webview"


def test_no_cve_and_malformed_row_are_not_silently_accepted(ctx, tmp_path):
    values = _VALUES.copy()
    values[1] = "NA"
    corpus = parse_advisories(
        ctx,
        write_advisory(
            tmp_path, table() + "| too | short |\n\n" + table(values=values)
        ),
    )
    assert len(corpus.targets) == 1
    assert corpus.skipped_without_cve == 1
    assert any("expected 9 cells" in w for w in corpus.parse_warnings)
    assert len(ctx.degradations.items) == len(corpus.parse_warnings)


def test_multiple_cves_and_missing_repository_are_rejected(ctx, tmp_path):
    values = _VALUES.copy()
    values[1] += "<br/>CVE-2023-0036"
    text = table(values=values)
    values[1], values[6] = "CVE-2023-0035", ""
    corpus = parse_advisories(
        ctx, write_advisory(tmp_path, text + "\n" + table(values=values))
    )
    assert not corpus.targets
    assert any("multiple CVEs" in w for w in corpus.parse_warnings)
    assert any("repository" in w for w in corpus.parse_warnings)


def test_parser_handles_fences_alignment_and_optional_edge_pipes():
    text = "```md\n" + table() + "```\n" + "name | value\n:--- | ---:\na | b\\|c\n"
    assert parse_markdown_table(text) == [{"name": "a", "value": "b|c"}]


def test_duplicate_headers_are_rejected():
    assert parse_markdown_table("| CVE | CVE |\n| --- | --- |\n| a | b |") == []


def test_invalid_utf8_does_not_discard_other_files(ctx, tmp_path):
    root = write_advisory(tmp_path, table())
    (root / "broken.md").write_bytes(b"\xff\xfe\x00")
    corpus = parse_advisories(ctx, root)
    assert len(corpus.targets) == 1
    assert "broken.md" in corpus.parse_warnings[0]


def test_full_checkout_prefers_chinese(ctx, tmp_path):
    root = tmp_path / "security"
    for language in ("zh", "en"):
        folder = root / language / "security-disclosure"
        folder.mkdir(parents=True)
        (folder / "2023-01.md").write_text(table(), encoding="utf-8")
    assert parse_advisories(ctx, root).files_scanned == 1


def test_missing_and_empty_directories_fail(ctx, tmp_path):
    with pytest.raises(FileNotFoundError):
        parse_advisories(ctx, tmp_path / "missing")
    with pytest.raises(ValueError, match="Markdown"):
        parse_advisories(ctx, tmp_path)


def test_artifacts_roundtrip_and_deduplicate(ctx, tmp_path):
    root = write_advisory(tmp_path, table())
    first, second = ingest(ctx, root), ingest(ctx, root)
    assert first.artifacts == second.artifacts
    corpus = ctx.store.get_json(first.artifacts["advisory_corpus"], AdvisoryCorpus)
    targets = json.loads(ctx.store.get_text(first.artifacts["security_targets"]))
    assert targets == [t.model_dump(mode="json") for t in corpus.targets]
    assert isinstance(corpus.targets[0], SecurityTarget)


@pytest.mark.parametrize(
    "description,expected",
    [
        ("use after free", None),
        ("CWE-416", "CWE-416"),
        ("CWE-416 and CWE-787", None),
        ("CWE-416 / cwe-416", "CWE-416"),
    ],
)
def test_cwe_mapping_never_guesses(description, expected):
    assert map_description_to_cwe(description) == expected


@pytest.mark.slow
def test_official_corpus_acceptance(ctx):
    root = os.environ.get("OHOS_SECURITY_ROOT")
    if not root:
        pytest.skip("设置 OHOS_SECURITY_ROOT 为官方 security checkout；不联网")
    corpus = parse_advisories(ctx, Path(root))
    assert len(corpus.targets) == EXPECTED_TARGETS
    assert corpus.files_scanned == EXPECTED_FILES
    assert corpus.skipped_third_party_rows == EXPECTED_THIRD_PARTY_ROWS
    assert corpus.skipped_without_cve == EXPECTED_WITHOUT_CVE
    target = next(t for t in corpus.targets if t.cve_id == "CVE-2023-0035")
    assert target.repo == "communication_dsoftbus"
    assert target.fix_commit is None
    assert any("pulls/2140" in url for url in target.fix_urls)
    assert all(
        t.repo and t.affected_versions and t.advisory_files for t in corpus.targets
    )


# ============================================================ NVD 接线
#
# 官方公告 225 条里**一条 CWE 都没写**，所以 ``SecurityTarget.cwe`` 在接入 NVD
# 之前恒为 None，而 ``l7_report/benchmark.py`` 的 ``_eligible_targets`` 要求它非空
# ——那是 L7 基准集恒为 0 样本的第一道闸。
#
# 这一组守两件事：填得对（公告优先、唯一才填），以及**填不上时留下具名降级**。
# 静默留空是这个项目最警惕的失败形态："查了没有" 与 "根本没查" 长得一样。


def _nvd_table(description: str = "认证绕过", cve: str = "CVE-2023-0035") -> str:
    values = _VALUES.copy()
    values[1], values[2] = cve, description
    return table(values=values)


def _nvd_conn(tmp_path: Path, cves: dict):
    return nvd.open_db(make_db(tmp_path / "cve.db", cves=cves))


def test_advisory_text_outranks_nvd(ctx, tmp_path):
    """口径是 advisory > nvd：公告正文里字面写出 CWE 时不下探 NVD。"""
    conn = _nvd_conn(tmp_path, {"CVE-2023-0035": ["CWE-294"]})
    try:
        (target,) = parse_advisories(
            ctx,
            write_advisory(tmp_path, _nvd_table("explicit CWE-416")),
            nvd_conn=conn,
        ).targets
    finally:
        conn.close()
    assert target.cwe == "CWE-416"
    assert target.cwe_source == "advisory"


def test_nvd_fills_the_cwe_the_advisory_never_had(ctx, tmp_path):
    """★ 本次接线的全部理由：公告不含 CWE，NVD 的唯一值补上这个空白。"""
    conn = _nvd_conn(tmp_path, {"CVE-2023-0035": ["CWE-294"]})
    try:
        (target,) = parse_advisories(
            ctx, write_advisory(tmp_path, _nvd_table()), nvd_conn=conn
        ).targets
    finally:
        conn.close()
    assert target.cwe == "CWE-294"
    assert target.cwe_source == "nvd"


def test_ambiguous_nvd_cwe_stays_unknown_and_is_disclosed(ctx, tmp_path):
    """连权威来源自己都不唯一时不挑一个——挑一个就是把不确定伪装成确定。"""
    conn = _nvd_conn(
        tmp_path,
        {
            "CVE-2023-0035": [
                ("CWE-125", "Primary", "nvd@nist.gov"),
                ("CWE-787", "Primary", "nvd@nist.gov"),
            ]
        },
    )
    try:
        (target,) = parse_advisories(
            ctx, write_advisory(tmp_path, _nvd_table()), nvd_conn=conn
        ).targets
    finally:
        conn.close()
    assert target.cwe is None
    assert target.cwe_source == ""
    hits = [
        d for d in ctx.degradations.items if d.fallback == FALLBACK_NVD_TARGET_AMBIGUOUS
    ]
    assert len(hits) == 1
    assert "CVE-2023-0035" in hits[0].error


def test_unknown_cve_in_nvd_stays_unknown_and_is_disclosed(ctx, tmp_path):
    """ "库里没有这条 CVE" 必须与 "根本没查库" 分得开。"""
    conn = _nvd_conn(tmp_path, {"CVE-1999-0001": ["CWE-787"]})
    try:
        (target,) = parse_advisories(
            ctx, write_advisory(tmp_path, _nvd_table()), nvd_conn=conn
        ).targets
    finally:
        conn.close()
    assert target.cwe is None
    assert target.cwe_source == ""
    hits = [
        d for d in ctx.degradations.items if d.fallback == FALLBACK_NVD_TARGET_UNKNOWN
    ]
    assert len(hits) == 1


def test_nvd_placeholder_is_not_adopted_as_a_cwe(ctx, tmp_path):
    """占位符不是分类结果（``nvd.py`` 纪律③）：NVD-CWE-noinfo 不许进 cwe 字段。"""
    conn = _nvd_conn(tmp_path, {"CVE-2023-0035": ["NVD-CWE-noinfo"]})
    try:
        (target,) = parse_advisories(
            ctx, write_advisory(tmp_path, _nvd_table()), nvd_conn=conn
        ).targets
    finally:
        conn.close()
    assert target.cwe is None
    hits = [
        d for d in ctx.degradations.items if d.fallback == FALLBACK_NVD_TARGET_NO_CWE
    ]
    assert len(hits) == 1
    assert "NVD-CWE-noinfo" in hits[0].error


def test_without_a_connection_nothing_changes(ctx, tmp_path):
    """回归护栏：缺省 None 时与接线前逐字一致——不填、也不记任何降级。"""
    corpus = parse_advisories(ctx, write_advisory(tmp_path, _nvd_table()))
    assert corpus.targets[0].cwe is None
    assert corpus.targets[0].cwe_source == ""
    assert not corpus.parse_warnings
    assert not ctx.degradations.items


def test_merged_duplicate_rows_keep_the_value_and_its_source_together(ctx, tmp_path):
    """先出现的行没有 CWE、后出现的行有 —— 补上值时来源必须一起补。

    只补值不补来源，产物就会变成"cwe=CWE-787 而 cwe_source 是空"，
    下游仲裁会把这个值当成来源不明的输入。
    """
    root = write_advisory(tmp_path, _nvd_table())  # 描述里无 CWE，且库里没有这条 CVE
    (root / "2023-02.md").write_text(_nvd_table("explicit CWE-787"), encoding="utf-8")
    conn = _nvd_conn(tmp_path, {"CVE-1999-0001": ["CWE-294"]})
    try:
        (target,) = parse_advisories(ctx, root, nvd_conn=conn).targets
    finally:
        conn.close()
    assert target.cwe == "CWE-787"
    assert target.cwe_source == "advisory"


# ============================================================ ingest 的接线与可见性


def test_ingest_opens_the_configured_nvd_db(ctx, tmp_path):
    """端到端：配了 ``l5.nvd_db``，``ingest`` 出来的目标就带 CWE。"""
    ctx.cfg.l5.nvd_db = str(
        make_db(tmp_path / "cve.db", cves={"CVE-2023-0035": ["CWE-294"]})
    )
    result = ingest(ctx, write_advisory(tmp_path, _nvd_table()))
    assert result.metrics.extra["targets_with_cwe"] == 1
    assert result.metrics.extra["targets_with_nvd_cwe"] == 1
    targets = json.loads(ctx.store.get_text(result.artifacts["security_targets"]))
    assert targets[0]["cwe"] == "CWE-294"
    assert targets[0]["cwe_source"] == "nvd"


def test_ingest_without_nvd_db_discloses_the_gap(ctx, tmp_path):
    """没配库是部署选择，但它压掉的是"CWE 分类准确性"整整一项，必须看得见。"""
    ctx.cfg.l5.nvd_db = ""
    result = ingest(ctx, write_advisory(tmp_path, _nvd_table()))
    assert FALLBACK_NVD_ABSENT in {d.fallback for d in ctx.degradations.items}
    assert result.metrics.extra["targets_with_cwe"] == 0


def test_ingest_survives_an_unopenable_nvd_db(ctx, tmp_path):
    """库不在不该让公告导入失败——公告里的 CVE/仓库/版本一个都不会少。"""
    ctx.cfg.l5.nvd_db = str(tmp_path / "gone.db")
    result = ingest(ctx, write_advisory(tmp_path, _nvd_table()))
    kinds = {d.fallback for d in ctx.degradations.items}
    assert FALLBACK_NVD_UNAVAILABLE in kinds
    assert FALLBACK_NVD_ABSENT not in kinds, "配了就不该再报'没配'"
    assert result.metrics.extra["targets"] == 1
