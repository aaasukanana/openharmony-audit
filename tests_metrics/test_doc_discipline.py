"""硬性纪律与可测数字 —— 按 ARCHITECTURE_DETAILED.md 的指标断言。

对应文档：
  · §2.3 硬性纪律（未验证 PoC 不进报告、所有循环必须有显式 give_up、禁止静默降级）
  · §五 L4(0)(12)：通道由 CWE **确定性**分派，不得交给 LLM
  · §五 L2(4)：8 条自研 OHOS query + 8 条官方 query，各自带 @cwe
  · §五 L2(3)：文档里两个不存在的 CodeQL ID 必须有对照表兜底
  · §五 L0 验收标准：三条冒烟 CVE 必须被 L0-a ∪ L0-b 覆盖，
    且 L0-a 必须在 L0-b 全关时独立跑通
  · §2.1 输入表 / §五 各层的可测数字（阈值、次数、并发）
"""

from __future__ import annotations

import pytest

from ohos_audit.core import (
    MEMORY_CWES,
    Channel,
    Config,
    Finding,
    Loc,
    PoCStatus,
    Severity,
    dispatch_channel,
)
from ohos_audit.l2_dataflow import querypack as qp


def _finding(cwe: str | None) -> Finding:
    return Finding(
        finding_id="f",
        repo="r",
        query_id="q",
        cwe=cwe,
        source=Loc(file="a.c", line=1),
        sink=Loc(file="a.c", line=2),
        severity=Severity.HIGH,
    )


# -------------------------------------------------- §L4(0) 通道确定性分派


@pytest.mark.parametrize("cwe", sorted(MEMORY_CWES))
def test_doc_l4_memory_cwes_route_to_channel_a(cwe: str) -> None:
    """★ 文档 §L4(0)：CWE-787/125/416/476/190/120/122/415 走通道 A（sanitizer 签名）。"""
    from ohos_audit.l4_poc.dispatch import dispatch

    assert dispatch(_finding(cwe)) is Channel.A_FUZZING


@pytest.mark.parametrize("cwe", ["CWE-862", "CWE-863", "CWE-306", "CWE-287", "CWE-284", "CWE-639"])
def test_doc_l4_semantic_cwes_route_to_channel_b(cwe: str) -> None:
    """★ 文档 §L4(0)：授权与认证类走通道 B（差分验证 + SINK_HIT）。

    这正是修订记录 v2 第 1 条要修的问题：单通道会让语义类漏洞整类无法交付。
    """
    from ohos_audit.l4_poc.dispatch import dispatch

    assert dispatch(_finding(cwe)) is Channel.B_DIFFERENTIAL


def test_doc_l4_missing_cwe_defaults_to_channel_b() -> None:
    """★ 文档 §L4 重点实现项 11：CWE 缺失时默认走 B（更保守，差分对内存类同样有效）。"""
    assert dispatch_channel(None) is Channel.B_DIFFERENTIAL
    assert dispatch_channel("") is Channel.B_DIFFERENTIAL


def test_doc_l4_channel_dispatch_has_no_llm_dependency() -> None:
    """★ 文档 §L4 风险表：「通道分派交给 LLM → 不可复现」；分派必须是纯函数。"""
    import inspect

    from ohos_audit.core import dispatch_channel as core_dispatch

    # 分派入口只吃一个 CWE 字符串 —— 没有任何地方能塞进模型或它的输出
    params = list(inspect.signature(core_dispatch).parameters)
    assert params == ["cwe"], f"分派签名里出现了 CWE 之外的输入：{params}"
    # 判定完全由词表驱动
    assert inspect.getsource(core_dispatch).count("MEMORY_CWES") == 1


# ------------------------------------------------------ §2.3 give_up 纪律


def test_doc_give_up_never_returns_success() -> None:
    """★ §2.3：所有循环都必须有显式的放弃路径，**禁止静默降级**。"""
    from ohos_audit.l4_poc.main import route_after_check

    assert route_after_check(PoCStatus.GIVE_UP, 5, 5) == "give_up"
    assert route_after_check(PoCStatus.UNVERIFIED, 5, 5) == "give_up"
    # 超次数但状态仍是 unverified，也必须走 give_up 而不是"成功"
    assert route_after_check(PoCStatus.UNVERIFIED, 6, 5) == "give_up"


def test_doc_verified_status_goes_through_stability_check() -> None:
    """§L4(2)：判据通过 → **稳定性验证**，而不是直接成功。"""
    from ohos_audit.l4_poc.main import route_after_check

    assert route_after_check(PoCStatus.VERIFIED, 1, 5) == "verify_stability"


def test_doc_poc_status_enum_has_flaky_not_only_verified() -> None:
    """§L4(3)：不稳定 → 标记 `flaky`，降级处理，**不冒充 verified**。"""
    names = {item.name for item in PoCStatus}
    assert {"VERIFIED", "UNVERIFIED", "GIVE_UP", "FLAKY"} <= names


# --------------------------------------------------------- §L2 query 集


def test_doc_l2_twelve_custom_queries() -> None:
    """★ 文档 §L2(4)：自研 OHOS query 是核心产出，六类语义模式
    + IPC-005/006（越界读 / 整数溢出）+ IPC-007（接口令牌）
    + NULL-001（跨函数空指针候选路径）+ NULL-002（辅助函数空指针）
    + FD-772（描述符释放）= 12 条。"""
    ids = {q.query_id for q in qp.CUSTOM_QUERIES}
    assert len(ids) == 12, f"自研 query 数量与文档不符：{sorted(ids)}"
    for pattern in (
        "OHOS-SA-001",
        "OHOS-SA-002",
        "OHOS-IPC-001",
        "OHOS-IPC-002",
        "OHOS-IPC-003",
        "OHOS-IPC-004",
        "OHOS-IPC-005",
        "OHOS-IPC-006",
        "OHOS-IPC-007",
        "OHOS-NULL-001",
        "OHOS-NULL-002",
        "OHOS-FD-772",
    ):
        assert pattern in {q.pattern_id for q in qp.CUSTOM_QUERIES}, f"缺模式 {pattern}"


def test_doc_l2_eleven_official_queries() -> None:
    """文档 §L2 充分性 (a)：白名单 query 跑满全仓 —— 官方集为 11 条。"""
    assert len(qp.OFFICIAL_QUERIES) == 11


def test_doc_l2_every_query_carries_cwe_tag() -> None:
    """★ 文档 §L2(4)：「每条 query 必须带 `@cwe` 元数据」—— 直接产出 CWE 分类。"""
    missing = [q.query_id for q in qp.default_catalog() if not q.cwe]
    assert not missing, f"这些 query 没有 CWE 元数据：{missing}"


def test_doc_l2_custom_query_ql_files_exist() -> None:
    """§L2(4)：自研 query 必须以可执行的 `.ql` 形态存在，不能只有元数据。"""
    root = qp.__file__.replace("querypack.py", "querypack")
    from pathlib import Path

    for query in qp.CUSTOM_QUERIES:
        name = query.pattern_id
        assert (Path(root) / f"{name}.ql").is_file(), f"{name}.ql 不存在"


def test_doc_l2_documented_ids_are_corrected() -> None:
    """★ 文档 §L2(3)：文档里两个 CodeQL ID 不存在，代码侧必须有对照表兜底。

    没有对照表，用错 ID 建的抑制表会**静默失效**。
    """
    assert qp.ID_CORRECTIONS["cpp/uninitialized-local"] == "cpp/not-initialised"
    assert qp.ID_CORRECTIONS["cpp/constant-comparison"] == "cpp/dead-code-condition"
    assert (
        qp.ID_CORRECTIONS["cpp/inconsistent-null-check"]
        == "cpp/inconsistent-nullness-testing"
    )


def test_doc_l2_literature_precision_not_inherited() -> None:
    """★ 文档 §L2(3)：「0.961 / 0.989 … **数字不可继承**」，必须由 L7 重测。"""
    assert "cpp/dead-code-condition" in qp.UNVERIFIED_PRECISION
    assert "cpp/inconsistent-nullness-testing" in qp.UNVERIFIED_PRECISION


# ------------------------------------------------- §L0 验收标准（三条冒烟 CVE）


def test_doc_l0_smoke_cves_covered_in_default_mode() -> None:
    """★ 文档 §L0「验收标准」：三条语义类 CVE 必须被 L0-a ∪ L0-b 覆盖。"""
    from ohos_audit.l0_attack_surface.rules import load_rules
    from ohos_audit.l0_attack_surface.smoke import check_smoke

    rules = load_rules(mode="L0-a,L0-b")
    missing = check_smoke(rules.patterns, mode="L0-a,L0-b")
    assert not missing, f"冒烟 CVE 未被覆盖：{missing}"


def test_doc_l0_smoke_passes_with_l0b_disabled() -> None:
    """★ 文档 §L0 判据 3：**把 L0-b 的开关关掉，重跑冒烟测试仍须通过**。

    这是"L0-b 不得成为前置依赖"这条纪律的判定方式，也是 v3 拆解的核心目的。
    """
    from ohos_audit.l0_attack_surface.rules import load_rules
    from ohos_audit.l0_attack_surface.smoke import check_smoke

    rules = load_rules(mode="L0-a")
    assert rules.mode == "L0-a"
    missing = check_smoke(rules.patterns, mode="L0-a")
    assert not missing, f"关掉 L0-b 后冒烟 CVE 失守：{missing}"


def test_doc_l0_rules_carry_provenance() -> None:
    """★ 文档 §L0「产物来源标记」：①–③ 每条规则都必须标注 provenance。"""
    from ohos_audit.l0_attack_surface.rules import load_rules

    rules = load_rules(mode="L0-a,L0-b")
    assert rules.patterns
    bad = [r.id for r in rules.patterns if r.provenance not in {"L0-a", "L0-b"}]
    assert not bad, f"规则缺少 provenance 标记：{bad}"
    assert all(r.provenance == "L0-a" for r in load_rules(mode="L0-a").patterns)


# ------------------------------------------------------ §各层可测数字


def test_doc_l3_thresholds_match_document(cfg: Config) -> None:
    """★ 文档 §L3(4)：`keep_threshold: 0.7` / `drop_threshold: 0.3`，且必须外部可配。"""
    assert cfg.l3.keep_threshold == 0.7
    assert cfg.l3.drop_threshold == 0.3
    with pytest.raises(Exception):
        Config.model_validate(
            {**cfg.model_dump(mode="python"),
             "l3": {**cfg.model_dump(mode="python")["l3"],
                    "keep_threshold": 0.2, "drop_threshold": 0.5}}
        )


def test_doc_l4_attempt_and_stability_bounds(cfg: Config) -> None:
    """文档 §L4 重点实现项 3/§L4(3)：MAX_ATTEMPTS=5、稳定性 N=5。"""
    assert cfg.l4.max_poc_attempts == 5
    assert cfg.l4.poc_stable_runs == 5
    assert cfg.l4.signature_line_tolerance == 5


def test_doc_l6_and_l7_bounds(cfg: Config) -> None:
    """文档 §L6「最多 N 次」、§L7「留出集只在最终验收时跑一次」。"""
    assert cfg.l6.max_patch_attempts >= 1
    assert cfg.l7.holdout_max_runs == 1
