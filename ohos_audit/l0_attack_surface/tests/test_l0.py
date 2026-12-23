"""L0 的测试。

第一性：这层最重要的两条测试——保底与负样本——
都可以在没有 CodeQL、没有构建、没有 LLM 的情况下跑。
先把它们写出来，再动实现。

本文件分四组：
  · 冒烟闸门（本层"做完了"的定义）
  · 提取（攻击面完善度的地基，两个后端都要一致）
  · 规则与准入（保底纪律的技术落地）
  · 排序与覆盖矩阵（确定性与可审计性）
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from ohos_audit.core import (
    AdmissionRejected,
    CallMatch,
    ConfigError,
    CoverageGap,
    EntryType,
    GuardedOp,
    PatternSpec,
    SecurityTarget,
    SourceSpec,
    make_result,
)
from ohos_audit.l0_attack_surface import collector
from ohos_audit.l0_attack_surface.admit import (
    AdmissionReport,
    CannotVerify,
    admit_all,
    check_symbols_exist,
)
from ohos_audit.l0_attack_surface.collector import (
    ScannerStats,
    parse_idl_file,
    parse_stub_file,
    scan_repo,
)
from ohos_audit.l0_attack_surface.coverage import (
    CWE_TOP_25_2025,
    apply_measured_gaps,
    build_coverage_matrix,
    compare_gaps,
    cwe_universe,
    select_gaps,
)
from ohos_audit.l0_attack_surface.infer import Inference, build_prompt, infer_specs
from ohos_audit.l0_attack_surface.main import PriorEvidence
from ohos_audit.l0_attack_surface.main import run as l0_run
from ohos_audit.l0_attack_surface.rank import build_target_plans, rank_repos
from ohos_audit.l0_attack_surface.rules import load_rules, manual_root
from ohos_audit.l0_attack_surface.schema import (
    CoverageMatrix,
    GapFeedback,
    ParserBackend,
    RuleSet,
)
from ohos_audit.l0_attack_surface.smoke import SMOKE_CVES, check_smoke

from .conftest import STUB_SOURCE, FakeRunner

# ============================================================ 冒烟闸门


def test_smoke_cve_list_is_intact() -> None:
    """冒烟清单本身就是资产，被误改会让"L0 做完了"的判据失效。"""
    assert len(SMOKE_CVES) == 3
    assert {c[0] for c in SMOKE_CVES} == {
        "CVE-2023-0035", "CVE-2023-0036", "CVE-2022-38064",
    }


def test_l0a_alone_covers_smoke_cves() -> None:
    """★ 保底测试：关掉 L0-b，三条 CVE 仍须全过。

    第一性：这是"L0-b 不得成为前置依赖"这条纪律的技术落地。
    没有这条测试，纪律只是一句话。
    """
    rules = load_rules(root=manual_root(), mode="L0-a")  # 关键：只加载 L0-a
    assert check_smoke(rules.patterns, mode="L0-a") == []


def test_smoke_gate_actually_rejects(tmp_path) -> None:
    """★ 闸门的负向守护：删掉一条规则，它必须报出来。

    第一性：一个永远返回"通过"的闸门等于没有闸门，而它<b>看起来</b>
    是绿的。所以必须有一条测试证明它会失败——这是所有守卫测试里
    最容易被漏掉、也最该有的一条。
    """
    # 复制规则库并删掉 OHOS-SA-002 —— 冒烟清单里两条 CVE 靠它
    import shutil

    from ohos_audit.l0_attack_surface.rules import load_pattern

    shutil.copytree(manual_root(), tmp_path / "manual")
    (tmp_path / "manual" / "patterns" / "OHOS-SA-002.yaml").unlink()

    rules = RuleSet(
        patterns=[
            load_pattern(p)
            for p in sorted((tmp_path / "manual" / "patterns").glob("*.yaml"))
        ],
        mode="L0-a",
    )
    missing = check_smoke(rules.patterns, mode="L0-a")
    assert any("OHOS-SA-002" in m for m in missing), missing
    assert any("CVE-2023-0035" in m for m in missing), missing


def test_smoke_gate_rejects_rule_that_hangs_empty() -> None:
    """挂空的规则比没有规则更糟——它会被算进覆盖率。

    闸门必须能识别"没有任何判据"的规则，否则覆盖率声明是假的。
    """
    hollow = PatternSpec(
        id="OHOS-SA-001",
        semantics="",  # 缺语义
        cwe="",  # 缺 CWE
        provenance="L0-a",
    )
    missing = check_smoke([hollow], mode="L0-a")
    # 三条 CVE 都要报出来，而 OHOS-SA-001 那条的原因是"规则自身不完整"，
    # 不是"规则没加载"——两种失败要能分辨
    assert len(missing) == 3
    sa001 = next(m for m in missing if "OHOS-SA-001" in m)
    assert "缺少 semantics" in sa001
    assert "未加载" not in sa001


# ============================================================ 提取


def test_stub_and_idl_extraction(stub_repo, ctx) -> None:
    """一个 case 就是一个攻击面入口，两个来源都要收到。"""
    items = scan_repo(ctx, "communication_dsoftbus")

    stubs = {(i.class_name, i.method_name): i for i in items if i.stub_file.endswith(".cpp")}
    assert ("SoftbusClientStub", "OPEN_SESSION") in stubs
    assert ("SoftbusClientStub", "0x12") in stubs
    # 数字标签要还原成 int；符号常量拿不到就是 None，不许猜
    assert stubs[("SoftbusClientStub", "0x12")].code == 18
    assert stubs[("SoftbusClientStub", "OPEN_SESSION")].code is None
    # default 分支不可被调用方寻址，不构成攻击面入口
    assert not any(label == "default" for _, label in stubs)

    idls = {(i.class_name, i.method_name): i for i in items if i.stub_file.endswith(".idl")}
    assert ("ISoftbusClient", "OpenSession") in idls
    assert idls[("ISoftbusClient", "OpenSession")].params == ["String name"]


def test_extraction_is_deterministic_and_deduped(stub_repo, ctx) -> None:
    """产物必须逐字节可复现，否则内容寻址缓存全部失效。"""
    first = scan_repo(ctx, "communication_dsoftbus")
    second = scan_repo(ctx, "communication_dsoftbus")
    assert first == second
    assert first == sorted(first, key=lambda i: (i.repo, i.class_name, i.method_name))


def test_scanner_backend_matches_tree_sitter(stub_repo, monkeypatch) -> None:
    """★ 两个后端必须产出<b>同一种</b>结果。

    第一性：降级后端存在的意义是"装不上 tree-sitter 时结果不变差到不能用"。
    若两者的产出形态不同，下游（L0-b / rank / L1 的 context）就得知道
    自己跑在哪个后端上——那正是这套双后端设计要避免的事。
    """
    path = stub_repo / "interfaces" / "softbus_client_stub.cpp"

    with_ts = parse_stub_file(path, repo="r", root=stub_repo)

    # 强制走扫描器：把解析器置空并跳过探测
    monkeypatch.setattr(collector, "_PARSER", None)
    monkeypatch.setattr(collector, "_PROBED", True)
    assert collector.backend_name() == "scanner"

    with_scanner = parse_stub_file(path, repo="r", root=stub_repo)
    assert with_ts == with_scanner
    assert with_ts, "夹具本身没被解析出任何接口，这条测试就没有意义"


def test_scanner_ignores_case_in_comments_and_strings(stub_repo, monkeypatch) -> None:
    """★ 注释里的 case 不许被认成攻击面入口。

    第一性：多认一个分支会一路带到 L0-b 和报告里，且无法察觉。
    这正是"不许用正则"这条纪律要防的事。
    """
    path = stub_repo / "interfaces" / "noisy_stub.cpp"
    path.write_text(
        "// case GHOST_FROM_COMMENT: 这是注释，不是分支\n"
        'const char *kDoc = "case GHOST_FROM_STRING:";\n'
        + STUB_SOURCE,
        encoding="utf-8",
    )

    monkeypatch.setattr(collector, "_PARSER", None)
    monkeypatch.setattr(collector, "_PROBED", True)
    labels = {i.method_name for i in parse_stub_file(path, repo="r", root=stub_repo)}
    assert "GHOST_FROM_COMMENT" not in labels
    assert "GHOST_FROM_STRING" not in labels


#: 嵌套 switch、模板实参的调用、四种 cast、限定返回类型、八进制标签。
#: 每一条都曾是两个后端<b>实测过</b>的分歧点——写进夹具是为了让它们
#: 再次出现时被这条测试挡住。
#:
#: 内层 switch 尤其重要：它在攻击面建模里不是一个"边角情况"。
#: 一条 IPC 命令的处理体里再 switch 一次是这个代码库的常见写法，
#: 漏掉它会让内层调度到的处理函数从攻击面上消失。
ADVERSARIAL_STUB = """#include "adversarial_stub.h"

namespace OHOS {
class AdversarialStub : public IRemoteStub<IAdversarial> {
public:
    std::u16string OnRemoteRequest(uint32_t code, MessageParcel &data,
                                   MessageParcel &reply, MessageOption &option) override
    {
        switch (code) {
            case OPEN_SESSION: {
                std::u16string name = data.ReadString();
                switch (SubCode(data)) {
                    case INNER_A:
                        HandleInnerA(data);
                        break;
                    case INNER_B:
                        HandleInnerB(data);
                        break;
                    default:
                        HandleUnknown(data);
                        break;
                }
                reply.WriteInt32(OpenSession(name));
                break;
            }
            case 010: {
                GetVector<int>(data);
                DoWork<Key, Value>(data);
                (void)static_cast<Foo *>(data.ReadRaw());
                (void)reinterpret_cast<Bar *>(0);
                IPCSkeleton::GetCallingTokenID();
                std::vector<int>::push_back(2);
                obj.template fetch<Key>(3);
                break;
            }
            default:
                return IPCObjectStub::OnRemoteRequest(code, data, reply, option);
        }
        return {};
    }
};
} // namespace OHOS
"""


ATTR_ADVERSARIAL_STUB = """namespace OHOS {
// 类名前面挂着属性宏：类名是 AttrStub，不是 __attribute__。
class __attribute__((visibility("default"))) AttrStub : public IRemoteStub<IAttr> {
public:
    int32_t OnRemoteRequest(uint32_t code, MessageParcel &data,
                            MessageParcel &reply, MessageOption &option) override
    {
        switch (code) {
            case 'x': {
                // 正文里既有 " 也有 }：按普通字面量处理会把函数体截断
                const char *tag = R"(raw "with brace } inside)";
                int32_t mask = 1'000;
                HandleRaw(reply, tag, mask);
                break;
            }
            case 0'20: {
                // 声明不是调用
                std::lock_guard<std::mutex> lk(mutex_);
                // new 表达式的构造名也不是调用
                auto *p = new (std::nothrow) Worker(1);
                HandleNew(p);
                break;
            }
            default:
                return ERR_NONE;
        }
    }
};
} // namespace OHOS
"""


def test_scanner_matches_tree_sitter_on_attributes_literals_and_declarations(
    stub_repo, monkeypatch
) -> None:
    """★ 双后端一致性，覆盖属性宏 / 字面量边界 / 声明与 new。

    第一性：夹具的覆盖面就是一致性测试的覆盖面——夹具不到的形态，
    测试等于没写。下面每一类都是实测出来的分歧点，而且每一类都<b>不报错</b>：

    * 属性宏包着的类：扫描器原先整类看不见（漏一整类攻击面）；
    * ``case 'x':``：标签在掩码里被挖空，整条分支消失；
    * ``R"(... "..." ...)"``：函数体从正文里那个 ``"`` 处被截断；
    * ``1'000``：撇号被当成字面量起始，掩码一直挖到文件尾；
    * ``std::lock_guard<…> lk(m);`` 与 ``new (…) Foo(1)``：不是调用，却被报成调用。
    """
    path = stub_repo / "interfaces" / "attr_adversarial_stub.cpp"
    path.write_text(ATTR_ADVERSARIAL_STUB, encoding="utf-8")

    with_ts = parse_stub_file(path, repo="r", root=stub_repo)

    monkeypatch.setattr(collector, "_PARSER", None)
    monkeypatch.setattr(collector, "_PROBED", True)
    assert collector.backend_name() == "scanner"
    with_scanner = parse_stub_file(path, repo="r", root=stub_repo)

    assert with_ts, "夹具本身没被解析出任何接口"
    assert with_ts == with_scanner

    by_label = {i.method_name: i for i in with_ts}
    # 类名取对了，才可能按 stub 筛出来
    assert {i.class_name for i in with_ts} == {"AttrStub"}
    # 字符字面量标签与带分隔符的八进制标签都必须在。
    # ``default`` 不在此列：L0 按设计忽略它（默认分支不可被调用方寻址），
    # 而 ``iter_switch_cases`` 本身是产出它的——是否忽略由调用方决定。
    assert set(by_label) == {"'x'", "0'20"}
    assert by_label["0'20"].code == 16
    # 原始字符串正文里那个 } 不许把函数体截断
    assert by_label["'x'"].body_calls == ["HandleRaw"]
    # 声明与 new 表达式都不是调用
    assert by_label["0'20"].body_calls == ["HandleNew"]


def test_scanner_matches_tree_sitter_on_nested_and_exotic_calls(
    stub_repo, monkeypatch
) -> None:
    """★ 双后端一致性，覆盖此前夹具打不到的那几类。

    第一性：``STUB_SOURCE`` 里没有嵌套 switch、没有模板实参的调用、
    没有限定返回类型，所以上面那条一致性测试<b>看起来是绿的</b>，
    而这几类全是实测过的分歧点。夹具的覆盖面就是那条测试的覆盖面——
    夹具不到的地方，测试等于没写。
    """
    path = stub_repo / "interfaces" / "adversarial_stub.cpp"
    path.write_text(ADVERSARIAL_STUB, encoding="utf-8")

    with_ts = parse_stub_file(path, repo="r", root=stub_repo)

    monkeypatch.setattr(collector, "_PARSER", None)
    monkeypatch.setattr(collector, "_PROBED", True)
    assert collector.backend_name() == "scanner"
    with_scanner = parse_stub_file(path, repo="r", root=stub_repo)

    assert with_scanner, "夹具本身没被解析出任何接口"
    assert with_ts == with_scanner

    # 内层标签不许成为独立的攻击面入口
    labels = {i.method_name for i in with_ts}
    assert labels == {"OPEN_SESSION", "010"}

    # 内层处理函数的调用要记在外层那条命令名下
    by_label = {i.method_name: i for i in with_ts}
    assert "HandleInnerA" in by_label["OPEN_SESSION"].body_calls
    assert "HandleInnerB" in by_label["OPEN_SESSION"].body_calls
    # 八进制标签要读成 8
    assert by_label["010"].code == 8


def test_missing_repo_degrades_instead_of_raising(ctx) -> None:
    """★ 一仓缺失不得中断整批 —— 100+ 仓的跑批里这是常态。"""
    assert scan_repo(ctx, "does_not_exist") == []
    items = ctx.degradations.items
    assert items and items[-1].fallback == "repo_not_available"
    assert "does_not_exist" in items[-1].error
    assert items[-1].impact  # 降级必须带后果描述，否则到不了报告


def test_idl_without_interface_wrapper_falls_back_to_filename(stub_repo) -> None:
    path = stub_repo / "interfaces" / "bare.idl"
    path.write_text("void DoThing([in] int fd);\n", encoding="utf-8")
    items = parse_idl_file(path, repo="r", root=stub_repo)
    assert [i.method_name for i in items] == ["DoThing"]
    assert items[0].class_name == "bare"


# ============================================================ 规则加载


def test_load_rules_filters_by_provenance() -> None:
    """--rules=L0-a 必须只留下 L0-a 的规则，这是保底纪律的分界线。"""
    all_rules = load_rules(root=manual_root(), mode="L0-a,L0-b")
    only_a = load_rules(root=manual_root(), mode="L0-a")
    assert all(r.provenance == "L0-a" for r in only_a.patterns)
    assert len(only_a.patterns) <= len(all_rules.patterns)
    # 手工规则库目前全是 L0-a，所以两者应当相等——不等就说明有规则漏标了出处
    assert len(only_a.patterns) == len(all_rules.patterns)


def test_load_rules_is_sorted_by_id() -> None:
    """规则顺序会一路影响 findings 顺序和报告字节，必须显式排序。"""
    rules = load_rules(root=manual_root(), mode="L0-a")
    ids = [p.id for p in rules.patterns]
    assert ids == sorted(ids)
    assert [s.id for s in rules.sources] == sorted(s.id for s in rules.sources)
    assert [s.id for s in rules.sinks] == sorted(s.id for s in rules.sinks)


def test_load_rules_rejects_unknown_mode() -> None:
    with pytest.raises(ConfigError):
        load_rules(root=manual_root(), mode="L0-c")


def test_load_rules_fails_loudly_on_broken_file(tmp_path) -> None:
    """★ 坏规则必须报错，不许静默跳过。

    第一性：静默跳过的后果是"运行成功、报告说覆盖 100%、而那条规则
    根本不在"。虚假的覆盖声明比已知的缺口更糟——它让人不再去找那个缺口。
    """
    import shutil

    shutil.copytree(manual_root(), tmp_path / "manual")
    (tmp_path / "manual" / "patterns" / "OHOS-SA-001.yaml").write_text(
        "id: OHOS-SA-001\nsemantics: 少了 cwe 字段\n", encoding="utf-8"
    )
    with pytest.raises(ConfigError) as err:
        load_rules(root=tmp_path / "manual", mode="L0-a")
    # 报错必须指名道姓说是哪个文件——规则库有几个文件，不知道哪个等于没报错
    assert "OHOS-SA-001" in str(err.value)


def test_every_rule_carries_cwe_and_provenance() -> None:
    """攻击面的完善度：每条规则都要能回答"我覆盖的是哪个 CWE"。"""
    rules = load_rules(root=manual_root(), mode="L0-a")
    assert rules.patterns, "规则库空了"
    for pattern in rules.patterns:
        assert pattern.cwe.startswith("CWE-"), pattern.id
        assert pattern.provenance == "L0-a", pattern.id
        assert pattern.sensitive_ops or pattern.required_guard, pattern.id


def test_rule_files_do_not_leave_cwe_relevance_empty() -> None:
    """四类入口 source 的 CWE 关联是覆盖矩阵里 has_rule 的来源之一。"""
    rules = load_rules(root=manual_root(), mode="L0-a")
    assert rules.sources and rules.sinks
    for spec in [*rules.sources, *rules.sinks]:
        assert spec.cwe_relevance, f"{spec.id} 没有关联任何 CWE"


# ============================================================ 准入闸门


def _spec(**kwargs) -> SourceSpec:
    base = {
        "id": "L0B_SRC_X",
        "match": CallMatch(receiver_type="", method="ReadString"),
        "entry_type": EntryType.IPC,
        "provenance": "L0-b",
    }
    return SourceSpec(**{**base, **kwargs})


def test_gate_one_rejects_hallucinated_symbol(stub_repo) -> None:
    """★ 闸门①：幻觉 API 必须被拒 —— 这是 L0 阶段唯一跑得起的质量检查。"""
    good = _spec(match=CallMatch(receiver_type="MessageParcel*", method="ReadString"))
    check_symbols_exist(good, str(stub_repo))  # 不抛即通过

    hallucinated = _spec(
        match=CallMatch(receiver_type="", method="GetUltraSecretTokenId")
    )
    with pytest.raises(AdmissionRejected) as err:
        check_symbols_exist(hallucinated, str(stub_repo))
    assert "GetUltraSecretTokenId" in str(err.value)


def test_gate_one_cannot_verify_when_repo_absent() -> None:
    """无法验证 ≠ 拒绝。混为一谈会让一次环境事故记成一批规则的质量问题。"""
    with pytest.raises(CannotVerify):
        check_symbols_exist(_spec(), "/nonexistent/repo")


def test_admit_all_runs_gate_one_even_without_samples(stub_repo, ctx) -> None:
    """★ 没有样本时闸门①仍须执行。

    第一性：若因为没有样本就把①也跳过，幻觉 API 会和"结构正确但未验证"
    的规则混进同一个桶——而抓幻觉恰恰是 L0 阶段唯一跑得起的检查。
    """
    runner = FakeRunner()
    hallucinated = _spec(
        id="L0B_SRC_HALLUCINATED",
        match=CallMatch(receiver_type="", method="GetUltraSecretTokenId"),
    )
    good = _spec(
        id="L0B_SRC_REAL",
        match=CallMatch(receiver_type="MessageParcel*", method="ReadString"),
    )

    passed, review, report = admit_all(
        [hallucinated, good],
        repo_root=str(stub_repo),
        samples={},  # 没有公告样本，这正是评分机的常态
        runner=runner,
    )

    assert passed == []
    # 幻觉有证据判定它错 → 拒绝；真实符号只是没有证据 → 待复核。
    # 两者进不同的桶，正是"三种结局不是两种"的落地。
    assert [s.id for s in review] == ["L0B_SRC_REAL"]
    assert report.rejected_symbol == 1  # 幻觉被抓出来了
    assert report.unverifiable == 1  # 真实符号只是没有证据证明它对
    assert report.total == 2  # 一条都不能凭空消失
    assert report.rejection_rate == 1.0  # 拒绝率里不含无法验证的那条


def test_admission_report_rejection_rate_excludes_unverifiable() -> None:
    """无法验证的条数不许进拒绝率——否则缺工具会看起来像规则质量问题。"""
    report = AdmissionReport(accepted=2, rejected_symbol=1, unverifiable=7)
    assert report.total == 10
    assert report.rejection_rate == pytest.approx(1 - 2 / 3)


# ============================================================ 排序与靶标


def test_rank_prefers_repos_with_attack_surface(ctx, stub_repo, ws) -> None:
    """有攻击面入口的仓必须排在前面——没有入口就没有外部可达的漏洞。"""
    (ws.repos / "docs_only").mkdir()
    (ws.repos / "docs_only" / "README.md").write_text("no code", encoding="utf-8")

    scores = rank_repos(
        ctx,
        ["communication_dsoftbus", "docs_only"],
        targets=None,  # 无公告库 → 退回人工先验并记降级
        runner=FakeRunner(),
    )
    assert [s.repo for s in scores] == ["communication_dsoftbus", "docs_only"]
    assert scores[0].exposure > scores[1].exposure == 0.0
    assert any(d.fallback == "rank_prior_only" for d in ctx.degradations.items)


def test_rank_is_deterministic_for_equal_scores(ctx, ws) -> None:
    """并列时按仓库名升序——次级键不可省，否则先后取决于遍历顺序。"""
    for name in ("b_repo", "a_repo", "c_repo"):
        (ws.repos / name).mkdir()
    scores = rank_repos(ctx, ["c_repo", "a_repo", "b_repo"], runner=FakeRunner())
    assert [s.repo for s in scores] == ["a_repo", "b_repo", "c_repo"]


def test_target_plans_require_an_entry_type_for_precision(ctx, stub_repo, ws) -> None:
    """精度档要<b>同时</b>满足排名靠前与含攻击面入口。

    没有入口的仓再高价值也挖不出可被外部触发的漏洞。
    """
    (ws.repos / "docs_only").mkdir()
    scores = rank_repos(
        ctx, ["communication_dsoftbus", "docs_only"], runner=FakeRunner()
    )
    plans = build_target_plans(scores, targets=None, top_n=10)

    by_repo = {p.repo: p for p in plans}
    assert by_repo["communication_dsoftbus"].precision_tier is True
    assert by_repo["docs_only"].precision_tier is False
    assert by_repo["docs_only"].breadth_only is True
    # actual_tier 由 L1 回填，L0 不许替它做主
    assert all(p.actual_tier is None for p in plans)
    # 无公告库时退回已核实的 SMOKE_CVES，而不是编造
    assert "CVE-2023-0035" in by_repo["communication_dsoftbus"].smoke_cves


def test_target_plans_are_sorted_by_rank(stub_repo, ctx) -> None:
    from ohos_audit.core import SecurityTarget

    targets = [
        SecurityTarget(cve_id="CVE-1", repo="communication_dsoftbus"),
        SecurityTarget(cve_id="CVE-2", repo="communication_dsoftbus"),
    ]
    scores = rank_repos(ctx, ["communication_dsoftbus"], targets=targets, runner=FakeRunner())
    assert scores[0].cve_density == 1.0
    assert not any(d.fallback == "rank_prior_only" for d in ctx.degradations.items)


# ============================================================ 覆盖矩阵


def test_coverage_universe_is_sorted_and_complete() -> None:
    universe = cwe_universe()
    assert universe == sorted(set(universe), key=lambda c: int(c.split("-")[1]))
    # 全集 = 三个来源的并集。用交集就永远看不到缺口。
    for number in CWE_TOP_25_2025:
        assert f"CWE-{number}" in universe


def test_coverage_matrix_covers_top25(ctx) -> None:
    """★ 覆盖矩阵必须覆盖 CWE 全集，而不是只覆盖我们碰巧想到的那些。"""
    rules = load_rules(root=manual_root(), mode="L0-a")
    rows = build_coverage_matrix(
        ctx, patterns=rules.patterns, sources=rules.sources, sinks=rules.sinks
    )
    tagged = {r.cwe for r in rows}
    assert tagged == set(cwe_universe())

    top25_rows = [r for r in rows if int(r.cwe.split("-")[1]) in CWE_TOP_25_2025]
    assert len(top25_rows) == len(CWE_TOP_25_2025)

    # 规则层的覆盖必须真的被标出来
    covered = {r.cwe for r in rows if r.has_rule}
    for pattern in rules.patterns:
        assert pattern.cwe in covered, pattern.id


def test_coverage_matrix_has_rule_is_false_without_rules(ctx) -> None:
    """传空规则时必须说"没有规则覆盖"，不许凭空填数。

    第一性：在这里编一个 has_rule=True，报告就会声称一份它没有证据的覆盖率。
    """
    rows = build_coverage_matrix(ctx, patterns=[], sources=[], sinks=[])
    assert rows and not any(r.has_rule for r in rows)


def test_select_gaps_returns_work_items_and_excludes_covered(ctx) -> None:
    rules = load_rules(root=manual_root(), mode="L0-a")
    rows = build_coverage_matrix(
        ctx, patterns=rules.patterns, sources=rules.sources, sinks=rules.sinks
    )
    gaps = select_gaps(rows, ctx.cfg, head=10)

    assert 0 < len(gaps) <= 10
    assert not any(g.has_rule for g in gaps), "已覆盖的类型不该混进待办"
    assert [g.gap_priority for g in gaps] == sorted(
        (g.gap_priority for g in gaps), reverse=True
    )
    # 并列时按 CWE 编号排——不补次级键就会退化成看 map 的迭代顺序
    keyed = [(-g.gap_priority, g.cwe) for g in gaps]
    assert keyed == sorted(keyed)
    assert all(g.rationale and g.suggested_source for g in gaps)


def test_coverage_matrix_is_deterministic(ctx) -> None:
    rules = load_rules(root=manual_root(), mode="L0-a")
    once = build_coverage_matrix(ctx, patterns=rules.patterns)
    twice = build_coverage_matrix(ctx, patterns=rules.patterns)
    assert once == twice


# ============================================================ L0-b 推断


class _ScriptedLLM:
    """按 prompt 内容返回预置 JSON 的假客户端（不联网、不花钱）。"""

    def __init__(self, response: str) -> None:
        self.response = response
        self.model_id = "scripted-test-model"
        self.calls: list[str] = []

    def complete(self, prompt: str, *, system: str = "") -> str:
        self.calls.append(prompt)
        return self.response

    def complete_structured(self, prompt: str, schema, *, system: str = ""):  # noqa: ANN001
        self.calls.append(prompt)
        return schema.model_validate_json(self.response)


def test_infer_builds_specs_from_call_names(ctx, stub_repo) -> None:
    """模型给出真实调用名时，三种规则都要被合成出来。"""
    ifaces = scan_repo(ctx, "communication_dsoftbus")
    llm = _ScriptedLLM(
        '{"is_source": true, "source_kind": "ReadString",'
        ' "is_sink": true, "sink_kind": "WriteInt32",'
        ' "expected_sanitizer": ["CheckPermission"],'
        ' "cwe": "CWE-787", "confidence": 0.8}'
    )
    specs = infer_specs(ctx, ifaces, llm)

    assert llm.calls, "一次推断都没发生"
    ids = {s.id for s in specs}
    assert any(i.startswith("L0B_SRC_") for i in ids)
    assert any(i.startswith("L0B_SINK_") for i in ids)
    assert any(i.startswith("L0B_") and "SRC" not in i and "SINK" not in i for i in ids)
    assert all(s.provenance == "L0-b" for s in specs)
    # receiver_type 留空，不填被审计的 SA 类名——那是一个错的断言
    src = next(s for s in specs if s.id.startswith("L0B_SRC_"))
    assert src.match.receiver_type == ""
    assert src.match.method == "ReadString"


def test_infer_rejects_category_words(ctx, stub_repo) -> None:
    """★ 类别词不是 API 名。做成规则会永远匹配不到调用点，属于虚假覆盖。

    第一性：闸门①（符号存在性）拦不住这类词——"ipc" 几乎必然作为子串
    出现在某个注释或文件名里，于是"存在性检查通过"。所以在这里拦。
    """
    from ohos_audit.l0_attack_surface.schema import ExtractedInterface

    # 只喂一个接口：这样"记了几条降级"才是一个确定的数
    ifaces = [
        ExtractedInterface(
            repo="communication_dsoftbus",
            stub_file="a.cpp",
            class_name="SoftbusClientStub",
            method_name="OPEN_SESSION",
            body_calls=["ReadString"],
        )
    ]
    llm = _ScriptedLLM(
        '{"is_source": true, "source_kind": "ipc",'
        ' "is_sink": true, "sink_kind": "memory",'
        ' "expected_sanitizer": [], "cwe": "", "confidence": 0.9}'
    )
    specs = infer_specs(ctx, ifaces, llm)

    assert specs == []
    vague = [d for d in ctx.degradations.items if d.fallback == "l0b_vague_kind"]
    assert len(vague) == 2  # source 与 sink 各记一条
    assert "ipc" in vague[0].error and "memory" in vague[1].error


def test_infer_drops_malformed_cwe(ctx, stub_repo) -> None:
    """CWE 编号会进覆盖矩阵，不许让模型编的字符串进去。"""
    ifaces = scan_repo(ctx, "communication_dsoftbus")
    llm = _ScriptedLLM(
        '{"is_source": true, "source_kind": "ReadString", "is_sink": false,'
        ' "sink_kind": "", "expected_sanitizer": [],'
        ' "cwe": "这个不算 CWE", "confidence": 0.5}'
    )
    specs = infer_specs(ctx, ifaces, llm)
    assert specs and all(s.cwe_relevance == [] for s in specs)


def test_infer_survives_a_failing_call(ctx, stub_repo) -> None:
    """★ 单条失败不得带走整批 —— 这是"可失败"落到代码上的第一件事。"""

    class _Flaky(_ScriptedLLM):
        def complete_structured(self, prompt, schema, *, system=""):  # noqa: ANN001
            raise RuntimeError("模型抽风了")

    specs = infer_specs(ctx, scan_repo(ctx, "communication_dsoftbus"), _Flaky("{}"))
    assert specs == []
    assert any(d.fallback == "l0b_infer_failed" for d in ctx.degradations.items)


def test_infer_cache_key_covers_prompt_version_and_model(stub_repo) -> None:
    """改了 prompt 却命中旧缓存，会让人以为"新 prompt 效果一样"。"""
    from ohos_audit.l0_attack_surface.infer import PROMPT_VERSION, cache_key
    from ohos_audit.l0_attack_surface.schema import ExtractedInterface

    item = ExtractedInterface(
        repo="r", stub_file="a.cpp", class_name="C", method_name="M",
        body_calls=["ReadString"],
    )
    key = cache_key(item, _ScriptedLLM("{}"))
    assert PROMPT_VERSION in key
    assert "scripted-test-model" in key
    assert "ReadString" in key


def test_prompt_spells_out_that_kind_is_a_call_name(stub_repo) -> None:
    """prompt v2 的核心修正：明确要求填调用名而不是类别词。"""
    items = parse_stub_file(
        stub_repo / "interfaces" / "softbus_client_stub.cpp", repo="r", root=stub_repo
    )
    prompt = build_prompt(items[0])
    assert "调用名" in prompt
    assert "类别词" in prompt


def test_inference_model_tolerates_extra_keys() -> None:
    """模型输出多一个键不该整条作废——产物契约要严，模型输出边界要宽。"""
    parsed = Inference.model_validate_json(
        '{"is_source": true, "source_kind": "ReadString", "备注": "多出来的键"}'
    )
    assert parsed.source_kind == "ReadString"


def test_inference_model_still_forbids_bad_shapes() -> None:
    """宽容不等于照单全收：类型不对仍要炸，否则会静默变成默认值。"""
    with pytest.raises(ValidationError):
        Inference.model_validate_json('{"confidence": "很高"}')


# ============================================================ 有效载荷


def test_degradations_reach_the_step_result_automatically(ctx, stub_repo) -> None:
    """降级必须自动跟着 StepResult 走，不能靠每层手动传。

    第一性：手动传的接口一定会有人忘，而忘了的后果是"降级消失在报告里"。
    """
    scan_repo(ctx, "does_not_exist")
    result = make_result(ctx, layer="L0", stage="attack_surface")
    assert result.layer == "L0"
    assert any(d.fallback == "repo_not_available" for d in result.degradations)


def test_guarded_op_requires_a_match() -> None:
    """规则里不许出现没有匹配式的敏感操作——那等于挂空。"""
    with pytest.raises(ValidationError):
        GuardedOp(description="没有 match")


# ============================================================ 扫描器损失量化（L0-A）


def _macro_generated_stub(_ctx, ws) -> None:
    """一个「分发函数在、类声明却看不见」的 stub 文件。

    这正是扫描器的已知盲区：``DECLARE_INTERFACE`` 之类宏生成的类在文本上
    看不出是类，``iter_class_bodies`` 找不到它，于是整个文件的攻击面
    一条都不会进产物。但文件里确实有 ``OnRemoteRequest``——这是判据。
    """
    repo = ws.repos / "macro_repo"
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "generated_stub.cpp").write_text(
        "// 类声明由宏生成，文本里看不出来\n"
        "int32_t Generated::OnRemoteRequest(uint32_t code, MessageParcel &data)\n"
        "{\n"
        "    switch (code) {\n"
        "        case 1: break;\n"
        "    }\n"
        "    return 0;\n"
        "}\n",
        encoding="utf-8",
    )


def test_scanner_stats_flag_the_unresolved_file(ctx, ws) -> None:
    """★ 「召回下降」必须是可数的：哪个文件漏了、漏了几个。"""
    _macro_generated_stub(ctx, ws)
    stats = ScannerStats()
    scan_repo(ctx, "macro_repo", stats=stats)

    assert stats.files_scanned == 1
    assert stats.unresolved_stub_files == ["generated_stub.cpp"]


def test_scanner_stats_are_opt_in(ctx, ws) -> None:
    """不传 stats 就不统计——老调用方不该被新开销影响。"""
    _macro_generated_stub(ctx, ws)
    assert scan_repo(ctx, "macro_repo") == []  # 不炸即通过；下面断言产物不受影响
    result = l0_run(ctx, ["macro_repo"])
    backend = ctx.store.get_json(result.artifacts["parser_backend"], ParserBackend)
    # run() 自己传了 stats，所以这里应当统计到那个文件
    assert backend.unresolved_stub_files == ["macro_repo/generated_stub.cpp"]


def test_scanner_loss_reaches_the_degradation_text(ctx, ws, monkeypatch) -> None:
    """量化结果要写进降级话术，否则报告里仍是那句没法核对的形容词。

    刻意把 tree-sitter **强制关掉**而不是"装了 tree-sitter 就 skip"：
    后者会让这条测试在有 tree-sitter 的机器上永远不跑，而它正是扫描器
    降级路径唯一的断言点——一条恒被跳过的测试等于没有测试，还会把断言
    里的陈旧期望藏起来（本用例就曾把带仓库前缀的路径错写成裸文件名，
    因为从没真跑过）。
    """
    monkeypatch.setattr(collector, "_ts_parser", lambda: None)
    _macro_generated_stub(ctx, ws)
    result = l0_run(ctx, ["macro_repo"])
    backend = ctx.store.get_json(result.artifacts["parser_backend"], ParserBackend)
    assert not backend.tree_sitter_available, "强制关掉 tree-sitter 后不该走 tree-sitter 后端"
    impact = next(d.impact for d in result.degradations if d.fallback == "scanner_only")
    assert "未提取到任何分支" in impact
    # 断言带仓库前缀的形式：``ParserBackend`` 里存的是 ``main.py`` 拼过
    # ``f"{repo}/{rel}"`` 之后的路径（与 ``test_scanner_stats_are_opt_in``
    # 的断言一致）。裸文件名是 **collector 层** ``ScannerStats`` 的口径，
    # 两者不在同一层，别混用。
    assert "macro_repo/generated_stub.cpp" in backend.unresolved_stub_files


# ============================================================ L7 → L0 回边


def test_apply_measured_gaps_backfills_has_query(ctx) -> None:
    """``has_query`` 只有 L7 知道，回传后必须回填进矩阵。"""
    rows = build_coverage_matrix(ctx, patterns=[], sources=[], sinks=[])
    before = next(r for r in rows if r.cwe == "CWE-122")
    assert before.has_query is False

    gap = CoverageGap(
        cwe="CWE-122", has_rule=False, has_query=True, gap_priority=3.0,
        suggested_source="L0-b",
    )
    after = next(r for r in apply_measured_gaps(rows, [gap]) if r.cwe == "CWE-122")
    assert after.has_query is True
    # has_rule 是本轮规则库的事实，回边不得覆盖它
    assert after.has_rule == before.has_rule


def test_compare_gaps_reports_what_was_closed(ctx) -> None:
    """回边要对每条实测缺口给出「补上了没有」——只读不用不算回边。"""
    rules = load_rules(root=manual_root(), mode="L0-a")
    rows = build_coverage_matrix(
        ctx, patterns=rules.patterns, sources=rules.sources, sinks=rules.sinks
    )
    covered_cwe = rules.patterns[0].cwe  # 本轮有规则覆盖
    measured = [
        CoverageGap(cwe=covered_cwe, has_rule=False, has_query=True,
                    gap_priority=1.0, suggested_source="L0-a"),
        CoverageGap(cwe="CWE-122", has_rule=False, has_query=False,
                    gap_priority=3.0, suggested_source="L0-b"),
    ]
    feedback = compare_gaps(rows, measured)

    by_cwe = {i.cwe: i for i in feedback.items}
    assert by_cwe[covered_cwe].covered_now is True
    assert by_cwe["CWE-122"].covered_now is False
    assert feedback.covered == 1
    assert feedback.still_open == 1


def test_l0_run_consumes_l7_gaps(ctx, stub_repo) -> None:  # noqa: ARG001 —— 夹具的副作用（建仓）是本测试的前提，返回值本身不用
    """★ 回边的端到端：``run(prior=...)`` 必须真的把 L7 缺口读走并处理。"""
    gap = CoverageGap(
        cwe="CWE-122", has_rule=False, has_query=True, gap_priority=3.5,
        suggested_source="L0-b", rationale="上一轮 L7 实测",
    )
    result = l0_run(ctx, ["communication_dsoftbus"], PriorEvidence(coverage_gaps=[gap]))

    assert "gap_feedback" in result.artifacts, "L0 没有读 L7 的缺口清单"
    feedback = ctx.store.get_json(result.artifacts["gap_feedback"], GapFeedback)
    assert [i.cwe for i in feedback.items] == ["CWE-122"]
    assert feedback.still_open == 1

    matrix = ctx.store.get_json(result.artifacts["coverage_matrix"], CoverageMatrix)
    assert next(r for r in matrix.rows if r.cwe == "CWE-122").has_query is True


def test_l0_without_prior_does_not_invent_feedback(ctx, stub_repo) -> None:  # noqa: ARG001 —— 同上，靠夹具建仓
    """没有上一轮数据时不产 ``gap_feedback``——不传不等于降级，更不等于编造。"""
    result = l0_run(ctx, ["communication_dsoftbus"])
    assert "gap_feedback" not in result.artifacts


# ============================================================ L5 公告库回边


def test_l0_run_uses_advisory_targets_for_ranking(ctx, stub_repo) -> None:  # noqa: ARG001 —— 同上，靠夹具建仓
    """★ 有公告库时排序由真实 CVE 密度驱动，不再记 ``rank_prior_only``。"""
    targets = [
        SecurityTarget(cve_id="CVE-2023-0035", repo="communication_dsoftbus"),
        SecurityTarget(cve_id="CVE-2023-0036", repo="communication_dsoftbus"),
    ]
    result = l0_run(ctx, ["communication_dsoftbus"], PriorEvidence(security_targets=targets))
    assert not any(d.fallback == "rank_prior_only" for d in result.degradations)


def test_l0_run_without_advisory_targets_still_declares_the_gap(ctx, stub_repo) -> None:  # noqa: ARG001 —— 同上，靠夹具建仓
    """没有公告库时必须如实说「这次排序没有数据支撑」，不能假装有依据。"""
    result = l0_run(ctx, ["communication_dsoftbus"])
    assert any(d.fallback == "rank_prior_only" for d in result.degradations)


# ============================================================ 降级话术可执行性


def test_fallback_hints_name_extras_that_actually_exist() -> None:
    """★ 降级话术里让人 ``pip install`` 某个 extra 时，那个 extra 必须真实存在。

    第一性：降级话术是用户唯一能拿到的修复指引。指向一个不存在的 extra，
    ``pip`` 当场报错，而报告里那句"可启用"读起来仍然像个解决方案——
    这类漂移只要没人跑过就一直是绿的（L0 的 tree-sitter 提示就漂了这样一次）。

    扫的是**整个包**而不只是 L0：任何一层写下同样的提示，都在同一条纪律下。
    """
    import re
    import tomllib
    from pathlib import Path

    root = Path(__file__).resolve().parents[3]  # ohos_audit/（项目根）
    pyproject = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    declared = set(
        pyproject["project"].get("optional-dependencies") or {}
    )
    assert "parse" in declared, "L0 的降级话术指向 [parse]，它必须在 pyproject 里"

    pattern = re.compile(r"ohos-audit\[([a-z0-9_,\-\s]+)\]")
    hinted: set[str] = set()
    for path in (root / "ohos_audit").rglob("*.py"):
        for match in pattern.finditer(path.read_text(encoding="utf-8")):
            hinted.update(
                name.strip() for name in match.group(1).split(",") if name.strip()
            )
    assert hinted, "一条 extra 提示都没扫到，说明扫描路径写错了"
    missing = hinted - declared
    assert not missing, f"降级话术提到了不存在的 extra：{sorted(missing)}"
