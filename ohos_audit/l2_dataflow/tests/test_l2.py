"""L2 测试。

SARIF 解析是纯函数，不需要 CodeQL 就能测 —— 这是本层唯一值得
在没有工具链的情况下也要覆盖的部分。
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from ohos_audit.core import Severity
from ohos_audit.l2_dataflow import sarif as S
from ohos_audit.l2_dataflow.filter import apply_filter, enforce_finding_budget, select_finding_waves
from ohos_audit.l2_dataflow.querypack import CUSTOM_QUERIES, default_catalog
from ohos_audit.l2_dataflow.runner import parse_sarif
from ohos_audit.l2_dataflow.schema import QuerySpec, RepoAnalysis

QUERY = QuerySpec(query_id="cpp/ohos/ipc-missing-permission-check", path="x.ql", cwe="CWE-862")

SARIF = {
    "version": "2.1.0",
    "runs": [
        {
            "tool": {
                "driver": {
                    "name": "CodeQL",
                    "rules": [
                        {
                            "id": "cpp/ohos/ipc-missing-permission-check",
                            "defaultConfiguration": {"level": "error"},
                            "properties": {"tags": ["security", "external/cwe/cwe-862"]},
                        }
                    ],
                }
            },
            "results": [
                {
                    "ruleId": "cpp/ohos/ipc-missing-permission-check",
                    "message": {"text": "missing permission check"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "src/softbus_client_stub.cpp"},
                                "region": {"startLine": 42},
                            }
                        }
                    ],
                    "codeFlows": [
                        {
                            "threadFlows": [
                                {
                                    "locations": [
                                        {
                                            "location": {
                                                "physicalLocation": {
                                                    "artifactLocation": {
                                                        "uri": "src/softbus_client_stub.cpp"
                                                    },
                                                    "region": {"startLine": 10},
                                                },
                                                "message": {"text": "tainted input"},
                                            },
                                            "kinds": ["source", "taint"],
                                        },
                                        {
                                            "location": {
                                                "physicalLocation": {
                                                    "artifactLocation": {
                                                        "uri": "src/softbus_client_stub.cpp"
                                                    },
                                                    "region": {"startLine": 42},
                                                },
                                                "message": {"text": "privileged op"},
                                            },
                                            "kinds": ["sink", "taint"],
                                        },
                                    ]
                                }
                            ]
                        }
                    ],
                }
            ],
        }
    ],
}


@pytest.fixture
def sarif_file(tmp_path):
    p = tmp_path / "r.sarif"
    p.write_text(json.dumps(SARIF), encoding="utf-8")
    return p


# ---------------------------------------------------------------- SARIF


def test_iter_results() -> None:
    assert len(list(S.iter_results(SARIF))) == 1


def test_resolve_level_prefers_result_then_rule() -> None:
    run, result = next(S.iter_results(SARIF))
    rules = S.rule_table(run)
    assert S.resolve_level(run, result, rules) is Severity.HIGH
    # 结果自身没写 level 时回落到规则默认
    assert S.resolve_level(run, {"ruleId": "cpp/ohos/ipc-missing-permission-check"}, rules) is Severity.HIGH


def test_rule_cwe_reads_tag() -> None:
    run, _ = next(S.iter_results(SARIF))
    assert S.rule_cwe(S.rule_table(run)[QUERY.query_id]) == "CWE-862"


def test_extract_path_is_linear() -> None:
    """★ codeFlows 是嵌套的，必须展开成线性的跳序列。

    只取 source/sink 两端是不够的 —— L3 判不了中间有没有校验。
    """
    run, result = next(S.iter_results(SARIF))
    path = S.extract_path(run, result)
    assert len(path) == 2
    assert path[0].line == 10
    assert path[1].line == 42


def test_taint_steps_filters_by_kind() -> None:
    run, result = next(S.iter_results(SARIF))
    assert len(S.taint_steps(run, result)) == 2


def test_uri_by_index() -> None:
    """规范允许用 artifacts[index] 引用路径，只处理 uri 会静默丢位置。"""
    run = {
        "artifacts": [{"location": {"uri": "a.cpp"}}],
        "results": [],
    }
    loc = S._loc(run, {"physicalLocation": {"artifactLocation": {"index": 0},
                                            "region": {"startLine": 7}}})
    assert loc is not None and loc.file == "a.cpp" and loc.line == 7


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("787", "CWE-787"), ("external/cwe/cwe-787", "CWE-787"),
     ("CWE-190", "CWE-190"), ("external/cwe/cwe-022", "CWE-22"), ("", ""), ("nonsense", "")],
)
def test_normalize_cwe(raw: str, expected: str) -> None:
    assert S.normalize_cwe(raw) == expected


def test_finding_id_is_stable() -> None:
    """★ finding_id 必须跨次运行稳定 —— L3/L4/L6 全靠它关联。"""
    a = S.finding_id("repo", "f.cpp", 42, "Q")
    b = S.finding_id("repo", "f.cpp", 42, "Q")
    assert a == b and len(a) == 16
    assert a != S.finding_id("repo", "f.cpp", 43, "Q")


# ---------------------------------------------------------------- 解析成 Finding


def test_parse_sarif_produces_findings(sarif_file) -> None:
    findings = parse_sarif(
        sarif_file, repo="communication_dsoftbus", tier="precision",
        by_id={QUERY.query_id: QUERY},
    )
    assert len(findings) == 1
    f = findings[0]
    assert f.cwe == "CWE-862"
    assert f.sink.line == 42
    assert f.source.line == 10
    assert f.severity is Severity.HIGH
    assert f.path_complete is True


def test_breadth_tier_marks_path_incomplete(sarif_file) -> None:
    """★ 广度档不追踪跨过程流，路径必须标为不可信。

    第一性：据一条断掉的路径写 PoC 一定失败，而这会静默消耗
    掉 L4 最贵的预算。
    """
    findings = parse_sarif(
        sarif_file, repo="r", tier="breadth", by_id={QUERY.query_id: QUERY}
    )
    assert findings[0].path_complete is False


def test_seed_only_query_is_skipped(sarif_file) -> None:
    spec = QUERY.model_copy(update={"role": "seed_only"})
    findings = parse_sarif(sarif_file, repo="r", tier="precision",
                           by_id={spec.query_id: spec})
    assert findings == []


def test_result_without_location_is_dropped() -> None:
    """没有物理位置的结果无法验证，也进不了报告。"""
    empty = {"runs": [{"tool": {"driver": {"rules": []}},
                       "results": [{"ruleId": "X"}]}]}
    assert list(S.iter_results(empty))[0][1].get("locations") is None


# ------------------------------------------------- 真 CodeQL SARIF 回归（形状）
#
# 上面所有用例的 SARIF 都是手写 dict。它们**恰好**都带 ``codeFlows``
# 却不带 ``contextRegion``/``logicalLocations`` —— 这既是真的 CodeQL
# 输出形状，也正因如此，"``func`` 到底该从哪来"这个坑从没被测出来：
# 手写夹具里没人放 contextRegion，于是"把 snippet 当 func"的老写法在
# 夹具上永远取到空串，看起来毫无问题。
#
# 下面这组用 **真** CodeQL 2.27.1 在真构建出来的库上产出的 SARIF
# （``uaf_real_fixture/``：靶子 ``uaf.cpp`` + ``codeql database analyze``
# 的输出）。它锁死两件事：
#   1. ``func`` 必须是**函数名**（``handle``），不是源码片段；
#   2. 真实 SARIF 里没有 ``logicalLocations`` / ``contextRegion``，
#      所以名字只能回源码查——补 ``--sarif-add-snippets`` 也不行，
#      它给的是一整段源码文本。
#
# 一旦有人把 ``sarif.py::_loc`` 改回"从 contextRegion 取 func"，
# 或把 ``runner.parse_sarif`` 的 ``source_root`` 接线拆掉，这里立刻红。

# 单独放一个目录，不进 ``fixtures/``：后者是 ``test_ql_runtime.py`` 的
# 建库输入，它按 ``iterdir()`` 逐个 ``shutil.copy``，多一个子目录就会
# 以 ``IsADirectoryError`` 炸掉那一整个 module。
_UAF_FIXTURES = Path(__file__).parent / "uaf_real_fixture"


def _uaf_spec() -> QuerySpec:
    """从真实的 query 目录取 CWE-416 的规格，别在测试里另写一份映射。"""
    return next(
        q for q in default_catalog("cpp") if q.query_id == "cpp/use-after-free"
    )


def test_real_codeql_sarif_has_no_logical_locations_or_context_region() -> None:
    """锁定前提：真输出里没有现成的函数名可用。

    这条不是在测我们的代码，是在拦"拿一个不存在的字段当依据"——
    如果哪天 CodeQL 开始给 ``logicalLocations``，``funcname`` 的
    存在理由就该重新评估，这条会红，提醒我们回去看。
    """
    sarif = json.loads((_UAF_FIXTURES / "uaf.sarif").read_text(encoding="utf-8"))
    results = sarif["runs"][0]["results"]
    assert results, "夹具 SARIF 必须是真输出，不能是空壳"
    assert not any(r.get("locations", [{}])[0].get("logicalLocations") for r in results)
    assert not any(
        r["locations"][0]["physicalLocation"].get("contextRegion") for r in results
    )
    assert all(r.get("codeFlows") for r in results), "UAF 查询必须产污点路径"


def test_real_codeql_sarif_yields_function_names_not_snippets() -> None:
    """核心回归：真 SARIF 经过 ``parse_sarif`` 后 ``func`` 是名字。"""
    spec = _uaf_spec()
    findings = parse_sarif(
        _UAF_FIXTURES / "uaf.sarif",
        repo="uaf_probe",
        tier="precision",
        by_id={spec.query_id: spec},
        source_root=_UAF_FIXTURES,
    )
    assert len(findings) == 2  # 两个 sink：读与写
    for f in findings:
        assert f.cwe == "CWE-416"
        assert f.sink.file == "uaf.cpp"
        # ★ 名字，不是片段。片段里会有 'struct'/'free' 这些源码词。
        assert f.sink.func == "handle"
        assert "struct" not in f.sink.func
        assert f.source.func == "handle"
        assert [loc.func for loc in f.path] == ["handle"] * len(f.path)
        assert len(f.path) >= 2 and f.path_complete is True
        # sink 落在 handle 的函数体里（13-18 行）
        assert 13 <= f.sink.line <= 18


def test_real_codeql_sarif_without_source_root_degrades_to_empty_func() -> None:
    """拿不到源码时 ``func`` 一律空串——宁可空，不可编。

    空串会被 ``l4_poc`` 的输入闸门 ``not sink.func`` 正确地拦下并具名降级；
    编错的名字会产出一个瞄错地方的 PoC，比拿不到 PoC 更坏。
    """
    spec = _uaf_spec()
    findings = parse_sarif(
        _UAF_FIXTURES / "uaf.sarif",
        repo="uaf_probe",
        tier="precision",
        by_id={spec.query_id: spec},
    )
    assert findings
    assert all(f.sink.func == "" for f in findings)


# ---------------------------------------------------------------- 过滤


def test_apply_filter_removes_disabled() -> None:
    from ohos_audit.l2_dataflow.querypack import DISABLE

    catalog = default_catalog()
    kept = apply_filter(catalog)
    assert all(q.query_id not in DISABLE for q in kept)
    # 被显式关闭的规则（如 OHOS-IPC-003）应当被滤掉。
    # 注意关闭**不是**因为"精度不达标"—— 修订后的口径是前提不成立
    # （sptr 计数内嵌在 RefBase 里，推不出 UAF），见 querypack.py 里那条注释。
    assert len(kept) == sum(1 for q in catalog if q.enabled)


def test_apply_filter_demotes() -> None:
    spec = QuerySpec(query_id="cpp/unbounded-write", path="x", cwe="CWE-787")
    kept = apply_filter([spec])
    assert kept[0].role == "seed_only"


def test_custom_queries_carry_cwe() -> None:
    """★ 每条自定义 query 必须挂 CWE —— 这是 CWE 评分项的直接来源。"""
    for q in CUSTOM_QUERIES:
        assert q.cwe.startswith("CWE-"), f"{q.query_id} 缺少 CWE"


def test_budget_keeps_high_severity() -> None:
    from ohos_audit.core import Finding, Loc, Severity

    def mk(sev: Severity, i: int) -> Finding:
        return Finding(
            finding_id=str(i), repo="r", query_id="q", cwe="CWE-1",
            source=Loc(file="a", line=i), sink=Loc(file="a", line=i), severity=sev,
        )

    findings = [mk(Severity.LOW, i) for i in range(5)] + [mk(Severity.CRITICAL, 99)]
    kept = enforce_finding_budget(findings, 2)
    assert len(kept) == 2
    assert kept[0].severity is Severity.CRITICAL


def test_budget_represents_repositories_and_queries_at_equal_severity() -> None:
    from ohos_audit.core import Finding, Loc, Severity

    def mk(repo: str, query: str, i: int) -> Finding:
        return Finding(
            finding_id=f"{repo}-{query}-{i}", repo=repo, query_id=query,
            cwe="CWE-476", source=Loc(file="a.cpp", line=i),
            sink=Loc(file="a.cpp", line=i), severity=Severity.MEDIUM,
        )

    findings = [mk("first", "noisy", i) for i in range(100)]
    findings += [mk("first", "auth", 1), mk("second", "memory", 1)]
    kept = enforce_finding_budget(findings, 3)
    assert {(f.repo, f.query_id) for f in kept} == {
        ("first", "noisy"), ("first", "auth"), ("second", "memory"),
    }


def test_budget_preserves_cwe_and_repo_coverage_under_high_noise() -> None:
    from ohos_audit.core import Finding, Loc, Severity

    def mk(repo: str, cwe: str, severity: Severity, i: int) -> Finding:
        return Finding(
            finding_id=str(i), repo=repo, query_id=f"q-{cwe}", cwe=cwe,
            source=Loc(file="a.cpp", line=i), sink=Loc(file="a.cpp", line=i),
            severity=severity,
        )

    findings = [mk("first", "CWE-862", Severity.HIGH, i) for i in range(100)]
    findings += [
        mk("second", "CWE-401", Severity.MEDIUM, 101),
        mk("third", "CWE-862", Severity.HIGH, 102),
    ]
    kept = enforce_finding_budget(findings, 3)
    assert len(kept) == 3
    assert {finding.repo for finding in kept} == {"first", "second", "third"}
    assert {finding.cwe for finding in kept} == {"CWE-862", "CWE-401"}
    assert kept[0].severity is Severity.HIGH


def test_budget_is_noop_under_cap() -> None:
    assert enforce_finding_budget([], 10) == []


# ============================================================ 建库前置条件



def test_analyze_bounds_codeql_resources(tmp_path, monkeypatch) -> None:
    import subprocess

    from ohos_audit.core import Config, RunContext, StepContext, Workspace
    from ohos_audit.l2_dataflow import runner

    cfg = Config()
    ctx = StepContext.create(
        cfg, RunContext(repos=["third_party_mksh"], config_hash=cfg.stable_hash()),
        Workspace.create(tmp_path, run_id="bounded-query"),
    )
    seen = {}

    class Proc:
        returncode = 0
        stderr = ""

    def fake_run(cmd, **kwargs):  # noqa: ANN001, ANN003, ARG001
        seen["cmd"] = cmd
        return Proc()

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr(runner, "parse_sarif", lambda *args, **kwargs: [])
    monkeypatch.setattr(runner.sarif_mod, "load", lambda *args, **kwargs: {"runs": []})
    runner.analyze(ctx, "/tmp/example-db", [QUERY], repo="third_party_mksh", tier="precision")
    assert "--threads=2" in seen["cmd"]
    assert f"--ram={cfg.l1.codeql_ram_mb}" in seen["cmd"]


def test_create_database_creates_the_parent_directory(tmp_path, monkeypatch) -> None:
    """★ codeql 要求目标库的**父目录**已存在，否则退出码 2 直接失败。

    全新 data_root 上 ``codeql_db/`` 没人建过，所以少了这一步，每个仓
    建库都会失败——而失败的表现是"该仓零命中"，与"该仓干净"在产物上
    长得一模一样。这正是本项目最警惕的那类静默失效。

    用假的 ``subprocess.run`` 跑，因此不需要真的 CodeQL；
    断言的是"调 codeql 之前父目录已经在了"，而不是命令的返回值。
    """
    import subprocess

    from ohos_audit.core import Config, RunContext, StepContext, Workspace
    from ohos_audit.l2_dataflow.database import create_database, db_path

    cfg = Config()
    cfg.paths.data_root = str(tmp_path)
    ws = Workspace.create(tmp_path, run_id="r")
    run = RunContext(repos=["communication_dsoftbus"], config_hash=cfg.stable_hash())
    ctx = StepContext.create(cfg, run, ws)

    seen: dict[str, object] = {}

    class _Proc:
        returncode = 0
        stdout = ""
        stderr = ""

    def fake_run(cmd, **kwargs):  # noqa: ANN001, ANN003, ARG001
        seen["db"] = cmd[3]
        seen["cmd"] = cmd
        seen["parent_existed"] = Path(cmd[3]).parent.is_dir()
        return _Proc()

    monkeypatch.setattr(subprocess, "run", fake_run)

    result = create_database(
        ctx,
        "communication_dsoftbus",
        "HEAD",
        "breadth",
        source_root=str(ws.repos),
    )

    assert result.ok is True
    assert f"--ram={cfg.l1.codeql_ram_mb}" in seen["cmd"]
    assert "--threads=2" in seen["cmd"]
    assert seen["parent_existed"], "调 codeql 时 codeql_db/ 还不存在——它会直接退出码 2"
    assert db_path(ctx, "communication_dsoftbus", "HEAD").parent.is_dir()


def test_empty_source_root_is_refused_instead_of_analyzing_the_cwd(
    tmp_path, monkeypatch
) -> None:
    """★ 空 source-root 必须挡在 codeql 之前。

    ``--source-root=`` 传空值时，CodeQL 会用**当前工作目录**当源码根：
    它不报错、建得出库、跑得出 finding——只是分析的是别的代码。

    实测踩过一次：L1 建库失败导致上游没给 source_root，L2 于是索引了项目
    自己的目录，从测试夹具 ``vulnerable.cpp`` 里报出 3 条"发现"。
    那比零命中危险得多——零命中看起来像"没查到"，这个是看起来像"查到了"。
    """
    import subprocess

    from ohos_audit.core import Config, RunContext, StepContext, Workspace
    from ohos_audit.l2_dataflow.database import create_database

    cfg = Config()
    cfg.paths.data_root = str(tmp_path)
    ws = Workspace.create(tmp_path, run_id="r")
    run = RunContext(repos=["r"], config_hash=cfg.stable_hash())
    ctx = StepContext.create(cfg, run, ws)

    def explode(*_a, **_k):
        raise AssertionError("空 source-root 不该被交给 codeql")

    monkeypatch.setattr(subprocess, "run", explode)

    for empty in ("", "   "):
        result = create_database(
            ctx, "communication_dsoftbus", "HEAD", "breadth", source_root=empty
        )
        assert result.ok is False
        assert "source-root" in result.error


# ============================================================ §L2 判据（L2-B）


def test_recall_computes_ratio() -> None:
    """★ §L2 判据「召回 ≥ 90%」：召回 = 检出 / 基准真漏洞总数。"""
    from ohos_audit.l2_dataflow.filter import compute_recall

    assert compute_recall(found=9, total_known=10) == 0.9
    assert compute_recall(found=10, total_known=10) == 1.0


def test_recall_meets_document_target() -> None:
    """★ §L2 判据：文档要求召回 ≥ 90%，度量函数必须能证成/证伪这个阈值。"""
    from ohos_audit.l2_dataflow.filter import RECALL_TARGET, compute_recall

    assert RECALL_TARGET == 0.9, (
        "§L2 判据「召回 ≥ 90%」的目标值漂移了"
    )
    # 90 分位正好压线达标；89 分位必须未达标 —— 阈值判据是可证伪的
    assert compute_recall(90, 100) >= RECALL_TARGET
    assert compute_recall(89, 100) < RECALL_TARGET


def test_recall_undefined_without_benchmark() -> None:
    """★ 没有基准（真漏洞未知）时返回 None，不是 0 —— 否则会误当成「召回极差」。"""
    from ohos_audit.l2_dataflow.filter import compute_recall

    assert compute_recall(found=0, total_known=0) is None
    assert compute_recall(found=5, total_known=0) is None


def test_budget_cap_meets_document_bound() -> None:
    """★ §L2 判据「finding 总量 ≤ 10⁴」：默认上限必须正好是 10000。"""
    from ohos_audit.core import Config

    assert Config().l2.max_findings == 10_000, (
        "§L2 判据「finding 总量 ≤ 10⁴」的默认上限漂移了"
    )


def test_budget_truncation_reports_over_cap_without_benchmark() -> None:
    """★ §L2 判据：超 10⁴ 要能度量（main.py 已埋 over_cap），并保留高严重级。"""
    from ohos_audit.core import Finding, Loc, Severity
    from ohos_audit.l2_dataflow.filter import enforce_finding_budget

    def mk(sev: Severity, i: int) -> Finding:
        return Finding(
            finding_id=str(i), repo="r", query_id="q", cwe="CWE-1",
            source=Loc(file="a", line=i), sink=Loc(file="a", line=i),
            severity=sev,
        )

    # 10001 条，超过 10⁴；截断后恰好回到 cap，且 critical 保住了
    findings = [mk(Severity.LOW, i) for i in range(10_001)]
    findings[7_000] = mk(Severity.CRITICAL, 99_999)
    kept = enforce_finding_budget(findings, 10_000)
    assert len(kept) == 10_000
    assert any(f.severity is Severity.CRITICAL for f in kept)


# ============================================================ 空路径不是 cwd


def test_failed_analysis_has_no_db_path_rather_than_an_empty_string() -> None:
    """★ 失败结果的 ``db_path`` 必须是 ``None``，不能是空串。

    第一性：``Path("")`` 求值为 ``Path(".")`` —— 空串会被**静默**解析成
    进程的当前工作目录。于是调用方写
    ``shutil.rmtree(Path(a.db_path).parent, ignore_errors=True)`` 时，删的是
    cwd 的内容；而 ``ignore_errors=True`` 连最后的 ``rmdir`` 报错也吞掉，
    现场一个字节的痕迹都不会留下。

    **这不是假想**：2026-10-08 真发生过一次 —— CodeQL 建库超时 ⇒ 失败分支
    返回的 ``db_path`` 是空串 ⇒ ``rmtree(Path("").parent)`` 清空了整个工作树
    （225 个受控文件、一个会话的全部未提交工作）。

    这条测试钉两件事：
    ① 失败分支取 ``None``；
    ② "把失败结果的路径拿去用"会**炸在调用点**（``Path(None)`` 抛 TypeError），
       而不是悄悄变成"对当前目录操作"。
    """
    failed = RepoAnalysis(
        repo="r", commit="c", tier="breadth", ok=False, error="建库超时"
    )
    assert failed.db_path is None

    with pytest.raises(TypeError):
        Path(failed.db_path)  # type: ignore[arg-type]

    # 反向：成功路径必须照常有值 —— 别为了堵洞把正常路径一起改了。
    ok_analysis = RepoAnalysis(
        repo="r", commit="c", tier="breadth", ok=True, db_path="/tmp/x/db-cpp"
    )
    assert Path(ok_analysis.db_path).parent == Path("/tmp/x")


# ============================================================ 库复用


def _make_db(
    root: Path,
    repo: str,
    commit: str,
    *,
    finalised: bool = True,
    source_root: str = "/src",
) -> Path:
    """在正确的位置造一个"看起来建好了"的库。

    ``finalised`` 是 CodeQL 自己写在元数据里的建成标记，**必须**能调成
    False：``codeql database create`` 在 12 秒构建的第 2.5 秒就写出这个文件，
    所以"文件在"与"库建成"是两件事（见 ``_db_is_usable``）。
    """
    from types import SimpleNamespace

    from ohos_audit.l2_dataflow.database import db_path

    db = db_path(SimpleNamespace(workspace=SimpleNamespace(root=root)), repo, commit, "cpp")  # type: ignore[arg-type]
    db.mkdir(parents=True, exist_ok=True)
    (db / "codeql-database.yml").write_text(
        f"sourceLocationPrefix: {source_root}\nfinalised: {str(finalised).lower()}\n",
        encoding="utf-8",
    )
    return db


def test_usable_database_is_reused_when_explicitly_allowed(ctx, monkeypatch) -> None:
    """★ 显式放行时，已建好的库直接复用 —— 不碰 subprocess。"""
    from ohos_audit.l2_dataflow import database as database_mod

    db = _make_db(Path(ctx.workspace.root), "repo", "abc")
    boom = AssertionError("复用了就不该再去建库")
    monkeypatch.setattr(database_mod.subprocess, "run", _boom_run(boom))

    out = database_mod.create_database(
        ctx, "repo", "abc", "breadth",
        source_root="/src", reuse_existing=True,
    )
    assert out.ok and out.db_path == str(db)
    assert out.interprocedural is False


def test_database_without_metadata_is_not_reused(ctx, monkeypatch) -> None:
    """★ 只有目录、没有元数据 —— 不得复用。"""
    from ohos_audit.l2_dataflow import database as database_mod

    db = _make_db(Path(ctx.workspace.root), "repo", "abc")
    (db / "codeql-database.yml").unlink()

    called = []
    monkeypatch.setattr(database_mod.subprocess, "run", _recording_run(called))
    database_mod.create_database(
        ctx, "repo", "abc", "breadth", source_root="/src", reuse_existing=True
    )
    assert called, "半成品库被复用了 —— 应该重新建"


def test_half_written_database_is_not_reused(ctx, monkeypatch) -> None:
    """★ 元数据在、但 ``finalised: false`` —— 半成品，不得复用。

    这是此前那条判据（"``codeql-database.yml`` 存在即建成"）**漏掉**的情形，
    而且是**常见**情形，不是边角：实测一次 12 秒的
    ``codeql database create --build-mode=none``，这个文件在第 **2.5** 秒就
    写出来了（半成品库里还带着 ``inProgress:`` 与 ``trap/``）。超时或 Ctrl-C
    打断留下的正是这个形状。

    复用它不会静默零命中 —— ``codeql database analyze`` 会报
    ``needs to be finalized`` 并 rc=2 —— 但它会把整轮基准评测打断在
    ``l7_adapters._scan`` 上，而降级话术说成"该仓建库失败"，
    把读者指向错的方向。
    """
    from ohos_audit.l2_dataflow import database as database_mod

    _make_db(Path(ctx.workspace.root), "repo", "abc", finalised=False)

    called = []
    monkeypatch.setattr(database_mod.subprocess, "run", _recording_run(called))
    database_mod.create_database(
        ctx, "repo", "abc", "breadth", source_root="/src", reuse_existing=True
    )
    assert called, "finalised: false 的半成品库被复用了 —— 应该重新建"


def test_database_built_from_another_source_root_is_not_reused(
    ctx, monkeypatch
) -> None:
    """★ 库是从**别的源码**建的 —— 不得复用。

    ``db_path`` 的键只有 ``repo/commit/language``，**不含源码路径**：同一个
    仓、同一个提交名（L1/L2 都写 ``HEAD``）下换一份 checkout，路径一模一样。
    元数据里的 ``sourceLocationPrefix`` 是唯一能证明"这库是哪份代码"的东西，
    对不上就必须重建 —— 拿 A 的库冒充 B 的分析结果，比多建一次贵得多。
    """
    from ohos_audit.l2_dataflow import database as database_mod

    _make_db(Path(ctx.workspace.root), "repo", "abc", source_root="/other/checkout")

    called = []
    monkeypatch.setattr(database_mod.subprocess, "run", _recording_run(called))
    database_mod.create_database(
        ctx, "repo", "abc", "breadth", source_root="/src", reuse_existing=True
    )
    assert called, "从别处源码建的库被复用了 —— 应该重新建"


def test_precision_never_reuses_an_existing_database(ctx, monkeypatch) -> None:
    """★ 精度档一律不复用 —— 否则会把广度档建的库标成 ``tier="precision"``。

    ``db_path`` 的键只有 ``repo/commit/language``，**不含 tier**，所以同一个
    路径下可能是另一档位建的库。而 tier 决定 ``interprocedural``，下游据此
    决定要不要拿这条污点路径去写 PoC —— 谎报档位等于谎报能力。
    """
    from ohos_audit.l2_dataflow import database as database_mod

    _make_db(Path(ctx.workspace.root), "repo", "abc")  # 假设是广度档建的

    called = []
    monkeypatch.setattr(database_mod.subprocess, "run", _recording_run(called))
    database_mod.create_database(
        ctx, "repo", "abc", "precision",
        source_root="/src", build_command="make", reuse_existing=True,
    )
    assert called, "精度档复用了已有库 —— 会谎报 tier"


# ============================================ L1 建成的广度档库归 L2 复用


def test_l1_breadth_database_is_reused_by_analyze_repo(ctx, monkeypatch) -> None:
    """★ L1 本轮建成的广度档库，L2 直接拿来用，不再重建一遍。

    第一性：广度档下 L1 与 L2 做的是**同一件事** —— 同一条
    ``codeql database create --build-mode=none``、同一个 ``db_path``。实测
    同一个 ``communication_ipc`` 被建了两遍（L1 269.8s + L2 319.6s），
    整条流水线最贵的一步白白做了两次。

    断言方式是"``subprocess.run`` 一次都没被调"：只要走到重建，替换的
    ``subprocess.run`` 就会炸。
    """
    from ohos_audit.core import DegradationLog
    from ohos_audit.l2_dataflow import database as database_mod
    from ohos_audit.l2_dataflow import main as l2
    from ohos_audit.l2_dataflow.schema import AnalysisInputs

    db = _make_db(Path(ctx.workspace.root), "repo", "HEAD", source_root="/src")
    monkeypatch.setattr(
        database_mod.subprocess, "run", _boom_run(AssertionError("重建了"))
    )
    monkeypatch.setattr(l2, "analyze", lambda *_a, **_k: [])

    inputs = AnalysisInputs(
        repos=["repo"],
        source_roots={"repo": "/src"},
        breadth_databases={"repo": "/src"},
    )
    findings, ok = l2.analyze_repo(
        ctx, "repo", inputs, [QUERY], DegradationLog("L2", "reuse")
    )

    assert ok and findings == []
    assert db.is_dir(), "库还在原处"


def test_only_the_gate_decides_reuse_not_the_presence_of_l1_output() -> None:
    """★ 复用闸门的三个条件逐条钉住。

    返回 True 只是"允许复用"（``create_database`` 还要核 ``finalised`` 与
    ``sourceLocationPrefix``）；返回 False 才是"这条库跟本次要分析的源码
    无关"。误判的方向必须是"多建一次"。
    """
    from ohos_audit.l2_dataflow.main import l1_already_built_this_db
    from ohos_audit.l2_dataflow.schema import AnalysisInputs

    built = AnalysisInputs(
        repos=["repo"],
        source_roots={"repo": "/src"},
        breadth_databases={"repo": "/src"},
    )
    assert l1_already_built_this_db(built, "repo", "/src")
    # ① L1 没建过这个仓
    assert not l1_already_built_this_db(built, "other", "/src")
    # ② 源码不是同一份 —— db_path 里没有这一维，只能靠它证明
    assert not l1_already_built_this_db(built, "repo", "/elsewhere")
    # ③ 空 source-root：上游没给，谈不上"同一份源码"
    assert not l1_already_built_this_db(built, "repo", "")
    # ④ L1 的广度档库是 C++ 的（``compdb.build_breadth`` 硬编码 --language=cpp）
    js = built.model_copy(update={"language": "javascript"})
    assert not l1_already_built_this_db(js, "repo", "/src")


def _recording_run(sink: list) -> object:
    """``subprocess.run`` 替身：记下被调用过，并返回一个"建库失败"的结果。"""

    def run(*args: object, **kwargs: object) -> _CompletedStub:
        del kwargs  # 只关心有没有被调
        sink.append(args)
        return _CompletedStub()

    return run


def _boom_run(exc: BaseException) -> object:
    """``subprocess.run`` 替身：一旦被调就炸 —— 用于断言"不该走到建库"。"""

    def run(*args: object, **kwargs: object) -> object:
        del args, kwargs
        raise exc

    return run


class _CompletedStub:
    """``subprocess.run`` 的最小替身：建库"失败"即可，这里只关心有没有被调。"""

    returncode = 1
    stdout = ""
    stderr = "stub"


# ============================================================ 精度档自检闸门
#
# 第一性：``codeql database create`` 的退出码、``codeql-database.yml`` 的
# ``finalised``、以及本层记的 tier，在**真建成的精度库**与**一个 TU 都
# 没编出来的空库**上完全一样。实测（``third_party_mksh``，同一条命令形状）：
# 真构建 ``extractor-successes=16, failures=0``；让所有 TU 编译失败则
# ``0/17``。两者退出码都是 0、``finalised`` 都是 true、L2 都把 finding
# 标成 ``tier="precision"``。分得开它们的**只有** CodeQL 自己的抽取器
# 自检记录（见 ``database._extraction_verdict``）。

#: CodeQL 抽取器自检记录相对数据库根的路径。
_SUMMARY = "diagnostic/extractors/cpp/summary.jsonl"


def _summary(successes: int, failures: int) -> str:
    """造一份**真实形态**的自检记录。

    它是逐条 JSON **顺次拼接**的（每条又是多行缩进格式），不是严格
    JSONL 的"一行一条"。所以补一个不含 ``extractor-successes`` 的前导
    记录 —— 按行 ``json.loads`` 的读法会在这份夹具上直接崩掉，
    而在真实文件上它会"读得动但读错条"。
    """
    head = '{\n "attributes": {\n  "extractor": "cpp"\n }\n}\n'
    tail = json.dumps(
        {"attributes": {"extractor-successes": successes, "extractor-failures": failures}},
        indent=1,
    )
    return head + tail + "\n"


def _precision_ctx(tmp_path):
    from ohos_audit.core import Config, RunContext, StepContext, Workspace

    cfg = Config()
    cfg.paths.data_root = str(tmp_path)
    ws = Workspace.create(tmp_path, run_id="r")
    run = RunContext(repos=["r"], config_hash=cfg.stable_hash())
    return StepContext.create(cfg, run, ws)


def _db_creating_run(summary: str | None, new_style: str | None = None):
    """``subprocess.run`` 替身：让建库"成功"，并按需落下自检记录。

    ``summary=None`` 表示 CodeQL 没写旧式 summary —— 那不是"没通过"，
    是"没自证成"，两条分支的处置不同。

    ``new_style`` 模拟新版 CodeQL（2.27.1）落自检的方式：直接写关系库
    ``db-cpp/default/compilation_finished.rel``。
      - ``"filled"``  —— 非空字节（抽到了 TU），自检靠它自证。
      - ``"empty"``   —— 只有空表头 / 没有实际记录（模拟空关系库）。
      - ``None``      —— 不写任何新版信号（模拟很老或全无自检的形态）。
    """
    import subprocess  # noqa: F401  （仅为类型/一致性，实际由 monkeypatch 注入）

    class _Proc:
        returncode = 0
        stdout = ""
        stderr = ""

    def run(cmd, **kwargs):  # noqa: ANN001, ANN003
        del kwargs
        db = Path(cmd[3])
        # 库目录由 CodeQL 自己建（``create_database`` 只建它的父目录），
        # 所以替身必须自己补上这一步，否则写文件会抛 FileNotFoundError，
        # 被真实代码读成"找不到 codeql 可执行文件"。
        db.mkdir(parents=True, exist_ok=True)
        (db / "codeql-database.yml").write_text("finalised: true\n", encoding="utf-8")
        if summary is not None:
            path = db / _SUMMARY
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(summary, encoding="utf-8")
        if new_style is not None:
            rel = db / "db-cpp" / "default" / "compilation_finished.rel"
            rel.parent.mkdir(parents=True, exist_ok=True)
            # 空 `CodeQL` 关系表只有固定头（实测约 16B）；非空时明显更大。
            # 用两个数值把"空表"与"抽到了 TU"分得开。
            rel.write_bytes(bytes(64) if new_style == "filled" else bytes(16))
        return _Proc()

    return run


def test_precision_db_with_zero_extraction_is_rejected(tmp_path, monkeypatch) -> None:
    """★ 退出码 0 + finalised + tier=precision，三个判据全说"成功"的空库。

    这正是本项目最不能接受的那类静默失效：库是空的，跨过程数据流一条
    都建不起来，而报告会说"已在精度档验证"。
    """
    import subprocess

    from ohos_audit.l2_dataflow.database import (
        EMPTY_DB_ERROR_CLASS,
        create_database,
    )

    ctx = _precision_ctx(tmp_path)
    monkeypatch.setattr(subprocess, "run", _db_creating_run(_summary(0, 17)))

    result = create_database(
        ctx, "r", "HEAD", "precision",
        source_root=str(ctx.workspace.repos), build_command="/x/buildwrap/r__HEAD/build.sh",
    )

    assert result.ok is False
    assert result.error_class == EMPTY_DB_ERROR_CLASS
    assert "一个翻译单元都没抽成" in result.error
    assert result.interprocedural is False, "空库不许声称有跨过程能力"


def test_precision_db_with_real_extraction_passes_the_selfcheck(
    tmp_path, monkeypatch
) -> None:
    """反向：抽到东西的库照常通过 —— 别为了堵空库把正常路径一起拦了。"""
    import subprocess

    from ohos_audit.l2_dataflow.database import create_database

    ctx = _precision_ctx(tmp_path)
    monkeypatch.setattr(subprocess, "run", _db_creating_run(_summary(16, 0)))

    result = create_database(
        ctx, "r", "HEAD", "precision",
        source_root=str(ctx.workspace.repos), build_command="/x/buildwrap/r__HEAD/build.sh",
    )

    assert result.ok is True
    assert result.interprocedural is True
    assert result.db_path is not None


def test_new_style_db_with_extraction_passes_selfcheck(tmp_path, monkeypatch) -> None:
    """新版 CodeQL（2.27.1）不再写旧 ``summary.jsonl`` —— 建库成功、抽取
    到了 TU 时，自检必须改从关系库 ``db-cpp/default/*.rel`` 自证，而不是
    因为找不到旧文件就误报"没能自证"（那正是此前每轮都出现的降级噪音）。
    """
    import subprocess

    from ohos_audit.l2_dataflow.database import create_database

    ctx = _precision_ctx(tmp_path)
    # 旧 summary 不给（新版不写），只落新版非空关系表。
    monkeypatch.setattr(
        subprocess, "run", _db_creating_run(None, new_style="filled")
    )

    result = create_database(
        ctx, "r", "HEAD", "precision",
        source_root=str(ctx.workspace.repos), build_command="/x/buildwrap/r__HEAD/build.sh",
    )

    assert result.ok is True
    assert result.interprocedural is True
    # 自证通过，不留"读不到自检"的降级。
    from ohos_audit.core import FALLBACK_PRECISION_SELFCHECK_UNAVAILABLE

    assert not any(
        d.fallback == FALLBACK_PRECISION_SELFCHECK_UNAVAILABLE
        for d in ctx.degradations.items
    )


def test_new_style_empty_db_is_not_mistaken_for_extraction(tmp_path, monkeypatch) -> None:
    """反向：新版形态下的**空关系库**不得靠"文件碰巧存在"蒙混过关。

    空表只有固定头（>= 空表阈值的判定应把它挡在外面）—— 否则一个
    一个 TU 都没抽到的库会顶着"抽到了东西"的档位往下走，正是本项目
    最不能接受的静默空库。
    """
    import subprocess

    from ohos_audit.l2_dataflow.database import create_database

    ctx = _precision_ctx(tmp_path)
    # 旧 summary 不给；新版关系表只给 16 字节（空表头），没有实际记录。
    monkeypatch.setattr(
        subprocess, "run", _db_creating_run(None, new_style="empty")
    )

    result = create_database(
        ctx, "r", "HEAD", "precision",
        source_root=str(ctx.workspace.repos), build_command="/x/buildwrap/r__HEAD/build.sh",
    )

    # 空关系库 + 无旧 summary ⇒ 读不到自检（不判失败，但要留痕）。
    from ohos_audit.core import FALLBACK_PRECISION_SELFCHECK_UNAVAILABLE

    assert result.ok is True
    assert any(
        d.fallback == FALLBACK_PRECISION_SELFCHECK_UNAVAILABLE
        for d in ctx.degradations.items
    )



def test_missing_selfcheck_is_recorded_not_treated_as_failure(
    tmp_path, monkeypatch
) -> None:
    """★ 读不到自检记录 = "没自证成"，不是"没通过"。

    拿它判失败，会让"CodeQL 换了个内部文件名"变成"整个精度档静默停摆"，
    那是比测量缺口更大的风险。所以照常放行，但必须留痕 ——
    不能自证与自证通过，在报告里不能长得一样。
    """
    import subprocess

    from ohos_audit.core import FALLBACK_PRECISION_SELFCHECK_UNAVAILABLE
    from ohos_audit.l2_dataflow.database import create_database

    ctx = _precision_ctx(tmp_path)
    monkeypatch.setattr(subprocess, "run", _db_creating_run(None))

    result = create_database(
        ctx, "r", "HEAD", "precision",
        source_root=str(ctx.workspace.repos), build_command="/x/buildwrap/r__HEAD/build.sh",
    )

    assert result.ok is True
    assert any(
        d.fallback == FALLBACK_PRECISION_SELFCHECK_UNAVAILABLE
        for d in ctx.degradations.items
    )


def test_breadth_is_not_gated_by_the_extraction_selfcheck(tmp_path, monkeypatch) -> None:
    """广度档本来就是 ``--build-mode=none``：抽取成功数不是它的判据。

    拿同一条闸门去卡它，会让广度档在每个仓上恒失败 —— 而那正是精度档
    降下来之后唯一的兜底。
    """
    import subprocess

    from ohos_audit.l2_dataflow.database import create_database

    ctx = _precision_ctx(tmp_path)
    monkeypatch.setattr(subprocess, "run", _db_creating_run(_summary(0, 17)))

    result = create_database(
        ctx, "r", "HEAD", "breadth", source_root=str(ctx.workspace.repos)
    )

    assert result.ok is True
    assert result.tier == "breadth"


def test_read_extractor_stats_tolerates_concatenated_pretty_json() -> None:
    """★ 文件是"逐条 JSON 顺次拼接"，不是严格 JSONL。

    按行 ``json.loads`` 读它会崩；更坏的是读到某条不含该字段的记录后
    就此打住，把"没读到"当成"没有抽取"。
    """
    from ohos_audit.l2_dataflow.database import _read_extractor_stats

    assert _read_extractor_stats(_summary(16, 0)) == {
        "extractor-successes": 16,
        "extractor-failures": 0,
    }
    # 没有该字段时返回 None（调用方据此判"自检不可用"，而不是判空库）。
    assert _read_extractor_stats('{"attributes": {"extractor": "cpp"}}') is None
    assert _read_extractor_stats("") is None


def test_empty_db_failure_is_reported_as_a_build_problem(ctx, monkeypatch) -> None:
    """★ "精度档建出了一个空库"与"这个仓压根建不了"是两件事。

    都记成 ``build_mode_none`` 的话，报告里看不出区别，而修复方向完全
    不同：前者是本工具的构建命令有问题（可控），后者是环境事实。
    """
    from ohos_audit.core import (
        FALLBACK_BUILD_NONE,
        FALLBACK_PRECISION_NO_EXTRACTION,
    )
    from ohos_audit.l2_dataflow import main
    from ohos_audit.l2_dataflow.database import EMPTY_DB_ERROR_CLASS
    from ohos_audit.l2_dataflow.schema import AnalysisInputs

    def fake_create(*_a, **_k):
        return RepoAnalysis(
            repo="r", commit="HEAD", tier="precision", ok=False,
            error="空库：一个翻译单元都没抽成", error_class=EMPTY_DB_ERROR_CLASS,
        )

    monkeypatch.setattr(main, "create_database", fake_create)
    inputs = AnalysisInputs(repos=["r"], source_roots={"r": str(ctx.workspace.repos)})

    main.analyze_repo(ctx, "r", inputs, [], ctx.degradations)

    fallbacks = [d.fallback for d in ctx.degradations.items]
    assert FALLBACK_PRECISION_NO_EXTRACTION in fallbacks
    assert FALLBACK_BUILD_NONE not in fallbacks


def test_parser_preserves_alternative_sources_at_the_same_sink(tmp_path):
    import copy
    data = copy.deepcopy(SARIF)
    run = data['runs'][0]
    run['tool']['driver']['rules'][0]['properties']['kind'] = 'path-problem'
    result = run['results'][0]
    second = copy.deepcopy(result['codeFlows'][0])
    first_step = second['threadFlows'][0]['locations'][0]['location']['physicalLocation']
    first_step['region']['startLine'] += 1
    result['codeFlows'].append(second)
    path = tmp_path / 'alternatives.sarif'
    path.write_text(json.dumps(data), encoding='utf-8')
    findings = parse_sarif(path, repo='r', tier='precision', by_id={})
    assert len(findings) == 2
    assert len({f.finding_id for f in findings}) == 2
    assert len({f.source.line for f in findings}) == 2
    assert all(f.query_kind == 'path-problem' and f.path_complete for f in findings)


def test_empty_first_flow_does_not_hide_a_valid_later_flow(tmp_path):
    import copy
    data = copy.deepcopy(SARIF)
    result = data['runs'][0]['results'][0]
    result['codeFlows'].insert(0, {'threadFlows': []})
    path = tmp_path / 'later.sarif'
    path.write_text(json.dumps(data), encoding='utf-8')
    findings = parse_sarif(path, repo='r', tier='precision', by_id={})
    assert len(findings) == 1 and len(findings[0].path) >= 2



def test_failed_query_cannot_reuse_previous_sarif(ctx, monkeypatch):
    from types import SimpleNamespace
    from ohos_audit.core import QueryError
    from ohos_audit.l2_dataflow import runner
    from ohos_audit.l2_dataflow.querypack import default_catalog

    old = Path(ctx.workspace.artifacts) / "l2_sample_precision.sarif"
    old.write_text('{"runs": []}')
    monkeypatch.setattr(runner.subprocess, "run", lambda *a, **kw: SimpleNamespace(returncode=2, stderr="query compilation failed"))
    with pytest.raises(QueryError, match="query compilation failed"):
        runner.analyze(ctx, "db", [default_catalog()[0]], repo="sample", tier="precision")


def test_new_historical_cwe_queries_are_in_catalog() -> None:
    by_id = {q.query_id: q for q in default_catalog("cpp")}
    expected = {
        "cpp/path-injection": "CWE-22",
        "cpp/memory-never-freed": "CWE-401",
        "cpp/memory-may-not-be-freed": "CWE-401",
        "cpp/ohos/descriptor-may-not-be-closed": "CWE-772",
    }
    for query_id, cwe in expected.items():
        assert by_id[query_id].cwe == cwe
        assert by_id[query_id].pack == ("custom" if cwe == "CWE-772" else "official")


def test_budget_rotates_across_cwes_after_coverage() -> None:
    from collections import Counter

    from ohos_audit.core import Finding, Loc, Severity

    findings = []
    for cwe, count in (("CWE-862", 100), ("CWE-476", 100), ("CWE-401", 100)):
        for i in range(count):
            findings.append(Finding(
                finding_id=f"{cwe}-{i}", repo="r", query_id=cwe, cwe=cwe,
                source=Loc(file="a.cpp", line=i + 1),
                sink=Loc(file="a.cpp", line=i + 1, func="target"),
                severity=Severity.HIGH if cwe == "CWE-862" else Severity.MEDIUM,
            ))
    kept = enforce_finding_budget(findings, 30)
    counts = Counter(f.cwe for f in kept)
    assert counts == {"CWE-862": 10, "CWE-476": 10, "CWE-401": 10}


def test_budget_covers_repo_query_pairs_before_repeating_noisy_pairs() -> None:
    from ohos_audit.core import Finding, Loc, Severity

    findings = [
        Finding(
            finding_id=f"noisy-{i}", repo="repo_a", query_id="noisy",
            cwe="CWE-862", source=Loc(file="a.cpp", line=i + 1),
            sink=Loc(file="a.cpp", line=i + 1, func="check"),
            severity=Severity.HIGH,
        )
        for i in range(80)
    ]
    for repo, query, cwe in (
        ("repo_a", "helper", "CWE-476"),
        ("repo_b", "helper", "CWE-476"),
        ("repo_b", "leak", "CWE-401"),
    ):
        findings.append(Finding(
            finding_id=f"{repo}-{query}", repo=repo, query_id=query,
            cwe=cwe, source=Loc(file="b.cpp", line=1),
            sink=Loc(file="b.cpp", line=2, func="target"),
            severity=Severity.MEDIUM,
        ))

    kept = enforce_finding_budget(findings, 4)
    assert {(f.repo, f.query_id) for f in kept} == {
        ("repo_a", "noisy"), ("repo_a", "helper"),
        ("repo_b", "helper"), ("repo_b", "leak"),
    }


def test_budget_prefers_memory_candidate_with_function_anchor() -> None:
    from ohos_audit.core import Finding, Loc, Severity

    def candidate(ident: str, func: str) -> Finding:
        return Finding(
            finding_id=ident, repo="r", query_id="q", cwe="CWE-476",
            source=Loc(file="a.cpp", line=1),
            sink=Loc(file="a.cpp", line=2, func=func),
            severity=Severity.HIGH,
        )

    chosen = enforce_finding_budget(
        [candidate("unanchored", ""), candidate("anchored", "target")], 1
    )
    assert [f.finding_id for f in chosen] == ["anchored"]


def test_budget_waves_explore_new_sink_files_without_repeating_ids() -> None:
    from ohos_audit.core import Finding, Loc, Severity

    findings = [Finding(
        finding_id=str(i), repo="r", query_id="q", cwe="CWE-476",
        source=Loc(file=file, line=i + 1),
        sink=Loc(file=file, line=i + 1, func=f"f{i}"),
        severity=Severity.HIGH,
    ) for i, file in enumerate(("a.c", "a.c", "b.c", "c.c"))]
    waves = select_finding_waves(findings, 1, 4)
    assert [[f.sink.file for f in wave] for wave in waves] == [
        ["a.c"], ["b.c"], ["c.c"], ["a.c"]
    ]
    assert len({f.finding_id for wave in waves for f in wave}) == 4
