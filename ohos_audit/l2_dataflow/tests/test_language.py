"""L2 语言维度与 ArkTS/JS 脚手架（#13）。

关键不变式：**语言决定用哪套规则、建哪一路库**。拿 C++ 规则去跑 JS 库
不会报错，只会零命中——而零命中与"代码干净"在产物上完全一样。
所以这里测的不是"有没有 JS 代码"，而是"错配会不会被挡住"。
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from ohos_audit.core import (
    FALLBACK_JS_ENGINE_UNAVAILABLE,
    Config,
    RunContext,
    StepContext,
    Workspace,
    codeql_db_path,
)
from ohos_audit.l2_dataflow import querypack as qp
from ohos_audit.l2_dataflow.database import create_database, db_path
from ohos_audit.l2_dataflow.main import run as l2_run
from ohos_audit.l2_dataflow.runner import analyze
from ohos_audit.l2_dataflow.schema import AnalysisInputs, QuerySpec


@pytest.fixture
def ctx(tmp_path) -> StepContext:
    ws = Workspace.create(tmp_path, run_id="l2-lang-test")
    run = RunContext(repos=["applications_arkts_demo"], targets=["arm64"])
    return StepContext.create(Config(), run, ws)


# ---------------------------------------------------------------- 路径命名空间

def test_cpp_keeps_legacy_db_path() -> None:
    """默认语言不改路径 —— 既有 L1 产物目录必须继续找得到。"""
    assert codeql_db_path("/w", "comm", "abc") == Path("/w/codeql_db/comm__abc")
    assert codeql_db_path("/w", "comm", "abc", "cpp") == Path("/w/codeql_db/comm__abc")


def test_non_default_language_is_namespaced() -> None:
    """★ 同仓多语言必须落在不同目录，否则后建库 --overwrite 掉先建库。"""
    js = codeql_db_path("/w", "comm", "abc", "javascript")
    assert js == Path("/w/codeql_db/comm__abc__javascript")
    assert js != codeql_db_path("/w", "comm", "abc", "cpp")


def test_db_path_and_core_agree_on_language(ctx) -> None:
    """L2 的 db_path 与 core 的定义必须同源（否则又回到两份路径）。"""
    assert db_path(ctx, "comm", "abc", "javascript") == codeql_db_path(
        ctx.workspace.root, "comm", "abc", "javascript"
    )


# ---------------------------------------------------------------- 目录分派

def test_query_spec_language_defaults_to_cpp() -> None:
    q = QuerySpec(query_id="cpp/x", path="x.ql", cwe="CWE-1")
    assert q.language == "cpp"


def test_default_catalog_is_language_partitioned() -> None:
    """cpp 目录里不得混入 JS 规则，反之亦然。"""
    cpp = qp.default_catalog("cpp")
    js = qp.default_catalog("javascript")

    assert cpp and js
    assert {q.language for q in cpp} == {"cpp"}
    assert {q.language for q in js} == {"javascript"}
    assert not ({q.query_id for q in cpp} & {q.query_id for q in js})
    # 未指定语言时仍是 cpp —— 既有调用点行为一字不变
    assert qp.default_catalog() == cpp


def test_js_catalog_has_the_arkts_rule() -> None:
    js = qp.default_catalog("javascript")
    ids = {q.query_id for q in js}
    assert "javascript/ohos/ani-stub-missing-permission-check" in ids


def test_cpp_language_does_not_enable_js_branch() -> None:
    """内核 language=cpp 时不启用 JS 规则 —— 反向同理。"""
    assert all(
        q.query_id.startswith(("cpp/",)) for q in qp.default_catalog("cpp")
    )
    assert not any(
        q.query_id.startswith("javascript/") for q in qp.default_catalog("cpp")
    )


def test_official_packs_are_language_keyed() -> None:
    assert qp.OFFICIAL_PACKS["cpp"] == ("codeql/cpp-queries", "codeql/cpp-all")
    assert qp.OFFICIAL_PACKS["javascript"] == (
        "codeql/javascript-queries",
        "codeql/javascript-all",
    )
    # 历史常量仍是 C++ 的包名
    assert qp.OFFICIAL_PACKS["cpp"][0] == qp.OFFICIAL_PACK


# ---------------------------------------------------------------- JS querypack

def test_js_ql_file_shipped_and_well_formed() -> None:
    spec = next(
        q for q in qp.JS_CUSTOM_QUERIES if q.pattern_id == "OHOS-ANI-001"
    )
    path = Path(spec.path)
    assert path.is_file(), f"ArkTS 规则文件缺失：{path}"
    text = path.read_text(encoding="utf-8")
    assert f"@id {spec.query_id}" in text
    assert spec.cwe.lower() in text.lower()
    assert (qp.JS_PACK_ROOT / "qlpack.yml").is_file()


def test_js_querypack_declares_javascript_library() -> None:
    manifest = (qp.JS_PACK_ROOT / "qlpack.yml").read_text(encoding="utf-8")
    assert qp.OFFICIAL_PACKS["javascript"][1] in manifest


# ---------------------------------------------------------------- 建库命令

class _Proc:
    returncode = 0
    stdout = ""
    stderr = ""


def _capture(monkeypatch) -> dict:
    seen: dict = {}

    def fake_run(cmd, **kwargs):  # noqa: ANN001, ANN003, ARG001
        seen["cmd"] = list(cmd)
        return _Proc()

    monkeypatch.setattr(subprocess, "run", fake_run)
    return seen


def test_js_database_create_passes_language_and_skips_build(ctx, tmp_path, monkeypatch) -> None:
    """★ ArkTS/JS 由前端直接解析源码，不能要求 build_command。"""
    seen = _capture(monkeypatch)
    result = create_database(
        ctx, "applications_arkts_demo", "HEAD", "precision",
        source_root=str(tmp_path), language="javascript",
    )
    assert result.ok is True
    assert "--language=javascript" in seen["cmd"]
    assert "--build-mode=none" in seen["cmd"]
    assert not any(a.startswith("--command=") for a in seen["cmd"])
    assert str(result.db_path).endswith("__javascript")


def test_cpp_precision_still_requires_build_command(ctx, tmp_path, monkeypatch) -> None:
    """cpp 的行为一字不改：精度档仍要 build_command，且不传 language 后缀。"""
    seen = _capture(monkeypatch)
    result = create_database(
        ctx, "comm", "HEAD", "precision",
        source_root=str(tmp_path), build_command="ninja -C out", language="cpp",
    )
    assert result.ok is True
    assert "--language=cpp" in seen["cmd"]
    assert "--command=ninja -C out" in seen["cmd"]
    assert not str(result.db_path).endswith("__cpp")


# ---------------------------------------------------------------- 语言错配拦截

def test_analyze_rejects_mismatched_query_language(ctx) -> None:
    """★ 拿 C++ 规则跑 JS 库必须炸出来，不能静默零命中。"""
    js_spec = QuerySpec(
        query_id="javascript/x", path="x.ql", cwe="CWE-1", language="javascript"
    )
    with pytest.raises(Exception) as ei:
        analyze(ctx, "/db", [js_spec], repo="r", tier="precision", language="cpp")
    assert "语言" in str(ei.value)


# ---------------------------------------------------------------- 降级

def test_js_run_without_engine_records_named_degradation(ctx, tmp_path, monkeypatch) -> None:
    """★ 声明 JS 却零建库 → 具名降级，报告不得声称已覆盖 ArkTS。"""

    def no_codeql(*_a, **_k):
        raise FileNotFoundError("codeql")

    monkeypatch.setattr(subprocess, "run", no_codeql)

    result = l2_run(
        ctx,
        AnalysisInputs(
            repos=["applications_arkts_demo"],
            source_roots={"applications_arkts_demo": str(tmp_path)},
            language="javascript",
        ),
    )

    assert result.layer == "L2"
    hits = [d for d in ctx.degradations.items if d.fallback == FALLBACK_JS_ENGINE_UNAVAILABLE]
    assert len(hits) == 1
    assert "零覆盖" in hits[0].impact


def test_cpp_run_without_engine_does_not_claim_js_degradation(ctx, tmp_path, monkeypatch) -> None:
    """反向：cpp 跑失败不该冒出 js_engine_unavailable。"""

    def no_codeql(*_a, **_k):
        raise FileNotFoundError("codeql")

    monkeypatch.setattr(subprocess, "run", no_codeql)
    l2_run(
        ctx,
        AnalysisInputs(
            repos=["comm"], source_roots={"comm": str(tmp_path)}, language="cpp"
        ),
    )
    assert not [
        d for d in ctx.degradations.items if d.fallback == FALLBACK_JS_ENGINE_UNAVAILABLE
    ]
