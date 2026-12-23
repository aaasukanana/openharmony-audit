"""产物仓库的测试。

这些测试逐条对应 artifacts.py 里声明的设计约束——
每条约束都应该有一个能证伪它的测试。
"""

from __future__ import annotations

import pytest
from pydantic import BaseModel

from ohos_audit.core import (
    ArtifactNotFound,
    ArtifactStore,
    Finding,
    Loc,
    SchemaMismatch,
    Workspace,
)


class OtherModel(BaseModel):
    name: str = ""


def _finding(sink_line: int = 42) -> Finding:
    return Finding(
        finding_id=f"f{sink_line}",
        repo="communication_dsoftbus",
        query_id="OHOS-SA-002",
        cwe="CWE-306",
        source=Loc(file="a.cpp", line=10, func="OnRemoteRequest"),
        sink=Loc(file="a.cpp", line=sink_line, func="RelayToOtherSa"),
    )


# ---------------------------------------------------------------- 基本读写


def test_roundtrip(store: ArtifactStore) -> None:
    ref = store.put_json(_finding(), "findings")
    back = store.get_json(ref, Finding)
    assert back.finding_id == "f42"
    assert back.path == []


def test_content_addressing_dedup(store: ArtifactStore) -> None:
    """同内容必须得到同一个 ref —— 这是"重跑天然增量"的全部依据。"""
    a = store.put_json(_finding(), "findings")
    b = store.put_json(_finding(), "findings")
    assert a == b


def test_different_content_different_ref(store: ArtifactStore) -> None:
    a = store.put_json(_finding(sink_line=42), "findings")
    b = store.put_json(_finding(sink_line=43), "findings")
    assert a != b


# ---------------------------------------------------------------- 契约漂移


def test_schema_mismatch_is_detected(store: ArtifactStore) -> None:
    """按错误的模型读产物，必须显式报错。

    第一性：这是最需要报错而不是静默跳过的情况——
    它意味着上游模型定义变了、下游还在用旧形状读。
    静默返回会让下游拿着错误的形状继续跑。
    """
    ref = store.put_json(OtherModel(name="x"), "misc")
    with pytest.raises(SchemaMismatch, match="契约漂移"):
        store.get_json(ref, Finding)


def test_missing_artifact_raises_with_hint(store: ArtifactStore) -> None:
    with pytest.raises(ArtifactNotFound, match="产物不存在"):
        store.get_json("findings/deadbeef.json", Finding)


def test_ref_traversal_is_blocked(store: ArtifactStore) -> None:
    """引用来自状态，而状态可能被外部改过。目录穿越必须挡住。"""
    with pytest.raises(Exception):  # noqa: B017 - ArtifactError 的子类
        store.path_of("../../etc/passwd")


# ---------------------------------------------------------------- 缓存 key


def test_key_is_order_independent() -> None:
    """集合语义的参数，顺序不应影响缓存。

    sanitizers=["address","undefined"] 与 ["undefined","address"]
    是同一个构建请求，必须命中同一个缓存。
    """
    a = ArtifactStore.key(repo="x", sanitizers=["address", "undefined"])
    b = ArtifactStore.key(sanitizers=["undefined", "address"], repo="x")
    assert a == b


def test_key_changes_with_tool_version() -> None:
    """★ 工具版本必须进 key。

    架构文档把这条列为风险：不进 key 会导致升级 CodeQL 后
    命中旧结果——"缓存命中了，但结果是上一个版本的"。
    """
    old = ArtifactStore.key(repo="x", tool_version="2.21.4")
    new = ArtifactStore.key(repo="x", tool_version="2.22.0")
    assert old != new


def test_key_changes_with_any_part() -> None:
    base = ArtifactStore.key(repo="x", commit="abc")
    assert ArtifactStore.key(repo="x", commit="def") != base
    assert ArtifactStore.key(repo="y", commit="abc") != base


# ---------------------------------------------------------------- memoize


def test_memoize_computes_then_hits(store: ArtifactStore) -> None:
    calls: list[int] = []

    def compute() -> Finding:
        calls.append(1)
        return _finding()

    key = ArtifactStore.key(repo="communication_dsoftbus", stage="query")

    first = store.memoize(kind="findings", key=key, model=Finding, compute=compute)
    second = store.memoize(kind="findings", key=key, model=Finding, compute=compute)

    assert first.hit is False and second.hit is True
    assert len(calls) == 1, "第二次不应重新计算"
    assert first.value == second.value
    assert first.ref == second.ref


def test_memoize_key_change_recomputes(store: ArtifactStore) -> None:
    calls: list[int] = []

    def compute() -> Finding:
        calls.append(1)
        return _finding()

    store.memoize(
        kind="findings", key=ArtifactStore.key(commit="aaa"),
        model=Finding, compute=compute,
    )
    m = store.memoize(
        kind="findings", key=ArtifactStore.key(commit="bbb"),
        model=Finding, compute=compute,
    )
    assert m.hit is False
    assert len(calls) == 2


def test_memoized_unpacks_like_a_tuple(store: ArtifactStore) -> None:
    """NamedTuple 既能按名字取，也能解包——两种写法都该能用。"""
    value, ref, hit = store.memoize(
        kind="findings", key="k", model=Finding, compute=_finding
    )
    assert value.finding_id == "f42"
    assert ref.startswith("findings/")
    assert hit is False


# ---------------------------------------------------------------- 垃圾回收


def test_gc_removes_orphans(store: ArtifactStore) -> None:
    """内容寻址会天然产生孤儿：改了 prompt 重跑一次，旧产物就没人引用了。

    跑批几天后磁盘满，而"磁盘满"是最难定位的一类构建故障。
    """
    live = store.memoize(kind="findings", key="k1", model=Finding, compute=_finding)
    orphan_ref = store.put_json(_finding(sink_line=999), "findings")

    removed, kept = store.gc()
    assert removed == 1
    assert kept == 1
    assert store.has(live.ref)
    assert not store.has(orphan_ref)


def test_published_latest_survives_gc(store: ArtifactStore) -> None:
    ref = store.put_json(_finding(), "findings")
    index = store.publish_latest(ref, "findings")

    removed, kept = store.gc()

    assert removed == 0
    assert kept == 1
    assert store.get_text(index) == ref
    assert store.has(ref)


def test_published_latest_is_readable_from_a_later_run(store: ArtifactStore, ws) -> None:
    ref = store.put_json(_finding(), "findings")
    store.publish_latest(ref, "findings")
    later = ArtifactStore(Workspace.create(ws.root, run_id="later-run"))

    assert later.get_published_json("findings", Finding) == _finding()


def test_export_writes_stable_run_file(store: ArtifactStore, ws) -> None:
    ref = store.put_bytes(b"report", "report", suffix=".md")
    target = store.export(ref, ws.reports / "audit-report.md")
    assert target.read_bytes() == b"report"


# ---------------------------------------------------------------- 原子性


def test_no_tmp_files_left_behind(store: ArtifactStore, ws) -> None:
    store.put_json(_finding(), "findings")
    leftovers = list(ws.artifacts.rglob("*.tmp"))
    assert not leftovers, f"留下了临时文件：{leftovers}"
