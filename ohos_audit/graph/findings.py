"""Paged, evidence preserving view of L2 candidates and later decisions."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any


def _items(path: Path | None) -> Iterator[dict[str, Any]]:
    if path is None or not path.is_file():
        return
    if path.suffix == ".jsonl":
        with path.open(encoding="utf-8") as stream:
            for line in stream:
                try:
                    item = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(item, dict):
                    yield item
    else:
        with path.open(encoding="utf-8") as stream:
            obj = json.load(stream)
        data = obj.get("data", obj)
        for item in data.get("items", []):
            if isinstance(item, dict):
                yield item


def _artifact(
    run: Path, stages: list[dict[str, Any]], layer: str, key: str
) -> Path | None:
    stage = next((s for s in stages if s["id"] == layer), None)
    ref = (stage or {}).get("artifacts", {}).get(key)
    if not ref:
        return None
    root = (run / "artifacts").resolve()
    path = (root / ref).resolve()
    return path if path.is_relative_to(root) else None


def _short_reason(verdict: dict[str, Any]) -> str:
    reason = str(
        verdict.get("blocking_evidence")
        or verdict.get("reasoning")
        or "模型未给出具体理由"
    )
    reason = " ".join(reason.split())
    return reason[:180] + ("…" if len(reason) > 180 else "")


def list_findings(
    run: Path,
    stages: list[dict[str, Any]],
    *,
    page: int = 1,
    page_size: int = 50,
    status: str = "all",
    query: str = "",
) -> dict[str, Any]:
    if (
        page < 1
        or not 1 <= page_size <= 100
        or status not in {"all", "drop", "review", "candidate", "verified"}
    ):
        raise ValueError("无效的线索分页或状态")
    if len(query) > 200:
        raise ValueError("搜索词过长")
    query = query.strip().lower()
    selected_ref = _artifact(run, stages, "L2", "triage_selection") or _artifact(
        run, stages, "L2", "findings_raw"
    )
    selected = {x.get("finding_id") for x in _items(selected_ref)}
    verdicts = {
        x.get("finding_id"): x for x in _items(_artifact(run, stages, "L3", "verdicts"))
    }
    pocs = {
        x.get("finding_id"): x
        for x in _items(_artifact(run, stages, "L4", "poc_results"))
    }
    patches = {
        x.get("finding_id"): x
        for x in _items(_artifact(run, stages, "L6", "patch_results"))
    }
    source = _artifact(run, stages, "L2", "findings_all")
    complete = source is not None and source.is_file()
    if not complete:
        l2_stage = next((stage for stage in stages if stage["id"] == "L2"), {})
        complete = (
            l2_stage.get("status") in {"completed", "degraded", "no_input"}
            and l2_stage.get("metrics", {}).get("extra", {}).get("findings") == 0
        )
    if not complete:
        source = _artifact(run, stages, "L2", "findings_raw") or _artifact(
            run, stages, "L2", "findings"
        )
        if source is None:
            # Standalone L3 benchmark runs retain their selected L2 input here.
            alternatives = sorted(
                (run / "artifacts" / "l2_findings_reselected").glob("*.json")
            )
            source = alternatives[-1] if alternatives else None
    heuristic_path = _artifact(run, stages, "L2", "heuristic_leads")
    heuristic_truncated = False
    if heuristic_path and heuristic_path.is_file():
        with heuristic_path.open(encoding="utf-8") as stream:
            heuristic_payload = json.load(stream)
        heuristic_truncated = bool(heuristic_payload.get("data", {}).get("truncated"))
    counts = {"all": 0, "drop": 0, "review": 0, "candidate": 0, "verified": 0}
    matched = 0
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()

    def consume(item: dict[str, Any], kind: str) -> None:
        nonlocal matched
        key = item.get("finding_id") or item.get("lead_id")
        if key:
            seen.add(str(key))
        verdict = verdicts.get(key, {})
        poc = pocs.get(key, {})
        patch = patches.get(key, {})
        has_poc = bool(poc.get("poc_dir")) or poc.get("status") == "verified"
        has_patch = bool(patch.get("patch"))
        decision = verdict.get("decision", "")
        state = (
            "verified"
            if poc.get("status") == "verified" and has_patch and patch.get("status") == "verified"
            else "candidate"
            if has_poc
            else "drop"
            if decision == "drop"
            else "review"
        )
        location = item.get("sink") or item.get("location") or {}
        file = str(location.get("file", ""))
        cwe = item.get("cwe") or ", ".join(item.get("suggested_cwes", []))
        text = " ".join(
            str(x)
            for x in (
                key,
                item.get("repo"),
                cwe,
                file,
                item.get("query_id"),
                item.get("mechanism"),
            )
        ).lower()
        counts["all"] += 1
        counts[state] += 1
        if (status != "all" and status != state) or (query and query not in text):
            return
        matched += 1
        if matched <= (page - 1) * page_size or len(rows) >= page_size:
            return
        reason = (
            _short_reason(verdict)
            if state == "drop"
            else "PoC 与补丁均已验证"
            if state == "verified"
            else "已生成 PoC，尚未生成补丁；保留为候选结论"
            if state == "candidate" and not has_patch
            else "补丁通过原崩溃输入复跑，产品入口尚未证实；保留为候选"
            if state == "candidate" and poc.get("status") == "crash_observed" and (patch.get("verification") or {}).get("ok")
            else "目标源码崩溃已复现，产品入口尚未证实；补丁仅作为候选"
            if state == "candidate" and poc.get("status") == "crash_observed"
            else "已生成 PoC 和补丁，补丁尚待验证；保留为候选结论"
            if state == "candidate"
            else "L3 证据尚不充分，需人工核查"
            if decision == "uncertain"
            else "PoC 未完成，待核查"
            if poc.get("status") == "give_up"
            else "L3 已保留，尚待动态验证"
            if decision == "keep"
            else "未进入 L3 判定预算，待核查"
            if complete and key not in selected and kind == "finding"
            else "仅有源码启发式线索，待核查"
            if kind == "heuristic"
            else "尚无 L3 判定，待核查"
        )
        rows.append(
            {
                "id": key,
                "kind": kind,
                "repo": item.get("repo", ""),
                "cwe": cwe,
                "query_id": item.get("query_id") or item.get("mechanism", ""),
                "file": file,
                "line": location.get("line", 0),
                "status": state,
                "decision": decision,
                "reason": reason,
                "evidence": verdict.get("blocking_evidence")
                or verdict.get("reasoning")
                or item.get("rationale")
                or "",
                "path_complete": item.get("path_complete", False),
                "poc_status": poc.get("status", ""),
                "patch_status": patch.get("status", ""),
                "has_poc": has_poc,
                "has_patch": has_patch,
            }
        )

    for item in _items(source):
        consume(item, "finding")
    for item in _items(_artifact(run, stages, "L2", "targeted_scan_findings")):
        if str(item.get("finding_id")) not in seen:
            consume(item, "finding")
    for item in _items(heuristic_path):
        if str(item.get("lead_id")) not in seen:
            consume(item, "heuristic")
    for key, verdict in verdicts.items():
        if key and str(key) not in seen:
            consume(
                {
                    "finding_id": key,
                    "cwe": verdict.get("suggested_cwe") or "",
                    "query_id": "L3 独立判定",
                },
                "verdict",
            )
    notes = []
    if not complete:
        notes.append("历史运行只保留了预算内发现，无法还原被截断的 L2 候选")
    if heuristic_truncated:
        notes.append("源码启发式扫描达到上限，后续文件没有产生线索记录")
    return {
        "items": rows,
        "page": page,
        "page_size": page_size,
        "matched": matched,
        "counts": counts,
        "inventory_complete": complete and not heuristic_truncated,
        "l2_inventory_complete": complete,
        "heuristic_truncated": heuristic_truncated,
        "note": "；".join(notes),
    }
