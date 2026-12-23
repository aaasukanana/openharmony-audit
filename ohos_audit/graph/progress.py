"""可重放的阶段事件：终端和工作台消费同一份执行记录。"""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any

from ohos_audit.core import Degradation, StepResult, Workspace

LAYER_NAMES = {
    "L0": "攻击面建模",
    "L1": "构建与上下文",
    "L2": "数据流分析",
    "L3": "结果判定",
    "L4": "PoC 验证",
    "L5": "漏洞接地",
    "L6": "补丁与复验",
    "L7": "报告与评估",
}


class ProgressRecorder:
    def __init__(self, workspace: Workspace, *, console: bool = False):
        self.workspace = workspace
        self.console = console
        self.path = workspace.logs / "stages.jsonl"
        self._lock = threading.Lock()
        self._started: dict[str, float] = {}

    def start(self, layer: str) -> None:
        self._started[layer] = time.monotonic()
        self._write({"event": "started", "layer": layer, "status": "running"})
        if self.console:
            print(f"[{layer}] 开始 · {LAYER_NAMES[layer]}", flush=True)

    def finish(self, result: StepResult, wiring: list[Degradation]) -> None:
        elapsed = time.monotonic() - self._started.get(result.layer, time.monotonic())
        degradations = [*result.degradations, *wiring]
        failed = any(d.fallback == "pipeline_stage_crashed" for d in degradations)
        status = "failed" if failed else "degraded" if degradations else "completed"
        if (
            status == "completed"
            and result.metrics.extra.get("in") == 0
            and not result.artifacts
        ):
            status = "no_input"
        event = {
            "event": "finished",
            "layer": result.layer,
            "status": status,
            "elapsed_s": round(elapsed, 3),
            "result": result.model_dump(mode="json"),
            "wiring": [d.model_dump(mode="json") for d in wiring],
        }
        self._write(event)
        if self.console:
            label = {
                "failed": "失败",
                "degraded": "降级完成",
                "completed": "完成",
                "no_input": "无输入",
            }[status]
            print(
                f"[{result.layer}] {label} · {elapsed:.2f}s · {len(result.artifacts)} 个产物 · {len(degradations)} 条降级",
                flush=True,
            )
            for kind, ref in result.artifacts.items():
                print(f"  {kind}: {self.workspace.artifacts / ref}", flush=True)

    def _write(self, record: dict[str, Any]) -> None:
        record["timestamp"] = time.time()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock, self.path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(record, ensure_ascii=False) + "\n")


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    """忽略正在写入的最后半行，完整记录不丢失。"""
    if not path.is_file():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            rows.append(value)
    return rows
