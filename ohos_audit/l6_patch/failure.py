"""失败分流。

第一性：两类失败的修复方向<b>完全不同</b>——
  "PoC 仍然触发" → 补丁没治本，要换修复位置/思路
  "编译失败"     → 补丁写错了，要修语法/类型

把它们混成一个"失败"回灌给 LLM，模型会朝错误的方向改。
"""

from __future__ import annotations

import re

from ohos_audit.core import PatchFailure, PoCResult, VerificationResult

from .minimal import count_changed_lines


def classify(result: VerificationResult) -> PatchFailure:
    """判定失败类型。"""
    return result.failure or PatchFailure.MAX_ATTEMPTS


def build_feedback(result: VerificationResult, patch: str) -> str:
    """按失败类型生成不同的反馈。

    返回值直接进入下一轮 prompt，因此只放可操作证据，不混入泛泛建议。
    """
    kind = classify(result)
    detail = _clip(result.detail)
    if kind is PatchFailure.COMPILE_FAILED:
        log = f"\n构建日志产物：{result.compile_log_ref}" if result.compile_log_ref else ""
        return (
            "【编译失败】补丁没有通过构建前置条件。\n"
            f"{detail}{log}\n请只修正相关语法、类型或构建错误，并返回完整最小补丁。"
        )
    if kind is PatchFailure.POC_STILL_TRIGGERS:
        return (
            "【漏洞仍可触发】补丁编译通过，但原始 PoC 判据仍成立。\n"
            f"{detail}\n请检查改动是否位于报告的 sink 文件与函数，并修复根因而非绕开 PoC。"
        )
    if kind is PatchFailure.TOO_LARGE:
        return (
            "【补丁过大】当前补丁修改 "
            f"{count_changed_lines(patch)} 行。{detail}\n"
            "删除重构、格式化和无关注释，只保留阻断该漏洞所需的最小改动。"
        )
    if kind is PatchFailure.REGRESSION_FOUND:
        return (
            "【回归扫描失败】补丁阻断了原 PoC，但引入了新的静态告警。\n"
            f"{detail}\n请保留根因修复，同时消除新告警；不要关闭或绕过规则。"
        )
    return (
        "【本轮没有形成可验证补丁】"
        f"{detail}\n请重新依据源码上下文和历史修复示例生成完整补丁。"
    )


def patch_targets_sink(
    patch: str,
    poc: PoCResult,
    *,
    sink_file: str = "",
    sink_func: str = "",
) -> bool:
    """检查补丁位置是否等于 sink 所在函数。

    第一性：如果补丁改了别处 PoC 也失效，说明根因定位可能有问题——
    这时候"验证通过"反而是个危险信号。
    """
    expected_file = sink_file.replace("\\", "/").lstrip("./")
    expected_func = sink_func or (
        poc.expected_signature.func if poc.expected_signature is not None else ""
    )
    current_file = ""
    hunk = ""
    for line in patch.splitlines():
        if line.startswith("+++ b/"):
            current_file = line[6:].strip().replace("\\", "/")
            hunk = ""
            continue
        if line.startswith("@@"):
            hunk = line
        if not line.startswith(("+", "-")) or line.startswith(("+++", "---")):
            continue
        if expected_file and current_file != expected_file:
            continue
        if not expected_func:
            return bool(expected_file and current_file == expected_file)
        context = f"{hunk}\n{line}"
        if re.search(rf"\b{re.escape(expected_func)}\b", context):
            return True
    return False


def _clip(text: str, limit: int = 2_000) -> str:
    value = text.strip() or "没有额外诊断信息"
    return value if len(value) <= limit else value[:limit] + "\n... [diagnostic truncated]"
