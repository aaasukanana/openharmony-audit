"""最小性检查。

第一性：评分项考核的是"合理性、可操作性"——
一个改动 200 行的补丁，可操作性远低于一个改 3 行的补丁。
"""

from __future__ import annotations

import re

from ohos_audit.core import Config

_DIFF_LINE = re.compile(r"^[+-](?![+-]{2})", re.MULTILINE)


def count_changed_lines(patch: str) -> int:
    """统计补丁的改动行数（不含 diff 头）。

    >>> count_changed_lines("--- a\n+++ b\n@@ -1 +1 @@\n-old\n+new")
    2
    """
    return len(_DIFF_LINE.findall(patch))


def is_minimal(patch: str, cfg: Config) -> tuple[bool, str]:
    """判断补丁是否足够小。

    返回 ``(是否达标, 说明)``。超阈值触发重新生成。
    """
    n = count_changed_lines(patch)
    if n > cfg.l6.max_patch_lines:
        return False, f"改动 {n} 行，超过阈值 {cfg.l6.max_patch_lines}"
    return True, f"改动 {n} 行"
