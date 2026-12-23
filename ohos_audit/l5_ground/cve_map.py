"""commit → CVE 的本地映射表。

第一性：这是把"检索结果"变成"CVE 编号"的唯一通路。
<b>绝对禁止</b> LLM 直接输出 CVE 号——那是整个方案里最容易翻车的地方。
"""

from __future__ import annotations

import re

from ohos_audit.core import Evidence, SecurityTarget

_FULL_SHA = re.compile(r"[0-9a-f]{40}")


def build_map(targets: list[SecurityTarget]) -> dict[str, str]:
    """从公告库建立 commit → CVE 的映射。

    第一性：映射必须来自公告里明确写出的修复链接，
    不能靠"commit message 里提到了 CVE"这一类弱信号。
    """
    mapping: dict[str, str] = {}
    for target in targets:
        commit = (target.fix_commit or "").strip().casefold()
        # A hash alone is not provenance. Only resolved advisory links are
        # eligible to populate the identity map.
        if not _FULL_SHA.fullmatch(commit) or not target.fix_urls:
            continue
        previous = mapping.get(commit)
        if previous is not None and previous != target.cve_id:
            raise ValueError(
                f"修复提交 {commit} 同时映射到 {previous} 和 {target.cve_id}"
            )
        mapping[commit] = target.cve_id
    return mapping


def lookup(commit: str, mapping: dict[str, str]) -> tuple[str | None, Evidence]:
    """查表并构造证据链。

    返回 ``(cve_id_or_None, evidence)``。未命中 → 判定为"新发现漏洞"。
    """
    value = commit.strip().casefold()
    if not _FULL_SHA.fullmatch(value):
        return None, Evidence()
    cve_id = mapping.get(value)
    if cve_id is None:
        return None, Evidence()
    return cve_id, Evidence(commit_hash=value)
