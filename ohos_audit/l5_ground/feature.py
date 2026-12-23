"""代码特征提取与泛化。

第一性：``git log -S`` 需要一个"特征串"。
特征太具体（含变量名）→ 匹配不到其他分支；
太泛 → 满屏噪声。

建议用<b>函数签名 + 关键的校验缺失点</b>组合。
"""

from __future__ import annotations

import re

from ohos_audit.core import Finding, extract_calls, mask_noncode

_SYMBOL = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*")
_MIN_FEATURE_LENGTH = 3


def extract_feature(finding: Finding) -> str:
    """从 finding 提取用于 git 检索的特征串。

    The sink line may contain nested calls (for example ``memcpy(...,
    parcel.ReadBuffer(), ...)``), so all callable symbols are retained in a
    stable ``|``-separated representation. Receiver variables are already
    removed by ``extract_calls``; only namespace/class qualifiers survive.
    """
    calls = extract_calls(mask_noncode(finding.sink.code))
    symbols = [_normalise_symbol(call) for call in calls]
    usable = sorted({symbol for symbol in symbols if _usable(symbol)})
    if not usable:
        fallback = _normalise_symbol(finding.sink.func)
        if _usable(fallback):
            usable = [fallback]
    if not usable:
        raise ValueError(f"finding {finding.finding_id} 的 sink 不含可验证的函数特征")
    return "|".join(usable)


def generalize(feature: str) -> list[str]:
    """产出一组由紧到松的候选特征，逐个回退。

    第一性：单一特征要么匹配不到、要么太泛。
    给出梯度比调一个"刚刚好"的特征可靠。
    """
    candidates: list[str] = []
    for raw in feature.split("|"):
        symbol = _normalise_symbol(raw)
        if not _usable(symbol):
            continue
        candidates.append(symbol)
        unqualified = symbol.rsplit("::", 1)[-1]
        if unqualified != symbol and _usable(unqualified):
            candidates.append(unqualified)
    return list(dict.fromkeys(candidates))


def _normalise_symbol(value: str) -> str:
    value = value.strip().replace("template ", "")
    value = re.sub(r"<[^<>]*>", "", value)
    if "(" in value:
        value = value.split("(", 1)[0].strip()
    match = _SYMBOL.search(value)
    return match.group(0) if match else ""


def _usable(value: str) -> bool:
    return len(value) >= _MIN_FEATURE_LENGTH and _SYMBOL.fullmatch(value) is not None
