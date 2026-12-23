"""通道 B：语义类漏洞（权限绕过 / 认证缺失 / 逻辑缺陷）。

这类漏洞不产生任何内存错误 —— 攻击者绕过了权限检查、拿到了不该拿的数据，
过程中程序正常返回 0。sanitizer 根本不会报警，所以必须用差分验证。
"""

from .differential import check_differential, extract_sink_hits
from .generate import generate_poc
from .instrument import forbid_sink_mock, insert_probe, verify_probe_present
from .variants import VariantPair, build_variants

__all__ = [
    "VariantPair",
    "build_variants",
    "check_differential",
    "extract_sink_hits",
    "forbid_sink_mock",
    "generate_poc",
    "insert_probe",
    "verify_probe_present",
]
