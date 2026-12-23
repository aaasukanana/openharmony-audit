"""通道 A：内存与整数类漏洞。

fuzzer 产出的 crash input 天然就是 PoC —— 自带 sanitizer 签名、可复现、
跑 N 次都崩即是稳定性证据，一次性满足"可执行性 + 稳定性 + 复现性"三项要求。
"""

from .fuzz import FuzzOutcome, run_fuzzer
from .harness import find_existing_targets, generate_harness
from .signature import compare_signature, expected_signature, parse_sanitizer_output

__all__ = [
    "FuzzOutcome",
    "compare_signature",
    "expected_signature",
    "find_existing_targets",
    "generate_harness",
    "parse_sanitizer_output",
    "run_fuzzer",
]
