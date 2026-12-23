"""L7 报告 / 回归基准 / 性能计量。

第一性：没有 ground truth，所有阈值都只能拍脑袋——
而"准确性"是评分项第一位，准确性的调优本质上就是调阈值。

而 ground truth 不需要自己造：OpenHarmony 的安全公告已经带好了
CVE 编号、受影响仓库、受影响版本、修复链接。
"""

from .benchmark import build_benchmark
from .coverage import build_coverage
from .report import generate_report, generate_sarif

__all__ = [
    "build_benchmark",
    "build_coverage",
    "generate_report",
    "generate_sarif",
]
