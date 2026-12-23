"""L3 两级剪枝与前置条件判定。

第一级查表（确定性、零 token），第二级读代码（LLM）。
顺序不能反 —— 反过来就是拿最贵的资源做最便宜的事。

本层只做判定，不做发现。
"""

from .judge import judge
from .suppress import apply_suppression, load_table
from .thresholds import apply_thresholds

__all__ = ["apply_suppression", "load_table", "judge", "apply_thresholds"]
