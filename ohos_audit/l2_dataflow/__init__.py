"""L2 精确数据流分析。

第一性：词法工具只能看到"这一行调用了危险函数"；
只有数据流分析能<b>证明</b>"外部输入能一路流到这里"。
可达性是证明，不是猜测——这是 L2 与所有粗筛工具的本质区别。
"""

from .database import create_database, db_path
from .kernel import analyze_kernel
from .main import analyze_repo, close_batch, open_batch
from .runner import analyze
from .schema import AnalysisInputs, QueryCatalog

__all__ = [
    "AnalysisInputs",
    "QueryCatalog",
    "analyze",
    "analyze_kernel",
    "analyze_repo",
    "close_batch",
    "create_database",
    "db_path",
    "open_batch",
]
