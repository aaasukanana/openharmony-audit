"""L4 PoC 生成与执行闭环（双通道）。

一个漏洞的"存在性证明"只能是"我让它发生了"，而"让它发生"在不同漏洞类型上
是不同的物理事件：内存错误有 sanitizer 信号，权限绕过没有（程序正常返回 0）。
所以 oracle 必须按类型配 —— 单通道会让整类漏洞无法验证。
"""

from .dispatch import dispatch
from .main import Services, run, verify_finding
from .sandbox import run_in_sandbox

__all__ = ["Services", "dispatch", "run", "run_in_sandbox", "verify_finding"]
