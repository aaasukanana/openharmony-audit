"""L4 专用异常。都继承 SandboxError，调用方仍可按基础设施域统一捕获。

第一性：探针丢失与"探针未命中"是两件事——混淆会埋没真实 PoC。
"""

from __future__ import annotations

from ohos_audit.core import SandboxError


class ProbeLost(SandboxError):
    """SINK_HIT 探针没能定位或没能编进二进制。属插桩失败，不是漏洞未命中。"""


class MockedSink(SandboxError):
    """生成的代码里提供了 sink 的替代实现 —— 差分与探针会双双失效。"""


class HarnessInvalid(SandboxError):
    """harness 编译不过或跑不出覆盖率。"""
