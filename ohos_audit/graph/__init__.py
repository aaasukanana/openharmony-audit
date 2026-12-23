"""流水线编排。

第一性：编排层做两件事——<b>跑通顺序</b>与<b>汇总产物</b>。
它不含任何业务逻辑，因此可以在八层都还是空壳的时候就写完。
这正是"空壳优先"开发法的落点：编排先通，各层再填。
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .pipeline import Pipeline, PipelineResult, PipelineState

__all__ = ["Pipeline", "PipelineResult", "PipelineState"]


def __getattr__(name: str) -> Any:
    """Load the full pipeline only when its public types are requested.

    Layer-specific CLI commands must remain usable while another layer is under
    development. Importing ``ohos_audit.graph.cli`` therefore cannot eagerly
    import every pipeline dependency.
    """
    if name not in __all__:
        raise AttributeError(name)
    from .pipeline import Pipeline, PipelineResult, PipelineState

    return {
        "Pipeline": Pipeline,
        "PipelineResult": PipelineResult,
        "PipelineState": PipelineState,
    }[name]
