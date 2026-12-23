"""L1 构建服务层。

第一性：静态分析工具对代码的理解，完全等于编译器对代码的理解。
宏展开不了，工具就是瞎的——这不是精度问题，是"看得见 / 看不见"的区别。

而且"能构建任意历史版本"这件事被 L2/L4/L6/L7 <b>四处</b>需要，
所以它是服务层，不是流水线中间的一站。
"""

# §L1 判据 1 / 判据 3 的实现<b>不在这里</b>，在 ``ohos_audit.core.acceptance``：
# 判据的输入（L1 的靶标表 / L4 的样本）与消费者（L7 报告）分居三层，
# 放任何一层都要跨层 import，被架构守卫明令禁止（见 core.acceptance 的 docstring）。
# 这里只是把 core 的名字**原样再导出**——层内调用方（含测试）少写一条绝对导入，
# 但定义处只有 one 个。
from ohos_audit.core import (  # noqa: F401 - 有意再导出，见上
    DUAL_VERSION_TARGET,
    PRECISION_TARGET,
    DualVersionSample,
    DualVersionSamples,
    dual_version_rate,
    precision_coverage,
)

from .intake import IntakeReport, split_product_compdb
from .service import OHOSBuildService, build_service

__all__ = [
    "OHOSBuildService",
    "build_service",
    # 交付导入：把整产品的 compdb 拆成系统约定的一仓一份。逻辑在
    # ``l1_build.intake``（有测试），CLI 在 ``tools/import_product_compdb.py``。
    "IntakeReport",
    "split_product_compdb",
    # §L1 判据 1 / 判据 3 的可度量形式（定义在 core，此处再导出）。层内调用方
    # 若要用这两个函数，从这里进即可；但不要在本层另写一份实现——两条各写
    # 一遍的判据迟早会在某次修改里变成两个不一致的数。
    "precision_coverage",
    "dual_version_rate",
    "DualVersionSample",
    "DualVersionSamples",
    "PRECISION_TARGET",
    "DUAL_VERSION_TARGET",
]
