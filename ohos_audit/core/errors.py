"""异常层级。

第一性：每一层的失败都需要被<b>精确捕获</b>，因为失败的处理方式截然不同——
构建失败要降级到广度档，沙箱失败要终止该 finding，预算超支要熔断整批。
用一个 `except Exception` 兜底，等于把"降级"和"崩溃"混为一谈。

所以这里定义一棵浅而明确的异常树：根 → 域 → 具体。层只捕获自己认识的域。
"""

from __future__ import annotations


class AuditError(Exception):
    """所有本系统异常的基类。

    捕获这个类型 = "我知道这是流水线的问题，不是 bug"。
    """


# ---------------------------------------------------------------- 基础设施域


class ConfigError(AuditError):
    """配置缺失、类型不对、阈值区间非法。"""


class ArtifactError(AuditError):
    """产物仓库层面的错误：路径越界、写入失败、引用格式非法。"""


class ArtifactNotFound(ArtifactError):
    """引用的产物不存在。

    出现这个通常意味着：缓存 key 变了但状态里还留着旧引用，
    或者两次 run 之间 artifact root 被清空了。
    """


class SchemaMismatch(ArtifactError):
    """产物存在，但反序列化到目标模型失败。

    第一性：这是最需要显式报错而不是静默跳过的情况——
    它意味着<b>上游的模型定义变了，而下游还在用旧形状读</b>。
    静默跳过会让你以为"这层没产出"，而真相是契约漂移了。
    """


class LLMError(AuditError):
    """模型调用失败：超时、限流、结构化输出校验不通过。"""


class BudgetExceeded(AuditError):
    """成本或 token 预算熔断。

    第一性：长跑批必须有成本上限，否则一次跑飞的 prompt 循环
    就能烧掉整个赛季的预算。
    """


# ---------------------------------------------------------------- 业务域


class BuildError(AuditError):
    """L1 构建相关错误。

    调用方应当捕获它并走降级链（precision → breadth → lexical），
    而不是让它冒泡到顶层中断整批。
    """


class SandboxError(AuditError):
    """L4 沙箱相关错误。

    注意：这是<b>基础设施</b>的失败（容器起不来、超时、资源超限），
    不是"PoC 没跑通"。PoC 没跑通是正常的业务结果，返回 status 即可，
    不要用异常表达。
    """


class QueryError(AuditError):
    """L2 分析引擎相关错误（建库失败、query 语法错误）。"""


class AdmissionRejected(AuditError):
    """L0 的 spec 未通过确定性准入。

    第一性：这是<b>预期内</b>的拒绝，不是故障——LLM 推断出幻觉 API 是常态。
    用异常表达是为了让调用方能统一统计拒绝率（这个比率本身是个质量指标）。
    """
