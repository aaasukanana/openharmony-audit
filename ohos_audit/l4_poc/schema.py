"""L4 层内部模型。跨层契约（PoCResult / Signature / DifferentialResult）在 core.schemas。"""

from __future__ import annotations

from pydantic import Field

from ohos_audit.core import Base, PoCResult


class HarnessSpec(Base):
    """通道 A 的 fuzz harness。LLM 在这里写 harness，不写 PoC。"""

    finding_id: str
    source: str
    origin: str = "generated"  # "existing_fuzztest" | "generated"
    entry_point: str = ""
    compiles: bool = False
    binary: str = ""
    compile_error: str = ""
    coverage_delta: float = 0.0


class HarnessDraft(Base):
    """LLM 产出的 harness 片段。"""

    source: str
    entry_point: str = ""


class PoCSource(Base):
    """通道 B 的触发代码。"""

    finding_id: str
    language: str = "cpp"
    files: dict[str, str] = Field(default_factory=dict)  # 文件名 → 内容
    build_script: str = ""
    impact_assertion: str = ""  # 影响证明的输出断言


class PoCDraft(Base):
    """LLM 产出的触发代码（不含 finding_id，避免模型自报标识）。"""

    files: dict[str, str] = Field(default_factory=dict)
    build_script: str = ""
    impact_assertion: str = ""


class AttemptRecord(Base):
    """一次迭代的记录。回灌质量直接决定收敛速度。

    三个错误字段刻意<b>互斥且各自具名</b>，因为它们指向完全不同的排查方向：

    - ``compiled_errors``：编译真的跑了、真的没过 —— 看仓库头文件与工具链。
    - ``llm_error``：模型侧失败（provider 报错、结构化输出拿不到）——
      这一步连代码都没生成出来，**编译从未发生**。
    - ``unexpected_error``：其余意外（本层代码缺陷、外部服务的怪返回）。

    第一性：把后两者写进 ``compiled_errors`` 会让报告把"模型不可用"读成
    "生成的 harness 编译不过"，排查方向直接偏掉；而且模型失败是立即中止的，
    ``attempts`` 只有 1（不会跑满 ``max_poc_attempts``），不写清楚就会被
    读成"5 次尝试都被判据拒绝了"。
    """

    attempt: int
    compiled: bool
    compiled_errors: str = ""
    llm_error: str = ""
    unexpected_error: str = ""
    expected_signature: str = ""
    actual_signature: str = ""
    #: 通道 A 的差分结论（``DifferentialVerdict`` 的值，空 = 没跑到差分）。
    #:
    #: 第一性：回灌话术要按**没过的那一半**分流。少了这个字段，
    #: "修复版仍然崩溃"会被一律说成"签名不匹配"，模型就会去调行号，
    #: 而它真正该改的是打点位置。
    differential_verdict: str = ""
    behavior: str = ""
    feedback: str = ""


class AttemptTrace(Base):
    """一条 finding 的完整迭代轨迹，供 L7 与人工复核。"""

    finding_id: str
    channel: str
    attempts: list[AttemptRecord] = Field(default_factory=list)


class PoCResults(Base):
    items: list[PoCResult] = Field(default_factory=list)


class Attempts(Base):
    items: list[AttemptTrace] = Field(default_factory=list)
