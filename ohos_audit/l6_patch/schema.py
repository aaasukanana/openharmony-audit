"""L6 层内部模型。"""

from __future__ import annotations

from pydantic import Field

from ohos_audit.core import Base, PatchResult, SignatureCheck


class PatchDraft(Base):
    """LLM 的结构化输出；标识与计数由确定性代码补齐。"""

    commit_message: str
    patch: str
    rationale: str = ""


class PatchCandidate(Base):
    """一次补丁生成的产物。"""

    finding_id: str
    patch: str = ""
    rationale: str = ""
    line_count: int = 0
    attempt: int = 1
    retrieved_examples: list[str] = Field(default_factory=list)
    #: 这一轮生成时**喂给模型看过**的证据来源（见 ``main._poc_context``）。
    #:
    #: 第一性：补丁的依据决定它证明了什么。只给 sink 附近代码生成的补丁与
    #: 看过复现器、崩溃签名生成的补丁，验证方式一样、产物却同形；不记下来，
    #: 复现者无法判断"模型是推出来的还是照着复现器写的"。
    evidence_sources: list[str] = Field(default_factory=list)
    #: 有几个 hunk 头的行数是**按正文重算**过的（见 ``generate._recount_hunks``）。
    #: 0 = 模型自己写对了账。
    #:
    #: 第一性：它衡量的是"模型给的 diff 自不自洽"，与补丁内容无关。不记下来的话，
    #: 产物里那份 patch 与模型原样输出的那份在记账上不同却看不出来 —— 于是
    #: "模型会写坏 hunk 头"这个可改的毛病永远不会被当成毛病。
    recounted_hunks: int = 0


class RetrievalHit(Base):
    """检索到的一条历史修复。"""

    repo: str
    commit: str
    cwe: str = ""
    module: str = ""
    language: str = "cpp"
    diff: str = ""
    score: float = 0.0


class RetrievalHits(Base):
    items: list[RetrievalHit] = Field(default_factory=list)


class PatchCandidates(Base):
    items: list[PatchCandidate] = Field(default_factory=list)


class PatchResults(Base):
    items: list[PatchResult] = Field(default_factory=list)


class PoCReplayResult(Base):
    """Result of replaying an existing L4 PoC against a patched binary.

    The replay implementation belongs to the orchestration boundary because
    L6 must not import L4 internals.  ``triggered=True`` means the original
    vulnerability oracle still matched after rebuilding with the patch.

    **``triggered`` 只看错误类型**（是否落在该 CWE 的可接受集合里），
    与崩溃位置无关：打补丁本身会移动行号，把位置并进 ``triggered`` 会让
    "没修好、只是把文件挪了 >5 行"的补丁被判成通过（fail-open）。
    位置那一半单独记在 ``location_check`` 里 —— 两者都要留，
    因为 ``triggered`` 证明"补丁没关掉这个崩溃"，而位置证明"崩的还是不是
    原来那一处"，后者是 ``patch_targets_sink`` 要的。
    """

    triggered: bool
    detail: str = ""
    #: 补丁后实际报出的 sanitizer 错误类型（空 = 没有解析到报告）。
    error_type: str = ""
    #: 行号/函数名比对结论。辅助信号，不参与 ``triggered``。
    location_check: SignatureCheck | None = None
