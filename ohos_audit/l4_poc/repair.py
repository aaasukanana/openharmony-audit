"""修复信息回灌 —— 决定迭代收敛速度。

回灌给 LLM 的不只是"失败了"，而是编译错误全文、实际栈帧、期望 vs 实际的 diff。
回灌质量对收敛速度的影响比换个更强的模型大得多。
"""

from __future__ import annotations

from ohos_audit.core import DifferentialVerdict, PoCStatus

from .schema import AttemptRecord

#: 回灌文本的单段上限。编译错误动辄上千行，全塞进去会把上下文挤爆。
ERROR_LIMIT = 3000

#: 链接期缺符号的报错特征（clang 的两种说法）。
_UNRESOLVED_MARKERS = (
    "undefined reference to",
    "internal linkage but is not defined",
)

#: 缺符号时**唯一**的正解是"缺的实现要在同一个翻译单元里"。
#:
#: 为什么值得单独回灌一句：模型在"调用一个它只见过函数体的函数"时，最自然的
#: 动作就是自己补一套声明与桩。那样写出来的 harness **能编译、能跑、能 fuzz**，
#: 唯独真实的实现从没进过这个二进制——"执行到 sink"物理上不可能发生，
#: 而产物上看起来与"目标没有缺陷"完全一样。这是本项目最不能容忍的失败形态，
#: 所以它必须在失败回灌里被点名，而不是靠模型自己从报错里悟。
_LINK_HINT = (
    "其中出现了链接期缺符号。**不要为这些符号写声明、桩或简化实现** ——\n"
    "它们的实现就在本仓的其它 .c/.cpp 文件里，请把那些文件也用\n"
    "`#include \"<相对仓库根的路径>\"` 引进来（目标文件本身也必须这样引入）。\n"
    "写桩会让真实的实现根本不进这个二进制，「执行到目标点」因此从物理上\n"
    "不可能发生，而编译与 fuzz 全都照常跑完——产物上看起来和「目标没有缺陷」\n"
    "一模一样，这是最坏的一种失败。"
)


def build_feedback(record: AttemptRecord) -> str:
    """把一次失败转成给模型的反馈文本，按失败类型分流。"""
    parts: list[str] = [f"第 {record.attempt} 次尝试未通过。"]

    if record.llm_error:
        # 先说清"这不是你写的代码的问题"：把 provider 报错当编译错误回灌，
        # 模型会去改代码，而我们真正的动作是修配置/换模型。
        parts.append(
            "【模型调用失败，未进入编译】\n"
            + _clip(record.llm_error)
            + "\n这不是生成代码的问题，重试前请先确认模型与档位配置。"
        )
    elif record.unexpected_error:
        parts.append("【本层意外失败，未进入编译】\n" + _clip(record.unexpected_error))
    elif not record.compiled:
        parts.append(
            "【编译失败】\n"
            + _clip(record.compiled_errors)
            + "\n"
            + _compile_advice(record.compiled_errors)
        )
    elif record.differential_verdict == DifferentialVerdict.FAILED.value:
        # 这一条必须排在"签名不匹配"之前：差分失败时签名完全可能**是**匹配的
        # （崩溃点就在 sink 上，但补丁压根没关掉这个缺陷）。排在后面会让
        # 这条失败被说成"签名不匹配"，把模型引去调位置。
        parts.append(
            "【差分不成立：修复版仍然崩溃】\n"
            f"期望：{record.expected_signature}\n"
            f"实际：{record.actual_signature}\n"
            + _clip(record.behavior, 1500)
            + "\n这个输入命中的不是该修复关闭的缺陷（或它根本不是这条 CVE 的成因）。"
        )
    elif record.expected_signature and record.actual_signature:
        parts.append(
            "【签名不匹配】\n"
            f"期望：{record.expected_signature}\n"
            f"实际：{record.actual_signature}\n"
            "说明触发路径没有打到目标 sink。"
        )
    elif record.behavior:
        parts.append(f"【差分不成立】\n{_clip(record.behavior, 1500)}")

    if record.feedback:
        parts.append(f"【判据反馈】\n{_clip(record.feedback, 1500)}")

    return "\n\n".join(parts)


def _compile_advice(errors: str) -> str:
    """编译失败的收尾建议 —— 缺符号与语法错要给不同的方向。

    >>> "桩" in _compile_advice("undefined reference to `shf_iob'")
    True
    >>> _compile_advice("expected ';' after expression")
    '请修正上述错误后给出完整代码。'
    """
    if any(marker in (errors or "") for marker in _UNRESOLVED_MARKERS):
        return _LINK_HINT
    return "请修正上述错误后给出完整代码。"


def _clip(text: str, limit: int = ERROR_LIMIT) -> str:
    text = (text or "").strip()
    if len(text) <= limit:
        return text
    # 编译错误的根因常在中段（模板展开之后），两端都留
    head = text[: limit * 2 // 3]
    tail = text[-limit // 3 :]
    return f"{head}\n... （已截断 {len(text) - limit} 字符）...\n{tail}"


def next_status(attempt: int, max_attempts: int, passed: bool) -> PoCStatus:
    """决定本次迭代后的状态。

    >>> next_status(3, 5, True).value
    'verified'
    >>> next_status(5, 5, False).value
    'give_up'
    >>> next_status(1, 5, False).value
    'unverified'

    第一性：超次数必须走 <b>give_up</b>，绝不静默降级为"已验证"。
    一个跑不通的 PoC 被当成跑得通的交上去，损失远大于少交一个。
    """
    if passed:
        return PoCStatus.VERIFIED
    if attempt >= max_attempts:
        return PoCStatus.GIVE_UP
    return PoCStatus.UNVERIFIED
