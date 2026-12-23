"""三条 CVE 冒烟测试 —— 本层唯一的验收闸门。

第一性：这是"L0 做完了"的定义。三条已核实的语义类 CVE
必须被 L0-a ∪ L0-b 覆盖，且 <b>L0-a 单独</b>也必须能覆盖。

## 这个闸门到底在验什么

它<b>不</b>验「规则能在这三条 CVE 的代码上报出来」——那需要仓库、
需要 CodeQL、需要历史 commit，是 L5 的回归锚点（``positive_commit`` /
``negative_commit``）和 ``admit.py`` 的职责。

它验的是**结构性的那一半**：规则在不在、是不是 L0-a 写的、
内部是不是自洽（有语义、有 CWE、有判据）。理由是这一半能<b>零依赖</b>地跑——
你在改规则 YAML 的同时就能知道有没有把保底能力改坏，
而不必等到装好 CodeQL 的那台机器上。

两半合起来才叫"覆盖"：结构那一半保证规则存在且可用，
行为那一半（``admit``）保证规则真的匹配。缺任何一半，
"覆盖了这三条 CVE"就仍然是一句没有证据的话。
"""

from __future__ import annotations

from ohos_audit.core import PatternSpec

#: 三条已核实的语义类 CVE。它们同时也是 L7 基准集的种子。
#:
#: 四元组含义：(CVE 编号, 所属仓库, stub 类名, 覆盖它的规则 ID)。
#: 后两项不参与本模块的判定，它们是 ``admit.py`` 取正/负样本时的定位信息
#: ——留在这里是因为<b>这三条 CVE 与它们的定位信息是一体的</b>，
#: 拆到两个文件里迟早会对不上。
SMOKE_CVES: tuple[tuple[str, str, str, str], ...] = (
    ("CVE-2023-0035", "communication_dsoftbus", "softbus_client_stub", "OHOS-SA-002"),
    ("CVE-2023-0036", "inputmethod_imf", "platform_callback_stub", "OHOS-SA-002"),
    ("CVE-2022-38064", "windowmanager", "", "OHOS-SA-001"),
)


def check_smoke(rules: list[PatternSpec], *, mode: str) -> list[str]:
    """跑冒烟测试，返回未被覆盖的 CVE 列表（空列表 = 通过）。

    ``mode == "L0-a"`` 时<b>只</b>认 ``provenance == "L0-a"`` 的规则——
    这正是"关掉 L0-b 仍能保底"的判定方式：L0-b 推断出来的规则
    在这条路径上等于不存在。

    返回项带上未通过的原因，因为这是要给人看的：``assert_smoke``
    会把它原样打进失败信息，一句"缺规则 OHOS-SA-002"比一个裸的
    CVE 编号有用得多。
    """
    by_id = {p.id: p for p in rules}
    only_l0a = mode == "L0-a"

    missing: list[str] = []
    for cve, _repo, _stub, rule_id in SMOKE_CVES:
        rule = by_id.get(rule_id)
        if rule is None:
            missing.append(f"{cve}（规则 {rule_id} 未加载）")
            continue
        if only_l0a and rule.provenance != "L0-a":
            missing.append(
                f"{cve}（规则 {rule_id} 的 provenance 是 {rule.provenance}，"
                f"mode={mode} 下不算数）"
            )
            continue
        flaw = _self_inconsistent(rule)
        if flaw:
            missing.append(f"{cve}（规则 {rule_id} {flaw}）")
    return missing


def _self_inconsistent(rule: PatternSpec) -> str:
    """规则自身是否缺了必要成分。返回人话描述；没问题返回空串。

    "挂空"的规则是最危险的一种失败：它被算进覆盖率，却永远不匹配任何东西。
    这里的三项检查就是"挂空"的静态判据——没有语义、没有 CWE、
    或没有任何判据（既无敏感操作也无校验词表）。
    """
    if not rule.semantics.strip():
        return "缺少 semantics 描述"
    if not rule.cwe.strip():
        return "缺少 cwe 标注"
    if not rule.sensitive_ops and not rule.required_guard:
        return "既无 sensitive_ops 也无 required_guard，永远不会匹配"
    return ""


def assert_smoke(rules: list[PatternSpec], *, mode: str) -> None:
    """冒烟不通过就抛异常，阻断进入 L2。"""
    missing = check_smoke(rules, mode=mode)
    if missing:
        raise AssertionError(
            f"冒烟测试未通过（mode={mode}）：{missing}\n"
            f"  L0 不合格，不得进入 L2。"
        )
