"""上一轮产物 → 本轮 ``PriorEvidence`` 的加载器。

第一性：develop_report 记的 P1#8 / L7-E 是"L7→L0 回边没有消费者"。
``PriorEvidence`` 早就定义好、也单测过，但流水线调用 ``l0.run(ctx, repos)``
时从不传它——于是那条边在真实运行里永远是断的：每一轮都从零开始选靶，
上一轮 L7 实测出的覆盖缺口没有任何去处，L0 的 ``rank_repos`` 也永远
只会记 ``rank_prior_only``、拿不到历史 CVE 密度。

这个模块把"上一轮运行目录里的产物"读成本轮要的三样东西：

  · ``l7_coverage_gaps`` —— L7 实测缺口，回边到 L0 的 ``_build_matrix``
  · ``l3_suppression_table`` —— L7 实测抑制表，回边到 L2 的 ``apply_filter``
    与 L3 的规则级剪枝。它靠 L7 在写的时候 ``publish`` 的具名指针取回
    （``<kind>/latest.ref``）——内容寻址的名字是哈希，没有指针就没法找
  · ``security_targets`` —— 公告库，L0 用它按 CVE 密度选靶，
    同时给 L5 做接地（``ingest-advisories`` 的产物）

## 为什么是显式 run_id，不是"自动取最近一次"

自动挑最近一次运行会让一次误触的重跑悄悄继承上一轮的靶标偏好，而且它把
"哪一轮是输入"藏进了文件系统时间戳里——排查"这次的靶标为什么长这样"时
没有任何一处能告诉你答案。显式给，则输入是谁一目了然。

## 缺产物不是错误

一次 ``ingest-advisories`` 的运行只有 ``security_targets`` 没有缺口；一次
纯流水线的运行两样都可能没有。"这份没有"由调用方（``pipeline``）决定怎么
披露——本模块只负责：**给了 run_id 就必须能读到目录**（读不到说明路径写错，
要当场失败），至于目录里有多少产物，照实返回。
"""

from __future__ import annotations

import json
from pathlib import Path

from ohos_audit.core import (
    ArtifactStore,
    CoverageGap,
    HoldoutLedger,
    SecurityTarget,
    SuppressionTable,
    TargetedScanPlan,
    Workspace,
)
from ohos_audit.l0_attack_surface.main import PriorEvidence
from ohos_audit.l7_report.schema import CoverageGaps

#: L7 判据缺口产物的 kind。跨层契约：L7 写它（``l7_report/main.py``），这里读它。
GAPS_KIND = "l7_coverage_gaps"

#: 抑制表产物的 kind。L7 写它并 ``publish(ref, kind, "latest")``，
#: 这里与 L3 的 ``load_table`` 都按 ``latest`` 这个具名指针取——
#: 内容寻址的名字是哈希，不发布指针就没有任何名字可猜。
TABLE_KIND = "l3_suppression_table"

#: 公告目标产物的 kind。``ingest-advisories`` 写它——注意它写的是<b>裸 JSON
#: 数组</b>（``put_bytes``），不是带 ``_model`` 头的类型化产物，所以读它要走
#: ``get_text`` 而不是 ``get_json``。
TARGETS_KIND = "security_targets"
TARGETED_SCAN_KIND = "targeted_scan_plan"
HOLDOUT_LEDGER_KIND = "l7_holdout_ledger"


def load_prior(data_root: str | Path, run_id: str) -> PriorEvidence:
    """读 ``<data_root>/runs/<run_id>/artifacts`` 下的回边载荷。

    目录不存在时抛 ``ValueError`` —— 那是"run_id 写错了"，不是"上一轮没
    这个产物"，两者必须区分开：前者要在 CLI 上当场报错，后者是常态。
    """
    ws = Workspace(Path(data_root), run_id)
    if not ws.run_dir.is_dir():
        raise ValueError(f"--prior-run 指向的运行目录不存在：{ws.run_dir}")

    store = ArtifactStore(ws)
    return PriorEvidence(
        security_targets=_load_targets(store),
        coverage_gaps=_load_gaps(store),
        suppression_table=_load_table(store),
        targeted_scan_plan=_load_targeted_scan_plan(store),
        holdout_ledger=_load_holdout_ledger(store),
    )


def _load_holdout_ledger(store: ArtifactStore) -> HoldoutLedger | None:
    """读取并延续 L7 留出集使用历史；没有基准的中间轮也会原样发布它。"""
    ref = _sole_ref(store.ws.artifacts, HOLDOUT_LEDGER_KIND)
    if ref is None:
        return None
    return store.get_json(ref, HoldoutLedger)


def _load_targeted_scan_plan(store: ArtifactStore) -> TargetedScanPlan | None:
    """读取 L5 留给下一轮 L2 的 fix^ 定向扫描计划。"""
    ref = _sole_ref(store.ws.artifacts, TARGETED_SCAN_KIND)
    if ref is None:
        return None
    return store.get_json(ref, TargetedScanPlan)


def _load_table(store: ArtifactStore) -> SuppressionTable | None:
    """读 L7 发布的抑制表指针。

    取不到就返回 ``None``——上一轮没跑 L7（或 L7 没测出统计）是常态，
    由消费者各记一条具名降级。这里静默返回空表才是错的：
    空表与"规则都很准、无可抑制"在产物上完全同形。

    两级取法，与 ``l3_triage.suppress.load_table`` 同序：① 跨轮发布副本
    （``cache/published/<kind>/latest.json``）→ ② 上一轮 artifacts 里的
    ``<kind>/latest.ref`` 指针。**不做**"按目录扫唯一候选"那一级——
    本函数面对的是别人跑完的一个目录，挑错了不会有人发现。
    """
    published = store.get_published_json(TABLE_KIND, SuppressionTable)
    if published is not None:
        return published

    index_ref = f"{TABLE_KIND}/latest.ref"
    if store.has(index_ref):
        ref = store.get_text(index_ref).strip()
        if ref and store.has(ref):
            return store.get_json(ref, SuppressionTable)
    return None


def _load_gaps(store: ArtifactStore) -> list[CoverageGap]:
    """读 L7 的缺口产物。用 ``get_json`` 是为了吃它带的 ``_model`` 校验——
    上一轮与本轮的契约漂移必须在读的时候暴露，而不是等 L0 用错形状的数据。"""
    ref = _sole_ref(store.ws.artifacts, GAPS_KIND)
    if ref is None:
        return []
    return list(store.get_json(ref, CoverageGaps).items)


def _load_targets(store: ArtifactStore) -> list[SecurityTarget]:
    ref = _sole_ref(store.ws.artifacts, TARGETS_KIND)
    if ref is None:
        return []
    try:
        payload = json.loads(store.get_text(ref))
    except json.JSONDecodeError as e:
        raise ValueError(f"公告目标产物不是合法 JSON：{ref}: {e}") from e
    if not isinstance(payload, list):
        raise ValueError(f"公告目标产物 {ref} 的顶层不是数组，形状不对")
    return [SecurityTarget.model_validate(item) for item in payload]


def _sole_ref(artifacts_dir: Path, kind: str) -> str | None:
    """按 kind 找到那一份产物的 ref。

    内容寻址的名字是哈希，猜不出来，只能列目录。同 kind 出现多份时<b>抛错
    而不是挑一份</b>：那意味着上一轮自己写重了，"用哪一份"没有任何依据，
    静默挑一份等于随机选输入。

    ``<kind>/latest.ref`` 是发布指针，不是本 kind 的产物：它必须排除在计数
    之外，否则"产物 + 指针"会被数成两份，把一条本来正常的回边读成一个错误。
    """
    folder = artifacts_dir / kind
    if not folder.is_dir():
        return None
    hits = sorted(
        p for p in folder.iterdir() if p.is_file() and p.suffix != ".ref"
    )
    if not hits:
        return None
    if len(hits) > 1:
        names = ", ".join(p.name for p in hits)
        raise ValueError(
            f"上一轮运行里有 {len(hits)} 份 {kind} 产物（{names}），"
            f"无法确定该用哪一份作为本轮输入"
        )
    return f"{kind}/{hits[0].name}"
