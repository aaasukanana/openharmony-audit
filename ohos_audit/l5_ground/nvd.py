"""NVD 结构化数据源的只读访问。

## 为什么需要它

官方公告语料**一个字都不含 CWE**：实测 225 条 CVE 里，描述文本中字面写出
CWE 编号的是 0 条。而"CWE 分类准确性"是独立评分项——从公告侧拿到的覆盖率是零。

NVD 对每个 CVE 都有**结构化的 CWE 字段**。它是权威数据、可离线缓存、
同一份 feed 可复现。用它填这个空白，比"让模型从中文公告描述里猜"可靠得多：
模型的输出无法自证，而 NVD 的每一行都能追回上游那份 feed 的 sha256。

库由 ``tools/build_nvd_db.py`` 生成，表结构见那个脚本。

## 三条纪律

**① 只读。** 用 ``mode=ro`` 开库。分析过程绝不写外部数据源——
一个只跑的流水线不该有把上游数据改坏的路径。

**② 打不开就说打不开，不静默当"没有"。** 库没配、文件不在、不是合法的库，
都要能区分出来。这个项目最警惕的失败是"零命中"与"没查"长得一样——
在 CWE 这件事上，"NVD 里没有这条 CVE" 与 "我们根本没打开库" 是完全不同的
两件事，前者可以照常按未知处理，后者必须进降级。

**③ 占位符不是 CWE。** NVD 对"没有信息"和"其他"会给 ``NVD-CWE-noinfo`` /
``NVD-CWE-Other``。它们**不是**分类结果，必须与"查到但没有 CWE"一样处理，
绝不能当成一个 CWE 值传下去。
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from pathlib import Path

#: NVD 的占位值前缀。形如 ``NVD-CWE-noinfo``、``NVD-CWE-Other``。
_PLACEHOLDER_PREFIX = "NVD-"


@dataclass(frozen=True)
class NvdProvenance:
    """这份库对应的上游数据是哪一份。拿到库的人据此判断它可不可信。"""

    source: str = ""
    feed_file: str = ""
    feed_sha256: str = ""
    feed_timestamp: str = ""
    cve_count: str = ""

    @property
    def pinned(self) -> bool:
        """有没有摘要可核验。没有摘要的库只能算"某个版本"，不能算可复现。"""
        return len(self.feed_sha256) == 64


@dataclass(frozen=True)
class NvdWeakness:
    """NVD 对一条 CVE 给出的弱点信息。"""

    #: 规范化去重后的 CWE（只含 ``CWE-<数字>``）。空 = NVD 没给有效分类。
    cwe_ids: tuple[str, ...] = ()
    #: 这条 CVE 在 NVD 里有没有记录。与"没有 CWE"是两件事。
    known_cve: bool = False
    #: NVD 给的占位值（``NVD-CWE-noinfo`` 这类）。留痕用，**不是**分类结果。
    placeholders: tuple[str, ...] = ()

    @property
    def ambiguous(self) -> bool:
        """NVD 自己给了多个不同的 CWE —— 连权威来源都不唯一，不该拿来定分。"""
        return len(self.cwe_ids) > 1


class NvdUnavailable(RuntimeError):
    """库打不开或不合法。调用方应转成降级，而不是当成"没有数据"。"""


def open_db(path: str | Path) -> sqlite3.Connection:
    """以只读方式打开 NVD 库。打不开就抛 ``NvdUnavailable``。

    只读是硬约束：分析过程绝不写外部数据源。``mode=ro`` 下即使代码里有
    写操作也会立刻失败，而不是悄悄改了库。
    """
    target = Path(path).expanduser()
    if not target.is_file():
        raise NvdUnavailable(f"NVD 库不存在：{target}")
    try:
        conn = sqlite3.connect(f"file:{target}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        # 触碰一下真实表：文件存在但不是本工具建的库时，
        # 直到第一次查询才报错，那时代码已经跑在"以为有数据"的分支上了。
        conn.execute("SELECT 1 FROM meta LIMIT 1")
    except sqlite3.Error as e:
        raise NvdUnavailable(f"NVD 库不可用（{target}）：{e}") from e
    return conn


def provenance(conn: sqlite3.Connection) -> NvdProvenance:
    """读出库自带的来源信息。"""
    try:
        meta = {row["key"]: row["value"] for row in conn.execute("SELECT key,value FROM meta")}
    except sqlite3.Error:
        return NvdProvenance()
    return NvdProvenance(
        source=meta.get("source", ""),
        feed_file=meta.get("feed_file", ""),
        feed_sha256=meta.get("feed_sha256", ""),
        feed_timestamp=meta.get("feed_timestamp", ""),
        cve_count=meta.get("cve_count", ""),
    )


def lookup_weakness(conn: sqlite3.Connection, cve_id: str) -> NvdWeakness:
    """查一条 CVE 的弱点信息。查不到返回"库里没有这条"，不抛。

    ## 为什么先看 ``type='Primary'``

    实测 OpenHarmony 那 225 条里有 32 条在 NVD 上"有多个 CWE"，乍看是来源打架。
    逐条打开原始行才看清：它们绝大部分长这样——

        source=nvd@nist.gov        type=Primary    cwe=CWE-287
        source=scy@openharmony.io  type=Secondary  cwe=CWE-305

    ``Primary`` / ``Secondary`` 是 **NVD 自己写的字段**，不是我们的判断。
    读它 ≠ 在两个平等候选之间挑一个：一个说"我分析出来的"，一个说"提交方给的"。

    而且这两条往往不是矛盾而是粗细不同——``CWE-305``（靠主弱点绕过认证）
    是 ``CWE-287``（认证不当）的子类。把它们当成分歧直接丢弃，等于
    因为"一个更具体"而两个都不要。

    即便如此仍有一道闸：**Primary 里若也不止一个不同的 CWE，照样判歧义**
    （实测确实有这样的：同一 CVE 两条 Primary 分别是 CWE-125 与 CWE-787）。
    那时候就没有"NVD 说以哪个为准"可读了，只能退回未知。
    """
    if not cve_id:
        return NvdWeakness()

    known = conn.execute(
        "SELECT 1 FROM cves WHERE cve_id = ? LIMIT 1", (cve_id,)
    ).fetchone() is not None

    primary: list[str] = []
    secondary: list[str] = []
    placeholders: list[str] = []
    for row in conn.execute(
        "SELECT cwe_id, type FROM weaknesses WHERE cve_id = ?", (cve_id,)
    ):
        raw = (row["cwe_id"] or "").strip()
        if not raw:
            continue
        if raw.upper().startswith(_PLACEHOLDER_PREFIX):
            placeholders.append(raw)
            continue
        if not _is_cwe(raw):
            continue
        bucket = primary if (row["type"] or "").strip().lower() == "primary" else secondary
        if raw.upper() not in bucket:
            bucket.append(raw.upper())

    # Primary 唯一可用就用它；否则退回"所有有效值"再判一次唯一性——
    # 没有任何 Primary 标注的条目（实测存在）不该因此变成未知。
    chosen = primary if len(primary) == 1 else (primary or secondary)

    return NvdWeakness(
        cwe_ids=tuple(sorted(chosen)),
        known_cve=known,
        placeholders=tuple(sorted(set(placeholders))),
    )


def _is_cwe(value: str) -> bool:
    from .cwe_arbiter import _normalize_cwe  # 本地导入：避免模块级循环依赖

    return bool(_normalize_cwe(value))
