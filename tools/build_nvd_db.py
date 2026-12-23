#!/usr/bin/env python3
"""把 NVD 数据源导入 SQLite —— L5 的外部权威来源之一。

## 为什么需要它

L5 的官方公告语料（``openharmony/security``）**一个字都不含 CWE**：实测
225 条 CVE 里，描述文本中字面写出 CWE 编号的是 **0 条**。于是"CWE 分类准确性"
这一项从公告侧拿到的覆盖率是零，而 CWE 只能从 L2 的 query tag 或 L3 的建议来。

NVD 对每个 CVE 都有**结构化的 CWE 字段**（``weaknesses.cwe_id``），还有版本区间
（``cpe_matches``）。它权威、可离线缓存、同一份 feed 可复现——比"让模型从
中文公告描述里猜"可靠得多。

## 数据来源与可复现性

来源：`fkie-cad/nvd-json-data-feeds` 的 release 资产 ``CVE-all.json.xz``。

    curl -L -o CVE-all.json.xz \\
      https://github.com/fkie-cad/nvd-json-data-feeds/releases/download/<tag>/CVE-all.json.xz

**把 feed 的 sha256 与 release tag 写进库里的 ``meta`` 表**：这样拿到库的人能
判断它对应哪一份上游数据，而不是只能信文件名。这是本项目对"可核验来源"的一贯要求
（对照 ``l5_ground/acceptance.py`` 对官方语料做的锁定）。

## 为什么不用 `json.load`

整份解压后 **2.9 GB**，``json.load`` 连同 Python 对象要放大到十几 GB——
而这类机器往往只有十几 GB 内存。所以逐个对象增量解析。

**仍然用标准库的 ``JSONDecoder.raw_decode``，不是手写分片器**：手写要在字符串
转义、嵌套深度、边界补齐上把每一件事都做对，而那正是最容易静默出错的地方——
一个漏掉的转义会把后面的对象切错，而结果只是"少了几条 CVE"，不报错。

## 与 `nvd_to_sqlite.py` 的关系

表结构与 ``parse_cve`` 的字段映射沿用上级目录那份 ``nvd_to_sqlite.py``
（它面向"每 CVE 一个文件"的 git 工作树布局）。本脚本面向 release 的单文件布局，
其余保持一致，并额外写了 ``meta`` 表。

用法：

    python3 tools/build_nvd_db.py CVE-all.json.xz cve.db
    python3 tools/build_nvd_db.py CVE-all.json.xz cve.db --limit 1000   # 冒烟
"""

from __future__ import annotations

import argparse
import hashlib
import json
import lzma
import re
import sqlite3
import sys
import time
from collections.abc import Iterator
from pathlib import Path

# ---------------------------------------------------------------- 表结构
#
# 沿用 nvd_to_sqlite.py 的模式；末尾追加一张 meta。

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT
);

CREATE TABLE IF NOT EXISTS cves (
    cve_id            TEXT PRIMARY KEY,
    source_identifier TEXT,
    published         TEXT,
    last_modified     TEXT,
    vuln_status       TEXT,
    cve_tags          TEXT
);

CREATE TABLE IF NOT EXISTS descriptions (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    cve_id  TEXT NOT NULL,
    lang    TEXT,
    value   TEXT
);

CREATE TABLE IF NOT EXISTS cvss_metrics (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    cve_id               TEXT NOT NULL,
    source               TEXT,
    type                 TEXT,
    cvss_version         TEXT,
    vector_string        TEXT,
    base_score           REAL,
    base_severity        TEXT,
    exploitability_score REAL,
    impact_score         REAL,
    cvss_data            TEXT
);

CREATE TABLE IF NOT EXISTS weaknesses (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    cve_id  TEXT NOT NULL,
    source  TEXT,
    type    TEXT,
    cwe_id  TEXT
);

CREATE TABLE IF NOT EXISTS cpe_matches (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    cve_id                  TEXT NOT NULL,
    config_index            INTEGER,
    node_operator           TEXT,
    negate                  INTEGER,
    vulnerable              INTEGER,
    criteria                TEXT,
    version_start_including TEXT,
    version_start_excluding TEXT,
    version_end_including   TEXT,
    version_end_excluding   TEXT,
    match_criteria_id       TEXT
);

CREATE TABLE IF NOT EXISTS references_ (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    cve_id  TEXT NOT NULL,
    url     TEXT,
    source  TEXT,
    tags    TEXT
);

CREATE INDEX IF NOT EXISTS idx_desc_cve ON descriptions(cve_id);
CREATE INDEX IF NOT EXISTS idx_cvss_cve ON cvss_metrics(cve_id);
CREATE INDEX IF NOT EXISTS idx_weak_cve ON weaknesses(cve_id);
CREATE INDEX IF NOT EXISTS idx_weak_cwe ON weaknesses(cwe_id);
CREATE INDEX IF NOT EXISTS idx_cpe_cve  ON cpe_matches(cve_id);
CREATE INDEX IF NOT EXISTS idx_ref_cve  ON references_(cve_id);
"""

#: 批量提交条数。太大会让单次 executemany 的内存尖峰变成瓶颈，
#: 太小则事务开销吃掉全部时间。
BATCH = 2000

_READ_CHUNK = 1 << 22  # 4 MiB


def iter_cve_items(path: Path, *, limit: int | None = None) -> Iterator[dict]:
    """流式产出 feed 里的每个 CVE 对象。

    结构是 ``{"timestamp":…, "cve_items":[ {…}, {…} ]}``。先用 ``raw_decode``
    跳过外层对象的前几个字段，再对数组逐个 ``raw_decode``。
    """
    decoder = json.JSONDecoder()
    with lzma.open(path, "rt", encoding="utf-8") as handle:
        buf = handle.read(_READ_CHUNK)
        idx = _seek_array(buf, handle)
        if idx is None:
            raise ValueError(f"{path} 里找不到 cve_items 数组")

        produced = 0
        while True:
            idx = _skip_separators(buf, idx)
            if idx >= len(buf) or buf[idx] == "]":
                return
            try:
                item, idx = decoder.raw_decode(buf, idx)
            except json.JSONDecodeError:
                # 缓冲不够。补数据再试；已经在文件尾还解不出来，说明数据坏了——
                # 这里必须报错而不是安静收工：少几条 CVE 是查不出来的。
                more = handle.read(_READ_CHUNK)
                if not more:
                    raise ValueError(
                        f"解析到第 {produced + 1} 个 CVE 时数据不完整（偏移 {idx}）"
                    ) from None
                buf = buf[idx:] + more
                idx = 0
                continue
            yield item
            produced += 1
            if limit is not None and produced >= limit:
                return
            # 已解析的部分可以丢掉，缓冲要保持在可控大小
            buf = buf[idx:]
            idx = 0
            if len(buf) < _READ_CHUNK // 2:
                buf += handle.read(_READ_CHUNK)


def _seek_array(buf: str, handle) -> int | None:
    """把读指针送到 ``"cve_items"`` 之后那个 ``[`` 的下一位。"""
    marker = '"cve_items"'
    while True:
        pos = buf.find(marker)
        if pos >= 0:
            bracket = buf.find("[", pos + len(marker))
            if bracket >= 0:
                return bracket + 1
        more = handle.read(_READ_CHUNK)
        if not more:
            return None
        buf += more


def _skip_separators(buf: str, idx: int) -> int:
    while idx < len(buf) and buf[idx] in " \t\r\n,":
        idx += 1
    return idx


def read_feed_meta(path: Path) -> dict[str, str]:
    """读出外层包装上的几个元字段（``timestamp`` / ``source`` 等）。

    只解析开头一小段：这些字段排在 ``cve_items`` 前面。**不解析整份**——
    为了知道这份 feed 是哪天的而把 2.9 GB 读一遍，代价与收益不成比例。
    """
    with lzma.open(path, "rt", encoding="utf-8") as handle:
        head = handle.read(4096)
    out: dict[str, str] = {}
    for key in ("timestamp", "feed_name", "source", "cve_count"):
        match = re.search(rf'"{key}"\s*:\s*("([^"]*)"|\d+)', head)
        if match:
            out[key] = match.group(2) if match.group(2) is not None else match.group(1)
    return out


# ---------------------------------------------------------------- 行映射
#
# 与 nvd_to_sqlite.py 的 parse_cve 一致：那个脚本面向逐 CVE 的目录布局，
# 这里面向 release 的单文件布局，但每个 CVE 对象的字段名完全相同。


def parse_cve(data: dict) -> tuple[list, list, list, list, list, list]:
    """把一条 CVE 展开成六张表的行。

    **每一项都是"行列表"**，即使 cves 表永远只有一行——统一形状是为了让
    调用方可以无脑 ``for slot, rows in zip(buckets, parse_cve(...))``。
    让第一项是裸元组、其余是列表，正是"六张表长得不一样"的开端，
    而这类不一致的表现是"插进去的行数不对"，不报错。
    """
    cve_id = data["id"]

    cve_row = (
        cve_id,
        data.get("sourceIdentifier"),
        data.get("published"),
        data.get("lastModified"),
        data.get("vulnStatus"),
        json.dumps(data.get("cveTags", []), ensure_ascii=False),
    )

    desc_rows = [
        (cve_id, d.get("lang"), d.get("value")) for d in data.get("descriptions", [])
    ]

    cvss_rows = []
    for entries in data.get("metrics", {}).values():
        for entry in entries:
            cd = entry.get("cvssData", {})
            cvss_rows.append((
                cve_id,
                entry.get("source"),
                entry.get("type"),
                cd.get("version"),
                cd.get("vectorString"),
                cd.get("baseScore"),
                cd.get("baseSeverity") or entry.get("baseSeverity"),
                entry.get("exploitabilityScore"),
                entry.get("impactScore"),
                json.dumps(cd, ensure_ascii=False),
            ))

    weak_rows = [
        (cve_id, w.get("source"), w.get("type"), desc.get("value"))
        for w in data.get("weaknesses", [])
        for desc in w.get("description", [])
    ]

    cpe_rows = [
        (
            cve_id, ci, node.get("operator"), int(node.get("negate", False)),
            int(m.get("vulnerable", False)), m.get("criteria"),
            m.get("versionStartIncluding"), m.get("versionStartExcluding"),
            m.get("versionEndIncluding"), m.get("versionEndExcluding"),
            m.get("matchCriteriaId"),
        )
        for ci, cfg in enumerate(data.get("configurations", []))
        for node in cfg.get("nodes", [])
        for m in node.get("cpeMatch", [])
    ]

    ref_rows = [
        (cve_id, r.get("url"), r.get("source"),
         json.dumps(r.get("tags", []), ensure_ascii=False))
        for r in data.get("references", [])
    ]

    return [cve_row], desc_rows, cvss_rows, weak_rows, cpe_rows, ref_rows


_INSERTS = (
    "INSERT OR REPLACE INTO cves VALUES (?,?,?,?,?,?)",
    "INSERT INTO descriptions (cve_id,lang,value) VALUES (?,?,?)",
    "INSERT INTO cvss_metrics (cve_id,source,type,cvss_version,vector_string,"
    "base_score,base_severity,exploitability_score,impact_score,cvss_data) "
    "VALUES (?,?,?,?,?,?,?,?,?,?)",
    "INSERT INTO weaknesses (cve_id,source,type,cwe_id) VALUES (?,?,?,?)",
    "INSERT INTO cpe_matches (cve_id,config_index,node_operator,negate,vulnerable,"
    "criteria,version_start_including,version_start_excluding,version_end_including,"
    "version_end_excluding,match_criteria_id) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
    "INSERT INTO references_ (cve_id,url,source,tags) VALUES (?,?,?,?)",
)


def sha256_of(path: Path, *, chunk: int = 1 << 20) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(chunk), b""):
            digest.update(block)
    return digest.hexdigest()


def build(feed: Path, db: Path, *, limit: int | None = None, feed_sha: str = "") -> dict:
    """建库。返回写进 meta 的元信息。"""
    if db.exists():
        db.unlink()  # 重建而不是追加：混进两份 feed 的行会让"可复现"失去意义

    conn = sqlite3.connect(db)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.executescript(SCHEMA)

    buffered = [[] for _ in _INSERTS]
    total = 0
    errors = 0
    feed_meta = read_feed_meta(feed)
    started = time.time()

    def flush() -> None:
        with conn:
            for sql, rows in zip(_INSERTS, buffered, strict=True):
                if rows:
                    conn.executemany(sql, rows)
                    rows.clear()

    for item in iter_cve_items(feed, limit=limit):
        try:
            rows = parse_cve(item)
        except Exception as e:  # noqa: BLE001 - 单条坏数据不该中断整批
            errors += 1
            print(f"  跳过一条（{e}）", file=sys.stderr)
            continue
        for slot, row in zip(buffered, rows, strict=True):
            slot.extend(row)
        total += 1
        if total % BATCH == 0:
            flush()
            rate = total / max(time.time() - started, 1e-6)
            print(f"  {total} 条  ({rate:.0f} 条/秒)")
    flush()

    meta = {
        "source": "fkie-cad/nvd-json-data-feeds",
        "feed_file": feed.name,
        "feed_sha256": feed_sha or sha256_of(feed),
        "feed_timestamp": feed_meta.get("timestamp", ""),
        "cve_count": str(total),
        "parse_errors": str(errors),
    }
    with conn:
        conn.executemany("INSERT OR REPLACE INTO meta VALUES (?,?)", meta.items())
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    conn.close()
    return meta


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="把 NVD feed 导入 SQLite")
    parser.add_argument("feed", type=Path, help="CVE-all.json.xz")
    parser.add_argument("db", type=Path, help="输出的 .db")
    parser.add_argument("--limit", type=int, help="只导前 N 条（冒烟用）")
    parser.add_argument("--feed-sha256", default="", help="已知的 feed 摘要，省一次全文件哈希")
    args = parser.parse_args(argv)

    if not args.feed.is_file():
        print(f"feed 不存在：{args.feed}", file=sys.stderr)
        return 1

    meta = build(args.feed, args.db, limit=args.limit, feed_sha=args.feed_sha256)
    print(f"\n完成：{meta['cve_count']} 条 CVE，{meta['parse_errors']} 条解析失败")
    print(f"库：{args.db.resolve()}")
    print(f"feed sha256：{meta['feed_sha256']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
