#!/usr/bin/env python3
"""
Import all CVE JSON files from the fkie-cad/nvd-json-data-feeds repository into SQLite.

Usage:
    1. Clone the repo:  git clone https://github.com/fkie-cad/nvd-json-data-feeds.git
    2. Run:  python3 nvd_to_sqlite.py nvd-json-data-feeds cve.db

The script walks the repo directory, parses every CVE-*.json file, and inserts
the data into a normalized SQLite database.
"""

import glob
import json
import os
import sqlite3
import sys
import time

# ── Schema ──────────────────────────────────────────────────────────────────

SCHEMA = """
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
    value   TEXT,
    FOREIGN KEY (cve_id) REFERENCES cves(cve_id)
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
    cvss_data            TEXT,
    FOREIGN KEY (cve_id) REFERENCES cves(cve_id)
);

CREATE TABLE IF NOT EXISTS weaknesses (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    cve_id  TEXT NOT NULL,
    source  TEXT,
    type    TEXT,
    cwe_id  TEXT,
    FOREIGN KEY (cve_id) REFERENCES cves(cve_id)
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
    match_criteria_id       TEXT,
    FOREIGN KEY (cve_id) REFERENCES cves(cve_id)
);

CREATE TABLE IF NOT EXISTS references_ (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    cve_id  TEXT NOT NULL,
    url     TEXT,
    source  TEXT,
    tags    TEXT,
    FOREIGN KEY (cve_id) REFERENCES cves(cve_id)
);

CREATE INDEX IF NOT EXISTS idx_desc_cve        ON descriptions(cve_id);
CREATE INDEX IF NOT EXISTS idx_cvss_cve        ON cvss_metrics(cve_id);
CREATE INDEX IF NOT EXISTS idx_weak_cve        ON weaknesses(cve_id);
CREATE INDEX IF NOT EXISTS idx_cpe_cve         ON cpe_matches(cve_id);
CREATE INDEX IF NOT EXISTS idx_ref_cve         ON references_(cve_id);
CREATE INDEX IF NOT EXISTS idx_cves_published  ON cves(published);
CREATE INDEX IF NOT EXISTS idx_cvss_score      ON cvss_metrics(base_score);
"""


# ── Parsing helpers ─────────────────────────────────────────────────────────

def parse_cve(data):
    """Parse a single CVE JSON dict and return tuples for each table."""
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
        (cve_id, d.get("lang"), d.get("value"))
        for d in data.get("descriptions", [])
    ]

    cvss_rows = []
    metrics = data.get("metrics", {})
    # 只取值不取键：metric_key（cvssMetricV31 / V30 / V2 …）在 entry 里有等价字段
    for entries in metrics.values():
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

    weak_rows = []
    for w in data.get("weaknesses", []):
        for desc in w.get("description", []):
            weak_rows.append((
                cve_id, w.get("source"), w.get("type"), desc.get("value")
            ))

    cpe_rows = []
    for ci, cfg in enumerate(data.get("configurations", [])):
        for node in cfg.get("nodes", []):
            op = node.get("operator")
            neg = int(node.get("negate", False))
            for m in node.get("cpeMatch", []):
                cpe_rows.append((
                    cve_id, ci, op, neg,
                    int(m.get("vulnerable", False)),
                    m.get("criteria"),
                    m.get("versionStartIncluding"),
                    m.get("versionStartExcluding"),
                    m.get("versionEndIncluding"),
                    m.get("versionEndExcluding"),
                    m.get("matchCriteriaId"),
                ))

    ref_rows = [
        (cve_id, r.get("url"), r.get("source"),
         json.dumps(r.get("tags", []), ensure_ascii=False))
        for r in data.get("references", [])
    ]

    return cve_row, desc_rows, cvss_rows, weak_rows, cpe_rows, ref_rows


# ── Main ────────────────────────────────────────────────────────────────────

def build_database(repo_dir, db_path):
    json_files = sorted(glob.glob(os.path.join(repo_dir, "CVE-*", "CVE-*", "CVE-*.json")))
    if not json_files:
        print(f"No CVE JSON files found under {repo_dir}")
        sys.exit(1)

    print(f"Found {len(json_files)} JSON files")

    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.executescript(SCHEMA)

    batch_size = 5000
    total = len(json_files)
    t0 = time.time()
    errors = 0

    for i in range(0, total, batch_size):
        batch = json_files[i : i + batch_size]
        cve_rows, desc_rows, cvss_rows = [], [], []
        weak_rows, cpe_rows, ref_rows = [], [], []

        for fpath in batch:
            try:
                with open(fpath, "r", encoding="utf-8") as f:
                    data = json.load(f)
                cve, descs, cvsses, weaks, cpes, refs = parse_cve(data)
                cve_rows.append(cve)
                desc_rows.extend(descs)
                cvss_rows.extend(cvsses)
                weak_rows.extend(weaks)
                cpe_rows.extend(cpes)
                ref_rows.extend(refs)
            except Exception as e:  # noqa: BLE001 - 见下：单个坏文件不许打断全场导入
                # 捕宽是刻意的：这是一次十几万文件、以十分钟计的批量导入，
                # 任何一个 JSON 的形状异常都不该让整场跑作废。失败计数与
                # 文件名都打进日志，所以"漏了多少"是可见的，不静默。
                errors += 1
                print(f"  ERROR {fpath}: {e}")

        with conn:
            conn.executemany(
                "INSERT OR REPLACE INTO cves VALUES (?,?,?,?,?,?)", cve_rows
            )
            conn.executemany(
                "INSERT INTO descriptions (cve_id,lang,value) VALUES (?,?,?)",
                desc_rows,
            )
            conn.executemany(
                "INSERT INTO cvss_metrics "
                "(cve_id,source,type,cvss_version,vector_string,"
                "base_score,base_severity,exploitability_score,impact_score,cvss_data) "
                "VALUES (?,?,?,?,?,?,?,?,?,?)",
                cvss_rows,
            )
            conn.executemany(
                "INSERT INTO weaknesses (cve_id,source,type,cwe_id) VALUES (?,?,?,?)",
                weak_rows,
            )
            conn.executemany(
                "INSERT INTO cpe_matches "
                "(cve_id,config_index,node_operator,negate,vulnerable,criteria,"
                "version_start_including,version_start_excluding,"
                "version_end_including,version_end_excluding,match_criteria_id) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                cpe_rows,
            )
            conn.executemany(
                "INSERT INTO references_ (cve_id,url,source,tags) VALUES (?,?,?,?)",
                ref_rows,
            )

        done = min(i + batch_size, total)
        elapsed = time.time() - t0
        rate = done / elapsed if elapsed > 0 else 0
        print(f"  {done}/{total}  ({rate:.0f} files/s)")

    conn.close()
    elapsed = time.time() - t0
    print(f"\nDone. {total} files processed in {elapsed:.1f}s, {errors} errors.")
    print(f"Database: {os.path.abspath(db_path)}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <repo_dir> [output.db]")
        sys.exit(1)
    repo = sys.argv[1]
    db = sys.argv[2] if len(sys.argv) > 2 else "cve.db"
    build_database(repo, db)