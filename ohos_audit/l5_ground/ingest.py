"""独立的公告导入步骤；不宣称已完成 finding 接地或快照构建。"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from ohos_audit.core import StepContext, StepMetrics, StepResult, make_result

from . import nvd
from .advisory import parse_advisories
from .main import FALLBACK_NVD_ABSENT, FALLBACK_NVD_UNAVAILABLE

#: 缺 NVD 时这一列的现实后果。公告侧贡献恒为零，所以没有 NVD 就等于没有 CWE。
IMPACT_TARGETS_WITHOUT_NVD = (
    "目标清单没有 CWE 标签（官方公告实测 225 条里 0 条含 CWE），"
    "L7 基准集会把这些目标判为标签不完整而全部拒收"
)


def _nvd_connection(ctx: StepContext) -> sqlite3.Connection | None:
    """按 ``l5.nvd_db`` 开一个只读连接。**打不开与没启用要分开报**。

    两种都不能让本步失败：公告解析本身不依赖 NVD，缺它只是 CWE 标签的
    覆盖率下降，而公告里的 CVE/仓库/版本/修复链接一个都不会少。
    """
    path = (ctx.cfg.l5.nvd_db or "").strip()
    if not path:
        ctx.degradations.record(
            error="未配置 NVD 数据库（l5.nvd_db）",
            fallback=FALLBACK_NVD_ABSENT,
            impact=IMPACT_TARGETS_WITHOUT_NVD,
        )
        return None
    try:
        return nvd.open_db(path)
    except nvd.NvdUnavailable as e:
        ctx.degradations.record(
            error=str(e),
            fallback=FALLBACK_NVD_UNAVAILABLE,
            impact="NVD 库已配置但打不开，本次目标清单没有 CWE 标签；"
            "报告不得据本次结果判断 CWE 分类能力的上限",
        )
        return None


def ingest(ctx: StepContext, root: Path) -> StepResult:
    """将稳定的公告内容和诊断信息落盘，返回可交给下游的 artifact 引用。"""
    with ctx.step_scope("L5", "ingest_advisories"):
        conn = _nvd_connection(ctx)
        try:
            corpus = parse_advisories(ctx, root, nvd_conn=conn)
        finally:
            if conn is not None:
                conn.close()
        corpus_ref = ctx.store.put_json(corpus, "advisory_corpus")
        targets_ref = ctx.store.put_bytes(
            json.dumps(
                [t.model_dump(mode="json") for t in corpus.targets],
                ensure_ascii=False,
                sort_keys=True,
                indent=2,
            ).encode("utf-8"),
            "security_targets",
            suffix=".json",
        )
        return make_result(
            ctx,
            layer="L5",
            stage="ingest_advisories",
            artifacts={"advisory_corpus": corpus_ref, "security_targets": targets_ref},
            metrics=StepMetrics(
                wall_time_s=0.0,
                peak_rss_mb=0.0,
                extra={
                    "targets": len(corpus.targets),
                    "files": corpus.files_scanned,
                    "warnings": len(corpus.parse_warnings),
                    "skipped_third_party_rows": corpus.skipped_third_party_rows,
                    "skipped_without_cve": corpus.skipped_without_cve,
                    "targets_with_commit": sum(
                        t.fix_commit is not None for t in corpus.targets
                    ),
                    #: 接入 NVD 之前这一项恒为 0，是 L7 基准集被判"样本不足"的
                    #: 第一道闸。数出来才能看出接线到底生没生效。
                    "targets_with_cwe": sum(t.cwe is not None for t in corpus.targets),
                    "targets_with_nvd_cwe": sum(
                        t.cwe_source == "nvd" for t in corpus.targets
                    ),
                },
            ),
        )
