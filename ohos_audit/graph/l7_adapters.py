"""L7 基准评测到 L2/L3 的编排适配器。

L7 只声明评测回调契约，不应反向 import L2/L3。本模块位于编排边界，
负责把历史快照变成一次性 CodeQL 分析，并把 LLM 的原始判断复用于整组阈值。
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from ohos_audit.core import (
    FALLBACK_CALIBRATION_NO_LLM,
    Config,
    Decision,
    DegradationLog,
    LLMClient,
    StepContext,
    Workspace,
)
from ohos_audit.l1_build.context import build_context
from ohos_audit.l2_dataflow import AnalysisInputs
from ohos_audit.l2_dataflow import main as l2
from ohos_audit.l2_dataflow.schema import QuerySpec
from ohos_audit.l3_triage import context as l3_context
from ohos_audit.l3_triage.main import semantics_for
from ohos_audit.l3_triage.schema import JudgeOutput
from ohos_audit.l3_triage.thresholds import apply_thresholds
from ohos_audit.l7_report.schema import BenchmarkSample, EvalReport
from ohos_audit.l7_report.scoring import compute_metrics


class L7BenchmarkAdapters:
    """一次 L7 运行内共享的 L2 扫描与 L3 判断缓存。"""

    def __init__(
        self,
        parent: StepContext,
        queries: list[Any],
        *,
        llm: LLMClient | None,
    ) -> None:
        self._parent = parent
        self._queries = [_query_spec(item) for item in queries]
        self._query_by_id = {item.query_id: item for item in self._queries}
        if len(self._query_by_id) != len(self._queries):
            raise ValueError("L7 评测 query_id 有重复")
        self._llm = llm
        self._ctx: StepContext | None = None
        self._findings: dict[tuple[str, str, str, str], list[Any]] = {}
        self._outputs: dict[str, JudgeOutput] = {}

    def __enter__(self) -> L7BenchmarkAdapters:
        # 基准库的工作区落在**持久缓存**，不是临时目录。
        #
        # 第一性：这些 CodeQL 库是**内容寻址、完全可复现**的 —— 键是
        # ``(repo, commit, language)``（``codeql_db_path``），而这批快照是
        # 不可变的历史检出。一次全量建库是**小时级**的（实测 84 个样本约 5 小时），
        # 把它放在 ``TemporaryDirectory`` 里意味着**进程一退就全部作废**：
        # 一次重跑要再花同样的时间，哪怕重跑的原因只是一个环境变量没设对。
        # 实测踩过：一次 5 小时的全量建库因为没配 LLM 凭据而在最后一步失败，
        # 库同时被清掉，重来一遍还是 5 小时。
        cache_root = Path(self._parent.cfg.paths.data_root).expanduser()
        workspace = Workspace.create(cache_root / "l7_benchmark_cache", run_id="benchmark")
        self._ctx = StepContext.create(self._parent.cfg, self._parent.run, workspace)
        # 开工前把"必然失败"的前提说清楚。阈值搜索需要可用的 LLM
        # （``evaluate_calibration`` 用它做 L3 判定），而基准评测**先**做一遍
        # 小时级的 CodeQL 建库才轮到它 —— "没有 LLM"却在第 1 秒就能判定。
        # 实测踩过：没配凭据时跑了 5 小时，最后一步才报 calibration_evaluation_failed。
        # 记一条零成本的降级，让这件事从第一秒起就可见（且与"试了但失败"分开）。
        if self._llm is None:
            self._parent.degradations.record(
                error="本次 L7 评测没有可用的 LLM 客户端",
                fallback=FALLBACK_CALIBRATION_NO_LLM,
                impact=(
                    "阈值搜索与实测抑制表都不会产出（L3 判定无法进行）；"
                    "本次的基准 CodeQL 建库只对覆盖率查询有用。"
                    "要重跑之前请先配好 LLM 凭据。"
                ),
                stage="benchmark_adapters",
            )
        return self

    def __exit__(self, *_exc: object) -> None:
        # **不清理**：见 ``__enter__``。库跨轮复用由 ``reuse_databases`` 打开。
        self._ctx = None

    def run_query(
        self, _ctx: StepContext, sample: BenchmarkSample, query_id: str
    ) -> bool:
        """返回指定规则是否在样本快照命中；同语言规则共享一次建库。"""
        query = self._query_by_id.get(query_id)
        if query is None:
            raise KeyError(f"L7 评测找不到 query：{query_id}")
        return any(
            finding.query_id == query_id
            for finding in self._scan(sample, query.language)
        )

    def evaluate_calibration(
        self, cfg: Config, samples: list[BenchmarkSample]
    ) -> EvalReport:
        """以 L3 KEEP 为阳性，计算一组阈值的混淆矩阵。"""
        if self._llm is None:
            raise RuntimeError("L3 校准需要可用的 LLM 客户端")

        tp = fp = fn = tn = 0
        for sample in samples:
            findings = []
            for language in sorted({query.language for query in self._queries}):
                findings.extend(self._scan(sample, language))
            predicted = any(
                self._decision(cfg, sample, finding) is Decision.KEEP
                for finding in findings
            )
            if sample.is_positive and predicted:
                tp += 1
            elif sample.is_positive:
                fn += 1
            elif predicted:
                fp += 1
            else:
                tn += 1
        return compute_metrics(tp, fp, fn, cfg, tn=tn)

    def _scan(self, sample: BenchmarkSample, language: str) -> list[Any]:
        if self._ctx is None:
            raise RuntimeError("L7BenchmarkAdapters 必须在上下文管理器内使用")
        snapshot = Path(sample.snapshot_path).resolve()
        if not snapshot.is_dir():
            raise FileNotFoundError(f"基准快照不存在：{snapshot}")
        key = (sample.repo.casefold(), sample.commit, str(snapshot), language)
        if key in self._findings:
            return self._findings[key]

        catalog = [query for query in self._queries if query.language == language]
        if not catalog:
            self._findings[key] = []
            return []
        inputs = AnalysisInputs(
            repos=[sample.repo],
            commits={sample.repo: sample.commit or "HEAD"},
            source_roots={sample.repo: str(snapshot)},
            language=language,
            # 复用持久缓存里的库：这批快照不可变、库内容寻址，
            # 重建一次是小时级的（见 ``__enter__``）。
            reuse_databases=True,
        )
        log = DegradationLog("L7", "benchmark_l2")
        findings, ok = l2.analyze_repo(self._ctx, sample.repo, inputs, catalog, log)
        if not ok:
            detail = "; ".join(item.error for item in log.items) or "未知错误"
            raise RuntimeError(
                f"基准快照 CodeQL 分析失败 {sample.repo}@{sample.commit}: {detail}"
            )
        # **成功也要并**：``analyze_repo`` 在一次成功的广度档扫描里同样会记
        # ``build_mode_none``（impact 原文：「该仓使用免构建提取，宏重度代码精度
        # 下降，可能漏报；其 finding 不具备 PoC 条件」）。此前这份 log 是局部变量，
        # 成功时随函数返回被回收 —— 于是 L7 的降级账本对「整个基准集都跑在免构
        # 建提取上」这件事**完全沉默**：报告里数得到 92 条 ``benchmark_snapshot_
        # unavailable``，却数不到同数量的 ``build_mode_none``。
        #
        # 按**快照**各记一条（不汇总成带计数的一条）：降级账本的读者要能按
        # ``repo`` 字段定位到具体是哪些仓跑在降级档上，一个带计数的汇总条目
        # 做不到这件事。缓存命中时提前返回、不重复合并，所以同一次扫描只并一次。
        self._parent.degradations.merge(log)
        self._findings[key] = findings
        return findings

    def _decision(self, cfg: Config, sample: BenchmarkSample, finding: Any) -> Decision:
        bundle = build_context(
            self._ctx or self._parent,
            finding,
            repo_root=sample.snapshot_path,
        )
        if not bundle.path_funcs:
            raise RuntimeError(
                f"{sample.cve_id}/{finding.finding_id} 无法提取完整函数上下文"
            )
        package = l3_context.build_prompt(
            finding, bundle, semantics_for(finding.query_id), cfg
        )
        cache_key = hashlib.sha256(
            (sample.commit + "\0" + package.system + "\0" + package.user).encode(
                "utf-8"
            )
        ).hexdigest()
        output = self._outputs.get(cache_key)
        if output is None:
            assert self._llm is not None
            output = self._llm.complete_structured(
                package.user,
                JudgeOutput,
                system=package.system,
                cache_system=cfg.llm.enable_prompt_cache,
            )
            self._outputs[cache_key] = output
        return apply_thresholds(
            finding.finding_id,
            output,
            cfg,
            truncated=package.truncated,
            judged=True,
        ).decision


def _query_spec(item: Any) -> QuerySpec:
    if isinstance(item, QuerySpec):
        return item
    if isinstance(item, dict):
        return QuerySpec.model_validate(item)
    raise TypeError(
        "标准 L7 适配器需要完整 QuerySpec（裸 query_id 无法确定语言和路径）"
    )
