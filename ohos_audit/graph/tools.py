"""类型化工具层 —— LLM 与"真实世界动作"之间唯一的一道门。

第一性：模型不该自己拼 shell 命令，也不该拿到任意文件系统访问。
它只能调用这里登记的动作，每个动作的入参都由 pydantic 模型<b>显式约束</b>。
于是"模型说了什么"与"系统真的做了什么"之间有一张可审计的清单。

三条设计约束（都有测试盯着）：

1. **执行入口只有两个**：``run_in_sandbox`` 与 ``run_fuzzer``。
   其余工具要么是纯计算，要么把活交给已注入的服务对象。
   ``TOOL_SPECS`` 里 ``executes=True`` 的条目数必须恰好是 2。
2. **本模块自己不出进程**：不出现 ``subprocess`` / ``os.system`` /
   ``shell=True`` / ``eval``。动作一律委托给 ``l4_poc`` 的执行接缝
   （``Executor`` 协议），测试可注入假实现。
3. **确定性节点不经工具层**：编排节点直调层函数。工具层是给
   "模型自己决定下一步"用的，不是给流水线用的——把它接进流水线
   等于让报告内容依赖模型的措辞。

langchain 只在本模块惰性 import。不装 ``[llm]`` 时 ``build_functions``
照常可用（节点与测试直调），只有真正要绑定给模型时才需要它。
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Literal

from ohos_audit.core import (
    Base,
    BuildRequest,
    BuildService,
    DifferentialResult,
    Instrument,
    LLMError,
    Signature,
    StepContext,
)
from ohos_audit.core.source import read_lines
from ohos_audit.l2_dataflow import querypack
from ohos_audit.l2_dataflow import runner as l2_runner
from ohos_audit.l2_dataflow.schema import QuerySpec
from ohos_audit.l4_poc import sandbox
from ohos_audit.l4_poc.channel_a import fuzz, harness
from ohos_audit.l4_poc.channel_a import signature as sig
from ohos_audit.l4_poc.channel_b import differential, variants
from ohos_audit.l5_ground import commit_match

#: 工具回给模型的文本上限。超了显式标注截断，不静默截。
MAX_TEXT_CHARS = 4000
#: ``get_source_context`` 单次可读的最大行数 —— 防止模型用一次调用
#: 把整个文件塞进上下文（那是"读文件"变成"转录文件"）。
MAX_SOURCE_LINES = 500
#: ``git_log_search`` 返回的候选上限。
MAX_COMMIT_CANDIDATES = 50


# ============================================================ 入参模型


class _Args(Base):
    """工具入参基类。继承 ``Base`` 即得 ``extra="forbid"``：

    模型多传一个字段就报错，好过系统静默忽略它——
    后者看起来像"参数没生效"，实则是"参数从来不存在"。
    """


class BuildCompdbArgs(_Args):
    repo: str
    commit: str = "HEAD"


class BuildServiceArgs(_Args):
    repo: str
    commit: str = "HEAD"


class RunCodeqlQueryArgs(_Args):
    db_path: str
    repo: str
    query_ids: list[str] | None = None
    tier: Literal["precision", "breadth"] = "precision"
    language: Literal["cpp", "javascript"] = "cpp"


class RunInSandboxArgs(_Args):
    image: str
    binary: str
    args: list[str] = []
    timeout_s: int | None = None
    writable: bool = False


class RunFuzzerArgs(_Args):
    harness_dir: str
    engine: str = "libfuzzer"
    max_time_s: int | None = None
    corpus_dir: str | None = None
    binary: str = ""
    image: str = ""


class CompilePocArgs(_Args):
    source: str
    out_dir: str
    name: str
    sanitizers: list[str] = ["fuzzer", "address"]
    include_dirs: list[str] = []
    defines: dict[str, str] | None = None


class CompareSignatureArgs(_Args):
    stderr: str
    func: str
    line: int | None = None
    cwe: str | None = None
    error_type: str | None = None
    line_tolerance: int = 5


class BuildVariantsArgs(_Args):
    repo: str
    commit_vuln: str
    commit_fixed: str
    sink_func: str = ""
    sink_file: str = ""
    sink_line: int = 0


class DifferentialCheckArgs(_Args):
    repo: str
    commit_vuln: str
    commit_fixed: str
    sink_func: str = ""
    sink_file: str = ""
    sink_line: int = 0
    args: list[str] = []


class GitLogSearchArgs(_Args):
    repo: str
    feature: str
    file: str | None = None
    limit: int = MAX_COMMIT_CANDIDATES


class GetSourceContextArgs(_Args):
    repo: str
    file: str
    start: int
    end: int


# ============================================================ 服务注入


@dataclass
class ToolServices:
    """工具层的外部依赖，全部由编排层注入。

    与 ``l4_poc.Services`` 同一套注入思路：层/工具不自己构造重对象，
    于是"没有容器、没有模型、没有真实仓库"的环境里也能把工具跑起来，
    并且测试能精确控制每个动作看到的世界。
    """

    build: BuildService | None = None
    executor: sandbox.Executor | None = None
    #: 仓库名 → 本机检出路径。**同时是路径白名单**：
    #: 不在这里的 repo 一律拒绝，模型无法凭空指到仓库外的目录。
    repo_roots: dict[str, str] = field(default_factory=dict)
    target: str = "arm64"
    image: str = ""

    def root_of(self, repo: str) -> Path | None:
        raw = self.repo_roots.get(repo)
        if not raw:
            return None
        return Path(raw).resolve()


# ============================================================ 结果助手


def _ok(**kwargs: Any) -> dict[str, Any]:
    return {"ok": True, **kwargs}


def _err(message: str) -> dict[str, Any]:
    return {"ok": False, "error": message}


def _fail(message: str, **kwargs: Any) -> dict[str, Any]:
    """动作没做成，但仍有值得带回来的产物（编译错误原文之类）。"""
    return {"ok": False, "error": message, **kwargs}


def _dump(model: Any) -> Any:
    return model.model_dump(mode="json") if hasattr(model, "model_dump") else model


def _clip(text: str, limit: int = MAX_TEXT_CHARS) -> str:
    """截断并**显式标注**。静默截断会让模型以为它看到了全文。"""
    if len(text) <= limit:
        return text
    return f"{text[:limit]}\n…[已截断 {len(text) - limit} 字符]"


# ============================================================ 路径安全


def _reject_file_arg(file: str) -> str | None:
    """拒绝一切越界写法，返回拒绝理由；合法则返回 None。

    为什么逐个判而不是只靠 ``resolve()``：``resolve()`` 在文件不存在时
    也能"正常"返回一个路径，靠它兜底会把"越界"与"文件没找到"混成一条
    错误信息，而前者是攻击面、后者是环境问题，报告里必须分得开。
    """
    if "\x00" in file:
        return "file 含 NUL 字节"
    if file.startswith(("/", "\\")):
        return f"拒绝绝对路径：{file!r}"
    if PureWindowsPath(file).is_absolute() or re.match(r"^[A-Za-z]:", file):
        return f"拒绝带盘符的路径：{file!r}"
    if ".." in PurePosixPath(file.replace("\\", "/")).parts:
        return f"拒绝含 .. 段的路径：{file!r}"
    return None


def _safe_file(svc: ToolServices, repo: str, file: str) -> tuple[Path | None, dict | None]:
    root = svc.root_of(repo)
    if root is None:
        return None, _err(f"未知仓库 {repo!r}；已知：{sorted(svc.repo_roots)}")
    reason = _reject_file_arg(file)
    if reason is not None:
        return None, _err(reason)
    target = (root / PurePosixPath(file)).resolve()
    # ``is_relative_to`` 必须在 ``resolve()`` 之后：符号链接指到仓库外
    # 时，只有解析后的路径能看出来。
    if not target.is_relative_to(root):
        return None, _err(f"路径越出仓库根：{file!r}")
    if not target.is_file():
        return None, _err(f"不是文件或不存在：{file!r}")
    return target, None


# ============================================================ 各工具实现
#
# 签名统一为 ``(ctx, svc, args: <Model>) -> dict``。
# 返回值一律含 ``ok`` 布尔：模型据此判断动作成没成，
# 而不是从"结果看起来是空的"去猜。


def _do_build(_ctx: StepContext, svc: ToolServices, a: Any, tier: str) -> dict[str, Any]:
    if svc.build is None:
        return _err("未注入 BuildService；构建动作不可用（编排层负责注入）")
    res = svc.build.build(
        BuildRequest(repo=a.repo, commit=a.commit, target=svc.target, tier=tier)
    )
    return _ok(
        status=res.status,
        tier=tier,
        built_commit=res.built_commit,
        source_root=res.source_root,
        binary=res.binary,
        compdb=res.compdb,
        degraded_to=res.degraded_to,
    )


def _build_compdb(_ctx: StepContext, svc: ToolServices, a: BuildCompdbArgs) -> dict[str, Any]:
    # 广度档：免构建提取，先拿到 compdb 让 CodeQL 能跑起来。
    return _do_build(_ctx, svc, a, "breadth")


def _build_precise(_ctx: StepContext, svc: ToolServices, a: BuildServiceArgs) -> dict[str, Any]:
    # 精度档：真构建，带编译命令。L2 的跨过程数据流依赖它。
    return _do_build(_ctx, svc, a, "precision")


def _run_codeql_query(
    ctx: StepContext, _svc: ToolServices, a: RunCodeqlQueryArgs
) -> dict[str, Any]:
    catalog = querypack.default_catalog(a.language)
    selected: list[QuerySpec] = catalog
    missing: list[str] = []
    if a.query_ids is not None:
        wanted = set(a.query_ids)
        selected = [q for q in catalog if q.query_id in wanted]
        missing = sorted(wanted - {q.query_id for q in selected})
    if not selected:
        return _err(f"没有匹配的 query；已知 id：{sorted(q.query_id for q in catalog)}")
    try:
        found = l2_runner.analyze(
            ctx, a.db_path, selected, repo=a.repo, tier=a.tier, language=a.language
        )
    except Exception as e:  # 引擎失败要把原话带回给模型，不能只说"失败了"
        return _err(f"{type(e).__name__}: {e}")
    out: dict[str, Any] = _ok(
        count=len(found), findings=[_dump(f) for f in found], ran=len(selected)
    )
    if missing:
        # 显式回报"点名的 query 不存在"，否则模型会以为它跑过了。
        out["missing_query_ids"] = missing
    return out


def _run_in_sandbox(
    ctx: StepContext, svc: ToolServices, a: RunInSandboxArgs
) -> dict[str, Any]:
    """★ 执行入口之一。除此之外本模块不产生任何进程。"""
    try:
        res = sandbox.run_in_sandbox(
            ctx,
            a.image,
            a.binary,
            list(a.args),
            timeout_s=a.timeout_s,
            writable=a.writable,
            executor=svc.executor,
        )
    except Exception as e:
        return _err(f"{type(e).__name__}: {e}")
    return _ok(
        exit_code=res.exit_code,
        timed_out=res.timed_out,
        oom=res.oom,
        image_digest=res.image_digest,
        stdout=_clip(res.stdout),
        stderr=_clip(res.stderr),
    )


def _run_fuzzer(ctx: StepContext, svc: ToolServices, a: RunFuzzerArgs) -> dict[str, Any]:
    """★ 执行入口之二。"""
    try:
        outcome = fuzz.run_fuzzer(
            ctx,
            a.harness_dir,
            a.engine,
            a.max_time_s,
            a.corpus_dir,
            binary=a.binary,
            image=a.image,
            executor=svc.executor,
        )
    except Exception as e:
        return _err(f"{type(e).__name__}: {e}")
    return _ok(
        crash_count=len(outcome.crashes),
        crashes=list(outcome.crashes),
        coverage=outcome.coverage,
        corpus_dir=outcome.corpus_dir,
        elapsed_s=outcome.elapsed_s,
        exhausted_budget=outcome.exhausted_budget,
        signatures=[_dump(r.signature) for r in outcome.reports if r.signature],
    )


def _compile_poc(_ctx: StepContext, _svc: ToolServices, a: CompilePocArgs) -> dict[str, Any]:
    built, binary, error = harness.compile_harness(
        a.source,
        a.out_dir,
        a.name,
        sanitizers=tuple(a.sanitizers),
        include_dirs=tuple(a.include_dirs),
        defines=a.defines,
    )
    if not built:
        # ``ok=False``：编译这个<b>动作</b>没做成。把编译器原话带回去，
        # 模型据此改代码，而不是从"没有二进制"去猜。
        return _fail(
            f"编译失败：{_clip(error)}", built=False, binary=binary,
            compile_error=_clip(error),
        )
    return _ok(built=True, binary=binary, compile_error="")


def _compare_signature(
    _ctx: StepContext, _svc: ToolServices, a: CompareSignatureArgs
) -> dict[str, Any]:
    if a.cwe is not None:
        expected = sig.expected_signature(a.cwe, a.func, a.line)
        accepted = sig.accepted_errors(a.cwe)
    elif a.error_type is not None:
        expected = Signature(error_type=a.error_type, func=a.func, line=a.line)
        accepted = (a.error_type,)
    else:
        return _err("必须给出 cwe 或 error_type 之一，否则没有比对基准")
    actual = sig.parse_sanitizer_output(a.stderr)
    matched, detail = sig.compare_signature(
        actual, expected, line_tolerance=a.line_tolerance, accepted=accepted
    )
    return _ok(
        parsed=actual is not None,
        matched=matched,
        detail=detail,
        expected=_dump(expected),
        actual=_dump(actual) if actual is not None else None,
    )


def _sink_of(a: Any) -> Instrument | None:
    """三要素齐备才造探针。只给一半等于插了个位置未知的探针。"""
    if a.sink_file and a.sink_line and a.sink_func:
        return Instrument(file=a.sink_file, line=a.sink_line, symbol=a.sink_func)
    return None


def _build_variants(
    ctx: StepContext, svc: ToolServices, a: BuildVariantsArgs
) -> dict[str, Any]:
    if svc.build is None:
        return _err("未注入 BuildService；通道 B 的双版本构建不可用")
    try:
        pair = variants.build_variants(
            ctx,
            svc.build,
            a.repo,
            a.commit_vuln,
            a.commit_fixed,
            svc.target,
            _sink_of(a),
            image=svc.image,
        )
    except Exception as e:
        return _err(f"{type(e).__name__}: {e}")
    return _ok(pair=_dump(pair), identical_env=pair.identical_env)


def _differential_check(
    ctx: StepContext, svc: ToolServices, a: DifferentialCheckArgs
) -> dict[str, Any]:
    if svc.build is None:
        return _err("未注入 BuildService；通道 B 的差分检查不可用")
    try:
        pair = variants.build_variants(
            ctx,
            svc.build,
            a.repo,
            a.commit_vuln,
            a.commit_fixed,
            svc.target,
            _sink_of(a),
            image=svc.image,
        )
        if not pair.identical_env:
            # 环境不一致时差分结论不可信 —— 返回结构合法的"不确定"，
            # 而不是让下游把 False 当结论用。
            reason = pair.detail or "未给出原因"
            return _ok(
                differs=None,
                sink_hit=None,
                detail=f"两次构建环境不一致，拒绝出结论（{reason}）",
                pair=_dump(pair),
            )
        res: DifferentialResult = differential.check_differential(
            ctx, pair, list(a.args), executor=svc.executor
        )
    except Exception as e:
        return _err(f"{type(e).__name__}: {e}")
    return _ok(
        differs=res.differs,
        sink_hit=res.sink_hit,
        behavior_vulnerable=res.behavior_vulnerable,
        behavior_fixed=res.behavior_fixed,
        detail=res.detail,
    )


def _git_log_search(
    ctx: StepContext, svc: ToolServices, a: GitLogSearchArgs
) -> dict[str, Any]:
    root = svc.root_of(a.repo)
    if root is None:
        return _err(f"未知仓库 {a.repo!r}；已知：{sorted(svc.repo_roots)}")
    if a.file is not None:
        reason = _reject_file_arg(a.file)
        if reason is not None:
            return _err(reason)
    try:
        found = commit_match.match_commits(ctx, str(root), a.feature, a.file)
    except Exception as e:
        return _err(f"{type(e).__name__}: {e}")
    cap = max(1, min(a.limit, MAX_COMMIT_CANDIDATES))
    return _ok(
        count=len(found),
        truncated=len(found) > cap,
        candidates=[_dump(c) for c in found[:cap]],
    )


def _get_source_context(
    _ctx: StepContext, svc: ToolServices, a: GetSourceContextArgs
) -> dict[str, Any]:
    if a.end < a.start:
        return _err(f"end({a.end}) < start({a.start})")
    target, err = _safe_file(svc, a.repo, a.file)
    if err is not None:
        return err
    assert target is not None
    end = min(a.end, a.start + MAX_SOURCE_LINES - 1)
    text = read_lines(svc.root_of(a.repo), a.file, a.start, end)
    truncated = end < a.end
    return _ok(
        file=a.file,
        start=a.start,
        end=end,
        truncated=truncated,
        text=text,
    )


# ============================================================ 登记表


@dataclass(frozen=True)
class ToolSpec:
    """一条工具的定义。``fn`` 不依赖 langchain，测试可直接调用。"""

    name: str
    description: str
    args: type[Base]
    fn: Callable[[StepContext, ToolServices, Any], dict[str, Any]]
    #: 是否会触达执行器（容器 / 进程）。全表只能有两条为 True。
    executes: bool = False


#: 11 条工具。名字与顺序对齐 ``ARCHITECTURE_DETAILED.md`` §6.4 的代码块
#: （该节共 11 个 ``@tool`` 定义，逐一对应；入参按本项目的实际接缝收紧，
#: 例如 §6.4 的 ``repo_path`` 在这里一律换成 ``repo`` + 白名单解析，
#: 免得把任意路径交给模型）。
TOOL_SPECS: tuple[ToolSpec, ...] = (
    ToolSpec(
        "build_compdb",
        "广度档构建，产出 compile_commands.json 供 CodeQL 建库。免完整编译。",
        BuildCompdbArgs,
        _build_compdb,
    ),
    ToolSpec(
        "build_service",
        "精度档构建，带真实编译命令。跨过程数据流分析需要它。",
        BuildServiceArgs,
        _build_precise,
    ),
    ToolSpec(
        "run_codeql_query",
        "在已建好的 CodeQL 数据库上跑指定 query（不给 query_ids 就跑该语言全集）。",
        RunCodeqlQueryArgs,
        _run_codeql_query,
    ),
    ToolSpec(
        "run_in_sandbox",
        "在隔离容器中执行二进制。没有容器运行时则拒绝执行。",
        RunInSandboxArgs,
        _run_in_sandbox,
        executes=True,
    ),
    ToolSpec(
        "run_fuzzer",
        "对 harness 跑定向 fuzz 直到 crash 或熔断，并把 crash 复现成签名。",
        RunFuzzerArgs,
        _run_fuzzer,
        executes=True,
    ),
    ToolSpec(
        "compile_poc",
        "编译 PoC harness，返回 (是否成功, 二进制路径, 编译错误)。",
        CompilePocArgs,
        _compile_poc,
    ),
    ToolSpec(
        "compare_signature",
        "解析 sanitizer 输出并与期望签名比对，判定'崩在预期 sink 上'。",
        CompareSignatureArgs,
        _compare_signature,
    ),
    ToolSpec(
        "build_variants",
        "在 fix^ 与 fix 上各构建一次（通道 B），并校验两次只差被测代码。",
        BuildVariantsArgs,
        _build_variants,
    ),
    ToolSpec(
        "differential_check",
        "通道 B 差分判据：补丁前后行为必须不同，否则触发代码没打中根因。",
        DifferentialCheckArgs,
        _differential_check,
    ),
    ToolSpec(
        "git_log_search",
        "在仓库全部 ref 上按 pickaxe 搜改动某特征的提交（返回候选修复 commit）。",
        GitLogSearchArgs,
        _git_log_search,
    ),
    ToolSpec(
        "get_source_context",
        "读取仓库内某个文件的指定行区间。拒绝绝对路径与任何 .. 越界。",
        GetSourceContextArgs,
        _get_source_context,
    ),
)


# ============================================================ 组装


@dataclass
class Toolset:
    """绑好注入点的一套工具。

    ``functions`` 不依赖 langchain：编排节点与测试直调它。
    ``tools`` 是 langchain 的 ``BaseTool``，只给模型绑定用。
    """

    tools: tuple[Any, ...]
    functions: dict[str, Callable[[Any], dict[str, Any]]]
    args_models: dict[str, type[Base]]


def build_functions(
    ctx: StepContext, services: ToolServices
) -> dict[str, Callable[[Any], dict[str, Any]]]:
    """不需要 langchain 的那一半。"""

    return {
        spec.name: (lambda args, _spec=spec: _spec.fn(ctx, services, args))
        for spec in TOOL_SPECS
    }


def build_toolset(ctx: StepContext, services: ToolServices) -> Toolset:
    """组装 ``(tools, functions)``。

    只有真正要喂给模型时才需要 langchain-core；装不上就<b>报错</b>，
    不返回一个"少了一半工具"的集合——那会让模型以为某类动作不存在。
    """
    try:
        from langchain_core.tools import StructuredTool
    except ImportError as e:  # pragma: no cover - 取决于环境
        raise LLMError(
            "工具层需要 langchain-core：pip install 'ohos-audit[llm]'"
        ) from e

    functions = build_functions(ctx, services)
    tools: list[Any] = []
    for spec in TOOL_SPECS:
        def _run(_spec: ToolSpec = spec, **kwargs: Any) -> dict[str, Any]:
            return _spec.fn(ctx, services, _spec.args(**kwargs))

        tools.append(
            StructuredTool.from_function(
                func=_run,
                name=spec.name,
                description=spec.description,
                args_schema=spec.args,
            )
        )
    return Toolset(
        tools=tuple(tools),
        functions=functions,
        args_models={spec.name: spec.args for spec in TOOL_SPECS},
    )
