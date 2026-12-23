"""Compiler-independent, reviewable leads learned from historical fix mechanisms.

No CVE IDs, diffs or expected locations enter the scanner. Two specific mechanisms are promoted to incomplete-path L2 findings for exploratory PoC generation.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable
from pathlib import Path

from ohos_audit.core import (
    HeuristicLead,
    HeuristicLeads,
    Finding,
    Severity,
    Loc,
    find_matching_brace,
    mask_noncode,
)

_SUFFIXES = {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".js", ".ts", ".ets"}
_FUNCTION = re.compile(
    r"([\w:~]+)\s*\(([^;{}]*)\)\s*(?:(?:const|noexcept|override|final)\s*)*\{"
)
_MEMORY = re.compile(
    r"\b(memcpy(?:_s)?|memmove(?:_s)?|memset(?:_s)?|malloc|calloc|realloc|ReadRawData)\s*\("
)
_INPUT = re.compile(
    r"\b(Read\w+|recv|recvfrom|read|napi_get_\w+|\w*(?:Unpack|Decode|Parse|parse|Deserialize|FromJson|GetStringProperty)\w*)\s*\("
)
_GUARD = re.compile(
    r"\b(?:VerifyAccessToken|Check\w*Permission|IsSACall|IsSystemApp|IsNativeProcess|Verify\w*Permission)\s*\("
)
_SKIP_PARTS = {
    ".git",
    ".repo",
    "node_modules",
    "test",
    "tests",
    "unittest",
    "fuzztest",
    "out",
    "build",
}
_MAX_BYTES = 2 * 1024 * 1024


def _functions(masked: str):
    for m in _FUNCTION.finditer(masked):
        name = m.group(1)
        if name in {"if", "while", "for", "switch", "catch"}:
            continue
        brace = m.end() - 1
        end = find_matching_brace(masked, brace)
        if end is not None:
            yield name, m.group(2), brace + 1, end


def scan_file(repo: str, relative: str, text: str) -> list[HeuristicLead]:
    masked = mask_noncode(text)
    out = []

    def emit(kind: str, pos: int, name: str, cwes: list[str], why: str):
        line = masked.count("\n", 0, pos) + 1
        ident = hashlib.sha256(f"{repo}|{relative}|{line}|{kind}".encode()).hexdigest()[
            :16
        ]
        out.append(
            HeuristicLead(
                lead_id=ident,
                repo=repo,
                mechanism=kind,
                location=Loc(
                    file=relative,
                    line=line,
                    func=name,
                    code=text.splitlines()[line - 1].strip(),
                ),
                suggested_cwes=cwes,
                rationale=why,
            )
        )

    for name, params, start, end in _functions(masked):
        body = masked[start:end]
        if (
            (name.endswith("AddObserver") or re.search(r"Register\w*Observer", name))
            and re.search(r"\bobservers\s*->\s*insert\s*\(", body)
            and re.search(r"\bobserverMap\s*\.\s*find\s*\(", body)
            and not re.search(r"\b(?:Get\w*Observer\w*(?:Size|Count)|Check\w*Observer\w*(?:Limit|Quota)|MAX_OBSERVER_COUNT)\b", body)
        ):
            emit(
                "observer-registration-quota",
                start,
                name,
                ["CWE-20"],
                "观察者注册写入集合前未见按调用方统计与数量上限；需核对跨调用路径的配额和进程身份",
            )
        if (
            (name.endswith("GetReqPermissionsInner") or "GetSensitivePermissionsInner" in name)
            and re.search(r"\bdata\s*\.\s*Read(?:U?int32)\s*\(", body)
            and re.search(r"\bGetReqPermissions\s*\(", body)
            and not re.search(r"\b(?:IsSystemAppCalling|IsPrivilegedCalling|VerifyAccessToken|Check\w*Calling\w*Permission)\s*\(", body)
        ):
            emit(
                "permission-request-caller",
                start,
                name,
                ["CWE-281"],
                "敏感权限查询使用消息内 token ID，局部未见调用方身份及权限检查；需核对入口和服务层是否代为校验",
            )
        memory = _MEMORY.search(body)
        incoming = _INPUT.search(body)
        if incoming:
            emit(
                "input-validation-boundary",
                start + incoming.start(),
                name,
                ["CWE-20", "CWE-125", "CWE-787", "CWE-287"],
                "输入解析/反序列化边界需核对长度、消息类型、状态与身份的校验顺序",
            )
        update = re.search(r"\b([A-Za-z_]\w*_)(?:\+\+|--|\s*[+\-]=)", body)
        if (
            update
            and re.search(
                r"(?:Create|Generate|Alloc|Next)\w*(?:Id|ID|Handle|Token)", name
            )
            and not re.search(r"\b(?:Is|Check)\w*(?:Exist|Unique)\w*\s*\(", body)
        ):
            emit(
                "identifier-reuse",
                start + update.start(),
                name,
                ["CWE-20", "CWE-362"],
                "有界资源标识生成器会修改/回绕计数，未见唯一性检查；需核对仍存活对象与 ID 冲突",
            )
        if update and not re.search(
            r"\b(?:lock_guard|unique_lock|atomic|fetch_add|fetch_sub)\b", body
        ):
            emit(
                "shared-state-update",
                start + update.start(),
                name,
                ["CWE-362", "CWE-364"],
                "共享风格字段存在非原子计数修改且函数内未见锁；需核对调用线程与外部锁契约",
            )
        if memory and (
            _INPUT.search(body)
            or re.search(r"\b(?:len|size|length|count|index|offset)\w*\b", params, re.I)
        ):
            emit(
                "input-memory-operation",
                start + memory.start(),
                name,
                ["CWE-20", "CWE-787", "CWE-190"],
                "输入读取或长度参数与内存操作共存；需核对容量、算术回绕与跨函数数据流",
            )
        if (
            "OnRemoteRequest" in name
            and re.search(r"\bRead\w+\s*\(", body)
            and "ReadInterfaceToken" not in body
        ):
            emit(
                "ipc-interface-token",
                start,
                name,
                ["CWE-294"],
                "IPC 入口读取数据，函数内未见接口令牌读取；需核对基类及分发层校验",
            )
        for send in re.finditer(r"\bSendRequest\s*\(", body):
            if "WriteInterfaceToken" not in body[: send.start()]:
                emit(
                    "ipc-proxy-token",
                    start + send.start(),
                    name,
                    ["CWE-294"],
                    "发送请求前未见写接口令牌；需核对辅助函数和 Parcel 对象关联",
                )
        sensitive = re.search(
            r"\b(?:pid|uid|bundleName|tokenId|path|taskParam|userId|clientId|sessionId|callerUid|authId)\b",
            params,
        )
        if (
            sensitive
            and re.search(
                r"(?:Get|Set|Request|Start|Stop|Delete|Remove|Open|Create)", name
            )
            and not _GUARD.search(body)
        ):
            emit(
                "caller-authorization",
                start,
                name,
                ["CWE-281", "CWE-862", "CWE-287"],
                "敏感身份/资源参数的操作未见局部权限检查；需核对入口检查与请求者对目标的授权关系",
            )
        pointer_params = set(re.findall(r"\*\s*(?:const\s+)?([A-Za-z_]\w*)", params))
        uses = list(re.finditer(r"\b([A-Za-z_]\w*)\s*->", body))
        for var in pointer_params:
            uses.extend(
                re.finditer(
                    rf"\b(?:hash|strlen|strcmp|strcpy|memcpy|memmove)\s*\(\s*({re.escape(var)})\b",
                    body,
                )
            )
        seen = set()
        for use in sorted(uses, key=lambda m: m.start()):
            var = use.group(1)
            if var in seen:
                continue
            seen.add(var)
            prefix = body[: use.start()]
            # Presence is only a lead filter; no claim that this guard dominates the use.
            checked = re.search(
                rf"\bif\s*\([^)]*(?:!\s*{re.escape(var)}\b|\b{re.escape(var)}\s*(?:==|!=)\s*(?:NULL|nullptr|0)\b)",
                prefix,
            )
            checked = checked or re.search(rf"\b{re.escape(var)}\s*&&", prefix)
            if not checked:
                emit(
                    "nullable-pointer-use",
                    start + use.start(),
                    name,
                    ["CWE-476"],
                    f"{var} 被解引用或传入要求非空的函数，之前未见局部判空；需核对调用方及对象生命周期",
                )
        # Source-only CodeQL extraction can reduce OHOS smart pointers and
        # nothrow new expressions to ErrorExpr when platform headers are absent.
        # Keep this as a review lead; text alone cannot prove runtime reachability.
        for allocation in re.finditer(
            r"\b(?P<var>[A-Za-z_]\w*)\s*=\s*new\s*\(\s*std::nothrow\s*\)",
            body,
        ):
            var = allocation.group("var")
            following = body[allocation.end():]
            use = re.search(rf"\b{re.escape(var)}\s*->", following)
            if use is None:
                continue
            before_use = following[:use.start()]
            check = re.search(
                rf"\bif\s*\(\s*(?:!\s*{re.escape(var)}\b|"
                rf"{re.escape(var)}\s*(?:==|!=)\s*(?:NULL|nullptr|0)\b)",
                before_use,
            )
            if check is None:
                emit(
                    "nothrow-allocation-use",
                    start + allocation.end() + use.start(),
                    name,
                    ["CWE-476"],
                    f"{var} 接收可失败的 nothrow new 结果，局部判空前被解引用；"
                    "需核对类型包装、调用条件和实际构建",
                )
        release = re.search(
            r"\b(?:free|SoftBusFree|delete|Release|Destroy|reset)\s*(?:\(\s*)?([A-Za-z_]\w*)",
            body,
        )
        if release:
            emit(
                "ownership-transition",
                start + release.start(),
                name,
                ["CWE-416", "CWE-415", "CWE-401"],
                "存在释放/销毁动作；需核对别名、回调、异步任务和重复释放，不代表已确认 UAF",
            )
        cast = re.search(r"\b(?:reinterpret_cast|static_cast)\s*<", body)
        if cast is None:
            cast = re.search(r"\(\s*(?:struct\s+)?[A-Za-z_]\w*\s*\*+\s*\)", body)
        if cast:
            emit(
                "type-conversion",
                start + cast.start(),
                name,
                ["CWE-843"],
                "类型转换需核对运行时类型、容器对象和所有权契约",
            )
        io = re.search(
            r"\b(?:open|fopen|realpath|access|chmod|chown|SetUrl|SetUri)\s*\(", body
        )
        if io:
            emit(
                "file-resource-boundary",
                start + io.start(),
                name,
                ["CWE-22", "CWE-552", "CWE-281"],
                "文件/权限操作需核对路径来源、目录边界、符号链接与调用者权限",
            )
        async_use = re.search(
            r"\b(?:PostTask|SubmitTask|async|detach|AddDeathRecipient|Subscribe|RegisterCallback)\s*\(",
            body,
        )
        if async_use:
            emit(
                "asynchronous-lifetime",
                start + async_use.start(),
                name,
                ["CWE-416", "CWE-362", "CWE-364"],
                "异步/订阅动作需核对捕获对象生命周期、撤销订阅与锁保护",
            )
        if relative.endswith((".js", ".ts", ".ets")):
            watcher = re.search(r"\.(?:on|subscribe|addEventListener)\s*\(", body)
            if watcher:
                emit(
                    "subscription-lifetime",
                    start + watcher.start(),
                    name,
                    ["CWE-401", "CWE-772"],
                    "订阅/监听需核对组件销毁时的配对解除；生命周期可能由框架管理",
                )
    return list({lead.lead_id: lead for lead in out}.values())


_BUILD_NAMES = {"BUILD.gn", "CMakeLists.txt", "Makefile"}
_DEPTH_DEFAULT = re.compile(
    r"^\s*#\s*define\s+([A-Z_]\w*(?:NESTING|RECURSION|DEPTH)_LIMIT)\s+\(?([0-9]+)\)?",
    re.M,
)


def scan_build_config(
    repo: str, root: Path, path: Path, text: str
) -> list[HeuristicLead]:
    """Review high recursion defaults not overridden by this build file.

    The threshold is a review budget, not a universal safe stack-depth claim.
    Each build file is evaluated independently; no other target can suppress it.
    """
    out = []
    # Limit context to adjacent headers: avoid unrelated components' definitions.
    for header in sorted(path.parent.glob("*.h")):
        try:
            if header.stat().st_size > _MAX_BYTES:
                continue
            source = mask_noncode(header.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
        for match in _DEPTH_DEFAULT.finditer(source):
            macro, default = match.group(1), int(match.group(2))
            if default <= 128:
                continue
            # Build strings contain compiler definitions: retain strings, remove comments.
            active = re.sub(
                r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|//[^\n]*|/\*.*?\*/|#[^\n]*',
                lambda token: (
                    token.group() if token.group().startswith(('"', "'")) else " "
                ),
                text,
                flags=re.S,
            )
            overrides = [
                int(m.group(1))
                for m in re.finditer(
                    rf"\b{re.escape(macro)}\s*=\s*\(?([0-9]+)\)?", active
                )
            ]
            # Mixed conditional settings are ambiguous and remain review candidates.
            if overrides and all(0 < value <= 128 for value in overrides):
                continue
            relative = path.relative_to(root).as_posix()
            ident = hashlib.sha256(
                f"{repo}|{relative}|recursion-budget|{macro}".encode()
            ).hexdigest()[:16]
            out.append(
                HeuristicLead(
                    lead_id=ident,
                    repo=repo,
                    mechanism="build-recursion-budget",
                    location=Loc(
                        file=relative, line=1, func="build configuration", code=macro
                    ),
                    suggested_cwes=["CWE-674", "CWE-787"],
                    rationale=f"相邻头文件 {header.name} 的 {macro} 默认 {default}；该构建文件未见一致的 1..128 覆盖。需核对实际编译宏、线程栈与递归帧大小",
                    limitations="构建配置启发式；128 为复核阈值，不是通用安全保证。条件配置、外部工具链宏及实际栈预算需独立验证",
                )
            )
    return out


def scan_sources(
    repo: str, root: Path, *, limit: int = 1000, files: Iterable[Path] | None = None
) -> HeuristicLeads:
    report = HeuristicLeads()
    if limit == 0:
        return report
    if not root.is_dir():
        report.issues.append(f"源码不存在：{root}")
        return report
    candidates = files if files is not None else sorted(root.rglob("*"))
    for path in candidates:
        relative = path.relative_to(root)
        if (path.suffix not in _SUFFIXES and path.name not in _BUILD_NAMES) or any(
            p.lower() in _SKIP_PARTS for p in relative.parts
        ):
            continue
        try:
            if path.stat().st_size > _MAX_BYTES:
                report.issues.append(f"文件超过源码扫描上限：{relative}")
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            report.issues.append(f"读取失败 {relative}: {exc}")
            continue
        report = report.model_copy(update={"files_scanned": report.files_scanned + 1})
        leads = (
            scan_build_config(repo, root, path, text)
            if path.name in _BUILD_NAMES
            else scan_file(repo, relative.as_posix(), text)
        )
        remaining = limit - len(report.items)
        report.items.extend(leads[:remaining])
        if len(leads) > remaining or len(report.items) >= limit:
            report = report.model_copy(update={"truncated": True})
            break
    return report


_TARGETED_MECHANISMS = {"observer-registration-quota", "permission-request-caller"}


def scan_targeted_sources(repo: str, root: Path, *, limit: int) -> list[HeuristicLead]:
    """Inspect security-relevant service files before the generic lead budget fills."""
    if limit <= 0 or not root.is_dir():
        return []
    found: list[HeuristicLead] = []
    for path in root.rglob("*.cpp"):
        relative = path.relative_to(root)
        if any(part.lower() in _SKIP_PARTS for part in relative.parts):
            continue
        lower = path.name.lower()
        if not any(token in lower for token in ("observer", "service", "stub", "pasteboard", "token")):
            continue
        try:
            if path.stat().st_size > _MAX_BYTES:
                continue
            contents = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        found.extend(
            lead for lead in scan_file(repo, relative.as_posix(), contents)
            if lead.mechanism in _TARGETED_MECHANISMS
        )
        if len(found) >= limit:
            break
    return found[:limit]


_TARGETED_QUERIES = {
    "observer-registration-quota": "cpp/ohos/observer-registration-without-quota",
    "permission-request-caller": "cpp/ohos/requested-permissions-without-caller-check",
}


def targeted_findings(report: HeuristicLeads) -> list[Finding]:
    """Promote specific source leads to reviewable, incomplete-path L2 findings."""
    return [
        Finding(
            finding_id=lead.lead_id,
            repo=lead.repo,
            query_id=_TARGETED_QUERIES[lead.mechanism],
            query_kind="problem",
            cwe=lead.suggested_cwes[0],
            source=lead.location,
            sink=lead.location,
            severity=Severity.MEDIUM,
            tier="lexical",
            path_complete=False,
        )
        for lead in report.items if lead.mechanism in _TARGETED_QUERIES
    ]


def collect_leads(ctx, inputs) -> HeuristicLeads:
    report = HeuristicLeads()
    limit = ctx.cfg.l2.max_heuristic_leads
    repos = sorted(set(inputs.repos))
    roots = {}
    for repo in repos:
        root = Path(inputs.source_roots.get(repo) or ctx.workspace.repos / repo)
        if root.resolve() == ctx.workspace.repos.resolve():
            root = ctx.workspace.repos / repo
        roots[repo] = root
    for repo in repos:
        report.items.extend(scan_targeted_sources(
            repo, roots[repo], limit=max(0, limit - len(report.items))
        ))
    seen = {lead.lead_id for lead in report.items}
    for repo in repos:
        remaining = limit - len(report.items)
        if remaining <= 0:
            report = report.model_copy(update={"truncated": bool(limit)})
            break
        scanned = scan_sources(repo, roots[repo], limit=remaining)
        report.items.extend(lead for lead in scanned.items if lead.lead_id not in seen)
        seen.update(lead.lead_id for lead in report.items)
        report = report.model_copy(
            update={"files_scanned": report.files_scanned + scanned.files_scanned}
        )
        report.issues.extend(scanned.issues)
        report = report.model_copy(
            update={"truncated": report.truncated or scanned.truncated}
        )
    return report


def lead_artifacts(ctx, inputs) -> tuple[dict[str, str], dict[str, float]]:
    report = collect_leads(ctx, inputs)
    if report.issues or report.truncated:
        ctx.degradations.record(
            fallback="heuristic_scan_incomplete",
            error="; ".join(report.issues[:5]) or "启发式输出达到上限",
            impact="启发式线索扫描未完整覆盖所有源码；不能据线索为空判断没有风险",
        )
    return {"heuristic_leads": ctx.store.put_json(report, "l2_heuristic_leads")}, {
        "heuristic_leads": float(len(report.items)),
        "heuristic_files": float(report.files_scanned),
    }
