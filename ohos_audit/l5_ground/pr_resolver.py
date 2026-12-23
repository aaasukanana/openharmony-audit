"""Resolve advisory commit/PR URLs without guessing vulnerability identities.

Only immutable evidence is accepted: an explicit full commit URL, or a merged
GitHub/Gitee/GitCode pull request whose API response exposes one unambiguous
commit. Open PR test-merge SHAs, foreign repositories, short hashes and
multi-commit fallbacks are deliberately left unresolved.

**gitcode.com 与 gitee 同族**：它跑的是 Gitee 兼容的 API v5（实测
``/api/v5/repos/<owner>/<repo>/pulls/<n>`` 返回 200），``merge_commit_sha``
同样为 null，所以解析路径与 gitee 共用，只有 host、API 前缀与凭据不同。

**限流是一等公民**：这两家对匿名调用按 IP 限流，实测 105 条连发后整个
``/api/v5`` 端点对本机返回 429（网页仍 200）。所以网络层自带节流与退避，
且 429 记成具名的 ``rate_limited`` 而**不是** ``failed`` —— 混在一起会让
报告把"不许查"读成"查了不行"，也就是把限流当成解析能力的上限。
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import ssl
import sys
import tempfile
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import Request, urlopen

from ohos_audit.core import (
    SecurityTarget,
    StepContext,
    StepMetrics,
    StepResult,
    instrument,
    make_result,
)

from .schema import FixEvidence, FixResolutionReport

_FULL_SHA = re.compile(r"[0-9a-fA-F]{40}")
_MAX_RESPONSE_BYTES = 4 * 1024 * 1024
HttpFetcher = Callable[[str, Mapping[str, str], float], bytes]

#: 这三家里 API 前缀。gitcode 与 gitee 是同一套 v5 路径。
_API_ROOTS = {
    "github": "https://api.github.com/repos",
    "gitee": "https://gitee.com/api/v5/repos",
    "gitcode": "https://gitcode.com/api/v5/repos",
}

#: PR 元数据里拿不到 merge commit、只能退到 ``/commits`` 读提交列表的厂家。
#: GitHub 的 ``merge_commit_sha`` 一定有值；gitee 与 gitcode 实测都是 null
#: （gitcode 连字段都不返回），只能走列表回退。
_COMMIT_LIST_PROVIDERS = frozenset({"gitee", "gitcode"})

#: 各家的 PR 路径写法。公告里 gitcode 三种都出现过：``/pull/``（实测最多）、
#: ``/pulls/`` 与 ``/merge_requests/``（GitLab 血统）。编号在三种写法间互通，
#: API 一律走 ``/pulls/<n>``。
_PR_ACTIONS = {
    "github": frozenset({"pull"}),
    "gitee": frozenset({"pulls"}),
    "gitcode": frozenset({"pull", "pulls", "merge_requests"}),
}

#: 两次真实请求之间的最小间隔（秒）。gitee/gitcode 的匿名 API 限流是按 IP 的，
#: 连发即触发；实测 105 条无间隔请求直接把本机打成全端点 429。
_MIN_REQUEST_INTERVAL_S = 2.0

#: 单条请求收到 429 后的重试次数与退避（秒，指数增长，封顶）。
#: 429 与"链接不行"是两回事：前者可重试，后者重试多少次都一样。
_RATE_LIMIT_RETRIES = 2
_RATE_LIMIT_BACKOFF_S = 5.0
_RATE_LIMIT_BACKOFF_CAP_S = 60.0

#: 同一家连续这么多次"重试完仍是 429"之后熔断，本轮不再对它发请求。
#: 没有这道闸，冷却期里的 105 条会各自退避重试，把 5 分钟的事拖成几十分钟，
#: 而且每一条都只是在替上游重复同一个"不行"。
_RATE_LIMIT_TRIP_AFTER = 3

#: 非 resolved 的两条降级名。**必须分开**：``fix_commit_unknown`` 是
#: "查过了、找不出唯一提交"，``fix_commit_rate_limited`` 是"根本没查成"。
FALLBACK_FIX_UNKNOWN = "fix_commit_unknown"
FALLBACK_FIX_RATE_LIMITED = "fix_commit_rate_limited"

IMPACT_FIX_UNKNOWN = (
    "无法用唯一、已合并且同仓的证据确定修复提交；后续快照与基准必须跳过该目标"
)
IMPACT_FIX_RATE_LIMITED = (
    "上游对本机限流，本轮没有查过这些链接：它既不能证明链接有效，"
    "也不能用来判断解析能力的上限，冷却后需重跑"
)


class _Pacer:
    """进程内的请求间隔。**刻意只放在网络层**（``_http_get``）：

    节流是"真发请求"才需要的约束，测试里的假 fetcher 根本不走这里，
    所以单元测试不会为了一个与实际无关的等待被拖慢。缓存的命中同样
    不经过它——没有请求就没有节流。
    """

    def __init__(self, min_interval_s: float = _MIN_REQUEST_INTERVAL_S) -> None:
        self._min_interval_s = min_interval_s
        self._last_at: float | None = None

    def wait(self) -> None:
        if self._min_interval_s <= 0:
            return
        now = time.monotonic()
        if self._last_at is not None:
            remaining = self._min_interval_s - (now - self._last_at)
            if remaining > 0:
                time.sleep(remaining)
                now = time.monotonic()
        self._last_at = now


#: 真实 HTTP fetcher 共用的节流器。
_PACER = _Pacer()


@dataclass(frozen=True)
class _ParsedUrl:
    provider: Literal["github", "gitee", "gitcode"]
    repo: str
    kind: Literal["commit", "pull_request"]
    commit: str | None = None
    pull_number: int | None = None


@dataclass
class _Stats:
    requests: int = 0
    cache_hits: int = 0
    rate_limited: int = 0
    #: 每家"连续被限流"的计数，任何一次真实成功都清零。
    consecutive_429: dict[str, int] = field(default_factory=dict)
    #: 已熔断的厂家：本轮不再对它们发请求。
    cooling: set[str] = field(default_factory=set)

    def cooling_down(self, provider: str) -> bool:
        return provider in self.cooling

    def note_ok(self, provider: str) -> None:
        self.consecutive_429.pop(provider, None)

    def note_429(self, provider: str) -> None:
        """记一次"重试完仍 429"；连续够多次就把这家熔断掉。"""
        count = self.consecutive_429.get(provider, 0) + 1
        self.consecutive_429[provider] = count
        if count >= _RATE_LIMIT_TRIP_AFTER:
            self.cooling.add(provider)


def load_targets(path: Path) -> list[SecurityTarget]:
    """Load a raw target array or a typed advisory/report artifact."""
    try:
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"无法读取目标文件 {path}: {exc}") from exc

    if isinstance(payload, list):
        raw_targets = payload
    elif isinstance(payload, dict):
        data = payload.get("data", payload)
        raw_targets = data.get("targets") if isinstance(data, dict) else None
    else:
        raw_targets = None
    if not isinstance(raw_targets, list) or not raw_targets:
        raise ValueError("目标文件必须包含非空的 SecurityTarget 数组")
    try:
        return [SecurityTarget.model_validate(item) for item in raw_targets]
    except Exception as exc:
        raise ValueError(f"目标文件不符合 SecurityTarget 契约: {exc}") from exc


@instrument("L5", "resolve_advisory_fixes")
def resolve_advisory_fixes(
    ctx: StepContext,
    targets: list[SecurityTarget],
    *,
    fetcher: HttpFetcher | None = None,
    refresh: bool = False,
    timeout_s: float = 15.0,
) -> StepResult:
    """Resolve every fix URL and export updated targets plus typed evidence."""
    if not targets:
        raise ValueError("至少需要一个 SecurityTarget")
    if timeout_s <= 0:
        raise ValueError("timeout_s 必须大于 0")
    fetcher = fetcher or _http_get
    stats = _Stats()

    with ctx.step_scope("L5", "resolve_advisory_fixes"):
        resolved_targets: list[SecurityTarget] = []
        evidence: list[FixEvidence] = []
        for target in targets:
            updated, items = _resolve_target(
                ctx,
                target,
                fetcher=fetcher,
                refresh=refresh,
                timeout_s=timeout_s,
                stats=stats,
            )
            resolved_targets.append(updated)
            evidence.extend(items)
            for item in items:
                if item.status == "resolved":
                    continue
                throttled = item.status == "rate_limited"
                ctx.degradations.record(
                    error=f"{target.cve_id}: {item.detail or item.status}",
                    fallback=(
                        FALLBACK_FIX_RATE_LIMITED if throttled else FALLBACK_FIX_UNKNOWN
                    ),
                    impact=IMPACT_FIX_RATE_LIMITED if throttled else IMPACT_FIX_UNKNOWN,
                    repo=target.repo,
                )

        report = FixResolutionReport(targets=resolved_targets, evidence=evidence)
        report_ref = ctx.store.put_json(report, "fix_resolution_report")
        targets_blob = json.dumps(
            [target.model_dump(mode="json") for target in resolved_targets],
            ensure_ascii=False,
            sort_keys=True,
            indent=2,
        ).encode("utf-8")
        targets_ref = ctx.store.put_bytes(
            targets_blob, "resolved_security_targets", suffix=".json"
        )
        resolved_count = sum(
            target.fix_commit is not None for target in resolved_targets
        )
        return make_result(
            ctx,
            layer="L5",
            stage="resolve_advisory_fixes",
            artifacts={
                "fix_resolution_report": report_ref,
                "resolved_security_targets": targets_ref,
            },
            metrics=StepMetrics(
                wall_time_s=0.0,
                peak_rss_mb=0.0,
                extra={
                    "targets": len(resolved_targets),
                    "resolved": resolved_count,
                    "unresolved": len(resolved_targets) - resolved_count,
                    "evidence": len(evidence),
                    "http_requests": stats.requests,
                    "cache_hits": stats.cache_hits,
                    #: 被限流而**没查成**的条目数。它必须能单独数出来：
                    #: 否则"本轮 resolved 偏低"会被读成解析能力不足。
                    #: （``extra`` 只收 float，所以"哪一家熔断了"由证据里的
                    #: ``provider`` 字段回答，这里只数熔断了几家。）
                    "rate_limited": stats.rate_limited,
                    "cooling_providers": float(len(stats.cooling)),
                },
            ),
        )


def _resolve_target(
    ctx: StepContext,
    target: SecurityTarget,
    *,
    fetcher: HttpFetcher,
    refresh: bool,
    timeout_s: float,
    stats: _Stats,
) -> tuple[SecurityTarget, list[FixEvidence]]:
    items = [
        _resolve_url(
            ctx,
            target,
            url,
            fetcher=fetcher,
            refresh=refresh,
            timeout_s=timeout_s,
            stats=stats,
        )
        for url in sorted(set(target.fix_urls))
    ]
    if not items:
        items.append(
            FixEvidence(
                cve_id=target.cve_id,
                repo=target.repo,
                source_url="",
                provider="none",
                source_kind="aggregate",
                status="failed",
                detail="公告没有修复链接，不能为现有 fix_commit 建立证据",
            )
        )

    candidates = {item.selected_commit for item in items if item.status == "resolved"}
    all_resolved = all(item.status == "resolved" for item in items)
    selected = next(iter(candidates)) if all_resolved and len(candidates) == 1 else None
    if all_resolved and len(candidates) > 1:
        items.append(
            FixEvidence(
                cve_id=target.cve_id,
                repo=target.repo,
                source_url="",
                provider="none",
                source_kind="aggregate",
                status="ambiguous",
                commit_candidates=sorted(commit for commit in candidates if commit),
                detail="同一公告目标的修复链接解析到多个不同提交，不能任选其一",
            )
        )
    if (
        selected
        and target.fix_commit
        and _FULL_SHA.fullmatch(target.fix_commit)
        and target.fix_commit.casefold() != selected
    ):
        items.append(
            FixEvidence(
                cve_id=target.cve_id,
                repo=target.repo,
                source_url="",
                provider="none",
                source_kind="aggregate",
                status="ambiguous",
                commit_candidates=sorted({target.fix_commit.casefold(), selected}),
                detail="输入 fix_commit 与 URL 证据冲突，拒绝覆盖或任选其一",
            )
        )
        selected = None
    return target.model_copy(update={"fix_commit": selected}), items


def _resolve_url(
    ctx: StepContext,
    target: SecurityTarget,
    source_url: str,
    *,
    fetcher: HttpFetcher,
    refresh: bool,
    timeout_s: float,
    stats: _Stats,
) -> FixEvidence:
    parsed = _parse_url(source_url)
    common = {"cve_id": target.cve_id, "repo": target.repo, "source_url": source_url}
    if parsed is None:
        return FixEvidence(
            **common,
            provider="none",
            source_kind="unsupported",
            status="rejected",
            detail="只支持 OpenHarmony 的 GitHub/Gitee/GitCode 完整 commit 或 PR URL",
        )
    if parsed.repo.casefold() != target.repo.casefold():
        return FixEvidence(
            **common,
            provider=parsed.provider,
            source_kind=parsed.kind,
            status="rejected",
            pull_number=parsed.pull_number,
            commit_candidates=[parsed.commit] if parsed.commit else [],
            detail=f"链接仓库 {parsed.repo} 与目标仓库 {target.repo} 不一致",
        )
    if parsed.kind == "commit":
        assert parsed.commit is not None
        return FixEvidence(
            **common,
            provider=parsed.provider,
            source_kind="commit",
            status="resolved",
            commit_candidates=[parsed.commit],
            selected_commit=parsed.commit,
            detail="公告提供同仓完整 commit URL",
        )
    return _resolve_pull_request(
        ctx,
        target,
        source_url,
        parsed,
        fetcher=fetcher,
        refresh=refresh,
        timeout_s=timeout_s,
        stats=stats,
    )


def _resolve_pull_request(
    ctx: StepContext,
    target: SecurityTarget,
    source_url: str,
    parsed: _ParsedUrl,
    *,
    fetcher: HttpFetcher,
    refresh: bool,
    timeout_s: float,
    stats: _Stats,
) -> FixEvidence:
    assert parsed.pull_number is not None
    owner = "openharmony"
    repo = quote(parsed.repo, safe="")
    api_url = f"{_API_ROOTS[parsed.provider]}/{owner}/{repo}/pulls/{parsed.pull_number}"
    headers = _headers(parsed.provider)
    if stats.cooling_down(parsed.provider):
        stats.rate_limited += 1
        return _pr_evidence(
            target,
            source_url,
            parsed,
            status="rate_limited",
            api_urls=[api_url],
            detail=f"{parsed.provider} 本轮连续被限流，已熔断；本条 URL 未经查询",
        )
    try:
        payload, raw, from_cache = _load_response(
            ctx.workspace.cache,
            api_url,
            headers,
            fetcher,
            refresh,
            timeout_s,
            stats,
        )
    except (OSError, ValueError, HTTPError, URLError, TimeoutError) as exc:
        return _pr_failure(
            target, source_url, parsed, exc, api_urls=[api_url], stats=stats
        )
    if not from_cache:
        stats.note_ok(parsed.provider)

    if not _same_base_repo(payload, parsed.repo):
        return _pr_evidence(
            target,
            source_url,
            parsed,
            status="rejected",
            api_urls=[api_url],
            response_sha256=_digest(raw),
            detail="API 返回的目标仓库与公告仓库不一致",
        )
    merged_at = str(payload.get("merged_at") or "")
    merged = payload.get("merged") is True or merged_at != ""
    if parsed.provider in _COMMIT_LIST_PROVIDERS:
        # gitee/gitcode 都不返回 ``merged`` 布尔，但会给 ``state``。
        # 注意 ``state`` 也可能是 "closed"（关掉但没合），那种不算已合并。
        merged = merged or str(payload.get("state", "")).casefold() == "merged"
    if not merged:
        return _pr_evidence(
            target,
            source_url,
            parsed,
            status="unmerged",
            api_urls=[api_url],
            merged_at=merged_at,
            response_sha256=_digest(raw),
            detail="PR 尚未合并；拒绝使用测试 merge SHA 或 head SHA",
        )

    sha = _extract_merge_sha(payload)
    api_urls = [api_url]
    response_parts = [raw]
    candidates: list[str] = [sha] if sha else []
    if not candidates and parsed.provider in _COMMIT_LIST_PROVIDERS:
        commits_url = f"{api_url}/commits"
        api_urls.append(commits_url)
        try:
            commits, commits_raw, commits_cached = _load_response(
                ctx.workspace.cache,
                commits_url,
                headers,
                fetcher,
                refresh,
                timeout_s,
                stats,
            )
            response_parts.append(commits_raw)
            candidates = _extract_commit_list(commits)
        except (OSError, ValueError, HTTPError, URLError, TimeoutError) as exc:
            return _pr_failure(
                target,
                source_url,
                parsed,
                exc,
                api_urls=api_urls,
                stats=stats,
                merged_at=merged_at,
                response_sha256=_digest(*response_parts),
                prefix="已合并 PR 缺少 merge commit，提交列表请求失败",
            )
        if not commits_cached:
            stats.note_ok(parsed.provider)

    if len(candidates) != 1:
        status = "ambiguous" if candidates else "failed"
        detail = (
            "PR 没有唯一 merge commit，且提交列表含多个提交，不能猜测修复边界"
            if candidates
            else "已合并 PR 未提供可验证的完整提交哈希"
        )
        _cache_merged(ctx.workspace.cache, api_urls, response_parts)
        return _pr_evidence(
            target,
            source_url,
            parsed,
            status=status,
            api_urls=api_urls,
            candidates=candidates,
            merged_at=merged_at,
            response_sha256=_digest(*response_parts),
            detail=detail,
        )

    _cache_merged(ctx.workspace.cache, api_urls, response_parts)
    return _pr_evidence(
        target,
        source_url,
        parsed,
        status="resolved",
        api_urls=api_urls,
        candidates=candidates,
        selected=candidates[0],
        merged_at=merged_at,
        response_sha256=_digest(*response_parts),
        detail="已合并 PR 提供唯一、完整且同仓的修复提交",
    )


def _parse_url(url: str) -> _ParsedUrl | None:
    parsed = urlsplit(url)
    if parsed.scheme.casefold() not in {"http", "https"} or parsed.username:
        return None
    host = (parsed.hostname or "").casefold()
    if host == "github.com":
        provider: Literal["github", "gitee", "gitcode"] = "github"
    elif host == "gitee.com":
        provider = "gitee"
    elif host == "gitcode.com":
        provider = "gitcode"
    else:
        return None
    parts = [part for part in parsed.path.strip("/").split("/") if part]
    if len(parts) != 4 or parts[0].casefold() != "openharmony":
        return None
    repo = parts[1].removesuffix(".git")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", repo):
        return None
    action, value = parts[2], parts[3]
    if action in {"commit", "commits"} and _FULL_SHA.fullmatch(value):
        return _ParsedUrl(provider, repo, "commit", commit=value.lower())
    if action in _PR_ACTIONS[provider] and value.isdecimal() and int(value) > 0:
        return _ParsedUrl(provider, repo, "pull_request", pull_number=int(value))
    return None


def _headers(provider: str) -> dict[str, str]:
    headers = {
        "Accept": "application/json",
        "User-Agent": "ohos-audit/0.1 L5-fix-resolver",
    }
    if provider == "github":
        headers["Accept"] = "application/vnd.github+json"
        headers["X-GitHub-Api-Version"] = "2026-03-10"
        if token := os.environ.get("GITHUB_TOKEN"):
            headers["Authorization"] = f"Bearer {token}"
    elif provider == "gitee":
        if token := os.environ.get("GITEE_TOKEN"):
            headers["Authorization"] = f"token {token}"
    # gitcode 刻意不带 Authorization：它是另一个平台，Gitee 的 token 在那边的
    # 语义未定义。写成一个兜底的 ``elif`` 会把 Gitee 凭据发给第三方站点——
    # 既是串用凭据也是无谓的泄露。实测 gitcode 匿名即可访问（HTTP 200）。
    return headers


def _http_get(url: str, headers: Mapping[str, str], timeout_s: float) -> bytes:
    """带节流与 429 退避的 GET。

    节流与重试放在这里而不是调用方，因为它们是**网络层**的约束：缓存命中
    与测试里的假 fetcher 都不该为此付等待。重试耗尽后仍把 429 原样抛出，
    由 ``_pr_failure`` 归类成 ``rate_limited``——这里不改变错误的种类，
    只决定要不要再试一次。
    """
    for attempt in range(_RATE_LIMIT_RETRIES + 1):
        _PACER.wait()
        try:
            return _http_get_once(url, headers, timeout_s)
        except HTTPError as exc:
            if exc.code != 429 or attempt == _RATE_LIMIT_RETRIES:
                raise
            time.sleep(_backoff_seconds(exc, attempt))
    raise AssertionError("unreachable")  # pragma: no cover


def _http_get_once(url: str, headers: Mapping[str, str], timeout_s: float) -> bytes:
    request = Request(url, headers=dict(headers), method="GET")
    context = None
    if sys.platform == "win32":
        try:
            import truststore
        except ImportError as exc:
            raise RuntimeError(
                "Windows 联网解析需要 truststore；请重新安装项目依赖"
            ) from exc
        context = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    with urlopen(  # noqa: S310 - URL is constructed from an allowlist
        request, timeout=timeout_s, context=context
    ) as response:
        raw = response.read(_MAX_RESPONSE_BYTES + 1)
    if len(raw) > _MAX_RESPONSE_BYTES:
        raise ValueError("API 响应超过 4 MiB 限制")
    return raw


def _backoff_seconds(exc: HTTPError, attempt: int) -> float:
    """优先听 ``Retry-After``，没有就指数退避，两者都封顶。

    实测 gitcode 的 429 **不带** ``Retry-After``（只有 ``x-uid: -``），
    所以指数退避是主路径；``Retry-After`` 是给会带它的上游留的口子。
    """
    headers = getattr(exc, "headers", None)
    raw = headers.get("Retry-After") if headers is not None else None
    if raw:
        try:
            return min(max(float(str(raw).strip()), 0.0), _RATE_LIMIT_BACKOFF_CAP_S)
        except ValueError:
            pass
    return min(_RATE_LIMIT_BACKOFF_S * (2**attempt), _RATE_LIMIT_BACKOFF_CAP_S)


def _load_response(
    cache_root: Path,
    url: str,
    headers: Mapping[str, str],
    fetcher: HttpFetcher,
    refresh: bool,
    timeout_s: float,
    stats: _Stats,
) -> tuple[Any, bytes, bool]:
    path = _cache_path(cache_root, url)
    if not refresh and path.is_file():
        raw = path.read_bytes()
        try:
            payload = json.loads(raw)
            stats.cache_hits += 1
            return payload, raw, True
        except json.JSONDecodeError:
            pass
    stats.requests += 1
    raw = fetcher(url, headers, timeout_s)
    if len(raw) > _MAX_RESPONSE_BYTES:
        raise ValueError("API 响应超过 4 MiB 限制")
    try:
        return json.loads(raw), raw, False
    except json.JSONDecodeError as exc:
        raise ValueError("API 响应不是合法 JSON") from exc


def _cache_merged(cache_root: Path, urls: list[str], responses: list[bytes]) -> None:
    for url, raw in zip(urls, responses, strict=True):
        path = _cache_path(cache_root, url)
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(raw)
                handle.flush()
                os.fsync(handle.fileno())
            Path(tmp_name).replace(path)
        except OSError:
            Path(tmp_name).unlink(missing_ok=True)


def _cache_path(cache_root: Path, url: str) -> Path:
    key = hashlib.sha256(url.encode("utf-8")).hexdigest()
    return Path(cache_root) / "l5_pr_metadata" / f"{key}.json"


def _same_base_repo(payload: Any, repo: str) -> bool:
    if not isinstance(payload, dict):
        return False
    base = payload.get("base")
    repository = base.get("repo") if isinstance(base, dict) else None
    if not isinstance(repository, dict):
        return True  # Gitee installations may omit nested repository data.
    full_name = repository.get("full_name") or repository.get("path_with_namespace")
    if not full_name:
        return True
    return str(full_name).casefold() == f"openharmony/{repo}".casefold()


def _extract_merge_sha(payload: Any) -> str | None:
    if not isinstance(payload, dict):
        return None
    value: Any = payload.get("merge_commit_sha")
    if value is None:
        value = payload.get("merge_commit")
    if isinstance(value, dict):
        value = value.get("sha") or value.get("id")
    return (
        str(value).lower()
        if isinstance(value, str) and _FULL_SHA.fullmatch(value)
        else None
    )


def _extract_commit_list(payload: Any) -> list[str]:
    if not isinstance(payload, list):
        return []
    commits: set[str] = set()
    for item in payload:
        if not isinstance(item, dict):
            continue
        value = item.get("sha") or item.get("id")
        if isinstance(value, str) and _FULL_SHA.fullmatch(value):
            commits.add(value.lower())
    return sorted(commits)


def _pr_evidence(
    target: SecurityTarget,
    source_url: str,
    parsed: _ParsedUrl,
    *,
    status: Literal["resolved", "unmerged", "ambiguous", "failed", "rejected"],
    api_urls: list[str],
    candidates: list[str] | None = None,
    selected: str | None = None,
    merged_at: str = "",
    response_sha256: str = "",
    detail: str,
) -> FixEvidence:
    return FixEvidence(
        cve_id=target.cve_id,
        repo=target.repo,
        source_url=source_url,
        provider=parsed.provider,
        source_kind="pull_request",
        status=status,
        api_urls=api_urls,
        pull_number=parsed.pull_number,
        commit_candidates=candidates or [],
        selected_commit=selected,
        merged_at=merged_at,
        response_sha256=response_sha256,
        detail=detail,
    )


def _digest(*parts: bytes) -> str:
    digest = hashlib.sha256()
    for part in parts:
        digest.update(len(part).to_bytes(8, "big"))
        digest.update(part)
    return digest.hexdigest()


def _is_rate_limited(exc: BaseException) -> bool:
    """429 是"不许查"，不是"查了不行"。"""
    return isinstance(exc, HTTPError) and exc.code == 429


def _pr_failure(
    target: SecurityTarget,
    source_url: str,
    parsed: _ParsedUrl,
    exc: Exception,
    *,
    api_urls: list[str],
    stats: _Stats,
    merged_at: str = "",
    response_sha256: str = "",
    prefix: str = "PR 元数据请求失败",
) -> FixEvidence:
    """把一次请求异常落成证据。

    限流走具名的 ``rate_limited``，其余走 ``failed``：这两条路在报告里
    必须能分开数，否则"本轮被限流"会被读成"这些链接解析不出来"。
    """
    if _is_rate_limited(exc):
        stats.rate_limited += 1
        stats.note_429(parsed.provider)
        return _pr_evidence(
            target,
            source_url,
            parsed,
            status="rate_limited",
            api_urls=api_urls,
            merged_at=merged_at,
            response_sha256=response_sha256,
            detail=f"{prefix}：被限流（{_safe_error(exc)}），本条没查到，不是链接无效",
        )
    return _pr_evidence(
        target,
        source_url,
        parsed,
        status="failed",
        api_urls=api_urls,
        merged_at=merged_at,
        response_sha256=response_sha256,
        detail=f"{prefix}：{_safe_error(exc)}",
    )


def _safe_error(exc: Exception) -> str:
    if isinstance(exc, HTTPError):
        return f"HTTP {exc.code}"
    if isinstance(exc, URLError):
        return str(exc.reason)[:160]
    return str(exc)[:160]
