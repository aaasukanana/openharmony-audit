"""Deterministic PR-to-commit resolution and evidence tests."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from urllib.error import HTTPError, URLError

import pytest

from ohos_audit.core import SecurityTarget
from ohos_audit.l5_ground import pr_resolver
from ohos_audit.l5_ground.pr_resolver import load_targets, resolve_advisory_fixes
from ohos_audit.l5_ground.schema import FixResolutionReport

REPO = "communication_dsoftbus"
GITEE_PR = f"https://gitee.com/openharmony/{REPO}/pulls/2140"
GITHUB_PR = f"https://github.com/openharmony/{REPO}/pull/42"


def _target(*urls: str, fix_commit: str | None = None) -> SecurityTarget:
    return SecurityTarget(
        cve_id="CVE-2023-0035",
        repo=REPO,
        affected_versions=["v3.0"],
        fix_urls=list(urls),
        fix_commit=fix_commit,
    )


def _report(ctx, result) -> FixResolutionReport:
    return ctx.store.get_json(
        result.artifacts["fix_resolution_report"], FixResolutionReport
    )


def _json_fetch(responses: dict[str, object], calls: list[str] | None = None):
    def fetch(url, headers, timeout):
        assert headers["User-Agent"].startswith("ohos-audit/")
        assert timeout > 0
        if calls is not None:
            calls.append(url)
        return json.dumps(responses[url]).encode()

    return fetch


def test_direct_full_commit_url_needs_no_network(ctx):
    commit = "a" * 40

    def fail_fetch(*_args):
        raise AssertionError("direct commit must not use the network")

    result = resolve_advisory_fixes(
        ctx,
        [_target(f"https://gitee.com/openharmony/{REPO}/commit/{commit}")],
        fetcher=fail_fetch,
    )
    report = _report(ctx, result)
    assert report.targets[0].fix_commit == commit
    assert report.evidence[0].status == "resolved"
    assert result.metrics.extra["http_requests"] == 0


def test_github_merged_pr_uses_merge_commit_and_records_hash(ctx):
    commit = "b" * 40
    api = f"https://api.github.com/repos/openharmony/{REPO}/pulls/42"
    fetch = _json_fetch(
        {
            api: {
                "merged": True,
                "merged_at": "2026-01-02T03:04:05Z",
                "merge_commit_sha": commit,
                "base": {"repo": {"full_name": f"openharmony/{REPO}"}},
            }
        }
    )
    result = resolve_advisory_fixes(ctx, [_target(GITHUB_PR)], fetcher=fetch)
    evidence = _report(ctx, result).evidence[0]
    assert evidence.selected_commit == commit
    assert evidence.api_urls == [api]
    assert evidence.merged_at == "2026-01-02T03:04:05Z"
    assert len(evidence.response_sha256) == 64


def test_open_github_pr_rejects_test_merge_sha(ctx):
    api = f"https://api.github.com/repos/openharmony/{REPO}/pulls/42"
    fetch = _json_fetch(
        {
            api: {
                "merged": False,
                "merged_at": None,
                "merge_commit_sha": "c" * 40,
                "base": {"repo": {"full_name": f"openharmony/{REPO}"}},
            }
        }
    )
    result = resolve_advisory_fixes(ctx, [_target(GITHUB_PR)], fetcher=fetch)
    report = _report(ctx, result)
    assert report.targets[0].fix_commit is None
    assert report.evidence[0].status == "unmerged"
    assert "merge SHA" in report.evidence[0].detail
    assert result.degradations


def test_gitee_falls_back_to_single_commit_list(ctx):
    commit = "d" * 40
    api = f"https://gitee.com/api/v5/repos/openharmony/{REPO}/pulls/2140"
    commits_api = f"{api}/commits"
    fetch = _json_fetch(
        {
            api: {"state": "merged", "merged_at": "2023-01-01T00:00:00Z"},
            commits_api: [{"sha": commit}],
        }
    )
    report = _report(
        ctx, resolve_advisory_fixes(ctx, [_target(GITEE_PR)], fetcher=fetch)
    )
    assert report.targets[0].fix_commit == commit
    assert report.evidence[0].api_urls == [api, commits_api]


def test_gitee_multi_commit_fallback_is_ambiguous(ctx):
    api = f"https://gitee.com/api/v5/repos/openharmony/{REPO}/pulls/2140"
    fetch = _json_fetch(
        {
            api: {"state": "merged"},
            f"{api}/commits": [{"sha": "d" * 40}, {"sha": "e" * 40}],
        }
    )
    result = resolve_advisory_fixes(ctx, [_target(GITEE_PR)], fetcher=fetch)
    report = _report(ctx, result)
    assert report.targets[0].fix_commit is None
    assert report.evidence[0].status == "ambiguous"
    assert report.evidence[0].commit_candidates == ["d" * 40, "e" * 40]


def test_conflicting_branch_fix_urls_do_not_choose_one(ctx):
    first = f"https://gitee.com/openharmony/{REPO}/commit/{'1' * 40}"
    second = f"https://github.com/openharmony/{REPO}/commit/{'2' * 40}"
    result = resolve_advisory_fixes(ctx, [_target(first, second)])
    report = _report(ctx, result)
    assert report.targets[0].fix_commit is None
    assert report.evidence[-1].source_kind == "aggregate"
    assert report.evidence[-1].status == "ambiguous"


@pytest.mark.parametrize(
    "url",
    [
        f"https://gitee.com/other/{REPO}/pulls/1",
        f"https://example.com/openharmony/{REPO}/pulls/1",
        f"https://gitee.com/openharmony/{REPO}/commit/abc1234",
        "file:///etc/passwd",
    ],
)
def test_unsupported_or_weak_urls_are_rejected_without_network(ctx, url):
    result = resolve_advisory_fixes(ctx, [_target(url)])
    evidence = _report(ctx, result).evidence[0]
    assert evidence.status == "rejected"
    assert evidence.selected_commit is None


def test_cross_repository_url_is_rejected(ctx):
    url = f"https://gitee.com/openharmony/other_repo/commit/{'a' * 40}"
    evidence = _report(ctx, resolve_advisory_fixes(ctx, [_target(url)])).evidence[0]
    assert evidence.provider == "gitee"
    assert "不一致" in evidence.detail


def test_api_base_repository_mismatch_is_rejected(ctx):
    api = f"https://api.github.com/repos/openharmony/{REPO}/pulls/42"
    fetch = _json_fetch(
        {
            api: {
                "merged": True,
                "merge_commit_sha": "a" * 40,
                "base": {"repo": {"full_name": "openharmony/other_repo"}},
            }
        }
    )
    evidence = _report(
        ctx, resolve_advisory_fixes(ctx, [_target(GITHUB_PR)], fetcher=fetch)
    ).evidence[0]
    assert evidence.status == "rejected"


def test_network_failure_is_a_degradation_not_batch_failure(ctx):
    def fail(*_args):
        raise URLError("offline")

    result = resolve_advisory_fixes(ctx, [_target(GITEE_PR)], fetcher=fail)
    assert _report(ctx, result).evidence[0].status == "failed"
    assert result.degradations[0].fallback == "fix_commit_unknown"


def test_only_merged_responses_are_reused_from_cache(ctx):
    commit = "f" * 40
    api = f"https://api.github.com/repos/openharmony/{REPO}/pulls/42"
    calls: list[str] = []
    fetch = _json_fetch(
        {
            api: {
                "merged": True,
                "merge_commit_sha": commit,
                "base": {"repo": {"full_name": f"openharmony/{REPO}"}},
            }
        },
        calls,
    )
    first = resolve_advisory_fixes(ctx, [_target(GITHUB_PR)], fetcher=fetch)

    def offline(*_args):
        raise AssertionError("merged response should come from cache")

    second = resolve_advisory_fixes(ctx, [_target(GITHUB_PR)], fetcher=offline)
    assert calls == [api]
    assert first.artifacts == second.artifacts
    assert second.metrics.extra["cache_hits"] == 1


def test_unmerged_response_is_not_cached(ctx):
    api = f"https://api.github.com/repos/openharmony/{REPO}/pulls/42"
    calls: list[str] = []
    fetch = _json_fetch(
        {
            api: {
                "merged": False,
                "merge_commit_sha": "a" * 40,
                "base": {"repo": {"full_name": f"openharmony/{REPO}"}},
            }
        },
        calls,
    )
    resolve_advisory_fixes(ctx, [_target(GITHUB_PR)], fetcher=fetch)
    resolve_advisory_fixes(ctx, [_target(GITHUB_PR)], fetcher=fetch)
    assert calls == [api, api]


def test_existing_commit_without_url_is_not_treated_as_evidence(ctx):
    result = resolve_advisory_fixes(ctx, [_target(fix_commit="a" * 40)])
    report = _report(ctx, result)
    assert report.targets[0].fix_commit is None
    assert report.evidence[0].source_kind == "aggregate"


def test_existing_commit_conflicting_with_url_is_not_silently_overwritten(ctx):
    evidence_commit = "a" * 40
    existing_commit = "b" * 40
    url = f"https://gitee.com/openharmony/{REPO}/commit/{evidence_commit}"
    result = resolve_advisory_fixes(ctx, [_target(url, fix_commit=existing_commit)])
    report = _report(ctx, result)
    assert report.targets[0].fix_commit is None
    assert report.evidence[-1].status == "ambiguous"
    assert report.evidence[-1].commit_candidates == [evidence_commit, existing_commit]


def test_load_targets_accepts_raw_and_typed_artifacts(tmp_path: Path):
    target = _target(f"https://gitee.com/openharmony/{REPO}/commit/{'a' * 40}")
    raw = tmp_path / "raw.json"
    raw.write_text(json.dumps([target.model_dump(mode="json")]), encoding="utf-8")
    typed = tmp_path / "typed.json"
    typed.write_text(
        json.dumps(
            {
                "_model": "AdvisoryCorpus",
                "_kind": "advisory_corpus",
                "data": {"targets": [target.model_dump(mode="json")]},
            }
        ),
        encoding="utf-8",
    )
    assert load_targets(raw) == load_targets(typed) == [target]


def test_load_targets_rejects_empty_or_malformed_input(tmp_path: Path):
    path = tmp_path / "targets.json"
    path.write_text("[]", encoding="utf-8")
    with pytest.raises(ValueError, match="非空"):
        load_targets(path)
    path.write_text("not-json", encoding="utf-8")
    with pytest.raises(ValueError, match="无法读取"):
        load_targets(path)


# ============================================================ gitcode.com
#
# 真实语料实测：364 条修复链接里 **119 条在 gitcode.com**，此前被
# "只支持 GitHub/Gitee" 100% 拒绝，58 个目标的修复链接**全是** gitcode。
# 而同层的 ``advisory.py::_url_repo`` 一直认得 gitcode —— 同层口径分裂。
#
# gitcode 跑的是 Gitee 兼容的 API v5（实测 ``/api/v5/repos/.../pulls/<n>``
# 返回 200），``merge_commit_sha`` 同样为 null，所以这一组与 gitee 那组同构。

GITCODE_PR = f"https://gitcode.com/openharmony/{REPO}/pull/8667"
GITCODE_API = f"https://gitcode.com/api/v5/repos/openharmony/{REPO}/pulls/8667"
GITEE_API = f"https://gitee.com/api/v5/repos/openharmony/{REPO}/pulls/2140"
_MERGED = {"state": "merged", "merged_at": "2025-04-23T20:24:15+08:00"}


@pytest.mark.parametrize(
    "url",
    [
        f"https://gitcode.com/openharmony/{REPO}/pull/8667",  # 公告里最多（110 条）
        f"https://gitcode.com/openharmony/{REPO}/pulls/8667",
        f"https://gitcode.com/openharmony/{REPO}/merge_requests/8667",  # GitLab 血统
    ],
)
def test_gitcode_pr_paths_all_reach_the_same_api(ctx, url):
    """★ 三种路径写法必须都落到同一个 ``/pulls/<n>`` API 上。

    公告里 ``/pull/`` 是主流，但 ``/merge_requests/`` 也真出现了 9 条；
    只认一种会让那批重新变成"没查"。
    """
    commit = "c" * 40
    fetch = _json_fetch(
        {GITCODE_API: _MERGED, f"{GITCODE_API}/commits": [{"sha": commit}]}
    )
    report = _report(ctx, resolve_advisory_fixes(ctx, [_target(url)], fetcher=fetch))
    evidence = report.evidence[0]
    assert evidence.provider == "gitcode"
    assert evidence.pull_number == 8667
    assert evidence.api_urls == [GITCODE_API, f"{GITCODE_API}/commits"]
    assert report.targets[0].fix_commit == commit


def test_gitcode_full_commit_url_needs_no_network(ctx):
    commit = "a" * 40

    def fail_fetch(*_args):
        raise AssertionError("direct commit must not use the network")

    result = resolve_advisory_fixes(
        ctx,
        [_target(f"https://gitcode.com/openharmony/{REPO}/commit/{commit}")],
        fetcher=fail_fetch,
    )
    report = _report(ctx, result)
    assert report.targets[0].fix_commit == commit
    assert report.evidence[0].provider == "gitcode"


def test_gitcode_closed_but_unmerged_pr_is_not_merged(ctx):
    """``state == "closed"`` 是关掉了、没合。实测 arkui_ace_engine/pulls/83764 如此。

    把 gitee 那句 ``state == "merged"`` 的判断原样漏掉，就会把这种 PR 当成已合并，
    再去读它的 head SHA 当修复提交——那正好是本模块开篇声明绝不做的事。
    """
    fetch = _json_fetch({GITCODE_API: {"state": "closed", "merged_at": ""}})
    evidence = _report(
        ctx, resolve_advisory_fixes(ctx, [_target(GITCODE_PR)], fetcher=fetch)
    ).evidence[0]
    assert evidence.status == "unmerged"
    assert evidence.selected_commit is None


def test_gitcode_multi_commit_fallback_is_ambiguous(ctx):
    fetch = _json_fetch(
        {
            GITCODE_API: {"state": "merged"},
            f"{GITCODE_API}/commits": [{"sha": "d" * 40}, {"sha": "e" * 40}],
        }
    )
    report = _report(
        ctx, resolve_advisory_fixes(ctx, [_target(GITCODE_PR)], fetcher=fetch)
    )
    assert report.targets[0].fix_commit is None
    assert report.evidence[0].status == "ambiguous"
    assert report.evidence[0].commit_candidates == ["d" * 40, "e" * 40]


def test_gitee_token_is_never_sent_to_gitcode(ctx, monkeypatch):
    """★ 凭据不串用：Gitee 的 token 属于另一个平台，不许发给 gitcode。

    接 gitcode 时最容易留下的口子就是 ``_headers`` 里那个 ``elif`` ——
    它会静默把 Gitee 凭据发到第三方站点。这里断言的是"整份 headers 里
    没有那个秘密"，不是"没有 Authorization 头"。
    """
    monkeypatch.setenv("GITEE_TOKEN", "gitee-secret")
    monkeypatch.setenv("GITHUB_TOKEN", "github-secret")
    seen: dict[str, dict[str, str]] = {}

    def fetch(url: str, headers, timeout: float) -> bytes:
        assert timeout > 0
        seen[url] = dict(headers)
        payload = _MERGED if url == GITCODE_API else [{"sha": "c" * 40}]
        return json.dumps(payload).encode()

    resolve_advisory_fixes(ctx, [_target(GITCODE_PR)], fetcher=fetch)
    assert f"{GITCODE_API}/commits" in seen, "两条请求都要发出去"
    assert "gitee-secret" not in json.dumps(seen)
    assert "github-secret" not in json.dumps(seen)
    assert "Authorization" not in seen[GITCODE_API]


def test_gitee_still_gets_its_own_token(ctx, monkeypatch):
    """反向护栏：别为了修 gitcode 把 gitee 的凭据一起弄丢（那会退回匿名限流）。"""
    monkeypatch.setenv("GITEE_TOKEN", "gitee-secret")
    seen: dict[str, dict[str, str]] = {}

    def fetch(url: str, headers, timeout: float) -> bytes:
        assert timeout > 0
        seen[url] = dict(headers)
        payload = {"state": "merged"} if url == GITEE_API else [{"sha": "c" * 40}]
        return json.dumps(payload).encode()

    resolve_advisory_fixes(ctx, [_target(GITEE_PR)], fetcher=fetch)
    assert seen[GITEE_API].get("Authorization") == "token gitee-secret"


# ---------------------------------------------------------------------------
# 限流：2026-10-08 实测 —— 105 条无间隔 gitcode 请求把本机打成全端点 429
# ---------------------------------------------------------------------------
#
# 这一组守的是**诊断的可分辨性**：429 与"链接不行"必须在产物里分得开。
# 混成同一个 ``failed`` 时，"本轮被限流"会被读成"这些链接解析不出来"，
# 于是 87 这个数字会被当成解析能力的上限——那正是要防的误读。


def _gitcode_target(repo: str, number: int) -> SecurityTarget:
    return SecurityTarget(
        cve_id=f"CVE-2026-{number:04d}",
        repo=repo,
        affected_versions=["v5.0"],
        fix_urls=[f"https://gitcode.com/openharmony/{repo}/pull/{number}"],
    )


def _http_429(url: str, *, retry_after: str | None = None) -> HTTPError:
    headers = {"Retry-After": retry_after} if retry_after else {}
    return HTTPError(url, 429, "Too Many Requests", headers, None)


def _assert_our_request(headers, timeout: float) -> None:
    """每个假 fetcher 都要确认拿到的是本项目发出的请求，顺带用掉这两个参数。"""
    assert headers["User-Agent"].startswith("ohos-audit/")
    assert timeout > 0


def _raising_429(calls: list[str]):
    def fetch(url, headers, timeout):
        _assert_our_request(headers, timeout)
        calls.append(url)
        raise _http_429(url)

    return fetch


def test_429_is_rate_limited_not_failed(ctx):
    """★ 429 必须是具名的 ``rate_limited``，且降级名与"查不出来"分开。"""
    result = resolve_advisory_fixes(
        ctx, [_target(GITCODE_PR)], fetcher=_raising_429([])
    )
    evidence = _report(ctx, result).evidence[0]
    assert evidence.status == "rate_limited"
    assert result.degradations[0].fallback == "fix_commit_rate_limited"
    assert result.degradations[0].fallback != "fix_commit_unknown"
    assert result.metrics.extra["rate_limited"] == 1


def test_other_http_errors_stay_failed(ctx):
    """反向护栏：别把 429 的标签贴到所有网络错误上。"""

    def fetch(url, headers, timeout):
        _assert_our_request(headers, timeout)
        raise HTTPError(url, 500, "Server Error", {}, None)

    result = resolve_advisory_fixes(ctx, [_target(GITCODE_PR)], fetcher=fetch)
    assert _report(ctx, result).evidence[0].status == "failed"
    assert result.degradations[0].fallback == "fix_commit_unknown"
    assert result.metrics.extra["rate_limited"] == 0


def test_sustained_429_trips_the_circuit_breaker(ctx):
    """★ 连续 3 条被限流后不再发请求：冷却期里重试只是把 5 分钟拖成几十分钟。"""
    calls: list[str] = []
    targets = [_gitcode_target(f"repo_{index}", 1000 + index) for index in range(5)]
    result = resolve_advisory_fixes(ctx, targets, fetcher=_raising_429(calls))
    report = _report(ctx, result)

    assert len(calls) == 3, f"熔断后不应再发请求，实际发了 {len(calls)} 条"
    assert {item.status for item in report.evidence} == {"rate_limited"}
    assert result.metrics.extra["rate_limited"] == 5
    assert result.metrics.extra["cooling_providers"] == 1
    assert {item.provider for item in report.evidence} == {"gitcode"}
    assert all(target.fix_commit is None for target in report.targets)
    # 熔断的那两条要说明"没查过"，不能读成"查了不行"。
    for item in report.evidence[3:]:
        assert "未经查询" in item.detail


def test_a_success_resets_the_rate_limit_counter(ctx):
    """成功一次就说明限流是暂时的，计数清零，不熔断。"""
    calls: list[str] = []
    ok_url = "https://gitcode.com/api/v5/repos/openharmony/repo_2/pulls/1002"

    def fetch(url, headers, timeout):
        _assert_our_request(headers, timeout)
        calls.append(url)
        if url == ok_url:
            return json.dumps({"state": "merged"}).encode()
        if url == f"{ok_url}/commits":
            return json.dumps([{"sha": "c" * 40}]).encode()
        raise _http_429(url)

    targets = [_gitcode_target(f"repo_{index}", 1000 + index) for index in range(5)]
    result = resolve_advisory_fixes(ctx, targets, fetcher=fetch)
    report = _report(ctx, result)

    assert result.metrics.extra["cooling_providers"] == 0
    assert report.targets[2].fix_commit == "c" * 40
    assert [item.status for item in report.evidence] == [
        "rate_limited",
        "rate_limited",
        "resolved",
        "rate_limited",
        "rate_limited",
    ]


def test_pacer_spaces_real_requests():
    """节流器真的会等，而且可以被关掉（0 间隔）。"""
    pacer = pr_resolver._Pacer(0.05)
    pacer.wait()
    started = time.monotonic()
    pacer.wait()
    assert time.monotonic() - started >= 0.04
    assert pr_resolver._Pacer(0.0)._min_interval_s == 0.0


def test_http_get_retries_429_with_exponential_backoff(monkeypatch):
    """429 在**网络层**重试；退避后仍失败才抛出，由调用方记成 rate_limited。"""
    attempts: list[str] = []
    sleeps: list[float] = []

    def fake_urlopen(request, timeout=None, context=None):
        assert timeout and timeout > 0, "超时必须传到底层"
        assert context is None, "Linux 上不走 truststore 分支"
        attempts.append(request.full_url)
        raise _http_429(request.full_url)

    monkeypatch.setattr(pr_resolver, "urlopen", fake_urlopen)
    monkeypatch.setattr(pr_resolver, "_PACER", pr_resolver._Pacer(0.0))
    monkeypatch.setattr(time, "sleep", sleeps.append)

    with pytest.raises(HTTPError) as caught:
        pr_resolver._http_get("https://gitcode.com/api/v5/probe", {}, 5.0)

    assert caught.value.code == 429
    assert len(attempts) == pr_resolver._RATE_LIMIT_RETRIES + 1
    assert sleeps == [5.0, 10.0], "退避应指数增长"


def test_http_get_honours_retry_after_and_skips_retry_for_others(monkeypatch):
    sleeps: list[float] = []
    attempts: list[str] = []

    def throttled(request, timeout=None, context=None):
        assert timeout and context is None
        attempts.append(request.full_url)
        raise _http_429(request.full_url, retry_after="7")

    monkeypatch.setattr(pr_resolver, "urlopen", throttled)
    monkeypatch.setattr(pr_resolver, "_PACER", pr_resolver._Pacer(0.0))
    monkeypatch.setattr(time, "sleep", sleeps.append)
    with pytest.raises(HTTPError):
        pr_resolver._http_get("https://gitcode.com/api/v5/probe", {}, 5.0)
    assert sleeps == [7.0, 7.0], "有 Retry-After 时按它退避"

    attempts.clear()
    sleeps.clear()

    def broken(request, timeout=None, context=None):
        assert timeout and context is None
        attempts.append(request.full_url)
        raise HTTPError(request.full_url, 404, "Not Found", {}, None)

    monkeypatch.setattr(pr_resolver, "urlopen", broken)
    with pytest.raises(HTTPError):
        pr_resolver._http_get("https://gitcode.com/api/v5/probe", {}, 5.0)
    assert len(attempts) == 1, "非 429 不该重试"
    assert sleeps == []


@pytest.mark.slow
def test_official_gitee_pr_acceptance(ctx):
    if not os.environ.get("OHOS_LIVE_PR_TEST"):
        pytest.skip("设置 OHOS_LIVE_PR_TEST=1 后运行真实 Gitee API 验收")
    result = resolve_advisory_fixes(
        ctx, [_target(GITEE_PR)], refresh=True, timeout_s=20
    )
    report = _report(ctx, result)
    assert report.targets[0].fix_commit == "319168676be4b58127e49b38fa96703991c5a203"
    assert report.evidence[0].status == "resolved"
