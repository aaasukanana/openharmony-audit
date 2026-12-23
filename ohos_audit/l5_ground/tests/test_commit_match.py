"""Tests for deterministic L5 finding-to-commit evidence."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from ohos_audit.core import (
    BudgetExceeded,
    Config,
    Finding,
    Loc,
    ScriptedLLM,
    SecurityTarget,
)
from ohos_audit.l5_ground.branches import _git_executable
from ohos_audit.l5_ground.classify import classify, prefilter
from ohos_audit.l5_ground.commit_match import (
    CommitMatchError,
    _added_guards,
    load_findings,
    match_commit_history,
    match_commits,
    match_finding_commits,
)
from ohos_audit.l5_ground.cve_map import build_map, lookup
from ohos_audit.l5_ground.feature import extract_feature, generalize
from ohos_audit.l5_ground.schema import CommitCandidate, CommitMatchReport

REPO = "communication_dsoftbus"


def _git(repo: Path, *args: str) -> str:
    result = subprocess.run(
        [_git_executable(), "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    return result.stdout.strip()


def _commit(repo: Path, message: str, content: str) -> str:
    source = repo / "src" / "stub.cpp"
    source.parent.mkdir(exist_ok=True)
    source.write_text(content, encoding="utf-8")
    _git(repo, "add", "src/stub.cpp")
    _git(repo, "commit", "-m", message)
    return _git(repo, "rev-parse", "HEAD")


@pytest.fixture
def history(tmp_path: Path) -> tuple[Path, str, str]:
    repo = tmp_path / REPO
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Matcher Test")
    _git(repo, "config", "user.email", "matcher@example.invalid")
    introduced = _commit(
        repo,
        "add parcel copy",
        "void Copy(char *out, char *in, int len) {\n  memcpy(out, in, len);\n}\n",
    )
    fixed = _commit(
        repo,
        "harden bounds validation",
        "void Copy(char *out, char *in, int len) {\n"
        "  if (len <= 0 || len > MAX_LEN) return;\n"
        "  memcpy(out, in, len);\n}\n",
    )
    return repo, introduced, fixed


def _finding(repo: str = REPO) -> Finding:
    loc = Loc(
        file="src/stub.cpp",
        line=3,
        func="SoftBusStub::Copy",
        code="memcpy(buffer, parcel.ReadBuffer(), len);",
    )
    return Finding(
        finding_id="finding-1",
        repo=repo,
        query_id="OHOS-IPC-002",
        cwe="CWE-787",
        source=loc,
        sink=loc,
    )


def test_feature_uses_callable_symbols_not_receiver_variables() -> None:
    feature = extract_feature(_finding())
    assert feature == "ReadBuffer|memcpy"
    assert generalize(feature) == ["ReadBuffer", "memcpy"]
    assert "buffer" not in feature


def test_c_null_check_is_recognised_as_a_guard() -> None:
    """``NULL`` 是 C 里唯一的空指针拼法，不能只认 ``nullptr``。

    这是实测出来的缺口，不是假想：mksh CVE-2025-25218 的修复（467a83e）在
    ``exec.c`` 的 ``findcom`` 里只加了 ``if (name == NULL) return NULL;``，
    旧正则判定"这段 diff 没加守卫"，于是那条修复提交整条落选，L5 拿不到
    可接地的候选。语料是纯 C（``.c``），``nullptr`` 一次都不会出现。
    """
    assert _added_guards("+\tif (name == NULL) {\n") == ["if (name == NULL) {"]
    assert _added_guards("+\tif (buf == null) return;\n") == ["if (buf == null) return;"]
    # ``nullptr`` 仍然算；两个词条并存不该互相挤掉。
    assert _added_guards("+\tif (p != nullptr) return;\n") == [
        "if (p != nullptr) return;"
    ]


def test_search_finds_introduction_and_unchanged_sink_guard(ctx, history) -> None:
    repo, introduced, fixed = history
    candidates = match_finding_commits(ctx, repo, _finding(), feature="memcpy")
    by_commit = {candidate.commit: candidate for candidate in candidates}

    assert introduced in by_commit
    assert fixed in by_commit
    assert by_commit[fixed].added_guards == ["if (len <= 0 || len > MAX_LEN) return;"]
    assert by_commit[fixed].touched_files == ["src/stub.cpp"]
    assert "if (len <= 0 || len > MAX_LEN)" in by_commit[fixed].diff_excerpt
    assert "memcpy(out, in, len)" in by_commit[fixed].diff_excerpt
    assert all(len(commit) == 40 for commit in by_commit)


def test_searches_commits_reachable_only_from_another_ref(ctx, history) -> None:
    repo, _, fixed = history
    _git(repo, "switch", "-c", "maintenance", f"{fixed}^")
    branch_fix = _commit(
        repo,
        "security check",
        "void Copy(char *out, char *in, int len) {\n"
        "  if (len > MAX_LEN) return;\n  memcpy(out, in, len);\n}\n",
    )
    _git(repo, "switch", "main")

    commits = {
        item.commit for item in match_commits(ctx, str(repo), "memcpy", "src/stub.cpp")
    }
    assert branch_fix in commits


def test_path_traversal_is_rejected(ctx, history) -> None:
    repo, _, _ = history
    with pytest.raises(CommitMatchError, match="不安全"):
        match_commits(ctx, str(repo), "memcpy", "../outside.cpp")


def test_batch_records_unknown_instead_of_inventing_match(ctx, history) -> None:
    repo, _, _ = history
    result = match_commit_history(ctx, repo, [_finding(repo="another_repo")])
    report = ctx.store.get_json(
        result.artifacts["commit_match_report"], CommitMatchReport
    )
    assert report.matches[0].status == "failed"
    assert result.degradations[0].fallback == "commit_candidate_unknown"


def test_load_findings_accepts_typed_artifact_and_rejects_duplicates(
    tmp_path: Path,
) -> None:
    item = _finding().model_dump(mode="json")
    artifact = tmp_path / "findings.json"
    artifact.write_text(
        json.dumps({"_model": "Findings", "data": {"items": [item]}}),
        encoding="utf-8",
    )
    assert load_findings(artifact) == [_finding()]
    artifact.write_text(json.dumps([item, item]), encoding="utf-8")
    with pytest.raises(ValueError, match="唯一"):
        load_findings(artifact)


def test_prefilter_ranks_but_does_not_make_final_decision() -> None:
    likely = CommitCandidate(
        repo=REPO,
        commit="a" * 40,
        subject="harden bounds validation",
        added_guards=["if (len > MAX_LEN) return;"],
    )
    neutral = CommitCandidate(repo=REPO, commit="b" * 40, subject="format code")
    assert prefilter([likely, neutral]) == [
        likely.model_copy(update={"confidence": 0.55})
    ]
    assert prefilter([likely])[0].is_security_fix is None


def _classifiable() -> CommitCandidate:
    return CommitCandidate(
        repo=REPO,
        commit="a" * 40,
        subject="harden bounds validation",
        touched_files=["src/stub.cpp"],
        added_guards=["if (len > MAX_LEN) return;"],
        matched_feature="memcpy",
        diff_excerpt="+ if (len > MAX_LEN) return;\n  memcpy(out, in, len);",
    )


@pytest.mark.parametrize(
    ("probability", "expected"),
    [(0.9, True), (0.5, None), (0.1, False)],
)
def test_classify_applies_deterministic_three_state_thresholds(
    ctx, probability: float, expected: bool | None
) -> None:
    llm = ScriptedLLM(
        default=json.dumps(
            {
                "security_fix_probability": probability,
                "reasoning": "A length guard was added next to the sink.",
                "evidence_lines": ["if (len > MAX_LEN) return;"],
            }
        )
    )
    result = classify(ctx, [_classifiable()], llm)

    assert result[0].is_security_fix is expected
    assert result[0].confidence == probability
    assert result[0].classification_evidence == ["if (len > MAX_LEN) return;"]
    assert len(llm.calls) == 1
    assert "CVE identifiers" not in llm.calls[0]


def test_classify_rejects_hallucinated_evidence(ctx) -> None:
    llm = ScriptedLLM(
        default=json.dumps(
            {
                "security_fix_probability": 0.99,
                "reasoning": "Claims an access-token check.",
                "evidence_lines": ["VerifyAccessToken(token);"],
            }
        )
    )
    result = classify(ctx, [_classifiable()], llm)
    assert result[0].is_security_fix is None
    assert result[0].classification_evidence == []
    assert "未提供可在候选证据中核验" in result[0].classification_reason


def test_classify_model_failure_is_explicit_unknown(ctx) -> None:
    result = classify(ctx, [_classifiable()], ScriptedLLM())
    assert result[0].is_security_fix is None
    assert "模型分类失败" in result[0].classification_reason
    assert ctx.degradations.items[-1].fallback == "commit_classification_unknown"


def test_classify_does_not_swallow_budget_fuse(ctx) -> None:
    class ExhaustedLLM:
        model_id = "budget-test"

        def complete(self, prompt: str, *, system: str = "") -> str:  # noqa: ARG002
            raise BudgetExceeded("budget exhausted")

        def complete_structured(self, *_args, **_kwargs):  # noqa: ANN002, ANN003
            raise BudgetExceeded("budget exhausted")

    with pytest.raises(BudgetExceeded, match="budget exhausted"):
        classify(ctx, [_classifiable()], ExhaustedLLM())


def test_classify_drops_neutral_candidates_before_llm(ctx) -> None:
    neutral = CommitCandidate(repo=REPO, commit="b" * 40, subject="format code")
    llm = ScriptedLLM()
    assert classify(ctx, [neutral], llm) == []
    assert llm.calls == []


def test_l5_commit_thresholds_cannot_overlap() -> None:
    with pytest.raises(ValueError, match="拒绝阈值必须小于确认阈值"):
        Config(l5={"commit_reject_threshold": 0.5, "commit_security_threshold": 0.5})


def test_cve_map_requires_advisory_backing_and_full_hash() -> None:
    commit = "a" * 40
    mapping = build_map(
        [
            SecurityTarget(
                cve_id="CVE-2023-0035",
                repo=REPO,
                fix_commit=commit,
                fix_urls=["https://example.invalid/fix"],
            ),
            SecurityTarget(cve_id="CVE-2023-9999", repo=REPO, fix_commit="b" * 40),
        ]
    )
    cve, evidence = lookup(commit.upper(), mapping)
    assert cve == "CVE-2023-0035"
    assert evidence.commit_hash == commit
    assert evidence.is_backed()
    assert lookup("b" * 40, mapping)[0] is None
    assert not lookup("short", mapping)[1].is_backed()


def test_cve_map_rejects_conflicting_identity() -> None:
    commit = "a" * 40
    targets = [
        SecurityTarget(
            cve_id=cve,
            repo=REPO,
            fix_commit=commit,
            fix_urls=[f"https://example.invalid/{cve}"],
        )
        for cve in ("CVE-2023-0035", "CVE-2023-9999")
    ]
    with pytest.raises(ValueError, match="同时映射"):
        build_map(targets)
