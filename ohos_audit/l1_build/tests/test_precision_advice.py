"""L1 tries a bounded, allowlisted precision build after the ordinary attempt."""
from types import SimpleNamespace

from ohos_audit.core import BuildResult, Config, TargetPlan
from ohos_audit.l1_build.main import _precision_retry, PRECISION_BUILD_PROMPT


def test_precision_advice_runs_existing_build_entry(tmp_path, monkeypatch):
    repos = tmp_path / "repos"
    root = repos / "repo"
    root.mkdir(parents=True)
    (root / "Build.sh").write_text("exit 0")
    calls = []

    class Model:
        def complete_structured(self, prompt, schema, **kwargs):
            assert "精度档" in prompt and "不要因为默认产品构建失败" in prompt
            return schema(command="sh Build.sh -r", reason="仓库有 Build.sh")

    monkeypatch.setattr("ohos_audit.core.build_llm", lambda *_: Model())
    ctx = SimpleNamespace(cfg=Config(), workspace=SimpleNamespace(repos=repos), run=SimpleNamespace(targets=["arm64"]), degradations=SimpleNamespace(record=lambda **kw: None))
    service = SimpleNamespace(build=lambda req: calls.append(req) or BuildResult(status="ok", poc_capable=True))
    plan = TargetPlan(repo="repo", priority_score=1.0, precision_tier=True)
    result = _precision_retry(ctx, service, plan)
    assert result.poc_capable and len(calls) == 1
    assert calls[0].tier == "precision" and calls[0].build_script == "sh Build.sh -r"


def test_precision_advice_rejects_unapproved_command(tmp_path, monkeypatch):
    repos = tmp_path / "repos"
    root = repos / "repo"
    root.mkdir(parents=True)
    (root / "Build.sh").write_text("exit 0")
    reasons = []

    class Model:
        def complete_structured(self, prompt, schema, **kwargs):
            return schema(command="sh Build.sh -r && echo wrong", reason="")

    monkeypatch.setattr("ohos_audit.core.build_llm", lambda *_: Model())
    ctx = SimpleNamespace(cfg=Config(), workspace=SimpleNamespace(repos=repos), run=SimpleNamespace(targets=["arm64"]), degradations=SimpleNamespace(record=lambda **kw: reasons.append(kw)))
    service = SimpleNamespace(build=lambda req: (_ for _ in ()).throw(AssertionError("must not build")))
    plan = TargetPlan(repo="repo", priority_score=1.0, precision_tier=True)
    assert _precision_retry(ctx, service, plan) is None
    assert reasons[0]["fallback"] == "precision_advice_rejected"
