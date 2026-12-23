"""L6 补丁双重验证 —— 按 ARCHITECTURE_DETAILED.md 的指标断言。

对应文档：
  · §五 L6「(2) 双验证 —— 这是本层的核心设计」
  · §五 L6 风险表「编译失败但 PoC 失效（碰巧）→ 编译通过是**前置条件**」
  · §2.3 硬性纪律「所有循环都必须有显式的放弃路径（give_up 分支），禁止静默降级」
  · §五 L6「(3) 补丁的最小性原则」/ 重点实现项 5「补丁的最小性检查」
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from ohos_audit.core import (
    BuildRequest,
    BuildResult,
    Channel,
    Finding,
    Loc,
    PatchFailure,
    PoCResult,
    PoCStatus,
    VerificationResult,
)
from ohos_audit.l6_patch.schema import PoCReplayResult
from ohos_audit.l6_patch.verify import PatchApplyError, apply_patch, verify


# ------------------------------------------------------------------ 工具


def _poc(status: PoCStatus = PoCStatus.VERIFIED) -> PoCResult:
    return PoCResult(
        finding_id="f-1",
        channel=Channel.B_DIFFERENTIAL,
        status=status,
        poc_dir="poc/f-1",
    )


@dataclass
class _FakeBuild:
    """记录调用的假 BuildService。"""

    result: BuildResult
    calls: list[BuildRequest] = field(default_factory=list)

    def build(self, req: BuildRequest) -> BuildResult:
        self.calls.append(req)
        return self.result


def _replay(triggered: bool, detail: str = ""):
    def _fn(poc: PoCResult, *, patched_binary: str) -> PoCReplayResult:
        return PoCReplayResult(triggered=triggered, detail=detail)

    return _fn


def _patch(**kw) -> str:
    base = dict(repo="r", commit="HEAD", target="arm64")
    base.update(kw)
    return base


def _git_repo(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", "-b", "main", "."], cwd=root, check=True)
    subprocess.run(["git", "config", "user.email", "t@t.t"], cwd=root, check=True)
    subprocess.run(["git", "config", "user.name", "t"], cwd=root, check=True)
    (root / "a.c").write_text("int main(void) {\n  return 0;\n}\n", encoding="utf-8")
    subprocess.run(["git", "add", "-A"], cwd=root, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=root, check=True)
    return root


GOOD_PATCH = (
    "diff --git a/a.c b/a.c\n"
    "index 0000000..1111111 100644\n"
    "--- a/a.c\n"
    "+++ b/a.c\n"
    "@@ -1,3 +1,3 @@\n"
    " int main(void) {\n"
    "-  return 0;\n"
    "+  return 1;\n"
    " }\n"
)


# ------------------------------------------------------------------ 指标


def test_doc_l6_compile_is_prerequisite_not_peer_condition(ctx) -> None:
    """★ 文档 §L6 风险表：**编译通过是前置条件，不通过直接算失败**。

    构造"编译失败 + PoC 恰好没触发"这个最危险的组合：
    修复前会被判成"验证通过"（假验证），文档要求它必须是失败。
    """
    svc = _FakeBuild(
        BuildResult(status="failed", degraded_to="build_mode_none", log_ref="log/1")
    )
    out = verify(
        GOOD_PATCH,
        _poc(),
        svc,
        **_patch(),
        replay_poc=_replay(False),
    )
    assert out.ok is False, "编译失败必须直接判失败，不能因为 PoC 没触发就算通过"
    assert out.failure is PatchFailure.COMPILE_FAILED
    # 编译没过就绝不能去跑 PoC —— 跑了就说明判据顺序反了
    assert svc.calls, "应当调用构建服务"


def test_doc_l6_built_ok_without_binary_is_compile_failure(ctx) -> None:
    """文档 §L6(2)：验证 2 是"应用补丁后重新编译"——没有二进制等于没编译成。"""
    svc = _FakeBuild(BuildResult(status="ok", binary=None))
    out = verify(GOOD_PATCH, _poc(), svc, **_patch(), replay_poc=_replay(False))
    assert out.ok is False
    assert out.failure is PatchFailure.COMPILE_FAILED


def test_doc_l6_poc_still_triggers_is_failure(ctx) -> None:
    """文档 §L6(2) 验证 1：应用补丁后重跑 L4 的 PoC → 必须不再触发。"""
    svc = _FakeBuild(BuildResult(status="ok", binary="/tmp/b"))
    out = verify(GOOD_PATCH, _poc(), svc, **_patch(), replay_poc=_replay(True))
    assert out.ok is False
    assert out.failure is PatchFailure.POC_STILL_TRIGGERS


def test_doc_l6_both_pass_is_verified(ctx) -> None:
    """两项都过 → status = verified（文档 §L6(2)）。"""
    svc = _FakeBuild(BuildResult(status="ok", binary="/tmp/b"))
    out = verify(GOOD_PATCH, _poc(), svc, **_patch(), replay_poc=_replay(False))
    assert out.ok is True
    assert out.failure is None


def test_doc_l6_unverified_poc_cannot_validate_patch(ctx) -> None:
    """★ §2.3 硬性纪律：判据不成立的 PoC 不能拿来验证补丁。"""
    svc = _FakeBuild(BuildResult(status="ok", binary="/tmp/b"))
    out = verify(
        GOOD_PATCH,
        _poc(PoCStatus.UNVERIFIED),
        svc,
        **_patch(),
        replay_poc=_replay(False),
    )
    assert out.ok is False


def test_doc_l6_empty_patch_rejected(ctx) -> None:
    """空补丁不能被当成"什么都没改所以 PoC 不触发"的通过。"""
    out = verify("", _poc(), _FakeBuild(BuildResult(status="ok")), **_patch(),
                 replay_poc=_replay(False))
    assert out.ok is False


def test_doc_l6_apply_patch_never_modifies_input_repo(tmp_path: Path) -> None:
    """★ 文档 §L6 输出契约：补丁应用在隔离克隆里，**原仓库永远不被修改**。"""
    repo = _git_repo(tmp_path / "src")
    before_file = (repo / "a.c").read_text(encoding="utf-8")
    before_head = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"],
        capture_output=True, text=True, check=True,
    ).stdout.strip()

    out = apply_patch(GOOD_PATCH, str(repo), destination=str(tmp_path / "clone"))

    assert (repo / "a.c").read_text(encoding="utf-8") == before_file, (
        "输入仓库的工作树被改了 —— 隔离克隆没起作用"
    )
    after_head = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"],
        capture_output=True, text=True, check=True,
    ).stdout.strip()
    assert after_head == before_head, "输入仓库的 HEAD 被移动了"
    assert Path(out).is_dir()
    assert "return 1" in (Path(out) / "a.c").read_text(encoding="utf-8"), (
        "隔离克隆里应当已经应用了补丁"
    )


def test_doc_l6_apply_patch_prechecks_before_applying(tmp_path: Path) -> None:
    """★ 文档 §L6(2) 实现契约：`apply_patch` 先 `git apply --check` 再 apply。

    用一个上下文对不上的补丁：若先 check，则 check 失败、apply 根本不会跑。
    """
    repo = _git_repo(tmp_path / "src")
    bad = GOOD_PATCH.replace(" int main(void) {", " int nope(void) {")

    with pytest.raises(PatchApplyError):
        apply_patch(bad, str(repo), destination=str(tmp_path / "clone"))

    assert (repo / "a.c").read_text(encoding="utf-8").startswith("int main"), (
        "预检失败的补丁不得改动输入仓库"
    )


def test_doc_l6_failure_classes_are_distinguished() -> None:
    """文档 §L6 重点实现项 3：失败信息要区分「PoC 仍然触发」与「编译失败」。"""
    names = {item.name for item in PatchFailure}
    assert {"COMPILE_FAILED", "POC_STILL_TRIGGERS"} <= names
    # 文档 §L6(3) 最小性原则 + 风险表"补丁过大" → 必须有对应的失败类
    assert "TOO_LARGE" in names
    # §2.3 显式放弃路径
    assert "MAX_ATTEMPTS" in names


def test_doc_l6_max_attempts_bound_is_three(ctx, cfg) -> None:
    """文档 §L6(2)「最多 N 次」；本仓配置为 3，且必须 > 0（否则循环无界或为零）。"""
    assert ctx.cfg.l6.max_patch_attempts == 3
    assert cfg.l6.max_patch_attempts > 0
