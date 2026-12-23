"""tests_metrics 的夹具。

本目录刻意放在**包外**（``PROJ/tests_metrics/``，不是 ``PKG/tests_metrics/``），
这样它不进入 ``ohos_audit/<layer>/tests/`` 的层计数，逐层基线（219/41/68/104/40/101/135/22/29/24）
保持可比。

包根 ``ohos_audit/conftest.py`` 不是本目录的祖先（它在 ``ohos_audit/ohos_audit/`` 下），
所以这里自带一份等效夹具。

纪律：<b>这些测试按 ARCHITECTURE_DETAILED.md 的指标断言，不按现状断言。</b>
失败 = 该条文档指标未达标，不是测试写错了。
"""

from __future__ import annotations

from pathlib import Path

import pytest

from ohos_audit.core import (
    ArtifactStore,
    Config,
    RunContext,
    StepContext,
    Workspace,
)


@pytest.fixture
def cfg() -> Config:
    return Config()


@pytest.fixture
def ws(tmp_path: Path) -> Workspace:
    return Workspace.create(tmp_path, run_id="metrics-run")


@pytest.fixture
def store(ws: Workspace) -> ArtifactStore:
    return ArtifactStore(ws)


@pytest.fixture
def run_ctx(cfg: Config) -> RunContext:
    return RunContext(
        repos=["communication_dsoftbus"],
        branch="master",
        targets=["arm64"],
        config_hash=cfg.stable_hash(),
    )


@pytest.fixture
def ctx(cfg: Config, run_ctx: RunContext, ws: Workspace) -> StepContext:
    return StepContext.create(cfg, run_ctx, ws)
