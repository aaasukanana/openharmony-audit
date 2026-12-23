"""全包的公共夹具。

放在包根而不是 tests/ 下：pytest 只会向上收集 conftest，
层自己的 tests/ 目录看不到 tests/conftest.py 里的夹具。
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
    build_manifest,
)


@pytest.fixture
def root(tmp_path: Path) -> Path:
    return tmp_path


@pytest.fixture
def ws(root: Path) -> Workspace:
    return Workspace.create(root, run_id="test-run")


@pytest.fixture
def store(ws: Workspace) -> ArtifactStore:
    return ArtifactStore(ws)


@pytest.fixture
def cfg() -> Config:
    return Config()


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


@pytest.fixture
def manifest(cfg: Config, run_ctx: RunContext, ws: Workspace):
    return build_manifest(run_ctx, cfg, ws)
