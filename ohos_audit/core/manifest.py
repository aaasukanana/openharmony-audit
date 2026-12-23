"""运行清单 —— 复现性的证据。

第一性：赛题要求 PoC"稳定、可复现"，工具本身也应可复现。
而"可复现"的前提是<b>能说清上次跑的是什么</b>：
模型版本、prompt 版本、工具版本、配置内容，一个都不能少。

没有 manifest 时，两个月后回来看一份跑失败的记录，
你不知道是代码改了、prompt 改了、还是 CodeQL 升级了。
"""

from __future__ import annotations

import platform
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from .artifacts import Workspace
from .config import Config
from .schemas import RunContext

MANIFEST_NAME = "run_manifest.json"


class ToolVersion(BaseModel):
    """一个外部工具的版本。"""

    model_config = ConfigDict(extra="ignore")

    name: str
    version: str = "unknown"
    path: str = ""
    present: bool = False


class RunManifest(BaseModel):
    """一次运行的完整版本快照。"""

    model_config = ConfigDict(extra="ignore")

    run_id: str
    started_at: str
    finished_at: str | None = None
    status: str = "running"

    # 环境
    python_version: str = ""
    platform: str = ""

    # 配置
    config_hash: str = ""
    config_snapshot: dict[str, Any] = Field(default_factory=dict)

    # 本次跑什么
    repos: list[str] = Field(default_factory=list)
    branch: str = ""
    targets: list[str] = Field(default_factory=list)

    # 工具与模型
    tools: list[ToolVersion] = Field(default_factory=list)
    models: dict[str, str] = Field(default_factory=dict)
    prompt_hashes: dict[str, str] = Field(default_factory=dict)

    # 汇总（跑完回填）
    findings_total: int = 0
    poc_verified: int = 0
    #: 降级总账由 :func:`ohos_audit.core.tally_degradations` 统一算出，
    #: 并拆成"接线降级"（某层产物没送达下游）与"各层降级"两栏。
    #: 只报总数时，缺工具链环境里的几十条接线条目会把层业务降级淹没。
    degradations_total: int = 0
    degradations_wiring: int = 0
    degradations_layers: int = 0
    peak_rss_mb: float = 0.0


#: 需要记录版本的外部工具。
#: 第一性：这些都是<b>会影响分析结果</b>的工具，版本必须进 artifact 缓存 key。
#: 少记一个，就会出现"缓存命中了但结果是旧版本的"。
TRACKED_TOOLS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("codeql", ("codeql", "--version")),
    ("semgrep", ("semgrep", "--version")),
    ("clang-tidy", ("clang-tidy", "--version")),
    ("ninja", ("ninja", "--version")),
    ("git", ("git", "--version")),
    ("podman", ("podman", "--version")),
    ("docker", ("docker", "--version")),
)


def probe_tools() -> list[ToolVersion]:
    """探测外部工具版本。

    第一性：<b>探测不到不报错，只标记 present=False</b>。
    开发机上没装 podman 是常态，不该因此让整个流水线起不来；
    真正需要它的那一步自然会失败，并且带着清晰的错误。
    """
    out: list[ToolVersion] = []
    for name, cmd in TRACKED_TOOLS:
        tool = ToolVersion(name=name)
        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True, timeout=10, check=False
            )
            text = (proc.stdout or proc.stderr or "").strip()
            if proc.returncode == 0 and text:
                tool.present = True
                tool.version = text.splitlines()[0][:120]
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
            pass
        out.append(tool)
    return out


def build_manifest(
    ctx_run: RunContext,
    cfg: Config,
    workspace: Workspace,
    *,
    models: dict[str, str] | None = None,
) -> RunManifest:
    """在流水线启动时构造 manifest。"""
    return RunManifest(
        run_id=workspace.run_id,
        started_at=datetime.now(UTC).isoformat(),
        python_version=sys.version.split()[0],
        platform=f"{platform.system()} {platform.release()} ({platform.machine()})",
        config_hash=cfg.stable_hash(),
        config_snapshot=cfg.model_dump(mode="json"),
        repos=ctx_run.repos,
        branch=ctx_run.branch,
        targets=ctx_run.targets,
        tools=probe_tools(),
        models=models or {},
    )


def save_manifest(manifest: RunManifest, workspace: Workspace) -> Path:
    path = workspace.run_dir / MANIFEST_NAME
    path.write_text(
        manifest.model_dump_json(indent=2, exclude_none=False), encoding="utf-8"
    )
    return path


def load_manifest(workspace: Workspace) -> RunManifest:
    path = workspace.run_dir / MANIFEST_NAME
    return RunManifest.model_validate_json(path.read_text(encoding="utf-8"))
