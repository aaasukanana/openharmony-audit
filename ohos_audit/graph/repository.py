"""单仓输入：在独立工作目录检出，不修改用户的源仓。"""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from urllib.parse import urlsplit

from ohos_audit.core import Workspace


def validate_source(source: str) -> str:
    source = source.strip()
    if not source or source.startswith("-") or any(ord(c) < 32 for c in source):
        raise ValueError("请输入有效的 Git 仓库地址或本地路径")
    if "://" in source:
        url = urlsplit(source)
        if url.scheme not in {"https", "ssh"} or not url.hostname:
            raise ValueError("远程仓库仅支持 HTTPS 或 SSH 地址")
        if url.password or (url.scheme == "https" and url.username):
            raise ValueError("仓库地址请勿包含访问令牌；使用本机 Git 凭据")
    elif not re.fullmatch(r"[\w.-]+@[\w.-]+:[\w./-]+", source):
        path = Path(source).expanduser().resolve()
        if not path.is_dir():
            raise ValueError("本地源码仓库目录不存在")
        source = str(path)
    return source


def validate_run_id(run_id: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,99}", run_id):
        raise ValueError("run-id 仅支持字母、数字、下划线、连字符与点，长度不超过 100")
    return run_id


def _git(*args: str) -> str:
    try:
        result = subprocess.run(
            ["git", *args],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=300,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError(f"Git 操作失败：{type(exc).__name__}") from exc
    if result.returncode:
        raise ValueError(f"Git 操作失败：{result.stderr.strip()[-1200:]}")
    return result.stdout.strip()


def prepare_repository(
    source: str, workspace: Workspace, revision: str | None = None
) -> dict:
    source = validate_source(source)
    if revision and (revision.startswith("-") or any(ord(c) < 32 for c in revision)):
        raise ValueError("无效的分支或提交")
    name = re.split(r"[/\\:]", source.rstrip("/"))[-1].removesuffix(".git")
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", name):
        raise ValueError("仓库目录名需由字母、数字、下划线、连字符或点组成")
    destination = workspace.repos / name
    metadata_path = workspace.run_dir / "repository.json"
    if destination.exists():
        if not metadata_path.is_file():
            raise ValueError("检出目录已存在，请使用新的 run-id")
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        if metadata["source"] != source or metadata["revision"] != (revision or "HEAD"):
            raise ValueError("该运行已绑定其他源码版本，请使用新的 run-id")
        if _git("-C", str(destination), "rev-parse", "HEAD") != metadata["commit"]:
            raise ValueError("运行的检出版本已改变，请使用新的 run-id")
        if _git("-C", str(destination), "status", "--porcelain"):
            raise ValueError("检出目录存在改动，不能作为同一次运行续跑")
        return metadata
    _git("clone", "--no-hardlinks", "--", source, str(destination))
    if revision:
        # 先解析为完整提交，避免把分支输入当作 checkout 参数或路径。
        try:
            commit = _git(
                "-C",
                str(destination),
                "rev-parse",
                "--verify",
                f"{revision}^{{commit}}",
            )
        except ValueError:
            commit = _git(
                "-C",
                str(destination),
                "rev-parse",
                "--verify",
                f"refs/remotes/origin/{revision}^{{commit}}",
            )
        _git("-C", str(destination), "checkout", "--detach", commit)
    commit = _git("-C", str(destination), "rev-parse", "HEAD")
    metadata = {
        "source": source,
        "name": name,
        "commit": commit,
        "revision": revision or "HEAD",
        "checkout": str(destination),
    }
    metadata_path.write_text(
        json.dumps(metadata, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return metadata
