"""本地审计工作台：提交源码仓库，查看持久化阶段输出。"""

from __future__ import annotations

import json
import secrets
import shutil
import subprocess
import sys
import threading
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from ohos_audit.core import Config

from .findings import list_findings
from .progress import LAYER_NAMES, read_jsonl
from .repository import validate_run_id, validate_source

STATIC = Path(__file__).parent / "static"


def read_json(path: Path, default: Any = None) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError):
        return default


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(
        json.dumps(value, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    temporary.replace(path)


class ConsoleStore:
    def __init__(self, root: Path, config: Path | None = None):
        self.root = root.expanduser().resolve()
        self.config = config.resolve() if config else None
        self.requests = self.root / "console" / "tasks"
        self.requests.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._active: set[str] = set()
        # 重启后的旧 running 不能无限显示为仍在运行。
        for path in self.requests.glob("*.json"):
            job = read_json(path, {})
            if job.get("status") in {"queued", "running"}:
                job.update(
                    status="interrupted", error="工作台进程已重启，请新建任务重新运行"
                )
                write_json(path, job)

    def workspace(self, task_id: str) -> Path:
        validate_run_id(task_id)
        path = self.root / "workspaces" / task_id / "runs" / task_id
        if not path.exists() and (self.root / "runs" / task_id).exists():
            path = self.root / "runs" / task_id
        return path

    def create(self, payload: dict[str, Any]) -> dict[str, Any]:
        source = validate_source(str(payload.get("repository", "")))
        revision = str(payload.get("revision", "")).strip()
        if revision.startswith("-") or any(ord(c) < 32 for c in revision):
            raise ValueError("无效的分支或提交")
        engine = payload.get("engine", "sequential")
        mode = payload.get("mode", "standard")
        if mode not in {"standard", "strict"}:
            raise ValueError("无效的审计档位")
        rules = payload.get("rules", "L0-a")
        if engine not in {"sequential", "langgraph"} or rules not in {
            "L0-a",
            "L0-a,L0-b",
        }:
            raise ValueError("无效的执行模式")
        task_id = (
            datetime.now(UTC).strftime("%Y%m%dT%H%M%S") + "-" + secrets.token_hex(4)
        )
        job = {
            "id": task_id,
            "repository": source,
            "revision": revision,
            "engine": engine,
            "mode": mode,
            "rules": rules,
            "status": "queued",
            "created_at": datetime.now(UTC).isoformat(),
            "error": "",
        }
        with self._lock:
            if self._active:
                raise ValueError("当前已有任务正在执行，请等待它结束后再开始")
            self._active.add(task_id)
            write_json(self.requests / f"{task_id}.json", job)
        threading.Thread(target=self._execute, args=(job,), daemon=True).start()
        return job

    def _execute(self, job: dict[str, Any]) -> None:
        task_id = job["id"]
        path = self.requests / f"{task_id}.json"
        try:
            job = dict(job, status="running")
            write_json(path, job)
            argv = [
                sys.executable,
                "-u",
                "-m",
                "ohos_audit.graph.cli",
                "run",
                "--repo",
                job["repository"],
                "--data-root",
                str(self.root),
                "--run-id",
                task_id,
                "--rules",
                job["rules"],
                "--engine",
                job["engine"],
                "--mode",
                job["mode"],
            ]
            if job["revision"]:
                argv.extend(["--revision", job["revision"]])
            if self.config:
                argv.extend(["--config", str(self.config)])
            with path.with_suffix(".log").open("w", encoding="utf-8") as stream:
                proc = subprocess.Popen(
                    argv,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    errors="replace",
                )
                assert proc.stdout is not None
                for line in proc.stdout:
                    stream.write(line)
                    stream.flush()
                    print(line, end="", flush=True)
                returncode = proc.wait()
            if returncode:
                job.update(
                    status="failed", error=f"运行退出码 {returncode}，请查看终端日志"
                )
            else:
                stages = self.detail(task_id)["stages"]
                status = (
                    "failed"
                    if any(s["status"] == "failed" for s in stages)
                    else "degraded"
                    if any(s["status"] == "degraded" for s in stages)
                    else "completed"
                )
                job.update(status=status)
            job["finished_at"] = datetime.now(UTC).isoformat()
            write_json(path, job)
        except Exception as exc:
            job.update(status="failed", error=f"{type(exc).__name__}: {exc}")
            write_json(path, job)
        finally:
            with self._lock:
                self._active.discard(task_id)

    def list_tasks(self) -> list[dict[str, Any]]:
        ids = {p.stem for p in self.requests.glob("*.json")}
        ids.update(p.name for p in (self.root / "runs").glob("*") if p.is_dir())
        ids.update(p.name for p in (self.root / "workspaces").glob("*") if p.is_dir())
        tasks = []
        for task_id in sorted(ids, reverse=True):
            try:
                item = self.detail(task_id)
                tasks.append(
                    {
                        k: item[k]
                        for k in (
                            "id",
                            "repository",
                            "status",
                            "created_at",
                            "completed",
                            "findings",
                            "degradations",
                        )
                    }
                )
            except (ValueError, OSError):
                continue
        return tasks

    def detail(self, task_id: str) -> dict[str, Any]:
        directory = self.workspace(task_id)
        job = read_json(self.requests / f"{task_id}.json", {})
        manifest = read_json(directory / "run_manifest.json", {})
        if not directory.exists() and not job:
            raise FileNotFoundError("任务不存在")
        repository = read_json(directory / "repository.json", {})
        events = read_jsonl(directory / "logs" / "stages.jsonl")
        metrics = read_jsonl(directory / "logs" / "metrics.jsonl")
        stages = []
        for layer, name in LAYER_NAMES.items():
            current: dict[str, Any] = next(
                (e for e in reversed(events) if e.get("layer") == layer), {}
            )
            result = current.get("result", {})
            stages.append(
                {
                    "id": layer,
                    "name": name,
                    "status": current.get("status", "pending"),
                    "elapsed_s": current.get("elapsed_s", 0),
                    "metrics": result.get("metrics", {}),
                    "artifacts": result.get("artifacts", {}),
                    "degradations": [
                        *result.get("degradations", []),
                        *current.get("wiring", []),
                    ],
                    "steps": [m for m in metrics if m.get("layer") == layer],
                }
            )
        status = job.get("status", manifest.get("status", "unknown"))
        if status == "finished":
            status = (
                "failed"
                if any(s["status"] == "failed" for s in stages)
                else "degraded"
                if manifest.get("degradations_total")
                else "completed"
            )
        report_files = [
            p.name for p in (directory / "reports").glob("*") if p.is_file()
        ]
        findings = next(
            (
                s["metrics"].get("extra", {}).get("findings_total",
                    s["metrics"].get("extra", {}).get("findings", 0))
                for s in stages
                if s["id"] == "L2"
            ),
            0,
        )
        artifact_count = sum(len(s["artifacts"]) for s in stages)
        log_path = self.requests / f"{task_id}.log"
        terminal = ""
        if log_path.is_file():
            with log_path.open("rb") as stream:
                stream.seek(max(0, log_path.stat().st_size - 100_000))
                terminal = stream.read().decode("utf-8", errors="replace")
        return {
            "id": task_id,
            "repository": job.get(
                "repository",
                repository.get("source", ", ".join(manifest.get("repos", []))),
            ),
            "revision": job.get(
                "revision", repository.get("revision", manifest.get("branch", ""))
            ),
            "commit": repository.get("commit", ""),
            "status": status,
            "engine": job.get("engine", "unknown"),
            "mode": job.get("mode") or manifest.get("config_snapshot", {}).get("audit_mode", "strict"),
            "error": job.get("error", ""),
            "created_at": job.get("created_at", manifest.get("started_at", "")),
            "completed": sum(
                s["status"] in {"completed", "degraded", "failed", "no_input"} for s in stages
            ),
            "findings": findings,
            "artifact_count": artifact_count,
            "degradations": sum(len(s["degradations"]) for s in stages)
            or manifest.get("degradations_total", 0),
            "stages": stages,
            "reports": report_files,
            "terminal": terminal,
            "tools": manifest.get("tools", []),
        }

    def findings(self, task_id: str, *, page: int = 1, page_size: int = 50,
                 status: str = "all", query: str = "") -> dict[str, Any]:
        task = self.detail(task_id)
        return list_findings(self.workspace(task_id), task["stages"], page=page,
                             page_size=page_size, status=status, query=query)

    def file(self, task_id: str, category: str, reference: str) -> Path:
        if category not in {"artifacts", "reports"}:
            raise ValueError("无效的文件类别")
        root = (self.workspace(task_id) / category).resolve()
        path = (root / reference).resolve()
        if not path.is_relative_to(root) or not path.is_file():
            raise FileNotFoundError("文件不存在")
        if category == "artifacts":
            refs = {
                r
                for s in self.detail(task_id)["stages"]
                for r in s["artifacts"].values()
            }
            if reference not in refs:
                raise FileNotFoundError("该文件不是本次运行发布的产物")
        return path


def handler_for(store: ConsoleStore):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, _format, *args):
            pass

        def _send(
            self,
            data: bytes,
            mime: str = "application/json; charset=utf-8",
            status: int = 200,
        ):
            self.send_response(status)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(data)

        def _json(self, value: Any, status: int = 200):
            self._send(json.dumps(value, ensure_ascii=False).encode(), status=status)

        def do_GET(self):
            try:
                parsed = urlsplit(self.path)
                if parsed.path in {"/", "/app.js", "/style.css"}:
                    name = {
                        "/": "index.html",
                        "/app.js": "app.js",
                        "/style.css": "style.css",
                    }[parsed.path]
                    mime = {
                        "index.html": "text/html",
                        "app.js": "text/javascript",
                        "style.css": "text/css",
                    }[name]
                    self._send((STATIC / name).read_bytes(), mime + "; charset=utf-8")
                elif parsed.path == "/api/tasks":
                    self._json(store.list_tasks())
                elif parsed.path == "/api/environment":
                    cfg = Config.load(store.config)
                    self._json(
                        {
                            "tools": [
                                {"name": n, "present": bool(shutil.which(n))}
                                for n in (
                                    "git",
                                    "codeql",
                                    "clang++",
                                    "ninja",
                                    "docker",
                                    "podman",
                                )
                            ],
                            "sandbox_configured": bool(cfg.l4.sandbox_image),
                        }
                    )
                elif parsed.path.startswith("/api/tasks/"):
                    parts = parsed.path.split("/")
                    if len(parts) == 4:
                        self._json(store.detail(parts[3]))
                    elif len(parts) == 5 and parts[4] == "findings":
                        query = parse_qs(parsed.query)
                        self._json(store.findings(
                            parts[3], page=int(query.get("page", ["1"])[0]),
                            page_size=int(query.get("page_size", ["50"])[0]),
                            status=query.get("status", ["all"])[0],
                            query=query.get("q", [""])[0],
                        ))
                    elif len(parts) == 5 and parts[4] == "file":
                        query = parse_qs(parsed.query)
                        path = store.file(
                            parts[3],
                            query.get("category", [""])[0],
                            query.get("ref", [""])[0],
                        )
                        if path.stat().st_size > 2_000_000:
                            raise ValueError("文件超过 2 MB，请在运行目录查看")
                        self._send(path.read_bytes(), "text/plain; charset=utf-8")
                    else:
                        raise FileNotFoundError("接口不存在")
                else:
                    raise FileNotFoundError("页面不存在")
            except (FileNotFoundError, ValueError, OSError) as exc:
                self._json(
                    {"error": str(exc)},
                    404 if isinstance(exc, FileNotFoundError) else 400,
                )

        def do_POST(self):
            origin = self.headers.get("Origin")
            expected = f"http://{self.headers.get('Host', '')}"
            if origin and origin != expected:
                self._json({"error": "请求来源不匹配"}, 403)
                return
            if self.path != "/api/tasks":
                self._json({"error": "接口不存在"}, 404)
                return
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if (
                    not 0 < size <= 16_384
                    or self.headers.get("Content-Type", "").split(";")[0]
                    != "application/json"
                ):
                    raise ValueError("需要 JSON 格式的任务输入")
                payload = json.loads(self.rfile.read(size))
                if not isinstance(payload, dict):
                    raise ValueError("任务输入必须是对象")
                self._json(store.create(payload), 202)
            except (ValueError, OSError) as exc:
                self._json({"error": str(exc)}, 400)

    return Handler


def serve(root: Path, port: int = 8787, config: Path | None = None) -> None:
    store = ConsoleStore(root, config)
    server = ThreadingHTTPServer(("127.0.0.1", port), handler_for(store))
    print(f"审计工作台：http://127.0.0.1:{server.server_port}", flush=True)
    print(f"运行数据：{store.root}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
