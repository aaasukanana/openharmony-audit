"""工具层的守门测试。

第一性：工具层是模型与真实动作之间唯一的门。门的意义不在"有 11 个函数"，
而在<b>恰好只有两个能出进程</b>、<b>路径出不了仓库</b>、<b>动作没成会明说</b>。
这三条各有一组测试，且都不依赖 langchain（只有绑定那一组需要）。
"""

from __future__ import annotations

import ast
import inspect
from pathlib import Path

import pytest
from pydantic import ValidationError

from ohos_audit.core import (
    BuildResult,
    Config,
    RunContext,
    StepContext,
    Workspace,
)
from ohos_audit.graph import tools
from ohos_audit.l4_poc.channel_b.variants import VariantPair

REPO = "repo_a"

#: 真实 ASan 输出形状：头一行给出错误类型，栈帧里的第一个非运行时帧是签名。
ASAN_HEAP_OVERFLOW = """\
==12345==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000014
    #0 0x4f3a1b in DecodeMessage(char const*, unsigned long) /src/msg.cpp:214:9
    #1 0x4f2c11 in Dispatch /src/main.cpp:88:5
    #2 0x7f2a in __libc_start_main /build/glibc.c:122
"""


def _ctx(tmp_path: Path) -> StepContext:
    cfg = Config()
    cfg.paths.data_root = str(tmp_path)
    ws = Workspace.create(tmp_path, run_id="tools")
    run = RunContext(repos=[REPO], config_hash=cfg.stable_hash())
    return StepContext.create(cfg, run, ws)


def _svc(tmp_path: Path, **kw) -> tools.ToolServices:
    return tools.ToolServices(repo_roots={REPO: str(tmp_path)}, **kw)


# ============================================================ 登记表


def test_eleven_tools_are_registered() -> None:
    names = [s.name for s in tools.TOOL_SPECS]
    assert len(names) == 11
    assert len(set(names)) == 11
    assert names == [
        "build_compdb", "build_service", "run_codeql_query",
        "run_in_sandbox", "run_fuzzer", "compile_poc",
        "compare_signature", "build_variants", "differential_check",
        "git_log_search", "get_source_context",
    ]


def test_every_tool_has_a_typed_args_schema() -> None:
    for spec in tools.TOOL_SPECS:
        assert issubclass(spec.args, tools.Base), spec.name
        with pytest.raises(ValidationError):
            spec.args(**{"__不存在的字段__": 1})


def test_only_two_tools_execute() -> None:
    """★ 执行入口恰好两个 —— 多出一个就是模型多了一条出进程的路。"""
    executes = {s.name for s in tools.TOOL_SPECS if s.executes}
    assert executes == {"run_in_sandbox", "run_fuzzer"}


def test_no_network_field_on_executing_tools() -> None:
    """容器执行不带网络开关：给了它，模型就能把沙箱变成外联跳板。"""
    banned = ("network", "net", "host_network", "publish", "ports", "internet")
    for model in (tools.RunInSandboxArgs, tools.RunFuzzerArgs):
        assert not (set(model.model_fields) & set(banned)), model.__name__


# ============================================================ AST 护栏


def _forbidden(source: str) -> list[str]:
    hits: list[str] = []
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] == "subprocess":
                    hits.append(f"import {alias.name}")
        elif isinstance(node, ast.ImportFrom):
            if (node.module or "").split(".")[0] == "subprocess":
                hits.append(f"from {node.module} import ...")
        elif isinstance(node, ast.Call):
            fn = node.func
            if isinstance(fn, ast.Name) and fn.id in {
                "eval", "exec", "__import__", "open"
            }:
                hits.append(f"call {fn.id}()")
            elif isinstance(fn, ast.Attribute) and fn.attr in {
                "system", "popen", "execv", "execvp", "execl", "execlp", "spawnv"
            }:
                hits.append(f"call .{fn.attr}()")
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant):
                    hits.append("keyword shell=")
    return hits


def test_module_never_shells_out() -> None:
    """★ 本模块自己不出进程。

    动作一律委托给 ``l4_poc`` 的执行接缝，测试才能注入假 Executor。
    这里出现一次 ``subprocess``，整套"无容器也能测"的前提就没了。
    """
    source = Path(inspect.getsourcefile(tools)).read_text(encoding="utf-8")
    assert _forbidden(source) == []


def test_ast_guard_actually_catches_violations() -> None:
    """护栏本身要会响 —— 否则它只是装饰。"""
    assert _forbidden("import subprocess\n")
    assert _forbidden("import os\nos.system('x')\n")
    assert _forbidden("eval('1')\n")
    assert _forbidden("run(cmd, shell=True)\n")
    assert _forbidden("open('x')\n")


# ============================================================ 直调（无 langchain）


def test_functions_cover_every_spec(tmp_path: Path) -> None:
    funcs = tools.build_functions(_ctx(tmp_path), _svc(tmp_path))
    assert set(funcs) == {s.name for s in tools.TOOL_SPECS}


def test_missing_service_is_reported_not_silently_empty(tmp_path: Path) -> None:
    """★ 没注入服务时必须明说。

    返回空结果会让模型以为"建库建了、没发现问题"——那正是本项目的
    头号禁忌（静默失效）。
    """
    funcs = tools.build_functions(_ctx(tmp_path), _svc(tmp_path))
    cases = {
        "build_compdb": tools.BuildCompdbArgs(repo=REPO),
        "build_service": tools.BuildServiceArgs(repo=REPO),
        "build_variants": tools.BuildVariantsArgs(
            repo=REPO, commit_vuln="a", commit_fixed="b"
        ),
        "differential_check": tools.DifferentialCheckArgs(
            repo=REPO, commit_vuln="a", commit_fixed="b"
        ),
    }
    for name, args in cases.items():
        out = funcs[name](args)
        assert out["ok"] is False, name
        assert "未注入" in out["error"], name


# ============================================================ 构建


class _FakeBuild:
    """记录 BuildRequest，返回结构合法的 BuildResult。"""

    def __init__(self) -> None:
        self.requests: list = []

    def build(self, req):  # noqa: ANN001, ANN201
        self.requests.append(req)
        return BuildResult(
            status="ok",
            binary="/out/bin",
            compdb="/out/compdb.json",
            built_commit=req.commit,
            source_root="/src",
        )


def test_build_tools_pass_the_right_tier_and_target(tmp_path: Path) -> None:
    build = _FakeBuild()
    funcs = tools.build_functions(
        _ctx(tmp_path), _svc(tmp_path, build=build, target="arm64")
    )
    funcs["build_compdb"](tools.BuildCompdbArgs(repo=REPO, commit="deadbeef"))
    funcs["build_service"](tools.BuildServiceArgs(repo=REPO, commit="cafe"))

    assert [r.tier for r in build.requests] == ["breadth", "precision"]
    assert [r.target for r in build.requests] == ["arm64", "arm64"]
    assert [r.commit for r in build.requests] == ["deadbeef", "cafe"]


def test_run_codeql_query_names_the_queries_it_could_not_find(
    tmp_path: Path, monkeypatch
) -> None:
    """★ 点名的 query 不存在时必须回报。

    静默少跑一条 query 与"这条规则没命中"在产物上完全一样。
    """
    seen: list[list[str]] = []
    monkeypatch.setattr(
        tools.l2_runner,
        "analyze",
        lambda _ctx, _db, queries, **_kw: seen.append([q.query_id for q in queries]) or [],
    )
    funcs = tools.build_functions(_ctx(tmp_path), _svc(tmp_path))
    real_id = tools.querypack.default_catalog("cpp")[0].query_id
    out = funcs["run_codeql_query"](
        tools.RunCodeqlQueryArgs(
            db_path="/db", repo=REPO, query_ids=[real_id, "cpp/ohos/不存在"]
        )
    )
    assert out["ok"] is True
    assert out["missing_query_ids"] == ["cpp/ohos/不存在"]
    assert seen == [[real_id]]


def test_run_codeql_query_reports_engine_failure(tmp_path: Path, monkeypatch) -> None:
    def _boom(*_a, **_k):
        raise RuntimeError("codeql 不在 PATH")

    monkeypatch.setattr(tools.l2_runner, "analyze", _boom)
    funcs = tools.build_functions(_ctx(tmp_path), _svc(tmp_path))
    out = funcs["run_codeql_query"](
        tools.RunCodeqlQueryArgs(db_path="/db", repo=REPO)
    )
    assert out["ok"] is False and "codeql 不在 PATH" in out["error"]


# ============================================================ 通道 A


def test_compile_poc_reports_compiler_error(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(
        tools.harness, "compile_harness", lambda *_a, **_k: (False, "", "boom: no such file")
    )
    funcs = tools.build_functions(_ctx(tmp_path), _svc(tmp_path))
    out = funcs["compile_poc"](
        tools.CompilePocArgs(source="int main(){}", out_dir="/o", name="p")
    )
    assert out["ok"] is False
    assert out["built"] is False
    assert "boom" in out["compile_error"]


def test_compile_poc_forwards_sanitizers_and_includes(tmp_path: Path, monkeypatch) -> None:
    got: dict = {}

    def fake(source, out_dir, name, **kw):  # noqa: ANN001, ANN202
        got.update(kw, source=source, out_dir=out_dir, name=name)
        return True, "/o/p", ""

    monkeypatch.setattr(tools.harness, "compile_harness", fake)
    funcs = tools.build_functions(_ctx(tmp_path), _svc(tmp_path))
    out = funcs["compile_poc"](
        tools.CompilePocArgs(
            source="x", out_dir="/o", name="p",
            sanitizers=["address"], include_dirs=["/i1", "/i2"],
        )
    )
    assert out["built"] is True
    assert got["sanitizers"] == ("address",)
    # include_dirs 的顺序是承重的（先搜到的优先），工具层不得重排。
    assert got["include_dirs"] == ("/i1", "/i2")


def test_compare_signature_matches_the_expected_sink(tmp_path: Path) -> None:
    funcs = tools.build_functions(_ctx(tmp_path), _svc(tmp_path))
    hit = funcs["compare_signature"](
        tools.CompareSignatureArgs(
            stderr=ASAN_HEAP_OVERFLOW, func="DecodeMessage", line=214, cwe="CWE-787"
        )
    )
    assert hit["ok"] is True
    assert hit["parsed"] is True
    assert hit["matched"] is True
    assert hit["actual"]["error_type"] == "heap-buffer-overflow"

    miss = funcs["compare_signature"](
        tools.CompareSignatureArgs(
            stderr=ASAN_HEAP_OVERFLOW, func="完全不同别的函数", line=214, cwe="CWE-787"
        )
    )
    assert miss["matched"] is False


def test_compare_signature_needs_a_baseline(tmp_path: Path) -> None:
    funcs = tools.build_functions(_ctx(tmp_path), _svc(tmp_path))
    out = funcs["compare_signature"](
        tools.CompareSignatureArgs(stderr=ASAN_HEAP_OVERFLOW, func="f")
    )
    assert out["ok"] is False and "cwe 或 error_type" in out["error"]


# ============================================================ 通道 B


def test_differential_check_refuses_when_env_differs(
    tmp_path: Path, monkeypatch
) -> None:
    """★ 环境不一致时不出结论。

    ``identical_env=False`` 意味着两次构建的差异可能来自环境。此时
    返回 ``differs=False`` 会被下游当成"补丁没用"——一个由环境导致的
    错误结论。所以这里返回 None（不确定），不是 False。
    """
    pair = VariantPair(
        vulnerable_binary="/v", fixed_binary="/f", identical_env=False,
        detail="镜像 digest 不同",
    )
    monkeypatch.setattr(tools.variants, "build_variants", lambda *_a, **_k: pair)
    funcs = tools.build_functions(
        _ctx(tmp_path), _svc(tmp_path, build=_FakeBuild())
    )
    out = funcs["differential_check"](
        tools.DifferentialCheckArgs(repo=REPO, commit_vuln="a", commit_fixed="b")
    )
    assert out["ok"] is True
    assert out["differs"] is None and out["sink_hit"] is None
    assert "不一致" in out["detail"]


# ============================================================ 仓库白名单与路径


def test_unknown_repo_is_rejected(tmp_path: Path) -> None:
    funcs = tools.build_functions(_ctx(tmp_path), _svc(tmp_path))
    for name, args in {
        "get_source_context": tools.GetSourceContextArgs(
            repo="别的仓", file="a.c", start=1, end=2
        ),
        "git_log_search": tools.GitLogSearchArgs(repo="别的仓", feature="x"),
    }.items():
        out = funcs[name](args)
        assert out["ok"] is False and "未知仓库" in out["error"], name


@pytest.mark.parametrize(
    "bad",
    [
        "/etc/passwd",
        "\\etc\\passwd",
        "C:\\Windows\\win.ini",
        "../outside.c",
        "a/../../outside.c",
        "..\\outside.c",
        "src/../../outside.c",
    ],
)
def test_get_source_context_rejects_escaping_paths(tmp_path: Path, bad: str) -> None:
    funcs = tools.build_functions(_ctx(tmp_path), _svc(tmp_path))
    out = funcs["get_source_context"](
        tools.GetSourceContextArgs(repo=REPO, file=bad, start=1, end=2)
    )
    assert out["ok"] is False, bad


def test_get_source_context_rejects_nul_byte(tmp_path: Path) -> None:
    funcs = tools.build_functions(_ctx(tmp_path), _svc(tmp_path))
    out = funcs["get_source_context"](
        tools.GetSourceContextArgs(repo=REPO, file="a\x00.c", start=1, end=2)
    )
    assert out["ok"] is False and "NUL" in out["error"]


def test_get_source_context_rejects_symlink_escape(tmp_path: Path) -> None:
    """符号链接指向仓库外时，只有 resolve() 后的路径能看出来。"""
    outside = tmp_path.parent / "outside_secret.txt"
    outside.write_text("secret\n", encoding="utf-8")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "link.c").symlink_to(outside)

    funcs = tools.build_functions(
        _ctx(tmp_path), tools.ToolServices(repo_roots={REPO: str(repo)})
    )
    out = funcs["get_source_context"](
        tools.GetSourceContextArgs(repo=REPO, file="link.c", start=1, end=1)
    )
    assert out["ok"] is False


def test_get_source_context_reads_inside_repo(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "a.c").write_text(
        "l1\nl2\nl3\nl4\nl5\n", encoding="utf-8"
    )
    funcs = tools.build_functions(
        _ctx(tmp_path), tools.ToolServices(repo_roots={REPO: str(repo)})
    )
    out = funcs["get_source_context"](
        tools.GetSourceContextArgs(repo=REPO, file="src/a.c", start=2, end=4)
    )
    assert out["ok"] is True
    assert out["text"] == "l2\nl3\nl4"
    assert out["truncated"] is False


def test_get_source_context_caps_the_window(tmp_path: Path) -> None:
    """★ 单次读取有上限，且截断是显式回报的。

    没有上限，模型一次调用就能把整个文件搬进上下文；
    静默截断，则模型以为它看到了全文。
    """
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "big.c").write_text("x\n" * 5000, encoding="utf-8")
    funcs = tools.build_functions(
        _ctx(tmp_path), tools.ToolServices(repo_roots={REPO: str(repo)})
    )
    out = funcs["get_source_context"](
        tools.GetSourceContextArgs(repo=REPO, file="big.c", start=1, end=5000)
    )
    assert out["ok"] is True
    assert out["truncated"] is True
    assert out["end"] - out["start"] + 1 == tools.MAX_SOURCE_LINES


def test_get_source_context_rejects_reversed_range(tmp_path: Path) -> None:
    funcs = tools.build_functions(_ctx(tmp_path), _svc(tmp_path))
    out = funcs["get_source_context"](
        tools.GetSourceContextArgs(repo=REPO, file="a.c", start=9, end=1)
    )
    assert out["ok"] is False


def test_git_log_search_rejects_traversing_file(tmp_path: Path) -> None:
    funcs = tools.build_functions(_ctx(tmp_path), _svc(tmp_path))
    out = funcs["git_log_search"](
        tools.GitLogSearchArgs(repo=REPO, feature="x", file="../../etc/passwd")
    )
    assert out["ok"] is False and ".." in out["error"]


# ============================================================ langchain 绑定


def test_langchain_binding_exposes_every_tool(tmp_path: Path) -> None:
    pytest.importorskip("langchain_core")
    ts = tools.build_toolset(_ctx(tmp_path), _svc(tmp_path))
    assert [t.name for t in ts.tools] == [s.name for s in tools.TOOL_SPECS]
    assert set(ts.args_models) == {s.name for s in tools.TOOL_SPECS}
    for t in ts.tools:
        assert t.description
        assert t.args_schema is not None


def test_langchain_tool_invoke_still_guards_paths(tmp_path: Path) -> None:
    pytest.importorskip("langchain_core")
    ts = tools.build_toolset(_ctx(tmp_path), _svc(tmp_path))
    tool = next(t for t in ts.tools if t.name == "get_source_context")
    out = tool.invoke({"repo": REPO, "file": "../x.c", "start": 1, "end": 2})
    assert out["ok"] is False
