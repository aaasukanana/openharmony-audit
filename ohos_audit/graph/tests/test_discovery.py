"""自动选靶：让"跑哪些仓"从手写变成可复现的一步。

第一性：这一层最大的失败形状**不是**选错仓，而是"空发现被当成跑通了"。
两者在产物上完全一样——都是零 finding——而后者会被读成"这批代码很干净"。
所以本文件里至少有三个测试是围着"拒绝继续跑"这件事转的。

第二个失败形状是**静默降级到手写名单**：给了 ``--discover``，实际却因为
某个开关没生效跑的是别的名单，而产物上看不出来。互斥组、stray 开关、
"二选一必须给"这三条各一个测试。
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from ohos_audit.core import (
    CommandResult,
    Config,
    RunContext,
    StepContext,
    Workspace,
)
from ohos_audit.graph import discovery as discovery_mod
from ohos_audit.graph.cli import build_parser, main
from ohos_audit.graph.discovery import (
    SOURCE_CHECKOUT,
    SOURCE_MANIFEST,
    discover_repos,
)

# ============================================================ 夹具


class FakeRunner:
    """记下每一次调用、什么都不真跑。

    第一性：``CommandRunner`` 协议就是为了这个才存在的——没有它，
    "默认不拉取"这条只能靠读代码相信，而它恰恰是最需要被机械守住的一条
    （它决定了裸 ``run`` 会不会变成联网动作）。
    """

    def __init__(self, *, present: set[str] | None = None) -> None:
        self.present = set(present or set())
        self.calls: list[tuple[str, ...]] = []

    def which(self, name: str) -> str | None:
        return f"/fake/bin/{name}" if name in self.present else None

    def run(self, argv, *, cwd=None, timeout=None, env=None) -> CommandResult:  # noqa: ANN001
        argv = tuple(str(a) for a in argv)
        self.calls.append(argv)
        if argv and argv[0] not in self.present:
            return CommandResult(argv=argv, missing=True)
        return CommandResult(argv=argv, returncode=0, stdout="0\n")


def _manifest(tmp_path: Path, projects: dict[str, str]) -> Path:
    path = tmp_path / "repo_manifest.xml"
    body = "".join(
        f'<project name="{name}" path="{tree}" revision="deadbeef"/>'
        for name, tree in projects.items()
    )
    path.write_text(f"<manifest>{body}</manifest>", encoding="utf-8")
    return path


#: 一份形态真实的 SA stub / IDL。**照抄 L0 夹具的形态**而不是另造一份：
#: ``discover_require_entry`` 默认打开，判据就是 ``detect_entry_types``；
#: 自己造一份"看起来像入口"的合成文件，测的就是那份文件而不是这个判据。
IPC_STUB = """#include "softbus_client_stub.h"

namespace OHOS {
class SoftbusClientStub : public IRemoteStub<ISoftbusClient> {
public:
    int32_t OnRemoteRequest(uint32_t code, MessageParcel &data,
                            MessageParcel &reply, MessageOption &option) override
    {
        switch (code) {
            case OPEN_SESSION: {
                std::u16string name = data.ReadString();
                IPCSkeleton::GetCallingTokenID();
                break;
            }
            default:
                return IPCObjectStub::OnRemoteRequest(code, data, reply, option);
        }
        return ERR_NONE;
    }
};
} // namespace OHOS
"""

IPC_IDL = """package OHOS.ISoftbusClient;

interface ISoftbusClient {
    void OpenSession([in] String name);
    int SendMessage([in] int32_t code);
}
"""


def _checkout(repos_root: Path, repo: str, *, build_sh: bool = False) -> Path:
    """在 ``<data_root>/repos/<repo>`` 摆一个最小检出 —— **带真的攻击面入口**。

    ``.idl`` 与 ``*_stub.cpp`` 都得有：``detect_entry_types`` 对两个来源
    <b>刻意不去重合并</b>，少一个就测不出"合并"这件事。

    **不摆 ``.git``**：``rank._churn`` 一见没有 ``.git`` 就直接返回 0，
    不调 git —— 于是这些测试里除了"拉取"那条路径，不该有任何 git 调用。
    这本身就是一条可断言的纪律。
    """
    repo_dir = repos_root / repo
    (repo_dir / "interfaces").mkdir(parents=True, exist_ok=True)
    (repo_dir / "interfaces" / "softbus_client_stub.cpp").write_text(
        IPC_STUB, encoding="utf-8"
    )
    (repo_dir / "interfaces" / "ISoftbusClient.idl").write_text(
        IPC_IDL, encoding="utf-8"
    )
    if build_sh:
        (repo_dir / "build.sh").write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
    return repo_dir


def _ctx(tmp_path: Path) -> tuple[Config, StepContext]:
    cfg = Config()
    ws = Workspace.create(tmp_path / "data", run_id="discover-unit")
    return cfg, StepContext.create(cfg, RunContext(repos=[]), ws)


def _write_cfg(tmp_path: Path, manifest: Path | None) -> Path:
    cfg = tmp_path / "cfg.yaml"
    lines = [
        "paths:",
        f"  data_root: {tmp_path / 'data'}",
    ]
    if manifest is not None:
        lines += ["l1:", f"  repo_manifest: {manifest}"]
    cfg.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return cfg


# ============================================================ 选靶本身


def test_a_buildable_repo_that_misses_its_checkout_is_still_reported(
    tmp_path: Path,
) -> None:
    """★★ ``missing_checkout`` 必须**如实收集**，不能静默丢掉。

    交付清单点名了 456 个仓，本机只有几十个有检出。剩下那几百个"高可疑但
    没检出"的仓如果被悄悄丢掉，报告就会说"候选就这么多"——而真实情况是
    "候选很多，只是没拉下来"。这两件事的处置完全不同（后者可以
    ``--discover-fetch`` 补齐）。
    """
    manifest = _manifest(
        tmp_path,
        {"communication_have": "foundation/communication/have",
         "communication_lack": "foundation/communication/lack"},
    )
    cfg, ctx = _ctx(tmp_path)
    cfg.l1.repo_manifest = str(manifest)
    _checkout(ctx.workspace.repos, "communication_have", build_sh=True)

    report = discover_repos(ctx, cfg, runner=FakeRunner())

    assert report.missing_checkout == ["communication_lack"]
    #: 缺检出的那个仓**仍在候选里**，只是没入选——"候选"与"入选"是两件事。
    assert "communication_lack" in {c.repo for c in report.candidates}
    assert report.selected == ["communication_have"]


def test_unbuildable_repos_rank_below_buildable_and_say_why(tmp_path: Path) -> None:
    """★ 编不动的仓排在可编的后面，且每一个都有话说。

    "编不动"是**独立闸门**，不是折进可疑度的一个数：折进去之后就再也没法
    在报告里说"这个仓高价值但本地编不了"，而那是本项目最忌讳的信息丢失。
    """
    cfg, ctx = _ctx(tmp_path)
    #: 三者的 cve_density 先验相同（都命中 ``communication_`` 前缀），
    #: 于是分数并列、名次完全由"可编性 + 仓名"决定 —— 这正是要测的。
    for repo in ("communication_aaa", "communication_bbb"):
        _checkout(ctx.workspace.repos, repo, build_sh=True)
    _checkout(ctx.workspace.repos, "communication_zzz")  # 没有 build.sh

    report = discover_repos(
        ctx, cfg, sources=["checkout"], runner=FakeRunner()
    )

    assert report.selected == ["communication_aaa", "communication_bbb"]
    assert "communication_zzz" in report.skipped
    assert "编不动" in report.skipped["communication_zzz"]
    #: 排序键的第二段是仓名升序——并列项的先后若取决于目录遍历顺序，
    #: 候选名单就不可复现。
    assert [c.repo for c in report.candidates] == [
        "communication_aaa",
        "communication_bbb",
        "communication_zzz",
    ]


def test_every_candidate_carries_a_reason_including_the_admitted_ones(
    tmp_path: Path,
) -> None:
    """入选的也必须有理由 —— 否则"为什么是这 28 个"又变成无从回答的问题。"""
    cfg, ctx = _ctx(tmp_path)
    _checkout(ctx.workspace.repos, "communication_aaa", build_sh=True)
    _checkout(ctx.workspace.repos, "communication_zzz")

    report = discover_repos(
        ctx, cfg, sources=["checkout"], runner=FakeRunner()
    )

    assert all(c.reason for c in report.candidates)
    admitted = next(c for c in report.candidates if c.repo == "communication_aaa")
    assert admitted.selected is True
    assert "build.sh" in admitted.reason


def test_require_buildable_false_admits_the_unbuildable_ones_too(
    tmp_path: Path,
) -> None:
    """闸门可以关掉，但关掉是**显式**的——默认必须是"只留编得动的"。"""
    cfg, ctx = _ctx(tmp_path)
    _checkout(ctx.workspace.repos, "communication_zzz")

    strict = discover_repos(
        ctx, cfg, sources=["checkout"], runner=FakeRunner()
    )
    loose = discover_repos(
        ctx,
        cfg,
        sources=["checkout"],
        require_buildable=False,
        runner=FakeRunner(),
    )

    assert strict.selected == []
    assert loose.selected == ["communication_zzz"]
    assert loose.candidates[0].buildable is False


def test_an_imported_compdb_counts_as_buildable(tmp_path: Path) -> None:
    """已导入 compdb 的仓判"可编" —— 与 ``compdb.build_precision`` 同一条判据。

    交付树里 26/29 个仓没有 ``build.sh``，靠的就是这条路。两份判据分叉的
    下场是"发现说能编、L1 说编不了"，而两边都不报错。
    """
    cfg, ctx = _ctx(tmp_path)
    _checkout(ctx.workspace.repos, "communication_ipc")  # 没有 build.sh

    from ohos_audit.core import compdb_path

    target = compdb_path(ctx.workspace.root, "communication_ipc", "HEAD")
    target.mkdir(parents=True, exist_ok=True)
    (target / "compile_commands.json").write_text("[]", encoding="utf-8")
    report_dir = ctx.workspace.root / "compdb"
    (report_dir / "import_report.json").write_text(
        json.dumps(
            {
                "compdb": "x",
                "manifest": "m",
                "commit": "HEAD",
                "data_root": str(ctx.workspace.root),
                "by_repo": {"communication_ipc": 304},
            }
        ),
        encoding="utf-8",
    )

    report = discover_repos(
        ctx, cfg, sources=["checkout"], runner=FakeRunner()
    )

    assert report.selected == ["communication_ipc"]
    cand = report.candidates[0]
    assert cand.buildable_how == "compdb"
    assert cand.compdb_entries == 304


def test_an_unreadable_manifest_degrades_instead_of_dying(tmp_path: Path) -> None:
    """清单读不了就记降级、退回其它源，而不是把整轮跑挂掉。"""
    cfg, ctx = _ctx(tmp_path)
    cfg.l1.repo_manifest = str(tmp_path / "nope.xml")
    _checkout(ctx.workspace.repos, "communication_aaa", build_sh=True)

    report = discover_repos(ctx, cfg, runner=FakeRunner())

    assert report.selected == ["communication_aaa"]
    assert "discover_manifest_unreadable" in {d.fallback for d in report.degradations}


# ============================================================ 拉取与磁盘闸门


def test_fetch_is_off_by_default_so_a_bare_discover_never_touches_the_network(
    tmp_path: Path,
) -> None:
    """★★ 默认**只发现、不拉取**。

    把裸 ``--discover`` 悄悄变成"会联网、会写盘"的动作，违背"不擅自扩大
    动作"的纪律 —— 而使用者从命令行上看不出这件事发生了。
    """
    manifest = _manifest(tmp_path, {"communication_lack": "p/lack"})
    cfg, ctx = _ctx(tmp_path)
    cfg.l1.repo_manifest = str(manifest)
    runner = FakeRunner(present={"git"})

    report = discover_repos(ctx, cfg, runner=runner)

    assert report.fetched == []
    assert report.fetch_failed == {}
    assert runner.calls == []  #: 一次 git 都没调。


def test_the_disk_gate_stops_the_fetch_before_any_git_call(tmp_path: Path) -> None:
    """★ 磁盘不够就**先**停下并记降级，不是拉一半再失败。"""
    manifest = _manifest(
        tmp_path,
        {"communication_lack": "p/lack", "communication_more": "p/more"},
    )
    cfg, ctx = _ctx(tmp_path)
    cfg.l1.repo_manifest = str(manifest)
    cfg.l0.discover_min_free_gb = 10**9  # 任何真机的可用空间都比这少
    runner = FakeRunner(present={"git"})

    report = discover_repos(
        ctx, cfg, fetch_missing=True, runner=runner
    )

    assert runner.calls == []
    assert "discover_fetch_disk_low" in {d.fallback for d in report.degradations}
    #: 拉取被放弃 ≠ 这些仓从名单上消失。它们仍旧如实出现在 missing_checkout。
    assert report.missing_checkout == ["communication_lack", "communication_more"]


def test_fetch_refuses_to_clobber_an_existing_checkout(tmp_path: Path) -> None:
    """★★ 目标已存在（**含软链**）时绝不覆盖。

    语料仓就是软链到真源码的；clobber 一条软链等于删掉真源码。本仓有一条
    血的教训：算出来的路径一旦为空就会退化成 ``Path(".")``。所以这里对
    "已存在"的判据把 ``is_symlink()`` 也算上。
    """
    cfg, ctx = _ctx(tmp_path)
    real = _checkout(tmp_path, "communication_ipc")  # 真源码在 tmp 根下
    ctx.workspace.repos.mkdir(parents=True, exist_ok=True)
    (ctx.workspace.repos / "communication_ipc").symlink_to(real)

    from ohos_audit.graph.discovery import _fetch_one

    reason = _fetch_one(
        ctx, "communication_ipc", "https://example.invalid/x", "deadbeef", FakeRunner()
    )

    assert reason is not None
    assert "不覆盖" in reason
    assert (ctx.workspace.repos / "communication_ipc").is_symlink()
    #: 真源码一个字节都没动 —— 这才是"不覆盖"的实际含义。
    assert (real / "interfaces" / "ISoftbusClient.idl").is_file()


# ============================================================ CLI：二选一


def test_neither_flag_is_refused_by_argparse() -> None:
    """一个都不给 → argparse 直接拒（退出码 2）。

    跑进一个空仓列表会一路跑到 L2 才产出"零 finding"，而"零 finding"
    与"真的没有漏洞"在产物上无法区分。
    """
    with pytest.raises(SystemExit) as exc:
        build_parser().parse_args(["run"])
    assert exc.value.code == 2


def test_both_flags_are_refused_by_argparse() -> None:
    """两个都给 → 也拒。绝不静默取其一。"""
    with pytest.raises(SystemExit) as exc:
        build_parser().parse_args(["run", "--repos", "r1", "--discover"])
    assert exc.value.code == 2


def test_stray_discover_flags_alongside_repos_are_refused(tmp_path, capsys) -> None:
    """★ ``--repos`` 配 ``--discover-max`` 必须报错，不能静默忽略。

    静默忽略的后果是使用者以为上限生效了，而实际跑的是手写名单。
    """
    code = main(
        [
            "run",
            "--repos", "r1",
            "--discover-max", "3",
            "--config", str(_write_cfg(tmp_path, None)),
            "--run-id", "stray",
        ]
    )

    assert code == 2
    assert "只能与 --discover 同用" in capsys.readouterr().err


def test_an_unknown_discovery_source_is_refused(tmp_path, capsys) -> None:
    """源名拼错就报错并列出可选值 —— 拼错被静默当成"没给"是最坏的一种。"""
    manifest = _manifest(tmp_path, {"communication_aaa": "p/a"})
    code = main(
        [
            "run",
            "--discover",
            "--discover-sources", "manifest,nonsense",
            "--config", str(_write_cfg(tmp_path, manifest)),
            "--run-id", "badsrc",
        ]
    )

    assert code == 2
    assert "未知的发现源" in capsys.readouterr().err


# ============================================================ CLI：空发现


def test_empty_discovery_refuses_to_run_the_pipeline(tmp_path, capsys) -> None:
    """★★★ 空发现**不许**跑完流水线——这是本文件最重要的一条。

    清单点名的仓一个都没检出 → 选不出任何仓。此时若继续跑，产物里会出现
    "零 finding"，与"跑过了、代码很干净"完全一样。所以必须退出码 2，
    且**不要**留下 run_manifest（那是"跑过了"的凭证）。
    """
    manifest = _manifest(tmp_path, {"communication_lack": "p/lack"})
    cfg_path = _write_cfg(tmp_path, manifest)

    code = main(["run", "--discover", "--config", str(cfg_path), "--run-id", "empty"])

    assert code == 2
    err = capsys.readouterr().err
    assert "没有选出任何仓" in err

    run_dir = tmp_path / "data" / "runs" / "empty"
    assert not (run_dir / "run_manifest.json").exists()
    #: 但**发现过程本身**的产物必须留下：报告要说清"为什么一个都没选出来"。
    discovery = json.loads((run_dir / "discovery.json").read_text(encoding="utf-8"))
    assert discovery["selected"] == []
    assert discovery["skipped"]


# ============================================================ CLI：正常一轮


def _discover_cfg(tmp_path: Path) -> Path:
    """一个能让 ``--discover`` 选出仓的最小交付树。

    刻意**不配** ``l1.product_name``：产品名闸门会在任何构建命令跑起来之前
    就把仓判失败（``compdb.build_precision`` 里那条"没有产品名就别编"），
    于是整轮流水线不会真的 fork 出构建进程——测试跑得快，且不依赖工具链。
    """
    manifest = _manifest(
        tmp_path,
        {
            "communication_ipc": "foundation/communication/ipc",
            "communication_lack": "foundation/communication/lack",
        },
    )
    repos_root = tmp_path / "data" / "repos"
    _checkout(repos_root, "communication_ipc", build_sh=True)
    return _write_cfg(tmp_path, manifest)


def test_a_bare_discover_run_picks_and_reports_the_targets(tmp_path, capsys) -> None:
    """``--discover`` 跑通一轮，并把选靶理由落成 ``discovery.json``。"""
    cfg_path = _discover_cfg(tmp_path)

    code = main(["run", "--discover", "--config", str(cfg_path), "--run-id", "d1"])

    assert code == 0, capsys.readouterr().err
    run_dir = tmp_path / "data" / "runs" / "d1"
    manifest = json.loads((run_dir / "run_manifest.json").read_text(encoding="utf-8"))
    assert manifest["repos"] == ["communication_ipc"]

    discovery = json.loads((run_dir / "discovery.json").read_text(encoding="utf-8"))
    assert discovery["selected"] == ["communication_ipc"]
    #: 缺检出的那个仓没有被抹掉，只是记在 missing_checkout 里。
    assert discovery["missing_checkout"] == ["communication_lack"]
    #: 全量候选（含未入选）+ 逐仓理由 —— 可解释性的本体。
    assert all(c["reason"] for c in discovery["candidates"])
    assert discovery["skipped"]


def test_the_same_data_root_yields_byte_identical_discovery_json(
    tmp_path: Path,
) -> None:
    """★ 发现产物**不含时间戳**，内容寻址与 diff 才有意义。

    （与 ``l0_attack_surface.main._mirror_targets`` 同一条纪律。）
    """
    cfg_path = _discover_cfg(tmp_path)

    assert main(["run", "--discover", "--config", str(cfg_path), "--run-id", "d1"]) == 0
    assert main(["run", "--discover", "--config", str(cfg_path), "--run-id", "d2"]) == 0

    a = (tmp_path / "data" / "runs" / "d1" / "discovery.json").read_bytes()
    b = (tmp_path / "data" / "runs" / "d2" / "discovery.json").read_bytes()
    assert a == b


def test_the_repos_flag_never_even_imports_discovery(tmp_path, monkeypatch) -> None:
    """★★★ ``--repos`` 这条路上，发现机制必须**一次都不被调用**。

    这是"给了 ``--repos`` 就逐字走老路"的回归锁：把 ``discover_repos``
    换成一个一调用就炸的东西，``--repos`` 仍须跑通且名单逐字不变。
    """

    def _boom(*_args, **_kwargs):
        raise AssertionError("给了 --repos 却调用了 discover_repos")

    monkeypatch.setattr(discovery_mod, "discover_repos", _boom)

    code = main(
        [
            "run",
            "--repos", "r1", "r2",
            "--config", str(_write_cfg(tmp_path, None)),
            "--run-id", "manual",
        ]
    )

    assert code == 0
    run_dir = tmp_path / "data" / "runs" / "manual"
    manifest = json.loads((run_dir / "run_manifest.json").read_text(encoding="utf-8"))
    assert manifest["repos"] == ["r1", "r2"]
    #: 没走发现，就不该有发现产物。
    assert not (run_dir / "discovery.json").exists()


def test_discover_runs_on_both_engines(tmp_path, capsys) -> None:
    """两条引擎都覆盖 —— 选靶发生在 ``RunContext`` 构造之前，引擎无感。"""
    pytest.importorskip("langgraph")
    cfg_path = _discover_cfg(tmp_path)

    assert main(["run", "--discover", "--config", str(cfg_path), "--run-id", "seq"]) == 0

    code = main(
        [
            "run", "--discover",
            "--engine", "langgraph",
            "--config", str(cfg_path),
            "--run-id", "lg",
        ]
    )
    assert code == 0, capsys.readouterr().err
    for run_id in ("seq", "lg"):
        discovery = json.loads(
            (tmp_path / "data" / "runs" / run_id / "discovery.json").read_text(
                encoding="utf-8"
            )
        )
        assert discovery["selected"] == ["communication_ipc"]


# ============================================================ 源并集


def test_sources_are_unioned_and_attributed(tmp_path: Path) -> None:
    """并集出候选，并**逐个记住是谁贡献的** —— "为什么它在候选里"要答得出。"""
    manifest = _manifest(tmp_path, {"communication_ipc": "foundation/communication/ipc"})
    cfg, ctx = _ctx(tmp_path)
    cfg.l1.repo_manifest = str(manifest)
    _checkout(ctx.workspace.repos, "communication_ipc", build_sh=True)

    report = discover_repos(
        ctx, cfg, sources=["manifest", "checkout"],
        runner=FakeRunner(),
    )

    cand = next(c for c in report.candidates if c.repo == "communication_ipc")
    assert cand.sources == [SOURCE_CHECKOUT, SOURCE_MANIFEST]
    assert report.manifest_path == str(manifest)
    assert report.manifest_sha256
