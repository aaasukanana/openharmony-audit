"""交付导入：把整产品 compdb 拆成系统约定的一仓一份。

这一组测试守的是一条**跨层契约**：导入写出来的东西，下游（``context._compdb_entries``
→ L3 的 prompt / L4 的 ``-I``）必须读得到，而且"闸门放行的仓"与"导入进去的仓"
必须是同一批。派生的每一条断言都对着这件事。
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from ohos_audit.core import Finding, Loc, StepContext, compdb_path
from ohos_audit.l1_build import compdb as compdb_mod
from ohos_audit.l1_build import context as context_mod
from ohos_audit.l1_build.compdb import (
    COMPDB_DIRNAME,
    COMPDB_NAME,
    compdb_coverage,
    entry_hits_repo,
    manifest_projects,
    manifest_repo_paths,
)
from ohos_audit.l1_build.intake import (
    REPORT_NAME,
    IntakeReport,
    iter_compdb_entries,
    split_product_compdb,
)

Dsoftbus = "communication_dsoftbus"
Ace = "arkui_ace_engine"
COMMIT = "OpenHarmony-v6.0-Release"

#: manifest 里 dsoftbus 与 ace 的真实树路径。``ability_ability_runtime`` 那种
#: "仓名推不出路径"的情形在 ``test_l1.py`` 里已单独守着，这里只要两条能区分信号。
MANIFEST = {
    Dsoftbus: "foundation/communication/dsoftbus",
    Ace: "foundation/arkui/ace_engine",
}


def write_manifest(path: Path, mapping: dict[str, str] | None = None) -> Path:
    mapping = MANIFEST if mapping is None else mapping
    path.parent.mkdir(parents=True, exist_ok=True)
    projects = "".join(
        f'<project name="{name}" path="{tree}" revision="refs/tags/v"/>'
        for name, tree in mapping.items()
    )
    path.write_text(f"<manifest>{projects}</manifest>", encoding="utf-8")
    return path


def product_entry(
    tree: str, name: str, *, directory: str = "/opt/ohos/ohos-v6.0/out/rk3568"
):
    """一条**产品构建**形状的命令：``file`` 是源码树里 ``../..`` 上溯的相对路径。

    这正是 rk3568 那份交付 compdb 的形态 —— 相对 ``file`` + 构建机绝对
    ``directory``。信号①靠 ``file`` 里的树路径命中。
    """
    return {
        "directory": directory,
        "file": f"../../{tree}/{name}",
        "command": f"clang++ -c ../../{tree}/{name}",
    }


def write_product_compdb(path: Path, entries: list[object]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(entries, ensure_ascii=False, indent=1), encoding="utf-8")
    return path


def read_written(data_root: Path, repo: str) -> list:
    path = compdb_path(data_root, repo, COMMIT) / COMPDB_NAME
    return json.loads(path.read_text(encoding="utf-8"))


# ---------------------------------------------------------------- 落盘布局


def test_split_writes_the_layout_the_system_actually_reads(tmp_path: Path) -> None:
    """★ 写在 ``<data_root>/compdb/<repo>__<commit>/compile_commands.json``。

    这是 L3/L4 唯一会去找 compdb 的地方（``core.compdb_path``）。写偏一层，
    "导入成功"就与"下游看得到"不是一件事 —— 而两边都不会报错。
    """
    src = write_product_compdb(
        tmp_path / "compile_commands.json",
        [
            product_entry("foundation/communication/dsoftbus", "core/session.cpp"),
            product_entry("foundation/communication/dsoftbus", "core/bus_center.cpp"),
            product_entry("foundation/arkui/ace_engine", "core/pipeline.cpp"),
        ],
    )
    manifest = write_manifest(tmp_path / "repo_manifest.xml")
    data_root = tmp_path / "data"

    report = split_product_compdb(
        compdb=src,
        manifest=manifest,
        repos=[Dsoftbus, Ace],
        data_root=data_root,
        commit=COMMIT,
    )

    assert report.entries_total == 3
    assert report.by_repo == {Dsoftbus: 2, Ace: 1}
    assert read_written(data_root, Dsoftbus) == [
        product_entry("foundation/communication/dsoftbus", "core/session.cpp"),
        product_entry("foundation/communication/dsoftbus", "core/bus_center.cpp"),
    ]
    assert len(read_written(data_root, Ace)) == 1


def test_the_gate_and_the_intake_agree_entry_for_entry(tmp_path: Path) -> None:
    """★ 覆盖闸门数的数，与导入写进去的数，必须逐仓相等。

    闸门（``compdb_coverage``）与导入（``split_product_compdb``）各写一份判据的
    下场是：闸门说"这个仓被编过、放行进精度档"，而导入进去的条目里根本没有它 ——
    L4 于是拿着空 compdb 去编 PoC，且两边都不报错。所以两边必须共用
    ``entry_hits_repo``，这条断言就是那个"共用"的可执行形式。
    """
    entries = [
        product_entry("foundation/communication/dsoftbus", "core/session.cpp"),
        product_entry("foundation/arkui/ace_engine", "core/pipeline.cpp"),
        product_entry("foundation/communication/dsoftbus", "core/softbus_server.cpp"),
        {"directory": "/x", "file": "unrelated/third_party/foo.cpp", "command": "cc"},
    ]
    src = write_product_compdb(tmp_path / "compile_commands.json", entries)
    manifest = write_manifest(tmp_path / "repo_manifest.xml")
    data_root = tmp_path / "data"

    report = split_product_compdb(
        compdb=src,
        manifest=manifest,
        repos=[Dsoftbus, Ace],
        data_root=data_root,
        commit=COMMIT,
    )

    paths = {Dsoftbus: MANIFEST[Dsoftbus], Ace: MANIFEST[Ace]}
    for repo in (Dsoftbus, Ace):
        written = read_written(data_root, repo)
        assert (
            compdb_coverage(written, repo, repo_path=paths[repo])
            == report.by_repo[repo]
        )
        # 写进去的每一条都真的命中这个仓 —— 不是"多写几条凑数"。
        assert all(entry_hits_repo(e, repo, paths[repo]) for e in written)


def test_an_entry_hitting_two_repos_lands_in_both(tmp_path: Path) -> None:
    """命中几个仓就写进几个仓 —— 不做"一 entry 一仓"的归属切分。

    判据是**按仓独立**判的（``entry_hits_repo`` 一次只问一个仓），所以一条
    命令同时命中两个仓在判据这层是常态；"归属切分"是导入自己发明的一层，
    一旦发明出来，闸门数出的数与导入写下的数就再也不能逐条对上了。

    这里用一个同时含两仓树路径的相对路径把这种重叠造出来；真实语料里更常见的
    重叠形态是 ``-I`` 引用另一个仓的三方库（``third_party/icu``），而
    ``third_party_icu`` 如果也在语料里，那条命令就该同时进两个仓。
    """
    shared = {
        "directory": "/opt/ohos/ohos-v6.0/out/rk3568",
        "file": "../../foundation/communication/dsoftbus/../../../foundation/arkui/ace_engine/core/pipeline.cpp",
        "command": "clang++ -c pipeline.cpp",
    }
    src = write_product_compdb(tmp_path / "compile_commands.json", [shared])
    manifest = write_manifest(tmp_path / "repo_manifest.xml")
    data_root = tmp_path / "data"

    report = split_product_compdb(
        compdb=src,
        manifest=manifest,
        repos=[Dsoftbus, Ace],
        data_root=data_root,
        commit=COMMIT,
    )

    assert report.by_repo == {Dsoftbus: 1, Ace: 1}
    assert report.entries_written == 2
    assert report.unmatched == 0
    assert read_written(data_root, Dsoftbus) == [shared]
    assert read_written(data_root, Ace) == [shared]


# ---------------------------------------------------------------- 报告


def test_unmatched_and_missing_are_both_counted(tmp_path: Path) -> None:
    """没归属的与没命中的是两件不同的事，都要留痕。

    ``unmatched``：这条命令不属于任何**要的**仓（产品编的仓比语料多得多，
    大多数命令都落在这一格里，是正常的）。
    ``missing_repos``：**要的仓**一条都没命中 —— 这个产品不编它，或 manifest
    里没有它。这一格才是"为什么这个仓没有编译参数"的答案。
    """
    src = write_product_compdb(
        tmp_path / "compile_commands.json",
        [
            product_entry("foundation/communication/dsoftbus", "core/session.cpp"),
            product_entry("third_party/openssl", "crypto/engine/eng.cpp"),
            product_entry("base/hiviewdfx", "hilog.cpp"),
        ],
    )
    manifest = write_manifest(tmp_path / "repo_manifest.xml")
    data_root = tmp_path / "data"

    report = split_product_compdb(
        compdb=src,
        manifest=manifest,
        repos=[Dsoftbus, Ace],
        data_root=data_root,
        commit=COMMIT,
    )

    assert report.unmatched == 2
    assert report.missing_repos == [Ace]
    assert Dsoftbus in report.by_repo
    assert not (compdb_path(data_root, Ace, COMMIT) / COMPDB_NAME).exists()


def _finding(file: str, repo: str = Dsoftbus) -> Finding:
    sink = Loc(file=file, line=1, func="f")
    return Finding(
        finding_id="f1",
        repo=repo,
        query_id="q",
        cwe="CWE-476",
        source=sink,
        sink=sink,
        tier="precision",
    )


def test_context_reads_a_big_compdb_without_slurping_it(
    tmp_path: Path, ctx: StepContext
) -> None:
    """★ 大 compdb 不再因**大小**被拒收，也不会整份读进内存 —— 交付踩的就是这条。

    这里曾经有一条 64 MB 上限（``MAX_COMPDB_BYTES``）：超限**整份拒收**，
    表现出来与"这个仓没有编译参数"一模一样。而交付的产品 compdb 拆到单仓
    天然超标（``arkui_ace_engine`` 204 MB、``ability_ability_runtime``
    116 MB），于是"导入了"与"没导入"在下游看不出差别 —— 正是本项目最不能
    接受的那种静默失效。

    现在 ``context`` 走 :func:`compdb.iter_compdb_entries` 流式读，大小不再是
    内存问题：这里用一份两 MB 的 compdb 走一遍 ``context`` 的真实入口，
    断言 (a) 找得到 sink 那一条，(b) 交出去的**是迭代器不是列表** ——
    是列表就说明整份已经被读进内存了。
    """
    fat = "x" * 4000
    entries: list[object] = [
        product_entry("foundation/communication/dsoftbus", f"core/f{i}.cpp")
        | {"command": fat}
        for i in range(500)
    ]
    entries.append(product_entry("foundation/communication/dsoftbus", "core/exec.c"))
    src = write_product_compdb(tmp_path / "compile_commands.json", entries)
    manifest = write_manifest(tmp_path / "repo_manifest.xml")

    # ctx 的 workspace 根就是 tmp_path，所以 data_root 也给它 tmp_path：
    # 导入写在哪、下游去哪找，必须是同一个地方（这正是本文件的主题）。
    split_product_compdb(
        compdb=src,
        manifest=manifest,
        repos=[Dsoftbus],
        data_root=tmp_path,
        commit=COMMIT,
    )
    written = compdb_path(tmp_path, Dsoftbus, COMMIT) / COMPDB_NAME
    assert written.stat().st_size > 2_000_000

    found = context_mod._compdb_lookup(ctx, _finding("core/exec.c"))
    assert found is not None
    assert Path(found[0]) == written
    assert str(found[1]["file"]).endswith("core/exec.c")

    stream = context_mod._compdb_entries(ctx, _finding("core/exec.c"))
    assert stream is not None
    assert not isinstance(stream[1], list)  # 列表 = 整份已进内存
    assert iter(stream[1]) is stream[1]


def test_iteration_is_lazy_and_stops_early(tmp_path: Path) -> None:
    """迭代器是**惰性**的：要一条不该付整份的代价。

    大仓能读得动就靠这个 —— ``_compdb_lookup`` 命中即 return，后面的几百 MB
    根本不会被解析。这里用"读第一条后剩下的条数正确"锁住惰性，而不是断类型。
    """
    src = write_product_compdb(
        tmp_path / "compile_commands.json",
        [
            product_entry("foundation/communication/dsoftbus", f"core/f{i}.cpp")
            for i in range(50)
        ],
    )
    it = compdb_mod.iter_compdb_entries(src)
    first = next(it)
    assert isinstance(first, dict)
    assert "core/f0.cpp" in json.dumps(first)
    assert sum(1 for _ in it) == 49


def test_report_is_written_with_provenance(tmp_path: Path) -> None:
    """报告要能说清"这份 compdb 是哪一份" —— 源头 sha256 + 逐仓条目数。"""
    src = write_product_compdb(
        tmp_path / "compile_commands.json",
        [product_entry("foundation/communication/dsoftbus", "core/session.cpp")],
    )
    manifest = write_manifest(tmp_path / "repo_manifest.xml")
    data_root = tmp_path / "data"
    report_path = data_root / "compdb" / REPORT_NAME

    report = split_product_compdb(
        compdb=src,
        manifest=manifest,
        repos=[Dsoftbus],
        data_root=data_root,
        commit=COMMIT,
        report_path=report_path,
    )

    assert report.sources[str(src)] == hashlib.sha256(src.read_bytes()).hexdigest()
    assert (
        report.sources[str(manifest)]
        == hashlib.sha256(manifest.read_bytes()).hexdigest()
    )
    on_disk = json.loads(report_path.read_text(encoding="utf-8"))
    assert on_disk["commit"] == COMMIT
    assert on_disk["by_repo"] == {Dsoftbus: 1}
    assert on_disk["sources"][str(src)] == report.sources[str(src)]


def test_dry_run_touches_nothing_but_still_counts(tmp_path: Path) -> None:
    """先看清楚要花多少盘再决定 —— 但统计必须与真跑一致。"""
    src = write_product_compdb(
        tmp_path / "compile_commands.json",
        [
            product_entry("foundation/communication/dsoftbus", "core/session.cpp"),
            product_entry("foundation/arkui/ace_engine", "core/pipeline.cpp"),
        ],
    )
    manifest = write_manifest(tmp_path / "repo_manifest.xml")
    data_root = tmp_path / "data"

    report = split_product_compdb(
        compdb=src,
        manifest=manifest,
        repos=[Dsoftbus, Ace],
        data_root=data_root,
        commit=COMMIT,
        dry_run=True,
    )

    assert report.by_repo == {Dsoftbus: 1, Ace: 1}
    assert report.written == {}
    assert not (compdb_path(data_root, Dsoftbus, COMMIT) / COMPDB_NAME).exists()
    assert not (data_root / "compdb" / REPORT_NAME).exists()


# ---------------------------------------------------------------- 遮蔽


def test_a_second_suffix_is_refused_because_it_would_disable_the_lookup(
    tmp_path: Path,
) -> None:
    """★ 同一个仓写出第二个 ``<repo>__*`` 目录 = 把它的 compdb 变成读不到。

    ``context._compdb_entries`` 匹配到多个就返回 None（"不猜"）。所以"导入另一个
    版本"的真实后果不是"多一份可选"，而是**这个仓从有编译参数变成没有**，
    且全程不报错。默认必须拦住。

    这条尤其容易踩：L1 自己那条路按 ``<repo>__HEAD`` 落盘（``main.py`` 的
    ``HEAD`` 常量），交付导入若顺手用 manifest tag 当 ``--commit``，就正好
    造出这个遮蔽。
    """
    src = write_product_compdb(
        tmp_path / "compile_commands.json",
        [product_entry("foundation/communication/dsoftbus", "core/session.cpp")],
    )
    manifest = write_manifest(tmp_path / "repo_manifest.xml")
    data_root = tmp_path / "data"

    split_product_compdb(
        compdb=src,
        manifest=manifest,
        repos=[Dsoftbus],
        data_root=data_root,
        commit="HEAD",
    )

    with pytest.raises(ValueError, match="遮蔽下游读取"):
        split_product_compdb(
            compdb=src,
            manifest=manifest,
            repos=[Dsoftbus],
            data_root=data_root,
            commit="OpenHarmony-v6.0-Release",
        )

    # 拦住就是真的什么都没写：旧的那份还在，新的那份没出现。
    assert not (compdb_path(data_root, Dsoftbus, "OpenHarmony-v6.0-Release")).exists()

    # 同名重导是幂等的（覆盖自己），不算遮蔽。
    split_product_compdb(
        compdb=src,
        manifest=manifest,
        repos=[Dsoftbus],
        data_root=data_root,
        commit="HEAD",
    )
    # 显式放行才写第二份。
    split_product_compdb(
        compdb=src,
        manifest=manifest,
        repos=[Dsoftbus],
        data_root=data_root,
        commit="OpenHarmony-v6.0-Release",
        allow_shadow=True,
    )
    assert (
        compdb_path(data_root, Dsoftbus, "OpenHarmony-v6.0-Release") / COMPDB_NAME
    ).exists()


def test_a_sibling_repo_does_not_count_as_a_shadow(tmp_path: Path) -> None:
    """``communication_ipc`` 不是 ``communication_dsoftbus`` 的遮蔽。

    判据是 ``<repo>__*`` 而不是 ``startswith(repo)``：后者会把
    ``communication_ipc__HEAD`` 算成 ``communication`` 的遮蔽。
    """
    src = write_product_compdb(
        tmp_path / "compile_commands.json",
        [product_entry("foundation/communication/ipc", "core/ipc.cpp")],
    )
    manifest = write_manifest(
        tmp_path / "repo_manifest.xml",
        {**MANIFEST, "communication_ipc": "foundation/communication/ipc"},
    )
    data_root = tmp_path / "data"

    split_product_compdb(
        compdb=src,
        manifest=manifest,
        repos=["communication_ipc"],
        data_root=data_root,
        commit="HEAD",
    )
    # 另一个仓，不该被拦。
    split_product_compdb(
        compdb=src,
        manifest=manifest,
        repos=[Dsoftbus],
        data_root=data_root,
        commit="HEAD",
    )


# ---------------------------------------------------------------- 路径改写


def test_rewrite_root_moves_the_build_machine_prefix(tmp_path: Path) -> None:
    """构建机的绝对前缀换成本机的；**相对路径一个字节都不动**。

    产品 compdb 的 ``file``/``-I`` 是相对 ``directory`` 的，改了锚点它们跟着走。
    把相对路径改成绝对路径会让"同一份 compdb 在两台机器上"彻底不可复现。
    """
    entry = {
        "directory": "/opt/ohos/ohos-v6.0/out/rk3568/obj/foundation/communication/dsoftbus",
        "file": "../../foundation/communication/dsoftbus/core/session.cpp",
        "output": "/opt/ohos/ohos-v6.0/out/rk3568/obj/dsoftbus/session.o",
        "arguments": [
            "clang++",
            "-I/opt/ohos/ohos-v6.0/utils/",
            "-I../include",
            "-c",
            "session.cpp",
        ],
    }
    src = write_product_compdb(tmp_path / "compile_commands.json", [entry])
    manifest = write_manifest(tmp_path / "repo_manifest.xml")

    report = split_product_compdb(
        compdb=src,
        manifest=manifest,
        repos=[Dsoftbus],
        data_root=tmp_path / "data",
        commit=COMMIT,
        rewrite_root=("/opt/ohos/ohos-v6.0", "/srv/ohos-v6.0"),
    )

    written = read_written(tmp_path / "data", Dsoftbus)[0]
    assert (
        written["directory"]
        == "/srv/ohos-v6.0/out/rk3568/obj/foundation/communication/dsoftbus"
    )
    assert written["output"] == "/srv/ohos-v6.0/out/rk3568/obj/dsoftbus/session.o"
    assert written["file"] == "../../foundation/communication/dsoftbus/core/session.cpp"
    assert written["arguments"] == [
        "clang++",
        "-I/srv/ohos-v6.0/utils/",
        "-I../include",
        "-c",
        "session.cpp",
    ]
    assert report.rewrite == ["/opt/ohos/ohos-v6.0", "/srv/ohos-v6.0"]


def test_rewrite_reaches_prefixes_glued_to_compiler_switches(tmp_path: Path) -> None:
    """★ 前缀粘在 ``-I`` / ``-isystem`` / ``--sysroot=`` 后面时也要换掉。

    交付来的 rk3568 compdb 用的是 ``command`` 整串形态，一条命令里几十个
    ``-I/opt/ohos/ohos-v6.0/…``。按 ``startswith`` 逐字段比会**静默漏掉**
    全部 ``-I``（``"-I/disk2/…".startswith("/disk2/…")`` 是 ``False``），
    而漏掉的正是 L4 编译 PoC 要用的东西 —— 编译会失败，然后被读成"这仓编不了"。

    同时钉住边界规则：``ohos-v6.0-backup`` 这种"长得像但不是"的兄弟目录
    不能被顺手改掉。
    """
    entry = {
        "directory": "/opt/ohos/ohos-v6.0/out/rk3568/obj/foundation/communication/dsoftbus",
        "file": "../../foundation/communication/dsoftbus/core/session.cpp",
        "command": (
            "/opt/ohos/ohos-v6.0/prebuilts/clang/bin/clang++ "
            "-I/opt/ohos/ohos-v6.0/third_party/icu "
            "-isystem/opt/ohos/ohos-v6.0/third_party/json "
            "--sysroot=/opt/ohos/ohos-v6.0/out/rk3568/sysroot "
            "-I/opt/ohos/ohos-v6.0-backup/nope "
            "-c ../../foundation/communication/dsoftbus/core/session.cpp"
        ),
    }
    src = write_product_compdb(tmp_path / "compile_commands.json", [entry])
    manifest = write_manifest(tmp_path / "repo_manifest.xml")

    split_product_compdb(
        compdb=src,
        manifest=manifest,
        repos=[Dsoftbus],
        data_root=tmp_path / "data",
        commit=COMMIT,
        rewrite_root=("/opt/ohos/ohos-v6.0", "/srv/ohos-v6.0"),
    )

    command = read_written(tmp_path / "data", Dsoftbus)[0]["command"]
    assert "/srv/ohos-v6.0/prebuilts/clang/bin/clang++" in command
    assert "-I/srv/ohos-v6.0/third_party/icu" in command
    assert "-isystem/srv/ohos-v6.0/third_party/json" in command
    assert "--sysroot=/srv/ohos-v6.0/out/rk3568/sysroot" in command
    assert "/opt/ohos/ohos-v6.0-backup/nope" in command, "兄弟目录不能被顺手改掉"
    assert "/opt/ohos/ohos-v6.0/" not in command, "该换的前缀一个都不该剩下"


def test_without_rewrite_the_entry_is_passed_through_verbatim(tmp_path: Path) -> None:
    """不给 ``rewrite_root`` 就别动它 —— 交付包里那条原样的命令也要能留证。"""
    entry = {
        "directory": "/opt/ohos/ohos-v6.0/out/rk3568",
        "file": "../../foundation/communication/dsoftbus/core/session.cpp",
        "command": "clang++ -c session.cpp",
    }
    src = write_product_compdb(tmp_path / "compile_commands.json", [entry])
    manifest = write_manifest(tmp_path / "repo_manifest.xml")

    split_product_compdb(
        compdb=src,
        manifest=manifest,
        repos=[Dsoftbus],
        data_root=tmp_path / "data",
        commit=COMMIT,
    )

    assert read_written(tmp_path / "data", Dsoftbus) == [entry]


# ---------------------------------------------------------------- 流式解析


def test_iter_streams_an_array_across_chunk_boundaries(
    tmp_path: Path, monkeypatch
) -> None:
    """跨块边界不能切错 —— 这是整份流式读取唯一真正难的地方。

    把 ``_CHUNK`` 压到 64 字节，逼出两种边界：条目被切成两半（``raw_decode``
    读不全就抛 ``ValueError``，等下一块），以及**多字节字符**被切成两半
    （'' 是 3 字节 —— 逐块 ``bytes.decode`` 会在这里炸，增量解码器不会）。
    真实运行时 ``_CHUNK`` 是 4 MiB，一份 GB 级 compdb 里这两种边界各出现几万次。
    """
    entries = [
        {"file": f"a/{i}.cpp", "note": "跨块的中文字符" * 3, "command": "cc" * 40}
        for i in range(400)
    ]
    path = tmp_path / "big.json"
    path.write_text(json.dumps(entries, ensure_ascii=False), encoding="utf-8")
    monkeypatch.setattr(compdb_mod, "_CHUNK", 64)

    got = list(iter_compdb_entries(path, hasher=hashlib.sha256()))

    assert got == entries
    assert got[10]["note"] == "跨块的中文字符" * 3


def test_iter_handles_leading_whitespace_and_an_empty_array(tmp_path: Path) -> None:
    """文件头的空行/JSON 之外的空白，以及空数组 —— 都不该把解析器带偏。"""
    empty = tmp_path / "empty.json"
    empty.write_text("\n\n   []   \n", encoding="utf-8")
    assert list(iter_compdb_entries(empty)) == []

    spaced = tmp_path / "spaced.json"
    spaced.write_text('\n  [ {"a": 1} ,\n {"b": 2} ]\n', encoding="utf-8")
    assert list(iter_compdb_entries(spaced)) == [{"a": 1}, {"b": 2}]


def test_iter_refuses_a_file_that_is_not_a_top_level_array(tmp_path: Path) -> None:
    """★ 顶层不是数组就炸，绝不"返回 0 条"。

    返回 0 条的后果不是"少导了点东西"，是**导入报告说所有仓都没命中** ——
    而"这个产品不编那些仓"是个合法结论（rk3568 确实不编 liteos 那两个）。
    两种情形在产物上长得一模一样，所以必须在这里就分开。
    """
    jsonl = tmp_path / "entries.jsonl"
    jsonl.write_text('{"file": "a.cpp"}\n{"file": "b.cpp"}\n', encoding="utf-8")

    with pytest.raises(ValueError, match="顶层不是 JSON 数组"):
        list(iter_compdb_entries(jsonl))

    empty = tmp_path / "empty.json"
    empty.write_text("", encoding="utf-8")
    with pytest.raises(ValueError, match="顶层不是 JSON 数组"):
        list(iter_compdb_entries(empty))


def test_iter_hashes_the_whole_file_when_consumed_to_the_end(tmp_path: Path) -> None:
    """消费到结尾时，摘要就是**整份文件**的 —— 导入那趟正是这么用的。

    哈希挂在**读**那一侧（每次 ``fh.read`` 都 update 原始字节、解码前），
    所以它覆盖的是文件，不是"被解析成对象的那部分"。这也是为什么
    ``split_product_compdb`` 能在同一趟里既拆完又算出源头 sha256 ——
    2.8 GB 的文件不该为了算摘要再读一遍。

    反过来也成立且要知道：**中途撒手**得到的是只覆盖已读字节的摘要
    （生成器被 ``close``，剩下的块根本没读）。要"这份是哪一份"的凭证，
    就必须读到底 —— ``IntakeReport.sources`` 走的正是读到底那条路。
    """
    entries = [
        product_entry("foundation/communication/dsoftbus", f"core/f{i}.cpp")
        for i in range(50)
    ]
    src = write_product_compdb(tmp_path / "compile_commands.json", entries)
    hasher = hashlib.sha256()

    assert list(iter_compdb_entries(src, hasher=hasher)) == entries
    assert hasher.hexdigest() == hashlib.sha256(src.read_bytes()).hexdigest()


# ============================================================ manifest 解析
#
# ``manifest_projects`` 是**自动选靶**的仓名来源（``graph/discovery.py``），
# 而 ``manifest_repo_paths`` 是覆盖闸门的树路径来源。两者必须是**同一份解析**
# 的两个视图：一旦分叉，"发现说有这个仓"与"闸门说这个仓在树里"就对不上，
# 而两边都不报错。


def test_manifest_paths_are_a_pure_projection_of_projects(tmp_path: Path) -> None:
    """★ 两个视图的 ``path`` 必须逐条相同 —— 这是"只有一处解析"的回归锁。"""
    manifest = write_manifest(tmp_path / "manifest.xml")
    projects = manifest_projects(manifest)
    paths = manifest_repo_paths(manifest)

    assert set(projects) == set(paths)
    for name, proj in projects.items():
        assert proj.path == paths[name]
        assert proj.name == name


def test_manifest_projects_carries_revision_and_derives_the_fetch_url(
    tmp_path: Path,
) -> None:
    """``manifest_repo_paths`` 丢掉的 ``revision``/``remote``，这里必须留着。

    ``graph/discovery.py`` 的拉取路径要用它们拼克隆地址；丢了就只能靠仓名猜
    地址，而仓名推不出地址正是本项目已经踩过的坑。
    """
    manifest = tmp_path / "manifest.xml"
    manifest.write_text(
        "<manifest>"
        '<remote name="gitcode" fetch="https://gitcode.com/openharmony"/>'
        '<remote name="gitee" fetch="https://gitee.com/openharmony/"/>'
        '<project name="a" path="p/a" remote="gitcode" revision="deadbeef"/>'
        '<project name="b" path="p/b" remote="gitee"/>'
        "</manifest>",
        encoding="utf-8",
    )
    projects = manifest_projects(manifest)

    assert projects["a"].fetch_url == "https://gitcode.com/openharmony/a"
    assert projects["a"].revision == "deadbeef"
    # ``fetch`` 尾巴上的 ``/`` 不能拼出双斜杠。
    assert projects["b"].fetch_url == "https://gitee.com/openharmony/b"

    #: 交付清单里 353/456 个 ``<project>`` **不带** ``remote=``，根节点也没有
    #: ``default-remote`` —— 不给默认值时这些仓拼不出地址，这是如实的结果，
    #: 不是"随便挑一个 remote 顶上"。
    no_default = manifest_projects(manifest)
    assert "c" not in no_default
    assert manifest_projects(manifest, default_remote="gitcode")["a"].fetch_url == (
        "https://gitcode.com/openharmony/a"
    )


def test_manifest_projects_uses_the_default_remote_when_project_has_none(
    tmp_path: Path,
) -> None:
    """本机交付清单的真实形态：``<project>`` 不带 ``remote=``。

    实测 456 个 ``<project>`` 里只有 103 个带 ``remote="gitcode"``，其余 353 个
    什么都没有，``<manifest>`` 也没有 ``default-remote``。所以"从哪儿取"只能
    由配置给 —— 这正是 ``l0.discover_fetch_remote`` 存在的理由。
    """
    manifest = tmp_path / "manifest.xml"
    manifest.write_text(
        "<manifest>"
        '<remote name="gitcode" fetch="https://gitcode.com/openharmony"/>'
        '<project name="dsoftbus" path="foundation/communication/dsoftbus"/>'
        "</manifest>",
        encoding="utf-8",
    )

    assert manifest_projects(manifest)["dsoftbus"].fetch_url == ""
    with_default = manifest_projects(manifest, default_remote="gitcode")
    assert with_default["dsoftbus"].fetch_url == (
        "https://gitcode.com/openharmony/dsoftbus"
    )


def test_manifest_projects_skips_projects_without_a_path(tmp_path: Path) -> None:
    """★ 没有 ``path=`` 的 ``<project>`` 必须被跳过，而不是拿仓名当路径。

    本机那份清单里 ``build`` / ``docs`` / ``napi_generator`` 三条就是这种，
    这正是"456 个 ``<project>`` 只解析出 453 个仓"的**全部**原因。拿仓名
    顶上会造出一个树里不存在的路径，让覆盖闸门对一个假路径判命中。
    """
    manifest = tmp_path / "manifest.xml"
    manifest.write_text(
        "<manifest>"
        '<project name="has_path" path="p/a"/>'
        '<project name="no_path"/>'
        "</manifest>",
        encoding="utf-8",
    )
    projects = manifest_projects(manifest)

    assert set(projects) == {"has_path"}
    assert manifest_repo_paths(manifest) == {"has_path": "p/a"}


def test_manifest_projects_returns_empty_rather_than_raising(tmp_path: Path) -> None:
    """解析不了就返回空 —— 调用方据此记降级，而不是把整轮跑挂掉。"""
    missing = tmp_path / "nope.xml"
    assert manifest_projects(missing) == {}

    broken = tmp_path / "broken.xml"
    broken.write_text("<manifest><project name=", encoding="utf-8")
    assert manifest_projects(broken) == {}

    not_a_manifest = tmp_path / "other.xml"
    not_a_manifest.write_text("<foo><bar/></foo>", encoding="utf-8")
    assert manifest_projects(not_a_manifest) == {}


# ============================================================ 导入报告读回


def test_load_report_round_trips_what_the_producer_writes(tmp_path: Path) -> None:
    """读回器必须认生产者写下的格式 —— 两边同源，不另立一套。"""
    from ohos_audit.l1_build.intake import load_report

    report = IntakeReport(
        compdb="/src/compile_commands.json",
        manifest="/src/manifest.xml",
        commit="HEAD",
        data_root=str(tmp_path),
        entries_total=100,
        entries_written=42,
        by_repo={Dsoftbus: 30, Ace: 12},
        sources={"/src/compile_commands.json": "abc"},
    )
    path = tmp_path / COMPDB_DIRNAME / REPORT_NAME
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(report.as_json(), encoding="utf-8")

    got = load_report(tmp_path)

    assert got is not None
    assert got.by_repo == {Dsoftbus: 30, Ace: 12}
    assert got.entries_total == 100
    assert got.sources == {"/src/compile_commands.json": "abc"}


def test_load_report_returns_none_when_it_cannot_be_trusted(tmp_path: Path) -> None:
    """★★ 读不回来一律 ``None``，**绝不抛** —— 这是一次**可选**信息的缺失。

    把它升级成异常，等于让"这台机器上没导入过"变成一个致命错误；而"没有
    导入报告"是个完全正常的起点（``discover`` 还有另外三个源）。反过来，
    ``None`` 与"导入了但一个仓都没命中"是**两件事**，后者是本报告实例里
    ``by_repo={}`` 的正常情况，不能被归成 ``None``。
    """
    from ohos_audit.l1_build.intake import load_report

    #: 文件不在。
    assert load_report(tmp_path) is None
    assert load_report(tmp_path / "no_such_root") is None

    path = tmp_path / COMPDB_DIRNAME / REPORT_NAME
    path.parent.mkdir(parents=True, exist_ok=True)

    #: JSON 坏了。
    path.write_text("{not json", encoding="utf-8")
    assert load_report(tmp_path) is None

    #: 顶层不是对象。
    path.write_text("[1, 2, 3]", encoding="utf-8")
    assert load_report(tmp_path) is None

    #: 字段类型对不上（``by_repo`` 存成了 list）—— 同样按"没有报告"处理。
    path.write_text('{"compdb": "x", "by_repo": ["oops"]}', encoding="utf-8")
    assert load_report(tmp_path) is None

    #: ★ 但"导入了、一个仓都没命中"**不是** ``None``：那是一次真实的空导入，
    #:   归成 None 会把"这个产品没编任何想要的仓"这条信息抹掉。
    path.write_text(
        json.dumps(
            {
                "compdb": "x",
                "manifest": "m",
                "commit": "HEAD",
                "data_root": str(tmp_path),
                "by_repo": {},
            }
        ),
        encoding="utf-8",
    )
    empty_but_real = load_report(tmp_path)
    assert empty_but_real is not None
    assert empty_but_real.by_repo == {}
