"""L1 的测试。

第一性：这层最容易低估的是"历史 commit 构建"。
它失败意味着 L4 通道 B 与 L7 基准集<b>全部不可用</b>，
所以必须在阶段 0 就用最老的一条 CVE 验证。

本文件用假 Runner 走完整个降级链、缓存、编译数据库校验、构建前校验
与上下文组装，<b>全部不需要真实工具链</b>。

"需要真实工具链"曾经是两条空壳测试的 skip 理由（函数体只有 ``...``）。
它们要验的两件事——历史提交建的必须是那个快照、差分两侧必须只差被测
代码——其实都发生在<b>接缝</b>上：命令的 argv、工作目录、以及本层回填的
那两个锚点。假 Runner 能把这些全部看在眼里，而且看得比真构建更清楚：
真构建跑绿了也只说明"某一次构建成功了"，看不出它建的是哪一份代码。
真正需要真实环境的那部分（那个仓的 build.sh 在几年前能不能跑）留在
step-4 的端到端验收里，不该用一条空壳测试占位。
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from ohos_audit.core import (
    FALLBACK_BUILDWRAP_PATH_UNUSABLE,
    ArtifactStore,
    BuildError,
    BuildRequest,
    BuildResult,
    CommandResult,
    Finding,
    Instrument,
    Loc,
    TargetPlan,
    Workspace,
)

# 判据的实现在 core（定义只有一处），此处按层内习惯再导出。
# ``dual_version_rate`` 现在只做算术：``ok`` 由生产者（L4 的
# ``build_variants``）判定，见 core.acceptance 的 docstring。
from ohos_audit.l1_build import (
    DualVersionSample,
    dual_version_rate,
    precision_coverage,
)
from ohos_audit.l1_build.buildwrap import (
    BUILDWRAP_DIRNAME,
    SHIM_NAMES,
    collect_compdb,
    read_shim_log,
    wrapper_dir,
    write_wrapper,
)
from ohos_audit.l1_build.coarse import (
    MAX_SEEDS,
    _parse_clang_tidy,
    _parse_semgrep,
    scan_breadth,
)
from ohos_audit.l1_build.compdb import (
    COMPDB_DIRNAME,
    COMPDB_NAME,
    DB_DIRNAME,
    _binary_for,
    _delivery_tree,
    _mirror_source,
    _unusable_command_path,
    build_breadth,
    build_precision,
    db_path,
    extract_compdb,
    source_root_for,
)
from ohos_audit.l1_build.context import (
    build_context,
    compile_config,
    estimate_tokens,
    extract_function_body,
)
from ohos_audit.l1_build.degradation import (
    CHAIN,
    NO_POC_TIERS,
    build_subject,
    mark_unverifiable,
    next_tier,
    to_degradation,
)
from ohos_audit.l1_build.main import _build_repo, _tier_note, run, run_historical
from ohos_audit.l1_build.replay import output_dirs, probe_argv
from ohos_audit.l1_build.schema import BuildLog, BuildResults, TargetPlans
from ohos_audit.l1_build.service import _version_token, build_service

from .conftest import FakeGit, FakeRunner, write_compdb


def _observe(
    ctx, repo: str = "communication_dsoftbus", commit: str = "HEAD"
) -> str:
    """精度档要跑的那条命令的 argv[0]：L1 生成的 ``observe.sh``。

    见 ``l1_build.buildwrap``：CodeQL 的 ``--command`` **不经过 shell**
    （按空白切词后直接 exec），所以带 ``cd`` / ``&&`` 的构建命令必须先
    落成脚本文件。L1 自己跑的是<b>带编译器桩</b>的 ``observe.sh``，
    交给 L2 的是不带桩的 ``build.sh`` —— 桩若混进后者会盖掉 CodeQL 的
    编译器 mimic，产出一个退出码为 0 的空库。

    假 Runner 按 argv[0] 是否在 ``present`` 里判"工具在不在"，
    所以要让它认这个动态生成的路径，得先算出它。
    """
    return str(wrapper_dir(ctx, repo, commit) / "observe.sh")


# ============================================================ 降级链


def test_degradation_chain_is_ordered() -> None:
    assert CHAIN == ("precision", "breadth", "lexical")
    assert next_tier("precision") == "breadth"
    assert next_tier("breadth") == "lexical"
    assert next_tier("lexical") is None


def test_degradation_chain_rejects_unknown() -> None:
    assert next_tier("nonsense") is None


def test_degradation_wording_follows_target_tier() -> None:
    """话术按目标档选：报告读者关心的是"现在拿到了什么能力"。"""
    to_breadth = to_degradation(
        repo="r", commit="HEAD", from_tier="precision", to_tier="breadth", error="没 build.sh"
    )
    to_lexical = to_degradation(
        repo="r", commit="HEAD", from_tier="breadth", to_tier="lexical", error="没 codeql"
    )
    assert to_breadth.fallback != to_lexical.fallback
    assert to_breadth.impact != to_lexical.impact
    assert "→" in to_breadth.error


def test_unknown_target_tier_is_worded_conservatively() -> None:
    """★ 说重了只是让人多看一眼；说轻了会让未验证的产物被当成已验证。"""
    unknown = to_degradation(
        repo="r", commit="HEAD", from_tier="precision", to_tier="又新加了一档", error="x"
    )
    lexical = to_degradation(
        repo="r", commit="HEAD", from_tier="breadth", to_tier="lexical", error="x"
    )
    assert unknown.fallback == lexical.fallback


def test_mark_unverifiable_is_idempotent() -> None:
    once = mark_unverifiable(BuildResult(status="ok", degraded_to="breadth"))
    twice = mark_unverifiable(once)
    assert once == twice
    assert once.poc_capable is False
    assert once.degraded_to in NO_POC_TIERS


def test_mark_unverifiable_leaves_precision_alone() -> None:
    """★ ``degraded_to is None`` 的意思是"没有降级"，不是"不知道档位"。

    第一性：这一条要是写错，精度档真实构建成功的结果会被改写成
    ``degraded_to="lexical"``，于是 ``_build_repo`` 里
    ``"precision" if poc_capable else "breadth"`` 永远选不到 precision，
    报告里精度档覆盖率<b>恒为 0</b>——而不报任何错。

    这正是本次实现中真实出现过的一个缺陷，所以这条测试留着。
    """
    precision_ok = BuildResult(
        status="ok",
        binary="/out/ohos-sdk",
        compdb="/db/compile_commands.json",
        degraded_to=None,  # 没降过档
        poc_capable=True,
    )
    after = mark_unverifiable(precision_ok)
    assert after == precision_ok
    assert after.poc_capable is True
    assert after.degraded_to is None


# ============================================================ 缓存 key


def test_build_cache_key_includes_toolchain_version() -> None:
    """★ 工具链升级会改变结果，必须进 key。"""
    a = ArtifactStore.key(repo="r", commit="c", tool_version="gn-1.0")
    b = ArtifactStore.key(repo="r", commit="c", tool_version="gn-2.0")
    assert a != b


def test_build_cache_key_is_instrument_order_independent() -> None:
    """探针顺序不该影响缓存。"""
    a = ArtifactStore.key(instrument=["a", "b"], repo="r")
    b = ArtifactStore.key(instrument=["b", "a"], repo="r")
    assert a == b


def test_build_request_defaults_to_precision() -> None:
    """默认走精度档 —— 需要 PoC 的目标必须落在精度档。"""
    req = BuildRequest(repo="r", commit="c")
    assert req.tier == "precision"
    assert req.sanitizers == []
    assert req.patch is None


def test_version_token_takes_the_stable_part() -> None:
    """★ 版本输出里常带构建时间与主机名，原样进指纹会让缓存永远不命中。

    而缓存失效是静默的——只是变慢，没人会去查。
    """
    assert _version_token("gn version 1.2.3\nbuilt on 2026-01-02 by ci") == "1.2.3"
    assert _version_token("clang version 14.0.0 (host-x86)") == "14.0.0"
    assert _version_token("") == "unknown"
    # 同一版本、不同构建时间 → 同一个指纹
    assert _version_token("ninja 1.11\n2026-01-01") == _version_token("ninja 1.11\n2026-09-01")


def test_service_cache_key_carries_the_toolchain_fingerprint(ctx, tmp_path) -> None:
    """★ 工具链升级会改变结果。指纹不进 key → 升级后命中旧结果，
    而那看起来完全正常。"""
    from ohos_audit.core import Config, RunContext, StepContext, Workspace

    req = BuildRequest(repo="r", commit="c")
    keys = []
    for version in ("1.11", "1.12"):
        ws = Workspace.create(tmp_path / version, run_id="r")
        inner = StepContext.create(Config(), RunContext(repos=["r"]), ws)
        runner = FakeRunner(
            present={"ninja"},
            responses={"ninja": CommandResult(argv=("ninja",), returncode=0, stdout=f"{version}\n")},
        )
        service = build_service(inner, runner=runner)
        assert f"ninja={version}" in service.toolchain_version
        keys.append(service._cache_key(req))

    assert keys[0] != keys[1], "换了工具链版本却得到同一个缓存 key"


def test_service_cache_key_carries_the_product_name(tmp_path) -> None:
    """★ 换 ``--product-name`` 必须换缓存 key。

    第一性：产品名决定编译数据库落在 ``out/<product_name>/`` 下的哪一份。
    它不进 key，换产品名就会命中<b>为另一个产品构建的</b>编译数据库——
    那份产物与被测目标不是同一个东西，但它是有效的、构建是成功的，
    因此不会有任何报错，只有结果悄悄错掉。

    这正是本项目最想避免的那类静默失效：不报错的错误答案。
    """
    from ohos_audit.core import Config, RunContext, StepContext, Workspace

    req = BuildRequest(repo="r", commit="c")
    keys = []
    for product in ("ohos-sdk", "ohos-arm64"):
        ws = Workspace.create(tmp_path / product, run_id="r")
        cfg = Config()
        cfg.l1.product_name = product
        inner = StepContext.create(cfg, RunContext(repos=["r"]), ws)
        service = build_service(inner, runner=FakeRunner())
        keys.append(service._cache_key(req))

    assert keys[0] != keys[1], "换了产品名却得到同一个缓存 key"


def test_service_cache_key_carries_the_coverage_criteria(tmp_path) -> None:
    """★ 覆盖闸门的判据也要进 key —— 与 ``product_name`` 同一条理由。

    闸门判"这份 compdb 有没有编到被测仓"用的是 ``l1.repo_paths`` /
    ``l1.repo_manifest``。判据不进 key 的后果分两个方向，**两个都是
    这条闸门被缓存绕过**：

      · 判据<b>收紧</b>后命中原先放行的 ``ok`` ⇒ 假阳性又回来了；
      · 判据<b>放松</b>后命中原先判 0 的 ``compdb_no_coverage`` ⇒
        白白丢精度档，而且看起来像是"这个仓就是编不了"。

    只进精度档：广度档是 ``--build-mode=none``，压根没有 compdb 可查。
    """
    from ohos_audit.core import Config, RunContext, StepContext, Workspace

    #: 同一个工作区、同一份 RunContext —— **只变 repo_paths**。换个工作区
    #: 会连 ``source_root`` 一起变，而它本来就在 key 里，那样测出来的差异
    #: 证明不了这一维进了 key。
    ws = Workspace.create(tmp_path, run_id="r")
    variants = (
        {},
        {"communication_dsoftbus": "foundation/communication/dsoftbus"},
    )

    def keys_for(tier: str) -> list[str]:
        out = []
        for repo_paths in variants:
            cfg = Config()
            cfg.l1.product_name = "ohos-arm64"
            cfg.l1.repo_paths = dict(repo_paths)
            inner = StepContext.create(cfg, RunContext(repos=["r"]), ws)
            out.append(
                build_service(inner, runner=FakeRunner())._cache_key(
                    BuildRequest(repo="r", commit="c", tier=tier)
                )
            )
        return out

    precision = keys_for("precision")
    assert precision[0] != precision[1], "换了 repo_paths 却得到同一个缓存 key"

    # 广度档不查覆盖 ⇒ 同一维不该造成无谓的失效。
    breadth = keys_for("breadth")
    assert breadth[0] == breadth[1], "广度档没有 compdb 可查，不该被这条判据刷掉缓存"


def test_build_service_reports_absent_tools(ctx) -> None:
    service = build_service(ctx, runner=FakeRunner())
    assert service.toolchain_version == "gn=absent;ninja=absent;clang=absent;codeql=absent"


def test_build_service_says_out_loud_that_instruments_were_not_applied(
    ctx, repo_root
) -> None:
    """★ 请求里带探针而 L1 没插桩 —— 必须出声，不能只当缓存 key 用。

    第一性：``BuildRequest.instrument`` 是一条**声明**，不是一个已经发生的事实。
    它进了缓存 key，却没有任何一处把它变成被编译源码上的那一行。于是产物里
    没有探针，而调用方（通道 B）是按"我请求了探针"填的 ``instrumented=True``。
    这个组合最坏的地方在于**探针不在与没走到 sink 在产物上完全一样**：
    每次运行都没有 SINK_HIT，而报告会把"没有 SINK_HIT"读成"路径没经过 sink"。

    L4 那边看得见"探针不在二进制里"，看不见"是没插、还是被内联吃掉"——
    这两件事一个要接插桩这条线、一个要换优化开关。说清是哪一种只能在构建侧，
    因为只有构建侧知道自己做过什么。
    """
    (repo_root / "build.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    write_compdb(repo_root / "out" / "ohos-sdk" / COMPDB_NAME, entries=2)
    observe = _observe(ctx, commit=_SHA_VULN)
    runner = _podman_runner({str(repo_root): (_SHA_VULN, False)}, observe=observe)

    service = build_service(ctx, runner=runner)
    result = service.build(
        BuildRequest(
            repo="communication_dsoftbus",
            commit=_SHA_VULN,
            tier="precision",
            image="ohos-poc:latest",
            instrument=[Instrument(file="src/session.cpp", line=42, symbol="Decode")],
        )
    )

    assert result.status == "ok", "前提：这一条测的是'建成了但没插桩'"
    notes = [
        d for d in ctx.degradations.items if d.fallback == "instrument_not_applied"
    ]
    assert len(notes) == 1, "请求了探针却没插桩，必须在报告里看得见"
    assert "Decode" in notes[0].error, "要点名是哪个探针没插上"
    assert "缓存 key" in notes[0].error, "说清它只到了哪里，读者才知道该改哪儿"

    # 不带探针的请求不该把这条降级刷出来：它说的是"探针没进去"，
    # 而那时根本没有探针要进去。计数不变即证明。
    plain = build_service(ctx, runner=runner)
    plain.build(
        BuildRequest(
            repo="communication_dsoftbus",
            commit=_SHA_VULN,
            tier="precision",
            image="ohos-poc:latest",
        )
    )
    assert (
        len([d for d in ctx.degradations.items if d.fallback == "instrument_not_applied"])
        == 1
    ), "没有探针的请求不该记这条"


# ============================================================ 编译数据库


def test_extract_compdb_accepts_a_nonempty_database(tmp_path) -> None:
    source = write_compdb(tmp_path / "out" / COMPDB_NAME, entries=3)
    destination = tmp_path / "db" / COMPDB_NAME
    assert extract_compdb(source.parent, destination) == destination
    assert len(json.loads(destination.read_text(encoding="utf-8"))) == 3


def test_extract_compdb_rejects_an_empty_database(tmp_path) -> None:
    """★ 空 compdb 比没有 compdb 更危险。

    下游看到"文件存在"会以为构建成功了，然后在零个翻译单元上跑分析，
    得到"零发现"并把它当成"没有问题"。这是本项目最不能接受的那种静默失效。
    """
    write_compdb(tmp_path / "out" / COMPDB_NAME, entries=0)
    with pytest.raises(BuildError) as err:
        extract_compdb(tmp_path / "out", tmp_path / "db" / COMPDB_NAME)
    assert "0 条编译命令" in str(err.value)


def test_extract_compdb_rejects_a_missing_database(tmp_path) -> None:
    with pytest.raises(BuildError):
        extract_compdb(tmp_path / "out", tmp_path / "db" / COMPDB_NAME)


def test_extract_compdb_rejects_malformed_json(tmp_path) -> None:
    out = tmp_path / "out"
    out.mkdir()
    (out / COMPDB_NAME).write_text("{ 这不是 JSON", encoding="utf-8")
    with pytest.raises(BuildError):
        extract_compdb(out, tmp_path / "db" / COMPDB_NAME)


def test_empty_compdb_becomes_a_degradation_not_a_crash(ctx, repo_root) -> None:
    """低层纯函数抛异常，调用方在知道上下文的地方转成降级——这是分工。"""
    (repo_root / "build.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    write_compdb(repo_root / "out" / "ohos-sdk" / COMPDB_NAME, entries=0)

    runner = FakeRunner(present={_observe(ctx)})
    result = build_precision(ctx, "communication_dsoftbus", "HEAD", "ohos-sdk", runner=runner)

    assert result.status == "failed"
    assert result.poc_capable is False
    assert any(d.fallback == "compdb_empty" for d in ctx.degradations.items)


# ============================================================ 精度档的两道闸门
#
# 第一性：``compdb_empty`` 那一关只保证"文件存在且非空"。一份**构造完全
# 合法、编的却是别的代码树**的 compdb 能原样通过它——``ohos-sdk`` 那次
# 交付就是：2530 条、3282/3282 退出码 0、``out/<product>/`` 布局全对，
# 而命中语料仓 0 条（编的全是 SDK 宿主工具的依赖）。
#
# 于是 L1 报 ``poc_capable=true``、``actual_tier=precision``，一路传到
# L7 的精度档覆盖率上。**这比构建失败更糟，因为它不报错。**
# 这一节守的就是"精度档"这个声明必须为真。


def _product_build_compdb(out_dir: Path, *files: str) -> Path:
    """造一份 gn/ninja 形状的 compdb：``file`` 是源码树相对路径。

    真实的 ninja 导出里 ``file`` 常是相对 ``directory`` 的
    ``../../<树路径>``；这里用同样的形状，好让信号①去啃它。
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / COMPDB_NAME
    path.write_text(
        json.dumps(
            [
                {
                    "directory": str(out_dir),
                    "file": f"../../{rel}",
                    "command": f"clang++ -c ../../{rel}",
                }
                for rel in files
            ]
        ),
        encoding="utf-8",
    )
    return path


def _ohos_tree(tmp_path: Path, *files: str) -> Path:
    """一棵**独立于被测仓**的 OHOS 源码树，``out/ohos-sdk/`` 里带 compdb。

    为什么要独立：真实的 ``ohos-sdk`` 构建跑在工作区根（``/opt/ohos/ohos``）
    上，``out/`` 在那里、被测仓在 ``repos/<repo>``，两者不互相包含。把
    compdb 造在被测仓目录<b>里</b>会让信号②无脑命中（路径里天然有仓名），
    于是这条测试就测不到信号①了。
    """
    (tmp_path / "build.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    _product_build_compdb(tmp_path / "out" / "ohos-sdk", *files)
    return tmp_path


def test_precision_rejects_a_compdb_that_compiles_another_code_tree(
    ctx, tmp_path
) -> None:
    """★ 交付包里那份 ``ohos-sdk`` compdb 的形状，浓缩成三条。

    构建成功、compdb 非空、``out/<product>/`` 布局正确——**唯一的错**是
    它编的代码树里没有被测仓。覆盖闸门要在这里判失败并留痕，否则
    ``poc_capable=true`` 就是一句假话。
    """
    ohos = _ohos_tree(
        tmp_path,
        "third_party/openssl/crypto/engine/eng_all.c",
        "ark/runtime_core/ecmascript/x.cpp",
        "utils/native/base/src/thread.cpp",
    )

    runner = FakeRunner(present={_observe(ctx)})
    result = build_precision(
        ctx, "communication_dsoftbus", "HEAD", "ohos-sdk",
        source_root=ohos, runner=runner,
    )

    assert result.status == "failed"
    assert result.poc_capable is False
    assert any(d.fallback == "compdb_no_coverage" for d in ctx.degradations.items)
    # 话术要能诊断：读者得知道它期望的是什么，才能自己去看构建选对没有。
    error = next(
        d.error for d in ctx.degradations.items if d.fallback == "compdb_no_coverage"
    )
    assert "communication_dsoftbus" in error
    assert "3 条" in error, "条数要报出来：'0 条' 与 '3 条' 是两种不同的错"


def test_precision_accepts_a_compdb_with_ohos_tree_paths(ctx, tmp_path) -> None:
    """★ 反向：真的编到本仓时必须放行。

    闸门写严了就是恒失败的开关——那和恒真的开关一样没用，只是换了个
    方向骗人。``communication/dsoftbus/`` 的前缀用 ``_`` 连起来正好是
    仓名，信号①据此放行。注意这条**只能**靠信号①：解析后的路径里是
    ``communication/dsoftbus`` 两段，没有 ``/communication_dsoftbus/``。
    """
    ohos = _ohos_tree(
        tmp_path,
        "communication/dsoftbus/core/session.cpp",
        "communication/dsoftbus/adapter/netbus.cpp",
    )

    runner = FakeRunner(present={_observe(ctx)})
    result = build_precision(
        ctx, "communication_dsoftbus", "HEAD", "ohos-sdk",
        source_root=ohos, runner=runner,
    )

    assert result.status == "ok"
    assert result.poc_capable is True


def test_precision_accepts_a_compdb_from_a_shim_or_snapshot(ctx, repo_root) -> None:
    """★ 锁住信号②：逐仓自建与快照构建的 compdb **没有** OHOS 树那一段。

    编译器桩记的是 ``directory`` = 那次构建的检出、``file`` = 它下面的
    绝对路径（``buildwrap.read_shim_log`` / ``_source_of``）；通道 B 的
    ``fix^``/``fix`` 快照按 ``<snapshots>/<repo>/<cve>/<sha>`` 物化。
    两条路的共同点是路径里含 ``/<repo>/``，而不是含树路径。

    只留信号①会让这两条路全部误杀——而误杀的代价不是"少报一个精度档"，
    是 ``l1.build_scripts``（mksh 实际能用的那条）与差分验证<b>整个失效</b>。
    这条测试就是防将来有人把它"简化"成只剩信号①。
    """
    (repo_root / "build.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    out = repo_root / "out" / "ohos-sdk"
    out.mkdir(parents=True, exist_ok=True)
    (out / COMPDB_NAME).write_text(
        json.dumps(
            [
                {
                    "directory": str(repo_root),
                    "file": str(repo_root / "src" / "session.cpp"),
                    "command": "clang++ -c src/session.cpp",
                },
                {
                    "directory": str(repo_root),
                    "file": str(repo_root / "src" / "netbus.cpp"),
                    "command": "clang++ -c src/netbus.cpp",
                },
            ]
        ),
        encoding="utf-8",
    )

    runner = FakeRunner(present={_observe(ctx)})
    result = build_precision(ctx, "communication_dsoftbus", "HEAD", "ohos-sdk", runner=runner)

    assert result.status == "ok"
    assert result.poc_capable is True


def test_precision_refuses_to_build_without_a_product_name(ctx, repo_root) -> None:
    """★ 产品名是精度档的必要输入，不是可选装饰。

    没配的话 ``out/<target>/`` 塌缩成 ``out/``，而 ``_find_compdb`` 的
    ``out/*/compile_commands.json`` 通配**仍然能找到别的产品的 compdb**
    ——构建成功、产物齐全、只是编错了东西。所以默认产品构建必须拦截。显式组件构建无需产品名，
    但不得读取其他产品留下的编译数据库。
    """
    (repo_root / "build.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    write_compdb(repo_root / "out" / "ohos-sdk" / COMPDB_NAME, entries=2)

    runner = FakeRunner(present={_observe(ctx)})
    result = build_precision(ctx, "communication_dsoftbus", "HEAD", "", runner=runner)

    assert result.status == "failed"
    assert result.poc_capable is False
    assert any(d.fallback == "product_name_missing" for d in ctx.degradations.items)
    # 拦在构建之前：不该有任何命令被跑出去。
    assert not runner.calls, "产品名缺失时不该还在构建上花时间"


def test_precision_refuses_a_blank_but_present_product_name(ctx, repo_root) -> None:
    """空白串与空串是同一件事：``out/   /`` 一样对不上任何产品。"""
    (repo_root / "build.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    write_compdb(repo_root / "out" / "ohos-sdk" / COMPDB_NAME, entries=2)

    runner = FakeRunner(present={_observe(ctx)})
    result = build_precision(ctx, "communication_dsoftbus", "HEAD", "   ", runner=runner)

    assert result.poc_capable is False
    assert any(d.fallback == "product_name_missing" for d in ctx.degradations.items)


def test_product_name_has_no_safe_default(monkeypatch) -> None:
    """★ 没有安全默认值——所以默认就是"没配"。

    ``ohos-sdk`` 曾经是默认值，它唯一"对得上"的是路径形状：``out/ohos-sdk/``
    确实会被建出来、``_find_compdb`` 确实能找着。但它编的是 SDK 宿主工具，
    与被测仓毫无关系。默认值在这里的每一次"能用"都是假的。
    """
    from ohos_audit.core import Config
    from ohos_audit.core.config import L1Config

    assert L1Config().product_name == ""
    assert Config().l1.product_name == ""

    # 但部署时必须注入得进来——环境覆盖是本项目配产品名的正式途径。
    monkeypatch.setenv("OHOS_AUDIT__L1__PRODUCT_NAME", "rk3568")
    assert Config.load().l1.product_name == "rk3568"


# ---------------------------------------------------- 覆盖闸门的权威判据：manifest
#
# 第一性：**OHOS 的仓名与它在源码树里的路径没有函数关系**。实测某真实设备
# 工作区（244 个 project）：
#
#     ability_ability_runtime  → foundation/aafwk/standard
#     arkui_ace_engine         → foundation/ace/ace_engine
#     startup_appspawn         → base/startup/appspawn_standard
#     communication_dsoftbus   → foundation/communication/dsoftbus   ← 只是巧合
#
# 那份工作区里 29 个语料仓真值覆盖 9 个，而"任意连续目录名"的启发式只放行
# 6 个——漏掉的三个里 ``arkui_ace_engine`` 条目最多（4949 条）。**没有任何
# 启发式能替代 manifest**，所以覆盖闸门必须以 manifest 为准。


def _repo_manifest(path: Path, mapping: dict[str, str]) -> Path:
    """写一份最小可解析的 repo manifest。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    projects = "".join(
        f'<project name="{name}" path="{tree}" revision="refs/tags/v"/>'
        for name, tree in mapping.items()
    )
    path.write_text(f"<manifest>{projects}</manifest>", encoding="utf-8")
    return path


def test_precision_uses_the_manifest_found_in_the_workspace(ctx, tmp_path) -> None:
    """★ manifest 说了算：``ability_ability_runtime`` 编在 ``foundation/aafwk/standard``。

    这条路径**任何按仓名猜的规则都猜不出来**——闸门只认 manifest 给的
    路径时才会放行。manifest 就放在交付包的真实位置
    （``out/<product>/delivery_docs/repo_manifest.xml``），靠自动发现读到。
    """
    ohos = _ohos_tree(
        tmp_path,
        "foundation/aafwk/standard/services/ability_manager/src/x.cpp",
        "foundation/aafwk/standard/interfaces/inner_api/y.cpp",
    )
    _repo_manifest(
        ohos / "out" / "ohos-sdk" / "delivery_docs" / "repo_manifest.xml",
        {"ability_ability_runtime": "foundation/aafwk/standard"},
    )

    runner = FakeRunner(present={_observe(ctx, "ability_ability_runtime")})
    result = build_precision(
        ctx, "ability_ability_runtime", "HEAD", "ohos-sdk",
        source_root=ohos, runner=runner,
    )

    assert result.status == "ok", "manifest 给的路径命中时必须放行"
    assert result.poc_capable is True


def test_manifest_at_the_workspace_root_is_found_when_the_checkout_has_none(
    ctx, tmp_path
) -> None:
    """★ 交付包给的是**工作区级** manifest —— 它落在 ``repos/`` 的上一层。

    ``find_repo_manifest`` 只看得到传进去的那**一个**目录，而被测仓的
    checkout 里通常没有 manifest（一个仓的克隆不等于一个工作区）。所以
    找完 checkout 还得再往工作区根找一次。少了这一步，"把 compdb 与
    manifest 一起导进 data_root" 就仍要人手写一行 ``l1.repo_manifest``，
    而漏写**不报错**：启发式少认一个仓，只在 degradations 里留条痕。

    用例刻意挑启发式**注定猜错**的仓：真树路径是
    ``applications/standard/settings``，按名字猜只会得到
    ``applications/settings``。
    """
    (tmp_path / "ohos").mkdir()
    ohos = _ohos_tree(
        tmp_path / "ohos",
        "applications/standard/settings/src/x.cpp",
    )
    _repo_manifest(
        ctx.workspace.root / "repo_manifest.xml",
        {"applications_settings": "applications/standard/settings"},
    )

    runner = FakeRunner(present={_observe(ctx, "applications_settings")})
    result = build_precision(
        ctx, "applications_settings", "HEAD", "ohos-sdk",
        source_root=ohos, runner=runner,
    )

    assert result.status == "ok", "工作区根上的 manifest 必须被发现"
    assert result.poc_capable is True


def test_manifest_beats_the_heuristic_in_both_directions(ctx, tmp_path) -> None:
    """★ manifest 说不在，就不在——**哪怕启发式正想说"在"**。

    这条最要紧。启发式对 ``communication_dsoftbus`` 会命中
    ``communication/dsoftbus/...``；而 manifest 说这个仓在
    ``foundation/communication/dsoftbus``。此时若让启发式插嘴，闸门就退回
    成"按名字猜"，也就守不住它本该守的东西。有权威答案时，它<b>取代</b>
    启发式，而不是与它取或。
    """
    ohos = _ohos_tree(tmp_path, "communication/dsoftbus/core/session.cpp")
    _repo_manifest(
        ohos / "out" / "ohos-sdk" / "delivery_docs" / "repo_manifest.xml",
        {"communication_dsoftbus": "foundation/communication/dsoftbus"},
    )

    runner = FakeRunner(present={_observe(ctx)})
    result = build_precision(
        ctx, "communication_dsoftbus", "HEAD", "ohos-sdk",
        source_root=ohos, runner=runner,
    )

    assert result.poc_capable is False
    error = next(
        d.error for d in ctx.degradations.items if d.fallback == "compdb_no_coverage"
    )
    # 话术必须报出权威路径，读者才知道该去核对什么。
    assert "foundation/communication/dsoftbus" in error


def test_explicit_repo_paths_config_overrides_the_manifest(ctx, tmp_path) -> None:
    """``l1.repo_paths`` 是最高优先级——私有分支改了目录布局时用它。

    与 ``build_scripts`` 同一类"环境知识"槽位：构建怎么跑、代码在树的
    哪儿，都是工具推不出来、只能被告知的事实。
    """
    ohos = _ohos_tree(
        tmp_path,
        "vendor/acme/priv_dsoftbus/src/session.cpp",
    )
    _repo_manifest(
        ohos / "out" / "ohos-sdk" / "delivery_docs" / "repo_manifest.xml",
        {"communication_dsoftbus": "foundation/communication/dsoftbus"},
    )
    ctx.cfg.l1.repo_paths["communication_dsoftbus"] = "vendor/acme/priv_dsoftbus"

    runner = FakeRunner(present={_observe(ctx)})
    result = build_precision(
        ctx, "communication_dsoftbus", "HEAD", "ohos-sdk",
        source_root=ohos, runner=runner,
    )

    assert result.poc_capable is True, "显式覆盖表要压过 manifest"


def test_a_repo_absent_from_the_manifest_falls_back_to_the_heuristic(
    ctx, tmp_path
) -> None:
    """manifest 里没这个仓 ⇒ 退回启发式，**不是**直接判"没覆盖"。

    manifest 可能是被裁剪过的（只冻结了一部分组件）。把"清单里没有"当成
    "没编译"会把裁剪过的清单变成一台误杀机器。判 0 与否交给启发式。
    """
    ohos = _ohos_tree(tmp_path, "communication/dsoftbus/core/session.cpp")
    _repo_manifest(
        ohos / "out" / "ohos-sdk" / "delivery_docs" / "repo_manifest.xml",
        {"third_party_mksh": "third_party/mksh"},
    )

    runner = FakeRunner(present={_observe(ctx)})
    result = build_precision(
        ctx, "communication_dsoftbus", "HEAD", "ohos-sdk",
        source_root=ohos, runner=runner,
    )

    assert result.poc_capable is True, "不在清单里不该被当成未覆盖"


def test_a_broken_manifest_does_not_take_the_build_down(ctx, tmp_path) -> None:
    """manifest 读不动 = "不知道"，退回启发式；绝不抛异常。"""
    from ohos_audit.l1_build.compdb import manifest_repo_paths

    assert manifest_repo_paths(tmp_path / "nope.xml") == {}

    broken = tmp_path / "broken.xml"
    broken.write_text("<manifest><project name=", encoding="utf-8")
    assert manifest_repo_paths(broken) == {}

    ohos = _ohos_tree(tmp_path, "communication/dsoftbus/core/session.cpp")
    ctx.cfg.l1.repo_manifest = str(broken)

    runner = FakeRunner(present={_observe(ctx)})
    result = build_precision(
        ctx, "communication_dsoftbus", "HEAD", "ohos-sdk",
        source_root=ohos, runner=runner,
    )

    assert result.poc_capable is True, "坏 manifest 只能降级成启发式，不能拦构建"


# ============================================================ 构建包装脚本
#
# 第一性：CodeQL 的 ``--command`` **不经过 shell**。实测把
# ``"cd /x && ./build.sh"`` 交给它，它按空白切成 ``[cd, /x, &&, ./build.sh]``
# 直接 exec，报 ``Runner failed to start 'cd'``。所以带 shell 语法的构建命令
# 必须先落成一个脚本文件，交给 CodeQL 的只能是那个脚本的绝对路径。
#
# 这一节测的就是那个"落成脚本"的过程，以及它顺带解决的第二件事：
# 用编译器桩给<b>任意</b>构建系统产出 compdb（不要求 gn/ninja）。


def _shim_log(log_dir: Path, name: str, rc: str, *args: str, slot: str = "0") -> Path:
    """造一条桩记录，格式与 ``buildwrap._SHIM_TEMPLATE`` 写出来的完全一致。

    形状是 NUL 分隔的：``<名字>\\0real=<真身>\\0<argv...>\\0rc=<码>``。
    末尾的 ``rc=`` 是**后追加**的，所以它总是最后一个字段——解析器靠
    ``_pop_rc`` 剥它，顺序错了整条记录都会被丢掉。

    ``slot`` 是文件名，与内容无关：桩在真实构建里是一调用一文件，
    所以要造出"同一份内容出现两次"，只能靠两个不同的槽位。
    """
    log_dir.mkdir(parents=True, exist_ok=True)
    payload = b"\0".join([name.encode(), b"real=/usr/bin/" + name.encode()]
                         + [a.encode() for a in args] + [f"rc={rc}".encode()])
    path = log_dir / f"{slot}.log"
    path.write_bytes(payload)
    return path


def test_wrapper_generates_two_scripts_with_the_right_contents(ctx, tmp_path) -> None:
    """★ 两份脚本分工不同，混起来会产出"退出码为 0 的空库"。

    ``observe.sh`` 给 L1 自己跑（带编译器桩），``build.sh`` 交给 CodeQL
    （不带桩）。桩若混进后者，会盖掉 CodeQL 自带的编译器 mimic，
    抽取器什么都看不到——而 ``database create`` 照样退出 0。
    """
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    wrapper = write_wrapper(
        ctx, "r", "HEAD", checkout=checkout, command="sh Build.sh -r"
    )

    assert wrapper.build == wrapper.root / "build.sh"
    assert wrapper.observe == wrapper.root / "observe.sh"
    for path in (wrapper.build, wrapper.observe):
        assert path.is_file()
        assert path.stat().st_mode & 0o111, f"{path.name} 不可执行"

    build_body = wrapper.build.read_text(encoding="utf-8")
    assert build_body.startswith("#!/bin/sh\n")
    assert f"cd {checkout}" in build_body
    assert "sh Build.sh -r" in build_body
    # 交给 CodeQL 的那一份**不许**带桩。
    assert "ABS3_SHIM_LOG" not in build_body
    assert str(wrapper.root / "bin") not in build_body

    observe_body = wrapper.observe.read_text(encoding="utf-8")
    assert f"ABS3_SHIM_LOG={wrapper.log_dir}" in observe_body
    assert f"{wrapper.root / 'bin'}" in observe_body
    assert "sh Build.sh -r" in observe_body
    for name in SHIM_NAMES:
        shim = wrapper.root / "bin" / name
        assert shim.is_file() and shim.stat().st_mode & 0o111


def test_wrapper_refresh_is_scoped_to_its_own_directory(ctx) -> None:
    """★ 重写包装目录只许清它自己那一层。

    这里守的是一个真实事故的形状：算出来的路径一旦退化成工作区根
    （空 repo / 空 commit 时很可能），``rmtree`` 就会把整个工作区删掉。
    所以既验"目标目录被刷新了"，也验"兄弟目录与工作区根的哨兵都还在"。
    """
    sentinel = ctx.workspace.root / "sentinel.txt"
    sentinel.write_text("不许删", encoding="utf-8")
    sibling = ctx.workspace.root / BUILDWRAP_DIRNAME / "other__HEAD"
    sibling.mkdir(parents=True)
    (sibling / "keepme").write_text("兄弟目录", encoding="utf-8")

    root = wrapper_dir(ctx, "r", "HEAD")
    root.mkdir(parents=True)
    (root / "stale").write_text("上一轮留下的", encoding="utf-8")

    checkout = ctx.workspace.root / "co"
    checkout.mkdir()
    write_wrapper(ctx, "r", "HEAD", checkout=checkout, command="./build.sh")

    assert sentinel.read_text(encoding="utf-8") == "不许删"
    assert (sibling / "keepme").is_file(), "把兄弟仓的包装目录一起删了"
    assert not (root / "stale").exists(), "上一轮的残留没被清掉"


def test_shim_log_round_trips_only_successful_compiles(ctx, tmp_path) -> None:
    """★ 只收**退出码为 0 且带 ``-c``** 的调用。

    "调用了编译器"与"编译成功"是两件事。把编不过的 TU 写进 compdb，
    会让下游拿一条不存在的编译命令去跑 clang-tidy，表现为"这个文件
    查不出问题"——与"这个文件没问题"无法区分。
    """
    checkout = tmp_path / "co"
    checkout.mkdir()
    wrapper = write_wrapper(ctx, "r", "HEAD", checkout=checkout, command="./build.sh")

    _shim_log(wrapper.log_dir, "cc", "0", "-I", "src", "-c", "src/a.c", "-o", "a.o", slot="a")
    _shim_log(wrapper.log_dir, "cc", "1", "-c", "src/broken.c", "-o", "broken.o", slot="broken")
    # 逐字节相同的一条再来一遍（另一个槽位）→ 去重后只算一条。
    _shim_log(wrapper.log_dir, "cc", "0", "-I", "src", "-c", "src/a.c", "-o", "a.o", slot="dup")
    # 链接命令（不带 -c）→ 不是 compdb 条目，只贡献二进制。
    _shim_log(wrapper.log_dir, "cc", "0", "-o", "prog", "a.o", slot="link")

    log = read_shim_log(wrapper, checkout)
    assert len(log.entries) == 1, f"去重/过滤没生效：{log.entries}"
    entry = log.entries[0]
    assert entry["file"] == str(checkout / "src" / "a.c")
    assert entry["arguments"][0] == "/usr/bin/cc"  # 真身，不是桩名
    assert "-c" in entry["arguments"]
    assert log.binaries == [str(checkout / "prog")]


def test_shim_log_ignores_records_whose_rc_field_is_missing(ctx, tmp_path) -> None:
    """★ 没有 ``rc=`` 的记录一律丢掉，不猜它成功了。

    桩是"先记后跑"再**追加** rc 的，所以构建中途被打断会留下没有 rc 的
    残片。把它当成功，等于让一次崩溃的编译混进 compdb。
    """
    checkout = tmp_path / "co"
    checkout.mkdir()
    wrapper = write_wrapper(ctx, "r", "HEAD", checkout=checkout, command="./build.sh")
    wrapper.log_dir.mkdir(parents=True, exist_ok=True)
    (wrapper.log_dir / "torn").write_bytes(
        b"\0".join([b"cc", b"real=/usr/bin/cc", b"-c", b"src/a.c"])
    )

    assert read_shim_log(wrapper, checkout).entries == []


def test_collect_compdb_refuses_a_log_below_the_minimum(ctx, tmp_path) -> None:
    """没有可用记录时返回 ``None`` 而不是抛异常——调用方据此在
    "ninja 的 compdb"与"桩记录"之间做选择。"""
    checkout = tmp_path / "co"
    checkout.mkdir()
    wrapper = write_wrapper(ctx, "r", "HEAD", checkout=checkout, command="./build.sh")
    destination = tmp_path / "out" / COMPDB_NAME

    assert collect_compdb(
        wrapper, checkout=checkout, destination=destination, min_entries=1
    ) is None
    assert not destination.exists(), "没到下限却写了文件"

    _shim_log(wrapper.log_dir, "cc", "0", "-c", "src/a.c", "-o", "a.o")
    assert collect_compdb(
        wrapper, checkout=checkout, destination=destination, min_entries=1
    ) == destination
    assert json.loads(destination.read_text(encoding="utf-8"))[0]["file"].endswith("a.c")


def test_build_precision_accepts_an_injected_build_script(ctx, repo_root) -> None:
    """★ 精度档的定义是"这个仓被真实编译过"，不是"它有一条 build.sh"。

    组件级自建（``sh Build.sh``）、``make``、别的构建系统同样满足。
    把 ``./build.sh --product-name`` 当定义，正是精度档此前对绝大多数
    仓恒不可达的原因——实测 mksh 用自带 ``Build.sh`` 建得出二进制，
    却因为没有 ``build.sh``（小写）而永远进不了精度档。
    """
    assert not (repo_root / "build.sh").exists(), "前提：仓里没有 build.sh"
    write_compdb(repo_root / "out" / "ohos-sdk" / COMPDB_NAME, entries=2)

    runner = FakeRunner(present={_observe(ctx)})
    result = build_precision(
        ctx, "communication_dsoftbus", "HEAD", "ohos-sdk",
        runner=runner, build_script="sh Build.sh -r",
    )

    assert result.status == "ok"
    assert result.poc_capable is True
    assert result.flags == ["build_script"], "注入的构建方式没有在产物上留痕"
    assert "sh Build.sh -r" in Path(result.build_command).read_text(encoding="utf-8")


def test_build_script_can_come_from_config_when_the_request_omits_it(
    ctx, repo_root
) -> None:
    """★ 配置里的按仓构建方式必须真的能走到 ``build_precision``。

    这是"精度档对真实仓可用"的最后一跳：``build_scripts`` 写在 YAML 里，
    而每轮跑批不会有人手写 ``BuildRequest``。这一跳断了的话，配置项在
    ``cfg`` 里看得见、单测里 ``build_precision`` 也过，但跑批时一个仓都
    进不了精度档——而表现只是"降级成广度档"，与"这些仓本来就编不了"
    完全一样。

    （``BuildRequest`` 显式给了值时必须优先于配置，这条由 ``or`` 保证；
    反过来会让人无法对单个仓做一次性覆盖。）
    """
    assert not (repo_root / "build.sh").exists()
    write_compdb(repo_root / "out" / "ohos-sdk" / COMPDB_NAME, entries=2)
    ctx.cfg.l1.build_scripts["communication_dsoftbus"] = "sh Build.sh -r"

    service = build_service(ctx, runner=FakeRunner(present={_observe(ctx)}))
    result = service.build(
        BuildRequest(repo="communication_dsoftbus", commit="HEAD", tier="precision")
    )

    assert result.status == "ok"
    assert result.flags == ["build_script"], "配置里的构建方式没被用上"
    assert "sh Build.sh -r" in Path(result.build_command).read_text(encoding="utf-8")

    # 反向：请求里显式给了别的构建方式时，它必须压过配置。
    result2 = service.build(
        BuildRequest(
            repo="communication_dsoftbus", commit="HEAD", tier="precision",
            build_script="make -j2",
        )
    )
    assert "make -j2" in Path(result2.build_command).read_text(encoding="utf-8")


def test_unusable_wrapper_path_degrades_instead_of_silently_failing(tmp_path) -> None:
    """★ 路径含空白 → 明确降档，而不是让 CodeQL 报一句"找不到 XXX"。

    CodeQL 把 ``--command`` 按空白切词后直接 exec，一个含空白的路径会
    被切成两个参数，失败信息只说"找不到 XXX"——与"脚本没生成出来"
    长得一模一样，排查方向会被带偏。所以这一条在<b>交出去之前</b>就要拦。
    """
    from ohos_audit.core import Config, RunContext, StepContext, Workspace

    spaced = tmp_path / "有 空格 的工作区"
    spaced.mkdir()
    ws = Workspace.create(spaced, run_id="r")
    cfg = Config()
    ctx = StepContext.create(cfg, RunContext(repos=["r"]), ws)

    checkout = spaced / "co"
    checkout.mkdir()
    (checkout / "build.sh").write_text("#!/bin/sh\n", encoding="utf-8")

    result = build_precision(
        ctx, "r", "HEAD", "ohos-sdk", runner=FakeRunner(),
        source_root=checkout,
    )

    assert result.status == "failed"
    assert result.poc_capable is False
    assert any(
        d.fallback == FALLBACK_BUILDWRAP_PATH_UNUSABLE for d in ctx.degradations.items
    )
    assert _unusable_command_path(spaced / "buildwrap" / "r__HEAD" / "build.sh") == "路径含空白"
    assert _unusable_command_path(Path("/no/space/build.sh")) is None


def test_precision_compdb_is_written_outside_the_codeql_db_directory(
    ctx, repo_root
) -> None:
    """★ compdb 不能落在 ``codeql_db/`` 里——L2 建库前会 ``rmtree`` 它。

    两者曾经同处一室，于是 L1 刚写下的 compdb 在 L2 跑完就没了，
    在 L4 眼里与"这个仓没产出编译参数"完全一样。
    """
    (repo_root / "build.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    write_compdb(repo_root / "out" / "ohos-sdk" / COMPDB_NAME, entries=2)

    runner = FakeRunner(present={_observe(ctx)})
    result = build_precision(ctx, "communication_dsoftbus", "HEAD", "ohos-sdk", runner=runner)

    assert result.status == "ok"
    compdb = Path(str(result.compdb))
    assert f"/{COMPDB_DIRNAME}/" in str(compdb)
    assert f"/{DB_DIRNAME}/" not in str(compdb), "compdb 又落回会被 rmtree 的目录里了"
    assert compdb.is_file()


def test_binary_is_observed_never_fabricated(ctx, repo_root, tmp_path) -> None:
    """★ ``BuildResult.binary`` 是 L4 差分与 L6 复验**唯一**的运行目标。

    给它一条不存在的路径，L4 的执行会失败，而失败的表现是"没有观测到
    行为差异"——与"补丁真的修好了"一模一样。所以拿不到证据就返回 None，
    宁可让下游跳过该仓。
    """
    checkout = tmp_path / "co"
    checkout.mkdir()
    wrapper = write_wrapper(ctx, "r", "HEAD", checkout=checkout, command="./build.sh")

    # ① 有 gn/ninja 的 out/<product>/ → 用它。
    out_dir = checkout / "out" / "ohos-sdk"
    out_dir.mkdir(parents=True)
    assert _binary_for(checkout, "ohos-sdk", wrapper) == str(out_dir)

    # ② 没有 out/，但桩记下了链接产物 → 用那个<b>确实存在</b>的文件。
    out_dir.rmdir()
    (checkout / "out").rmdir()
    linked = checkout / "mksh"
    linked.write_bytes(b"\x7fELF")
    _shim_log(wrapper.log_dir, "cc", "0", "-o", "mksh", "a.o")
    assert _binary_for(checkout, "ohos-sdk", wrapper) == str(linked)

    # ③ 桩记的路径不存在，也没别的证据 → None，不猜。
    linked.unlink()
    assert _binary_for(checkout, "ohos-sdk", wrapper) is None

    # ④ 什么都没有 → None。
    wrapper.log_dir.mkdir(parents=True, exist_ok=True)
    for stale in wrapper.log_dir.iterdir():
        stale.unlink()
    assert _binary_for(checkout, "ohos-sdk", wrapper) is None


# ============================================================ 两档构建


def test_breadth_without_codeql_degrades(ctx, repo_root) -> None:
    result = build_breadth(ctx, "communication_dsoftbus", "HEAD", runner=FakeRunner())
    assert result.status == "failed"
    assert result.poc_capable is False
    assert any(d.fallback == "codeql_missing" for d in ctx.degradations.items)


def test_breadth_success_is_poc_incapable(ctx, repo_root) -> None:
    """★ 广度档"成功"了，但它成功的方式是跳过编译——下游必须知道这一点。"""
    runner = FakeRunner(present={"codeql"})
    result = build_breadth(ctx, "communication_dsoftbus", "HEAD", runner=runner)

    assert result.status == "ok"
    assert result.poc_capable is False  # 没有二进制，就没有可观测的行为差异
    assert result.degraded_to == "build_mode_none"
    assert result.compdb is None  # 没编译过，编译器不会告诉你编译参数
    assert "--build-mode=none" in runner.calls[0]
    assert "--ram=3072" in runner.calls[0]


def test_breadth_records_the_exact_argv(ctx, repo_root) -> None:
    runner = FakeRunner(present={"codeql"})
    build_breadth(ctx, "communication_dsoftbus", "HEAD", runner=runner)
    argv = runner.calls[0]
    assert argv[:3] == ("codeql", "database", "create")
    assert "--source-root" in argv and "--overwrite" in argv


def test_breadth_creates_the_database_parent_directory(ctx, repo_root) -> None:
    """★ codeql 要求目标库的父目录已存在，否则退出码 2。

    全新 data_root 上没人建过 ``codeql_db/``，所以少了这一步，广度档
    **第一次跑批必失败**——而它失败的表现是每条规则都不命中，
    与"代码真的干净"在产物上无法区分。假 Runner 不碰文件系统，
    所以这个缺陷在单测里是看不见的，只有真跑才会暴露。
    """
    runner = FakeRunner(present={"codeql"})
    db = db_path(ctx, "communication_dsoftbus", "HEAD")
    assert not db.parent.exists(), "前提：全新 workspace 里 codeql_db 还不存在"

    result = build_breadth(ctx, "communication_dsoftbus", "HEAD", runner=runner)

    assert result.status == "ok"
    assert db.parent.is_dir(), "没建父目录，codeql 会拒绝创建数据库"


def test_precision_without_build_script_degrades(ctx, repo_root) -> None:
    """★ 100+ 仓里只有一部分能独立构建 —— 这条降级在真实环境里会非常高频。"""
    result = build_precision(ctx, "communication_dsoftbus", "HEAD", "ohos-sdk", runner=FakeRunner())
    assert result.status == "failed"
    assert any(d.fallback == "build_script_missing" for d in ctx.degradations.items)
    assert "只能走广度档" in next(
        d.impact for d in ctx.degradations.items if d.fallback == "build_script_missing"
    )


def test_precision_uses_product_name_not_architecture(ctx, repo_root) -> None:
    """★ 拿 CPU 架构当产品名会构建出别的东西，而它会"成功"。

    那比构建失败更糟：产物与被测代码无关，而报告会说"已在精度档验证"。

    产品名现在落在<b>生成的脚本正文</b>里，不再出现在 argv 上：L1 交给
    运行时的是一条无参数命令（脚本自身完成 ``cd`` 与构建）。所以这条
    断言要读脚本内容，而不是读 runner 记下的 argv —— 后者只剩脚本路径。
    """
    (repo_root / "build.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    write_compdb(repo_root / "out" / "ohos-sdk" / COMPDB_NAME, entries=2)

    runner = FakeRunner(present={_observe(ctx)})
    result = build_precision(ctx, "communication_dsoftbus", "HEAD", "ohos-sdk", runner=runner)

    assert result.status == "ok"
    assert result.poc_capable is True
    assert result.compdb is not None
    # L1 跑的是脚本自身，且**无参数**（argv 里只有路径这一项）。
    argv = next(c for c in runner.calls if c[0] == _observe(ctx))
    assert argv == (_observe(ctx),)
    body = Path(result.build_command).read_text(encoding="utf-8")
    assert "--product-name ohos-sdk" in body
    assert "--ccache" in body
    assert "arm64" not in body, "产品名被架构名顶替了"


#: 一条真实形态的 40 位提交哈希。**夹具必须是长的**——见下面两条测试。
_SHA = "319168676be4b58127e49b38fa96703991c5a203"


def _build_script(repo_root: Path, mode: int) -> Path:
    script = repo_root / "build.sh"
    script.write_text("#!/bin/bash\ntrue\n", encoding="utf-8")
    script.chmod(mode)
    return script


def test_precision_runs_a_non_executable_build_script_via_its_interpreter(
    ctx, repo_root
) -> None:
    """★ 上游把 ``build.sh`` 提交成 100644 时，``./build.sh`` 直接退 126。

    实测 ``applications_settings``：``git ls-files -s build.sh`` 给 100644、
    工作树干净 —— 这不是本地解包丢了权限位，是上游就这么提交的。原来那句
    ``Permission denied`` 指向 ``observe.sh: 7``（我们生成的那一行），读的人
    会去查我们的包装脚本，真因却在仓里那个文件上。

    处置是照它自己的 shebang 用解释器跑，并**记进降级**：构建命令的形态与
    默认那份不再逐字一致，报告不得当成一样。
    """
    _build_script(repo_root, 0o644)
    write_compdb(repo_root / "out" / "ohos-sdk" / COMPDB_NAME, entries=2)

    result = build_precision(
        ctx,
        "communication_dsoftbus",
        "HEAD",
        "ohos-sdk",
        runner=FakeRunner(present={_observe(ctx)}),
    )

    assert result.status == "ok"
    body = Path(result.build_command).read_text(encoding="utf-8")
    assert "bash ./build.sh --product-name ohos-sdk" in body, "没走解释器就还是 126"
    said = [d for d in ctx.degradations.items if d.fallback == "build_script_via_interpreter"]
    assert len(said) == 1 and "没有执行位" in said[0].error
    assert "0644" in said[0].error, "模式要写出来：读的人得能一眼对上游那份文件"


def test_precision_leaves_an_executable_build_script_alone(ctx, repo_root) -> None:
    """有执行位的仓一个字都不许改 —— 这条分支只为那一类仓存在。"""
    _build_script(repo_root, 0o755)
    write_compdb(repo_root / "out" / "ohos-sdk" / COMPDB_NAME, entries=2)

    result = build_precision(
        ctx,
        "communication_dsoftbus",
        "HEAD",
        "ohos-sdk",
        runner=FakeRunner(present={_observe(ctx)}),
    )

    assert result.status == "ok"
    body = Path(result.build_command).read_text(encoding="utf-8")
    assert "\nbash ./build.sh" not in body
    assert "./build.sh --product-name ohos-sdk --ccache" in body
    assert not any(
        d.fallback == "build_script_via_interpreter" for d in ctx.degradations.items
    )


def test_db_path_uses_the_full_commit_not_a_truncation(ctx) -> None:
    """提交名不得截断：截断会让同一个提交在两个目录里各建一次库。

    此前这条测试用的是 6 字符的 ``"abc123"``，而 L2 侧当时按
    ``commit[:12]`` 截断——``"abc123"[:12] == "abc123"``，截断与否在
    夹具上<b>根本看不出差别</b>，于是测试恒绿，真实的路径分歧一条都没测到。
    """
    path = db_path(ctx, "communication_dsoftbus", _SHA)
    assert path == ctx.workspace.root / DB_DIRNAME / f"communication_dsoftbus__{_SHA}"
    assert path.name.endswith(f"__{_SHA}"), "提交名被截断了"


def test_db_path_agrees_with_l2_for_a_real_commit(ctx) -> None:
    """★ 层间契约：L1 建的库目录，必须是 L2 去找的那个目录。

    这条测试填的正是此前那个结构性盲区——**层内测试各自自洽，层间契约
    没人测**。旧版的 ``test_db_path_follows_the_l2_layout`` 名字里虽然写着
    "follows the l2 layout"，却从没真的拿 L2 的 ``db_path`` 比过一次，
    而且夹具短于 12 位，比了也发现不了截断。

    （测试可以跨层 import：架构守卫只管随包发布的依赖方向，测试不在其列。）
    """
    from ohos_audit.l2_dataflow.database import db_path as l2_db_path

    assert l2_db_path(ctx, "communication_dsoftbus", _SHA) == db_path(
        ctx, "communication_dsoftbus", _SHA
    )


# ============================================================ 联合建库（依赖仓）


def _companion(ws: Workspace, name: str) -> Path:
    """造一个依赖仓目录。内容无所谓——staging 只做软链。"""
    root = ws.repos / name
    (root / "include").mkdir(parents=True, exist_ok=True)
    (root / "include" / "message_parcel.h").write_text(
        "class MessageParcel {};\n", encoding="utf-8"
    )
    return root


def test_source_root_without_companions_is_the_repo_itself(ctx, repo_root) -> None:
    """留空 = 沿用来旧行为。这条是回归护栏：默认配置下产物必须逐字节不变。"""
    root = source_root_for(ctx, "communication_dsoftbus", [])
    assert root == repo_root


def test_source_root_with_companions_is_the_shared_parent(ctx, repo_root) -> None:
    """★ 依赖仓声明后，source-root 必须换到**包含它们的父目录**。

    这里不能改用软链 staging 目录：**CodeQL 不跟随符号链接**，实测在全是
    软链的目录上会报 `found 0 source files` 然后整个仓建库失败——而失败的
    表象是"该仓零命中"，与"该仓干净"无法区分。父目录是唯一可行的形状，
    也是本项目手工验证 `combined-db` 时用的那个。
    """
    _companion(ctx.workspace, "communication_ipc")
    root = source_root_for(ctx, "communication_dsoftbus", ["communication_ipc"])

    assert root == ctx.workspace.repos
    assert root != repo_root
    # 父目录下必须真能看到目标仓与依赖仓的源码，否则"联合"是空的
    assert (root / "communication_dsoftbus").is_dir()
    assert (root / "communication_ipc").is_dir()


def test_missing_companion_is_named_not_silent(ctx, repo_root) -> None:
    """★ 这条是本次修复的核心纪律。

    依赖仓缺席时，跨仓类型的规则会**一条都不命中而且不报错**——
    于是"漏了依赖仓"与"代码真的干净"在产物上完全一样。所以必须记一条
    具名降级，且话术要挑明"零命中不等于零缺陷"。
    """
    _companion(ctx.workspace, "communication_ipc")
    source_root_for(
        ctx, "communication_dsoftbus", ["communication_ipc", "commonlibrary_c_utils"]
    )

    missing = [d for d in ctx.degradations.items if d.fallback == "companion_missing"]
    assert len(missing) == 1
    assert "commonlibrary_c_utils" in missing[0].error
    assert "不等于" in missing[0].impact and "覆盖" in missing[0].impact


def test_breadth_with_companions_passes_the_shared_parent_to_codeql(
    ctx, repo_root
) -> None:
    """★ 修复的验收判据：真正决定命中数的是传给 codeql 的那个路径。

    只断言"记了个字段"是不够的，所以这条直接看 argv。
    """
    _companion(ctx.workspace, "communication_ipc")
    runner = FakeRunner(present={"codeql"})

    result = build_breadth(
        ctx,
        "communication_dsoftbus",
        "HEAD",
        runner=runner,
        companions=["communication_ipc"],
    )

    argv = runner.calls[0]
    used = argv[argv.index("--source-root") + 1]
    assert used != str(repo_root), "仍然用单仓目录建库，跨仓类型解析不到"
    assert used == str(ctx.workspace.repos)
    assert used == result.source_root


def test_cache_key_changes_with_companions(ctx, repo_root) -> None:
    """★ 库的内容随 source-root 变化，而库路径不含这一维度。

    缓存 key 漏掉依赖仓集合，换了 companions 会静默命中"用另一套
    source-root 建的库"——产物有效、格式合法，只有命中数是错的。
    """
    service = build_service(ctx, runner=FakeRunner())
    plain = service._cache_key(BuildRequest(repo="communication_dsoftbus", commit="HEAD"))
    joint = service._cache_key(
        BuildRequest(
            repo="communication_dsoftbus",
            commit="HEAD",
            companions=["communication_ipc"],
        )
    )
    assert plain != joint
    # 顺序不该影响命中率，与 sanitizers / instrument 同一条纪律
    reordered = service._cache_key(
        BuildRequest(
            repo="communication_dsoftbus",
            commit="HEAD",
            companions=["a", "b"],
        )
    )
    assert reordered == service._cache_key(
        BuildRequest(
            repo="communication_dsoftbus",
            commit="HEAD",
            companions=["b", "a"],
        )
    )


# ============================================================ 降级链端到端


def test_chain_walks_precision_then_breadth_then_lexical(ctx, repo_root) -> None:
    """★ 每一步都要留痕，且档位逐级下降 —— 但"留痕"与"输出"是两回事。

    第一性：诊断"这个仓为什么构建不过"时只看最终结果是不够的——
    需要知道链条断在哪一环。所以事件流（``events``）里每一跳都在。

    而<b>输出</b>（``items``：报告、控制台、降级总账读的那一份）反过来——
    它说的是"这个仓现在是什么状态"，同一个仓只该有一个答案。这两件事
    此前共用一份列表，于是同一个仓既被记成"只能走广度档"（先试精度档
    失败那一刻）又被记成精度档（后来真编出来了），两句话都"有出处"，
    合起来自相矛盾。见 ``core.degradation.final_degradations``。
    """
    # 精度档：仓里没有 build.sh → build_script_missing
    # 广度档：没有 codeql → codeql_missing
    service = build_service(ctx, runner=FakeRunner())
    result = service.build(
        BuildRequest(repo="communication_dsoftbus", commit="HEAD", tier="precision")
    )

    assert result.status == "failed"
    assert result.degraded_to == "lexical"
    assert result.poc_capable is False

    # 事件流：每一步都在，顺序就是发生顺序。
    events = [d.fallback for d in ctx.degradations.events]
    assert "build_script_missing" in events  # 精度档的失败
    assert "codeql_missing" in events  # 广度档的失败
    # 两次降档各记一条（precision→breadth、breadth→lexical）。
    # 掉进词法档那一步同样要留痕：漏掉它的后果是读的人以为
    # 至少还有广度档兜着，而实际上连数据库都没有。
    assert events.count("build_mode_none") == 1
    assert events.count("lexical_only") == 1
    lexical = next(d for d in ctx.degradations.events if d.fallback == "lexical_only")
    assert "breadth → lexical" in lexical.error
    assert "不产出 finding" in lexical.impact

    # 输出：三跳说的是同一件事（这个仓这次检出落在哪一档），只留最后一条。
    # 注意 untagged 的记录（``commit_unverified``）照旧保留——它说的是另一件事
    # （"无法证明构建的就是请求的那个提交"），后一次精度档建成也不会让它变假。
    state = [d.fallback for d in ctx.degradations.items]
    assert "lexical_only" in state, state
    assert "build_script_missing" not in state, state
    assert "codeql_missing" not in state, state
    assert "build_mode_none" not in state, state
    assert [d.fallback for d in ctx.degradations.items if d.subject] == ["lexical_only"]
    # 被取代的那几条确实带着同一个 subject，投影才收得掉它们。
    subjects = {d.subject for d in ctx.degradations.events if d.subject}
    assert subjects == {build_subject("communication_dsoftbus", "HEAD")}

    assert [(a.tier, a.ok) for a in service.attempts] == [
        ("precision", False),
        ("breadth", False),
    ]


def test_precision_success_retracts_the_earlier_breadth_records(ctx, repo_root) -> None:
    """★ 同一次运行里先降档、后被救回精度档时，账上不得留"只能走广度档"。

    第一性：这正是模型建议的精度档重试存在的意义（见
    ``l1_build.main._precision_retry``），而它此前会在降级账上留下一句
    与 ``actual_tier == "precision"`` 直接打架的假话。输出以最后为准，
    而"最后"是成功——所以那几条必须被撤销，不是被折叠。
    """
    service = build_service(ctx, runner=FakeRunner(present={"codeql", _observe(ctx)}))

    # 第一次：仓里没有 build.sh、请求里也没有 build_script → 精度档失败，广度档顶上。
    first = service.build(
        BuildRequest(repo="communication_dsoftbus", commit="HEAD", tier="precision")
    )
    assert first.degraded_to == "build_mode_none"
    assert any(d.fallback == "build_mode_none" for d in ctx.degradations.items)

    # 第二次：同一次运行里带着组件构建命令重试，真建成了精度档。
    write_compdb(repo_root / "out" / "ohos-sdk" / COMPDB_NAME, entries=2)
    built = service.build(
        BuildRequest(
            repo="communication_dsoftbus",
            commit="HEAD",
            tier="precision",
            build_script="sh Build.sh -r",
        )
    )
    assert built.status == "ok" and built.poc_capable is True

    # 输出层：这个仓的状态只有"精度档"，没有一句"只能走广度档"。
    surviving = [d.fallback for d in ctx.degradations.items]
    assert "build_mode_none" not in surviving
    assert "build_script_missing" not in surviving
    # 事件流里两次尝试都还在（诊断"为什么第一次没成"要的就是它们），
    # 只是被标记成已撤销 —— 撤的是输出，不是记录。
    events = ctx.degradations.events
    assert "build_mode_none" in [d.fallback for d in events]
    superseded = [d for d in events if d.fallback == "build_mode_none"]
    assert superseded and all(d.retracted for d in superseded)


def test_chain_stops_at_the_first_success(ctx, repo_root) -> None:
    """能成的档就停，不继续往下走。"""
    (repo_root / "build.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    write_compdb(repo_root / "out" / "ohos-sdk" / COMPDB_NAME, entries=2)

    service = build_service(ctx, runner=FakeRunner(present={_observe(ctx)}))
    result = service.build(
        BuildRequest(repo="communication_dsoftbus", commit="HEAD", tier="precision")
    )

    assert result.status == "ok"
    assert result.poc_capable is True
    assert [a.tier for a in service.attempts] == ["precision"]
    assert result.toolchain_fingerprint == service.toolchain_version


def test_starting_at_breadth_never_tries_precision(ctx, repo_root) -> None:
    """广度档的语义是"全部仓库都不建二进制"，不该顺手试一次精度档。"""
    service = build_service(ctx, runner=FakeRunner(present={"codeql"}))
    result = service.build(
        BuildRequest(repo="communication_dsoftbus", commit="HEAD", tier="breadth")
    )
    assert result.status == "ok"
    assert [a.tier for a in service.attempts] == ["breadth"]


def test_precision_failure_falls_back_and_succeeds_at_breadth(ctx, repo_root) -> None:
    """精度档没条件时，广度档仍要顶上——降档不是失败，是换一种能力。"""
    service = build_service(ctx, runner=FakeRunner(present={"codeql"}))
    result = service.build(
        BuildRequest(repo="communication_dsoftbus", commit="HEAD", tier="precision")
    )

    assert result.status == "ok"
    assert result.poc_capable is False
    assert result.degraded_to == "build_mode_none"
    assert [a.tier for a in service.attempts] == ["precision", "breadth"]
    assert any(
        d.fallback == "build_mode_none" for d in ctx.degradations.items
    ), "降档没有留痕 = 虚假的覆盖率声明"


def test_build_never_raises_even_on_a_broken_service(ctx, repo_root) -> None:
    """★ 服务层契约：失败也必须是一个 BuildResult。

    抛一次的代价是调用它的四层全部停摆，而"这个仓构建不了"恰恰是最常见的情况。
    这里让 build.sh 真的被调用到，再让 runner 在里面炸掉——
    走的是兜底那条 except，而不是任何一条已知的失败路径。
    """
    (repo_root / "build.sh").write_text("#!/bin/sh\n", encoding="utf-8")

    class _Exploding:
        def which(self, name):  # noqa: ANN001, ANN201
            return f"/fake/bin/{name}"

        def run(self, argv, **kwargs):  # noqa: ANN001, ANN003, ANN201
            raise RuntimeError("runner 炸了")

    service = build_service(ctx, runner=_Exploding())
    result = service.build(BuildRequest(repo="communication_dsoftbus", commit="HEAD"))

    assert result.status == "failed"
    assert result.poc_capable is False
    assert any(d.fallback == "build_service_error" for d in ctx.degradations.items)
    # 兜底话术必须说清后果：不许把它读成"构建成功但无发现"
    assert "按'无构建'处理" in next(
        d.impact for d in ctx.degradations.items if d.fallback == "build_service_error"
    )


# ============================================================ 缓存


def test_cache_hit_actually_avoids_a_second_build(ctx, repo_root) -> None:
    """★ 缓存必须真的生效：同一个 (repo, commit, tier) 第二次不再调工具。

    第一性：一个必然失败的仓每次调用都要把 precision → breadth → lexical
    重走一遍，而它恰恰是最费时的那种。

    这里刻意给一个"装了 codeql"的 runner：不给的话第一次构建就不会
    调用任何外部工具，``calls`` 恒为 0，这条测试会<b>永远通过</b>——
    一个测不出问题的测试比没有测试更糟。
    """
    runner = FakeRunner(present={"codeql"})
    service = build_service(ctx, runner=runner)
    req = BuildRequest(repo="communication_dsoftbus", commit="HEAD", tier="precision")

    first = service.build(req)
    calls_after_first = len(runner.calls)
    assert calls_after_first > 0, "第一次构建什么都没调，这条测试测不到缓存"

    second = service.build(req)
    assert second == first
    assert len(runner.calls) == calls_after_first, "第二次仍然调了外部工具，缓存没生效"


def test_cache_miss_on_a_different_commit(ctx, repo_root) -> None:
    """历史 commit 绝不复用 HEAD 的结果——那几年的构建配置可能完全不同。"""
    service = build_service(ctx, runner=FakeRunner())
    head = service._cache_key(BuildRequest(repo="communication_dsoftbus", commit="HEAD"))
    older = service._cache_key(
        BuildRequest(repo="communication_dsoftbus", commit="HEAD~1")
    )
    assert head != older


def test_probe_is_shared_across_builds(ctx, repo_root) -> None:
    """工具链指纹只探一次。每次构建都探一遍是纯浪费，而且结果不会变。"""
    runner = FakeRunner(present={"gn", "ninja"})
    service = build_service(ctx, runner=runner)
    assert "gn=" in service.toolchain_version and "ninja=" in service.toolchain_version
    assert len(runner.calls) == 2  # gn --version 与 ninja --version 各一次


# ============================================================ 上下文选择器


def test_build_context_returns_complete_function_bodies(ctx, repo_root) -> None:
    """★ 完整函数体是决定 L3 判定质量的第一因素，比换模型重要得多。"""
    finding = Finding(
        finding_id="f1",
        repo="communication_dsoftbus",
        query_id="q",
        cwe="CWE-787",
        source=Loc(file="src/session.cpp", line=5, func="Session::Handle"),
        sink=Loc(file="src/session.cpp", line=12, func="Session::Handle"),
    )
    bundle = build_context(ctx, finding)

    assert bundle.finding_id == "f1"
    assert len(bundle.path_funcs) == 1  # 同一次调用的 source/sink 是同一个函数
    body = bundle.path_funcs[0]
    # 不许截断：结尾那几行里往往正是判空/校验的关键
    assert "memcpy(buffer, name.data(), name.size())" in body
    assert "return SendMessage(buffer);" in body
    assert "// ── src/session.cpp:5  Session::Handle" in body


def test_build_context_reports_missing_functions(ctx, repo_root) -> None:
    finding = Finding(
        finding_id="f2",
        repo="communication_dsoftbus",
        query_id="q",
        cwe="CWE-787",
        source=Loc(file="src/ghost.cpp", line=1, func="Ghost::Do"),
        sink=Loc(file="src/session.cpp", line=12, func="Session::Handle"),
    )
    bundle = build_context(ctx, finding)
    assert any(d.fallback == "context_function_missing" for d in ctx.degradations.items)
    assert "src/ghost.cpp:Ghost::Do" in next(
        d.error for d in ctx.degradations.items if d.fallback == "context_function_missing"
    )
    assert bundle.path_funcs, "取到一个就该给一个，不能因为另一个失败就整条作废"


def test_over_budget_context_degrades_without_truncating(ctx, repo_root) -> None:
    """★ 超预算时的处置是"如实记降级"，不是截断。

    截断会直接导致 L3 误判，而且难以察觉：被切掉的往往正是
    后面那半段里判空/校验的关键几行，于是"不安全的代码"看起来像"安全的"。
    """
    from ohos_audit.l0_attack_surface.tests.conftest import STUB_SOURCE

    (repo_root / "src" / "big.cpp").write_text(
        "namespace OHOS {\nint32_t Big::Handle()\n{\n"
        + STUB_SOURCE.replace("namespace OHOS {", "").replace("} // namespace OHOS", "")
        + "\nreturn 0;\n}\n}\n",
        encoding="utf-8",
    )
    ctx.cfg.l3.max_context_tokens = 10  # 逼出超预算分支

    finding = Finding(
        finding_id="f3",
        repo="communication_dsoftbus",
        query_id="q",
        cwe="CWE-787",
        source=Loc(file="src/big.cpp", line=3, func="Big::Handle"),
        sink=Loc(file="src/big.cpp", line=3, func="Big::Handle"),
    )
    bundle = build_context(ctx, finding)

    assert any(d.fallback == "context_over_budget" for d in ctx.degradations.items)
    # 函数体仍然是完整的——降级表达的是"超了"，不是"切了"
    assert bundle.token_estimate == estimate_tokens("\n".join(bundle.path_funcs))
    assert "memcpy" not in "\n".join(bundle.neighbors) or bundle.neighbors == []
    # ★ §L1 判据 2 / P2 #16：**逐字看尾部**。上面两条都可能在一条
    # 被截断的 path_funcs 上成立（估算自洽、邻居为空），而截掉的
    # 恰恰是后半段里判空/校验的关键几行。所以要断言正文中段与末尾
    # 的代码都还在——尤其是紧随函数体最后几条语句的那个收尾。
    body = bundle.path_funcs[0]
    assert "return ERR_NONE;" in body, "函数体中段缺失，给了半截代码"
    assert "return 0;" in body, "函数体尾部被截断——超预算的处置必须是如实记降级，不是截断"
    assert body.rstrip().endswith("}"), f"函数体没有收在闭合花括号上：{body[-40:]!r}"


def test_extract_function_body_ignores_comments_and_strings(repo_root) -> None:
    """★ 朴素花括号配对被字符串里的 ``}`` 骗过，失败方式是静默截断。"""
    (repo_root / "src" / "tricky.cpp").write_text(
        '''namespace OHOS {
void Tricky::Run()
{
    const char *kEnd = "}";
    const char *kBlock = "{ 假装是个函数 }";
    /* 注释里的 } 也不算数 */
    DoTheThing();
}
void Tricky::Other() { }
}
''',
        encoding="utf-8",
    )
    body = extract_function_body(
        str(repo_root), Loc(file="src/tricky.cpp", line=2, func="Tricky::Run")
    )
    assert "DoTheThing();" in body
    assert "Tricky::Other" not in body  # 不许越界吃到下一个函数


def test_extract_function_body_returns_empty_for_missing(ctx) -> None:
    """找不到定义返回空串，不抛异常——调用方汇总成一条降级更有用。"""
    assert extract_function_body(str(ctx.workspace.repos), Loc(file="no.cpp", line=1, func="X")) == ""


def test_context_attaches_a_compdb_entry_when_present(ctx, repo_root) -> None:
    # 找的是 compdb/ 而不是 codeql_db/：后者会被 L2 建库前的 rmtree 清掉，
    # 于是 L1 写下的 compdb 在 L4 看到之前就没了。见 core.compdb_path。
    db = ctx.workspace.root / COMPDB_DIRNAME / "communication_dsoftbus__HEAD"
    write_compdb(db / COMPDB_NAME, entries=1)
    # 让 compdb 里的 file 对上 finding 的路径
    entries = json.loads((db / COMPDB_NAME).read_text(encoding="utf-8"))
    entries[0]["file"] = str(repo_root / "src" / "session.cpp")
    (db / COMPDB_NAME).write_text(json.dumps(entries), encoding="utf-8")

    finding = Finding(
        finding_id="f4",
        repo="communication_dsoftbus",
        query_id="q",
        cwe="CWE-787",
        source=Loc(file="src/session.cpp", line=5, func="Session::Handle"),
        sink=Loc(file="src/session.cpp", line=12, func="Session::Handle"),
    )
    bundle = build_context(ctx, finding)
    assert bundle.compdb_entry and "-std=c++17" in bundle.compdb_entry


def test_context_refuses_to_guess_between_multiple_commits(ctx, repo_root) -> None:
    """★ 同一个仓有多个 commit 的库时返回 None —— 不许猜。

    挑一个"最像的"会让 L4 拿着 fix 的编译参数去编 fix^ 的 PoC。
    """
    for commit in ("HEAD", "HEAD~1"):
        db = ctx.workspace.root / COMPDB_DIRNAME / f"communication_dsoftbus__{commit}"
        write_compdb(db / COMPDB_NAME, entries=1)

    finding = Finding(
        finding_id="f5",
        repo="communication_dsoftbus",
        query_id="q",
        cwe="CWE-787",
        source=Loc(file="src/session.cpp", line=5, func="Session::Handle"),
        sink=Loc(file="src/session.cpp", line=12, func="Session::Handle"),
    )
    assert build_context(ctx, finding).compdb_entry is None


# ------------------------------------------------- 编译配置（给 L4 编 PoC 用）


def _compdb_finding(repo_root: Path) -> Finding:
    return Finding(
        finding_id="f6",
        repo="communication_dsoftbus",
        query_id="q",
        cwe="CWE-787",
        source=Loc(file="src/session.cpp", line=5, func="Session::Handle"),
        sink=Loc(file="src/session.cpp", line=12, func="Session::Handle"),
    )


def _write_real_compdb(ctx, repo_root: Path, argv: list[str], directory: str) -> None:
    db = ctx.workspace.root / COMPDB_DIRNAME / "communication_dsoftbus__HEAD"
    db.mkdir(parents=True, exist_ok=True)
    (db / COMPDB_NAME).write_text(
        json.dumps([{
            "directory": directory,
            "file": str(repo_root / "src" / "session.cpp"),
            "arguments": argv,
        }]),
        encoding="utf-8",
    )


def test_compile_config_keeps_only_preprocessor_switches(ctx, repo_root) -> None:
    """★ allowlist 而不是 blocklist，两条理由都在这条断言里。

    ① 代码生成类开关由 harness 编译自己定 —— 搬过来等于换了个被测程序
       （``-O2`` 是真实产物的优化级，而 harness 必须坚持 ``-O1``）。
    ② 编译器专属开关在另一个编译器上是**硬错误**（实测 GCC 的
       ``-malign-data=abi`` 在 clang++ 上报 unknown argument），
       而那条报错和"harness 写错了"长得一样。
    """
    _write_real_compdb(
        ctx, repo_root,
        argv=[
            "/usr/bin/cc", "-O2", "-fno-lto", "-fstack-protector-strong",
            "-malign-data=abi", "-I.", "-DMKSH_BUILDSH", "-DHAVE_TERMIOS_H=1",
            "-std=gnu99", "-c", "session.cpp",
        ],
        directory=str(repo_root),
    )
    cfg_ = compile_config(ctx, _compdb_finding(repo_root))
    assert cfg_ is not None
    assert cfg_.flags == (
        f"-I{repo_root}", "-DMKSH_BUILDSH", "-DHAVE_TERMIOS_H=1", "-std=gnu99",
    )


def test_compile_config_resolves_relative_includes_against_the_build_dir(
    ctx, repo_root
) -> None:
    """★ 相对 ``-I`` 必须按 compdb 的 ``directory`` 解析。

    第一性：harness 编译的工作目录是**产物目录**，不是仓库。把 ``-I.``
    原样传下去，编得过时是**静默搜错目录**、编不过时报"找不到头文件"——
    两种都不是真相，而后者会被读成"harness 写错了"。
    """
    _write_real_compdb(
        ctx, repo_root,
        argv=["cc", "-I", ".", "-Isrc", "-I/abs/keep", "-isystem", "/sys/inc", "-c", "x.c"],
        directory=str(repo_root),
    )
    cfg_ = compile_config(ctx, _compdb_finding(repo_root))
    assert cfg_ is not None
    # 分离形式的 ``-I .`` 与粘连形式的 ``-Isrc`` 都要落成绝对路径；
    # ``-isystem`` 后面跟的是目录，但它不是 ``-I`` 家族，原样保留。
    assert cfg_.flags == (
        f"-I{repo_root}", f"-I{repo_root / 'src'}", "-I/abs/keep",
        "-isystem", "/sys/inc",
    )


def test_compile_config_is_none_without_a_compdb(ctx, repo_root) -> None:
    """没有 compdb 就返回 None —— **不编一份通用参数**。

    编造的参数会让编译失败，而失败看起来像"PoC 写错了"，把排查方向带偏一整天。
    """
    assert compile_config(ctx, _compdb_finding(repo_root)) is None


def test_compile_config_is_none_when_the_file_is_not_in_the_compdb(
    ctx, repo_root
) -> None:
    """compdb 存在但里面没有这个文件 —— 同样是"没有配置"，不是"配置为空"。"""
    _write_real_compdb(ctx, repo_root, argv=["cc", "-c", "other.cpp"], directory=str(repo_root))
    db = ctx.workspace.root / COMPDB_DIRNAME / "communication_dsoftbus__HEAD"
    entries = json.loads((db / COMPDB_NAME).read_text(encoding="utf-8"))
    entries[0]["file"] = "/elsewhere/other.cpp"
    (db / COMPDB_NAME).write_text(json.dumps(entries), encoding="utf-8")
    assert compile_config(ctx, _compdb_finding(repo_root)) is None


def test_compile_config_accepts_the_command_string_form(ctx, repo_root) -> None:
    """``command`` 是字符串的 compdb（CMake 导出的一种）同样要能用。

    ``shlex`` 而不是 ``str.split``：带引号的参数（``-DMSG="a b"``）按空格切
    会切成两半，切出来的东西仍以 ``-D`` 开头，于是**静默传了一个错宏**。
    """
    db = ctx.workspace.root / COMPDB_DIRNAME / "communication_dsoftbus__HEAD"
    db.mkdir(parents=True, exist_ok=True)
    (db / COMPDB_NAME).write_text(
        json.dumps([{
            "directory": str(repo_root),
            "file": str(repo_root / "src" / "session.cpp"),
            "command": 'cc -DMSG="a b" -DPLAIN=1 -c session.cpp',
        }]),
        encoding="utf-8",
    )
    cfg_ = compile_config(ctx, _compdb_finding(repo_root))
    assert cfg_ is not None
    assert cfg_.flags == ("-DMSG=a b", "-DPLAIN=1")


def test_compile_config_macro_flags_drop_the_search_paths() -> None:
    """``macro_flags`` 是给"搬到另一棵树"用的（L4 差分编 fix^/fix 快照）。

    搜索路径**不能**跟着搬：compdb 里的 ``-I`` 指向工作区检出，搬进快照会
    变成"从另一棵树里搜头文件"，把两个版本的声明混在一起而编译照样成功——
    比编译失败危险得多。宏与方言开关是平台事实，可以搬。
    """
    from ohos_audit.core import CompileConfig

    config = CompileConfig(
        directory="/w",
        flags=("-I/w", "-isystem", "/s", "-DTERMIOS=1", "-UFOO", "-std=gnu99"),
    )
    assert config.macro_flags == ("-DTERMIOS=1", "-UFOO", "-std=gnu99")


# ============================================================ 粗筛


def test_semgrep_missing_degrades_to_empty(ctx, repo_root) -> None:
    """粗筛是锦上添花，没有它整条流水线照样能出结论。"""
    assert scan_breadth(ctx, str(repo_root), runner=FakeRunner()) == []
    assert any(d.fallback == "coarse_tool_missing" for d in ctx.degradations.items)


def test_semgrep_output_is_parsed_and_sorted() -> None:
    payload = json.dumps(
        {
            "results": [
                {"check_id": "c.b", "path": "z.cpp", "start": {"line": 9},
                 "extra": {"message": "第二个"}},
                {"check_id": "c.a", "path": "a.cpp", "start": {"line": 3},
                 "extra": {"message": "第一个"}},
            ]
        }
    )
    hits = _parse_semgrep(payload, repo="r")
    assert [(h.file, h.line) for h in hits] == [("a.cpp", 3), ("z.cpp", 9)]
    assert hits[0].tool == "semgrep"


def test_semgrep_garbage_output_yields_nothing_without_a_degradation() -> None:
    """工具已经成功跑了，只是输出读不懂 —— 这与"工具没装"是两件事。"""
    assert _parse_semgrep("这不是 JSON", repo="r") == []


def test_clang_tidy_parsing_and_cap() -> None:
    line = "src/a.cpp:12:5: warning: 检查这里 [bugprone-sizeof-expression]"
    hits = _parse_clang_tidy(line, repo="r")
    assert len(hits) == 1
    assert hits[0].rule_id == "bugprone-sizeof-expression"
    assert hits[0].line == 12

    many = "\n".join(
        f"src/a.cpp:{i}:1: warning: 问题 [{i}]" for i in range(MAX_SEEDS + 100)
    )
    assert len(_parse_clang_tidy(many, repo="r")) == MAX_SEEDS


def test_clang_tidy_checks_are_a_whitelist() -> None:
    """★ 风格类检查会在系统代码上以几十比一的比例淹没真正的信号，
    而人一旦开始忽略这个工具，它就等于不存在了。"""
    from ohos_audit.l1_build.coarse import CLANG_TIDY_CHECKS

    assert CLANG_TIDY_CHECKS
    assert all(c.startswith(("bugprone-", "cert-")) for c in CLANG_TIDY_CHECKS)
    assert not any(c.startswith(("modernize-", "readability-")) for c in CLANG_TIDY_CHECKS)


# ============================================================ 编排


def test_run_never_raises_without_toolchain(ctx) -> None:
    """★ 本机无仓库无工具链 → 全程降级留痕，绝不抛异常。"""
    result = run(ctx, [])
    assert result.layer == "L1"
    assert result.artifacts["build_results"]
    assert result.degradations, "降级必须传导到 StepResult"


def test_run_synthesizes_targets_when_l0_gave_none(ctx) -> None:
    """L0 没产靶标时也要干活：广度档的语义本来就是"全部仓库"。"""
    result = run(ctx, [])
    plans = ctx.store.get_json(result.artifacts["targets_actual"], TargetPlans).plans
    assert [p.repo for p in plans] == ["communication_dsoftbus"]
    assert plans[0].actual_tier == "lexical"


def test_run_fills_actual_tier_without_touching_the_suggestion(ctx) -> None:
    """★ 建议档 vs 实际档的差值本身就是证据，不许原地覆盖。"""
    from ohos_audit.core import TargetPlan

    suggested = TargetPlan(
        repo="communication_dsoftbus",
        priority_score=9.0,
        precision_tier=True,
        entry_types=[],
    )
    result = run(ctx, [suggested])
    plans = ctx.store.get_json(result.artifacts["targets_actual"], TargetPlans).plans

    assert plans[0].precision_tier is True  # 建议值原样保留
    assert plans[0].actual_tier == "lexical"  # 实际值如实回填
    assert plans[0].priority_score == 9.0


def test_explicit_component_build_overrides_breadth_suggestion(ctx) -> None:
    class CaptureService:
        def __init__(self) -> None:
            self.request = None

        def build(self, request):
            self.request = request
            return BuildResult(status="ok", poc_capable=True)

    ctx.cfg.l1.build_scripts["third_party_mksh"] = "sh Build.sh -r"
    service = CaptureService()
    plan = TargetPlan(repo="third_party_mksh", priority_score=0.0, precision_tier=False, breadth_only=True)
    result, actual = _build_repo(ctx, service, plan)
    assert service.request.tier == "precision"
    assert actual == "precision"
    assert result.poc_capable is True


def test_run_records_the_build_log(ctx) -> None:
    result = run(ctx, [])
    log = ctx.store.get_json(result.artifacts["build_log"], BuildLog)
    assert log.toolchain_version
    assert log.tiers and log.tiers[0].tier == "lexical"
    assert "不得声称已检查" in log.tiers[0].precision_note


def test_run_results_are_poc_incapable_without_a_build(ctx) -> None:
    result = run(ctx, [])
    results = ctx.store.get_json(result.artifacts["build_results"], BuildResults)
    assert results.by_repo
    for repo, one in results.by_repo.items():
        assert one.status == "failed", repo
        assert one.poc_capable is False, repo


def test_run_output_is_reproducible(tmp_path) -> None:
    """★ 两次运行必须得到逐字节相同的产物，否则内容寻址缓存全部失效。"""
    from ohos_audit.core import Config, RunContext, StepContext, Workspace

    payloads = []
    for run_id in ("a", "b"):
        ws = Workspace.create(tmp_path / run_id, run_id="r")
        ctx = StepContext.create(Config(), RunContext(repos=["communication_dsoftbus"]), ws)
        result = run(ctx, [])
        payloads.append(ctx.store.get_json(result.artifacts["targets_actual"], TargetPlans))
    assert payloads[0] == payloads[1]


def test_run_historical_uses_the_same_build_path(ctx) -> None:
    """★ 历史快照必须和 HEAD 走同一条通路。

    另写一条路径等于把依赖缺失、GN 参数变化这些坑重新踩一遍。
    """
    result = run_historical(ctx, "communication_dsoftbus", "deadbeef")
    assert result.stage == "build_historical"
    results = ctx.store.get_json(result.artifacts["build_results"], BuildResults)
    assert results.by_repo["communication_dsoftbus"].status == "failed"
    assert result.degradations


def test_seeds_never_enter_the_findings_stream(ctx, repo_root) -> None:
    """★ 种子与 finding 分开落盘：想让种子变成 finding 得先显式改一个类型。

    第一性：Semgrep 的 C 规则集在系统代码上的误报率会高到让整份报告不可信。
    把它的输出当 finding，是这类系统最常见的误报来源。
    """
    from ohos_audit.core import CommandResult
    from ohos_audit.core import Finding as _Finding
    from ohos_audit.l1_build.schema import SeedTable

    semgrep_json = json.dumps(
        {
            "results": [
                {
                    "check_id": "c.a",
                    "path": "src/session.cpp",
                    "start": {"line": 3},
                    "extra": {"message": "m"},
                }
            ]
        }
    )
    runner = FakeRunner(
        present={"semgrep"},
        responses={
            "semgrep": CommandResult(argv=("semgrep",), returncode=0, stdout=semgrep_json)
        },
    )
    seeds = scan_breadth(ctx, str(repo_root), runner=runner)
    assert seeds and seeds[0].rule_id == "c.a"

    ref = ctx.store.put_json(SeedTable(items=seeds), "coarse_seeds")
    read_back = ctx.store.get_json(ref, SeedTable)

    assert read_back.items
    assert not isinstance(read_back.items[0], _Finding)
    assert "不构成 finding" in read_back.note
    # 编排层的产物表里也不存在把种子送进 finding 流的通道
    assert "findings" not in run(ctx, []).artifacts


# ============================================================ 构建前校验
#
# 这一节守的是本层最贵的一类错误：产物齐全、命令正确、缓存也命中了，
# 只有"这份产物是拿哪份代码建的"是假的。它不报错，所以只能靠显式校验。

_SHA_VULN = "a" * 40
_SHA_FIX = "b" * 40


def _snapshot(tmp_path, name: str) -> Path:
    """造一个可构建的快照目录（build.sh + compdb），模拟 L5 物化的 fix^。

    目录形状照抄真实物化布局 ``<snapshots>/<repo>/<cve>/<sha>``
    （``l5_ground.snapshot._destination``）——仓名是路径里的**一整段**。

    这不是装饰：L1 的覆盖闸门靠路径里的 ``/<repo>/`` 认出"这份 compdb
    编的是本仓"（``compdb.compdb_coverage`` 的信号②）。若把仓名和标记
    糊成一段（``communication_dsoftbus__vuln``），信号②与信号①都不认，
    快照构建会被误判成"没编到被测仓"——而快照正是通道 B 差分验证的
    输入，误判的后果是差分验证整个失效，不只是少报一个精度档。
    """
    repo, _, mark = name.partition("__")
    root = tmp_path / "snapshots" / repo / (mark or "snap")
    (root / "src").mkdir(parents=True)
    (root / "build.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    write_compdb(root / "out" / "ohos-sdk" / COMPDB_NAME, entries=2)
    return root


def test_history_commit_build(ctx, tmp_path) -> None:
    """★ 最容易低估的坑：fix^ 是几年前的代码。

    构建配置、依赖、工具链都可能与 HEAD 不同。

    但比"配置不同"更要紧的是<b>目录</b>：``commit`` 原先只用来命名产物
    目录，交给工具链的永远是 ``repos/<repo>`` 那一份工作树。于是 fix^ 与
    fix 两次构建建的是同一份代码，两份产物带着不同的名字各自躺在那里，
    差分验证比较的就是它们——结论完全来自噪声。
    """
    snapshot = _snapshot(tmp_path, "communication_dsoftbus__vuln")
    git = FakeGit({str(snapshot): (_SHA_VULN, False)})
    runner = FakeRunner(
        present={"git", _observe(ctx, commit=_SHA_VULN)}, on_run=git
    )

    service = build_service(ctx, runner=runner)
    result = service.build(
        BuildRequest(
            repo="communication_dsoftbus",
            commit=_SHA_VULN,
            tier="precision",
            source_root=str(snapshot),
        )
    )

    assert result.status == "ok"
    assert not result.degraded_to  # 校验过了就不该降档
    assert result.built_commit == _SHA_VULN, "产物没带上实际构建的提交"
    observe = _observe(ctx, commit=_SHA_VULN)
    ran_in = [cwd for argv, cwd in runner.invocations if argv[0] == observe]
    assert ran_in == [str(snapshot)], "构建没有落在快照目录里，那建的就是别的东西"


def test_history_commit_refuses_to_build_the_wrong_tree(ctx, repo_root) -> None:
    """★ 目录停在别的提交上 → 拒绝构建，且一个构建工具都不许调。

    这是上一条的对偶，也是本层最要紧的一条回归测试：它一旦松掉，
    "把 HEAD 的产物贴上 fix^ 的标签"就重新变得无人察觉。

    夹具里 build.sh 与 compdb 都是齐的——校验若失效，这条会"构建成功"。
    测试写成一个本来会通过的样子，才测得出校验真的在拦。
    """
    (repo_root / "build.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    write_compdb(repo_root / "out" / "ohos-sdk" / COMPDB_NAME, entries=2)
    git = FakeGit({str(repo_root): (_SHA_FIX, False)})
    runner = FakeRunner(present={"git", "codeql", _observe(ctx)}, on_run=git)

    service = build_service(ctx, runner=runner)
    result = service.build(
        BuildRequest(repo="communication_dsoftbus", commit=_SHA_VULN, tier="precision")
    )

    assert result.status == "failed"
    assert result.built_commit is None
    assert any(d.fallback == "commit_mismatch" for d in ctx.degradations.items)
    assert not service.attempts, "提交都对不上，不该产生任何一次构建尝试"
    # 只看"真的会产出东西"的那两条命令。工具链指纹探测（``codeql version``）
    # 是元数据，它在 __init__ 里就会跑，与本次构建无关。
    observe = _observe(ctx)
    built = [
        argv
        for argv in runner.calls
        if argv[0] == observe or argv[:2] == ("codeql", "database")
    ]
    assert not built, f"提交对不上却仍然去构建了：{built}"


def test_unverifiable_checkout_is_recorded_not_silently_accepted(
    ctx, repo_root
) -> None:
    """环境里没有 git：可以建，但产物不带提交锚点，且必须留痕。

    第一性：这里刻意<b>不</b>把"证明不了"变成硬失败。评分机上没有仓库、
    没有工具链，把它判死等于让本层在绝大多数环境下完全不可用。
    正确的分工是：本层如实说"我说不清这份产物是拿哪份代码建的"，
    需要这个锚点的下游（L4 的差分验证）据此拒绝。
    降级记录保证这句话在报告里看得见，而不是悄悄过去。
    """
    (repo_root / "build.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    write_compdb(repo_root / "out" / "ohos-sdk" / COMPDB_NAME, entries=2)

    service = build_service(ctx, runner=FakeRunner(present={_observe(ctx)}))
    result = service.build(BuildRequest(repo="communication_dsoftbus", commit="HEAD"))

    assert result.status == "ok"  # 可用性不受影响
    assert result.built_commit is None  # 但锚点是空的
    assert result.image_digest is None  # 宿主机构建，没有镜像可比
    assert any(d.fallback == "commit_unverified" for d in ctx.degradations.items)


def test_dirty_worktree_is_not_claimed_as_a_commit(ctx, repo_root) -> None:
    """★ 工作树有未提交修改时，磁盘上的代码不对应任何提交。

    这时"我建的是 xxx"这句话本身就是假的，所以锚点必须是空的——
    哪怕 HEAD 恰好就是请求的那个提交。报成 ``checkout_dirty`` 而不是
    ``commit_mismatch``：代码确实来自那个提交，只是还多了点东西，
    两份记录指向的排查方向完全不同。
    """
    git = FakeGit({str(repo_root): (_SHA_VULN, True)})
    runner = FakeRunner(
        present={"git", _observe(ctx, commit=_SHA_VULN)}, on_run=git
    )
    (repo_root / "build.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    write_compdb(repo_root / "out" / "ohos-sdk" / COMPDB_NAME, entries=2)

    service = build_service(ctx, runner=runner)
    result = service.build(
        BuildRequest(repo="communication_dsoftbus", commit=_SHA_VULN, tier="precision")
    )

    assert result.status == "ok"
    assert result.built_commit is None
    assert any(d.fallback == "checkout_dirty" for d in ctx.degradations.items)
    assert not any(d.fallback == "commit_mismatch" for d in ctx.degradations.items)


def test_checkout_unverified_is_noted_once_per_build(ctx) -> None:
    """同一条理由只记一次。

    降级链按档位会重复经过同一处校验；不去重的话，一个原因会在报告里
    按档位数重复出现，把真正需要看的降级淹掉——而降级记录的价值
    恰恰在于"哪几条是新的"。
    """
    service = build_service(ctx, runner=FakeRunner())
    service.ctx.cfg.l1.allow_degrade_to_breadth = False
    service.build(BuildRequest(repo="communication_dsoftbus", commit="HEAD"))

    noted = [
        d for d in ctx.degradations.items if d.fallback == "commit_unverified"
    ]
    assert len(noted) == 1, f"同一条降级记了 {len(noted)} 次"


def test_cache_key_carries_the_build_image(ctx) -> None:
    """★ 换构建镜像而 key 不变 = 命中"为另一个环境构建的"二进制。

    它在差分验证里代表"环境一致"，而它其实来自别的环境。
    这和 ``product_name`` 那条是同一类静默失效，只是换了个字段：
    产物有效、构建成功、没有任何报错，只有结论悄悄错掉。
    """
    service = build_service(ctx, runner=FakeRunner())
    keys = {
        service._cache_key(BuildRequest(repo="r", commit="HEAD", image=name))
        for name in ("ohos-poc:1", "ohos-poc:2", "", None)
    }
    assert len(keys) == 3, "换镜像没有换 key，或者'不指定镜像'与指定了混在一起"


def test_cache_key_carries_the_build_script(ctx) -> None:
    """★ 换构建命令而 key 不变 = 命中"用另一条命令建出来的"产物。

    与 ``image`` / ``product_name`` 是同一类静默失效，但后果更隐蔽：
    L4 通道 B 拿 L1 的 ``binary`` 做差分，前提是"两次构建除被测代码外
    完全一致"。构建命令不同 ⇒ 编译参数、优化级别、宏定义都可能不同，
    而两边看起来都是"构建成功的有效产物"，没有任何报错，
    只有差分结论来自两条不同的构建路径。

    这条测试是<b>真的会红</b>的那种：``build_scripts`` 是按仓配置的，
    跑批时改一次配置再重跑，上一轮的产物就在缓存里等着。
    """
    service = build_service(ctx, runner=FakeRunner())
    ctx.cfg.l1.build_scripts.clear()

    def key(script: str | None) -> str:
        return service._cache_key(
            BuildRequest(
                repo="r", commit="HEAD", tier="precision", build_script=script
            )
        )

    assert key("sh Build.sh -r") != key("sh Build.sh -r -o out")
    assert key("sh Build.sh -r") != key(None), "不给与给一条，不是同一次构建"

    # 走配置那一半也必须进 key —— 跑批不会有人手写 BuildRequest。
    ctx.cfg.l1.build_scripts["r"] = "make -j2"
    assert key(None) != "make -j2" and key(None) != key("sh Build.sh -r")
    from_config = key(None)
    ctx.cfg.l1.build_scripts["r"] = "make -j4"
    assert key(None) != from_config, "按仓配置改了构建方式，key 却没变"

    # 广度档不跑构建命令，把它并进 key 只会白白拉低命中率。
    ctx.cfg.l1.build_scripts["r"] = "make -j2"
    assert service._cache_key(
        BuildRequest(repo="r", commit="HEAD", tier="breadth", build_script="a")
    ) == service._cache_key(
        BuildRequest(repo="r", commit="HEAD", tier="breadth", build_script="b")
    )


# ============================================================ 差分锚点


def _podman_runner(
    trees: dict[str, tuple[str, bool]],
    *,
    digest="sha256:deadbeef",
    observe: str | None = None,
):
    """一个装了 git 与 podman 的假环境。

    ``observe`` 是 L1 生成的包装脚本路径；容器内跑的就是它，
    所以要进 ``present`` 才会被假 Runner 认作"这个工具存在"。
    """
    return FakeRunner(
        present={"git", "podman", *( [observe] if observe else [] )},
        on_run=FakeGit(trees),
        responses={
            "podman": CommandResult(argv=("podman",), returncode=0, stdout=f"{digest}\n")
        },
    )


def test_precision_build_runs_inside_the_declared_image(ctx, repo_root) -> None:
    """★ 要声称"两次构建环境一致"，就得真的在镜像里建。

    ``image_digest`` 取的是运行时解析出的 <b>digest</b>，不是标签：
    标签可变，同一个标签在不同时刻指向不同镜像，拿它当锚点等于没有锚点。

    挂载点与工作目录用同一个路径。这一条踩过一次——L4 通道 A 早期把宿主
    路径原样塞进容器作 exec 目标，容器里根本不存在，而表现只是"没有 crash"，
    和"目标没触发"长得一模一样。
    """
    (repo_root / "build.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    write_compdb(repo_root / "out" / "ohos-sdk" / COMPDB_NAME, entries=2)
    observe = _observe(ctx, commit=_SHA_VULN)
    runner = _podman_runner(
        {str(repo_root): (_SHA_VULN, False)}, observe=observe
    )

    service = build_service(ctx, runner=runner)
    result = service.build(
        BuildRequest(
            repo="communication_dsoftbus",
            commit=_SHA_VULN,
            tier="precision",
            image="ohos-poc:latest",
        )
    )

    assert result.status == "ok"
    assert result.image_digest == "sha256:deadbeef"
    assert (
        "podman", "image", "inspect", "--format", "{{.Id}}", "ohos-poc:latest",
    ) in runner.calls
    run_argv = next(argv for argv in runner.calls if argv[:2] == ("podman", "run"))
    wrapper_root = str(wrapper_dir(ctx, "communication_dsoftbus", _SHA_VULN))
    assert run_argv == (
        "podman", "run", "--rm",
        "-v", f"{repo_root}:{repo_root}",
        # 包装脚本故意放在仓库<b>外</b>：写进仓里会让工作树变脏，
        # 本次产物就丢了提交锚点。所以必须显式挂进容器。
        "-v", f"{wrapper_root}:{wrapper_root}",
        "-w", str(repo_root),
        "ohos-poc:latest",
        observe,
    )


def test_precision_refuses_to_claim_an_environment_it_cannot_identify(
    ctx, repo_root
) -> None:
    """★ 配了镜像却没有容器运行时：绝不退回宿主机构建再声称环境一致。

    退回宿主机的后果是产物上会带着一个"环境"锚点，而那个环境根本没参与
    构建。两次构建都这样，锚点相同——差分验证的前提高高兴兴地成立，
    而两次构建其实发生在两个不同的环境里。
    所以这里的选择是：这一档判失败、降档、留痕，而不是凑一个值出来。
    """
    (repo_root / "build.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    write_compdb(repo_root / "out" / "ohos-sdk" / COMPDB_NAME, entries=2)
    git = FakeGit({str(repo_root): (_SHA_VULN, False)})
    runner = FakeRunner(present={"git", "./build.sh"}, on_run=git)  # 没有 podman/docker

    service = build_service(ctx, runner=runner)
    result = service.build(
        BuildRequest(
            repo="communication_dsoftbus",
            commit=_SHA_VULN,
            tier="precision",
            image="ohos-poc:latest",
        )
    )

    assert result.image_digest is None
    assert result.status == "failed"
    assert result.degraded_to == "lexical"  # 广度档也没有 codeql
    assert any(d.fallback == "image_digest_unresolved" for d in ctx.degradations.events)
    # 输出只留最后一条（这个词法档的状态），但镜像这个原因<b>必须</b>跟着它走：
    # 光写"缺可执行文件 codeql"会让人以为装上 codeql 就没事了，
    # 而真正卡住精度档的是那个没有运行时的镜像。
    (surviving,) = [d for d in ctx.degradations.items if d.subject]
    assert surviving.fallback == "lexical_only"
    assert "找不到容器运行时" in surviving.error, surviving.error
    assert "缺可执行文件 codeql" in surviving.error, surviving.error
    assert not [argv for argv in runner.calls if argv[0] == "./build.sh"], (
        "拿不到环境标识却在宿主机构建了——那正是假锚点的来源"
    )


def test_unresolvable_digest_is_not_replaced_by_the_tag(ctx, repo_root) -> None:
    """``podman image inspect`` 失败时，不能把标签当 digest 记下来。

    这是最容易发生的一种"看起来没问题"：标签就在手里，
    记进去之后结果里有个非空的环境标识，没有任何一处会报错。
    但它证明不了任何事——同一个标签可以指向两个镜像。
    """
    (repo_root / "build.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    write_compdb(repo_root / "out" / "ohos-sdk" / COMPDB_NAME, entries=2)
    runner = FakeRunner(
        present={"git", "podman", "./build.sh"},
        on_run=FakeGit({str(repo_root): (_SHA_VULN, False)}),
        responses={
            "podman": CommandResult(
                argv=("podman",), returncode=125, stderr="Error: no such image"
            )
        },
    )

    service = build_service(ctx, runner=runner)
    result = service.build(
        BuildRequest(
            repo="communication_dsoftbus",
            commit=_SHA_VULN,
            tier="precision",
            image="ohos-poc:latest",
        )
    )

    assert result.image_digest is None
    assert result.image_digest != "ohos-poc:latest"
    assert any(d.fallback == "image_digest_unresolved" for d in ctx.degradations.events)
    assert not [argv for argv in runner.calls if argv[:2] == ("podman", "run")]


def test_differential_env_identical(ctx, tmp_path) -> None:
    """★ 差分验证的前提：两次构建除被测代码外完全一致。

    环境不同 → 行为差异可能来自环境而非代码 → 假验证通过。
    这是 L4 通道 B 正确性的地基，在 L1 就要测掉。

    "除被测代码外"要<b>两半</b>证据，而两半都由本层产出：
      · 环境那一半 = ``image_digest`` 相同且非空
      · 代码那一半 = ``built_commit`` 不同且都非空
    L4 只是把它们对起来，所以这里漏掉任何一个，通道 B 就少一道闸。
    """
    # 快照目录名要含仓名，与真实物化的布局一致
    # （``<snapshots>/<repo>/<cve>/<sha>``，见 ``l5_ground.snapshot._destination``）：
    # 覆盖闸门的信号②靠路径里的 ``/<repo>/`` 认出"这份 compdb 编的是本仓"。
    vuln = _snapshot(tmp_path, "communication_dsoftbus__vuln")
    fixed = _snapshot(tmp_path, "communication_dsoftbus__fixed")
    # 两次构建各自的包装脚本都要"存在"——假 Runner 按 argv[0] 判工具在不在，
    # 而 argv[0] 就是那条脚本的绝对路径。少了它，构建会以"缺工具"失败，
    # 而这条测试要验的恰好是两次构建都成功且环境一致。
    runner = FakeRunner(
        present={
            "git", "podman",
            _observe(ctx, commit=_SHA_VULN),
            _observe(ctx, commit=_SHA_FIX),
        },
        on_run=FakeGit({str(vuln): (_SHA_VULN, False), str(fixed): (_SHA_FIX, False)}),
        responses={
            "podman": CommandResult(
                argv=("podman",), returncode=0, stdout="sha256:deadbeef\n"
            )
        },
    )
    service = build_service(ctx, runner=runner)
    def request(commit: str, root: Path) -> BuildRequest:
        return BuildRequest(
            repo="communication_dsoftbus",
            commit=commit,
            source_root=str(root),
            tier="precision",
            image="ohos-poc:latest",
        )

    built_vuln = service.build(request(_SHA_VULN, vuln))
    built_fixed = service.build(request(_SHA_FIX, fixed))

    assert built_vuln.status == "ok" and built_fixed.status == "ok"
    # 环境那一半：同一个镜像、同一组参数
    assert built_vuln.image_digest == built_fixed.image_digest == "sha256:deadbeef"
    assert sorted(built_vuln.flags) == sorted(built_fixed.flags)
    # 代码那一半：两个不同的提交，且都是校验过的实际值
    assert (built_vuln.built_commit, built_fixed.built_commit) == (_SHA_VULN, _SHA_FIX)
    # 各自在自己的快照目录里构建过——没有哪一次读的是另一个目录
    roots = [
        argv[argv.index("-w") + 1]
        for argv in runner.calls
        if argv[:2] == ("podman", "run")
    ]
    assert roots == [str(vuln), str(fixed)]


# ============================================================ §L1 判据 1 / 判据 3
#
# 这两条判据此前"无任何测试覆盖"（develop_report §L1-B），因为它们看起来
# 只有真构建才谈得上。但判据的算法本身是纯函数，而判据的输入——
# "哪些仓被推荐进精度档 / 实际落在哪一档"、"fix^/fix 两侧建成了没有"——
# 在假 Runner 下都能造出来。所以这里测的不是"本机有没有工具链"，
# 而是"这两个数算得对不对、有没有被算进产物"。


def _plan(repo: str, *, recommended: bool, actual: str | None) -> TargetPlan:
    return TargetPlan(
        repo=repo,
        priority_score=1.0,
        precision_tier=recommended,
        actual_tier=actual,
    )


def test_precision_coverage_compares_recommendation_with_reality() -> None:
    """★ 分母是 L0 的建议，分子是 L1 的实际——两个字段，不许混用。

    这条要是写反（拿建议当分子），比例恒为 100%，于是"一个精度档都没建
    出来"会被报成"完全达标"，而报告里没有任何一处会报错。
    """
    plans = [
        _plan("a", recommended=True, actual="precision"),
        _plan("b", recommended=True, actual="precision"),
        _plan("c", recommended=True, actual="precision"),
        _plan("d", recommended=True, actual="lexical"),
        _plan("e", recommended=False, actual="breadth"),
    ]
    coverage = precision_coverage(plans)

    assert coverage.requested == ["a", "b", "c", "d"]  # 分母只有推荐的四个
    assert coverage.achieved == ["a", "b", "c"]  # e 没被推荐，不该进分子
    assert coverage.rate == 0.75 and coverage.target == 0.8
    assert coverage.meets_target is False
    assert "不得算作已具备 PoC 条件" in coverage.note


def test_precision_coverage_passes_at_the_eighty_percent_line() -> None:
    plans = [_plan(str(i), recommended=True, actual="precision") for i in range(4)]
    plans.append(_plan("miss", recommended=True, actual="breadth"))
    coverage = precision_coverage(plans)
    assert coverage.rate == 0.8
    assert coverage.meets_target is True


def test_precision_coverage_on_an_empty_recommendation_is_vacuous() -> None:
    """L0 没推荐任何精度档仓库时，1.0 必须带着"这是空集"的说明。

    不留说明的话，读者会把一个不含任何仓库的 1.0 读成"精度档全建出来了"。
    """
    coverage = precision_coverage([_plan("a", recommended=False, actual="lexical")])
    assert coverage.requested == [] and coverage.rate == 1.0
    assert coverage.meets_target is True
    assert "空集" in coverage.note


def test_run_reports_the_precision_coverage_number(ctx) -> None:
    """★ 判据 1 的实测值必须落进 build_log，而不是只在测试里算得出来。

    本机无工具链、无 build.sh：L0 推荐的那个仓只能一路降到词法档。
    这正是 develop_report §L1-A 端到端实跑里的处境——判据 1 的真实值
    是 0%，而它必须被写下来，而不是被"建议值"顶替掉。
    """
    result = run(
        ctx,
        [TargetPlan(repo="communication_dsoftbus", priority_score=9.0, precision_tier=True)],
    )
    log = ctx.store.get_json(result.artifacts["build_log"], BuildLog)

    assert log.coverage is not None, "判据 1 没有落进 build_log"
    assert log.coverage.requested == ["communication_dsoftbus"]
    assert log.coverage.achieved == []
    assert log.coverage.rate == 0.0
    assert log.coverage.meets_target is False
    # 建议档仍原样保留，没有被这个 0.0 覆盖——两者的差值才是证据
    plans = ctx.store.get_json(result.artifacts["targets_actual"], TargetPlans).plans
    assert plans[0].precision_tier is True and plans[0].actual_tier == "lexical"


def test_dual_version_rate_counts_only_successful_samples() -> None:
    """★ 判据 3 的算术：成功率必须由样本算出来，空集上的 1.0 要带说明。

    "这一对能不能用来做差分验证"的<b>判定</b>不在这个函数里——它在生产
    样本的那一层（L4 的 ``build_variants``：两侧都建出二进制、且建的是
    不同提交，失败即抛 ``BuildError``）。本函数只做算术，所以这里造的
    是已判定的样本；判定本身的测试在 ``l4_poc/tests/test_l4.py``。
    """
    rate = dual_version_rate(
        [
            DualVersionSample(label="ok-1", ok=True),
            DualVersionSample(label="ok-2", ok=True),
            DualVersionSample(label="bad", ok=False, reason="fix 侧构建失败"),
        ]
    )

    assert (rate.attempted, rate.succeeded) == (3, 2)
    assert rate.rate == pytest.approx(2 / 3)
    assert rate.meets_target is False
    assert rate.failures == ["bad：fix 侧构建失败"]


def test_dual_version_rate_surfaces_each_failure_reason() -> None:
    """★ 失败逐条留原因，不折叠成一个计数。

    这一层的价值在于回答"这批样本为什么建不出来"，一个 ``rate=0.4``
    回答不了任何问题。没写原因的样本也必须被点名，不能静默略过。
    """
    rate = dual_version_rate(
        [
            DualVersionSample(label="same-commit", ok=False, reason="两侧建的是同一个提交"),
            DualVersionSample(label="no-digest", ok=False, reason="两次构建环境不一致"),
            DualVersionSample(label="unnamed", ok=False),
        ]
    )

    assert rate.succeeded == 0 and rate.meets_target is False
    assert "same-commit：两侧建的是同一个提交" in rate.failures
    assert "no-digest：两次构建环境不一致" in rate.failures
    assert "unnamed：未说明原因" in rate.failures


def test_dual_version_rate_on_an_empty_run_is_vacuous() -> None:
    """一次都没建过时 1.0 必须带着"这是空集"的说明——否则读者会读成"全成了"。"""
    rate = dual_version_rate([])
    assert rate.attempted == 0 and rate.rate == 1.0
    assert "空集" in rate.note


def test_run_historical_builds_the_snapshot_at_the_requested_commit(
    ctx, tmp_path
) -> None:
    """★ §L1-4：历史快照这条路"从未真实跑过"，现在把它跑通一次。

    这里走的是 ``run_historical``（L7 基准集用的那一个入口），而不是
    直接调服务——要证明的正是"这个入口会把 source_root 与 commit
    原样交给构建服务"。历史构建走广度档建库，产出必须带上实际提交锚点。
    """
    snapshot = _snapshot(tmp_path, "communication_dsoftbus__vuln")
    git = FakeGit({str(snapshot): (_SHA_VULN, False)})
    runner = FakeRunner(present={"git", "codeql"}, on_run=git)

    result = run_historical(
        ctx,
        "communication_dsoftbus",
        _SHA_VULN,
        source_root=str(snapshot),
        runner=runner,
    )

    assert result.stage == "build_historical"
    built = ctx.store.get_json(result.artifacts["build_results"], BuildResults).by_repo[
        "communication_dsoftbus"
    ]
    assert built.status == "ok"
    assert built.degraded_to == "build_mode_none"  # 广度档：建库，不编译
    assert built.built_commit == _SHA_VULN, "历史快照没带上实际构建的提交锚点"

    create = next(c for c in runner.calls if c[:3] == ("codeql", "database", "create"))
    used = create[create.index("--source-root") + 1]
    assert used == str(snapshot), "建的不是传进来的那份快照，历史提交标签是假的"
    assert f"communication_dsoftbus__{_SHA_VULN}" in create[3]  # 库目录带完整提交名


# ==================================================== 精度档采纳交付导入的 compdb
#
# 第一性：``l1_build.intake`` 把交付的**整产品** compdb 拆到
# ``<data_root>/compdb/<repo>__<commit>/compile_commands.json``——正是
# ``compdb_path()`` 这里 L1 自己写的那一处，而且是有意的（两个模块的
# docstring 都写明了：它们描述的是同一份代码的同一套编译参数）。
#
# 但 L1 此前只认"自己刚编出来的那一份"。于是同一份 compdb
# **L4 用得、L1 不认**：``context._compdb_file`` 一直在拿它给 L4 编 harness，
# 而精度档照样判"没有产品名 / 没有 build.sh"降档。交付包放在机器上，
# 精度档覆盖率仍然是 0，报告上还看不出为什么。
#
# 这一节守两件事：**编不动时要采纳**，以及**采纳了必须留痕**。


def _imported_compdb(
    ctx, repo: str, tag: str, *files: str, directory: Path | None = None
) -> Path:
    """在 ``<data_root>/compdb/<repo>__<tag>/`` 下造一份交付形状的 compdb。

    ``directory`` 是构建发生的地方。交付包给的是构建机的绝对路径，这里
    用被测仓自己的工作树——信号②（``normpath(directory/file)`` 含
    ``/<repo>/``）就是靠它命中的，而这正是"逐仓自建/快照构建"那条真路。
    """
    dest = ctx.workspace.root / COMPDB_DIRNAME / f"{repo}__{tag}" / COMPDB_NAME
    dest.parent.mkdir(parents=True, exist_ok=True)
    where = directory or (ctx.workspace.repos / repo)
    dest.write_text(
        json.dumps(
            [
                {
                    "directory": str(where),
                    "file": str(where / rel),
                    "command": f"clang++ -O1 -c {rel}",
                }
                for rel in files
            ]
        ),
        encoding="utf-8",
    )
    return dest


def test_precision_adopts_an_imported_compdb_when_the_repo_cannot_be_built(
    ctx, repo_root
) -> None:
    """★ 没有产品名、仓里也没有 build.sh —— 但交付包里有一份真实 compdb。

    这是交付场景的常态：工具链不在这台机器上、被测仓是影子树里的一份检出。
    本地编不动，而 L4 明明在用那份 compdb。精度档要认得它。
    """
    assert not (repo_root / "build.sh").exists()
    imported = _imported_compdb(ctx, "communication_dsoftbus", "HEAD", "src/session.cpp")

    runner = FakeRunner(present=set())  # 一个工具都没有：本地确实编不动
    result = build_precision(ctx, "communication_dsoftbus", "HEAD", "", runner=runner)

    assert result.status == "ok"
    assert result.poc_capable is True, "有一份真实编译数据库却没进精度档"
    assert result.compdb == str(imported), "采纳的不是导进来的那一份"
    assert runner.calls == [], "采纳的路径不该跑任何构建命令"
    # ``binary``/``build_command`` 必须如实为空：这次没有构建。
    assert result.binary is None
    assert result.build_command is None
    # 留痕：报告要能看出这个仓的精度档从哪来。
    assert result.flags == [
        "compdb=imported",
        "compdb_commit=HEAD",
        "compdb_provenance=unverified",
    ]
    provenance = [d for d in ctx.degradations.items if d.fallback == "compdb_provenance_unverified"]
    assert len(provenance) == 1, "采纳导入件必须有一条溯源降级，不能不声不响"
    assert "HEAD" in provenance[0].error


def test_precision_still_reports_the_missing_product_name_when_there_is_no_import(
    ctx, repo_root
) -> None:
    """反向：没有导入件时，产品名闸门的话一个字都不能变。

    采纳是**加出来的一条路**，不是把原有闸门换掉。少了这条，读者会以为
    "没配产品名"这个诊断已经被别的东西替代了。
    """
    write_compdb(repo_root / "out" / "ohos-sdk" / COMPDB_NAME, entries=2)
    runner = FakeRunner(present={_observe(ctx)})

    result = build_precision(ctx, "communication_dsoftbus", "HEAD", "", runner=runner)

    assert result.status == "failed"
    assert result.poc_capable is False
    assert any(d.fallback == "product_name_missing" for d in ctx.degradations.items)


def test_precision_prefers_a_real_build_over_an_imported_compdb(ctx, repo_root) -> None:
    """★ 编得动就真编：导入件只在编不动时顶替。

    真编一遍除了 compdb 还给出 ``binary``（L4 通道 B 与 L6 复验的载体），
    而且编译参数与被分析的那棵树逐位对齐、没有溯源缺口。有得编就不该
    拿导入件省那几个小时——省下来的是产物，不是时间。
    """
    (repo_root / "build.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    write_compdb(repo_root / "out" / "ohos-sdk" / COMPDB_NAME, entries=2)
    _imported_compdb(ctx, "communication_dsoftbus", "HEAD", "src/session.cpp")

    runner = FakeRunner(present={_observe(ctx)})
    result = build_precision(
        ctx, "communication_dsoftbus", "HEAD", "ohos-sdk", runner=runner
    )

    assert result.status == "ok"
    assert result.flags == ["--ccache"], "有 build.sh 时没走真构建"
    assert result.build_command is not None
    assert not any(
        d.fallback == "compdb_provenance_unverified" for d in ctx.degradations.items
    ), "真构建不带溯源缺口"


def test_precision_refuses_an_imported_compdb_that_covers_another_repo(
    ctx, repo_root, tmp_path
) -> None:
    """★ 有文件、但不编这个仓：采纳不了，而且两条原因都要出声。

    "交付包里没有这个仓"（合法结论）与"没配产品名"（配置缺失）是两件事，
    处置完全不同。只报后者会让人去翻配置，而真正该看的是这份交付件编了哪些仓。
    """
    assert repo_root.is_dir(), "前提：这个仓的工作树在（否则先撞 source_missing）"
    elsewhere = tmp_path / "ohos"
    _imported_compdb(
        ctx, "communication_dsoftbus", "HEAD",
        "third_party/openssl/crypto/eng_all.c", directory=elsewhere,
    )

    runner = FakeRunner(present=set())
    result = build_precision(ctx, "communication_dsoftbus", "HEAD", "", runner=runner)

    assert result.status == "failed"
    assert result.poc_capable is False
    fallbacks = {d.fallback for d in ctx.degradations.items}
    assert "compdb_no_coverage" in fallbacks, "导入件不覆盖本仓这件事必须留痕"
    assert "product_name_missing" in fallbacks, "原有闸门的话不能因此消失"
    # 判据与覆盖闸门同一句：读者得知道它期望的是什么。
    error = next(
        d.error for d in ctx.degradations.items if d.fallback == "compdb_no_coverage"
    )
    assert "communication_dsoftbus" in error


def test_precision_refuses_ambiguous_imported_compdbs(ctx, repo_root) -> None:
    """★ 同一个仓有多份 compdb 而本次要的不在其中 —— **不猜**。

    与 ``context._compdb_file`` 同一条纪律：挑一份"最像的"会让 L1 拿 fix 的
    编译参数去编 fix^ 的 PoC，而两份都合法、都能编出东西、都不报错。
    L4 侧同样返回 None，所以这个仓本轮**两边都没有编译参数**——
    那种"看起来像本来就编不了"的静默失效，必须有一条留痕兜住。
    """
    assert repo_root.is_dir(), "前提：这个仓的工作树在"
    _imported_compdb(ctx, "communication_dsoftbus", "HEAD", "src/session.cpp")
    _imported_compdb(ctx, "communication_dsoftbus", "deadbee", "src/session.cpp")

    runner = FakeRunner(present=set())
    result = build_precision(
        ctx, "communication_dsoftbus", "abc1234", "", runner=runner
    )

    assert result.status == "failed"
    assert result.poc_capable is False
    ambiguous = [d for d in ctx.degradations.items if d.fallback == "compdb_ambiguous"]
    assert len(ambiguous) == 1
    assert "communication_dsoftbus__abc1234" in ambiguous[0].error
    assert "communication_dsoftbus__deadbee" in ambiguous[0].error


def test_adoption_survives_the_service_chain_as_precision(ctx, repo_root) -> None:
    """★ 走服务层那条真路：采纳必须落成 ``precision``，不是悄悄降到广度档。

    ``_build_repo`` 按 ``"precision" if result.poc_capable else "breadth"``
    回填档位；``degraded_to`` 一旦被写成非 None，那行就永远选不到 precision，
    报告里精度档覆盖率恒为 0（见 ``mark_unverifiable`` 的说明）。
    """
    assert not (repo_root / "build.sh").exists()
    _imported_compdb(ctx, "communication_dsoftbus", "HEAD", "src/session.cpp")

    service = build_service(ctx, runner=FakeRunner(present=set()))
    result = service.build(
        BuildRequest(repo="communication_dsoftbus", commit="HEAD", tier="precision")
    )

    assert result.status == "ok"
    assert result.poc_capable is True
    assert result.degraded_to is None, "降级过档就不该声称精度档"


def test_tier_note_says_when_a_precision_repo_was_not_built_here() -> None:
    """★ 采纳导入件的仓也是 ``precision``，但报告不能说"本机编过了"。

    ``tier`` 这一个词承载不了"这次到底编没编"，而那句话正是报告读者据以
    判断"这个结论有多少本地证据"的地方。所以 note 必须把两者分开说。
    """
    built = BuildResult(status="ok", poc_capable=True, flags=["--ccache"])
    adopted = BuildResult(
        status="ok",
        poc_capable=True,
        flags=["compdb=imported", "compdb_commit=HEAD", "compdb_provenance=unverified"],
    )
    results = {"a_built": built, "b_imported": adopted}
    compdbs = {"a_built": "/c/a.json", "b_imported": "/c/b.json"}

    note = _tier_note("precision", ["a_built", "b_imported"], compdbs, results)

    assert "2 个仓库具备产出 PoC 的条件" in note
    assert "1 个的编译数据库来自交付导入" in note
    assert "本机未重新构建" in note

    # 全套都是本机编的时不多话。
    plain = _tier_note("precision", ["a_built"], {"a_built": "/c/a.json"}, {"a_built": built})
    assert "交付导入" not in plain


# ============================================ 采纳之后：把导入的 compdb 重放一遍
#
# 第一性：采纳只解决了"L4 有编译参数可编 harness"，L2 那边照样是广度档。
# CodeQL 建库要么 ``--build-mode=none``（不调编译器），要么 ``--command``
# （真跑一遍）。没有 ``build_command`` 就没有跨过程数据流，而这个仓明明有
# 一份真实的产品编译数据库。
#
# 这一节守四件事：**重放出脚本**、**源文件落进被分析的那棵树**、
# **宿主编译器不认的开关被摘掉**、以及**造不出来时如实说造不出来**。


def _delivery_compdb(cwd: Path, source: str, command: str) -> dict[str, str]:
    """一条"交付包形状"的 compdb 条目：目录在影子树里，源文件是相对路径。

    与 :func:`_imported_compdb` 的区别正是要测的那一点——那份用的是被测仓
    自己的工作树（源文件本来就在检出里），这一条用的是交付方那棵树。
    """
    return {"directory": str(cwd), "file": source, "command": command}


def _write_delivery(ctx, repo: str, entries: list[dict[str, str]]) -> Path:
    dest = ctx.workspace.root / COMPDB_DIRNAME / f"{repo}__HEAD" / COMPDB_NAME
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(entries, ensure_ascii=False), encoding="utf-8")
    return dest


def _shadow_tree(repo_root: Path, tmp_path: Path, rel: str) -> tuple[Path, str]:
    """在影子树里放一份与检出**同内容**的源文件，返回 ``(影子根, 相对路径)``。

    内容一样是刻意的：真机交付里影子树就是检出的拷贝（``diff -rq`` 无差异、
    同一个 commit）。但重放的判据不能建立在"两边恰好一样"上——它建立在那份
    文件**在检出里也存在**上，所以下面还有一条"检出里没有它"的反向用例。
    """
    shadow = tmp_path / "delivery"
    target = shadow / repo_root.name / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text((repo_root / rel).read_text(encoding="utf-8"), encoding="utf-8")
    return shadow, f"../../{repo_root.name}/{rel}"


def _replay_script(ctx, repo: str = "communication_dsoftbus") -> Path:
    return ctx.workspace.root / "buildwrap" / f"{repo}__HEAD" / "replay.sh"


def _replay_body(ctx, repo: str = "communication_dsoftbus") -> tuple[str, list[str]]:
    """``(整个脚本, 只含真正跑编译器的那几行)``。

    分开放出来是必要的：脚本头部那段注释**会**提到记录里的交叉编译器、
    也会列出被丢掉的开关（那是报告要看得见的信息）。拿整份脚本来断言
    "prebuilts 不在里面"，测的就是注释，不是重放。
    """
    body = _replay_script(ctx, repo).read_text(encoding="utf-8")
    return body, [line for line in body.splitlines() if line.startswith("run ")]


def test_precision_replays_an_imported_compdb_into_a_build_command(
    ctx, repo_root, tmp_path
) -> None:
    """★ 采纳之后要交出一条**跑得动**的构建命令，源文件还得落在检出里。

    交付的 compdb 指的是交付方那棵树，而 ``BuildResult.source_root`` 是检出：
    把源文件原样交给 clang，CodeQL 就给它记绝对路径，L2 按 ``source_root``
    解析不出函数名——**安静地**少几条命中。所以脚本里必须出现检出里的那份
    源文件，影子路径一个字节都不能留。
    """
    shadow, rel = _shadow_tree(repo_root, tmp_path, "src/session.cpp")
    cwd = shadow / "out" / "ohos-sdk"
    cwd.mkdir(parents=True)
    _write_delivery(
        ctx,
        "communication_dsoftbus",
        [
            _delivery_compdb(
                cwd,
                rel,
                # 交付的命令前面压着 ccache，编译器藏在 argv[1]。
                "ccache ../../prebuilts/clang/ohos/linux-x86_64/llvm/bin/clang++ "
                f"-O1 -c {rel} -o obj/session.o",
            )
        ],
    )

    runner = FakeRunner(present={"clang++"})
    result = build_precision(
        ctx, "communication_dsoftbus", "HEAD", "ohos-sdk", runner=runner
    )

    assert result.status == "ok" and result.poc_capable is True
    assert result.build_command is not None, "采纳了却没交构建命令，L2 仍会是广度档"
    script = _replay_script(ctx)
    assert result.build_command == str(script)
    assert script.is_file() and script.stat().st_mode & 0o111, "脚本要能直接执行"
    body, runs = _replay_body(ctx)
    assert len(runs) == 1, "每条命令一行 run"

    assert str(repo_root / "src" / "session.cpp") in body, "源文件没落进被分析的那棵树"
    assert rel not in body, "影子树的相对路径还在，CodeQL 会给它记绝对路径"
    assert "prebuilts" not in runs[0], "记录里的交叉编译器还在参数里"
    assert "ccache" not in runs[0], "启动器没摘掉"
    assert runs[0].startswith("run clang++ "), "驱动要换成宿主的裸名字"
    assert f"cd {cwd} || exit 1" in body, "重放要回到原目录（相对 -I 靠它解析）"
    assert f"mkdir -p {cwd / 'obj'}" in body, "没给 -o 的目录补出来"
    assert "-fsyntax-only" not in body, "试编用的开关漏进真实重放了"
    assert result.flags == [
        "compdb=imported",
        "compdb_commit=HEAD",
        "compdb_provenance=unverified",
        "build_command=replay",
        # 试编的战果也进报告：这个仓只给了 1 条命令，就是 1/1。
        "replay_probe=1/1",
    ]


def test_replay_adopts_when_any_of_the_first_commands_compiles(
    ctx, repo_root, tmp_path
) -> None:
    """★ 第一条编不过、第三条能过 —— 仍然采纳，而**三条都得留在脚本里**。

    交付 compdb 的第一条未必代表这个仓（实测 ``resourceschedule_background_task_mgr``
    的第一条是个单元测试 TU、``third_party_musl`` 的第一条编的是一份生成出来的 C
    文件）。只试第一条，就是拿一条命令的运气给整仓定罪：2026-10-12 拿 27 个仓过
    一遍精度档，10 个被判"这条路不成立"的仓里有 5 个另有能编过的
    （``communication_wifi`` 是前 8 条里过 7 条）。

    另一半同样要守住：试编过的那几条**不能**因为"已经消费掉了"就从脚本里消失 ——
    那会安静地少编几个 TU，而 CodeQL 少一整片调用图时退出码仍然是 0。
    """
    rels = ["src/session.cpp", "src/extra.cpp", "src/third.cpp"]
    for rel in rels[1:]:
        (repo_root / rel).write_text("int x;\n", encoding="utf-8")
    mirrored = [_shadow_tree(repo_root, tmp_path, rel)[1] for rel in rels]
    cwd = tmp_path / "delivery" / "out" / "ohos-sdk"
    cwd.mkdir(parents=True)
    _write_delivery(
        ctx,
        "communication_dsoftbus",
        [
            _delivery_compdb(
                cwd, rel, f"clang++ -c {rel} -o obj/{Path(rel).stem}.o"
            )
            for rel in mirrored
        ],
    )

    attempts: list[tuple[str, ...]] = []

    def on_run(argv):
        if argv[1:] == ("-print-resource-dir",):
            return None
        attempts.append(tuple(argv))
        # 源文件在参数中段（试编的尾巴上还挂着 ``-fsyntax-only``），
        # 所以按名字扫整条 argv，不按位置取。
        if any(a.endswith(("session.cpp", "extra.cpp")) for a in argv):
            return CommandResult(
                argv=tuple(argv),
                returncode=1,
                stderr="fatal error: 'session.h' file not found\n1 error generated.\n",
            )
        return None

    result = build_precision(
        ctx,
        "communication_dsoftbus",
        "HEAD",
        "ohos-sdk",
        runner=FakeRunner(present={"clang++"}, on_run=on_run),
    )

    assert result.build_command is not None, "第三条能编过就不该给整仓判死刑"
    assert "replay_probe=1/3" in result.flags, "试编的战果要进报告，覆盖率不能不说"
    _body, runs = _replay_body(ctx)
    assert len(runs) == 3, "试编过的命令被消费掉就少编几个 TU，而且不报错"
    assert len(attempts) == 3, "每条只试一轮：认不认开关是驱动级的，不必各试各的"
    replayed = [d for d in ctx.degradations.items if d.fallback == "compdb_replayed"]
    assert "前 3 条里试编过 1 条" in replayed[0].error, (
        "只写一句'重放可用'会把'8 条里过 1 条'与'8 条全过'的库说成同一个东西"
    )


def test_replay_drops_the_flags_the_host_compiler_rejects(ctx, repo_root, tmp_path) -> None:
    """★ 构建机那一代的实验开关宿主编译器不认识 —— 试编摘掉它。

    不摘的话**每一条**命令都失败，而失败的表现是"这个仓没有跨过程数据流"，
    与"这个仓干净"分不开。摘掉的开关要进降级记录：它意味着这次的编译参数
    与交付的那一份不再逐位一致。
    """
    bad = "-enable-trivial-auto-var-init-zero-knowing-it-will-be-removed-from-clang"
    shadow, rel = _shadow_tree(repo_root, tmp_path, "src/session.cpp")
    cwd = shadow / "out" / "ohos-sdk"
    cwd.mkdir(parents=True)
    _write_delivery(
        ctx,
        "communication_dsoftbus",
        [_delivery_compdb(cwd, rel, f"clang++ {bad} -Wall -Werror -c {rel}")],
    )

    attempts: list[tuple[str, ...]] = []

    def on_run(argv):
        if argv[1:] == ("-print-resource-dir",):
            # 问驱动自己的 resource dir，不是一次试编：它由 ``adaptations_for``
            # 起一次，与"这条命令认不认这些开关"无关，别混进试编轮次。
            return None
        attempts.append(tuple(argv))
        if bad in argv:
            return CommandResult(
                argv=tuple(argv),
                returncode=1,
                stderr=f"clang: error: unknown argument: '{bad}'",
            )
        return None

    result = build_precision(
        ctx,
        "communication_dsoftbus",
        "HEAD",
        "ohos-sdk",
        runner=FakeRunner(present={"clang++"}, on_run=on_run),
    )

    assert result.build_command is not None
    body, runs = _replay_body(ctx)
    assert len(runs) == 1
    assert bad not in runs[0], "宿主编译器不认的开关被原样重放了"
    assert len(attempts) == 2, "试编应当只重试一次（摘掉那一个开关后就成了）"
    replayed = [d for d in ctx.degradations.items if d.fallback == "compdb_replayed"]
    assert len(replayed) == 1
    assert bad in replayed[0].error, "丢掉的开关必须写进降级记录，报告要看得见"
    assert runs[0].endswith("-Wno-error"), "OHOS 的命令普遍带 -Werror，重放要补一个降级开关"


def test_replay_records_what_the_compiler_said_when_probing_fails(
    ctx, repo_root, tmp_path
) -> None:
    """★ 试编**摘完开关仍然不过**时，编译器那句话必须进降级记录。

    这是"这条路为什么不成立"的唯一证据。只写"试编失败"的记录等于没写：
    2026-10-12 拿 27 个仓过一遍精度档，27 条记录长得一模一样，读的人分不清是
    缺依赖、开关不认、还是路径不可达 —— 得另写脚本手工复现才知道是 vmhgfs 的
    ``File name too long``。

    两处细节各有理由：

      · 要留的是**最后一轮**的话。第一轮挡路的通常就是 ``unknown argument:``，
        而那正是本函数处理掉的那一类；留着它会把读的人引向"换个开关就行了"，
        而真正挡路的是别的东西。
      · clang 的最后一行是 ``1 error generated.``，不含信息却总压在最后；
        带回去的是它上面那句 ``fatal error:``。
    """
    bad = "-enable-trivial-auto-var-init-zero-knowing-it-will-be-removed-from-clang"
    fatal = (
        "cannot open file '../../base/customization/config_policy/interfaces/"
        "inner_api/include/__stdarg___gnuc_va_list.h': File name too long"
    )
    shadow, rel = _shadow_tree(repo_root, tmp_path, "src/session.cpp")
    cwd = shadow / "out" / "ohos-sdk"
    cwd.mkdir(parents=True)
    _write_delivery(
        ctx,
        "communication_dsoftbus",
        [_delivery_compdb(cwd, rel, f"clang++ {bad} -c {rel}")],
    )

    attempts: list[tuple[str, ...]] = []

    def on_run(argv):
        if argv[1:] == ("-print-resource-dir",):
            # 同上：问 resource dir 的那一次不是试编。
            return None
        attempts.append(tuple(argv))
        if bad in argv:
            # 交付的命令带 -fcolor-diagnostics，clang 的报错里嵌着 ANSI 转义。
            return CommandResult(
                argv=tuple(argv),
                returncode=1,
                stderr=(
                    "clang: \x1b[0;1;31merror: \x1b[0m\x1b[1munknown argument: "
                    f"'{bad}'\x1b[0m"
                ),
            )
        return CommandResult(
            argv=tuple(argv),
            returncode=1,
            stderr=(
                "In file included from stdio.h:269:\n"
                "\x1b[1mstdarg.h:51:10: \x1b[0m\x1b[0;1;31mfatal error: \x1b[0m"
                f"\x1b[1m{fatal}\x1b[0m\n"
                "1 error generated.\n"
            ),
        )

    result = build_precision(
        ctx,
        "communication_dsoftbus",
        "HEAD",
        "ohos-sdk",
        runner=FakeRunner(present={"clang++"}, on_run=on_run),
    )

    assert result.build_command is None, "试编不过就不该交出构建命令"
    assert len(attempts) == 2, "应当先摘掉那个不认的开关，再试一次才放弃"
    failed = [d for d in ctx.degradations.items if d.fallback == "compdb_replay_failed"]
    assert len(failed) == 1, "重放没生成出来，必须出声"
    error = failed[0].error
    assert "File name too long" in error, "编译器那句决定性的诊断必须进记录"
    assert "unknown argument" not in error, (
        "留的应当是摘完开关之后仍然挡路的那一句，不是已经处理掉的那一类"
    )
    assert "1 error generated" not in error, "统计行不含信息，不该占掉记录的位置"
    assert "\x1b" not in error, "ANSI 转义要剥掉：这条记录是给人读的"


def test_replay_tells_the_host_compiler_where_its_resource_dir_is(
    ctx, repo_root, tmp_path
) -> None:
    """★ 记录的命令带 ``-no-canonical-prefixes``，宿主驱动在软链路径下算错自己的家。

    实测根因（2026-10-12）：``/usr/bin/clang++`` 是软链，而
    ``-no-canonical-prefixes`` 让驱动拒绝解析自己那条路径，于是 resource dir 被
    算成 ``/usr/bin/../lib/clang/21`` = ``/usr/lib/clang/21`` —— 那个目录只有
    ``include``/``lib`` 两个软链，**没有 ``share/``**。命令里的 ``-fsanitize=cfi``
    要 ``<resource-dir>/share/cfi_ignorelist.txt``，于是每条 C++ 命令都死在
    ``missing sanitizer ignorelist`` 上，而那是 28 份交付 compdb 里 22 份的病因。

    驱动**不带那个开关时**自报的目录要显式写回参数里，并且进报告：它意味着
    重放参数与交付那一份不逐位一致。
    """
    shadow, rel = _shadow_tree(repo_root, tmp_path, "src/session.cpp")
    cwd = shadow / "out" / "ohos-sdk"
    cwd.mkdir(parents=True)
    _write_delivery(
        ctx,
        "communication_dsoftbus",
        [
            _delivery_compdb(
                cwd,
                rel,
                f"clang++ -no-canonical-prefixes -fsanitize=cfi -c {rel}",
            )
        ],
    )
    real = tmp_path / "llvm-21" / "lib" / "clang" / "21"
    real.mkdir(parents=True)

    def on_run(argv):
        if argv[1:] == ("-print-resource-dir",):
            return CommandResult(
                argv=tuple(argv), returncode=0, stdout=f"{real}\n"
            )
        return None

    result = build_precision(
        ctx,
        "communication_dsoftbus",
        "HEAD",
        "ohos-sdk",
        runner=FakeRunner(present={"clang++"}, on_run=on_run),
    )

    assert result.build_command is not None
    _body, runs = _replay_body(ctx)
    assert f"-resource-dir={real}" in runs[0], "驱动自报的家要写回参数里"
    assert "replay_adapted=resource-dir" in result.flags, (
        "补上的开关必须能被报告看见：它与交付那份参数不逐位一致"
    )
    replayed = [d for d in ctx.degradations.items if d.fallback == "compdb_replayed"]
    assert "resource-dir" in replayed[0].error


def test_replay_borrows_the_libcxx_next_to_the_recorded_compiler(
    ctx, repo_root, tmp_path
) -> None:
    """★ 宿主 clang 在 ``-target arm-linux-ohos`` 下没有 C++ 标准库可找。

    实测：``fatal error: 'string' file not found`` —— 交付里那些 C++ 仓全部
    卡在这里。交付自带的 libc++ 就在**记录里那个编译器旁边**
    （``<llvm>/include/libcxx-ohos/include/c++/v1``），补一条 ``-isystem``
    指过去，用的还是交付自带的头。

    两处边界一起守着：

      · 只能指 ``libcxx-ohos`` 那一份 —— ``include/c++/v1`` 缺
        ``__config_site``，实测报 ``'__config_site' file not found``；
      · 记录里**自己选了标准库**的命令不补，否则是两个标准库打架。
    """
    shadow, rel = _shadow_tree(repo_root, tmp_path, "src/session.cpp")
    other = repo_root / "src" / "other.cpp"
    other.write_text("#include <string>\n", encoding="utf-8")
    other_rel = f"../../{repo_root.name}/src/other.cpp"
    (shadow / repo_root.name / "src").joinpath("other.cpp").write_text(
        other.read_text(encoding="utf-8"), encoding="utf-8"
    )
    cwd = shadow / "out" / "ohos-sdk"
    cwd.mkdir(parents=True)
    recorded = "../../prebuilts/clang/ohos/linux-x86_64/llvm/bin/clang++"
    _write_delivery(
        ctx,
        "communication_dsoftbus",
        [
            _delivery_compdb(cwd, rel, f"{recorded} -target=arm-linux-ohos -c {rel}"),
            _delivery_compdb(
                cwd,
                other_rel,
                f"{recorded} -target=arm-linux-ohos -stdlib=libstdc++ -c {other_rel}",
            ),
        ],
    )
    stdlib = (
        shadow
        / "prebuilts/clang/ohos/linux-x86_64/llvm/include/libcxx-ohos/include/c++/v1"
    )
    stdlib.mkdir(parents=True)
    (stdlib / "string").write_text("// 只有这一份带 __config_site\n", encoding="utf-8")

    result = build_precision(
        ctx,
        "communication_dsoftbus",
        "HEAD",
        "ohos-sdk",
        runner=FakeRunner(present={"clang++"}),
    )

    assert result.build_command is not None
    _body, runs = _replay_body(ctx)
    assert len(runs) == 2
    assert f"-isystem {stdlib}" in runs[0], "C++ 命令要拿到交付自带的那份 libc++"
    assert "libcxx-ohos" in runs[0], "不能拿 include/c++/v1 那一份顶替"
    assert "-isystem" not in runs[1], "记录里自己选了标准库的命令不补"
    assert "replay_adapted=ohos-libcxx" in result.flags


def test_probe_strips_the_dependency_file_switches_too(ctx, repo_root, tmp_path) -> None:
    """★ 摘 ``-o`` 而留着 ``-MMD -MF``，等于只摘了一半。

    交付的命令几乎条条带 ``-MMD -MF obj/…/x.o.d``。那个目录是构建系统建的，
    影子树上没有；试编留着它就会去写 ``.d``，报
    ``error opening 'obj/…/x.o.d': No such file or directory`` —— 与"这个 TU
    编不过"**同形**。实测 2026-10-12：28 份交付 compdb 里先跑的四个仓全部
    因此误判成"重放这条路不成立"，与 :func:`output_dirs` 记的是同一类坑。

    两个方向都要守：试编**不许**写产物（所以参数里不能有它们），而真实重放
    **必须**留着（那是在编真东西，``.d`` 是产物的一部分）。
    """
    shadow, rel = _shadow_tree(repo_root, tmp_path, "src/session.cpp")
    cwd = shadow / "out" / "ohos-sdk"
    cwd.mkdir(parents=True)
    _write_delivery(
        ctx,
        "communication_dsoftbus",
        [
            _delivery_compdb(
                cwd,
                rel,
                f"clang++ -MMD -MP -MF dep/session.o.d -c {rel} -o obj/session.o",
            )
        ],
    )

    def on_run(argv):
        if argv[1:] == ("-print-resource-dir",):
            return None
        # 假的平台行为：只要参数里还有依赖文件开关，驱动就去写 .d，而那个
        # 目录不在 —— 报出的那句话与"源码编不过"一模一样。
        if any(
            arg in ("-MD", "-MMD", "-MP", "-MG", "-MF", "-MJ")
            or arg.startswith(("-MF", "-MJ"))
            for arg in argv
        ):
            return CommandResult(
                argv=tuple(argv),
                returncode=1,
                stderr=(
                    "error: error opening 'dep/session.o.d': "
                    "No such file or directory"
                ),
            )
        return None

    runner = FakeRunner(present={"clang++"}, on_run=on_run)
    result = build_precision(
        ctx, "communication_dsoftbus", "HEAD", "ohos-sdk", runner=runner
    )

    assert result.build_command is not None, (
        "试编把「该不该写 .d」当成了「这个 TU 编不过」，于是整条重放路被误判"
    )
    probes = [call for call in runner.calls if call[0] == "clang++"]
    assert probes, "试编根本没跑"
    assert not any("-MMD" in call or "-MF" in call for call in probes), (
        "试编的参数里还有会写文件的开关"
    )

    body, runs = _replay_body(ctx)
    assert len(runs) == 1
    assert "-MMD" in runs[0] and "-MF" in runs[0], (
        "真实重放要照原样写 .d，别把试编的摘除渗进来"
    )
    assert f"mkdir -p {cwd / 'obj'}" in body, "-o 的目录没补"
    assert f"mkdir -p {cwd / 'dep'}" in body, (
        "-MF 的目录与 -o 不同时要各建各的，不能只建一个"
    )


def test_probe_strips_dependency_switches_written_without_a_space() -> None:
    """连写形态（``-MFdep/x.o.d``）一样要摘、一样要建目录。

    单独测是因为这一支靠 ``startswith`` 认，写错一个字符就退化成"留着它"，
    而退化的表现是上面那条用例里那种**同形**的失败，不会自己出声。

    连写形态本身有歧义（``-MJ…`` 的值就从第 4 个字符起），所以这里用不带
    歧义的路径名，测的是"认不认这一支"，不是"猜得准不准"。
    """
    assert output_dirs(
        ("clang++", "-MFdep/x.o.d", "-o", "obj/x.o", "-MJout/x.json", "-c", "x.c"),
        "/w",
    ) == ("/w/dep", "/w/obj", "/w/out")
    assert probe_argv(("clang++", "-MFdep/x.o.d", "-MMD", "-c", "x.c"), ()) == [
        "clang++",
        "x.c",
        "-Wno-error",
        "-fsyntax-only",
    ]


def test_replay_is_skipped_when_the_host_has_no_compiler(ctx, repo_root, tmp_path) -> None:
    """★ 造不出构建命令时**照旧**返回 None，并留下原因。

    交一条跑不动的 ``build_command`` 比不交更坏：CodeQL 会建出一个空库，
    而空库与"这个仓真干净"在产物上一模一样。
    """
    shadow, rel = _shadow_tree(repo_root, tmp_path, "src/session.cpp")
    cwd = shadow / "out" / "ohos-sdk"
    cwd.mkdir(parents=True)
    _write_delivery(
        ctx, "communication_dsoftbus", [_delivery_compdb(cwd, rel, f"clang++ -c {rel}")]
    )

    runner = FakeRunner(present=set())  # 这台机器上一个编译器都没有
    result = build_precision(
        ctx, "communication_dsoftbus", "HEAD", "ohos-sdk", runner=runner
    )

    assert result.status == "ok", "采纳本身仍然成立（L4 还要用那份编译参数）"
    assert result.build_command is None
    assert result.flags == [
        "compdb=imported",
        "compdb_commit=HEAD",
        "compdb_provenance=unverified",
    ]
    unavailable = [
        d for d in ctx.degradations.items if d.fallback == "compdb_replay_unavailable"
    ]
    assert len(unavailable) == 1, "重放没生成出来，必须出声"
    assert runner.calls == [], "没有编译器就不该去跑任何命令"


def test_replay_keeps_the_recorded_path_when_the_checkout_has_no_such_file(
    ctx, repo_root, tmp_path
) -> None:
    """★ 检出里没有这个源文件（生成出来的、或树不一样）—— 原样留着，不丢。

    丢掉这个 TU 会让 CodeQL 少一整片调用图，而少掉的那一片**不报错**。
    原样留着至少还能编（那份文件在影子树里确实存在）。
    """
    shadow, rel = _shadow_tree(repo_root, tmp_path, "src/session.cpp")
    cwd = shadow / "out" / "ohos-sdk"
    cwd.mkdir(parents=True)
    generated = "../../communication_dsoftbus/gen/version.c"
    made = shadow / "communication_dsoftbus" / "gen" / "version.c"
    made.parent.mkdir(parents=True)
    made.write_text("int build_id(void) { return 1; }\n", encoding="utf-8")
    _write_delivery(
        ctx,
        "communication_dsoftbus",
        [
            _delivery_compdb(cwd, rel, f"clang++ -c {rel}"),
            _delivery_compdb(cwd, generated, f"clang++ -c {generated}"),
        ],
    )

    result = build_precision(
        ctx,
        "communication_dsoftbus",
        "HEAD",
        "ohos-sdk",
        runner=FakeRunner(present={"clang++"}),
    )

    assert result.build_command is not None
    _, runs = _replay_body(ctx)
    # 检出里有的那份换成绝对路径（CodeQL 才会记相对路径），
    # 检出里没有的那份**原样留着**——丢掉它会让调用图少一片，且不报错。
    assert str(repo_root / "src" / "session.cpp") in runs[0]
    assert generated in runs[1], "检出里没有的那一份应当原样留着，而不是被丢掉"
    assert len(runs) == 2, "两个 TU 都要重放"


def test_mirror_source_rules(tmp_path) -> None:
    """``_mirror_source`` 的四条判据各来一发（精度从高到低）。

    它守的是"重放的源文件与被分析的那棵树是同一棵"——判据写错的后果不是报错，
    而是 CodeQL 把文件记成另一棵树里的绝对路径，L2 安静地少几条命中。
    """
    tree = tmp_path / "checkout" / "third_party_mksh"
    (tree / "src").mkdir(parents=True)
    (tree / "edit.c").write_text("int main(void){return 0;}\n", encoding="utf-8")
    (tree / "src" / "gen.c").write_text("int g;\n", encoding="utf-8")

    shadow = tmp_path / "shadow" / "third_party" / "mksh"
    (shadow / "src").mkdir(parents=True)
    (shadow / "edit.c").write_text("int main(void){return 0;}\n", encoding="utf-8")
    (shadow / "src" / "gen.c").write_text("int g;\n", encoding="utf-8")

    # ① 已经在检出下：原样返回。
    already = str(tree / "edit.c")
    assert _mirror_source(already, tree=tree, repo_path=None, repo="third_party_mksh") == already

    # ② manifest / l1.repo_paths 给了树路径：按它取右边那一段。
    assert (
        _mirror_source(
            str(shadow / "edit.c"),
            tree=tree,
            repo_path="third_party/mksh",
            repo="third_party_mksh",
        )
        == str(tree / "edit.c")
    )

    # ③ 树路径不在配置里：按仓名锚一下（真机交付的常态）。
    assert (
        _mirror_source(
            str(shadow / "src" / "gen.c"),
            tree=tree,
            repo_path=None,
            repo="third_party_mksh",
        )
        == str(tree / "src" / "gen.c")
    )

    # ④ 两边都对不上锚：从最深往浅试后缀，取第一个真实存在的。
    elsewhere = tmp_path / "unrelated" / "deep" / "edit.c"
    elsewhere.parent.mkdir(parents=True)
    elsewhere.write_text("int main(void){return 0;}\n", encoding="utf-8")
    assert (
        _mirror_source(str(elsewhere), tree=tree, repo_path=None, repo="whatever")
        == str(tree / "edit.c")
    )

    # 找不到：给 None，调用方原样留着（丢掉这个 TU 会让调用图少一片，且不报错）。
    missing = tmp_path / "unrelated" / "nope.c"
    missing.write_text("int x;\n", encoding="utf-8")
    assert _mirror_source(str(missing), tree=tree, repo_path=None, repo="whatever") is None
    assert _mirror_source("src/gen.c", tree=tree, repo_path=None, repo="x") is None


def test_tier_note_separates_replayed_from_untouched_imports() -> None:
    """报告那句话要分开说：重放过的**真编过**，没重放的一行都没编。

    合成一句必然在其中一种情况下说假话，而"这次到底编没编"正是读者据以
    判断结论有多少本地证据的那句话。
    """
    replayed = BuildResult(
        status="ok",
        poc_capable=True,
        flags=[
            "compdb=imported",
            "compdb_commit=HEAD",
            "compdb_provenance=unverified",
            "build_command=replay",
        ],
    )
    untouched = BuildResult(
        status="ok",
        poc_capable=True,
        flags=["compdb=imported", "compdb_commit=HEAD", "compdb_provenance=unverified"],
    )
    built = BuildResult(status="ok", poc_capable=True, flags=["--ccache"])
    results = {"a_replayed": replayed, "b_untouched": untouched, "c_built": built}
    compdbs = {name: f"/c/{name}.json" for name in results}

    note = _tier_note("precision", list(results), compdbs, results)

    assert "1 个的编译数据库来自交付导入，本机未重新构建，其提交标签" in note
    assert "1 个的编译数据库来自交付导入、并由本机按它重放了一遍构建" in note
    assert "3 个仓库具备产出 PoC 的条件" in note

    # 只有重放过的那一种时，不能说"本机未重新构建"。
    only = _tier_note("precision", ["a_replayed"], compdbs, {"a_replayed": replayed})
    assert "本机未重新构建" not in only
    assert "重放了一遍构建" in only


# ================================== 采纳之后 ③：这批编译参数出自哪一棵树
#
# 第一性：交付件的目录标签是**导入时人手写的一个词**（intake 默认 HEAD），
# 而本次校验的检出是个具体 sha。拿这两个字符串比，结论恒为"对不上"——
# 于是"对不上"这条降级天天为真、谁也不再读它。真正有答案的问题是
# **是不是同一棵树**，而答案在磁盘上：交付的那棵树自己知道自己停在哪。
#
# 这一节守三件事：**对得上就说对得上**（不能把好消息也说成"未经证明"）、
# **确实不是一棵树时要更响**（那是查明了的坏消息，不是"证明不了"）、
# 以及**查不了时不假装查过**。


def _git_backed(trees: dict[str, tuple[str, bool]]):  # noqa: ANN202
    """一个装了 git 的假环境，按目录回答"停在哪、干不干净"。"""
    return FakeRunner(present={"git"}, on_run=FakeGit(trees))


def test_precision_records_that_the_imported_compdb_is_the_same_tree(
    ctx, repo_root, tmp_path
) -> None:
    """★ 交付的 compdb 指着检出本身、且两边停在同一个提交 —— 那就是对上了。

    这是交付场景里最好的情况（影子树就是检出的拷贝），而它此前与"完全没法
    核对"共用一句话："其提交标签与本次检出的对应关系未经证明"。报告读到
    那句，只能给出最保守的结论——**把已经核对过的东西说成没核对**，
    与把没核对的说成核对过，是同一种失职的另一半。
    """
    shadow, rel = _shadow_tree(repo_root, tmp_path, "src/session.cpp")
    (shadow / ".git").mkdir()  # 交付那棵树的仓库标记
    cwd = shadow / "out" / "ohos-sdk"
    cwd.mkdir(parents=True)
    _write_delivery(
        ctx, "communication_dsoftbus", [_delivery_compdb(cwd, rel, f"clang++ -c {rel}")]
    )

    runner = _git_backed(
        {str(shadow): (_SHA_VULN, False), str(repo_root): (_SHA_VULN, False)}
    )
    result = build_precision(
        ctx, "communication_dsoftbus", _SHA_VULN, "ohos-sdk", runner=runner
    )

    assert result.status == "ok"
    assert "compdb_provenance=verified" in result.flags
    assert not [
        d
        for d in ctx.degradations.items
        if d.fallback in {"compdb_provenance_unverified", "compdb_provenance_mismatch"}
    ], "对上了就不该再报溯源缺口"


def test_precision_reports_a_mismatch_when_the_delivery_is_another_tree(
    ctx, repo_root, tmp_path
) -> None:
    """★ 交付件出自另一棵停在其他提交上的树 —— 这比"证明不了"严重。

    两棵树都能编出东西、都不报错，而建出来的库描述的是**另一个版本**的
    调用图。合成一句"未经证明"会让读者以为只是本地缺证据、补一份 git 历史
    就好，而真正该做的是回交付侧按 compdb 对应的提交重新拆包。
    """
    shadow, rel = _shadow_tree(repo_root, tmp_path, "src/session.cpp")
    (shadow / ".git").mkdir()
    cwd = shadow / "out" / "ohos-sdk"
    cwd.mkdir(parents=True)
    _write_delivery(
        ctx, "communication_dsoftbus", [_delivery_compdb(cwd, rel, f"clang++ -c {rel}")]
    )

    runner = _git_backed(
        {str(shadow): (_SHA_FIX, False), str(repo_root): (_SHA_VULN, False)}
    )
    result = build_precision(
        ctx, "communication_dsoftbus", _SHA_VULN, "ohos-sdk", runner=runner
    )

    assert result.status == "ok", "采纳本身不拒绝：拒绝除不掉这份坏输入"
    assert "compdb_provenance=mismatch" in result.flags
    loud = [d for d in ctx.degradations.items if d.fallback == "compdb_provenance_mismatch"]
    assert len(loud) == 1, "查明了的坏消息必须比'证明不了'更响"
    assert _SHA_FIX in loud[0].error and _SHA_VULN in loud[0].error, (
        "两条 sha 都要在话里：读者才能自己复核是哪两棵树"
    )
    assert not [
        d for d in ctx.degradations.items if d.fallback == "compdb_provenance_unverified"
    ], "查明了对不上，就不能再说成'证明不了'"


def test_provenance_is_unverified_when_the_delivery_tree_is_gone(
    ctx, repo_root, tmp_path
) -> None:
    """★ 交付那棵树不在本机上（真机交付的常态）—— 查不了就说查不了。

    这是三态里唯一允许说"未经证明"的一种：**磁盘上根本没有那棵树**。
    与上一条的区别是"少一份证据"和"证据说它不对"，处置完全不同。
    """
    shadow, rel = _shadow_tree(repo_root, tmp_path, "src/session.cpp")
    cwd = shadow / "out" / "ohos-sdk"
    cwd.mkdir(parents=True)
    # 刻意不建 ``shadow/.git``：交付包里只有 compdb 与 manifest。
    _write_delivery(
        ctx, "communication_dsoftbus", [_delivery_compdb(cwd, rel, f"clang++ -c {rel}")]
    )

    runner = _git_backed({str(repo_root): (_SHA_VULN, False)})
    result = build_precision(
        ctx, "communication_dsoftbus", _SHA_VULN, "ohos-sdk", runner=runner
    )

    assert "compdb_provenance=unverified" in result.flags
    quiet = [d for d in ctx.degradations.items if d.fallback == "compdb_provenance_unverified"]
    assert len(quiet) == 1
    assert "不在本机上" in quiet[0].error, "说清是'没有那棵树'，而不是'对不上'"
    assert not [
        d for d in ctx.degradations.items if d.fallback == "compdb_provenance_mismatch"
    ]


def test_provenance_is_unverified_when_the_delivery_tree_is_the_checkout_itself(
    ctx, repo_root, tmp_path
) -> None:
    """★ 影子树里被测仓那一层是软链回检出本身 —— 自比自，不算证据。

    2026-10-12 在真实交付上就是这样的：导入时把记录里的 ``directory``
    重根到影子树，而影子树里 ``foundation/communication/ipc`` 那一层是条
    软链，指回 ``repos/communication_ipc``。``_delivery_tree`` 顺着软链一路
    找上去，找到的就是**本次检出自己**，于是"停在同一提交、工作树干净"——
    那是检出自己的属性，跟"这批编译参数是不是给这份代码的"没有关系。

    这个假证词之所以危险，是因为它与真凭据长得**一模一样**（都是
    ``verified``），只能靠"两个路径解析软链后是不是同一个目录"分辨。反证：
    同一批交付里 ``communication_ipc`` 判 verified，而它记录在案的源文件
    在检出里大面积不存在。

    所以这里给 ``unverified``（查不了 ≠ 对不上，更 ≠ 对上了），并且把两条
    路径都写进话里：读者一眼能看出"同一棵树"是重根造出来的。
    """
    (repo_root / ".git").mkdir()  # 检出自己就是一棵仓库
    shadow = tmp_path / "shadow"
    link = shadow / "foundation" / "communication" / "dsoftbus"
    link.parent.mkdir(parents=True)
    link.symlink_to(repo_root, target_is_directory=True)  # ★ 指回检出本身
    cwd = shadow / "out" / "ohos-sdk"
    cwd.mkdir(parents=True)
    rel = "../../foundation/communication/dsoftbus/src/session.cpp"
    _write_delivery(
        ctx, "communication_dsoftbus", [_delivery_compdb(cwd, rel, f"clang++ -c {rel}")]
    )

    runner = _git_backed({str(repo_root): (_SHA_VULN, False)})
    result = build_precision(
        ctx, "communication_dsoftbus", _SHA_VULN, "ohos-sdk", runner=runner
    )

    assert result.status == "ok", "采纳本身不拒绝：拒绝除不掉这份坏输入"
    assert "compdb_provenance=unverified" in result.flags
    quiet = [d for d in ctx.degradations.items if d.fallback == "compdb_provenance_unverified"]
    assert len(quiet) == 1
    assert str(link) in quiet[0].error and str(repo_root) in quiet[0].error, (
        "两条路径都要在话里：读者才能自己复核这是不是同一条软链"
    )
    assert "同一棵工作树" in quiet[0].error
    assert not [
        d for d in ctx.degradations.items if d.fallback == "compdb_provenance_mismatch"
    ], "自比自不是'对不上'，是'证明不了'"


def test_delivery_tree_walks_up_to_the_deepest_repo_marker(tmp_path) -> None:
    """``_delivery_tree`` 取**最深**的那个 ``.git``：组件仓自己才是那棵树。

    取最外层会拿到整棵源码树（OHOS 那种几十个仓的合并检出），而它的提交
    与被测仓的提交是两回事——那样比出来的结论全是噪声。同理，``.git`` 是
    文件的也算：worktree 与 submodule 里它就是文件。
    """
    outer = tmp_path / "ohos"
    (outer / ".git").mkdir(parents=True)
    component = outer / "third_party" / "mksh"
    component.mkdir(parents=True)
    (component / ".git").write_text("gitdir: /elsewhere\n", encoding="utf-8")
    source = component / "src" / "session.c"
    source.parent.mkdir(parents=True)

    assert _delivery_tree(str(source), str(component / "out")) == component
    # 组件仓没有标记时退回外层的合并检出——这也是一种诚实的答案：
    # 话里会带上这棵树的名字，读者认得出它不是被测仓。
    (component / ".git").unlink()
    assert _delivery_tree(str(source), None) == outer
    # 一路上一个标记都没有：给 None（"这条证据不在本机"），不是 Path(".")。
    assert _delivery_tree(str(tmp_path / "nope" / "x.c"), None) is None


@pytest.mark.parametrize("product", ["", "   "])
def test_component_build_without_product_uses_observed_compiles(
    ctx, repo_root, product
):
    from ohos_audit.l1_build.buildwrap import SHIM_LOG_DIRNAME

    write_compdb(repo_root / "out" / "unrelated" / COMPDB_NAME, entries=2)
    binary = repo_root / "component"
    binary.write_text("linked", encoding="utf-8")

    def observed(argv):
        if argv[0] == _observe(ctx):
            logs = wrapper_dir(ctx, "communication_dsoftbus", "HEAD") / SHIM_LOG_DIRNAME
            for i in range(2):
                _shim_log(
                    logs,
                    "cc",
                    "0",
                    "-c",
                    f"src/unit{i}.c",
                    "-o",
                    f"unit{i}.o",
                    slot=str(i),
                )
            _shim_log(
                logs, "cc", "0", "-o", str(binary), "unit0.o", "unit1.o", slot="link"
            )

    runner = FakeRunner(present={_observe(ctx)}, on_run=observed)
    result = build_precision(
        ctx,
        "communication_dsoftbus",
        "HEAD",
        product,
        runner=runner,
        build_script="make -B",
    )
    assert result.status == "ok"
    assert result.poc_capable
    assert result.binary == str(binary)
    entries = json.loads(Path(result.compdb).read_text())
    assert {Path(e["file"]).name for e in entries} == {"unit0.c", "unit1.c"}
    assert not any(d.fallback == "product_name_missing" for d in ctx.degradations.items)


def test_component_without_compile_evidence_cannot_borrow_another_product(
    ctx, repo_root
):
    write_compdb(repo_root / "out" / "unrelated" / COMPDB_NAME, entries=2)
    runner = FakeRunner(present={_observe(ctx)})
    result = build_precision(
        ctx,
        "communication_dsoftbus",
        "HEAD",
        "",
        runner=runner,
        build_script="echo done",
    )
    assert result.status == "failed"
    assert not result.poc_capable
    assert any(d.fallback == "compdb_empty" for d in ctx.degradations.items)


def test_new_import_invalidates_a_cached_breadth_fallback(ctx, repo_root):
    ctx.cfg.l1.product_name = ""
    service = build_service(ctx, runner=FakeRunner(present={"codeql"}))
    req = BuildRequest(repo="communication_dsoftbus", commit="HEAD", tier="precision")
    before = service.build(req)
    assert before.status == "ok" and not before.poc_capable
    attempts = len(service.attempts)
    service.build(req)
    assert len(service.attempts) == attempts

    imported = _imported_compdb(ctx, req.repo, req.commit, "src/session.cpp")
    after = service.build(req)
    assert after.status == "ok" and after.poc_capable
    assert after.compdb == str(imported)
    assert len(service.attempts) > attempts


def test_replacing_an_import_changes_the_precision_cache_key(ctx, repo_root):
    ctx.cfg.l1.product_name = ""
    imported = _imported_compdb(
        ctx, "communication_dsoftbus", "HEAD", "src/session.cpp"
    )
    service = build_service(ctx, runner=FakeRunner(present=set()))
    req = BuildRequest(repo="communication_dsoftbus", commit="HEAD", tier="precision")
    key = service._cache_key(req)
    entries = json.loads(imported.read_text())
    entries[0]["command"] += " -DCHANGED=1"
    imported.write_text(json.dumps(entries), encoding="utf-8")
    assert service._cache_key(req) != key


def test_breadth_reuses_only_finalized_db_for_same_source(ctx, repo_root) -> None:
    import yaml

    db = db_path(ctx, "communication_dsoftbus", "HEAD")
    db.mkdir(parents=True)
    (db / "codeql-database.yml").write_text(
        yaml.safe_dump({"finalised": True, "sourceLocationPrefix": str(repo_root)}),
        encoding="utf-8",
    )
    runner = FakeRunner(present={"codeql"})
    result = build_breadth(ctx, "communication_dsoftbus", "HEAD", runner=runner)
    assert result.status == "ok" and result.degraded_to == "build_mode_none"
    assert runner.calls == []


@pytest.mark.parametrize("finalised,same_source", [(False, True), (True, False)])
def test_breadth_rebuilds_partial_or_wrong_source_db(
    ctx, repo_root, finalised, same_source
) -> None:
    import yaml

    db = db_path(ctx, "communication_dsoftbus", "HEAD")
    db.mkdir(parents=True)
    source = repo_root if same_source else repo_root.parent / "other"
    (db / "codeql-database.yml").write_text(
        yaml.safe_dump({"finalised": finalised, "sourceLocationPrefix": str(source)}),
        encoding="utf-8",
    )
    runner = FakeRunner(present={"codeql"})
    build_breadth(ctx, "communication_dsoftbus", "HEAD", runner=runner)
    assert runner.calls and runner.calls[0][:3] == ("codeql", "database", "create")


def test_context_resolves_header_declaration_to_same_stem_source(tmp_path) -> None:
    from ohos_audit.l1_build.context import resolve_function_body

    header = tmp_path / "include" / "service_stub.h"
    source = tmp_path / "src" / "service_stub.cpp"
    header.parent.mkdir()
    source.parent.mkdir()
    header.write_text("class ServiceStub { void Handle(); };\n", encoding="utf-8")
    source.write_text(
        "void ServiceStub::Handle() {\n  CheckPermission();\n}\n",
        encoding="utf-8",
    )
    body, actual = resolve_function_body(
        str(tmp_path), Loc(file="include/service_stub.h", line=1,
                           func="ServiceStub::Handle")
    )
    assert "CheckPermission" in body
    assert actual == "src/service_stub.cpp"


def test_source_only_context_includes_real_caller_body(tmp_path) -> None:
    from ohos_audit.core import Finding, Loc
    from ohos_audit.l1_build.context import _caller_context
    (tmp_path / "target.c").write_text(
        "int target(const char *s) { return s[0]; }\n"
        "int entry(int flag) {\n"
        "  const char *value = flag ? 0 : \"ok\";\n"
        "  return target(value);\n"
        "}\n",
        encoding="utf-8",
    )
    finding = Finding(
        finding_id="f", repo="r", query_id="q", cwe="CWE-476",
        source=Loc(file="target.c", line=1, func="target"),
        sink=Loc(file="target.c", line=1, func="target"),
        path_complete=False,
    )
    callers = _caller_context(tmp_path, finding)
    assert len(callers) == 1
    assert "entry(int flag)" in callers[0]
    assert "target(value)" in callers[0]


def test_qualified_cpp_caller_search_ignores_unrelated_same_named_methods(tmp_path) -> None:
    from ohos_audit.l1_build.context import _caller_context
    (tmp_path / "service.cpp").write_text(
        "struct Service { void OnRemoteRequest(); };\n"
        "void Service::OnRemoteRequest() {}\n"
    )
    (tmp_path / "callback.cpp").write_text(
        "struct Callback { void OnRemoteRequest(); };\n"
        "void Callback::OnRemoteRequest() {}\n"
        "void call_callback(Callback &c) { c.OnRemoteRequest(); }\n"
    )
    finding = Finding(
        finding_id="service", repo="r", query_id="q", cwe="CWE-862",
        source=Loc(file="service.cpp", line=2, func="Service::OnRemoteRequest"),
        sink=Loc(file="service.cpp", line=2, func="Service::OnRemoteRequest"),
        path_complete=False,
    )
    assert _caller_context(tmp_path, finding, limit=2) == []


def test_context_uses_function_containing_sink_line(tmp_path) -> None:
    from ohos_audit.l1_build.context import resolve_function_body

    source = (
        "void caller(const char *cp) {\n"
        "  if ((ftp = findcom(cp, 1)) && ftp->type) { return; }\n"
        "}\n"
        "struct tbl *\n"
        "findcom(const char *name, int flags) {\n"
        "  uint32_t h = hash(name);\n"
        "  return lookup(h);\n"
        "}\n"
    )
    (tmp_path / "exec.c").write_text(source)
    body, actual_file = resolve_function_body(
        str(tmp_path), Loc(file="exec.c", line=6, func="findcom")
    )
    assert actual_file == "exec.c"
    assert body.startswith("struct tbl *\nfindcom(")
    assert "hash(name)" in body
    assert "ftp->type" not in body


def test_caller_context_skips_control_flow_and_includes_real_caller(tmp_path) -> None:
    from ohos_audit.l1_build.context import _caller_context

    (tmp_path / "exec.c").write_text(
        "void execute(const char *cp) {\n"
        "  if (findcom(cp)) { return; }\n"
        "}\n"
        "void comexec(const char **ap) {\n"
        "  ap += 1;\n"
        "  findcom(ap[0]);\n"
        "}\n"
        "int findcom(const char *name) { return hash(name); }\n"
    )
    finding = Finding(
        finding_id="findcom", repo="third_party_mksh", query_id="q",
        cwe="CWE-476", source=Loc(file="exec.c", line=8, func="findcom"),
        sink=Loc(file="exec.c", line=8, func="findcom"),
        path_complete=False,
    )
    callers = _caller_context(tmp_path, finding, limit=2)
    assert len(callers) == 2
    assert "execute" in callers[0]
    assert "comexec" in callers[1]
    assert "findcom(ap[0])" in callers[1]
