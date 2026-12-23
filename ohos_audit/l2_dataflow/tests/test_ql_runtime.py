"""六条 OHOS 查询的端到端回归测试。

这是"规则真的能用"的唯一证明：编译过不等于能检出。
用 `fixtures/` 下的 C++ 样例建一个真实 CodeQL 数据库，
跑一遍查询，断言**正样本全中、负样本零误报**。

没有 `codeql` 或 `g++` 时整组跳过。

    # 装 CodeQL CLI（约 400 MB）
    curl -L -o codeql.zip \\
      https://github.com/github/codeql-cli-binaries/releases/latest/download/codeql-linux64.zip
    unzip -q codeql.zip -d ~/.local/opt/
    export PATH=$HOME/.local/opt/codeql:$PATH

首次运行会建库并跑六条查询，约 1–2 分钟。
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from ohos_audit.l2_dataflow import querypack as qp

FIXTURES = Path(__file__).parent / "fixtures"
DB_NAME = "qlruntime-db"

pytestmark = [
    pytest.mark.slow,
    pytest.mark.skipif(
        shutil.which("codeql") is None, reason="未安装 CodeQL CLI（见模块文档）"
    ),
    pytest.mark.skipif(shutil.which("g++") is None, reason="未安装 g++"),
]


def _line_of(lines: list[str], needle: str, nth: int = 0) -> int:
    """按内容定位行号（1-based）。写死行号会让样例一改测试就假失败。"""
    hits = [i + 1 for i, t in enumerate(lines) if needle in t]
    assert len(hits) > nth, f"样例里找不到第 {nth} 处 {needle!r}"
    return hits[nth]


def _line_in(lines: list[str], marker: str, needle: str) -> int:
    """在 marker 所在行**之后**找第一条含 needle 的行号。

    样例里有多个 Stub 类，它们的 OnRemoteRequest 签名逐字相同，
    用出现次序定位会在样例增删类时静默指错对象（且失败信息看起来像规则坏了）。
    按所属类定位才稳定。
    """
    start = _line_of(lines, marker)
    for i in range(start, len(lines)):
        if needle in lines[i]:
            return i + 1
    raise AssertionError(f"{marker!r} 之后找不到 {needle!r}")


@pytest.fixture(scope="module")
def results(tmp_path_factory) -> dict[str, set[int]]:
    """建库 → 跑查询 → 返回 {ruleId: {行号}}。"""
    work = tmp_path_factory.mktemp("qlrun")
    for f in FIXTURES.iterdir():
        # 只收文件。``fixtures/`` 里若出现子目录，``shutil.copy`` 会抛
        # ``IsADirectoryError``，而这个 fixture 是 module 级的——报错会
        # 让整个 module 的用例全变 ERROR，且错因看不出来是"多了个目录"。
        if f.is_file():
            shutil.copy(f, work / f.name)

    # 查询本身需要一个 pack 才能解析 import cpp
    shutil.copy(qp.PACK_ROOT / "qlpack.yml", work / "qlpack.yml")

    db = work / DB_NAME

    # 双平台编译命令：只求编译不求链接产物。
    #   · Linux   : g++ 支持 -o /dev/null（丢弃目标文件）
    #   · Windows : MinGW g++ 没有 /dev/null 设备，-o 必须落到真实文件。
    # 用一个临时目录里的对象文件统一收两边 —— 这样一份命令两端都能跑，
    # 不用把测试按操作系统分叉。CodeQL 只关心编译是否成功，不读该文件。
    # 注意不加 -x cpp（MinGW 的 g++ 不认这个语言别名）：vulnerable.cpp 的
    # .cpp 后缀会让 g++ 与 CodeQL 都正确推断为 C++，两端一致。
    obj = work / "vulnerable.o"
    compile_cmd = "g++ -c vulnerable.cpp -o {}".format(
        "/dev/null" if os.path.altsep is None else obj
    )
    build = subprocess.run(
        ["codeql", "database", "create", str(db), "--language=cpp",
         f"--command={compile_cmd}",
         f"--source-root={work}", "--overwrite", "--ram=3072", "--threads=2"],
        capture_output=True, text=True, cwd=work, check=False,
    )
    assert build.returncode == 0, f"建库失败：{build.stderr[-1500:]}"

    sarif = work / "out.sarif"
    # 允许外部注入 CodeQL 查询包根：查询依赖 codeql/cpp-all，若它的安装目录不在
    # CodeQL 默认搜索路径（如本机装到 ~/.codeql/packages 之外，或 CI 用缓存目录），
    # 设 CODEQL_PACKAGES=<dir> 就会带上 --additional-packs。不设则不加 ——
    # 不写死任何机器路径，Linux 队友不设即行为不变。
    analyze_cmd = ["codeql", "database", "analyze", str(db),
                   *[str(p) for p in sorted(qp.PACK_ROOT.glob("*.ql"))],
                   "--format=sarif-latest", f"--output={sarif}", "--threads=2", "--ram=3072"]
    if os.environ.get("CODEQL_PACKAGES"):
        analyze_cmd.append(f"--additional-packs={os.environ['CODEQL_PACKAGES']}")
    analyze = subprocess.run(
        analyze_cmd,
        capture_output=True, text=True, cwd=work, check=False,
    )
    assert analyze.returncode == 0, f"分析失败：{analyze.stderr[-1500:]}"

    assert any(
        r.get("codeFlows")
        for run in json.loads(sarif.read_text(encoding="utf-8")).get("runs", [])
        for r in run.get("results", [])
        if r.get("ruleId") == "cpp/ohos/parcel-unchecked-length"
    ), "Parcel 长度查询必须导出真实 codeFlows"

    out: dict[str, set[int]] = {}
    # CodeQL 的 SARIF 恒为 UTF-8；Windows 下 read_text 默认按 GBK 解必然乱码，
    # 必须显式指定 —— 否则正样本行号对不上，测试看起来像"查询失效"。
    sarif_bytes = sarif.read_bytes()
    for run in json.loads(sarif_bytes.decode("utf-8")).get("runs", []):
        for res in run.get("results", []):
            loc = (res.get("locations") or [{}])[0].get("physicalLocation", {})
            line = (loc.get("region") or {}).get("startLine")
            out.setdefault(res.get("ruleId", ""), set()).add(line)
    return out


@pytest.fixture(scope="module")
def source_lines() -> list[str]:
    return (FIXTURES / "vulnerable.cpp").read_text(encoding="utf-8").splitlines()


# ============================================================ 正样本


def test_sa001_flags_stub_without_permission_check(results, source_lines) -> None:
    """★ Stub 类的入口函数所在类内没有任何调用方校验 → 要报。

    对应 CVE-2023-0035 / 0036 的缺陷模式。

    注意判据是<b>类级</b>的：真实的 OHOS Stub 通过查表分发到处理函数，
    校验通常写在处理函数里。只看入口函数会把"处理函数有校验"的情况全判成漏洞。
    """
    got = results.get("cpp/ohos/ipc-missing-permission-check", set())
    line = _line_in(source_lines, "class VulnStub", "int OnRemoteRequest(")
    assert line in got, "VulnStub::OnRemoteRequest 未被标记"


def test_sa001_does_not_flag_guarded_stub(results, source_lines) -> None:
    """阴性对照：处理函数里有权限校验的 Stub 不得被报。"""
    got = results.get("cpp/ohos/ipc-missing-permission-check", set())
    line = _line_in(source_lines, "class SafeStub", "int OnRemoteRequest(")
    assert line not in got, "SafeStub 被误报 —— 类内明明有 VerifyAccessToken"


def test_sa002_flags_stub_relay(results, source_lines) -> None:
    """★ 处理函数调用了**服务接口**上的特权操作，两级都没有调用方校验 → 要报。

    对应 CVE-2023-0035 的缺陷模式。SA-001 是类级判断，一个 Stub 类里只要
    任意一处有校验就整类放过；这条打的是"入口与该处理函数都不校验"。
    """
    got = results.get("cpp/ohos/sa-relay-without-caller-check", set())
    assert _line_of(source_lines, "RelayToOtherSa(data.ReadRemoteObject());") in got, (
        "VulnStub::OnRelayInner 未被标记"
    )
    assert _line_of(source_lines, 'WriteFile("/data/x"') in got, (
        "VulnStub::OnWriteInner 未被标记"
    )


def test_sa002_flags_registered_handler(results, source_lines) -> None:
    """★ 查表分发（`&Class::Method` 登记）的处理函数同样要报。

    真实 OHOS 走的就是这条路径，而且入口经成员指针调用处理函数 ——
    后者在 AST 里不是可解析的调用，只能靠取址表达式认出来。
    只在样例里放 if 链分发，就测不到这条路径。
    """
    got = results.get("cpp/ohos/sa-relay-without-caller-check", set())
    assert _line_of(source_lines, 'WriteFile("/data/z"') in got, (
        "RegisteredStub::OnWriteInner2 未被标记（取址登记路径失效）"
    )


def test_sa002_ignores_callback_handler(results, source_lines) -> None:
    """★ 阴性对照：回调型处理函数不得报。

    它的类里同样没有任何调用方校验，处理函数自己也不校验 —— 只按"两级都无校验"
    会把它误报。区别在于它只是把通知转给**本类**的监听器，
    没有调用服务接口上的特权操作。（真实对应 SoftBusClientStub 的 OnXxxInner 一族：
    不排除的话实测会在同一个文件上多报 33 条，而那个文件 SA-001 已经标记过。）
    """
    got = results.get("cpp/ohos/sa-relay-without-caller-check", set())
    assert _line_of(source_lines, "OnChannelOpened(data.ReadInt32());") not in got, (
        "CallbackStub 的回调处理函数被误报"
    )


def test_sa002_ignores_guarded_entry(results, source_lines) -> None:
    """★ 阴性对照：入口集中校验过、处理函数里不再重复校验的 Stub 不得报。

    这正是上游的修复形态 —— master 把逐个处理函数的校验改成了
    入口查 memberPermissionMap_。规则必须认得这种修法，
    否则修复后的代码仍会被报，召回验证就没有意义。
    """
    got = results.get("cpp/ohos/sa-relay-without-caller-check", set())
    assert _line_of(source_lines, 'WriteFile("/data/w"') not in got, (
        "GuardedEntryStub 被误报 —— 入口明明校验了调用方"
    )


def test_ipc001_flags_unchecked_parcel_deref(results, source_lines) -> None:
    line = _line_of(source_lines, "*(int *)obj->target")
    assert line in results.get("cpp/ohos/parcel-unchecked-dereference", set())


def test_ipc002_flags_unchecked_length(results, source_lines) -> None:
    got = results.get("cpp/ohos/parcel-unchecked-length", set())
    assert _line_of(source_lines, "memcpy(dst, data.ReadBuffer(), len);", 0) in got


def test_ipc002_flags_real_ohos_variant(results, source_lines) -> None:
    """★ 真实形态：OpenHarmony 用的是 `memcpy_s`，不是 `memcpy`。

    实测真实仓库里 memcpy_s 157 处、memcpy 1 处。sink 词表漏掉 memcpy_s 的话，
    这条规则在真实代码上**一条都匹配不到** —— 而且样例测试仍然全绿。
    """
    got = results.get("cpp/ohos/parcel-unchecked-length", set())
    assert _line_of(source_lines, "memcpy_s(dst, dstLen, data.ReadBuffer(), len);") in got, (
        "memcpy_s 未被认出 —— sink 词表又漏了 OHOS 的安全变体"
    )


def test_ipc003_flags_implicit_sptr(results, source_lines) -> None:
    """★ 模板实例化的类名是 `sptr<Widget>`，只写 `matches("sptr")` 会全漏。

    这条测试守的就是这个坑。
    """
    line = _line_of(source_lines, "return sptr<Widget>(raw)")
    assert line in results.get("cpp/ohos/implicit-sptr-construction", set())


def test_ipc004_flags_unchecked_cast(results, source_lines) -> None:
    line = _line_of(source_lines, "static_cast<Widget *>(p)")
    assert line in results.get("cpp/ohos/parcelable-type-confusion", set())


def test_ipc005_flags_unchecked_index(results, source_lines) -> None:
    """★ 对应 CVE-2023-43756 等越界读一族（CWE-125）——
    Parcel 读出的下标未经上界校验直接用于数组访问。
    unwind 补 CWE-125 空档的 IPC-005 正样本。"""
    got = results.get("cpp/ohos/parcel-unchecked-index", set())
    assert _line_of(source_lines, "return arr[idx]") in got, (
        "IndexIntoArray 未被标记 —— 越界读正样本漏报"
    )


def test_ipc006_flags_unchecked_arith(results, source_lines) -> None:
    """★ 对应 CVE-2024-21845 等整数溢出一族（CWE-190）——
    Parcel 读出的长度经乘法回绕后用于 malloc。
    unwind 补 CWE-190 空档的 IPC-006 正样本（补 IPC-002 的算术回绕留白）。"""
    got = results.get("cpp/ohos/parcel-unchecked-arithmetic", set())
    assert _line_of(source_lines, "return malloc(nbytes);") in got, (
        "AllocOverflow 未被标记 —— 整数回绕正样本漏报"
    )
    assert _line_of(source_lines, "memcpy(dst, data.ReadBuffer(), total);") in got, (
        "CopyWithAddOverflow 未被标记 —— 加法回绕正样本漏报"
    )


def test_ipc007_flags_stub_without_token_check(results, source_lines) -> None:
    """★ 对应 CVE-2023-0036（inputmethod_imf）—— Stub 入口直接消费 Parcel
    数据，却从不校验接口令牌。

    补丁原文就是在 OnRemoteRequest 开头加 ReadInterfaceToken 与
    GetDescriptor 的比对，所以判据必须落在**这一层**。
    """
    got = results.get("cpp/ohos/ipc-missing-interface-token", set())
    line = _line_in(source_lines, "class TokenlessStub", "int OnRemoteRequest(")
    assert line in got, "TokenlessStub::OnRemoteRequest 未被标记"


def test_ipc007_flags_proxy_without_token_write(results, source_lines) -> None:
    """★ 对应 CVE-2023-0035（communication_dsoftbus）—— Proxy 在
    SendRequest 之前从不写接口令牌。

    令牌是**成对**的，这一侧是与 Stub 侧并列的另一半判据；dsoftbus 的
    补丁在 9 个文件里补的 33 处全是这一侧。
    """
    got = results.get("cpp/ohos/ipc-missing-interface-token", set())
    assert _line_of(source_lines, "return remote->SendRequest(1, data, reply, 0);") in got, (
        "TokenlessProxyCall 未被标记"
    )


def test_ipc007_ignores_guarded_token_paths(results, source_lines) -> None:
    """★ 阴性对照：两侧都做了令牌校验的代码，一处都不许报。

    第一性：这条规则报的是**缺失**，所以"补上之后仍然报"等于规则没有
    修复感知 —— 那样的规则在差分锚点路线上会把修复版也标成漏洞。
    """
    got = results.get("cpp/ohos/ipc-missing-interface-token", set())
    stub_line = _line_in(source_lines, "class TokenGuardStub", "int OnRemoteRequest(")
    assert stub_line not in got, "TokenGuardStub 被误报 —— 入口明明比对了令牌"
    assert (
        _line_of(source_lines, "return remote->SendRequest(1, data, reply, 0);", 1) not in got
    ), "TokenGuardProxyCall 被误报 —— 明明先写了令牌"


# ============================================================ 负样本


def test_no_false_positive_on_guarded_code(results, source_lines) -> None:
    """★ 阴性对照：有校验的代码一处都不许报。

    第一性：赛题对误报是**负向扣分**。一条会在安全代码上乱报的规则，
    比没有这条规则更糟 —— 它会把 L3/L4 的预算烧在假阳性上。
    """
    guarded = {
        "有权限校验的 Stub（处理函数级）": _line_of(source_lines, "VerifyAccessToken"),
        "有权限校验的 Stub（入口级）": _line_of(source_lines, 'WriteFile("/data/w"'),
        "回调型处理函数": _line_of(source_lines, "OnChannelOpened(data.ReadInt32());"),
        "判空后的解引用": _line_of(source_lines, "if (obj == nullptr)"),
        "有上界校验的长度": _line_of(source_lines, "if (len < 0 || len > 1024)"),
        "有类型判定的转型": _line_of(source_lines, "if (!LooksLikeWidget(p))"),
    }
    fired = {line for lines in results.values() for line in lines}
    leaked = {name: line for name, line in guarded.items() if line in fired}
    assert not leaked, f"阴性对照被误报：{leaked}"


def test_all_enabled_rules_produced_results(results) -> None:
    """**默认启用**的规则都要有输出 —— 某条一条都不报，说明它没在工作。

    已关闭的规则（如 OHOS-IPC-003）不在此列 —— 它关掉的理由是**前提不成立**
    （sptr 的引用计数内嵌在 RefBase 里，从裸指针构造推不出 UAF），
    不是"精度不达标"；修订后的查询在两个库上都是 0 条。
    """
    expected = {q.query_id for q in qp.CUSTOM_QUERIES if q.enabled}
    idle = expected - set(results)
    assert not idle, f"这些规则在样例上一条都没命中，可能已经失效：{idle}"


def test_no_unknown_rule_ids(results) -> None:
    """SARIF 里的 ruleId 必须都在目录里 —— 否则抑制表匹配不上。"""
    known = {q.query_id for q in qp.CUSTOM_QUERIES}
    unknown = set(results) - known
    assert not unknown, f"SARIF 里出现了目录外的 ruleId：{unknown}"


@pytest.mark.parametrize("marker", ["alias-positive", "helper-positive", "post-guard-positive", "comparison-positive"])
def test_length_flow_survives_alias_calls_and_late_guards(results, source_lines, marker):
    assert _line_of(source_lines, marker) in results.get("cpp/ohos/parcel-unchecked-length", set())


def test_a_dominating_guard_still_blocks_alias_flow(results, source_lines):
    assert _line_of(source_lines, "guarded-alias-negative") not in results.get("cpp/ohos/parcel-unchecked-length", set())


@pytest.mark.parametrize("marker", ["index-alias-positive", "index-post-guard-positive"])
def test_index_flow_survives_alias_and_late_guard(results, source_lines, marker):
    assert _line_of(source_lines, marker) in results.get("cpp/ohos/parcel-unchecked-index", set())


def test_null_pointer_path_requires_evidence_of_nullable_parameter(results, source_lines):
    hits = results.get("cpp/ohos/unchecked-pointer-parameter", set())
    assert _line_of(source_lines, "null-late-guard-positive") in hits
    # A bare pointer parameter has no evidence that its callers can pass NULL.
    assert _line_of(source_lines, "null-pointer-positive") not in hits


def test_non_null_guard_blocks_pointer_path(results, source_lines):
    assert _line_of(source_lines, "null-pointer-negative") not in results.get("cpp/ohos/unchecked-pointer-parameter", set())


@pytest.mark.parametrize("marker", ["index-too-large-bound-positive", "index-negative-allowed-positive"])
def test_index_checks_must_cover_actual_capacity_and_lower_bound(results, source_lines, marker):
    assert _line_of(source_lines, marker) in results.get("cpp/ohos/parcel-unchecked-index", set())


def test_signed_negative_length_is_not_suppressed(results, source_lines):
    assert _line_of(source_lines, "length-negative-allowed-positive") in results.get("cpp/ohos/parcel-unchecked-length", set())


@pytest.mark.parametrize("marker", ["length-too-large-bound-positive", "securec-wrong-capacity-positive"])
def test_memory_capacity_must_match_actual_destination(results, source_lines, marker):
    assert _line_of(source_lines, marker) in results.get("cpp/ohos/parcel-unchecked-length", set())


def test_valid_memory_capacity_guard_is_preserved(results, source_lines):
    assert _line_of(source_lines, "length-capacity-negative") not in results.get("cpp/ohos/parcel-unchecked-length", set())


def test_descriptor_leak_rule_handles_liteos_syscall(results, source_lines):
    hits = results.get("cpp/ohos/descriptor-may-not-be-closed", set())
    assert _line_of(source_lines, "descriptor-leak-positive") in hits
    assert _line_of(source_lines, "descriptor-syscall-negative") not in hits


def test_helper_call_rule_respects_early_null_return(results, source_lines):
    hits = results.get("cpp/ohos/unguarded-pointer-helper-call", set())
    assert _line_of(source_lines, "null-helper-positive") in hits
    assert _line_of(source_lines, "null-helper-negative") not in hits
