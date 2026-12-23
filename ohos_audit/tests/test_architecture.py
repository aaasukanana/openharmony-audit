"""架构守卫测试。

第一性：多包项目里有一类错误会<b>反复发生</b>，而且只在 import 时才炸——
层代码写好了，但忘了在 core 里导出对应名字；或者上层不小心 import 了
下层的具体实现类，把包依赖方向搞反了。

这类错误在跑一个几小时的批时才暴露，代价极高。用静态检查把它提前到
"提交前 0.1 秒"，是整份测试套件里性价比最高的一组。
"""

from __future__ import annotations

import ast
import importlib
import inspect
from pathlib import Path

import pytest

PKG = Path(__file__).resolve().parent.parent
LAYERS = (
    "l0_attack_surface",
    "l1_build",
    "l2_dataflow",
    "l3_triage",
    "l4_poc",
    "l5_ground",
    "l6_patch",
    "l7_report",
)

#: 编排层：它<b>当然</b>要 import 各层——那是它的职责。
#: 违规的是反方向：层不许 import 编排层。
ORCHESTRATOR = "graph"

#: 参与静态守卫的全部子包：八层 + 编排层。
#: 编排层必须在内——写死跨层 import 的地方恰恰在 ``graph/pipeline.py``，
#: 把它排除在外，守卫就永远看不见自己最该看的那一处。
GUARDED = (*LAYERS, ORCHESTRATOR)


def _iter_guarded_py():
    """参与守卫的全部 ``.py``（不含 tests/）。"""
    for root in GUARDED:
        for path in (PKG / root).rglob("*.py"):
            if "tests" not in path.relative_to(PKG).parts:
                yield path


# ============================================================ 契约完整性


def _core_namespace(path: Path, node: ast.ImportFrom) -> tuple[object | None, str]:
    """``node`` 从 core 的哪个命名空间导入；不是 core 的返回 ``(None, "")``。

    第二项是"导不进来"的错误说明——点分到子模块时，子模块本身也可能是
    拼错的（``from ..core.schmeas import Finding``），那也一样在 import
    时才炸，所以它同样要被这条守卫覆盖。
    """
    parts = _resolved_module_parts(path, node)
    if parts is None or parts[1] != "core":
        return None, ""
    dotted = ".".join(parts)
    if len(parts) == 2:
        import ohos_audit.core as core

        return core, ""
    try:
        return importlib.import_module(dotted), ""
    except ImportError as exc:
        return None, f"{dotted} 导不进来（{exc}）"


def test_every_core_import_resolves() -> None:
    """★ 层代码从 core 导入的每个名字都必须真的存在。

    第一性：这条错误在 import 时才炸，而那时你可能正在跑一个几小时的批。

    三种写法都要认：``from ohos_audit.core import X``、
    ``from ohos_audit.core.schemas import X``、``from ..core.schemas import X``。
    此前只判了第一种的 ``node.module == "ohos_audit.core"``——后两种
    （子模块写法与相对写法）一个都没查，而它们恰恰是最常见的写法。
    """
    broken: list[str] = []

    for path in _iter_guarded_py():
        rel = path.relative_to(PKG)
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.ImportFrom):
                continue
            namespace, why = _core_namespace(path, node)
            if namespace is None and not why:
                continue
            if namespace is None:
                broken.append(f"{rel}:{node.lineno} {why}")
                continue
            exported = set(dir(namespace))
            for alias in node.names:
                if alias.name != "*" and alias.name not in exported:
                    broken.append(f"{rel}:{node.lineno} 导入了不存在的 {alias.name}")

    assert not broken, "core 契约不完整：\n  " + "\n  ".join(broken)


def test_core_all_matches_actual_exports() -> None:
    """``__all__`` 里列的名字必须真的能被 import。

    第一性：``__all__`` 是文档性的，写错了不会报错——
    直到有人写 ``from ohos_audit.core import *`` 才炸。
    """
    import ohos_audit.core as core

    missing = [n for n in core.__all__ if not hasattr(core, n)]
    assert not missing, f"__all__ 里列了但没导出的名字：{missing}"


# ============================================================ 依赖方向


def _resolved_module_parts(path: Path, node: ast.ImportFrom) -> list[str] | None:
    """``node`` 指向的完整点分模块名（列表形式）；不是本项目的返回 None。

    绝对与相对两种写法都要认，而且相对写法必须按 ``level`` 从<b>本文件
    所在的包</b>往上退。这是跨层守卫此前失效的根因：只按 ``node.module``
    的第一个点分片取名，``from ..l1_build.service import X`` 会解析出
    ``service``，而 ``service`` 不在层名单里——于是所有相对写法全部漏过。
    ``from ohos_audit.l1_build.service import X`` 那种绝对写法，
    又被 ``startswith(("l", "graph"))`` 挡在 ``ohos_audit`` 这一片上。
    """
    if node.level == 0:
        parts = (node.module or "").split(".")
    else:
        # 本文件所在包：ohos_audit/l1_build/channel/x.py → [ohos_audit, l1_build, channel]
        here = list(path.relative_to(PKG.parent).parts)[:-1]
        up = node.level - 1
        if up > len(here):
            return None
        parts = (here[: len(here) - up] if up else here) + (
            (node.module or "").split(".") if node.module else []
        )
    if len(parts) < 2 or parts[0] != "ohos_audit":
        return None
    return parts


def _imported_package(path: Path, node: ast.ImportFrom) -> str | None:
    """``node`` 导入的是 ``ohos_audit`` 下的哪个子包；不是本项目的返回 None。"""
    parts = _resolved_module_parts(path, node)
    return None if parts is None else parts[1]


#: 已知的、暂时接受的跨层 import。每一条都要写清"为什么先留着"。
#:
#: 空着才是目标状态。这里的每一条都是欠下的债，而白名单只有两种下场：
#: 被修掉（条目消失）或被<b>证明多余</b>——见本文件末尾的"白名单不许过期"
#: 那条断言。没有那条断言，白名单会慢慢长成"所有违规都在这儿"的垃圾桶。
_KNOWN_CROSS_LAYER: dict[tuple[str, str], str] = {
    ("l3_triage/main.py", "l2_dataflow"): (
        "L3 用 L2 的 querypack 派生 query_id → pattern_id。手写一份副本会在"
        "查询改 ID 时静默失配，而失配的表现只是 prompt 里少一句说明。"
        "正解是把这份映射挪进 core 或改成走产物传递——那是 L2/L3 的接口改动，"
        "不在本轮范围内。"
    ),
}


def test_layers_do_not_import_each_others_internals() -> None:
    """★ 层与层之间只通过 <b>core 的契约</b> 耦合。

    第一性：L4 import L1 的具体实现类，是把包依赖方向搞反了——
    换实现（比如从本地构建换成远程构建机）要改三处。
    下层向上层提供能力时，契约放 core，实现在各自包内。

    扫描范围包含 ``graph/``（见 ``GUARDED``）。此前它只走八层的目录，
    而真正写死跨层 import 的地方恰好在 ``graph/pipeline.py`` 里——
    守卫看不见那里，于是这条测试<b>形同虚设</b>：它永远是绿的，
    连"层 import 层"这种它本该抓的事都抓不到。

    ``tests/`` 目录不参与：这条规则守的是<b>随包发布</b>的依赖方向，
    测试搭便车复用别层的夹具不产生运行时耦合。
    """
    violations: list[str] = []
    scanned = 0

    for path in _iter_guarded_py():
        rel = path.relative_to(PKG).as_posix()
        owner = rel.split("/")[0]
        tree = ast.parse(path.read_text(encoding="utf-8"))
        scanned += 1
        for node in ast.walk(tree):
            if not isinstance(node, ast.ImportFrom):
                continue
            other = _imported_package(path, node)
            if other is None or other == owner:
                continue
            if other == ORCHESTRATOR:
                # 层不许反向依赖编排：那样八层就没法单独测、单独跑了
                violations.append(f"{rel}:{node.lineno} → 反向依赖编排层 {other}")
            elif other in LAYERS and owner != ORCHESTRATOR:
                violations.append(f"{rel}:{node.lineno} → 直接依赖 {other}")

    assert scanned > 8, f"只扫到 {scanned} 个文件，扫描范围不对"

    unknown = [v for v in violations if not any(k[0] in v for k in _KNOWN_CROSS_LAYER)]
    assert not unknown, (
        "层之间存在直接 import —— 应改为依赖 core 里的契约"
        f"（编排层 {ORCHESTRATOR} 可以 import 各层，反之不行）：\n  "
        + "\n  ".join(unknown)
    )
    # 白名单不许过期：已经修掉的条目必须从名单里删掉，否则它会一直
    # 假装那里还有债——下一个人就不会去看它到底还在不在。
    stale = [
        key for key in _KNOWN_CROSS_LAYER if not any(key[0] in v for v in violations)
    ]
    assert not stale, f"白名单已过期，请删掉这些条目（债已还清）：{stale}"
    assert len(violations) == len(_KNOWN_CROSS_LAYER), (
        "违规数与白名单条目数对不上："
        f"违规 {violations}、白名单 {list(_KNOWN_CROSS_LAYER)}"
    )


# ============================================================ 结构一致性


def test_every_layer_has_a_main_module() -> None:
    for layer in LAYERS:
        assert (PKG / layer / "main.py").exists(), f"{layer} 缺少 main.py"


def _resolved_hints(layer: str) -> dict[str, object]:
    """解析 run 的标注。

    注意：本项目所有模块都有 ``from __future__ import annotations``，
    所以 ``inspect.signature`` 拿到的标注是<b>字符串</b>，必须用
    ``get_type_hints`` 求值才能拿到真实的类型对象。
    """
    import typing

    mod = __import__(f"ohos_audit.{layer}.main", fromlist=["run"])
    return typing.get_type_hints(mod.run)


def test_every_layer_run_has_identical_first_parameter() -> None:
    """★ 八层的主入口签名必须以 ``ctx: StepContext`` 开头。

    第一性：统一外壳是"埋点、降级、落盘只写一次"的前提。
    某一层签名不一样，编排层就要为它写特例。
    """
    from ohos_audit.core import StepContext

    bad: list[str] = []
    for layer in LAYERS:
        hints = _resolved_hints(layer)
        if hints.get("ctx") is not StepContext:
            bad.append(f"{layer}.main.run 的 ctx 标注是 {hints.get('ctx')}")

    assert not bad, "\n  ".join(bad)


def test_every_layer_return_type_is_step_result() -> None:
    from ohos_audit.core import StepResult

    bad = [
        layer
        for layer in LAYERS
        if _resolved_hints(layer).get("return") is not StepResult
    ]
    assert not bad, f"这些层的主入口返回类型标注不是 StepResult：{bad}"


def test_layer_run_parameter_count_is_reasonable() -> None:
    """主入口的参数不宜过多。

    第一性：参数多说明这层在做多件事。超过 4 个（含 ctx）就该拆分，
    或者把上游产物打包成一个 Payload 模型传进来。
    """
    bad: list[str] = []
    for layer in LAYERS:
        mod = __import__(f"ohos_audit.{layer}.main", fromlist=["run"])
        n = len(inspect.signature(mod.run).parameters)
        if n > 4:
            bad.append(f"{layer}.main.run 有 {n} 个参数")
    assert not bad, "\n  ".join(bad)


def test_every_layer_has_tests() -> None:
    for layer in LAYERS:
        tests = list((PKG / layer / "tests").glob("test_*.py"))
        assert tests, f"{layer} 没有测试文件"


# ============================================================ 可选依赖隔离


def test_core_does_not_import_heavy_frameworks() -> None:
    """★ core 不得依赖 langchain / langgraph。

    第一性：L0/L1/L2/L5/L7 五层完全不需要 LLM 框架。
    让 core 依赖它们，等于把"能不能跑起来"的门槛抬到"能不能装上 AI 栈"。
    """
    forbidden = {"langchain", "langgraph", "anthropic", "openai"}
    violations: list[str] = []

    for path in (PKG / "core").rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [a.name.split(".")[0] for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module.split(".")[0]]
            for n in names:
                if n in forbidden:
                    # llm.py 里的延迟导入是允许的（在函数体内）
                    is_lazy = any(
                        isinstance(p, (ast.FunctionDef, ast.AsyncFunctionDef))
                        for p in ast.walk(tree)
                        if p is node or node in ast.walk(p)
                    ) and path.name == "llm.py"
                    if not is_lazy:
                        violations.append(
                            f"{path.relative_to(PKG)}:{node.lineno} → {n}"
                        )

    assert not violations, (
        "core 引入了重量级框架（应改为延迟导入）：\n  " + "\n  ".join(violations)
    )


@pytest.mark.parametrize("layer", LAYERS)
def test_layer_imports_without_heavy_deps(layer: str) -> None:
    """八层都应当能在没装 langchain/langgraph 的环境里被 import。

    第一性：这保证"改一行 L2 的代码"不需要先装一整套 AI 栈。
    """
    mod = __import__(f"ohos_audit.{layer}.main", fromlist=["run"])
    assert mod is not None


#: AI 编排框架。八层一个都不需要——只有 ``graph/`` 用它们。
AI_FRAMEWORKS = {"langchain", "langchain_core", "langgraph"}


def test_only_graph_may_import_ai_frameworks() -> None:
    """★ langchain / langgraph 只允许出现在 ``graph/``。

    第一性：上面那条只 import 了每层的 ``main``，深层模块偷偷 import
    langgraph 它看不见。而那种 import 一旦发生，"不装 AI 栈也能跑八层"
    这条不变式就静默失效——直到某个只跑 L2 的环境里 import 崩掉。

    这里逐文件扫<b>全部</b>八个层包（含子模块），比 import 测试更严：
    它就是那条不变式的定义本身。
    """
    violations: list[str] = []
    for layer in LAYERS:
        for path in (PKG / layer).rglob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                names: list[str] = []
                if isinstance(node, ast.Import):
                    names = [a.name.split(".")[0] for a in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module:
                    names = [node.module.split(".")[0]]
                for n in names:
                    # 延迟导入同样算违规：层的单元测试会 import 该模块本身。
                    if n in AI_FRAMEWORKS:
                        violations.append(
                            f"{path.relative_to(PKG)}:{node.lineno} → {n}"
                        )
    assert not violations, (
        "层代码引入了 AI 编排框架（只允许在 graph/ 下）：\n  "
        + "\n  ".join(violations)
    )


def test_graph_may_import_ai_frameworks() -> None:
    """反向断言：守卫不能因为"哪里都禁止"而永远绿。

    ``graph/tools.py`` 与 ``graph/langgraph_runner.py`` 是刻意使用
    langchain 的地方。若它们被扫成了零命中，说明守卫的扫描目标写错了。
    """
    blob = "\n".join(
        p.read_text(encoding="utf-8") for p in (PKG / "graph").rglob("*.py")
    )
    assert "langgraph" in blob
    assert "langchain_core" in blob
