"""规则加载 —— L0-a 手工规则与 L0-b 推断产物的统一入口。

第一性：这个模块是"L0-b 不得成为前置依赖"这条纪律的<b>唯一技术落地点</b>。
它按 provenance 过滤，使 --rules=L0-a 能单独跑通整条流水线。
没有它，纪律只是一句话。

## 为什么坏规则必须报错，而不是跳过

规则文件是手写 YAML，写错一个字段是常见事故。静默跳过坏文件的后果是：
**运行成功、报告说"覆盖率 100%"、而那条规则根本不在**。
这是本项目最不能接受的一类失败——虚假的覆盖声明比已知的缺口更糟，
因为它让人不再去找那个缺口。

所以：任何一条规则读不出来，整个 ``load_rules`` 就失败，并指名道姓说是哪个文件。
"""

from __future__ import annotations

from pathlib import Path

from pydantic import ValidationError

from ohos_audit.core import (
    ConfigError,
    PatternSpec,
    SinkSpec,
    SourceSpec,
)

from .schema import RuleSet

#: 允许的规则来源模式。与 Config.l0.rules_mode 对齐。
MODES = ("L0-a", "L0-a,L0-b", "L0-b")


def manual_root() -> Path:
    """手工规则库的位置。

    单列一个函数是为了让测试能注入别的规则目录——测试里需要构造
    "故意少一条规则"的规则库来验负向守护，而那种目录不该出现在包内。
    """
    return Path(__file__).resolve().parent / "manual"


def load_rules(
    root: Path | str | None = None,
    mode: str = "L0-a,L0-b",
    *,
    generated_root: Path | str | None = None,
) -> RuleSet:
    """加载规则并记录实际生效的模式。

    ``generated_root`` 是 L0-b 推断产物的落盘目录。它<b>可以不存在</b>——
    那是常态（L0-b 关着的时候本就不该有）。但若它存在且其中有坏文件，
    同样报错：一处静默失效就够毁掉整份覆盖率声明了。

    完成判据：``--rules=L0-a`` 时，冒烟测试三条 CVE 仍须全部通过。
    """
    if mode not in MODES:
        raise ConfigError(f"未知的规则模式：{mode}，可选 {MODES}")

    base = Path(root) if root is not None else manual_root()
    wanted = _wanted_provenance(mode)

    patterns = [load_pattern(p) for p in _yaml_files(base / "patterns")]
    sources = load_source_list(base / "sources.yaml")
    sinks = load_sink_list(base / "sinks.yaml")

    if generated_root is not None:
        gen = Path(generated_root)
        if gen.is_dir():
            patterns.extend(load_pattern(p) for p in _yaml_files(gen / "patterns"))
            sources.extend(load_source_list(gen / "sources.yaml"))
            sinks.extend(load_sink_list(gen / "sinks.yaml"))

    return RuleSet(
        patterns=_filtered(patterns, wanted, key=lambda r: r.id),
        sources=_filtered(sources, wanted, key=lambda r: r.id),
        sinks=_filtered(sinks, wanted, key=lambda r: r.id),
        mode=mode,
    )


def _wanted_provenance(mode: str) -> frozenset[str]:
    if mode == "L0-a":
        return frozenset({"L0-a"})
    if mode == "L0-b":
        return frozenset({"L0-b"})
    return frozenset({"L0-a", "L0-b"})


def _filtered(items: list, wanted: frozenset[str], *, key) -> list:
    """按 provenance 过滤并<b>按 id 排序</b>。

    排序不是美观问题：规则顺序会改变 L2 派发 query 的顺序，
    进而改变 findings 的顺序，最后改变报告的字节。不做排序，
    「同一份输入跑两次得到不同产物」只是时间问题。
    """
    kept = [i for i in items if i.provenance in wanted]
    kept.sort(key=key)
    return kept


def _yaml_files(directory: Path) -> list[Path]:
    if not directory.is_dir():
        return []
    return sorted(directory.glob("*.yaml")) + sorted(directory.glob("*.yml"))


def _yaml_list(path: Path) -> list[dict]:
    """读一个"顶层是列表"的 YAML 文件；文件不存在返回空列表。"""
    if not path.exists():
        return []
    import yaml  # 延迟导入：只有真正读规则时才需要

    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as e:
        raise ConfigError(f"规则文件 {path} 不是合法 YAML：{e}") from e
    if data is None:
        return []
    if not isinstance(data, list):
        raise ConfigError(f"规则文件 {path} 的顶层必须是列表，实际是 {type(data).__name__}")
    for i, item in enumerate(data):
        if not isinstance(item, dict):
            raise ConfigError(f"规则文件 {path} 第 {i + 1} 项不是字典")
    return data


def _yaml_dict(path: Path) -> dict:
    import yaml

    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as e:
        raise ConfigError(f"规则文件 {path} 不是合法 YAML：{e}") from e
    if not isinstance(data, dict):
        raise ConfigError(f"规则文件 {path} 的顶层必须是字典")
    return data


def load_pattern(path: Path) -> PatternSpec:
    """从单个 YAML 载入一条语义缺陷模式（``manual/patterns/`` 下一文件一条）。"""
    return _validate(PatternSpec, _yaml_dict(path), path)


def load_source(path: Path) -> SourceSpec:
    """从单个 YAML 载入一条污点源定义（一个文件一条）。"""
    return _validate(SourceSpec, _yaml_dict(path), path)


def load_sink(path: Path) -> SinkSpec:
    """从单个 YAML 载入一条汇点定义（一个文件一条）。"""
    return _validate(SinkSpec, _yaml_dict(path), path)


def load_source_list(path: Path) -> list[SourceSpec]:
    """载入 ``sources.yaml`` 这种「顶层是列表」的汇总文件。"""
    return [_validate(SourceSpec, item, f"{path}#{item.get('id', '?')}")
            for item in _yaml_list(path)]


def load_sink_list(path: Path) -> list[SinkSpec]:
    return [_validate(SinkSpec, item, f"{path}#{item.get('id', '?')}")
            for item in _yaml_list(path)]


def _validate(model, data: dict, origin):
    """把 pydantic 的报错翻译成<b>带文件名的</b> ConfigError。

    第一性：``ValidationError`` 只说"哪个字段不对"，不说"哪个文件"——
    而规则库有几十个文件，不知道是哪个等于没报错。
    """
    try:
        return model.model_validate(data)
    except ValidationError as e:
        raise ConfigError(f"规则 {origin} 不合契约：\n{e}") from e
