"""配置的测试。"""

from __future__ import annotations

from pathlib import Path

import pytest

from ohos_audit.core import Config, ConfigError


def test_defaults_are_valid() -> None:
    cfg = Config()
    assert cfg.l3.keep_threshold > cfg.l3.drop_threshold
    assert cfg.l4.max_poc_attempts == 5
    assert cfg.l7.holdout_max_runs == 1


def test_default_nvd_path_and_explicit_disable(monkeypatch) -> None:
    monkeypatch.delenv("OHOS_AUDIT__L5__NVD_DB", raising=False)
    assert Config.load().l5.nvd_db == str(Path.home() / "nvd" / "cve.db")
    monkeypatch.setenv("OHOS_AUDIT__L5__NVD_DB", "")
    assert Config.load().l5.nvd_db == ""


def test_discovery_defaults_are_conservative() -> None:
    """自动选靶的默认值必须是**保守**的那一侧。

    第一性：``--discover`` 是一条新路径，它的默认值决定了一个裸 ``run``
    会不会变成联网动作。所以逐个钉住：

    * ``discover_fetch_missing`` 默认 **False** —— 发现不该顺手拉代码；
    * ``discover_require_buildable`` / ``discover_require_entry`` 默认 **True**
      —— 选出来的靶必须是"编得动且真有入口"的，否则精度档填不满或塞进
      文档仓；
    * ``discover_max_repos`` 必须 **≥** ``l1.precision_tier_top_n``，否则
      精度档永远填不满（发现交上去的仓比精度档名额还少）。
    """
    cfg = Config()
    assert cfg.l0.discover_fetch_missing is False
    assert cfg.l0.discover_require_buildable is True
    assert cfg.l0.discover_require_entry is True
    assert cfg.l0.discover_min_free_gb > 0
    assert set(cfg.l0.discover_sources) == {
        "manifest",
        "compdb",
        "checkout",
        "buildwrap",
    }
    assert cfg.l0.discover_max_repos >= cfg.l1.precision_tier_top_n


def test_discovery_defaults_are_not_shared_between_instances() -> None:
    """★ 可变默认值不许在实例之间共享。

    用裸 ``[]`` 当默认值的下场是：一次 ``cfg.l0.discover_sources.append(...)``
    会改到**类**上的那个列表，于是同一进程里后面构造的每一份 Config 都被
    悄悄改了 —— 而且没有一处会报错。
    """
    a, b = Config(), Config()
    a.l0.discover_sources.append("nonsense")
    assert "nonsense" not in b.l0.discover_sources


def test_load_from_yaml(tmp_path: Path) -> None:
    p = tmp_path / "cfg.yaml"
    p.write_text(
        """
l3:
  keep_threshold: 0.9
  drop_threshold: 0.2
l4:
  max_poc_attempts: 3
""",
        encoding="utf-8",
    )
    cfg = Config.load(p)
    assert cfg.l3.keep_threshold == 0.9
    assert cfg.l4.max_poc_attempts == 3
    # 未提及的字段保持默认
    assert cfg.l4.poc_stable_runs == 5


def test_missing_file_raises(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="不存在"):
        Config.load(tmp_path / "nope.yaml")


def test_bad_yaml_raises(tmp_path: Path) -> None:
    p = tmp_path / "bad.yaml"
    p.write_text("l3: [unclosed\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="解析失败"):
        Config.load(p)


def test_unknown_section_is_ignored(tmp_path: Path) -> None:
    """新增一个开关不应该让旧配置文件整体失效。

    第一性：配置用 extra="ignore"，与数据模型的 extra="forbid" 相反——
    数据模型要严格（防止下游静默忽略字段），配置要宽容（方便演进）。
    """
    p = tmp_path / "cfg.yaml"
    p.write_text("l3:\n  keep_threshold: 0.8\nfuture_feature: true\n", encoding="utf-8")
    cfg = Config.load(p)
    assert cfg.l3.keep_threshold == 0.8


def test_threshold_ordering_is_enforced(tmp_path: Path) -> None:
    """drop >= keep 会让 uncertain 区间为空，必须挡住。"""
    p = tmp_path / "cfg.yaml"
    p.write_text("l3:\n  keep_threshold: 0.3\n  drop_threshold: 0.7\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        Config.load(p)


def test_env_override_beats_yaml(tmp_path: Path, monkeypatch) -> None:
    """环境变量优先级最高。

    第一性：跑批时常要临时调一个阈值（"这次把 keep_threshold 提到 0.8 重跑"），
    不该为此改文件。
    """
    p = tmp_path / "cfg.yaml"
    p.write_text("l3:\n  keep_threshold: 0.5\n", encoding="utf-8")
    monkeypatch.setenv("OHOS_AUDIT__L3__KEEP_THRESHOLD", "0.95")
    cfg = Config.load(p)
    assert cfg.l3.keep_threshold == 0.95


def test_env_override_coerces_types(monkeypatch) -> None:
    monkeypatch.setenv("OHOS_AUDIT__L4__MAX_POC_ATTEMPTS", "9")
    monkeypatch.setenv("OHOS_AUDIT__L7__MIN_POSITIVE_SAMPLES", "50")
    cfg = Config.load()
    assert cfg.l4.max_poc_attempts == 9
    assert cfg.l7.min_positive_samples == 50


def test_stable_hash_ignores_paths() -> None:
    """★ 路径不影响分析结果，因此不该进缓存 key。

    否则"换个输出目录"就会导致全量重算——这是最容易被忽略的缓存失效源。
    """
    a = Config()
    b = Config()
    b.paths.data_root = "/somewhere/else"
    # 路径整体排除在哈希外
    assert a.stable_hash() == b.stable_hash()


def test_stable_hash_tracks_analysis_params() -> None:
    a = Config()
    b = Config()
    b.l3.keep_threshold = 0.85
    assert a.stable_hash() != b.stable_hash()

    c = Config()
    c.l5.enable_third_party_scan = True
    assert a.stable_hash() != c.stable_hash()

    d = Config()
    d.l6.max_patch_attempts = 4
    assert a.stable_hash() != d.stable_hash()


def test_stable_hash_is_deterministic() -> None:
    assert Config().stable_hash() == Config().stable_hash()
    assert len(Config().stable_hash()) == 16
