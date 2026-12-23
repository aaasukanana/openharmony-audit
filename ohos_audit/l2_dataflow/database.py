"""分仓建库与失败隔离。

单仓失败不中断整批：100+ 仓库里总有几个缺依赖，让它们拖垮全局
等于每次跑批都从头再来。

注意这里的接口是<b>模块级函数</b>而不是类方法：``@instrument`` 要求
第一个位置参数是 StepContext，绑定到方法上时第一个参数会变成 self。
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import yaml

from ohos_audit.core import (
    FALLBACK_PRECISION_SELFCHECK_UNAVAILABLE,
    IMPACT_PRECISION_SELFCHECK_UNAVAILABLE,
    StepContext,
    codeql_db_path,
    instrument,
)

from .schema import RepoAnalysis, Tier

#: CodeQL 自己写在库根上的元数据。它同时也是"这个库建成没有"的**唯一**
#: 权威来源，见 :func:`_db_is_usable`。
DB_META_NAME = "codeql-database.yml"

_ERROR_SIGNATURES: tuple[tuple[str, str], ...] = (
    ("no space left", "磁盘满"),
    ("disk quota", "磁盘满"),
    ("command not found", "缺工具链"),
    ("cannot find -l", "缺依赖"),
    ("fatal error: ", "缺依赖"),
    ("timed out", "超时"),
)


def classify_error(stderr: str, returncode: int) -> str:
    low = stderr.lower()
    for needle, label in _ERROR_SIGNATURES:
        if needle in low:
            return label
    return "其他" if returncode else ""


def db_path(ctx: StepContext, repo: str, commit: str, language: str = "cpp") -> Path:
    """CodeQL 数据库路径。**必须与 L1 建的库是同一个目录**，否则本层在
    一个空目录上分析，产出零命中——而"零命中"与"代码干净"在报告里无法区分。

    此前这里用 ``cfg.paths.data_root`` + ``commit[:12]``，而 L1 用
    ``workspace.root`` + 完整 commit：根目录与提交名两处都不同，
    两边永远对不上。现在两边都委托 ``core.codeql_db_path``，
    路径只有一份定义。
    """
    return codeql_db_path(ctx.workspace.root, repo, commit, language)


def _normalised(path: str | Path) -> str:
    """路径比对用的规范形。两侧都过一遍，比"绝对/相对混着比"稳。"""
    return str(Path(path).resolve())


def _db_is_usable(db: Path, *, source_root: str | None = None) -> bool:
    """已有库能否直接复用。

    <b>判据取 CodeQL 自己写的 ``finalised`` 字段，不取任何文件是否存在。</b>

    此前这里判的是 ``codeql-database.yml`` 是否存在，docstring 还写着
    "建到一半是**没有**这个文件的"。**那是错的**（本轮实测）：在一次 12 秒的
    ``codeql database create`` 里，这个文件在第 **2.5** 秒就写出来了，
    而库要到第 12 秒才建成。于是超时或 Ctrl-C 打断留下的**半成品库**带着
    这个文件，被判成"可复用"。半成品库的后果不是静默的零命中 —— 实测
    ``codeql database analyze`` 会报 ``needs to be finalized`` 并 rc=2 ——
    但它会把整轮基准评测打断在 ``l7_adapters._scan`` 的 ``RuntimeError`` 上，
    而且降级话术会说成"该仓建库失败"，把读者指向错的方向（实际是"上一轮
    留了个半成品，本轮没重建"）。

    实测同一台机器（CLI 2.27.1）：

      · 建成的库：``finalised: true``，没有 ``inProgress:``，没有 ``trap/``；
      · 半成品库：``finalised: false``，有 ``inProgress:``，还有 ``trap/``。

    ``finalised`` 是 CodeQL 在 finalize 那一步自己落的，是这件事的**权威**
    标记，比任何人从目录形状上猜都可靠。字段名是英式拼写（``s``），照抄。

    ``source_root`` 给定时还要核对库**当初是从哪份源码建的**：
    ``db_path`` 的键只有 ``repo/commit/language``（见 ``core.codeql_db_path``），
    **不含源码路径**，而语言相同、提交名相同（比如都叫 ``HEAD``）的两个
    不同检出会映射到同一个目录。元数据里的 ``sourceLocationPrefix`` 就是
    建库时真正交给 CodeQL 的那个 ``--source-root``。对不上就返回 False ——
    宁可多建一次，也不拿 A 的库冒充 B 的分析结果。

    读不到 / 读到一半（被打断的写入）一律按"没建成"处理：这个方向上的
    误判只是重建一次，反方向的误判是拿一个证明不了的东西当依据。
    """
    try:
        meta = yaml.safe_load((db / DB_META_NAME).read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError, UnicodeDecodeError):
        return False
    if not isinstance(meta, dict) or meta.get("finalised") is not True:
        return False
    if source_root is None:
        return True
    prefix = meta.get("sourceLocationPrefix")
    if not isinstance(prefix, str) or not prefix:
        return False
    return _normalised(prefix) == _normalised(source_root)


@instrument("L2", "codeql_database_create")
def create_database(
    ctx: StepContext,
    repo: str,
    commit: str,
    tier: Tier,
    *,
    source_root: str,
    build_command: str | None = None,
    language: str = "cpp",
    reuse_existing: bool = False,
) -> RepoAnalysis:
    """建库。失败返回 ``ok=False`` 的结果，不抛异常。

    第一性：<b>广度档对编译型语言不追踪跨过程数据流</b>。
    ``--build-mode=none`` 只做语法级提取，污点路径会断在函数边界上。
    所以广度档产出必须标 ``interprocedural=False``，
    L3 据此把这类 finding 降级——否则会拿一堆走不通的路径去写 PoC。

    ``language`` 决定 ``--language=`` 与是否免构建：ArkTS/JS 由 CodeQL 的
    javascript 前端<b>直接解析源码</b>，不需要编译命令——给它传
    ``build_command`` 反而会因为找不到构建系统而建库失败。
    """
    # 空 source_root 必须挡在这里，**不能**让它落到 codeql 手里。
    # `--source-root=` 传空值时 CodeQL 会用<b>当前工作目录</b>当源码根：
    # 它不报错、能建出库、能跑出 finding——只是分析的是别的代码。
    # 实测过一次：L1 建库失败导致上游没给 source_root，L2 于是索引了
    # 项目自己的目录，从测试夹具 `vulnerable.cpp` 里报出 3 条"发现"。
    # 那比零命中危险得多，因为零命中看起来像"没查到"，而这个是看起来像
    # "查到了"。
    if not source_root.strip():
        return RepoAnalysis(
            repo=repo,
            commit=commit,
            tier=tier,
            ok=False,
            error="没有可用的 source-root（上游未提供，或为空字符串）",
            error_class="缺输入",
            interprocedural=False,
        )

    # **先定档位与参数，再碰磁盘 —— 顺序是有意的。** ``db_path`` 不含 tier
    # （同一个 (repo, commit, language) 只有一份库），所以"这个档位到底能不能建"
    # 必须在复用判断**之前**定下来：否则精度档会复用一个其实是广度档建的库，
    # 并把它标成 ``tier="precision"`` —— 而 tier 决定 ``interprocedural``，
    # 下游据此决定要不要拿这条路径去写 PoC。谎报档位等于谎报能力。
    if language != "cpp":
        # ArkTS/JS：javascript 前端直接解析源码，没有构建步骤可跑。
        # 走精度档分支会因为没有 build_command 而直接判失败——
        # 那是把"编译器管不着的语言"误判成"环境缺工具链"。
        build_flags = ["--build-mode=none"]
    elif tier == "precision":
        if not build_command:
            return RepoAnalysis(
                repo=repo, commit=commit, tier=tier, ok=False,
                error="精度档需要 build_command", error_class="缺工具链",
                interprocedural=False,
            )
        build_flags = [f"--command={build_command}"]
    else:
        build_flags = ["--build-mode=none"]

    db = db_path(ctx, repo, commit, language)
    # 复用路径：库已经建好且完整时直接返回。**只在显式要求时启用** ——
    # 常规流水线里同一个 (repo, commit) 只建一次，复用省不下什么，却会让
    # "库是脏的"这种问题变得难以察觉。基准评测是另一回事：它反复跨轮扫描
    # 同一批历史快照，而一次全量建库是**小时级**的。
    #
    # **精度档一律不复用**：它的库内容取决于 ``build_command``，而
    # ``build_command`` 不在 ``db_path`` 的键里（键只有 repo/commit/language）。
    # 换了构建参数再复用，会拿旧参数的库冒充新参数的库，而产物上看不出来。
    # 广度档没有这个问题 —— 它的内容只取决于 (源码内容, language)，
    # 而源码是哪一份由 ``source_root`` 比对给出（同样不在键里，见
    # ``_db_is_usable``）。
    if reuse_existing and tier != "precision" and _db_is_usable(
        db, source_root=source_root
    ):
        return RepoAnalysis(
            repo=repo, commit=commit, tier=tier, ok=True, db_path=str(db),
            interprocedural=False,
        )

    shutil.rmtree(db, ignore_errors=True)
    # codeql 要求目标库的**父目录**已存在，否则退出码 2 直接失败。
    # 少了这一行，全新 data_root 上每个仓都会建库失败，而失败的后果是
    # "该仓零命中"——与"该仓干净"在产物上长得一模一样。
    db.parent.mkdir(parents=True, exist_ok=True)

    cmd = [
        "codeql", "database", "create", str(db),
        f"--language={language}",
        f"--source-root={source_root}",
        "--overwrite",
        *([f"--ram={ctx.cfg.l1.codeql_ram_mb}"] if ctx.cfg.l1.codeql_ram_mb > 0 else []),
        "--threads=2",
        *build_flags,
    ]

    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True,
            timeout=ctx.cfg.l1.build_timeout_s, check=False,
        )
    except subprocess.TimeoutExpired:
        return RepoAnalysis(
            repo=repo, commit=commit, tier=tier, ok=False,
            error=f"建库超时（>{ctx.cfg.l1.build_timeout_s}s）",
            error_class="超时", interprocedural=False,
        )
    except FileNotFoundError:
        return RepoAnalysis(
            repo=repo, commit=commit, tier=tier, ok=False,
            error="找不到 codeql 可执行文件", error_class="缺工具链",
            interprocedural=False,
        )

    if proc.returncode != 0:
        return RepoAnalysis(
            repo=repo, commit=commit, tier=tier, ok=False,
            error=(proc.stderr or proc.stdout)[-2000:],
            error_class=classify_error(proc.stderr or "", proc.returncode),
            interprocedural=False,
        )

    # 退出码 0 **不等于**建出了一个有内容的库。见 ``_extraction_verdict``：
    # 这一条挡的是"构建命令一条 TU 都没编过，库是空的，而退出码、
    # finalised、tier 三个判据全都说它成功了"。
    if tier == "precision":
        verdict, unavailable = _extraction_verdict(db, language)
        if verdict is not None:
            return RepoAnalysis(
                repo=repo, commit=commit, tier=tier, ok=False,
                error=verdict, error_class=EMPTY_DB_ERROR_CLASS,
                interprocedural=False,
            )
        if unavailable:
            # 读不到自检记录 = 本次精度档"没能自证"，不是"没通过"。
            # 不判失败（否则 CodeQL 改个内部文件名就会让整个精度档停摆），
            # 但必须留痕：不能自证与自证通过，在报告里不能长得一样。
            ctx.degradations.record(
                repo=repo,
                error=f"读不到 CodeQL 抽取器自检记录：{db}/{_EXTRACTOR_SUMMARY.format(language=language)}",
                fallback=FALLBACK_PRECISION_SELFCHECK_UNAVAILABLE,
                impact=IMPACT_PRECISION_SELFCHECK_UNAVAILABLE,
            )

    return RepoAnalysis(
        repo=repo, commit=commit, tier=tier, ok=True, db_path=str(db),
        interprocedural=(tier == "precision"),
    )


#: CodeQL 抽取器自报的统计文件（相对数据库根）。**旧版** CodeQL 的路径，
#: 2.27.1 起已不再写这个文件与 extractor-successes 键；保留只为向后兼容
#: （老环境仍装旧 CLI 时优先走它，见 ``_extraction_verdict``）。
_EXTRACTOR_SUMMARY = "diagnostic/extractors/{language}/summary.jsonl"

#: 新版 CodeQL 抽取成功的信号：关系库里的编译关系表。每个编译完成的 TU
#: 会在一张 ``*.rel`` 表里落记录；**空表**只有固定头（实测约 16 字节），
#: 有记录的 TU 表会明显更大（实测 ``compilation_compiling_files.rel``=42B、
#: ``files.rel``=829B）。用 > 空表头的阈值区分"抽到了东西"与"空关系库"。
#: 新版 finalise 阶段还会额外兜底：连一个 TU 都没抽到会直接报
#: "could not process any of it"、退出码非零，库根本建不成 —— 所以走到
#: 这里的库要么抽到了 TU，要么在读不到旧 summary 时靠这张表自证。
_NEW_REL_DIR = "db-cpp/default"
_NEW_REL_TABLES = (
    "compilation_finished",
    "compilation_compiling_files",
    "files",
)
_NEW_REL_MIN_BYTES = 32

#: 自检判定为"空库"时用的 error_class。调用方据此选降级码，
#: 好让报告能把它与"这个仓本来就没法构建"分开。
EMPTY_DB_ERROR_CLASS = "空库"


def _has_extracted_relations(db: Path, language: str) -> bool:
    """新版 CodeQL 的自检信号：关系库里存在非空的编译关系表。

    抽取成功 ⇒ 至少一个 TU 被编译，它带来的表有实际记录（大小超过空表
    头的固定阈值）。空关系库（没有 TU 记录）在这些表上要么文件不存在，
    要么只是固定头大小的空表。

    不追 app 具体位布局（``.rel`` 是内部格式），只按"大小超出空表阈值"
    判 —— 足够区分"抽到了"与"空库"，又不依赖某个会随版本改名的内部文件。
    """
    rel_dir = db / _NEW_REL_DIR
    for table in _NEW_REL_TABLES:
        rel = rel_dir / f"{table}.rel"
        try:
            if rel.is_file() and rel.stat().st_size > _NEW_REL_MIN_BYTES:
                return True
        except OSError:
            continue
    return False


def _extraction_verdict(db: Path, language: str) -> tuple[str | None, bool]:
    """精度档自检：这次建库到底抽到东西了没有。

    返回 ``(原因, 自检是否缺失)``：

      ``(None, False)`` —— 抽到了东西，自证通过。
      ``(原因, False)`` —— 判定为空库，调用方据此降档。
      ``(None, True)``  —— 读不到记录，自检没跑成（不判失败，但要留痕）。

    第一性：``database create`` 的退出码、``codeql-database.yml`` 的
    ``finalised``、以及本模块记的 tier，在**真建成的精度库**与
    **一个 TU 都没编出来的空库**上完全一样。实测（third_party_mksh，
    同一条命令形状）：真构建 ``extractor-successes=16, failures=0``，
    让所有 TU 编译失败的空构建 ``successes=0, failures=17``，而两者
    的退出码都是 0、``finalised`` 都是 true、L2 都把 finding 标成
    ``tier="precision"``。分得开它们的**只有**抽取器自检记录。

    旧版 CodeQL 用 ``diagnostic/extractors/{lang}/summary.jsonl`` 里的
    ``extractor-successes``；新版（2.27.1）不再写这个文件，改用关系库
    ``db-cpp/default/*.rel`` 落抽取结果。两条路都试，老环境走旧的、
    新环境走新表。两代信号都读不到时才算"自检缺失"（不判失败）。
    """
    summary = db / _EXTRACTOR_SUMMARY.format(language=language)
    try:
        text = summary.read_text(encoding="utf-8", errors="replace")
    except OSError:
        stats = None
    else:
        stats = _read_extractor_stats(text)
    if stats is not None and "extractor-successes" in stats:
        successes = stats["extractor-successes"]
        if successes > 0:
            return None, False
        return (
            f"建库命令退出码为 0、库也已 finalised，但 CodeQL 的 {language} 抽取器"
            f"一个翻译单元都没抽成（successes={successes}, "
            f"failures={stats.get('extractor-failures')}）——"
            f"构建命令没有真正编译过任何代码，这个库是空的，不能支撑跨过程数据流"
        ), False

    # 旧 summary 读不到（新版 CodeQL 已不写它）：退回新版关系库信号。
    if _has_extracted_relations(db, language):
        return None, False
    return None, True


def _read_extractor_stats(text: str) -> dict[str, int] | None:
    """从 summary.jsonl 里挑出带 ``extractor-successes`` 的那条记录。

    文件是**逐条 JSON 顺次拼接**的（每条又是多行缩进格式），不是 JSONL
    严格意义上的"一行一条"，所以不能按行 ``json.loads``。用
    ``raw_decode`` 从游标处反复取，是唯一稳的读法。
    """
    decoder = json.JSONDecoder()
    index = 0
    found: dict[str, int] | None = None
    while index < len(text):
        while index < len(text) and text[index].isspace():
            index += 1
        if index >= len(text):
            break
        try:
            record, index = decoder.raw_decode(text, index)
        except ValueError:
            break
        attributes = record.get("attributes") if isinstance(record, dict) else None
        if not isinstance(attributes, dict):
            continue
        if "extractor-successes" not in attributes:
            continue
        found = {
            key: value
            for key, value in attributes.items()
            if key in ("extractor-successes", "extractor-failures")
            and isinstance(value, int)
        }
    return found
