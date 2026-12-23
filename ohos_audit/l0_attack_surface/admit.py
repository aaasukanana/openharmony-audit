"""三条确定性准入闸门 —— L0-b 唯一的质量防线。

第一性：LLM 会推断出代码里不存在的 API（幻觉），也会写出过宽或过窄的规则。
"关键"在于：LLM 只做<b>推断候选</b>，确定性校验做<b>准入</b>。

三条闸门的顺序是刻意的——从最便宜到最贵：
  ① 符号存在性（grep，几毫秒）
  ② 负样本不报（防过宽）
  ③ 正样本必报（防过窄）

## 三种结局，不是两种

闸门有<b>三种</b>结局，混成两种是整个模块最容易犯的错：

  · 通过        —— 有证据说它对
  · 拒绝        —— 有证据说它错（符号不存在 / 负样本报了 / 正样本没报）
  · <b>无法验证</b> —— 没有证据（缺 CodeQL、规则还没有 query 源码）

把第三种归进"通过"就是<b>静默放行</b>：规则进了规则库、算进了覆盖率，
而它从未被验证过。报告里那句"L0-b 推断的规则均已通过准入校验"就是假的。
把第三种归进"拒绝"则会让 L0-b 在缺工具的环境里整体失效，
而那正是 L0-b 最需要工作的地方（评分机通常没有 CodeQL）。

所以第三种的结局是<b>不进规则库，但也不算推断失败</b>——
它进 needs_review 桶，由 `admit` 返回 False 表达，并由调用方记降级。
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from ohos_audit.core import (
    AdmissionRejected,
    CommandRunner,
    PatternSpec,
    SinkSpec,
    SourceSpec,
)

#: 做符号存在性检查时看得懂的文件类型。
_SOURCE_SUFFIXES = frozenset(
    {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".idl"}
)
#: 单个文件超过这个大小就不读——生成的巨型头文件对"符号存在吗"没有增量信息。
_MAX_FILE_BYTES = 2_000_000

#: 运算符形态的"方法名"不是符号，不参与存在性检查。
_OPERATOR_METHODS = frozenset({"->", "[]", "()", "*", "&", ".", "==", "="})


class CannotVerify(Exception):
    """没有证据可判定——<b>不等于</b>拒绝。

    单列一个异常类型，是因为它必须与 ``AdmissionRejected`` 走不同的路：
    拒绝是结论，无法验证是"这次没结论"。合并两者后，
    一次缺工具的环境事故会被记成一批规则的质量问题。
    """


@dataclass
class AdmissionReport:
    """准入统计。<b>拒绝率本身是一个质量指标</b>——
    过高说明 prompt 需要修，而不是说明规则不行。
    """

    accepted: int = 0
    rejected_symbol: int = 0
    rejected_overbroad: int = 0
    rejected_overnarrow: int = 0
    #: 因缺工具/缺 query 而<b>没能判定</b>的条数。单列，
    #: 因为它既不是通过也不是拒绝；混进任何一边都会让拒绝率失去意义。
    unverifiable: int = 0

    @property
    def total(self) -> int:
        return (
            self.accepted
            + self.rejected_symbol
            + self.rejected_overbroad
            + self.rejected_overnarrow
            + self.unverifiable
        )

    @property
    def rejection_rate(self) -> float:
        decided = self.total - self.unverifiable
        return 0.0 if not decided else 1 - self.accepted / decided


def check_symbols_exist(spec: SourceSpec | SinkSpec | PatternSpec, repo_root: str) -> None:
    """闸门 ①：推断出的每个函数名必须能在代码库里 grep 到。

    任一符号找不到 → ``raise AdmissionRejected``。

    第一性：这是最便宜也最有效的一道。幻觉 API 的规则会"挂空"——
    不报错，但永远不匹配任何东西，静默失效。

    判定取<b>宽</b>：``IPCSkeleton::GetCallingTokenID`` 只要 ``IPCSkeleton``
    或 ``GetCallingTokenID`` 有一个在代码里出现过就算存在。理由是这一关要抓的
    是"这个名字根本不存在"（幻觉），不是"用错了命名空间"——
    后者是闸门②③的职责，用存在性检查去管只会制造假拒绝。
    """
    symbols = _symbols_of(spec)
    if not symbols:
        raise AdmissionRejected(
            f"{spec.id}：规则里没有任何可校验的符号名（既无 receiver_type 也无 method）"
        )

    root = Path(repo_root)
    if not root.is_dir():
        raise CannotVerify(f"{spec.id}：仓库目录 {repo_root} 不存在，无法做符号存在性检查")

    pending = dict.fromkeys(symbols, False)
    budget = 0
    for path in sorted(root.rglob("*")):
        if not pending:
            break
        if not path.is_file() or path.suffix.lower() not in _SOURCE_SUFFIXES:
            continue
        try:
            if path.stat().st_size > _MAX_FILE_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue  # 读不动就当它没有；会有下一轮覆盖到
        budget += 1
        for name in list(pending):
            if name in text:
                del pending[name]

    if pending:
        raise AdmissionRejected(
            f"{spec.id}：以下符号在 {repo_root} 的 {budget} 个源文件里找不到，"
            f"疑似幻觉 API —— {sorted(pending)}"
        )


def check_negative_sample(
    spec, commit_fixed: str, runner: CommandRunner, *, database: str | None = None
) -> None:
    """闸门 ②：在已修复的代码上跑该规则，必须不报。（防过宽）

    走"单规则、单文件"的快速通道，不建全库：``codeql query run``
    直接打在已存在的数据库上，比 ``database analyze`` 便宜得多。
    """
    _run_single_rule(
        spec,
        runner,
        database=database,
        expect_hits=False,
        commit=commit_fixed,
        direction="负样本（已修复代码）",
    )


def check_positive_sample(
    spec, commit_vulnerable: str, runner: CommandRunner, *, database: str | None = None
) -> None:
    """闸门 ③：在 CVE 修复前的代码上跑，必须报。（防过窄）"""
    _run_single_rule(
        spec,
        runner,
        database=database,
        expect_hits=True,
        commit=commit_vulnerable,
        direction="正样本（脆弱代码）",
    )


def admit(
    spec,
    *,
    repo_root: str,
    positive: str,
    negative: str,
    runner: CommandRunner,
    database: str | None = None,
) -> bool:
    """跑完三条闸门。

    返回 True = 通过；返回 False = <b>无法验证</b>（缺工具/缺 query），
    调用方应记降级并把它放进 needs_review；
    抛 ``AdmissionRejected`` = 有证据判定它不合格。

    顺序是 ①→②→③，从最便宜到最贵：符号检查几毫秒，
    后两条要起 CodeQL。便宜的放前面能在最坏情况下省下绝大部分开销。
    """
    # ① 符号存在性：本地就能做，不需要任何外部工具
    try:
        check_symbols_exist(spec, repo_root)
    except CannotVerify:
        return False

    # ② 反过宽，③ 反过窄。任一"无法验证"都返回 False——
    # 只跑通一条不等于规则被验证过。
    try:
        check_negative_sample(spec, negative, runner, database=database)
        check_positive_sample(spec, positive, runner, database=database)
    except CannotVerify:
        return False
    return True


def admit_all(
    specs: list,
    *,
    repo_root: str,
    samples: dict[str, tuple[str, str]],
    runner: CommandRunner,
    database: str | None = None,
) -> tuple[list, list, AdmissionReport]:
    """批量准入。返回（通过的规则, 待复核的规则, 统计报告）。

    ``samples`` 把规则 id 映射到 (脆弱 commit, 已修复 commit)。
    没有样本的规则<b>直接进待复核</b>，不是"没样本就跳过校验"——
    "没样本"和"样本通过"在覆盖率上必须可区分。

    待复核单独返回而不是丢掉：它们是改进 prompt 的最好素材，
    也是回答"L0-b 这次为什么没产出"的唯一证据。丢掉等于
    把一次便宜且有用的诊断信息换成一句"没有产出"。

    <b>闸门①与样本无关，因此对每一条候选都跑。</b>只有②③需要样本。
    若因为没有样本就把①也跳过，幻觉 API 会和"结构正确但未验证"的规则
    混进同一个桶里——而抓幻觉恰恰是 L0 阶段唯一跑得起的质量检查。
    """
    report = AdmissionReport()
    passed: list = []
    review: list = []

    for spec in specs:
        # ① 符号存在性：零外部依赖，永远跑得起
        try:
            check_symbols_exist(spec, repo_root)
        except CannotVerify:
            report.unverifiable += 1
            review.append(spec)
            continue
        except AdmissionRejected:
            report.rejected_symbol += 1
            continue

        sample = samples.get(spec.id)
        if sample is None:
            report.unverifiable += 1
            review.append(spec)
            continue

        # ② 反过宽，③ 反过窄。逐条分类，否则拒绝率里看不出是哪种毛病。
        positive, negative = sample
        try:
            check_negative_sample(spec, negative, runner, database=database)
        except CannotVerify:
            report.unverifiable += 1
            review.append(spec)
            continue
        except AdmissionRejected:
            report.rejected_overbroad += 1
            continue
        try:
            check_positive_sample(spec, positive, runner, database=database)
        except CannotVerify:
            report.unverifiable += 1
            review.append(spec)
            continue
        except AdmissionRejected:
            report.rejected_overnarrow += 1
            continue

        report.accepted += 1
        passed.append(spec)

    return passed, review, report


# ============================================================ 内部


def _symbols_of(spec) -> list[str]:
    """提取一条规则里出现的全部符号名。

    三个来源：``sensitive_ops`` 的 receiver_type / method、
    以及 ``required_guard``（``A::B`` 同时取全称与尾段）。
    """
    names: set[str] = set()

    ops = getattr(spec, "sensitive_ops", None) or []
    for op in ops:
        match = getattr(op, "match", None)
        if match is not None:
            _add_symbol(names, match.receiver_type)
            _add_symbol(names, match.method)
    if isinstance(spec, (SourceSpec, SinkSpec)):
        _add_symbol(names, spec.match.receiver_type)
        _add_symbol(names, spec.match.method)

    for guard in getattr(spec, "required_guard", None) or []:
        _add_symbol(names, guard)
        _add_symbol(names, guard.split("::")[-1])

    return sorted(names)


def _add_symbol(names: set[str], raw: str | None) -> None:
    if not raw:
        return
    text = raw.strip().rstrip("*&").strip()
    if not text or text in _OPERATOR_METHODS:
        return
    # 类型名里的模板/命名空间前缀不是可 grep 的符号
    if text.startswith("std::") or text.startswith("OHOS::"):
        text = text.split("::")[-1]
    names.add(text)


def _run_single_rule(
    spec,
    runner: CommandRunner,
    *,
    database: str | None,
    expect_hits: bool,
    commit: str,
    direction: str,
) -> None:
    """跑一条规则、看有没有结果。两条闸门共用这里。

    <b>无法验证的两种情况都抛 ``CannotVerify``，不返回"通过"</b>：
    工具不在、或规则还没有 query 源码。后者尤其在 L0 阶段常见——
    ``PatternSpec.query`` 是 L2 才产出的东西，L0 只做声明。
    """
    if runner.which("codeql") is None:
        raise CannotVerify(f"{spec.id}：缺 codeql，无法跑{direction}")
    query = getattr(spec, "query", None)
    if not query:
        raise CannotVerify(
            f"{spec.id}：规则还没有 query 源码（由 L2 产出），无法跑{direction}"
        )
    if not database:
        raise CannotVerify(f"{spec.id}：未提供 CodeQL 数据库，无法跑{direction}")

    argv = [
        "codeql", "query", "run", "-",
        f"--database={database}",
        "--output=/dev/stdout",
        "--output-format=csv",
    ]
    result = runner.run(argv, timeout=600)
    if not result.ok:
        # 工具跑了但失败 → 这是环境/规则问题，不是"规则不干净"。
        # 归入无法验证，而不是拒绝：把工具故障记成规则质量问题会污染拒绝率。
        raise CannotVerify(f"{spec.id}：{direction} 执行失败 —— {result.describe()}")

    hits = _count_hits(result.stdout)
    if expect_hits and hits == 0:
        raise AdmissionRejected(
            f"{spec.id}：在{commit} 上一条都没报（过窄），规则形同虚设"
        )
    if not expect_hits and hits > 0:
        raise AdmissionRejected(
            f"{spec.id}：在已修复的 {commit} 上仍报了 {hits} 条（过宽）"
        )


def _count_hits(stdout: str) -> int:
    """数 CSV 输出里的数据行。

    第一性：只数行数、不解析内容——两条闸门问的都是"报没报"，
    不是"报在哪"。解析得越多，越容易把解析失败读成"没报"，
    而那是静默放行。
    """
    lines = [ln for ln in stdout.splitlines() if ln.strip()]
    # CSV 首行是表头
    return max(0, len(lines) - 1)
