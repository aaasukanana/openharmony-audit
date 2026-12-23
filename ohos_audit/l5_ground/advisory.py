"""离线解析 OpenHarmony 中英文公告；保留证据，不把 PR 编号冒充 commit。"""

from __future__ import annotations

import hashlib
import math
import re
import sqlite3
from collections.abc import Iterator
from dataclasses import dataclass
from dataclasses import field as dataclass_field
from html import unescape
from pathlib import Path
from urllib.parse import urlsplit

from ohos_audit.core import SecurityTarget, StepContext, instrument

from . import nvd as nvd_source
from .schema import AdvisoryCorpus

#: 目标级 CWE 拿不到时的具名降级。分开命名是因为**修法不同**：
#: 库里没有这条 CVE = 数据源覆盖问题；NVD 自己给了多个 = 上游判定不唯一；
#: 有记录但只有占位符 = 上游明确说"没有信息"；查询抛异常 = 库/连接坏了。
#: 四种后果一样（该目标没有 CWE 标签，L7 基准集会判为标签不完整而拒收），
#: 但报出来时必须能一眼看出该往哪儿修。
FALLBACK_NVD_TARGET_UNKNOWN = "nvd_target_cve_unknown"
FALLBACK_NVD_TARGET_AMBIGUOUS = "nvd_target_cwe_ambiguous"
FALLBACK_NVD_TARGET_NO_CWE = "nvd_target_cwe_missing"
FALLBACK_NVD_TARGET_QUERY_FAILED = "nvd_target_query_failed"

EXPECTED_COLUMNS = (
    "漏洞编号",
    "受影响的仓库",
    "受影响的版本",
    "修复链接",
    "CVSS3.1基础得分",
)
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
_CWE = re.compile(r"\bCWE-\d+\b", re.IGNORECASE)
_URL = re.compile(r"https?://[^\s<>\[\]()]+")
_LINK = re.compile(r"\[([^\]]*)\]\([^)]+\)")
_BREAK = re.compile(r"<br\s*/?>", re.IGNORECASE)
_ALIASES = {
    "cve": ("CVE", "相关漏洞", "related Vulnerability", "漏洞编号", "Vulnerability ID"),
    "repo": ("受影响的仓库", "affected projects", "affected repositories"),
    "versions": (
        "受影响的版本",
        "affected versions",
        "受影响的OpenHarmony版本",
        "affected OpenHarmony versions",
    ),
    "fix": ("修复链接", "fix link"),
    "description": ("漏洞描述", "Vulnerability Description"),
    "cvss": ("CVSS3.1基础得分", "CVSS3.1 Base Score", "CVSS 3.1得分", "CVSS3.1"),
    "cwe": ("CWE",),
    "component": ("组件", "component"),
}


@dataclass
class _Diagnostics:
    parse_warnings: list[str] = dataclass_field(default_factory=list)
    skipped_third_party_rows: int = 0
    skipped_without_cve: int = 0


def _plain(value: str) -> str:
    value = _BREAK.sub("\n", value)
    value = _LINK.sub(r"\1", value)
    return unescape(re.sub(r"<[^>]*>", "", value)).strip().strip("`*")


def _header(value: str) -> str:
    return re.sub(r"\s+", "", _plain(value)).casefold()


def _field(row: dict[str, str], name: str) -> str:
    columns = {_header(k): v for k, v in row.items()}
    for alias in _ALIASES[name]:
        if value := columns.get(_header(alias)):
            return value
    return ""


def _cells(line: str) -> list[str]:
    line = line.strip()
    if line.startswith("|"):
        line = line[1:]
    if line.endswith("|") and not line.endswith("\\|"):
        line = line[:-1]
    return [cell.strip().replace(r"\|", "|") for cell in re.split(r"(?<!\\)\|", line)]


def _rows(text: str, warnings: list[str]) -> Iterator[tuple[int, dict[str, str]]]:
    """识别表头/分隔行；残缺行不补列，以免把错位数据当成事实。"""
    lines = text.splitlines()
    headers: list[str] = []
    fence = ""
    for index, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith(("```", "~~~")):
            marker = stripped[:3]
            if not fence:
                fence = marker
            elif marker == fence:
                fence = ""
            headers = []
            continue
        if fence:
            continue
        cells = _cells(line)
        if "|" not in line:
            headers = []
            continue
        if all(re.fullmatch(r":?-{3,}:?", c) for c in cells):
            continue
        if index + 1 < len(lines):
            separator = _cells(lines[index + 1])
            if separator and all(re.fullmatch(r":?-{3,}:?", c) for c in separator):
                headers = [_plain(c) for c in cells]
                if len(headers) != len(separator) or len(
                    {_header(h) for h in headers}
                ) != len(headers):
                    warnings.append(
                        f"line {index + 1}: invalid or duplicate table headers"
                    )
                    headers = []
                continue
        if not headers:
            continue
        if len(cells) != len(headers):
            warnings.append(
                f"line {index + 1}: expected {len(headers)} cells, got {len(cells)}; row skipped"
            )
            continue
        yield index + 1, dict(zip(headers, cells, strict=True))


def parse_markdown_table(text: str) -> list[dict[str, str]]:
    """读取所有合法表格行，保留单元格里的链接；新增列和列顺序不影响取值。"""
    return [row for _, row in _rows(text, [])]


def map_description_to_cwe(description: str, llm=None) -> str | None:
    """只提取明确且唯一的 CWE 编号；自然语言推断留给后续人工仲裁。"""
    del llm  # 接口兼容：此入口不依赖或调用 LLM。
    identifiers = {match.upper() for match in _CWE.findall(description)}
    return next(iter(identifiers)) if len(identifiers) == 1 else None


def _parts(value: str) -> list[str]:
    return sorted(
        {p.strip() for p in re.split(r"[\n,，;；、]+", _plain(value)) if p.strip()}
    )


def _url_repo(url: str) -> str | None:
    parsed = urlsplit(url)
    parts = parsed.path.strip("/").split("/")
    if (
        parsed.hostname in {"gitee.com", "github.com", "gitcode.com"}
        and len(parts) >= 2
        and parts[0].casefold() == "openharmony"
    ):
        return parts[1].removesuffix(".git")
    return None


def _commit(urls: list[str], repo: str) -> str | None:
    commits = set()
    for url in urls:
        if _url_repo(url) != repo:
            continue
        path = urlsplit(url).path
        match = re.search(r"/(?:commit|commits)/([0-9a-fA-F]{40})(?:/|$)", path)
        if not match:
            return None  # 同仓仍有未解析的 PR/短哈希，不能挑一个提交代表全部修复。
        commits.add(match[1].lower())
    return next(iter(commits)) if len(commits) == 1 else None


@instrument("L5", "parse_advisories")
def parse_advisories(
    ctx: StepContext, root: Path, *, nvd_conn: sqlite3.Connection | None = None
) -> AdvisoryCorpus:
    """读取本地公告目录。完整 security checkout 优先使用中文目录，避免双语重复。

    ``synced_at`` 留空：读取本地文件不代表从上游同步，不能虚构同步时间。

    ``nvd_conn`` 是**可选**的 NVD 只读连接（见 ``nvd.py``）：公告正文一个字都
    不含 CWE（实测 225 条里 0 条），不给它这一列就只能恒为 None，下游 L7 的
    基准集会因此把全部目标判成标签不完整。缺省 None 时行为与接入前**逐字一致**
    ——不查、不填、不记任何降级，是否"没配"由调用方按自己的语义去报。
    """
    root = Path(root)
    if not root.is_dir():
        raise FileNotFoundError(f"公告目录不存在：{root}")
    if (root / "zh" / "security-disclosure").is_dir():
        root = root / "zh" / "security-disclosure"
    files = sorted(root.rglob("*.md"))
    if not files:
        raise ValueError(f"公告目录中没有 Markdown 文件：{root}")
    diagnostics = _Diagnostics()
    file_hashes: dict[str, str] = {}
    targets: dict[tuple[str, str], SecurityTarget] = {}
    with ctx.step_scope("L5", "parse_advisories"):
        for path in files:
            source = path.relative_to(root).as_posix()
            warnings: list[str] = []
            try:
                raw = path.read_bytes()
                file_hashes[source] = hashlib.sha256(raw).hexdigest()
                text = raw.decode("utf-8-sig")
            except (OSError, UnicodeError) as exc:
                diagnostics.parse_warnings.append(f"{source}: {exc}")
                continue
            for line, row in _rows(text, warnings):
                _collect(
                    row,
                    f"{source}:{line}",
                    source,
                    ctx,
                    diagnostics,
                    targets,
                    nvd_conn,
                )
            diagnostics.parse_warnings.extend(
                f"{source}:{warning}" for warning in warnings
            )
        if not targets:
            diagnostics.parse_warnings.append(
                "No usable CVE targets found in advisory corpus"
            )
        for warning in diagnostics.parse_warnings:
            ctx.degradations.record(
                error=warning,
                fallback="advisory_incomplete",
                impact="公告数据不完整；目标清单不能代表完整覆盖，需人工核对原文",
            )
    return AdvisoryCorpus(
        targets=[targets[key] for key in sorted(targets)],
        files_scanned=len(files),
        file_hashes=file_hashes,
        parse_warnings=diagnostics.parse_warnings,
        skipped_without_cve=diagnostics.skipped_without_cve,
        skipped_third_party_rows=diagnostics.skipped_third_party_rows,
    )


def _resolve_cwe(
    row: dict[str, str],
    cve_id: str,
    location: str,
    ctx: StepContext,
    nvd_conn: sqlite3.Connection | None,
) -> tuple[str | None, str]:
    """定这条目标的 CWE 与它出自哪一级。**公告正文优先，NVD 次之。**

    与 ``cwe_arbiter.arbitrate`` 的四级口径一致，只是这里只有前两级能用：
    query tag 与 L3 建议都是按 finding 产生的，解析公告的阶段还看不到它们。

    拿不到就返回 None 并**留下一条具名降级**。"NVD 里没有这条 CVE" 与
    "我们根本没查" 在产物上长得一模一样，而 ``nvd.py`` 开篇点名要防的正是
    这件事，所以这里不容许静默留空。
    """
    from_advisory = map_description_to_cwe(
        _field(row, "cwe") or _field(row, "description")
    )
    if from_advisory is not None:
        return from_advisory, "advisory"
    if nvd_conn is None:
        return None, ""
    try:
        info = nvd_source.lookup_weakness(nvd_conn, cve_id)
    except sqlite3.Error as exc:
        ctx.degradations.record(
            error=f"{location}: {cve_id} 的 NVD 查询失败（{type(exc).__name__}: {exc}）",
            fallback=FALLBACK_NVD_TARGET_QUERY_FAILED,
            impact="该目标没有 CWE 标签；L7 基准集会判为标签不完整而拒收",
        )
        return None, ""
    if not info.known_cve:
        ctx.degradations.record(
            error=f"{location}: NVD 库中没有 {cve_id}",
            fallback=FALLBACK_NVD_TARGET_UNKNOWN,
            impact="该目标没有 CWE 标签；库的覆盖范围或 CVE 编号需人工核对",
        )
        return None, ""
    if info.ambiguous:
        # 连权威来源自己都给了不止一个 CWE——挑一个等于把不确定伪装成确定。
        ctx.degradations.record(
            error=f"{location}: {cve_id} 在 NVD 中有多个 CWE {list(info.cwe_ids)}",
            fallback=FALLBACK_NVD_TARGET_AMBIGUOUS,
            impact="上游判定本身不唯一，该目标不采用 NVD 的 CWE，保持未知",
        )
        return None, ""
    if not info.cwe_ids:
        # 有记录、不歧义，但一个有效 CWE 都没有：NVD 对"没有信息"会给
        # NVD-CWE-noinfo 这类占位符，它不是分类结果（见 nvd.py 纪律③）。
        ctx.degradations.record(
            error=f"{location}: {cve_id} 在 NVD 中无有效 CWE"
            + (f"，只有占位值 {list(info.placeholders)}" if info.placeholders else ""),
            fallback=FALLBACK_NVD_TARGET_NO_CWE,
            impact="上游明确表示没有分类信息，该目标保持未知（占位符不当 CWE 用）",
        )
        return None, ""
    return info.cwe_ids[0], "nvd"


def _collect(
    row: dict[str, str],
    location: str,
    source: str,
    ctx: StepContext,
    corpus: _Diagnostics,
    targets: dict[tuple[str, str], SecurityTarget],
    nvd_conn: sqlite3.Connection | None = None,
) -> None:
    # 无描述列的三方表格独立成节，有些行甚至没有仓库列。
    is_third_party = any(
        _header(k) in {"受影响的openharmony版本", "affectedopenharmonyversions"}
        for k in row
    )
    if is_third_party and not ctx.cfg.l5.enable_third_party_scan:
        corpus.skipped_third_party_rows += 1
        return
    if not _field(row, "versions") and not _field(row, "repo"):
        return  # README 导航等无关表格
    cves = sorted({c.upper() for c in _CVE.findall(_plain(_field(row, "cve")))})
    if not cves:
        corpus.skipped_without_cve += 1
        corpus.parse_warnings.append(
            f"{location}: no explicit CVE identifier; row skipped"
        )
        return
    urls = sorted(set(_URL.findall(unescape(_field(row, "fix")))))
    repos = _parts(_field(row, "repo"))
    if not repos and is_third_party:
        repos = sorted({repo for url in urls if (repo := _url_repo(url))})
    versions = _parts(_field(row, "versions"))
    if (
        not repos
        or not versions
        or any(not re.fullmatch(r"[\w][\w.-]*", repo, flags=re.ASCII) for repo in repos)
    ):
        corpus.parse_warnings.append(
            f"{location}: missing/invalid repository or affected versions; row skipped"
        )
        return
    if len(cves) != 1:
        corpus.parse_warnings.append(
            f"{location}: multiple CVEs in one row; association requires review, row skipped"
        )
        return
    cvss = None
    raw_score = _plain(_field(row, "cvss"))
    if raw_score and raw_score.casefold() not in {"na", "n/a", "-"}:
        try:
            cvss = float(raw_score)
            if not math.isfinite(cvss) or not 0 <= cvss <= 10:
                raise ValueError("CVSS out of range")
        except ValueError:
            cvss = None
            corpus.parse_warnings.append(
                f"{location}: invalid CVSS score {raw_score!r}; left unknown"
            )
    if not urls:
        corpus.parse_warnings.append(
            f"{location}: no repair URL; fix_commit left unknown"
        )
    cwe, cwe_source = _resolve_cwe(row, cves[0], location, ctx, nvd_conn)
    for repo in repos:
        target = SecurityTarget(
            cve_id=cves[0],
            repo=repo,
            cvss=cvss,
            affected_versions=versions,
            description=_plain(_field(row, "description")),
            component=_plain(_field(row, "component")),
            cwe=cwe,
            cwe_source=cwe_source,
            fix_urls=urls,
            advisory_files=[source],
            fix_commit=_commit(urls, repo),
        )
        key = (target.cve_id, repo)
        if key not in targets:
            targets[key] = target
            continue
        existing = targets[key]
        updates = {}
        for field in ("affected_versions", "fix_urls", "advisory_files"):
            updates[field] = sorted(
                set(getattr(existing, field) + getattr(target, field))
            )
        for field in ("cvss", "cwe"):
            old, new = getattr(existing, field), getattr(target, field)
            if old is not None and new is not None and old != new:
                corpus.parse_warnings.append(
                    f"{location}: conflicting {field} for {key}; retaining first value"
                )
            elif old is None:
                updates[field] = new
                if field == "cwe":
                    # 来源必须跟着值一起走：补上了值却留着旧来源，等于谎报出处。
                    updates["cwe_source"] = target.cwe_source
        updates["fix_commit"] = _commit(updates["fix_urls"], repo)
        targets[key] = existing.model_copy(update=updates)
