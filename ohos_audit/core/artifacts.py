"""产物仓库与运行目录布局。

第一性：八层都会产出大对象（CodeQL 数据库数 GB、PoC 源码、sanitizer 日志），
而流水线状态里只放引用。这个文件把"东西放哪"和"怎么取回来"一次性定死，
八层不再各自管路径——否则最后没人说得清某个产物是哪次跑出来的。

三条设计约束，每一条都对应一个具体的失败模式：

1. **内容寻址**（``kind/<sha256>``）
   → 重跑天然增量。同内容自动去重，不需要任何"是否已存在"的判断逻辑。

2. **原子写入**（临时文件 + ``os.replace``）
   → 崩在半途不会留下半个产物。非原子写会产生"文件存在但内容截断"，
     而缓存命中只看文件是否存在——于是下一次跑会静默使用损坏的数据。

3. **自描述头部**（JSON 产物带 ``_model`` 字段）
   → 契约漂移时立刻报 SchemaMismatch，而不是让下游拿到形状不对的字典。
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Generic, NamedTuple, TypeVar

from pydantic import BaseModel

from .errors import ArtifactError, ArtifactNotFound, SchemaMismatch

T = TypeVar("T", bound=BaseModel)


class Memoized(NamedTuple, Generic[T]):
    """``memoize`` 的返回。

    用 NamedTuple 而不是裸元组：调用方可以 ``m.value`` / ``m.ref`` / ``m.hit``
    按名字取，也可以解包。前者在签名里就能读出语义。
    """

    value: T
    ref: str
    hit: bool

#: 引用路径的哈希长度。16 hex = 64 bit，对单次项目规模的产物量足够避碰，
#: 又比 64 位短得多，便于在日志和报告里肉眼辨认。
_HASH_LEN = 16


class Workspace:
    """一次运行的目录布局。

    第一性：目录布局必须是<b>集中定义</b>的。
    散落在八层里的 ``Path(...) / "output"`` 拼装，在需要换盘符、
    做清理、或者排查"这个文件谁写的"时全部变成负担。
    """

    def __init__(self, root: Path, run_id: str) -> None:
        self.root = Path(root).resolve()
        self.run_id = run_id

    # ---------------------------------------------------------- 布局

    @property
    def run_dir(self) -> Path:
        return self.root / "runs" / self.run_id

    @property
    def artifacts(self) -> Path:
        return self.run_dir / "artifacts"

    @property
    def logs(self) -> Path:
        return self.run_dir / "logs"

    @property
    def reports(self) -> Path:
        return self.run_dir / "reports"

    @property
    def cache(self) -> Path:
        return self.root / ".cache"

    @property
    def snapshots(self) -> Path:
        return self.root / "snapshots"

    @property
    def repos(self) -> Path:
        return self.root / "repos"

    # ---------------------------------------------------------- 构造

    @classmethod
    def create(cls, root: str | Path, run_id: str | None = None) -> Workspace:
        """建好目录并返回。

        ``run_id`` 默认按 UTC 时间戳生成——<b>刻意不用本地时间</b>，
        因为跑批常跨时区协作，本地时间会造成排序错乱。
        """
        if run_id is None:
            run_id = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        ws = cls(Path(root), run_id)
        for d in (
            ws.run_dir,
            ws.artifacts,
            ws.logs,
            ws.reports,
            ws.cache,
            ws.snapshots,
            ws.repos,
        ):
            d.mkdir(parents=True, exist_ok=True)
        return ws


#: CodeQL 数据库的根目录名。**跨层契约**，见 :func:`codeql_db_path`。
DB_DIRNAME = "codeql_db"

#: 编译数据库的根目录名。**跨层契约**，见 :func:`compdb_path`。
COMPDB_DIRNAME = "compdb"


#: 默认分析语言。取 cpp 是因为本项目的主战场是 C/C++ 系统代码；
#: JS/TS（ArkTS）是后加的第二种语言，必须显式指定。
DEFAULT_LANGUAGE = "cpp"


def codeql_db_path(
    root: str | Path, repo: str, commit: str, language: str = DEFAULT_LANGUAGE
) -> Path:
    """CodeQL 数据库目录：``<root>/codeql_db/<repo>__<commit>[__<lang>]/``。

    语言维度只对<b>非默认语言</b>追加后缀，理由有二：
      ① 向后兼容：C++ 是本项目的既有全部库与测试的路径，
         给默认语言改名会让已有的 L1 产物目录全部找不到；
      ② 真正的必要性在<b>多语言同仓</b>：一个仓同时有 C++ 与 ArkTS 源码时，
        两条分析各自的库必须落在不同目录，否则后建的会 ``--overwrite``
        掉先建的，表现为"某一语言查出来零命中"——与"该语言代码干净"无法区分。

    第一性：这是一个<b>跨层契约</b>，不是某一层的实现细节——L1 建库写它、
    L2 分析读它、L4 的 ``context._compdb_entry`` 按它 glob。三方各拼一次
    路径，迟早会有一处对不上，而对不上的表现是"构建成功但分析找不到库"：
    零命中，且与"代码干净"在产物上无法区分。

    此前正是如此：L1 用 ``workspace.root`` + 完整 commit，L2 用
    ``cfg.paths.data_root`` + ``commit[:12]``，两者<b>永远指向不同目录</b>
    （测试环境下前者是绝对的 tmp 路径，后者是相对的 ``./data``）。
    所以路径只能有一份定义，就是这里。

    ``commit`` 原样使用，**不截断**。截断过（12 位）的后果是同一仓库的
    同一个提交在两个目录里各建一次库，而 L1 的 compdb 查找
    （``context._compdb_entry`` 按 ``<repo>__*`` 通配）会因此命中两个候选
    并放弃——静默地拿不到编译参数。

    不读 ``cfg``：``Workspace.root`` 才是运行目录的唯一权威，它在构造时
    就 ``resolve()`` 过；``cfg.paths.data_root`` 可能是一个相对路径
    （默认 ``./data``），直接拼出来的路径会随进程 cwd 漂移。
    """
    name = f"{repo}__{commit}"
    if language and language != DEFAULT_LANGUAGE:
        name = f"{name}__{language}"
    return Path(root) / DB_DIRNAME / name


def compdb_path(
    root: str | Path, repo: str, commit: str, language: str = DEFAULT_LANGUAGE
) -> Path:
    """编译数据库所在目录：``<root>/compdb/<repo>__<commit>[__<lang>]/``。

    第一性：**compdb 与 CodeQL 库是两个产物，有两个主人，必须分开放。**
    compdb 是 L1 那次真实构建的产物（L4 用它编 PoC、L6 用它复验、
    clang-tidy 用它出种子）；CodeQL 库是本轮分析要用的中间物。
    此前两者挤在 ``codeql_db/<repo>__<commit>/`` 下，而 L2 建库前会
    ``rmtree`` 那个目录（``l2_dataflow.database.create_database``）——
    于是 **L1 写下的 compdb 被 L2 建库时顺手删掉**，L4 的
    ``_compdb_entry`` 再也找不到它，表现为"这个仓没有编译参数"，
    与"这个仓的构建本来就没产出参数"完全一样。

    名字沿用 ``<repo>__<commit>`` 同一套规则（含语言后缀的规则也一样），
    这样两类产物在目录列表里成对出现，人对得上。
    """
    name = f"{repo}__{commit}"
    if language and language != DEFAULT_LANGUAGE:
        name = f"{name}__{language}"
    return Path(root) / COMPDB_DIRNAME / name


class ArtifactStore:
    """内容寻址的产物仓库。"""

    def __init__(self, workspace: Workspace) -> None:
        self.ws = workspace
        self._root = workspace.artifacts
        self._root.mkdir(parents=True, exist_ok=True)

    # ============================================================ 写

    def put_json(self, obj: BaseModel, kind: str) -> str:
        """序列化一个 Pydantic 模型并落盘，返回 artifact_ref。

        产物带自描述头部，反序列化时能校验模型是否对得上。

        注意这里<b>不写时间戳</b>：时间戳会让每次写入的字节都不同，
        内容寻址立刻失效（同内容得到不同 ref，去重完全失效）。
        需要时间信息时看文件 mtime，或看 run_manifest。
        """
        payload = {
            "_model": type(obj).__name__,
            "_kind": kind,
            "data": obj.model_dump(mode="json"),
        }
        blob = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
        return self._write(blob, kind, suffix=".json")

    def put_bytes(self, data: bytes, kind: str, suffix: str = ".bin") -> str:
        """落盘原始字节（sanitizer 日志、补丁、构建产物等）。"""
        return self._write(data, kind, suffix=suffix)

    def publish_latest(self, ref: str, kind: str) -> str:
        """Atomically publish an auditable pointer and a cross-run copy."""
        path = self.path_of(ref)
        if not path.is_file():
            raise ArtifactNotFound(f"不能发布不存在的产物：{ref}")
        if Path(ref).parent.as_posix() != kind:
            raise ArtifactError(f"产物 {ref} 不属于 {kind}")
        index_ref = f"{kind}/latest.ref"
        _atomic_write_text(self.path_of(index_ref), ref)
        _atomic_write_bytes(self._published_path(kind), path.read_bytes())
        return index_ref

    def get_published_json(self, kind: str, model: type[T]) -> T | None:
        """Read the latest cross-run publication, or ``None`` before first publish."""
        path = self._published_path(kind)
        if not path.is_file():
            return None
        return _decode_json(path.read_bytes(), model, f"published:{kind}")

    def _published_path(self, kind: str) -> Path:
        root = (self.ws.cache / "published").resolve()
        candidate = (root / kind / "latest.json").resolve()
        if not candidate.is_relative_to(root):
            raise ArtifactError(f"发布类型越界：{kind}")
        return candidate

    def export(self, ref: str, destination: str | Path) -> Path:
        """Copy an artifact to a stable path inside this run, atomically."""
        target = Path(destination).resolve()
        if not target.is_relative_to(self.ws.run_dir):
            raise ArtifactError(f"导出路径越界：{target}")
        _atomic_write_bytes(target, self._read(ref))
        return target

    def _write(self, blob: bytes, kind: str, suffix: str) -> str:
        digest = hashlib.sha256(blob).hexdigest()[:_HASH_LEN]
        ref = f"{kind}/{digest}{suffix}"
        target = self._root / ref
        target.parent.mkdir(parents=True, exist_ok=True)

        if target.exists():
            # 内容寻址的特性：同名必同内容，直接返回，无需比对。
            return ref

        # 原子写：先写同目录下的临时文件，再 rename。
        # 必须同目录，否则跨设备 rename 会退化成非原子的 copy。
        fd, tmp_name = tempfile.mkstemp(dir=target.parent, suffix=".tmp")
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(blob)
                fh.flush()
                os.fsync(fh.fileno())  # 防掉电后文件存在但内容为空
            os.replace(tmp_name, target)
        except OSError as e:
            Path(tmp_name).unlink(missing_ok=True)
            raise ArtifactError(f"写入产物失败 {ref}: {e}") from e
        return ref

    # ============================================================ 读

    def get_json(self, ref: str, model: type[T]) -> T:
        """读回并校验模型。"""
        raw = self._read(ref)
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError as e:
            raise ArtifactError(f"产物不是合法 JSON：{ref}") from e

        written_model = payload.get("_model")
        if written_model and written_model != model.__name__:
            # 这是最需要显式报错的场景——静默返回会让下游拿着错误的形状继续跑
            raise SchemaMismatch(
                f"产物 {ref} 写入时是 {written_model}，"
                f"现在却按 {model.__name__} 读取。契约漂移了。"
            )
        try:
            return model.model_validate(payload["data"])
        except Exception as e:
            raise SchemaMismatch(f"产物 {ref} 反序列化失败：{e}") from e

    def get_bytes(self, ref: str) -> bytes:
        return self._read(ref)

    def get_text(self, ref: str) -> str:
        return self._read(ref).decode("utf-8", errors="replace")

    def _read(self, ref: str) -> bytes:
        path = self.path_of(ref)
        if not path.exists():
            raise ArtifactNotFound(
                f"产物不存在：{ref}\n"
                f"  查找路径：{path}\n"
                f"  常见原因：缓存 key 变了但状态里还留着旧引用，"
                f"或两次 run 之间 artifact root 被清空。"
            )
        return path.read_bytes()

    def path_of(self, ref: str) -> Path:
        """把引用解析成绝对路径。

        安全边界：引用来自我们自己的产物，但状态可能被外部修改，
        所以要挡住目录穿越。
        """
        candidate = (self._root / ref).resolve()
        if not candidate.is_relative_to(self._root):
            raise ArtifactError(f"引用越界：{ref}")
        return candidate

    def has(self, ref: str) -> bool:
        try:
            return self.path_of(ref).exists()
        except ArtifactError:
            return False

    # ============================================================ 缓存 key

    @staticmethod
    def key(**parts: Any) -> str:
        """构造统一的缓存 key。

        第一性：``tool_version`` 这类<b>会影响结果的工具版本号必须进 key</b>。
        不进的话，升级 CodeQL 之后会命中旧结果——"缓存命中了，
        但结果是上一个版本的"，这是最隐蔽的一类错误。

        做法是把所有值字符串化后按 key 排序拼接，避免字典顺序影响结果。
        """
        items = sorted((k, _stringify(v)) for k, v in parts.items())
        blob = "|".join(f"{k}={v}" for k, v in items)
        return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:_HASH_LEN]

    def memoize(
        self,
        *,
        kind: str,
        key: str,
        model: type[T],
        compute: Callable[[], T],
    ) -> Memoized[T]:
        """缓存命中的通用外壳。

        返回 ``Memoized(value, ref, hit)``——三个都要给：
          · ``value`` 是调用方真正要算的东西
          · ``ref`` 要放进 StepResult.artifacts，供下游按引用取
          · ``hit`` 要记进 metrics，否则无法判断缓存策略是否真的生效

        第一性：缓存 key 与产物 ref 是<b>两层不同的东西</b>。
        key 描述"在什么条件下算出来的"，ref 描述"算出来是什么"。
        把两者混为一谈，就没法在 key 变了但结果恰好相同时复用产物。
        """
        index_path = self._root / "_memo" / kind / f"{key}.ref"
        if index_path.exists():
            ref = index_path.read_text(encoding="utf-8").strip()
            if self.has(ref):
                return Memoized(self.get_json(ref, model), ref, True)

        result = compute()
        ref = self.put_json(result, kind)
        _atomic_write_text(index_path, ref)
        return Memoized(result, ref, False)

    # ============================================================ 维护

    def gc(self) -> tuple[int, int]:
        """清理未被任何 memo 索引引用的产物。返回 (删除数, 保留数)。

        第一性：内容寻址天然会产生大量孤儿——改了 prompt、
        重跑了一次，旧产物就再也没人引用。跑批几天后磁盘会满，
        而"磁盘满"是所有构建类故障里最难定位的一种。

        ``publish_latest`` 写的具名指针（``<kind>/latest.ref``）也算存活依据：
        它本身必须保留，且它指向的产物也必须保留。只看 ``_memo`` 会
        把回边要用的抑制表当垃圾删掉——删掉之后下一轮静默退回文献黑名单，
        又是一次"没有报错的功能失效"。
        """
        live: set[str] = set()
        for ref_file in self._root.rglob("*.ref"):
            ref = ref_file.read_text(encoding="utf-8").strip()
            if ref:
                live.add(ref)
            if "_memo" not in ref_file.parts:
                live.add(str(ref_file.relative_to(self._root)))

        removed = kept = 0
        for path in self._root.rglob("*"):
            if not path.is_file() or "_memo" in path.parts or path.suffix == ".ref":
                continue
            rel = path.relative_to(self._root).as_posix()
            if rel in live:
                kept += 1
            else:
                path.unlink()
                removed += 1
        return removed, kept


# ============================================================ 内部工具


def _stringify(value: Any) -> str:
    """把任意值稳定地字符串化，用于缓存 key。

    容器类型排序后拼接，保证 ``["a","b"]`` 与 ``["b","a"]`` 得到同一个 key
    ——对 sanitizers / instrument 这类集合语义的参数，顺序不应该影响缓存。
    """
    if isinstance(value, (list, tuple, set, frozenset)):
        return "[" + ",".join(sorted(_stringify(v) for v in value)) + "]"
    if isinstance(value, dict):
        return (
            "{"
            + ",".join(f"{k}:{_stringify(v)}" for k, v in sorted(value.items()))
            + "}"
        )
    return str(value)


def _decode_json(raw: bytes, model: type[T], source: str) -> T:
    """Decode one self-describing JSON artifact outside the current run store."""
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as e:
        raise ArtifactError(f"产物不是合法 JSON：{source}") from e
    written_model = payload.get("_model")
    if written_model and written_model != model.__name__:
        raise SchemaMismatch(
            f"产物 {source} 写入时是 {written_model}，"
            f"现在却按 {model.__name__} 读取。契约漂移了。"
        )
    try:
        return model.model_validate(payload["data"])
    except Exception as e:
        raise SchemaMismatch(f"产物 {source} 反序列化失败：{e}") from e


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        Path(tmp).replace(path)
    except OSError:
        Path(tmp).unlink(missing_ok=True)
        raise


def _atomic_write_text(path: Path, text: str) -> None:
    # 文本一律经 bytes 写手落盘：它多做一次 fsync。发布指针（``published/*``、
    # ``latest.ref``）是**承重**数据，断电丢掉指针等于下游静默取不到表。
    _atomic_write_bytes(path, text.encode("utf-8"))


def clear_cache(root: str | Path) -> None:
    """删除整个缓存根目录。给 CLI 的 ``--no-cache`` 用。"""
    shutil.rmtree(Path(root) / ".cache", ignore_errors=True)
