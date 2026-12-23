"""L1 测试的公共夹具。

第一性：L1 的价值全在"能调外部工具"这件事上，而<b>工具不存在是常态</b>。
所以这里的夹具核心只有一个：一个能按脚本冒充 gn/ninja/codeql/semgrep 的 Runner。
有了它，降级链、缓存命中、compdb 校验这些最重要的性质全都能在
没有工具链的机器上测——评分机就是那台机器。
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from ohos_audit.core import (
    CommandResult,
    Config,
    RunContext,
    StepContext,
    Workspace,
)


class FakeRunner:
    """按工具名分派的假 Runner。

    ``present`` 决定 ``which`` 认哪些工具；``responses`` 决定每个工具
    被调用时返回什么。两者分开，是因为「工具有没有装」与
    「工具跑了成不成」在降级链里是两件不同的事。

    ``on_run`` 可以<b>返回</b>一个 ``CommandResult`` 来按 argv 逐条作答
    （见 ``FakeGit``），返回 ``None`` 则退回 ``responses``——这样"按工具名"
    和"按完整命令行"两种粒度可以共存，不必各写一个 Runner。
    """

    def __init__(
        self,
        *,
        present: set[str] | None = None,
        responses: dict[str, CommandResult] | None = None,
        on_run=None,  # type: ignore[assignment]  # 可选副作用：造出 compdb 文件
    ) -> None:
        self.present = set(present or set())
        self.responses = responses or {}
        self.on_run = on_run
        self.calls: list[tuple[str, ...]] = []
        #: 与 ``calls`` 一一对应，另记工作目录。
        #:
        #: 第一性：构建"在哪个目录里跑的"和"跑了什么命令"是两件事，
        #: 而构建读错目录正是本层最贵的错——产物齐全、命令正确、
        #: 只是内容来自另一份代码。只记 argv 的话，这类错误测不出来。
        self.invocations: list[tuple[tuple[str, ...], str | None]] = []

    def which(self, name: str) -> str | None:
        return f"/fake/bin/{name}" if name in self.present else None

    def run(self, argv, *, cwd=None, timeout=None, env=None) -> CommandResult:  # noqa: ANN001
        argv = tuple(str(a) for a in argv)
        self.calls.append(argv)
        self.invocations.append((argv, str(cwd) if cwd else None))
        tool = argv[0] if argv else ""
        if tool not in self.present:
            return CommandResult(argv=argv, missing=True)
        if self.on_run is not None:
            override = self.on_run(argv)
            if override is not None:
                return override
        return self.responses.get(
            tool, CommandResult(argv=argv, returncode=0, stdout="")
        )


class FakeGit:
    """按目录回答 git 查询的桩：这个工作树停在哪、干不干净。

    ``trees`` 是 ``目录 → (HEAD, 是否有未提交修改)``。一个桩答多个目录是
    刻意的：差分验证的两次构建本来就在<b>两个不同的快照目录</b>里，
    桩若只认一个目录，就测不出"两次构建读的是不是同一个地方"，
    而那恰恰是要防的事。

    三条查询分开作答，是因为它们对应三种不同的处置：
    提交对不上 = 硬失败；解析不出来 = 证明不了；工作树脏 = 证明不了。
    一个只会回 YES 的桩，一条都测不出来。
    """

    def __init__(self, trees: dict[str, tuple[str, bool]]) -> None:
        self.trees = {str(Path(k)): v for k, v in trees.items()}
        self.queries: list[tuple[str, ...]] = []

    def __call__(self, argv: tuple[str, ...]) -> CommandResult | None:
        if not argv or argv[0] != "git":
            return None
        self.queries.append(argv)
        root = argv[2] if len(argv) > 2 and argv[1] == "-C" else ""
        if root not in self.trees:
            return CommandResult(
                argv=argv, returncode=128, stderr=f"fatal: not a git repository: {root}"
            )
        head, dirty = self.trees[root]
        rest = argv[3:]
        if rest == ("rev-parse", "HEAD"):
            return CommandResult(argv=argv, returncode=0, stdout=f"{head}\n")
        if rest[:2] == ("rev-parse", "--verify"):
            spec = rest[2].removesuffix("^{commit}") if len(rest) > 2 else ""
            # 符号名要在这个目录里解析，而不是原样回给调用方：``verify_checkout``
            # 比的是"解析出来的提交"，就是靠这一步把 ``HEAD``、``HEAD~1``
            # 这类名字变成具体提交的。桩若原样回 ``HEAD``，那么"目录停在
            # HEAD"会被判成不一致——桩会把每一次正确都答成错误。
            if spec == "HEAD":
                resolved = head
            elif spec == "HEAD~1":
                # 一个确定与 head 不同的值：它代表"目录里放的是 HEAD，
                # 而不是 HEAD~1 的代码"，于是正确地判为不一致。
                resolved = f"{head}^{~1}"
            else:
                # 完整 sha 解析成它自己 —— 也就是"这个提交在这个仓库里存在"。
                resolved = spec
            return CommandResult(argv=argv, returncode=0, stdout=f"{resolved}\n")
        if rest == ("status", "--porcelain"):
            return CommandResult(
                argv=argv, returncode=0, stdout=" M src/session.cpp\n" if dirty else ""
            )
        return CommandResult(argv=argv, returncode=129, stderr="unsupported")


def write_compdb(path: Path, *, entries: int = 2) -> Path:
    """造一个像样的编译数据库。``entries=0`` 用来测"空库必须被拒"。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            [
                {
                    "directory": str(path.parent),
                    "file": f"{path.parent}/src/file{i}.cpp",
                    "command": f"clang++ -std=c++17 -c src/file{i}.cpp",
                }
                for i in range(entries)
            ]
        ),
        encoding="utf-8",
    )
    return path


@pytest.fixture
def ws(tmp_path: Path) -> Workspace:
    return Workspace.create(tmp_path, run_id="l1-test")


@pytest.fixture
def cfg() -> Config:
    """测试配置。

    ``product_name`` <b>显式</b>给值，不吃生产的默认值：生产默认已故意
    留空（``L1Config`` 的注释说明了为什么没有安全默认值），而精度档在
    空值下会被 ``build_precision`` 的产品名闸门直接判失败。测试要验的是
    构建机制本身，不是"没配产品名会怎样"——那一条由它自己的用例守着。
    """
    config = Config()
    config.l1.product_name = "ohos-sdk"
    return config


@pytest.fixture
def ctx(cfg: Config, ws: Workspace) -> StepContext:
    run = RunContext(repos=["communication_dsoftbus"], targets=["arm64"])
    return StepContext.create(cfg, run, ws)


@pytest.fixture
def repo_root(ws: Workspace) -> Path:
    """一个最小的仓库目录，含一个可被 csrc 定位的函数。"""
    root = ws.repos / "communication_dsoftbus"
    src = root / "src"
    src.mkdir(parents=True)
    (src / "session.cpp").write_text(
        """#include "session.h"

namespace OHOS {
int32_t Session::Handle(const std::u16string &name)
{
    char buffer[64];
    if (name.empty()) {
        return ERR_INVALID_PARAM;
    }
    memcpy(buffer, name.data(), name.size());
    return SendMessage(buffer);
}
} // namespace OHOS
""",
        encoding="utf-8",
    )
    return root
