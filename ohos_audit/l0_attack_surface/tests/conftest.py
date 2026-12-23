"""L0 测试的公共夹具。

第一性：这一层的测试必须在<b>没有 CodeQL、没有 LLM、没有真实仓库</b>
的机器上全绿——评分机就是那台机器。所以夹具只做两件事：
造一个合成仓库、造一个假 Runner。
"""

from __future__ import annotations

from pathlib import Path

import pytest

from ohos_audit.core import (
    CommandResult,
    Config,
    RunContext,
    StepContext,
    Workspace,
)

#: 一份形态真实的 SA stub。形态取自 communication_dsoftbus 的
#: ``softbus_client_stub.cpp``（公开源码的公开结构，非抄录）。
STUB_SOURCE = """#include "softbus_client_stub.h"

namespace OHOS {
class SoftbusClientStub : public IRemoteStub<ISoftbusClient> {
public:
    int32_t OnRemoteRequest(uint32_t code, MessageParcel &data,
                            MessageParcel &reply, MessageOption &option) override
    {
        switch (code) {
            case OPEN_SESSION: {
                std::u16string name = data.ReadString();
                IPCSkeleton::GetCallingTokenID();
                reply.WriteInt32(OpenSession(name));
                break;
            }
            case 0x12: {
                (void)data.ReadInt32();
                SendMessage(data);
                break;
            }
            default:
                return IPCObjectStub::OnRemoteRequest(code, data, reply, option);
        }
        return ERR_NONE;
    }
private:
    int32_t OpenSession(const std::u16string &name);
};
} // namespace OHOS
"""

IDL_SOURCE = """package OHOS.ISoftbusClient;

interface ISoftbusClient {
    void OpenSession([in] String name);
    int SendMessage([in] int32_t code);
}
"""


class FakeRunner:
    """按预置脚本返回结果的 Runner。

    第一性：``CommandRunner`` 协议就是为了这个才存在的——
    没有它，L0/L1 的测试要么必须真装 CodeQL，要么就干脆没人写。
    """

    def __init__(
        self,
        *,
        present: set[str] | None = None,
        responses: dict[str, CommandResult] | None = None,
        default: CommandResult | None = None,
    ) -> None:
        self.present = set(present or set())
        self.responses = responses or {}
        self.default = default or CommandResult(argv=(), missing=True)
        self.calls: list[tuple[str, ...]] = []

    def which(self, name: str) -> str | None:
        return f"/fake/bin/{name}" if name in self.present else None

    def run(self, argv, *, cwd=None, timeout=None, env=None) -> CommandResult:  # noqa: ANN001
        argv = tuple(str(a) for a in argv)
        self.calls.append(argv)
        if argv and argv[0] not in self.present:
            return CommandResult(argv=argv, missing=True)
        reply = self.responses.get(argv[0] if argv else "")
        if reply is not None:
            return reply
        return self.default


# ============================================================ 目录与上下文


@pytest.fixture
def root(tmp_path: Path) -> Path:
    return tmp_path


@pytest.fixture
def ws(root: Path) -> Workspace:
    return Workspace.create(root, run_id="l0-test")


@pytest.fixture
def cfg() -> Config:
    return Config()


@pytest.fixture
def ctx(cfg: Config, ws: Workspace) -> StepContext:
    run = RunContext(repos=["communication_dsoftbus"], targets=["arm64"])
    return StepContext.create(cfg, run, ws)


@pytest.fixture
def stub_repo(ws: Workspace) -> Path:
    """在 ``ws.repos/<repo>`` 下摆一个最小的 SA 仓库。

    同时含 ``.idl`` 与 ``*_stub.cpp``：两个来源<b>刻意不去重合并</b>，
    所以夹具里必须两条都有，否则测不出"合并"这个错误。
    """
    repo = ws.repos / "communication_dsoftbus"
    (repo / "interfaces").mkdir(parents=True)
    (repo / "interfaces" / "softbus_client_stub.cpp").write_text(
        STUB_SOURCE, encoding="utf-8"
    )
    (repo / "interfaces" / "ISoftbusClient.idl").write_text(
        IDL_SOURCE, encoding="utf-8"
    )
    return repo
