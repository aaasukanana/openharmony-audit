"""Prompt 组装。

第一性：``path_funcs`` 里的每个函数必须是<b>完整函数体</b>。
LLM 判断"输入能否从 source 走到 sink"靠的就是这些中间函数的完整逻辑，
截断会直接导致误判，而且从输出上看不出来。
"""

from __future__ import annotations

from ohos_audit.core import Config, ContextBundle, Finding, estimate_tokens

from .schema import PromptPackage

SYSTEM = """你是一名 OpenHarmony 系统的安全审计员。判断一条静态分析告警是否为真漏洞。

规则：
- 推理必须落到具体代码行。引用某处校验时必须给出 file:line。
- 不要凭印象断言"这里有校验"——找不到就说明找不到。
- 若 source 与 sink 均为函数入口且无跨过程路径，应检查给出的调用方；没有调用方证据时，不能把裸参数解引用当成已证实漏洞。
- 不得把未给出的调用方或外部可达性当成事实。"""

TEMPLATE = """[漏洞类型] {cwe}
[检测规则] {semantics}
[分析档位] {tier}{path_note}

[污点路径]
{path}

[相关源码]
{source_context}

[问题]
1. 恶意输入能否真的从 source 到达 sink？中间有哪些校验会拦住它？
2. 触发需要什么前置条件？在真实运行环境下是否可满足？
3. 如果这是误报，具体是哪一行阻断的？若只有参数解引用且缺调用方证据，应说明可达性未知。

confidence 必须表示“这是可由外部输入触发的真实漏洞”的概率：0.0 表示可证伪或仅为缺少调用方证据的参数解引用，1.0 表示有完整可达路径及影响证据。不得把“确信是误报”的把握度填成高 confidence。缺少调用方或运行时证据时保留为待核实，不要编造。
以 JSON 回答：confidence / reasoning / blocking_evidence /
preconditions / suggested_cwe。"""

# ============================================================ SA 结构化模式
#
# SA-001 / SA-002 是<b>结构性告警</b>，不做 source→sink 污点判定：
#   · SA-001 报"整个 Stub 类内无调用方权限校验"（class 级）
#   · SA-002 报"入口与处理函数两级无校验，该处理函数调用了服务接口操作"（handler 级）
# 这类 finding 的 ``path`` 是空的（SARIF 无 codeFlows），照搬 IPC 的
# "输入能否从 source 到 sink"提问，模型无路径可判、只会乱答。
#
# —— 2026-10-02 四仓联合库实测校准（ability_ability_runtime 等）──────────
# SA-001 命中 14、SA-002 命中 115。逐条对回源码发现三分之二是<b>回调型
# Stub</b>（SoftBusClientStub 的 OnDeviceFound*/OnChannelOpened* 一族、
# connect_callback / data_ability_observer / continuation_scheduler 等），
# 它们只是把系统通知转给本进程监听器，不是"低权限应用可直接打的特权入口"。
# 而真入口类（AbilityManagerStub / DataObsManagerStub 等）的 OnRemoteRequest
# 确实类内无校验，属真嫌疑。
#
# 所以 SA 模式的三问对准这三个实测暴露的判据：
#   ① 服务型 vs 回调型 —— 排除占六成以上的纯回调误报
#   ② 链路上深层（此 Stub 之下）是否真有 unseen 兜底校验 —— 判真嫌疑起点
#   ③ 该特权操作能否被低权限应用伪造调用方身份而触达
SA_SYSTEM = """你是一名 OpenHarmony 系统的安全审计员。判断一条<b>结构化</b>静态分析
告警（Stub 类缺权限校验/SA 中继）是否为真漏洞。

规则：
- 推理必须落到具体代码行。引用某处校验时必须给出 file:line。
- 不要凭印象断言"这里有校验"——找不到就说明找不到。
- 区分"回调型"与"服务型"Stub，这是本类告警最大的误报源。"""

SA_TEMPLATE = """[漏洞类型] {cwe}
[检测规则] {semantics}
[分析档位] {tier}

[Stub 类 / 处理函数]
{stub_desc}

[相关源码]
{source_context}

[问题]
1. 这个 Stub / 处理函数是<b>服务型</b>还是<b>回调型</b>？
   - 服务型：处理外部 IPC 请求，执行会落到进程外/系统状态上的特权操作（写文件、
     改系统设置、启动/杀进程、读写他人数据……）→ 是潜在的真入口
   - 回调型：只是把系统/对端推送的通知转给本进程内的监听器（各种 `On*`、
     *Callback*、*Observer*、*Receiver* 一族，如 `OnChannelOpened`）→ 不是缺校验
2. 链路深处（此 Stub 之下，比如能力层/系统进程里）是否已有<b>此文件看不到的</b>
   调用方身份校验？给出 file:line。
3. 若确为服务型且无深层校验：该特权操作能否被低权限应用伪造调用方身份而触达？
   触发需要什么前置条件（需要系统 SA 句柄？还是任何 app 都能拿到）？
4. 判定这个处理函数执行的特权级 operation_level，取值四选一：
   - `high_privilege`：会改动系统/他人状态的特权操作（启动/杀进程、卸载应用、
     锁/启动任务、写他人数据、开放系统能力……）
   - `low_risk`：仅自读自写或单例查询（Get*/Query/Register/建议类），无进程外副作用
   - `callback`：仅把系统/对端通知转给本进程监听器（On*/Callback/Observer/Receiver）
   - `unknown`：从这段代码无法判断
   这一步是裁剪的关键 —— 它决定这条 SA 告警该保还是该压。

confidence 表示“这是可被低权限调用者触发的真实越权漏洞”的概率，不是推理结论的确信度。回调、只有本进程访问、或缺少可达性证据时不能给高分。
以 JSON 回答：confidence / reasoning / blocking_evidence /
preconditions / suggested_cwe / operation_level。"""


def render_path(finding: Finding) -> str:
    """把污点路径渲染成缩进列表。

    path 为空时至少给出 source→sink 两端 —— 少了 sink 的位置，
    模型就没法回答"具体是哪一行阻断的"。
    """
    locs = list(finding.path) or [finding.source, finding.sink]
    if len(locs) == 1:
        locs.append(finding.sink)

    lines: list[str] = []
    for i, loc in enumerate(locs):
        tag = "source" if i == 0 else "sink  " if i == len(locs) - 1 else "   →  "
        suffix = f"  # {loc.code}" if loc.code else ""
        lines.append(f"  {tag} {loc.file}:{loc.line}{suffix}")
    return "\n".join(lines)


def render_source(bundle: ContextBundle) -> str:
    parts = list(bundle.path_funcs)
    if bundle.neighbors:
        parts.extend(["// ── 邻近调用方/被调方（仅作可达性证据）", *bundle.neighbors])
    return "\n\n".join(parts) if parts else "(无)"


#: 结构性告警的 query_id（规则级，跨 L2/L3 的稳定契约）。
#: 注意 SA-001 的 query_id 是 ``cpp/ohos/ipc-missing-permission-check``——
#: 它不含 ``sa`` 字样，但语义是"缺权限校验"（结构性），不能靠名字猜。
#: 显式列举，宁可漏引也绝不靠启发式（启发式会把 query_id 改个名就悄悄错号）。
_STRUCTURAL_QUERY_IDS: frozenset[str] = frozenset(
    {
        "cpp/ohos/ipc-missing-permission-check",        # OHOS-SA-001
        "cpp/ohos/sa-relay-without-caller-check",       # OHOS-SA-002
    }
)


def _is_structural(finding: Finding) -> bool:
    """SA 系列是结构性告警（无 source→sink 污点路径），走 SA 模板。

    用显式的 query_id 白名单而不是启发式前缀匹配：
      · query_id 是跨 L2/L3 的稳定契约（cpp/ohos/ipc-... / sa-...）
      · pattern_id（OHOS-SA-001）只是 L2 内部代号，早期数据里可能会出现
      · 启发式（猜 "sa" 字样）会把 SA-001（query_id 里没有 sa）误判成 IPC
    """
    qid = (finding.query_id or "").lower()
    if qid in _STRUCTURAL_QUERY_IDS or "/sa-" in qid or "-sa-" in qid:
        return True
    # 老数据只带 pattern_id（OHOS-SA-xxx）时的兜底
    return qid.startswith("ohos-sa-") or "ohos-sa-" in qid


def _sa_stub_desc(finding: Finding) -> str:
    """渲染 SA 告警的"类/处理函数"描述，替代 IPC 的污点路径段。

    SA finding 的 path 常为空，靠 source/sink 两端给出 Stub 类与 handler 的位置。
    SA-001 两端是同一点（sink=入口），SA-002 两端是入口→处理函数。
    """
    locs = list(finding.path) or [finding.source, finding.sink]
    if len(locs) == 1:
        locs.append(finding.sink)
    lines: list[str] = []
    for i, loc in enumerate(locs):
        tag = "入口/请求" if i == 0 else ("处理函数" if i == len(locs) - 1 else "   →  ")
        suffix = f"  # {loc.code}" if loc.code else ""
        lines.append(f"  {tag} {loc.file}:{loc.line}{suffix}")
    return "\n".join(lines)


def build_prompt(
    finding: Finding,
    bundle: ContextBundle,
    semantics: str,
    cfg: Config,
) -> PromptPackage:
    """组装一条判定 prompt。

    按规则类型分派：
      · SA（结构性）→ SA_STRUCT 模式，问"服务型还是回调型 / 深层校验 / 可触达性"
      · IPC（数据流）→ 原 IPC 模板，问"source→sink 是否可达"

    超 token 预算时不截断 —— 截断会让判定质量静默崩坏，
    改为标记 ``truncated``，由调用方降级为 uncertain 交人工。
    """
    if _is_structural(finding):
        system = SA_SYSTEM
        user = SA_TEMPLATE.format(
            cwe=finding.cwe,
            semantics=semantics,
            tier=finding.tier,
            stub_desc=_sa_stub_desc(finding),
            source_context=render_source(bundle),
        )
    else:
        path_note = (
            ""
            if finding.path_complete
            else (
                "\n[注意] 本条来自免构建提取，跨过程路径可能不完整，请谨慎判断。"
                if finding.tier == "breadth"
                else "\n[注意] 本条没有完整数据流路径；位置查询不会自动产出路径，请结合源码判断。"
            )
        )
        system = SYSTEM
        user = TEMPLATE.format(
            cwe=finding.cwe,
            semantics=semantics,
            tier=finding.tier,
            path_note=path_note,
            path=render_path(finding),
            source_context=render_source(bundle),
        )
    tokens = estimate_tokens(system) + estimate_tokens(user)
    return PromptPackage(
        finding_id=finding.finding_id,
        system=system,
        user=user,
        token_estimate=tokens,
        truncated=tokens > cfg.l3.max_context_tokens,
    )
