"""LLM 生成触发代码（通道 B）。"""

from __future__ import annotations

from ohos_audit.core import ContextBundle, Finding, LLMClient, StepContext, instrument

from ..impact import IMPACT_FORMAT_HINT, IMPACT_HINTS, IMPACT_MARKER, impact_kind
from ..schema import PoCDraft, PoCSource
from .instrument import forbid_sink_mock

#: CWE → 缺陷语义。只描述"缺什么校验"，不描述怎么利用。
CWE_SEMANTICS: dict[str, str] = {
    "CWE-862": "缺少授权校验：特权操作未验证调用方身份",
    "CWE-863": "授权校验不正确，可被绕过",
    "CWE-306": "关键功能缺少认证",
    "CWE-284": "访问控制策略不当",
    "CWE-639": "越权访问他人资源（IDOR）",
    "CWE-22": "路径穿越：未约束用户可控路径",
    "CWE-78": "命令注入",
    "CWE-89": "SQL 注入",
    "CWE-94": "代码注入",
    "CWE-200": "敏感信息暴露",
    "CWE-20": "观察者注册缺少按调用方身份的数量上限，可能造成资源耗尽",
    "CWE-281": "按消息提供的 token ID 查询敏感权限状态，缺少调用方身份与权限校验",
}

PROMPT = """为下面这个漏洞写一段触发代码。

漏洞：{semantics}（{cwe}）
污点路径：
{path}

相关源码：
{source_context}

要求：
1. **必须真正调用目标函数**，不得用桩函数或 mock 替换任何被测代码
2. 必须输出**安全影响证明**，而不只是让程序崩溃。本漏洞的影响类型是 {kind}：
{hints}
3. 影响证明按下面的格式打印一行到 stdout，机器要读它：
   {marker} {{"kind":"{kind}","observable":"<看到了什么>","before":"<前>","after":"<后>"}}
4. 优先使用上下文里的接口常量、IPC code 与类型定义，禁止猜测数值；IPC parcel 必须严格照相关代理函数的 Write/Read 顺序及 ReadParcelable 方式处理；影响证明必须来自运行时观测，禁止打印伪造的固定结果。调用失败、回复为空或无权限身份未证实时不得打印 IMPACT_PROOF
5. 附带可独立执行的 build.sh，必须使用真实源码或目标二进制（REPO_ROOT=/src，TARGET_BINARY=/target/<文件名>），在当前目录生成名为 poc 的可执行程序；验证器会在修复前后分别构建并执行这个 poc
6. **注意**：仅让程序崩溃的 PoC 在赛题中不计分

{feedback}
"""


PROMPT_SINGLE = PROMPT.replace(
    "验证器会在修复前后分别构建并执行这个 poc",
    "当前无修复版本；代码只生成供人工或目标环境复核，不得声称已执行或已验证。\n"
    "对 CWE-281：由命令行接收一个已知存在的目标 tokenID，不得猜测、遍历或硬编码 tokenID；"
    "调用方用 GetSelfTokenID() 标识，不要用服务端的 GetCallingTokenID() 来识别本进程。\n"
    "对 CWE-20：注册次数硬上限 256 次，服务进程 RSS 增量到 32 MiB 立即停止；不得生成数万次循环",
)

@instrument("L4", "gen_poc", sample_memory=False)
def generate_poc(
    ctx: StepContext,
    finding: Finding,
    ctx_bundle: ContextBundle,
    llm: LLMClient,
    feedback: str = "",
    *,
    single_version: bool = False,
) -> PoCSource:
    """生成触发代码（feedback 非空时是修复迭代）。

    影响证明在 prompt 里是显式约束：不写的话模型默认只会生成"让程序崩溃"的 PoC，
    而崩溃类恰好不计分。
    """
    kind = impact_kind(finding.cwe)
    draft = llm.complete_structured(
        (PROMPT_SINGLE if single_version else PROMPT).format(
            semantics=semantics_of(finding.cwe, finding.query_id),
            cwe=finding.cwe or "未标注",
            path=_path(finding),
            source_context=_source_context(ctx_bundle),
            kind=kind,
            hints=IMPACT_HINTS.get(kind, IMPACT_FORMAT_HINT),
            marker=IMPACT_MARKER,
            feedback=feedback,
        ),
        PoCDraft,
    )

    source = PoCSource(
        finding_id=finding.finding_id,
        files=draft.files,
        build_script=draft.build_script,
        impact_assertion=draft.impact_assertion,
    )
    for text in source.files.values():
        forbid_sink_mock(text, finding.sink.func)
    return source


def semantics_of(cwe: str, query_id: str = "") -> str:
    return CWE_SEMANTICS.get(cwe) or f"{query_id or '未知规则'} 对应的缺陷（{cwe or 'CWE 未标注'}）"


def _path(finding: Finding) -> str:
    locs = finding.path or [finding.source, finding.sink]
    if finding.sink not in locs:
        locs = [*locs, finding.sink]
    return "\n".join(
        f"  {loc.file}:{loc.line} {loc.func}  {loc.code}".rstrip() for loc in locs
    )


def _source_context(bundle: ContextBundle, *, limit: int = 40_000) -> str:
    text = "\n\n".join([*(bundle.path_funcs or [bundle.sink.code]), *bundle.neighbors])
    return text[:limit]
