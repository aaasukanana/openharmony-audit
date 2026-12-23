"""LLM 生成 fuzz harness。

LLM 在通道 A 里的位置是"写 harness"，不是"写 PoC"——
harness 是否有效由客观指标判定（能否跑通、覆盖率增量），
这是 LLM 最不容易翻车的位置。
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

from ohos_audit.core import (
    CompileUnit,
    ContextBundle,
    Finding,
    LLMClient,
    StepContext,
    instrument,
)

from ..errors import HarnessInvalid
from ..sandbox import Executor, container_path, find_runtime, run_in_sandbox
from ..schema import HarnessDraft, HarnessSpec

#: 已有 fuzz target 的判定标志
FUZZ_ENTRY = "LLVMFuzzerTestOneInput"

#: CWE → 除 address 外还需要开的 sanitizer。
#: 整数类必须显式开 UBSan，否则这个 CWE 分派到通道 A 之后永远验不出来。
EXTRA_SANITIZERS: dict[str, tuple[str, ...]] = {"CWE-190": ("integer",)}
_TARGET_SUFFIXES = {".cpp", ".cc", ".cxx", ".c"}

#: 关掉 PIE。**不是性能开关，是正确性开关。**
#:
#: 第一性：PIE 二进制与 ASan 的影子内存布局在部分内核上会打架，失败方式是
#: **静默**的——进程裸 SIGSEGV，stderr 一个字都没有，没有 ASan 报告、没有
#: 栈、没有签名。本机实测同一个会越界的目标跑 10 次：PIE 3 次静默死、
#: `-no-pie` 0 次（另一次同法测量为 4/10，与内核随机化程度有关）。
#:
#: 这个失败模式对通道 A 是致命的：`run_fuzzer` 靠 ASan 报告解析签名，
#: 静默死看起来与"这个输入没问题"完全一样，于是同一次 fuzz 里
#: 有一部分 crash 被当成"没触发"丢掉，稳定性验证还会报 flaky。
#: 镜像自带的冒烟目标用同一套参数（Dockerfile.ohos-poc），构建期断言同理。
NO_PIE_FLAG = "-no-pie"

#: harness 的**判定档位**。理由见 :func:`_compile_single` 里那段长注释 ——
#: 一句话：真实产物是 -O2，拿 -O0 去 fuzz 等于换了个程序。
OPT_LEVEL = "-O1"

#: 复核档位。只用于"补丁后不崩"这条结论的**佐证**，不参与任何主判定。
#:
#: 第一性：判定档位上的"不崩"可以来自**编译器**而不是补丁。实测
#: （2026-10-10，mksh CVE-2025-25218）：一条把空值判断写在 ``hash(name)``
#: **之后**的补丁，在 -O1 下被判"修好了"——因为 ``hash`` 在 mksh 里声明为
#: ``ATTRIBUTE_PURE``，早退让它的返回值成了死值，clang 直接把整个
#: ``findcom(NULL, …)`` 调用删了（同一份 harness：漏洞版两条调用指令、
#: 打补丁后只剩一条）。同一棵树在 -O0 下重编，崩点与漏洞版逐字节相同。
#: 真实触发（``exec -a0``）的入参来自运行期解析、不是编译期常量，所以那条
#: 补丁对真实产物一点用都没有 —— 而产物上"verified"两个字看不出这些。
#:
#: 取 -O0 而不是再取一个优化档：这里的判据是"源码本身阻断了没有"，
#: -O0 是唯一保证不删调用、不做常量传播的档位。
CORROBORATION_OPT_LEVEL = "-O0"

#: harness 源码里的 ``#include "..."``。只看带引号的那种：``<...>`` 是
#: 系统头，与"这个仓里的哪个 .c"这件事无关。
_INCLUDE_RE = re.compile(r'^[ \t]*#[ \t]*include[ \t]*"([^"]+)"', re.MULTILINE)

#: ``main`` 的**定义**（不是声明、不是调用）。判据见 :func:`_defines_main`。
#:
#: 返回类型与函数名之间允许换行：KNF 风格（OpenBSD/mksh 全仓如此）把它
#: 写成两行 —— ``int`` 一行、``main(int argc, const char *argv[])`` 一行。
#: 要求同一行会**漏判** mksh 的 ``main.c``，后果是链接期撞 libFuzzer 自带的
#: ``main``（实测 2026-10-10：``multiple definition of `main'``，5 次尝试
#: 全靠这一条卡死，而报错指不到这里）。
_MAIN_DEFINITION = re.compile(
    r"(?m)^[ \t]*(?:static[ \t]+)?(?:int|void)[ \t\r\n]+main[ \t]*\([^;{]*\)"
    r"[ \t\r\n]*\{"
)

#: 把 ``main`` 改成的名字。加前缀是为了让它在一份反汇编或 ``nm`` 输出里
#: 一眼能看出是审计工具改的，而不是仓库自己有个怪名字的函数。
MAIN_RENAME = "ohos_audit_disabled_main"

PROMPT = """为下面这个函数写一个 libFuzzer harness。

目标函数：{sink_file}:{sink_line} {sink_func}
{source_context}

要求：
1. 优先复用仓库已有的 test/fuzztest/ 模式（见下方参考）
2. **必须用 `#include "{sink_file}"` 把目标实现引入同一个翻译单元**，
   再直接调用目标函数。第一行就写它，路径按上面的 sink 路径原样照抄。
   理由：编译这个 harness 时会带上仓库根做搜索路径，所以这一行能找到
   真实的源码；走别的路（自己写函数声明）只会链接到不存在的符号。
3. **不要为目标函数、它的依赖、或仓库里的任何东西写声明、桩、或简化实现**，
   也**不要再 `#include` 别的 .c/.cpp 文件**。理由有两条，缺一不可：
   · 写替代实现会让**真正的实现根本不进这个二进制**，"执行到目标点"
     从物理上不再可能，而编译与 fuzz 全都照常跑完——产物上看起来和
     "目标没有缺陷"一模一样。这是最坏的一种失败。
   · 多 `#include` 一个 .c 会让它的头文件被第二次展开，在**没有 include
     guard** 的仓库里直接报 `redefinition of enumerator` 之类的错。
     仓库里其余文件会由构建系统**各自单独编译再链接**进来（就像真实构建
     那样），编译期报的 `undefined reference` 会被自动补上，**不需要你处理**。
4. 只负责把 fuzz 输入喂进去，不要试图构造完整的攻击场景
   目标调用尽量最小化；除非目标文件明确要求，勿额外调用猜测的初始化函数。
   未确认的名字可能是数组或静态符号，给它加括号调用会导致无法链接。
{edge_case_guidance}5. 输出可直接用 `clang++ -fsanitize=fuzzer,address` 编译的单个 .cpp
6. **目标函数的结果必须被消费掉**：把返回值/出参喂回 `LLVMFuzzerTestOneInput`
   的返回值（例如 `return sum & 0;`），或对出参做一次 `volatile` 读
   （例如 `asm volatile("" : : "r"(out) : "memory");`）。
   理由：harness 用 -O1 编译，只调用、不消费时编译器有权把整个调用当死代码
   删掉——**编译照样成功、跑起来 0 crash、覆盖率一步不涨**，
   和"目标没有缺陷"在产物上完全一样。被删掉的 harness 等于没跑。

参考的已有 fuzz target：
{existing_targets}
"""

#: 目标文件是 **C** 时用的模板。与 ``PROMPT`` 只有两处实质差别，但那两处
#: 都是"编不过"与"编得过"的差别：
#:
#:   ① 语言必须是 C。harness 是把目标 ``.c`` ``#include`` 进同一个翻译单元
#:      来编的（``static`` 函数跨不了 TU），所以整份 TU 的语言跟着目标走。
#:      用 C++ 编 C 源码不是"风格不合"，是**硬错误**：``void *`` 不隐式转成
#:      ``T *``、``register`` 在 C++17 起被移除。实测 mksh 的 ``var.c``
#:      在 ``clang++`` 下报 ``assigning to 'char *' from incompatible type
#:      'void *'`` 二十余处，而同一个文件 ``clang -x c`` 下 rc=0。
#:   ② 因此要求模型别用 C++ 特性（``std::``、``auto``、``nullptr``、模板），
#:      否则会掉进"编译失败 → 回灌 → 再失败"的循环，把尝试预算烧光，
#:      而报告里看起来像"模型写不好 harness"。
PROMPT_C = """为下面这个函数写一个 libFuzzer harness。

目标函数：{sink_file}:{sink_line} {sink_func}
{source_context}

要求：
1. 优先复用仓库已有的 test/fuzztest/ 模式（见下方参考）
2. **必须用 `#include "{sink_file}"` 把目标实现引入同一个翻译单元**，
   再直接调用目标函数。第一行就写它，路径按上面的 sink 路径原样照抄。
   理由：编译这个 harness 时会带上仓库根做搜索路径，所以这一行能找到
   真实的源码；走别的路（自己写函数声明）只会链接到不存在的符号。
3. **不要为目标函数、它的依赖、或仓库里的任何东西写声明、桩、或简化实现**，
   也**不要再 `#include` 别的 .c 文件**。理由有两条，缺一不可：
   · 写替代实现会让**真正的实现根本不进这个二进制**，"执行到目标点"
     从物理上不再可能，而编译与 fuzz 全都照常跑完——产物上看起来和
     "目标没有缺陷"一模一样。这是最坏的一种失败。
   · 多 `#include` 一个 .c 会让它的头文件被第二次展开，在**没有 include
     guard** 的仓库里直接报 `redefinition of enumerator` 之类的错。
     仓库里其余文件会由构建系统**各自单独编译再链接**进来（就像真实构建
     那样），编译期报的 `undefined reference` 会被自动补上，**不需要你处理**。
4. 只负责把 fuzz 输入喂进去，不要试图构造完整的攻击场景
   目标调用尽量最小化；除非目标文件明确要求，勿额外调用猜测的初始化函数。
   未确认的名字可能是数组或静态符号，给它加括号调用会导致无法链接。
{edge_case_guidance}5. 输出可直接用 `clang -fsanitize=fuzzer,address` 编译的单个 .c
6. **必须是合法的 C**：目标源码是 C，harness 与它编在同一个翻译单元里，
   所以整份代码按 C 编译。不要用 C++ 专有的东西——不要 `std::`、不要
   `auto`/`nullptr`/模板/引用/类，``void *`` 要显式转换，字符串用
   ``<string.h>`` 里的函数。写成 C++ 会直接编译失败，与"harness 写错了"
   无法区分。
7. **目标函数的结果必须被消费掉**：把返回值/出参喂回 `LLVMFuzzerTestOneInput`
   的返回值（例如 `return sum & 0;`），或对出参做一次 `volatile` 读
   （例如 `asm volatile("" : : "r"(out) : "memory");`）。
   理由：harness 用 -O1 编译，只调用、不消费时编译器有权把整个调用当死代码
   删掉——**编译照样成功、跑起来 0 crash、覆盖率一步不涨**，
   和"目标没有缺陷"在产物上完全一样。被删掉的 harness 等于没跑。

参考的已有 fuzz target：
{existing_targets}
"""


def _edge_case_guidance(finding: Finding) -> str:
    """Tell the harness generator which input class the finding claims to expose."""
    if finding.cwe == "CWE-476":
        if (
            finding.query_id == "cpp/ohos/unchecked-pointer-parameter"
            and not finding.path_complete
        ):
            return (
                "4a. 本候选只说明指针形参没有局部判空，尚未证明真实调用方可传 NULL。"
                "先找到调用方的可空来源及传递路径；不要仅在 harness 里直接给内部 API"
                " 传 NULL 并把崩溃当漏洞。\n"
            )
        return (
            "4a. 若目标函数的指针参数可能为空，必须让 fuzz 输入的一个分支"
            "把该参数直接设为 NULL，另一分支传非空值；不能只从输入构造非空字符串"
            "或缓冲区。保持参数类型、真实实现和目标调用不变。\n"
        )
    return ""


def harness_language(target_file: str) -> str:
    """目标文件该按哪种语言编：``"c"`` 或 ``"cpp"``。

    只认**文件后缀**。按仓库标签（``RunContext.language``）判会错：
    OHOS 的 ``language`` 是整仓的粗标签（多半写成 cpp），而仓里 ``.c``
    与 ``.cpp`` 混编是常态，真正决定编译语义的是**这个文件**的扩展名。

    拿不准时返回 ``"cpp"``：那是改动前的既有行为，也是对 ``.h``/无后缀
    这类少见情形的保守选择——它编不过时报的是真实错误，不是被我们改写过的。

    大小写**不**归一：``.C`` 在 Unix 惯例里是 C++（``.c`` 才是 C），
    归一化会把一小撮 ``.C`` 文件按 C 编，报一堆看不懂的错。
    """
    return "c" if Path(target_file).suffix == ".c" else "cpp"


@instrument("L4", "gen_harness", sample_memory=False)
def generate_harness(
    ctx: StepContext,  # noqa: ARG001 - instrument 使用上下文记录埋点
    finding: Finding,
    ctx_bundle: ContextBundle,
    llm: LLMClient | None,
    *,
    feedback: str = "",
    repo_root: str | None = None,
    out_dir: str | None = None,
    sanitizers: tuple[str, ...] = ("fuzzer", "address"),
    extra_flags: tuple[str, ...] = (),
    units: tuple[CompileUnit, ...] = (),
    language: str = "cpp",
    image: str = "",
    executor: Executor | None = None,
) -> HarnessSpec:
    """生成或复用 harness，并做一次独立编译校验。

    已有 target 优先——它已被项目验证过可用。但它靠仓库的 GN/ninja 构建，
    独立编译通常缺头文件，所以编译不过时要退回 LLM 生成。

    ``extra_flags`` 是被测文件的构建配置（``core.CompileConfig.flags``）——
    见 ``compile_harness`` 为什么它是必需品而不是优化。

    ``language`` 是被测文件的编译语言（``harness_language``）：它同时决定
    **用哪份提示词**（C 目标不能用 ``std::``）和**按哪种语言编译**。
    两件事必须一起改：只改编译语言会让模型继续写 C++，只改提示词会让
    C 代码被 C++ 编译器拒掉。

    ``image`` 非空时编译在镜像内进行（理由见 ``compile_harness``）。
    """
    targets = find_existing_targets(repo_root, limit=200) if repo_root else []
    relevant = next(
        (target for target in targets
         if _target_references_finding(_read_target(repo_root, target), target, finding)),
        None,
    )
    if relevant and not feedback:
        existing = _read_target(repo_root, relevant)
        spec = _compile_checked(
            HarnessSpec(
                finding_id=finding.finding_id, source=existing,
                origin="existing_fuzztest", entry_point=relevant,
            ),
            finding, out_dir, sanitizers,
            repo_root=repo_root, extra_flags=extra_flags, units=units,
            language=language, ctx=ctx, image=image, executor=executor,
        )
        if spec.compiles or llm is None:
            return spec
        feedback = f"相关的仓库 fuzz target 独立编译失败：{spec.compile_error[-800:]}"

    if llm is None:
        raise HarnessInvalid(
            "仓库内没有可复用的 fuzz target，且未注入 LLM，无法生成 harness"
        )

    template = PROMPT_C if language == "c" else PROMPT
    draft = llm.complete_structured(
        template.format(
            sink_file=finding.sink.file,
            sink_line=finding.sink.line,
            sink_func=finding.sink.func,
            source_context=_source_context(ctx_bundle) + _fix_context(finding),
            existing_targets="\n".join(targets) or "（仓库内未找到）",
            edge_case_guidance=_edge_case_guidance(finding),
        )
        + (f"\n上一次尝试的反馈：\n{feedback}" if feedback else ""),
        HarnessDraft,
    )
    spec = HarnessSpec(
        finding_id=finding.finding_id, source=draft.source,
        origin="generated", entry_point=draft.entry_point,
    )
    return _compile_checked(
        spec, finding, out_dir, sanitizers,
        repo_root=repo_root, extra_flags=extra_flags, units=units,
        language=language, ctx=ctx, image=image, executor=executor,
    )


def sanitizers_for(cwe: str) -> tuple[str, ...]:
    return ("fuzzer", "address", *EXTRA_SANITIZERS.get(cwe, ()))


def harness_includes(repo_root: str | None, staged: str | None = None) -> tuple[str, ...]:
    """harness 的 ``-I`` 目录列表 —— 顺序即语义，插桩副本必须排在仓库根**之前**。

    这里是全代码库**唯一**一处计算 harness include 的地方（``directed.prepare``
    也调它），否则两份计算一定会漂移成"定向阶段搜得到、首编译搜不到"。
    两条第一性：

    ① 首编译只有仓库根。``generate_harness`` 在插桩发生**之前**编一次，
    此时还没有暂存副本，只能靠仓库根让 ``#include "core/foo/bar.cpp"``
    这类仓库相对路径找到头/实现。不给它的代价在 G3 里已经写明：LLM 生成的
    harness 第一次编译就因找不到仓库头文件而失败，反馈回去重写、再编译仍缺
    ``-I``，把 ``max_poc_attempts`` 的预算烧光——而这不是算法问题，是一次
    参数没传。

    ② 暂存副本排在前面。定向阶段 (``directed.prepare``) 往暂存目录放了一份
    插桩过的副本，靠"先搜到谁用谁"来遮蔽原文件。顺序反了会编到未插桩的那一份，
    而**编译照样成功**——探针不在二进制里，"没打中"与"探针没插上"就分不出来。

    没有仓库根时返回空元组：那本来就是"没有仓库可编"的场景（单测、开发路径），
    与不传 ``repo_root`` 的既有调用方行为一致（向后兼容）。
    """
    if not repo_root:
        return ()
    return (staged, repo_root) if staged else (repo_root,)


#: 仓库自带的 fuzz target 有两种布局：多数仓是 ``test/fuzztest/``，
#: 而 dsoftbus 这类仓是 ``tests/sdk/.../fuzztest``（多一层 s 与中间目录）。
#:
#: 只认第一种的后果不是"少找到几个"：**静默地一个都找不到**，于是退回
#: LLM 生成 harness。报告里"仓库里没有可复用的 target"和"我们的 glob 写窄了"
#: 长得完全一样——这类窄口径口径必须和真的没有区分开。
FUZZTEST_GLOBS: tuple[str, ...] = (
    "**/test/fuzztest/**/*",
    "**/tests/**/fuzztest/**/*",
)


def _target_references_finding(source: str, target: str, finding: Finding) -> bool:
    """Reuse only a fuzz target connected to this finding's implementation.

    Picking the first target alphabetically once fed an unrelated Hiview
    config-manager fuzzer to a raw-data finding, then spent every attempt on a
    missing header. Such a binary cannot reach the requested sink.
    """
    sink = Path(finding.sink.file)
    if not source or not sink.name:
        return False
    if sink.name in source or sink.stem in Path(target).stem:
        return True
    qualified = finding.sink.func.split("::")
    return len(qualified) >= 2 and (
        qualified[-2] in source and qualified[-1] in source
    )


def find_existing_targets(repo_root: str | None, *, limit: int = 20) -> list[str]:
    """找仓库自带的 fuzz target（相对仓库根的路径）。"""
    if not repo_root:
        return []
    root = Path(repo_root)
    if not root.is_dir():
        return []

    # 两种布局一起收再去重排序：``**/tests/**/fuzztest/**/*`` 也能匹配到
    # ``tests/fuzztest/``，不去重会重复。排序是为了让结果与 limit 的截断
    # 稳定（同一个仓库每次跑拿到同一批候选）。
    candidates = {p for pattern in FUZZTEST_GLOBS for p in root.glob(pattern)}

    found: list[str] = []
    for path in sorted(candidates):
        if path.suffix not in _TARGET_SUFFIXES:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if FUZZ_ENTRY in text:
            found.append(str(path.relative_to(root)))
        if len(found) >= limit:
            break
    return found


def _included_names(source: str) -> set[str]:
    """harness 自己 ``#include "..."`` 了哪些文件（只看文件名）。

    用途只有一个：**别把同一个翻译单元编两遍**。模型可能（在被回灌提示
    之后）除了目标文件又 include 了一两个兄弟文件——那两份代码于是同时
    来自 harness 的 TU 和补编的单元，链接期报 ``multiple definition``，
    而这条报错会被回灌解读成"模型又写错了"，于是它去改 harness，
    越改越远。按名字排掉，两种写法就都能编过。
    """
    return {
        Path(name).name
        for name in _INCLUDE_RE.findall(source or "")
    }


def _defines_main(path: str) -> bool:
    """这个翻译单元里有没有 ``main`` 的**定义**。

    有的话必须把它改名再链接：``-fsanitize=fuzzer`` 会带进 libFuzzer 自己的
    ``main``，两个 ``main`` 是硬链接错误。而"整个单元不要了"不是选项——
    实测 mksh 的 ``main.c`` 里除了 ``main`` 还定义着 ``e``（整个 shell 的
    全局环境）等三十多个全局量，丢掉它只是把一批 ``undefined reference``
    换成另一批。

    判据是"行首（可带 ``static``）的 ``int``/``void`` + ``main`` + 圆括号
    + 花括号"，**类型与函数名之间可以换行**（KNF 风格）。**宁可漏判不可
    误判**：漏判的后果是链接期一句 ``multiple definition of `main'``
    （响的，且回灌里能看到）；误判（把一个只是**调用** main 的文件改名）
    的后果是那处调用变成未定义符号，看起来像"仓库自己的代码缺东西"，
    比前者难查得多。
    """
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return bool(_MAIN_DEFINITION.search(text))


def compile_harness(
    source: str,
    out_dir: str | Path,
    name: str,
    *,
    sanitizers: tuple[str, ...] = ("fuzzer", "address"),
    include_dirs: tuple[str, ...] = (),
    defines: dict[str, str] | None = None,
    extra_flags: tuple[str, ...] = (),
    language: str = "cpp",
    units: tuple[CompileUnit, ...] = (),
    ctx: StepContext | None = None,
    image: str = "",
    executor: Executor | None = None,
    opt_level: str = OPT_LEVEL,
) -> tuple[bool, str, str]:
    """编译 harness，返回 ``(是否成功, 二进制路径, 编译错误)``。

    ``extra_flags`` 是**被测源码在自己的构建系统里**的预处理器配置
    （见 ``core.CompileConfig``）。它排在 harness 自己的开关**之前**，
    因为 clang 取最后一个同类开关：这样 ``-O1`` 仍然压得住 compdb 里的
    ``-O2``，而 ``-I`` 的先后也仍是"harness 的 include 先搜"。
    不给它时，头文件里按宏选系统头的仓库（mksh 的 ``#if HAVE_TERMIOS_H``）
    会在 ``-I`` 已经找得到仓库头之后**照样编译失败**，报错却像缺系统头。

    ``language`` 是 ``"c"`` 或 ``"cpp"``（见 :func:`harness_language`）。
    它是**被测代码**的语言，不是 harness 的偏好：目标 ``.c`` 被
    ``#include`` 进这个翻译单元，整份 TU 就按 C 编。显式传 ``-x c``
    而不是只改文件名后缀，是因为驱动按后缀猜语言的行为在两个编译器
    家族间不一致（``g++`` 把 ``.c`` 当 C++ 编），而 ``-x`` 是确定的。

    ``units`` 是同仓**其它**翻译单元（``core.CompileUnit``）。非空时改走
    "分开编译、最后链接"，见 :func:`_compile_and_link`。空元组 = 老行为，
    一次调用编完——单文件仓、单测、以及没跑过 L1 的场景都走这条。

    ``include_dirs`` 的顺序是**有意义**的：定向 fuzz 会把插桩过的副本放在
    暂存目录里，并列在原仓库之前，靠"先搜到谁用谁"来遮蔽原文件。
    顺序反了会编到未插桩的那一份，而编译照样成功——探针不在二进制里，
    于是"没打中"与"探针没插上"分不出来。

    ``opt_level`` 默认 :data:`OPT_LEVEL`（判定档位）。只有补丁复核会传
    :data:`CORROBORATION_OPT_LEVEL`，理由见那里的注释。

    **编译必须与执行同一个 libc。** 真实链路在容器里跑 harness，
    所以给它 ``ctx`` + ``image`` 时编译也放进同一个镜像里跑：
    宿主编译出来的二进制链接的是宿主的 glibc（本机 2.43），
    而镜像里是 2.35，跑起来只会得到 ``GLIBC_2.38 not found``——
    这个报错既不像"没触发"也不像"编译失败"，最容易被误读成"目标没崩"。
    没有镜像（或没有 ``ctx``）时退回宿主编译，那是单测与本地开发路径。
    """
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    suffix = ".c" if language == "c" else ".cpp"
    src = out / f"{name}{suffix}"
    binary = out / name
    src.write_text(source, encoding="utf-8")
    # ``-x`` 只作用于它**之后**的输入文件，而 src 是唯一一个输入文件。
    lang_flags = ["-x", "c"] if language == "c" else []

    # 排掉 harness 已经 include 进来的那些：同一份代码进两个翻译单元
    # 会报 multiple definition（理由见 _included_names）。
    already = _included_names(source)
    siblings = tuple(
        unit for unit in units if Path(unit.source).name not in already
    )

    # Try a source-local include root when the compiler names a missing header.
    # Source-only CodeQL databases do not provide GN include paths. Keep retries
    # bounded; a missing header with no unique local root remains a real failure.
    # The real compile database can carry source-specific -I directories. In a
    # container their host paths must be mounted and re-emitted as guest -I paths.
    # The repository root alone is insufficient for GN-generated include trees.
    includes = (*include_dirs, *_search_directories(extra_flags, include_dirs))
    includes = tuple(dict.fromkeys(includes))
    for _ in range(4):
        ok, built, error = _compile_single(
            out, src, binary, includes, defines, extra_flags, lang_flags,
            sanitizers, opt_level, ctx=ctx, image=image, executor=executor,
        )
        if not ok and siblings:
            ok, built, error = _compile_and_link(
                out, src, binary, siblings, includes, defines, extra_flags,
                lang_flags, sanitizers, opt_level, ctx=ctx, image=image,
                executor=executor,
            )
        if ok:
            return ok, built, error
        missing_unit = _missing_symbol_unit(error, siblings)
        if missing_unit is not None:
            siblings = (*siblings, missing_unit)
            continue
        discovered = _missing_header_root(error, source, includes, siblings)
        if discovered is None:
            return ok, built, error
        includes = (*includes, discovered)
    return ok, built, error


_UNDEFINED_REFERENCE = re.compile(r"undefined reference to [`'\"]([A-Za-z_]\w*)['`\"]")


def _missing_symbol_unit(
    error: str, units: tuple[CompileUnit, ...]
) -> CompileUnit | None:
    """Retry with a unique source-local implementation absent from the compdb.

    A host build can use libc's strlcpy while the sandbox libc lacks it. In
    that case the source tree may have strlcpy.c but no compdb entry for it.
    Only an exact symbol-named sibling in one source directory is accepted.
    """
    symbols = list(dict.fromkeys(_UNDEFINED_REFERENCE.findall(error)))[:8]
    if not symbols or not units:
        return None
    parents = {Path(unit.source).parent for unit in units[:64]}
    present = {Path(unit.source).resolve() for unit in units}
    for symbol in symbols:
        matches = {
            candidate.resolve()
            for parent in parents
            for suffix in (".c", ".cc", ".cpp", ".cxx")
            if (candidate := parent / f"{symbol}{suffix}").is_file()
            and candidate.resolve() not in present
        }
        if len(matches) == 1:
            return CompileUnit(source=str(next(iter(matches))))
    return None


_MISSING_HEADER = re.compile(
    r"fatal error: ['\"]?([^'\"\n:]+)['\"]?"
    r"(?: file not found|: No such file or directory)"
)


def _missing_header_root(
    error: str,
    harness_source: str,
    include_dirs: tuple[str, ...],
    units: tuple[CompileUnit, ...],
) -> str | None:
    """Find a single nearby include root for a compiler-reported header."""
    match = _MISSING_HEADER.search(error)
    if match is None:
        return None
    header = Path(match.group(1))
    if header.is_absolute() or ".." in header.parts:
        return None
    source_names = _INCLUDE_RE.findall(harness_source)
    source_paths = [Path(unit.source) for unit in units]
    roots = [Path(raw).resolve() for raw in include_dirs]
    for root in roots:
        for name in source_names:
            candidate = (root / name).resolve()
            if candidate.is_relative_to(root) and candidate.is_file():
                source_paths.append(candidate)
    found: list[Path] = []
    for source_path in source_paths:
        for parent in source_path.parents:
            if not any(parent.is_relative_to(root) for root in roots):
                break
            for candidate in (parent, parent / "include", parent / "inc"):
                if candidate in roots or candidate in found:
                    continue
                if (candidate / header).is_file():
                    found.append(candidate)
    return str(found[0]) if len(found) == 1 else None


def _compile_single(
    out: Path,
    src: Path,
    binary: Path,
    include_dirs: tuple[str, ...],
    defines: dict[str, str] | None,
    extra_flags: tuple[str, ...],
    lang_flags: list[str],
    sanitizers: tuple[str, ...],
    opt_level: str,
    *,
    ctx: StepContext | None,
    image: str,
    executor: Executor | None,
) -> tuple[bool, str, str]:
    """一次调用编完：harness 与它 ``#include`` 进来的目标文件同一个翻译单元。

    这是**老路径**，也是首选路径——它便宜，且在目标文件自足的仓上完全够用。
    编不过时由 ``compile_harness`` 改走 :func:`_compile_and_link`。
    """
    # 判定档位保持 -O1，**不要把默认值改成 -O0**。理由有两条，都不是"习惯"：
    #
    # ① 保真：harness 是把目标 .c/.cpp ``#include`` 进同一个翻译单元的
    #    （static 函数跨不了 TU），所以这个优化级同时作用在**被测代码**上。
    #    真实 OpenHarmony 产物是 -O2 编出来的；用 -O0 去 fuzz 等于换了个程序，
    #    这类"长度字段驱动 memcpy"的缺陷恰恰是对优化级最敏感的一类——
    #    -O0 下崩、-O1 下不崩的输入，对真实产物不构成任何结论（反之亦然）。
    # ② 治的不是病：调用被删掉的根因是 **harness 没有消费目标函数的结果**
    #    （纯读的目标函数 + 结果被丢弃 ⇒ 整段是死代码）。本机在真实目标上实测：
    #    不消费时 ``LLVMFuzzerTestOneInput`` 被削成 ``addb; xor eax,eax; ret``
    #    （调用指令 0 条、cov 恒为 1、一根毫毛都没动）；同一份源码补上
    #    ``asm volatile`` 消费后，-O1 下 26 个调用点、cov 从 2 涨到 6、
    #    15 秒内崩出真 crash。也就是说 **-O1 + 消费结果 = 能验出来**，
    #    而"不消费结果"的 harness 在任何优化级下都是坏 harness（-O0 只是
    #    替它兜了底）。
    #    因此正确的修法在 PROMPT 要求 5（消费结果），而不是降优化级：
    #    降级会把一个 harness 缺陷变成一个看不见的依赖，还会把每个 finding
    #    的执行吞吐砍掉几倍（吞吐就是 fuzz 预算的通货）。
    # 兜底：万一 harness 仍然被优化掉，``run_fuzzer`` 会用覆盖率指纹
    # （``harness_no_coverage``）把这条缺口记成具名降级，不会读成"没有漏洞"。
    #
    # ``opt_level`` 参数是**给补丁复核用的旁路**，不是给上面这条结论开的口子：
    # 复核那一路只用它来问"不崩是源码改出来的还是编译器让出来的"，见
    # :data:`CORROBORATION_OPT_LEVEL`。默认值仍是判定档位。
    flags = ["-g", opt_level, NO_PIE_FLAG, f"-fsanitize={','.join(sanitizers)}"]
    flags += [f"-D{name_}={value}" for name_, value in (defines or {}).items()]

    if image and ctx is not None and find_runtime() is not None:
        return _compile_in_container(
            ctx, image, out, src, binary, include_dirs, flags, extra_flags,
            lang_flags, executor,
        )

    compiler = shutil.which("clang++") or shutil.which("clang")
    if compiler is None:
        return False, "", "找不到 clang++；通道 A 需要支持 libFuzzer 的 clang"

    argv = [compiler, *extra_flags, *flags, *lang_flags,
            *_includes(include_dirs), "-o", str(binary), str(src)]

    if image and ctx is not None:
        # 配了镜像却没有容器运行时：走 run_in_sandbox 的既有策略
        # （默认拒绝，放行本地执行时记一条降级）。这里传的是宿主路径，
        # 本地执行拿到的就是能用的 argv。
        result = run_in_sandbox(ctx, image, compiler, argv, executor=executor)
        if result.timed_out:
            return False, "", "本地编译超时"
        if result.exit_code != 0 or not binary.exists():
            return False, "", (result.stderr or result.stdout)[-4000:]
        return True, str(binary), ""

    proc = subprocess.run(
        argv, capture_output=True, text=True, check=False, errors="replace",
    )
    if proc.returncode != 0 or not binary.exists():
        return False, "", (proc.stderr or proc.stdout)[-4000:]
    return True, str(binary), ""


def _compile_and_link(
    out: Path,
    src: Path,
    binary: Path,
    units: tuple[CompileUnit, ...],
    include_dirs: tuple[str, ...],
    defines: dict[str, str] | None,
    extra_flags: tuple[str, ...],
    lang_flags: list[str],
    sanitizers: tuple[str, ...],
    opt_level: str,
    *,
    ctx: StepContext | None,
    image: str,
    executor: Executor | None,
) -> tuple[bool, str, str]:
    """分开编译、最后链接 —— 真实构建系统一直在做的事。

    ## 为什么不能继续靠 ``#include``

    harness 把目标文件 ``#include`` 进自己的翻译单元，是为了让 ``static``
    函数也够得着（跨不了 TU）。但目标函数引用的东西大半不在它自己那个
    文件里，而**头文件没有 include guard** 的仓（mksh 的 ``sh.h`` 是
    ``enum sh_flag {`` 里直接 ``#include "sh_flags.gen"``）根本承受不了
    第二次展开：只 include 目标文件 ⇒ 一堆 ``undefined reference``；
    顺着报错把提供者都 include 进来 ⇒ ``redefinition of enumerator``。

    实测（2026-10-10，mksh CVE-2025-25218）：LLM 在这两条路之间来回震荡，
    5 次尝试全部 ``compiled=False``，而两条路各自都对，缺的是**第三条**：
    兄弟文件单独编成 .o，最后和 harness 的 .o 链在一起。构建系统本来就是
    这么干的，compdb 里也一直记着每个文件该怎么编（``compile_units``）。

    ## 两个必须处理的细节

    · **``main`` 改名**：``-fsanitize=fuzzer`` 带进 libFuzzer 自己的
      ``main``，仓库那份必须让位（见 :func:`_defines_main`）；
    · **兄弟单元编译失败不致命**：它的符号可能压根用不上。失败了就跳过、
      记下来，链接成功照样算成功；链接失败时把跳过的清单附在错误后面，
      否则"缺符号"会被读成"仓库里就没有这个符号"。

    ## 顺序

    先编 harness（它是唯一可能"写错"的部分，让它先失败，报错才好读），
    再编兄弟，最后链接。
    """
    flags = ["-g", opt_level, NO_PIE_FLAG, f"-fsanitize={','.join(sanitizers)}"]
    flags += [f"-D{name_}={value}" for name_, value in (defines or {}).items()]

    if image and ctx is not None and find_runtime() is not None:
        return _link_in_container(
            ctx, image, out, src, binary, units, include_dirs, flags,
            extra_flags, lang_flags, executor,
        )

    compiler = shutil.which("clang++") or shutil.which("clang")
    if compiler is None:
        return False, "", "找不到 clang++；通道 A 需要支持 libFuzzer 的 clang"

    harness_obj = out / f"{src.stem}.o"
    ok, error = _run_compiler(
        [compiler, *extra_flags, *flags, *lang_flags, *_includes(include_dirs),
         "-c", str(src), "-o", str(harness_obj)],
        expect=harness_obj, ctx=ctx, image=image, executor=executor,
    )
    if not ok:
        return False, "", error

    objects, skipped = [harness_obj], []
    for index, unit in enumerate(units):
        obj = out / f"{src.stem}.u{index}.o"
        ok, error = _run_compiler(
            [
                compiler, *unit.config.flags, *extra_flags, *flags,
                *_unit_lang(unit.source),
                *_main_rename(unit.source), *_includes(include_dirs),
                "-c", unit.source, "-o", str(obj),
            ],
            expect=obj, ctx=ctx, image=image, executor=executor,
        )
        if ok:
            objects.append(obj)
        else:
            skipped.append(f"{Path(unit.source).name}: {_salient_error(error)}")

    ok, error = _run_compiler(
        [compiler, *flags, *(str(o) for o in objects), "-o", str(binary)],
        expect=binary, ctx=ctx, image=image, executor=executor,
    )
    if not ok:
        return False, "", _with_skipped(error, skipped)
    return True, str(binary), ""


def _link_in_container(
    ctx: StepContext,
    image: str,
    out: Path,
    src: Path,
    binary: Path,
    units: tuple[CompileUnit, ...],
    include_dirs: tuple[str, ...],
    flags: list[str],
    extra_flags: tuple[str, ...],
    lang_flags: list[str],
    executor: Executor | None,
) -> tuple[bool, str, str]:
    """``_compile_and_link`` 的容器版。

    与单命令版（``_compile_in_container``）同一套约定，只有两处增量：

    · 每个兄弟单元的**源文件目录**额外挂到 ``/unit/<序数>``。不能靠
      ``container_path`` 把它映射到 ``/work`` 下——那个函数对工作目录之外
      的路径只保文件名，于是 ``.../foo/var.c`` 与 ``.../bar/var.c`` 会撞成
      同一个 ``/work/var.c``，而这**不会报错**，只会链进一个错的单元。
    · 中间产物（``.o``）都落在 ``out`` 里，随 ``/work`` 自动可见。
    """
    guest_extra = _guest_nonpath_flags(extra_flags)
    unit_dirs = tuple(directory for unit in units
                      for directory in _search_directories(unit.config.flags,
                                                            include_dirs))
    include_dirs = tuple(dict.fromkeys((*include_dirs, *unit_dirs)))
    inc_flags, mounts = _container_includes(out, include_dirs, image)

    def invoke(argv: list[str], expect: Path, extra_mounts: list) -> tuple[bool, str]:
        result = run_in_sandbox(
            ctx, image, "clang++", argv, workdir=str(out), writable=True,
            executor=executor, extra_mounts=[*mounts, *extra_mounts],
        )
        if result.timed_out:
            return False, f"容器内编译超时（{ctx.cfg.l4.sandbox_timeout_s}s）"
        if result.exit_code != 0 or not expect.exists():
            return False, (result.stderr or result.stdout)[-4000:]
        return True, ""

    harness_obj = out / f"{src.stem}.o"
    ok, error = invoke(
        [*guest_extra, *flags, *lang_flags, *inc_flags, "-c",
         container_path(str(src), image, out),
         "-o", container_path(str(harness_obj), image, out)],
        harness_obj, [],
    )
    if not ok:
        return False, "", error

    objects, skipped = [harness_obj], []
    for index, unit in enumerate(units):
        obj = out / f"{src.stem}.u{index}.o"
        source_dir = str(Path(unit.source).resolve().parent)
        guest_dir = f"/unit/{index}"
        # 单元自己的 ``-I`` 是 compdb 记的**宿主**路径，容器里不存在；
        # 与 ``extra_flags`` 同一处理，include 语义已由 inc_flags 覆盖。
        unit_flags = _guest_nonpath_flags(unit.config.flags)
        ok, error = invoke(
            [*unit_flags, *guest_extra, *flags, *_unit_lang(unit.source),
             *_main_rename(unit.source), *inc_flags, "-c",
             f"{guest_dir}/{Path(unit.source).name}",
             "-o", container_path(str(obj), image, out)],
            obj, [(source_dir, guest_dir)],
        )
        if ok:
            objects.append(obj)
        else:
            skipped.append(f"{Path(unit.source).name}: {_salient_error(error)}")

    ok, error = invoke(
        [*flags, *(container_path(str(o), image, out) for o in objects),
         "-o", container_path(str(binary), image, out)],
        binary, [],
    )
    if not ok:
        return False, "", _with_skipped(error, skipped)
    return True, str(binary), ""


def _run_compiler(
    argv: list[str],
    *,
    expect: Path,
    ctx: StepContext | None,
    image: str,
    executor: Executor | None,
) -> tuple[bool, str]:
    """跑一次编译器调用，返回 ``(成功, 错误文本)``；``expect`` 是它该产出的文件。

    判成功看**产物在不在**，不只看退出码：编译器在部分失败时仍可能返回 0
    （例如只编了一半）。这与 ``compile_harness`` 既有的判据一致。
    """
    if image and ctx is not None:
        # 配了镜像却没有容器运行时：走 run_in_sandbox 的既有策略
        # （默认拒绝，放行本地执行时记一条降级）。传的是宿主路径，
        # 本地执行拿到的就是能用的 argv。
        result = run_in_sandbox(ctx, image, argv[0], argv, executor=executor)
        if result.timed_out:
            return False, "本地编译超时"
        if result.exit_code != 0 or not expect.exists():
            return False, (result.stderr or result.stdout)[-4000:]
        return True, ""

    proc = subprocess.run(
        argv, capture_output=True, text=True, check=False, errors="replace",
    )
    if proc.returncode != 0 or not expect.exists():
        return False, (proc.stderr or proc.stdout)[-4000:]
    return True, ""


def _includes(include_dirs: tuple[str, ...]) -> tuple[str, ...]:
    """``-I`` 参数。顺序即语义，见 ``harness_includes``。"""
    return tuple(f"-I{d}" for d in include_dirs)


def _unit_lang(source: str) -> tuple[str, ...]:
    """兄弟单元按**它自己的后缀**选语言。

    必须显式给：驱动是 ``clang++``，而它把 ``.c`` 当 C++ 编。这与
    ``harness_language`` 是同一条第一性，只是对象从"目标文件"变成了
    "每一个兄弟文件"——一个混编的仓里两种都要处理。
    """
    suffix = Path(source).suffix
    if suffix == ".c":
        return ("-x", "c")
    if suffix in (".cc", ".cpp", ".cxx"):
        return ("-x", "c++")
    return ()


def _main_rename(source: str) -> tuple[str, ...]:
    """有 ``main`` 定义就改名。见 :func:`_defines_main`。"""
    return (f"-Dmain={MAIN_RENAME}",) if _defines_main(source) else ()


#: 编译/链接输出里"这一行才是原因"的标志词。
_SALIENT_MARKERS = (
    "error:", "undefined reference", "multiple definition", "fatal error",
    "redefinition of",
)


def _salient_error(error: str) -> str:
    """编译/链接输出里**最有信息量的一行**。

    取最后一行是错的，实测两回：

      · 源文件不存在时 clang 先打 ``no such file or directory: '…'``，
        再补一句 ``no input files`` —— 末行恰好把唯一带路径的线索吃掉；
      · 链接失败时第一行附近是 ``multiple definition of `main'`` /
        ``undefined reference to `shf_iob'``，末行只有
        ``clang++: error: linker command failed with exit code 1``。

    所以取**第一个带标志词的行**。都没有（比如只有一行普通输出）才退回
    最后一行 —— 至少不是空的。
    """
    lines = [line.strip() for line in (error or "").splitlines() if line.strip()]
    if not lines:
        return "（无输出）"
    for line in lines:
        if any(marker in line for marker in _SALIENT_MARKERS):
            return line[:200]
    return lines[-1][:200]


def _with_skipped(error: str, skipped: list[str]) -> str:
    """把"没编过的兄弟单元"附在链接错误后面。

    不附的话，报告里只有一串 ``undefined reference``，读起来像"这个仓里
    就没有这些符号"——而真相可能是"有，但那个文件我们没编过"。
    这两种情况的修法完全不同，不能长得一样。
    """
    if not skipped:
        return error
    return (
        error + f"\n\n另有 {len(skipped)} 个兄弟翻译单元未能编译（已跳过）：\n"
        + "\n".join(f"  · {item}" for item in skipped[:8])
    )


def _compile_in_container(
    ctx: StepContext,
    image: str,
    out: Path,
    src: Path,
    binary: Path,
    include_dirs: tuple[str, ...],
    flags: list[str],
    extra_flags: tuple[str, ...],
    lang_flags: list[str],
    executor: Executor | None,
) -> tuple[bool, str, str]:
    """在 ``image`` 里调它的 ``clang++``，产物经 ``/work`` 落回宿主。

    刻意不提供"容器不可用就退回宿主编译"的兜底：宿主产出的二进制进容器
    必然 GLIBC 版本不匹配（见 ``compile_harness``），那种"成功"比失败更坏——
    它会让通道 A 拿到一个永远跑不起来的二进制，然后把"跑不起来"报成"没崩"。

    ``extra_flags`` 里的 ``-I`` 一律**丢掉**：那些是 compdb 记的**宿主**绝对
    路径，容器里不存在该路径，带上只会得到"目录不存在"。include 语义已经由
    ``include_dirs``（含仓库根）经 ``_container_includes`` 正确映射，
    这里留下的只有 ``-D``/``-U``/``-std=`` 这类与路径无关的配置。

    ``lang_flags``（``-x c``）与路径无关，原样带进去。
    """
    guest_extra = _guest_nonpath_flags(extra_flags)
    inc_flags, mounts = _container_includes(out, include_dirs, image)
    argv = ["clang++", *guest_extra, *flags, *lang_flags, *inc_flags,
            "-o", container_path(str(binary), image, out),
            container_path(str(src), image, out)]
    result = run_in_sandbox(
        ctx, image, "clang++", argv[1:], workdir=str(out), writable=True,
        executor=executor, extra_mounts=mounts,
    )
    if result.timed_out:
        return False, "", f"容器内编译超时（{ctx.cfg.l4.sandbox_timeout_s}s）"
    if result.exit_code != 0 or not binary.exists():
        return False, "", (result.stderr or result.stdout)[-4000:]
    return True, str(binary), ""


_SEARCH_OPTIONS = ("-isystem", "-iquote", "-idirafter", "-I")


def _search_directories(
    flags: tuple[str, ...], roots: tuple[str, ...]
) -> tuple[str, ...]:
    """Extract existing include directories without guessing a build root."""
    found: list[str] = []
    index = 0
    while index < len(flags):
        raw = flags[index]
        index += 1
        head = next((item for item in _SEARCH_OPTIONS if raw.startswith(item)), None)
        if head is None:
            continue
        value = raw[len(head):]
        if not value and index < len(flags):
            value = flags[index]
            index += 1
        if not value or value.startswith("-"):
            continue
        candidate = Path(value)
        if candidate.is_absolute():
            paths = (candidate,)
        else:
            paths = tuple(Path(root) / candidate for root in roots)
        existing = [str(path.resolve()) for path in paths if path.is_dir()]
        if len(existing) == 1 and existing[0] not in found:
            found.append(existing[0])
        if len(found) >= 64:
            break
    return tuple(found)


def _guest_nonpath_flags(flags: tuple[str, ...]) -> tuple[str, ...]:
    """Remove host search paths after mapping them to container mounts."""
    kept: list[str] = []
    index = 0
    while index < len(flags):
        raw = flags[index]
        index += 1
        head = next((item for item in _SEARCH_OPTIONS if raw.startswith(item)), None)
        if head is not None:
            if raw == head and index < len(flags):
                index += 1
            continue
        kept.append(raw)
    return tuple(kept)


def _container_includes(
    out: Path, include_dirs: tuple[str, ...], image: str
) -> tuple[list[str], list[tuple[str, str]]]:
    """把 ``-I`` 目录映射进容器，返回（编译参数, 额外挂载）。

    工作目录之下的目录随 ``/work`` 挂载自动可见；之外的（暂存目录、
    仓库根）逐个挂到 ``/inc/<序数>`` 并**保持原有先后顺序**——
    顺序本身就是语义（见 ``compile_harness`` 的说明），重排会静默插错文件。
    """
    out_resolved = out.resolve()
    flags: list[str] = []
    mounts: list[tuple[str, str]] = []
    for index, raw in enumerate(include_dirs):
        resolved = Path(raw).resolve()
        if resolved.is_relative_to(out_resolved):
            flags.append(f"-I{container_path(str(resolved), image, out_resolved)}")
            continue
        guest = f"/inc/{index}"
        mounts.append((str(resolved), guest))
        flags.append(f"-I{guest}")
    return flags, mounts


def _compile_checked(
    spec: HarnessSpec,
    finding: Finding,
    out_dir: str | None,
    sanitizers: tuple[str, ...],
    *,
    repo_root: str | None = None,
    extra_flags: tuple[str, ...] = (),
    units: tuple[CompileUnit, ...] = (),
    language: str = "cpp",
    ctx: StepContext | None = None,
    image: str = "",
    executor: Executor | None = None,
) -> HarnessSpec:
    """首编译并校验。

    ``repo_root`` 经 :func:`harness_includes` 转成 ``-I``：不给它，LLM 生成的
    harness 会因找不到仓库头文件而**首次编译必败**，随后的重写循环同样缺 ``-I``，
    把尝试预算全部烧在同一个参数上（G3）。默认 ``None`` → 空 includes，
    与既有调用方行为一致。

    ``extra_flags`` 见 ``compile_harness``：``-I`` 解决"找得到头文件"，
    它解决"头文件里的条件编译走对分支"，两件事缺一不可。
    ``language`` 同样是"编得过/编不过"的差别，见 :func:`harness_language`。
    """
    if out_dir is None:
        return spec
    ok, binary, error = compile_harness(
        spec.source, out_dir, f"harness_{finding.finding_id[:8]}", sanitizers=sanitizers,
        include_dirs=harness_includes(repo_root),
        extra_flags=extra_flags, units=units, language=language,
        ctx=ctx, image=image, executor=executor,
    )
    return spec.model_copy(
        update={"compiles": ok, "binary": binary, "compile_error": error}
    )


def require_compiled(spec: HarnessSpec) -> str:
    """取出可执行 harness；编译失败时抛 HarnessInvalid（带完整错误供回灌）。"""
    if not spec.compiles or not spec.binary:
        raise HarnessInvalid(
            f"harness 编译失败（origin={spec.origin}）：{spec.compile_error[-1500:]}"
        )
    return spec.binary


def _read_target(repo_root: str | None, rel: str) -> str:
    if not repo_root:
        return ""
    try:
        return (Path(repo_root) / rel).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _source_context(bundle: ContextBundle) -> str:
    parts = [f"// {bundle.source.file}:{bundle.source.line} {bundle.source.code}"]
    parts += bundle.path_funcs or [bundle.sink.code]
    return "\n".join(p for p in parts if p)


def _fix_context(finding: Finding) -> str:
    """差分锚点的**参考补丁**，写给模型看。没有补丁时返回空串。

    这是"复现已知 CVE"这一路独有的输入（``tier == "diff"``）——补丁写着
    缺陷的触发前提，而那是从函数签名里**读不出来**的。实测 mksh
    CVE-2025-25218：``findcom(const char *name, int flags)`` 在
    ``hash(name)`` 处崩，但只有补丁那句 ``if (name == NULL) return NULL;``
    说明"要传 NULL"。没有它，模型写出的 harness 会把输入拷进一个非空缓冲
    再调（对 fuzzer 来说完全合理），于是崩在别处（``ktenter`` 的空哈希表），
    签名与 sink 对不上，5 次尝试全废。

    话术里刻意点明"**照着补丁反推前置条件**"这个用法，并说明为什么不能随便
    喂数据：随便喂的崩溃**长得和成功一样**，只是签名对不上——这是本项目
    反复踩的那类"不报错的假证据"。
    """
    hunk = (finding.fix_hunk or "").strip()
    if not hunk:
        return ""
    return (
        "\n\n修复这个缺陷的补丁如下（`-` 是漏洞版的行，`+` 是修复版的）：\n"
        f"{hunk}\n\n"
        "**照着这个补丁反推触发前提，再据此构造输入**——补丁加的是空值判断，"
        "就要让那个参数是 NULL；补丁加的是长度/上界检查，就要越过那个界限。\n"
        "不要只是把随机数据喂进去：随机数据几乎必然先撞上别的崩溃点（初始化"
        "没做、别的循环越界……），那种崩溃同样会让 fuzzer 报出一个 crash，"
        "只是**签名与目标函数对不上**，对复现这个 CVE 毫无价值。"
    )
