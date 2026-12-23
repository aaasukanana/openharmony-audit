"""配置 —— 全部阈值外部可配。

第一性：任何硬编码的阈值都<b>不可调优</b>。
"准确性"是赛题评分项第 1 位，而准确性的调优本质上就是调阈值——
把阈值写死在代码里，等于主动放弃这个评分项。

结构上按层分组而不是拉平：一个 50 键的扁平配置没人能维护。
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from .errors import ConfigError

# ============================================================ 各层配置


class _Section(BaseModel):
    """配置分节的基类。

    与数据模型不同，配置是<b>可变的</b>（允许运行时覆盖），
    且允许未来新增字段（``extra="ignore"``），保证旧配置文件不会因
    新增一个开关而整体失效。
    """

    model_config = ConfigDict(extra="ignore")


class L0Config(_Section):
    """攻击面建模。"""

    #: 三条保底纪律的技术落地。关掉 L0-b 后冒烟测试仍须通过。
    rules_mode: Literal["L0-a", "L0-a,L0-b", "L0-b"] = "L0-a,L0-b"
    #: 人工形式化的范围纪律。L0-a 只覆盖这些仓库，其余交给 L0-b。
    manual_top_n_repos: int = 10
    #: 准入闸门：样本量不足时不给结论
    admission_min_samples: int = 10

    # ------------------------------------------------------ 目标仓自动发现

    #: 自动发现（``run --discover``）后交给流水线的仓数上限。
    #:
    #: **它必须 ≥ ``l1.precision_tier_top_n``**：精度档取排名前 N 个，若发现
    #: 只交来比 N 更少的仓，精度档<b>永远填不满</b>，而"精度档覆盖率不足"
    #: 会被读成"这些仓质量不行"，掩盖真正的成因。L1 会对列表里每个仓都
    #: 尝试构建，所以这个上限也是构建耗时的闸门。
    discover_max_repos: int = 30
    #: 参与并集的发现源。``manifest`` = 交付清单（全量仓名）；
    #: ``compdb`` = 已导入编译条目的仓；``checkout`` = 本地已有源码的仓；
    #: ``buildwrap`` = 已有 replay 脚手架的仓。取并集，并逐个记录是哪几个源
    #: 贡献了它 —— "为什么这个仓在名单里"必须能答。
    discover_sources: list[str] = Field(
        default_factory=lambda: ["manifest", "compdb", "checkout", "buildwrap"]
    )
    #: 只保留"编得动"的仓（有 build_script / 仓内有 build.sh / 已有导入 compdb）。
    #:
    #: 默认 True 直接对症"高可疑进精度档"：一个编不动的仓即使入口再多，L1
    #: 也只会把它降到广度档，占着精度档名额是空头承诺。置 False 会把"高价值
    #: 但本地编不了"的仓也放进来，此时它们会在 L1 降档，报告里说得出原因。
    discover_require_buildable: bool = True
    #: 只保留有攻击面入口的仓（``detect_entry_types`` 非空）。与 L0 的
    #: ``has_entry`` 判据（``rank.build_target_plans``）对齐，避免把纯文档仓
    #: 排进候选再去争精度档名额。
    discover_require_entry: bool = True
    #: 发现到没有本地检出的仓时，是否去 clone。
    #:
    #: **默认关**：发现可能触发网络与磁盘写入，静默把一次裸 ``run`` 变成
    #: "会联网、会写盘的 run" 违背本项目"不擅自扩大动作"的纪律。
    discover_fetch_missing: bool = False
    #: 拉取时用 manifest 里哪个 ``<remote>``。
    discover_fetch_remote: str = "gitcode"
    #: 拉取前的磁盘闸门：可用空间低于此值就不拉，并记一条降级。
    discover_min_free_gb: float = 10.0


class L1Config(_Section):
    """构建服务。"""

    #: 精度档构建用的<b>产品名</b>，对应 GN 的 ``--product-name``。
    #:
    #: 它<b>不是</b> ``BuildRequest.target``。后者是 CPU 架构（arm64），
    #: 在 OpenHarmony 里两者是完全不同的东西：拿架构当产品名会构建出
    #: 一个别的东西，而那个构建会<b>成功</b>——产物与被测代码无关，
    #: 报告却会说"已在精度档验证"。这比构建失败更糟，因为它不报错。
    #:
    #: <b>这里没有安全默认值，所以默认留空。</b>曾经默认 ``ohos-sdk``
    #: （理由是编译数据库落在 ``out/ohos-sdk/compile_commands.json``、
    #: 与 L2 读取的路径布局一致），但那个理由只保证<b>路径对得上</b>，
    #: 不保证<b>内容覆盖被测仓</b>——``ohos-sdk`` 编的是 SDK 宿主工具，
    #: 实测 2530 条 compdb 命中语料仓 0 条，而构建成功、退出码 0，
    #: 于是"精度档"这个声明是假的。上面警告的那种失效，默认值自己踩了。
    #:
    #: 空串表示"未配置"：默认产品构建会直接判失败并记降级
    #: （``product_name_missing``），该仓落到广度档——**编错代码就失败**
    #: 取代了**编错代码不报错**。显式 build_scripts 的组件构建无需产品名。
    #: 设备产品名从工作区的
    #: ``productdefine/common/products/`` 里取，工具推不出来。
    product_name: str = ""
    #: 精度档纳入的仓库数。原文建议 15–25；取下限更稳。
    precision_tier_top_n: int = 20
    #: 上下文选择器的调用图邻居层数（仅在路径函数不足时使用）
    context_neighbor_depth: int = 2
    #: 单次构建硬超时。全量构建以小时计，但单仓应远低于此。
    build_timeout_s: int = 3600

    #: CodeQL 数据库导入的内存预算（MiB）；0 表示让 CodeQL 自动选择。
    codeql_ram_mb: int = 3072
    #: 广度档是否允许作为精度档失败后的降级
    allow_degrade_to_breadth: bool = True
    #: 建库时默认一并放进 source-root 的依赖仓。
    #:
    #: 第一性：OHOS 的跨仓类型（``MessageParcel`` / ``IRemoteObject`` /
    #: ``sptr``）定义在别的仓里，而使用方遍布所有仓。**依赖仓缺席时
    #: CodeQL 不会报错，只会让相关规则一条都不命中**——实测同一条
    #: SA-002，单仓库 0 条、三仓联合库 14 条。对这类规则而言，
    #: "漏了依赖仓"与"代码真的干净"在产物上无法区分，所以这份清单
    #: 是结果正确性的一部分，不能靠约定。
    #:
    #: **默认留空是有意的**：留空 = 沿用来单仓建库的旧行为。默认填一组
    #: 依赖仓的话，只下载了目标仓的使用者会<b>每次建库都拿到一条
    #: "依赖仓缺失"降级</b>——那是把一类误配置变成了所有人的噪声。
    #: 对本项目的 OHOS 语料，建议显式配置为：
    #:
    #:     OHOS_AUDIT__L1__COMPANION_REPOS='["communication_ipc","commonlibrary_c_utils"]'
    #:
    #: 或写进 YAML 的 ``l1.companion_repos``。**改动后必须清 ``codeql_db``
    #: 重建**：库的内容随 source-root 变化，而库路径不含这一维度。
    companion_repos: list[str] = Field(default_factory=list)
    #: repo → 在仓库根目录里执行的构建命令（shell 文本）。
    #:
    #: 第一性：**"这个仓怎么构建"是环境知识，工具推断不出来**。``product_name``
    #: 那条默认形态只覆盖 OpenHarmony 的产品级构建；组件级自建
    #: （``sh Build.sh -r``）、``make``、``cmake --build`` 同样是一次真实构建，
    #: 同样能让 CodeQL 建成精度库。把它们排除在外，精度档的覆盖率就是 0，
    #: 而"覆盖率为 0"在报告里的表现与"这些仓都构建不了"**完全一样**。
    #:
    #: 命令写进 ``buildwrap`` 生成的脚本再执行，所以**允许 shell 语法**
    #: （``&&`` / 管道 / 环境赋值都行）—— 直接交给 CodeQL 的 ``--command``
    #: 是不行的，它按空白切词后 exec，连 ``cd`` 都跑不起来。
    #:
    #: 实测样例（third_party_mksh，OpenHarmony 的 mksh 组件）——写在 YAML 里::
    #:
    #:     l1:
    #:       build_scripts:
    #:         third_party_mksh: sh Build.sh -r
    #:
    #: **这一项不能走环境变量**：``_apply_env_overrides`` 的 ``_coerce``
    #: 只认 bool/int/float，其余按字符串交给 Pydantic（它刻意不做 JSON
    #: 推断，见该函数说明），于是
    #: ``OHOS_AUDIT__L1__BUILD_SCRIPTS='{...}'`` 会以"Input should be a
    #: valid dictionary"在 ``Config.load()`` 里直接校验失败。字典类配置
    #: 一律走 YAML 或 ``BuildRequest.build_script``。
    #:
    #: 单次调用可以用 ``BuildRequest.build_script`` 覆盖这一项。
    build_scripts: dict[str, str] = Field(default_factory=dict)
    #: repo manifest 的路径 —— 仓名 → 源码树路径的**权威**来源。
    #:
    #: 第一性：**OHOS 的仓名与它在源码树里的路径没有函数关系**。
    #: ``communication_dsoftbus`` → ``communication/dsoftbus`` 只是巧合；
    #: 实测同一份工作区里 ``ability_ability_runtime`` →
    #: ``foundation/aafwk/standard``、``arkui_ace_engine`` →
    #: ``foundation/ace/ace_engine``、``startup_appspawn`` →
    #: ``base/startup/appspawn_standard``。只有 manifest 知道这件事，
    #: 任何"按 ``_`` 拆名还原路径"的启发式都必然漏掉一部分仓
    #: （实测：某真实设备工作区里真值覆盖 9/29 个语料仓，
    #: "任意连续目录名"的启发式只放行 6/29，漏掉的三个恰好包含
    #: 条目最多的 ``arkui_ace_engine``）。
    #:
    #: 留空时 L1 会自己去工作区里找（``.repo/manifest.xml``、
    #: ``out/<product>/delivery_docs/repo_manifest.xml``、根目录
    #: ``repo_manifest.xml``），找不到才退回启发式。显式配置用于
    #: 工作区已被清理、只剩 compdb 与一份 manifest 副本的情形。
    #:
    #: 相对路径按当前工作目录解析。
    repo_manifest: str = ""
    #: 仓名 → 源码树路径 的**显式覆盖表**，优先于 manifest。
    #:
    #: 与 ``build_scripts`` 同一类"环境知识"槽位。用在两种场景：
    #: 工作区里没有 manifest；或某个仓的 manifest 条目与实际构建路径
    #: 不一致（改过目录布局的私有分支）。
    #:
    #: 与 ``build_scripts`` 一样**不能走环境变量**（``_apply_env_overrides``
    #: 的 ``_coerce`` 不做 JSON 推断），只能写 YAML::
    #:
    #:     l1:
    #:       repo_paths:
    #:         arkui_ace_engine: foundation/ace/ace_engine
    repo_paths: dict[str, str] = Field(default_factory=dict)


class L2Config(_Section):
    """数据流分析。"""

    #: L2 下游候选上限；None 表示保留全部候选。L3 有独立判定预算。
    max_findings: int | None = 10_000
    #: 独立待复核线索的输出上限；不占 finding 或模型调用预算。
    max_heuristic_leads: int = Field(default=1000, ge=0)
    #: CodeQL 每个告警的路径上限；其默认 4 条会省略其他输入源。
    max_paths_per_alert: int = Field(default=16, gt=0, le=1024)
    #: 单仓建库失败是否中断整批（必须为 False）
    fail_fast_on_repo_error: bool = False


class L3Config(_Section):
    """剪枝。"""

    #: 置信度高于此值 → keep
    keep_threshold: float = 0.7
    #: 置信度低于此值 → drop；中间区间 → uncertain（进人工复核）
    drop_threshold: float = 0.3
    #: 上下文 token 上限。超限用调用子图聚合，<b>禁止截断函数体</b>。
    max_context_tokens: int = 60_000
    #: 归一化后的 finding 数超过此值时告警（说明抑制表没调好）
    suppress_warn_threshold: int = 500
    #: 每轮进入 L3 上下文与模型判定的候选上限；L2 全量结果仍保留。
    max_triage_findings: int = Field(default=500, ge=1)

    @model_validator(mode="after")
    def _check_ordering(self) -> L3Config:
        if self.drop_threshold >= self.keep_threshold:
            raise ConfigError(
                f"drop_threshold({self.drop_threshold}) 必须小于 "
                f"keep_threshold({self.keep_threshold})，否则 uncertain 区间为空"
            )
        return self


class L4Config(_Section):
    """PoC 生成与执行。"""

    #: 超过则走显式 give_up。禁止静默降级为"已验证"。
    max_poc_attempts: int = 5
    #: 连续 N 次运行签名一致才判 verified
    poc_stable_runs: int = 5
    #: 沙箱内单次执行硬超时
    sandbox_timeout_s: int = 30
    #: 差分验证的行号容差（应对内联与宏展开导致的偏移）
    signature_line_tolerance: int = 5
    #: fuzzing 单次时间预算
    fuzz_time_budget_s: int = 300
    #: 定向 fuzz 两段式的预算切分：**到达 sink** 那一段占总预算的比例。
    #:
    #: 第一性：libFuzzer 的目标是最大化全局覆盖，而我们要的是到达一个特定点。
    #: 把"到达 sink"做成第一段的目标（探针展开成 trap），它的覆盖反馈才变成
    #: "离目标还有多远"的有效信号。取约三分之一是经验值——到达通常比触发容易，
    #: 给它太多会挤占真正找 bug 的预算；给太少则第一段还没热身就到点了。
    reach_budget_ratio: float = Field(default=0.34, gt=0.0, lt=1.0)
    #: PoC 执行用的容器镜像（含 ASan/UBSan 运行时、与被测代码同 libc）。
    #: 空 = 未配置，沙箱会拒绝执行 —— 这是刻意的：宁可 give_up 也不在宿主机跑攻击代码。
    sandbox_image: str = ""
    #: 允许在没有容器运行时的情况下本地执行 PoC。
    #: 默认 False —— PoC 是攻击代码，隔离失效是安全事故。仅供开发自测开启，
    #: 开启时每一步都记一条降级，报告里看得见。
    allow_local_execution: bool = False
    #: 沙箱镜像里 ``llvm-symbolizer`` 的路径 —— 执行 harness 时经
    #: ``ASAN_SYMBOLIZER_PATH`` 交给 sanitizer 运行时。
    #:
    #: 第一性：判据是"崩在预期的 sink 上"，而它要求 ASan 报告里出现
    #: ``func:line``。ASan 自己不带符号化器，拿不到外部 symbolizer 时栈帧
    #: 只剩 ``#0 0x... (/out/harness+0x...)`` —— ``compare_signature`` 随之
    #: 拿不到任何位置证据（G5）。默认值对齐 ``Dockerfile.ohos-poc``：镜像里
    #: 装了 ``llvm-14`` 并把这个软链接链到 PATH。
    #: 留空 = 不注入（镜像自己保证符号化）；此时仍会在解析侧留痕。
    symbolizer_path: str = "/usr/bin/llvm-symbolizer"

    #: 本层内<b>逐条</b> finding 的并发度。``1`` = 串行，即今天的默认行为。
    #:
    #: 第一性：这一层的墙钟几乎全花在等模型上（实测单次 gen_harness 154s，
    #: 而一次沙箱编译只有 0.2～2.6s），是 I/O 密集而不是 CPU 密集。串行跑
    #: 等于把等模型的时间一条条排队。上限由宿主核数决定，见 ``ohos-audit-config.yaml``
    #: 的注释——默认仍取 1，因为并发会改变沙箱与模型端点的瞬时压力，
    #: 这不是一个该被"顺手打开"的开关。
    #:
    #: 与 ``GraphConfig`` 同一条原则：它只改"怎么跑"，不改"跑出什么"，
    #: 因此**不进** ``stable_hash``（见 ``Config.stable_hash``）。
    max_concurrency: int = Field(default=1, ge=1, le=8)


class L5Config(_Section):
    """CVE/CWE 接地。"""

    #: 公告库同步时间戳；过旧时告警
    advisory_max_age_days: int = 45
    #: NVD 结构化数据库（由 ``tools/build_nvd_db.py`` 生成）。
    #:
    #: 第一性：**官方公告一个字都不含 CWE**——实测 225 条里字面写出 CWE 编号的
    #: 是 0 条。没有这份库，"CWE 分类准确性"这一项只能靠 CodeQL query tag 与
    #: L3 建议，公告侧贡献恒为零。NVD 对每条 CVE 都有结构化 CWE，是权威、
    #: 可离线缓存、同一份 feed 可复现的来源。
    #:
    #: 默认读取当前用户的 ~/nvd/cve.db；本机已验证该库可用。
    #: 可通过 YAML 或 OHOS_AUDIT__L5__NVD_DB 覆盖；显式留空 = 不启用。
    #: 库缺失时仍会记一条降级说明 CWE 覆盖率受限，而不是静默退化。
    nvd_db: str = Field(default_factory=lambda: str(Path.home() / "nvd" / "cve.db"))
    #: 三方库 CVE 扫描。<b>建议默认关闭</b>——大量已知 CVE 容易被评委
    #: 视为凑数，与"误报负扣分"的赛题基调相冲。
    enable_third_party_scan: bool = False
    #: LLM 输出的是“这是安全修复的概率”，最终三态判定由阈值决定。
    #: 中间区间必须保持 unknown，不能为了二分类而伪造确定性。
    commit_security_threshold: float = Field(default=0.75, ge=0.5, le=1.0)
    commit_reject_threshold: float = Field(default=0.25, ge=0.0, le=0.5)

    @model_validator(mode="after")
    def _commit_thresholds_do_not_overlap(self) -> L5Config:
        if self.commit_reject_threshold >= self.commit_security_threshold:
            raise ValueError("L5 commit 分类的拒绝阈值必须小于确认阈值")
        return self


class L6Config(_Section):
    """补丁生成。"""

    #: 最小性阈值。超过触发重新生成——改动 200 行的补丁可操作性远低于改 3 行。
    max_patch_lines: int = Field(default=50, gt=0)
    max_patch_attempts: int = Field(default=3, gt=0)
    #: 生成后重跑 L2 query 集，检查是否引入新告警
    rescan_after_patch: bool = False


class L7Config(_Section):
    """报告与基准。"""

    #: 正样本集规模下限
    min_positive_samples: int = 30
    #: 显式建模赛题的误报负分。F1 把精确率与召回率当对称的，会系统性偏松。
    fp_penalty: float = 1.0
    #: 留出集允许的运行次数。必须是 1——跑第二次它就不再是留出集了。
    holdout_max_runs: int = 1


class LLMConfig(_Section):
    """模型路由与预算。"""

    fast: str = "deepseek:deepseek-flash"
    balanced: str = "deepseek:deepseek-flash"
    strong: str = "deepseek:deepseek-v4-pro"

    #: 采样温度。<b>仅对仍接受该参数的模型生效</b> ——
    #: Claude Opus 5 / Sonnet 5 / Opus 4.8/4.7 已移除采样参数，传了返回 400。
    #: 这些模型上的可复现性由 LLM 缓存 + prompt hash 保证，不依赖 temperature。
    temperature: float = 0.0

    #: 单次调用输出上限。结构化判定用不着很大，但 CWE 描述类任务要留余量。
    max_tokens_per_call: int = 8192

    #: 是否在 system prompt 上打 prompt cache 断点。
    #: 第一性：L3 判定时 system 完全稳定、每条 finding 重复发送，
    #: 缓存命中后这部分按 ~0.1x 计价。
    enable_prompt_cache: bool = True

    #: 全局成本熔断（美元）。**``null`` = 不设上限**。
    #:
    #: ``_guard_budget``（``core/llm.py``）判的是 ``limit is not None and
    #: spent >= limit``，本来就为"无上限"留了 None 这一支；但这里的类型是
    #: 裸 ``float``，YAML 写 ``null`` 会在校验期被拒 —— 于是"关掉熔断"这件事
    #: 在配置里根本表达不出来，只能塞一个巨大的数装作没有上限。补上
    #: ``| None`` 让那条分支可达。
    max_cost_usd: float | None = 200.0

    #: 单次模型调用的墙钟上限（秒）。``None`` = 不设。
    #:
    #: 第一性：不设上限时，实际等待由 provider SDK 的默认值决定，而那是
    #: **不可见**的——本项目实测过一次 ``gen_harness`` 调用挂住 17 分钟以上
    #: 没有任何输出（对端 socket 仍是 ESTABLISHED，进程 0.2% CPU）。串行
    #: 编排下，一条挂住的调用就等于整层停摆，而报告里看不出是"在算"还是"卡了"。
    #: 360s 是按实测分布取的：正常调用 154s 量级，给它 2 倍余量。
    timeout_s: float | None = 360.0

    #: provider SDK 层的自动重试次数。默认 ``0`` —— 这样 ``timeout_s`` 才是
    #: 真正的上限。SDK 默认值（langchain 的 ``max_retries=2``）会把墙钟上限
    #: 悄悄放大成 ``timeout_s × 3``，正是上面那条注释要避免的不可见等待。
    max_retries: int = Field(default=0, ge=0, le=5)


class GraphConfig(_Section):
    """图编排（LangGraph 引擎）—— 可选，顺序版永远是默认。

    第一性：这些开关改变的是"<b>怎么跑</b>"（并发、断点、在哪停），
    不是"跑出什么"。所以它们<b>不进</b> ``stable_hash``：把并发度或中断点
    纳入缓存 key，会因为"这次在 L6 前停了一下"而让全部产物重算一遍。
    """

    #: 在这些节点<b>执行前</b>中断，等外部显式续跑。默认空 ⇒ 一口气跑完。
    #: 用途是把一次长批切成可控的小段（例如在 L6 打补丁前停下来，
    #: 人工看一眼已确认的 PoC 再决定要不要继续）。
    #: 名字用图上的节点名（``l0_attack_surface``…），不是 ``L0``——
    #: LangGraph 的 ``interrupt_before`` 认的是节点名。
    interrupt_before: list[str] = Field(default_factory=list)

    #: 断点数据库文件名，落在 ``<run_dir>/`` 下。
    #: <b>不放 cache 目录</b>：cache 会被 ``--no-cache`` 清空且跨 run 共享，
    #: 一个 thread_id 撞车或清一次缓存就静默毁掉续跑。
    checkpoint_filename: str = "graph.sqlite"
    #: 同时运行的图节点上限。L2 CodeQL 与 L4 fuzz 都吃内存，默认 2 防止内存越界。
    max_concurrency: int = Field(default=2, ge=1, le=8)


class PathConfig(_Section):
    """目录布局。

    第一性：<b>只暴露一个根</b>，其余子目录由 ``Workspace`` 派生。
    多个并列的路径字段（run_root / cache_root / …）迟早会失配——
    比如 cache 指向 A 而 run 指向 B，缓存就永远不会命中，
    而且不报错，只是每次都重算。
    """

    #: 数据根。派生：<root>/runs/<run_id>、<root>/.cache、<root>/snapshots、<root>/repos
    data_root: str = "./data"


# ============================================================ 顶层


class Config(BaseModel):
    """全系统配置。"""

    model_config = ConfigDict(extra="ignore")

    audit_mode: Literal["standard", "strict"] = "standard"
    paths: PathConfig = Field(default_factory=PathConfig)
    llm: LLMConfig = Field(default_factory=LLMConfig)
    graph: GraphConfig = Field(default_factory=GraphConfig)

    l0: L0Config = Field(default_factory=L0Config)
    l1: L1Config = Field(default_factory=L1Config)
    l2: L2Config = Field(default_factory=L2Config)
    l3: L3Config = Field(default_factory=L3Config)
    l4: L4Config = Field(default_factory=L4Config)
    l5: L5Config = Field(default_factory=L5Config)
    l6: L6Config = Field(default_factory=L6Config)
    l7: L7Config = Field(default_factory=L7Config)

    # ---------------------------------------------------------- 加载

    @classmethod
    def load(cls, path: str | Path | None = None) -> Config:
        """从 YAML 加载，叠加环境变量覆盖，最后做校验。

        优先级：环境变量 > YAML > 代码默认值。

        第一性：环境变量这一层是必需的——跑批时常要临时调一个阈值
        （"这次把 keep_threshold 提到 0.8 重跑"），不该为此改文件。
        """
        raw: dict[str, Any] = {}
        if path is not None:
            p = Path(path)
            if not p.exists():
                raise ConfigError(f"配置文件不存在：{p}")
            try:
                raw = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
            except yaml.YAMLError as e:
                raise ConfigError(f"配置文件解析失败：{p}: {e}") from e
            if not isinstance(raw, dict):
                raise ConfigError(
                    f"配置文件顶层必须是映射，实际是 {type(raw).__name__}"
                )

        raw = _apply_env_overrides(raw)
        try:
            return cls.model_validate(raw)
        except Exception as e:  # pydantic ValidationError
            raise ConfigError(f"配置校验失败：{e}") from e

    # ---------------------------------------------------------- 缓存 key

    def stable_hash(self) -> str:
        """配置的内容 hash，用于 artifact 缓存 key。

        第一性：<b>只把影响结果的字段</b>纳入 hash。
        路径和模型名不影响分析结果，纳入它们会导致"换个输出目录就全量重算"。
        """
        payload = {
            "audit_mode": self.audit_mode,
            "l0": self.l0.model_dump(),
            "l1": self.l1.model_dump(exclude={"build_timeout_s"}),
            "l2": self.l2.model_dump(),
            "l3": self.l3.model_dump(),
            "l4": self.l4.model_dump(exclude={"fuzz_time_budget_s", "max_concurrency"}),
            "l5": self.l5.model_dump(),
            "l6": self.l6.model_dump(),
            "l7": self.l7.model_dump(),
        }
        blob = json.dumps(payload, sort_keys=True, ensure_ascii=False)
        return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]


# ============================================================ 内部


#: 环境变量前缀：OHOS_AUDIT__L3__KEEP_THRESHOLD=0.8
_ENV_PREFIX = "OHOS_AUDIT__"


def _apply_env_overrides(raw: dict[str, Any]) -> dict[str, Any]:
    """把 ``OHOS_AUDIT__<SECTION>__<KEY>`` 环境变量合并进配置。

    第一性：用双下划线作分隔符，是为了让节名本身可以含单下划线
    （``l0_attack_surface`` 这种命名在这类项目里很常见）。
    """
    out = json.loads(json.dumps(raw))  # 深拷贝，避免改到调用方的对象

    for env_key, env_val in os.environ.items():
        if not env_key.startswith(_ENV_PREFIX):
            continue
        parts = env_key[len(_ENV_PREFIX) :].lower().split("__")
        if len(parts) != 2:
            continue
        section, key = parts
        out.setdefault(section, {})
        if not isinstance(out[section], dict):
            continue
        out[section][key] = _coerce(env_val)

    return out


def _coerce(value: str) -> Any:
    """把环境变量字符串转成合适的类型。

    第一性：不做完整类型推断——只处理 bool/int/float 三种，
    其余保持字符串交给 Pydantic 校验。过度推断会让 ``"1.0.0"`` 这种版本号
    被误转成 float。
    """
    low = value.strip().lower()
    if low in {"true", "yes", "on"}:
        return True
    if low in {"false", "no", "off"}:
        return False
    try:
        return int(value)
    except ValueError:
        pass
    try:
        return float(value)
    except ValueError:
        return value
