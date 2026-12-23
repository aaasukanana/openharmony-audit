# OpenHarmony 自动化漏洞审计系统（ohos-audit）

[![GitHub Stars](https://img.shields.io/github/stars/aaasukanana/openharmony-audit?style=social&label=Star)](https://github.com/aaasukanana/openharmony-audit/stargazers) [![GitHub Watchers](https://img.shields.io/github/watchers/aaasukanana/openharmony-audit?style=social&label=Watch)](https://github.com/aaasukanana/openharmony-audit/watchers) [![GitHub Forks](https://img.shields.io/github/forks/aaasukanana/openharmony-audit?style=social&label=Fork)](https://github.com/aaasukanana/openharmony-audit/forks)

面向 OpenHarmony 仓库的逐层自动化漏洞审计流水线。系统把审计拆成 L0–L7 八层，
每层输入/输出都落成可追溯的产物与降级记录，最终输出 Markdown 报告与 SARIF。

## 仓库结构

```
ohos_audit/                     核心 Python 包
├── core/                       配置、产物存取、工作区、LLM 绑定、降级账本等公共层
├── l0_attack_surface/          攻击面收集、规则与目标排序
├── l1_build/                   构建接入、CodeQL 数据库与编译上下文
├── l2_dataflow/                静态规则（CodeQL/SARIF）、差分锚点与线索
├── l3_triage/                  模型分诊（保留/丢弃/存疑）与抑制表
├── l4_poc/                     PoC 生成、沙箱运行与差分验证（通道 A/B/C）
├── l5_ground/                  公告、修复提交、快照、影响矩阵与 CVE/CWE 映射
├── l6_patch/                   补丁生成、隔离编译与双档复跑验证
├── l7_report/                  基准、校准、覆盖矩阵、报告与 SARIF 导出
└── graph/                      CLI、顺序编排、LangGraph 编排与本地工作台
tools/                          NVD 库构建、历史基准与辅助脚本
examples/                       示例规则、补丁与 PoC 样本
tests_metrics/                  文档指标类回归测试
pyproject.toml                  Python 项目配置
Dockerfile.ohos-poc             L4 PoC 沙箱镜像定义
nvd_to_sqlite.py                导入 NVD 数据到 SQLite
```

## 环境要求

- Linux
- Python >= 3.12
- 可选：CodeQL CLI（L2 静态分析）、Docker（L4 沙箱）、
  DeepSeek/Anthropic 等模型服务凭据（L3/L4/L6 等）

## 安装

```bash
# 最小安装：core + 测试（不依赖 LLM 框架）
python -m pip install -e ".[dev]"

# 需要语法树解析 / 模型编排时
python -m pip install -e ".[parse,llm,dev]"

# 等价的可运行入口
ohos-audit --version
python -m ohos_audit.graph.cli --version
```

## 快速使用

### 1. 运行完整流水线

在项目根目录执行：

```bash
python -m ohos_audit.graph.cli run \
  --repo /path/to/git/repo \
  --revision OpenHarmony-v5.0.0-Release \
  --mode standard \
  --data-root ./data \
  --run-id demo-001
```

目标来源三选一：

- `--repo <URL或本地路径>`：单仓，系统独立检出（可用 `--revision` 指定分支/标签/提交）
- `--repos <仓名...>`：使用 `<data-root>/repos/<仓名>` 下已有的多仓源码
- `--discover`：从本地清单/compdb/已有检出中自动选靶（`--discover-fetch` 才允许拉取）

常用参数：

- `--mode standard|strict`：审计档位
- `--engine sequential|langgraph`：编排引擎（`langgraph` 需要 `[llm]` 依赖，
  支持 `--thread-id` 与 `--resume` 断点续跑）
- `--config config.yaml`：指定 YAML 配置
- `show-config` 子命令可打印合并后的生效配置

运行产物位于 `data/runs/<run_id>/`，包括：

- `run_manifest.json`：本次运行清单、配置快照与逐层降级记录
- `logs/`、`artifacts/`、各层中间产物
- `reports/audit-report.md` 与 `reports/results.sarif`（L7 输出）

如果某些外部能力未接入（如 CodeQL、沙箱镜像、模型、L5 外部证据），
流水线会继续执行并在清单与报告覆盖率章节如实记录具名降级。

### 2. 启动本地审计工作台

```bash
python -m ohos_audit.graph.cli serve --data-root ./data --port 8787
```

浏览器打开 `http://127.0.0.1:8787`，可输入 Git 仓库/本地路径查看 L0–L7
各阶段输出并创建任务。工作台能访问服务端本地 Git 路径与执行能力，
请仅在本机使用，不要直接暴露到公网。

### 3. L5 外部证据（可选）

复测历史漏洞或接入公告证据时，可单独运行以下子命令并把产物传给 `run`：

```bash
# 解析本地官方安全公告，导出安全目标
python -m ohos_audit.graph.cli ingest-advisories \
  --root /path/to/security --data-root ./data --run-id advisories-001

# 将公告中的 PR 解析为修复提交
python -m ohos_audit.graph.cli resolve-advisory-fixes \
  --targets ./data/runs/advisories-001/artifacts/security_targets/<hash>.json \
  --data-root ./data --run-id fixes-001

# 构造 fix^ 易受攻击快照
python -m ohos_audit.graph.cli materialize-snapshots \
  --targets ./data/runs/fixes-001/artifacts/resolved_fixes/<hash>.json \
  --repos-root /path/to/repos --data-root ./data --run-id snapshots-001

# 分支/标签影响矩阵
python -m ohos_audit.graph.cli impact-matrix \
  --repo /path/to/repo --introduced <commit> --fix <commit> \
  --data-root ./data --run-id impact-001

# 在本地 Git 历史中为 finding 检索修复候选
python -m ohos_audit.graph.cli match-fix-commits \
  --repo /path/to/repo --findings ./findings.json \
  --data-root ./data --run-id commit-match-001
```

随后在 `run` 中传入 `--security-targets`、`--commit-report`、`--snapshots`、
`--impact-matrix CVE-ID=PATH` 等参数。也可用 `--diff-anchors` 导入
`fix^`/`fix` 差分锚点。

### 4. 模型与沙箱配置

- 模型凭据通过环境变量提供（例如 `DEEPSEEK_API_KEY`、`ANTHROPIC_API_KEY`），
  不要写入仓库或配置模板。
- 配置支持 YAML（`--config`）与环境变量覆盖，格式为
  `OHOS_AUDIT__<SECTION>__<KEY>`，例如
  `OHOS_AUDIT__L1__CODEQL_RAM_MB=3072`。
- 构建 L4 沙箱镜像：

```bash
docker build -t ohos-poc:latest -f Dockerfile.ohos-poc .
```

  并在 YAML 中设置 `l4.sandbox_image: ohos-poc:latest`。
- NVD 数据库可用 `tools/build_nvd_db.py` 生成，并在配置中通过
  `l5.nvd_db` 指向该文件。

## 运行测试

```bash
pytest ohos_audit/ -o addopts= -q
```

`slow`（真实 CodeQL/构建/容器）与 `llm`（真实模型调用）标记的测试默认跳过。

## 结果解读

- L2 静态告警是待核查线索，不等同于已确认漏洞。
- L4 仅在沙箱/约束配置正确时产生动态证据；降级原因会写入运行清单。
- CVE 归属依赖公告与修复提交证据，不能单靠 CWE 或代码位置推断。
