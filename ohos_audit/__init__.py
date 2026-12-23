"""OpenHarmony 自动化漏洞审计系统。

分层结构（详见 web/dev-guide.html 与 web/dev-scaffold.html）::

    core/               八层共用的基础设施（本包唯一"已实现"的部分）
    l0_attack_surface/  攻击面建模与靶标规划
    l1_build/           构建服务层
    l2_dataflow/        精确数据流分析
    l3_triage/          两级剪枝
    l4_poc/             PoC 生成与执行闭环（双通道）
    l5_ground/          CVE/CWE 接地与分支影响矩阵
    l6_patch/           补丁生成与双重验证
    l7_report/          报告 / 回归基准 / 性能计量
    graph/              LangGraph 主图组装

除 ``core`` 之外，其余各层当前是<b>骨架</b>：契约与签名齐全，
函数体带 ``TODO(step-N)`` 标记，按 web/dev-scaffold.html 里的步骤逐步填实。
"""

__version__ = "0.1.0"
