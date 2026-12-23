"""双版本构建 —— L1 build_service 的一层薄封装。

本模块不自己实现构建。它存在的意义只有一个：保证两次构建走同一条路径、
共享同一份缓存，并强制校验"除被测代码外完全一致"。
"""

from __future__ import annotations

import os
from pathlib import Path

from ohos_audit.core import (
    Base,
    BuildError,
    BuildRequest,
    BuildResult,
    BuildService,
    Instrument,
    StepContext,
    instrument,
)


class VariantPair(Base):
    vulnerable_binary: str
    fixed_binary: str
    image: str = ""          # 执行用的容器镜像
    workdir: str = ""        # 挂载给沙箱的工作目录
    image_digest: str = ""
    #: 两侧二进制各自由哪个提交构建而来（L1 校验工作树后回填的实际值，
    #: 不是请求值的转抄）。进报告，用来回答"到底比了哪两份代码"。
    vuln_commit: str = ""
    fixed_commit: str = ""
    sink_symbol: str = ""
    sink_file: str = ""
    sink_line: int = 0
    identical_env: bool = False  # 必须为 True，否则差分结论不可信
    instrumented: bool = False
    detail: str = ""


@instrument("L4", "build_variants")
def build_variants(
    ctx: StepContext,
    svc: BuildService,
    repo: str,
    commit_vuln: str,
    commit_fixed: str,
    target: str,
    sink: Instrument | None = None,
    *,
    image: str = "",
    source_root_vuln: str | None = None,
    source_root_fixed: str | None = None,
) -> VariantPair:
    """在 fix^ 与 fix 上各构建一次，并校验两次只差被测代码。

    "只差被测代码"要<b>两半证据</b>，缺一不可：

      · 环境那一半 —— ``image_digest`` 相同（且非空）。环境不同则行为差异
        可能来自环境而非代码 ⇒ 假验证通过。
      · 代码那一半 —— ``built_commit`` 不同（且都非空）。这一半原先没人查，
        而它恰恰是更隐蔽的一边：两次构建都指向同一个工作树时，
        环境一样、参数一样、产物齐全，唯一的问题是它们建的是<b>同一份代码</b>。
        于是"行为有差异"只能来自非确定性，判据却会判通过。

    ``source_root_vuln`` / ``source_root_fixed`` 是 L5 物化出的两个快照目录。
    不给的话构建服务只会去建 ``repos/<repo>`` 那一份工作树，而它不可能
    同时停在 fix^ 和 fix 上——L1 会当场判失败（``commit_mismatch``）并说明
    原因。那是有意的：宁可显式失败，也不在两份一样的代码上给出差分结论。
    """
    def request(commit: str, source_root: str | None) -> BuildRequest:
        """两次构建的唯一差别就是这两个参数 —— 写成参数而不是复制两份 kwargs。

        除了 ``commit`` 与 ``source_root``，其余全部写死在同一处：差分验证的前提
        "除被测代码外完全一致"于是不靠"两边记得改一样"，而是**没有第二个地方可改**。
        """
        return BuildRequest(
            repo=repo,
            commit=commit,
            source_root=source_root,
            target=target,
            tier="precision",
            sanitizers=["address"],
            instrument=[sink] if sink else [],
            image=image or None,
        )

    vuln = svc.build(request(commit_vuln, source_root_vuln))
    fixed = svc.build(request(commit_fixed, source_root_fixed))

    for label, result, commit in (
        ("fix^", vuln, commit_vuln), ("fix", fixed, commit_fixed)
    ):
        if result.status != "ok" or not result.binary:
            raise BuildError(_no_carrier(repo, commit, label, result))

    if not vuln.image_digest:
        raise BuildError(
            f"{repo} 的构建没有返回 image_digest，无法证明两次构建环境一致，"
            f"差分结论不可信"
        )
    if vuln.image_digest != fixed.image_digest or sorted(vuln.flags) != sorted(fixed.flags):
        raise BuildError(
            f"{repo} 两次构建环境不一致："
            f"digest {vuln.image_digest} vs {fixed.image_digest}；"
            f"flags {vuln.flags} vs {fixed.flags}"
        )

    code = _code_identity(vuln.built_commit, fixed.built_commit, repo)
    if code:
        raise BuildError(code)

    workdir = _common_parent(vuln.binary or "", fixed.binary or "")
    return VariantPair(
        vulnerable_binary=vuln.binary or "",
        fixed_binary=fixed.binary or "",
        image=image,
        workdir=workdir,
        image_digest=vuln.image_digest,
        vuln_commit=vuln.built_commit or "",
        fixed_commit=fixed.built_commit or "",
        sink_symbol=sink.symbol if sink else "",
        sink_file=sink.file if sink else "",
        sink_line=sink.line if sink else 0,
        identical_env=True,
        instrumented=bool(sink),
        detail=f"flags={sorted(vuln.flags)}",
    )


def _code_identity(
    vuln_commit: str | None, fixed_commit: str | None, repo: str
) -> str:
    """校验两次构建的<b>代码</b>确实不同。返回空串表示通过。

    单独抽成函数是因为"没有锚点"和"锚点相同"是两种不同的失败，
    话术必须分开——把它们合成一句"环境有问题"，排查方向会整个偏掉：
    前者要去看构建服务有没有回填，后者要去看那两个快照目录是不是指到了
    同一个地方。
    """
    if not vuln_commit or not fixed_commit:
        return (
            f"{repo} 的构建没有返回 built_commit，无法证明两次构建用的是"
            f"fix^ 与 fix 两份代码（拿到 {vuln_commit!r} / {fixed_commit!r}）；"
            f"差分结论不可信"
        )
    if vuln_commit == fixed_commit:
        return (
            f"{repo} 两次构建用的是同一个提交 {vuln_commit}；"
            f"它们构建的是同一份代码，行为差异不可能来自修复，"
            f"差分结论不可信"
        )
    return ""


def _no_carrier(repo: str, commit: str, label: str, result: BuildResult) -> str:
    """没有二进制时，说清是**哪一种**没有 —— 两句话指向两种完全不同的处置。

    第一性：``status="ok"`` 与"有二进制"是两件事，而这个仓恰恰经常只有前者。
    L1 的精度档在本地编不动时会**采纳交付导入的编译数据库**（那是给 L2 建库用的
    编译参数），此时 ``status=ok`` 且 ``binary=None``。原先这里统一报
    "构建失败：status=ok"——一句话自相矛盾，读者会去找一个并不存在的构建失败，
    而真正的原因（交付件里没有链接步骤、本机也没编过）一个字都没说。

    两者的区别不是措辞：构建失败要去看工具链与依赖；采纳导入件则是**这条通道
    在本轮结构上不可能成立**，要么让交付侧把构建产物一并交付并在 intake 里登记，
    要么给这个仓一条本机构建的路。报告读者据此决定是否继续查这个仓。
    """
    if result.status != "ok":
        return (
            f"{repo}@{commit}（{label}）构建失败：status={result.status}"
            f" degraded_to={result.degraded_to}"
        )
    flags = sorted(result.flags or ())
    if "compdb=imported" in flags:
        # 交付的 compile_commands.json 里只有**编译**命令（clang -c … -o x.o），
        # 链接那一步不是编译器调用，procdb 这类记录器根本不会收它。所以
        # "把导入的 compdb 重放一遍"能编出 .o，永远编不出可运行的二进制。
        return (
            f"{repo}@{commit}（{label}）没有本机构建产物，因此差分没有载体："
            f"该仓的精度档采纳的是交付导入的编译数据库（flags={flags}）。"
            f"采纳只带来编译参数——交付的 compile_commands.json 里只有编译命令、"
            f"没有链接步骤，重放它能产出目标文件但产不出可运行的二进制；"
            f"而交付的影子树里也没有链接产物。通道 B 需要一个真编出来的程序："
            f"要么由交付侧连构建产物一并交付（并在 intake 里登记），"
            f"要么给这个仓一条本机构建的路"
        )
    return (
        f"{repo}@{commit}（{label}）构建报告成功却没有二进制（flags={flags}）："
        f"差分没有载体，而'没有产物'与'产物里没有行为差异'在判据上完全不同"
    )


def _common_parent(a: str, b: str) -> str:
    """两次构建产物的公共父目录 —— 挂进沙箱的就是它。

    公共祖先过浅（根目录）时返回空：宁可不挂，也不能把整个文件系统挂进容器。
    """
    if not a or not b:
        return ""
    left, right = Path(a).resolve().parent, Path(b).resolve().parent
    if left == right:
        return str(left)
    try:
        common = Path(os.path.commonpath([left, right]))
    except ValueError:
        return ""
    return "" if len(common.parts) < 3 else str(common)
