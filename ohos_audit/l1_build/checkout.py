"""构建前校验：这一档要建的究竟是<b>哪一份代码</b>、<b>哪一个环境</b>。

第一性：``BuildRequest`` 同时带着 ``repo``（哪个仓库）与 ``commit``
（哪一份代码），但 L1 交给工具链的只是一个<b>目录</b>。这两者之间原本
没有任何东西保证一致——请求 fix^、目录里停着 HEAD，构建照样成功、
照样产出二进制、照样被缓存成 fix^ 那一条。于是 L4 通道 B 在两份
**完全相同**的代码上比行为，得出"有差异"的结论。

这是本层最危险的一类静默失效，因为它<b>不报错</b>：产物齐全、格式合法、
降级话术也说得通，只有"这两次到底建了什么"是假的。所以这里把
「请求的提交」与「目录实际的提交」对起来：

  · 对不上  → 硬失败，且不进降级链（两种档位构建的是同一个目录，
              换档位解决不了这件事）
  · 证明不了 → 可以继续构建，但产物不带提交锚点，并记一条降级

第二件事是环境。差分验证要的是"除被测代码外完全一致"，那个"外"
就是环境。宿主机构建拿不出任何可比的环境标识，所以配了镜像时
构建在容器内进行，并把运行时解析出的 <b>digest</b>（不是标签）记下来。
标签是可变的、digest 不是；拿标签当锚点等于没有锚点。
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from ohos_audit.core import CommandRunner, StepContext

#: 用来证明工作树停在哪一个提交上。没有它就只能记"证明不了"。
GIT = "git"

#: 容器运行时候选，按顺序取第一个存在的。与 L4 沙箱保持同一套名字。
RUNTIMES: tuple[str, ...] = ("podman", "docker")

#: 解析 digest 与探测运行时的超时。这是元数据操作，不该慢。
PROBE_TIMEOUT_S = 60


@dataclass(frozen=True)
class Checkout:
    """一次构建前校验的结果。

    ``commit`` 有三态，别把它们混成两种：

      · 一个 40 位的 sha  —— 证明成功，工作树就停在这个提交上且干净
      · ``None`` + ``mismatch=False`` —— 证明不了（没 git / 不是仓库 /
        有未提交修改），可以建，但产物不能当差分锚点
      · ``None`` + ``mismatch=True`` —— 证明确实<b>不是</b>请求的那份代码，
        必须拒绝构建
    """

    root: Path
    commit: str | None = None
    mismatch: bool = False
    detail: str = ""

    @property
    def verified(self) -> bool:
        return self.commit is not None


def verify_checkout(
    ctx: StepContext,  # noqa: ARG001 - 与同层其余函数保持同一签名形状
    runner: CommandRunner,
    root: Path,
    commit: str,
) -> Checkout:
    """把「请求的提交」与「目录实际的提交」对起来。

    比的是 ``git rev-parse <commit>^{commit}`` 与 ``git rev-parse HEAD``，
    而不是把 ``commit`` 字符串和 sha 直接比。这样 ``HEAD``、``HEAD~1``
    这类符号名也能正确处理：它们先在<b>这个目录里</b>解析成具体提交，
    再和目录当下的 HEAD 比——``HEAD~1`` 解析出的不是 HEAD，于是正确地
    判为不一致（目录里放的是 HEAD 的代码，不是 HEAD~1 的）。

    校验本身<b>不抛异常</b>：git 缺失、目录不是仓库、命令超时，全部
    表达成"证明不了"。理由是这一层是服务层，L4/L6/L7 四处都在调它，
    为一次元数据探测抛出去，等于让整条流水线停摆。但——"证明不了"
    必须<b>留痕</b>，不能悄悄放过。
    """
    if not root.is_dir():
        return Checkout(root=root, detail=f"源码目录不存在：{root}")

    if runner.which(GIT) is None:
        return Checkout(root=root, detail="环境里没有 git，无法证明构建的是请求的那个提交")

    # 取第一行并 strip：``git rev-parse`` 的输出带换行，直接存进
    # ``built_commit`` 会让锚点末尾多一个 "\n"——它和报告里、别的层里
    # 拿到的 sha 对不上，而这是那种"看起来完全一样"的不相等。
    # 这里空输出只有一种含义：这条命令没给出提交（rev-parse 成功时必有输出）。
    head = _first_line(_git(runner, root, "rev-parse", "HEAD"))
    if not head:
        return Checkout(
            root=root, detail=f"{root} 不是一个可读的 Git 工作树（git rev-parse HEAD 没有输出）"
        )

    wanted = _first_line(
        _git(runner, root, "rev-parse", "--verify", f"{commit}^{{commit}}")
    )
    if not wanted:
        return Checkout(
            root=root,
            detail=f"请求的提交 {commit} 在 {root} 里解析不出来",
        )

    if wanted != head:
        return Checkout(
            root=root,
            mismatch=True,
            detail=(
                f"目录 {root} 停在 {head}，而请求的是 {commit}（{wanted}）；"
                f"继续构建会把 {head} 的产物贴上 {commit} 的标签"
            ),
        )

    # 干净度：有未提交修改时，磁盘上的代码不对应任何提交，
    # 于是"我建的是 xxx"这句话本身就是假的。
    dirty = _git(runner, root, "status", "--porcelain")
    if dirty is None:
        return Checkout(root=root, detail=f"{root} 的工作树状态读不出来（git status 失败）")
    if dirty.strip():
        return Checkout(
            root=root,
            detail=f"{root} 有未提交修改，构建出的代码不对应提交 {commit}",
        )

    return Checkout(root=root, commit=head, detail=f"工作树干净且停在 {head}")


def find_runtime(runner: CommandRunner) -> str | None:
    """找一个可用的容器运行时。没有就返回 ``None``。"""
    for name in RUNTIMES:
        if runner.which(name) is not None:
            return name
    return None


def resolve_image_digest(
    runner: CommandRunner, image: str, runtime: str | None
) -> tuple[str | None, str]:
    """把镜像标签解析成 digest。返回 ``(digest, 错误话术)``。

    第一性：要的是 digest 而不是标签。``ohos-poc:latest`` 是一个可变名字，
    同一个标签在不同时刻指向不同镜像；两次构建都写着同一个标签，
    完全可能来自两个不同的环境。运行时给出的 ``.Id`` 才是内容标识。

    拿不到就返回错误话术，<b>绝不</b>退回标签顶替——那正是假验证
    （"看起来有环境锚点，实际没有"）。调用方会把它转成一条降级。

    ``runtime`` 由调用方传入而不是在这里现找：一次构建里"用什么运行时"
    只能有一个答案，两处各找一次就会在其中一个找不到时给出互相矛盾的结论。
    """
    if not image:
        return None, ""
    if runtime is None:
        return None, (
            f"配置了构建镜像 {image}，但找不到容器运行时"
            f"（{'/'.join(RUNTIMES)} 都不在），无法在镜像内构建"
        )

    probe = runner.run(
        [runtime, "image", "inspect", "--format", "{{.Id}}", image],
        timeout=PROBE_TIMEOUT_S,
    )
    if not probe.ok:
        return None, f"{runtime} image inspect {image} 失败：{probe.describe()}"

    digest = _first_line(probe.stdout)
    if not digest:
        return None, f"{runtime} 没有给出 {image} 的镜像 digest"
    return digest, ""


def container_argv(
    runtime: str,
    image: str,
    root: Path,
    command: list[str],
    *,
    extra_mounts: Sequence[Path] = (),
) -> list[str]:
    """把一条构建命令包成"在镜像内跑"。

    挂载点与工作目录都用<b>同一路径</b>：容器内外路径一致，构建产物里
    记下的绝对路径才在两侧都成立。这一条踩过一次——L4 通道 A 早期把
    宿主路径原样塞进容器作 exec 目标，在容器里根本不存在，而表现只是
    "没有 crash"，和"目标没触发"长得一模一样。

    默认只挂 ``root`` 一个目录，因为精度档的产物（``out/<product>/``）就落在
    它下面。构建若被改成往仓库外写东西，这里必须同步加上挂载点——
    少了它的后果同样是不报错，只是产物在宿主侧凭空消失。

    ``extra_mounts`` 就是那个"同步加上"的入口。当前唯一的调用方是
    ``compdb.build_precision``：它要跑的构建脚本（``buildwrap``）故意放在
    **仓库外**（放进仓里会让工作树变脏，产物就丢了提交锚点），所以必须
    显式挂进去。按同一路径挂载，脚本里的 ``cd <checkout>`` 在容器内照样成立。
    """
    mounts = [f"{path}:{path}" for path in (root, *extra_mounts)]
    return [
        runtime, "run", "--rm",
        *[arg for mount in mounts for arg in ("-v", mount)],
        "-w", str(root), image, *command,
    ]


def _git(runner: CommandRunner, root: Path, *args: str) -> str | None:
    """跑一条 git 命令。成功返回 stdout（可能为空串），失败返回 ``None``。

    空串与 ``None`` 必须分开：``git status --porcelain`` 在干净工作树上
    返回空串（成功），在出错时返回 ``None``。把两者都当"空"处理，
    干净度检查就会在 git 报错时静默通过。
    """
    try:
        result = runner.run([GIT, "-C", str(root), *args], timeout=PROBE_TIMEOUT_S)
    except Exception:  # noqa: BLE001 - 元数据探测不许影响可用性
        return None
    if not result.ok:
        return None
    return result.stdout or ""


def _first_line(text: str | None) -> str:
    for line in (text or "").splitlines():
        if line.strip():
            return line.strip()
    return ""
