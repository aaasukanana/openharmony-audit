/**
 * @name Parcel 读出的长度经算术回绕后用于内存操作
 * @description 从 MessageParcel 读出的长度（ReadInt32/ReadUint32 等）参与乘法/加法
 *              运算、结果未经上界校验即用作内存分配或拷贝长度；攻击者可构造使运算
 *              整数回绕（overflow/wrap）的值，得到一个远小于实际长度的"假长度"，
 *              造成堆溢出/越界写。
 * @kind problem
 * @problem.severity error
 * @security-severity 8.0
 * @precision medium
 * @id cpp/ohos/parcel-unchecked-arithmetic
 * @tags security
 *       external/cwe/cwe-190
 *
 * 对应 OpenHarmony 历史 CVE 的整数溢出一族（CWE-190）：
 *   CVE-2024-21845 / CVE-2024-21851（heap overflow through integer overflow）
 *   CVE-2025-0587 / CVE-2025-20024（arithmetic overflow → arbitrary code execution）
 *   这些 CVE 大量源自 IPC 反序列化里"长度先参与运算、再用于分配/拷贝"而漏了校验。
 *
 * ## 与 IPC-002（CWE-787 越界写）的分工
 *
 * IPC-002 管「Parcel 长度 → memcpy/分配」且**不查算术回绕**（只查有没有上界校验）。
 * 本查询补的正是 IPC-002 头部注释里明确写下的留白：
 *
 *     > hasUpperBoundCheck 只查有没有上界校验，不查算术回绕。
 *     > 而 190（整数溢出）要求长度参与运算时真的溢出回绕 ——
 *     > 那是另一个机制，本查询抓不到，挂 190 是超额声明。
 *
 * 本查询补的就是那段：source 是 Parcel 读出值<b>参与 MulExpr/AddExpr</b>，
 * 结果再流入内存操作。两者在 NVD 证据上不完全重叠：
 *   越界写主走"长度直接用于 memcpy"（IPC-002，CWE-787 29 条），
 *   整数溢出主走"长度先运算"（CWE-190 10 条）。CWE-190 是既有一族都没接住的空档。
 *
 * ## 判据的保守倾向（与 SA-001 / IPC-002 / IPC-005 同一哲学）
 *
 * 判"已校验"放宽 → 漏报可控；收紧 → 海量误报。故排除：
 *   · 使用之前存在支配使用点的上界比较—— hasUpperBoundCheck
 *   · safe lib 兜底（memcpy_s 的 destMax 是编译期常量 → 由 securec 兜底）
 *   · NAPI 桥接层
 */

import cpp
import OhosFlow

/** 从 Parcel 读出的标量。 */
predicate isParcelReadInt(FunctionCall fc) {
  exists(string n | n = fc.getTarget().getName() |
    n in ["ReadInt32", "ReadUint32", "ReadInt64", "ReadUint64"]
  )
}

/** 内存分配 / 拷贝的长度消费者 —— 与 IPC-002 同词表。 */
predicate isLengthConsumer(FunctionCall fc) {
  exists(string n | n = fc.getTarget().getName() |
    n in ["memcpy", "memmove", "memset", "malloc", "calloc", "alloca",
          "memcpy_s", "memmove_s", "memset_s",
          "ReadRawData", "ReadBuffer", "ReadCString", "ReadString"]
  )
}

/** NAPI 桥接层 —— 校验模型由 NAPI 承担。 */
predicate isNapiBridge(File f) {
  exists(string path | path = f.getAbsolutePath() | path.toLowerCase().matches("%napi%"))
}

/** 排除测试 / mock / NAPI。 */
predicate inProductionCode(Expr e) {
  not e.getFile().getAbsolutePath().matches("%/test%")
  and not e.getFile().getBaseName().matches("%_test.c%")
  and not e.getFile().getBaseName().matches("%unittest%")
  and not e.getFile().getAbsolutePath().matches("%fuzztest%")
  and not e.getFile().getBaseName().matches("%_fuzzer.c%")
  and not isNapiBridge(e.getFile())
}

/** 值是否经过上界/区间校验（if 分支子条件 或 断言宏，含与常量比较）。
    与 0 比是下界检查，挡不住回绕，不算数。 */
predicate hasUpperBoundCheck(Variable v, Expr use) {
  exists(VariableAccess access | access.getTarget() = v | upperBoundAt(access, use))
}

/**
 * 安全库目标容量是固定常量（memcpy_s 的 destMax）→ 由 securec 兜底，不越界。
 * 与 IPC-002 的 isSafeLib 同判据。
 */
predicate isSafeLibSink(FunctionCall sink) {
  isLengthConsumer(sink) and
  sink.getTarget().getName().matches("%_s") and
  exists(Expr capExpr | capExpr = sink.getArgument(1) and exists(capExpr.getValue()))
}

/**
 * 判定一条「Parcel 读出 → 参与乘法/加法 → 结果流入内存操作长度」链。
 *
 * 全结构化、不依赖 dataflow API（对它脆弱）：
 *   · len = data.ReadInt32()   —— v.getAnAssignedValue() = read
 *   · arith 是 MulExpr/AddExpr，是 v 的<b>直接所在</b>或不变量 v2 的赋值右值
 *     （`nbytes = n * sizeof(int)`：arith 就是 v2=nbytes 的 assigned value）
 *   · 内存操作实参是 arith 本身（`malloc(n * 4)`），或是不变量 v2 的访问
 *     （`malloc(nbytes)`）
 *   · v 未做过上界校验
 */
from FunctionCall read, Variable v, FunctionCall sinkCall
where
  isParcelReadInt(read) and
  v.getAnAssignedValue() = read and
  not hasUpperBoundCheck(v, sinkCall) and
  exists(BinaryArithmeticOperation arith |
    (arith instanceof MulExpr or arith instanceof AddExpr) and
    arith.getAnOperand().getAChild*() = v.getAnAccess()
  ) and
  isLengthConsumer(sinkCall) and
  (
    // 形态A：实参直接是含 v 的算术表达式
    exists(Expr argA | argA = sinkCall.getAnArgument() and
            argA.getAChild*() = v.getAnAccess())
    or
    // 形态B：实参是不变量 v2，v2 的赋值右值是含 v 的算术表达式
    exists(Variable v2, BinaryArithmeticOperation arith2 |
      arith2.getAnOperand().getAChild*() = v.getAnAccess() and
      v2.getAnAssignedValue() = arith2 and
      sinkCall.getAnArgument().(VariableAccess).getTarget() = v2
    )
  ) and
  not isSafeLibSink(sinkCall) and
  inProductionCode(sinkCall)
select sinkCall,
  "Parcel 读出的 $@ 参与算术运算后未经上界校验即用作内存操作长度，攻击者可构造整数回绕造成溢出（CWE-190，历史 CVE：整数溢出一族）。",
  v, v.getName()
