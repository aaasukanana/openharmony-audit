// OHOS-KERNEL-USER-COPY —— copy_from_user 的返回值被丢弃
//
// 第一性：copy_from_user 在部分拷贝时返回未拷贝的字节数（>0），
// 在完全失败时返回非零。把它当语句调用、不检查返回值，
// 后续就会在**未初始化或未完整填充**的内核缓冲区上继续处理，
// 这正是 CWE-20（输入未正确校验）的典型形态。
//
// 模式只匹配"调用被当作语句"的情形：赋给变量后再判断的情形由其它规则管，
// 不在这里重复报，否则同一条代码会被两条规则各报一次（重复计数）。
@unchecked_user_copy@
expression dst, src, n;
@@
 copy_from_user(dst, src, n);
