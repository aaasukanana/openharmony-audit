// OHOS 漏洞模式的样例代码 —— 用于验证六条查询真的能检出。
//
// 结构刻意贴近真实 OpenHarmony 代码：
//   · 特权操作声明在**服务接口**上，Stub 类继承它（IRemoteStub<ISoftBusServer>）
//   · 两种分发形态都有：查表（memberFuncMap_）与直接调用
//   · 权限校验写在处理函数里，而不是 OnRemoteRequest 里
#include "stubs.h"
#include <cstdlib>

// securec 的安全变体（真实代码里来自 securec.h，OpenHarmony 自己大量使用）
int memcpy_s(void *dest, unsigned int destMax, const void *src, unsigned int count);

class Widget { public: int field; };
bool LooksLikeWidget(void *);


// ============================================================ 服务接口
//
// 真实 OHOS 里特权操作声明在 ISoftBusServer 这类接口上，
// Stub 经 IRemoteStub<T> 继承它。OHOS-SA-002 判据要求
// 「处理函数调用的是服务接口上的操作」，所以这一层不能省。

class IVulnService {
public:
    virtual int WriteFile(const char *path, int mode) = 0;
    virtual int RelayToOtherSa(void *obj) = 0;
};


// ── 命中 OHOS-SA-001 / SA-002：Stub 类内没有任何调用方权限校验
//     对应 CVE-2023-0035（softbus_client_stub）/ CVE-2023-0036 的缺陷模式
//
//     分发形态一：入口用 if 链直接分发
class VulnStub : public IRemoteStub<IVulnService> {
public:
    int OnRemoteRequest(int code, MessageParcel &data, MessageParcel &reply) {
        if (data.ReadInterfaceToken() != 1) {       // 只校验接口描述符，不校验调用方
            return -1;
        }
        return Dispatch(code, data, reply);
    }

    int OnWriteInner(MessageParcel &data, MessageParcel &reply) {
        (void)reply;
        return WriteFile("/data/x", data.ReadInt32());
    }

    int OnRelayInner(MessageParcel &data, MessageParcel &reply) {
        (void)reply;
        return RelayToOtherSa(data.ReadRemoteObject());
    }

    int Dispatch(int code, MessageParcel &data, MessageParcel &reply) {
        if (code == 1) { return OnWriteInner(data, reply); }
        if (code == 2) { return OnRelayInner(data, reply); }
        return 0;
    }
};

//     分发形态二：查表分发（真实 OHOS 的写法）。
//     处理函数由 `&Class::Method` 登记，入口经成员指针调用 ——
//     后者在 AST 里不是一次可解析的调用，所以这条路径只能靠取址表达式认出来。
class RegisteredStub : public IRemoteStub<IVulnService> {
public:
    typedef int (RegisteredStub::*Handler)(MessageParcel &, MessageParcel &);

    RegisteredStub();

    int OnRemoteRequest(int code, MessageParcel &data, MessageParcel &reply) {
        (void)code;
        return (this->*handler_)(data, reply);
    }

    int OnWriteInner2(MessageParcel &data, MessageParcel &reply) {
        (void)reply;
        return WriteFile("/data/z", data.ReadInt32());
    }

    Handler handler_;
};

RegisteredStub::RegisteredStub() : handler_(&RegisteredStub::OnWriteInner2) {}


// ── 阴性对照：处理函数里做了调用方校验，不应报
class SafeStub : public IRemoteStub<IVulnService> {
public:
    int OnRemoteRequest(int code, MessageParcel &data, MessageParcel &reply) {
        return Dispatch(code, data, reply);
    }

    int OnWriteInner(MessageParcel &data, MessageParcel &reply) {
        if (!AccessTokenKit::VerifyAccessToken(IPCSkeleton::GetCallingTokenID())) {
            return -1;
        }
        (void)reply;
        return WriteFile("/data/y", data.ReadInt32());
    }

    int Dispatch(int code, MessageParcel &data, MessageParcel &reply) {
        if (code == 1) { return OnWriteInner(data, reply); }
        return 0;
    }
};

// ── 阴性对照：入口集中校验（真实修复形态 —— master 把逐个处理函数的校验
//     改成了入口查 memberPermissionMap_），处理函数里不再重复校验，不应报。
class GuardedEntryStub : public IRemoteStub<IVulnService> {
public:
    int OnRemoteRequest(int code, MessageParcel &data, MessageParcel &reply) {
        if (!AccessTokenKit::VerifyAccessToken(IPCSkeleton::GetCallingTokenID())) {
            return -1;
        }
        return Dispatch(code, data, reply);
    }

    int OnWriteInner(MessageParcel &data, MessageParcel &reply) {
        (void)reply;
        return WriteFile("/data/w", data.ReadInt32());
    }

    int Dispatch(int code, MessageParcel &data, MessageParcel &reply) {
        if (code == 1) { return OnWriteInner(data, reply); }
        return 0;
    }
};

// ── 阴性对照：回调型处理函数，不应报。
//
//     它所在的类同样没有任何调用方校验，处理函数自己也不校验 ——
//     按"两级都无校验"会误报。真正的区别是处理函数做的事：
//     它只是把通知转给**本类**的监听器，没有调用服务接口上的特权操作。
//     （真实对应：SoftBusClientStub 的 OnChannelOpenedInner 一族。）
class CallbackStub : public IRemoteStub<IVulnService> {
public:
    int OnRemoteRequest(int code, MessageParcel &data, MessageParcel &reply) {
        return Dispatch(code, data, reply);
    }

    int OnChannelOpenedInner(MessageParcel &data, MessageParcel &reply) {
        (void)reply;
        OnChannelOpened(data.ReadInt32());
        return 0;
    }

    // 回调声明在本类里，不是服务接口上的操作
    void OnChannelOpened(int channelId);

    int Dispatch(int code, MessageParcel &data, MessageParcel &reply) {
        if (code == 1) { return OnChannelOpenedInner(data, reply); }
        return 0;
    }
};


// ============================================================ 其余五条模式

// ── 命中 OHOS-IPC-001：ReadParcelable 结果未判空即解引用
int DecodeMessage(MessageParcel &data) {
    IRemoteObject *obj = (IRemoteObject *)data.ReadParcelable();
    return *(int *)obj->target;
}

// ── 阴性对照：判空后再解引用，不应报
int SafeDecode(MessageParcel &data) {
    IRemoteObject *obj = (IRemoteObject *)data.ReadParcelable();
    if (obj == nullptr) {
        return -1;
    }
    return *(int *)obj->target;
}

// ── 命中 OHOS-IPC-002：Parcel 长度直接用于 memcpy
int CopyPayload(MessageParcel &data, char *dst) {
    int len = data.ReadInt32();
    memcpy(dst, data.ReadBuffer(), len);
    return len;
}

// ── 命中 OHOS-IPC-002（真实形态）：OpenHarmony 自己用的是 memcpy_s 而不是 memcpy。
//     实测真实仓库里 memcpy_s 有 157 处、memcpy 只有 1 处，所以 sink 词表
//     必须含 memcpy_s —— 否则这条规则在真实代码上一条都匹配不到。
int CopyPayloadS(MessageParcel &data, char *dst, unsigned int dstLen) {
    unsigned int len = data.ReadUint32();
    memcpy_s(dst, dstLen, data.ReadBuffer(), len);
    return (int)len;
}

// ── 阴性对照：长度有上界校验，不应报
int SafeCopy(MessageParcel &data, char *dst) {
    int len = data.ReadInt32();
    if (len < 0 || len > 1024) {
        return -1;
    }
    memcpy(dst, data.ReadBuffer(), len);
    return len;
}

// ── 命中 OHOS-IPC-003：裸指针隐式构造 sptr
sptr<Widget> UnsafeWrap(Widget *raw) {
    return sptr<Widget>(raw);
}

// ── 命中 OHOS-IPC-004：Parcel 读出的对象未经类型判定即转型
int UnsafeCast(MessageParcel &data) {
    void *p = data.ReadParcelable();
    Widget *w = static_cast<Widget *>(p);
    return w->field;
}

// ── 命中 OHOS-IPC-005：Parcel 读出的下标直接用于数组访问（越界读/写）
//     对应 CVE-2023-43756 等越界读一族。
int IndexIntoArray(MessageParcel &data) {
    int idx = data.ReadInt32();
    int arr[16];
    return arr[idx];                            // 无上界校验 -> 越界读
}

// ── 阴性对照：下标做过上界校验，不应报。
int SafeIndexIntoArray(MessageParcel &data) {
    int idx = data.ReadInt32();
    int arr[16];
    if (idx < 0 || idx >= 16) {
        return -1;
    }
    return arr[idx];                            // 已校验上界
}

// ── 阴性对照：遍历控制变量（i 由固定常量 bound 约束），不应报。
int LoopIndexIntoArray(MessageParcel &data) {
    int arr[16];
    for (int i = 0; i < 16; i++) {
        arr[i] = i;                             // 遍历下标，非攻击者可控
    }
    return arr[0];
}

// ── 命中 OHOS-IPC-006：Parcel 读出的长度参与乘法后用于分配（整数回绕 → CWE-190）
//     对应 CVE-2024-21845 等 integer overflow → heap overflow 一族。
void *AllocOverflow(MessageParcel &data) {
    int n = data.ReadInt32();
    int nbytes = n * sizeof(int);               // n 攻击者可控 -> nbytes 可回绕
    return malloc(nbytes);                      // 回绕后的"假小"长度 -> 分配过小
}

// ── 命中 OHOS-IPC-006（加法形态）：Parcel 长度 + 常数后用于 memcpy
int CopyWithAddOverflow(MessageParcel &data, char *dst) {
    int len = data.ReadInt32();
    int total = len + 16;                       // 可回绕
    memcpy(dst, data.ReadBuffer(), total);      // 回绕 -> 越界写
    return total;
}

// ── 阴性对照：长度先做过上界校验再运算，不应报
void *SafeAlloc(MessageParcel &data) {
    int n = data.ReadInt32();
    if (n > 1000) {                             // 上界校验
        return nullptr;
    }
    int nbytes = n * sizeof(int);
    return malloc(nbytes);
}

// ── 阴性对照：转型前做过类型判定，不应报
int SafeCast(MessageParcel &data) {
    void *p = data.ReadParcelable();
    if (!LooksLikeWidget(p)) {
        return -1;
    }
    Widget *w = static_cast<Widget *>(p);
    return w->field;
}


// ============================================================ 接口令牌（OHOS-IPC-007）
//
// 令牌是**成对**的：Proxy 侧 WriteInterfaceToken，Stub 侧 ReadInterfaceToken
// 与 GetDescriptor() 比对。缺了它，任何进程都能拿别的接口的 code 打进来。
//
// 对应 CVE-2023-0035（communication_dsoftbus：33 处 WriteInterfaceToken
// + 4 处 ReadInterfaceToken，横跨 9 个文件）与 CVE-2023-0036
// （inputmethod_imf：PlatformCallbackStub::OnRemoteRequest 开头补令牌比对）。

class ITokenService {
public:
    virtual int Ping(int v) = 0;
};

// ── 命中 OHOS-IPC-007（Stub 侧）：入口直接消费 Parcel，从不读接口令牌
class TokenlessStub : public IRemoteStub<ITokenService> {
public:
    int OnRemoteRequest(int code, MessageParcel &data, MessageParcel &reply) {
        int v = data.ReadInt32();               // ← 消费 Parcel 数据
        (void)reply;
        return v + code;
    }
};

// ── 阴性对照（Stub 侧）：入口先比对接口令牌再消费，不应报
class TokenGuardStub : public IRemoteStub<ITokenService> {
public:
    int OnRemoteRequest(int code, MessageParcel &data, MessageParcel &reply) {
        int32_t token = data.ReadInterfaceToken();
        if (token != GetDescriptor()) {
            return -1;
        }
        int v = data.ReadInt32();
        (void)reply;
        return v + code;
    }
};

// ── 命中 OHOS-IPC-007（Proxy 侧）：SendRequest 前从不写接口令牌
int TokenlessProxyCall(IRemoteObject *remote) {
    MessageParcel data;
    data.WriteInt32(7);
    MessageParcel reply;
    return remote->SendRequest(1, data, reply, 0);
}

// ── 阴性对照（Proxy 侧）：先写令牌再发，不应报
int TokenGuardProxyCall(IRemoteObject *remote) {
    MessageParcel data;
    data.WriteInterfaceToken(0x1234);
    data.WriteInt32(7);
    MessageParcel reply;
    return remote->SendRequest(1, data, reply, 0);
}

// Historical mechanism regression: safe unrelated calls must not erase dangerous calls.
void UnrelatedSafeCopy(char *dst, const char *src) {
    memcpy_s(dst, 64, src, 4);
}
int CopyAlias(MessageParcel &data, char *dst) {
    int len = data.ReadInt32();
    int count = len;
    memcpy(dst, data.ReadBuffer(), count);       // alias-positive
    return count;
}
void CopyHelper(char *dst, const char *src, int count) {
    memcpy(dst, src, count);                    // helper-positive
}
void CopyIndirect(MessageParcel &data, char *dst) {
    int len = data.ReadInt32();
    CopyHelper(dst, data.ReadBuffer(), len);
}
int PostGuardCopy(MessageParcel &data, char *dst) {
    int len = data.ReadInt32();
    memcpy(dst, data.ReadBuffer(), len);         // post-guard-positive
    if (len > 100) return -1;
    return len;
}
int ComparisonOnlyCopy(MessageParcel &data, char *dst) {
    int len = data.ReadInt32();
    bool observed = len < 100;
    memcpy(dst, data.ReadBuffer(), len);         // comparison-positive
    return observed;
}
int GuardedAliasCopy(MessageParcel &data, char *dst) {
    int len = data.ReadInt32();
    if (len < 0 || len > 100) return -1;
    int count = len;
    memcpy(dst, data.ReadBuffer(), count);       // guarded-alias-negative
    return count;
}
int IndexAlias(MessageParcel &data) {
    int idx = data.ReadInt32();
    int copy = idx;
    int arr[16];
    return arr[copy];                           // index-alias-positive
}
int IndexPostGuard(MessageParcel &data) {
    int idx = data.ReadInt32();
    int arr[16];
    int value = arr[idx];                       // index-post-guard-positive
    if (idx >= 16) return -1;
    return value;
}

int UncheckedPointer(int *pointer) {
    return *pointer;                            // null-pointer-positive
}
int GuardedPointer(int *pointer) {
    if (pointer == nullptr) return -1;
    return *pointer;                            // null-pointer-negative
}
int PostGuardPointer(int *pointer) {
    int result = *pointer;                      // null-late-guard-positive
    if (pointer == nullptr) return -1;
    return result;
}

int IndexWeakBound(MessageParcel &data) {
    int idx = data.ReadInt32();
    int arr[16];
    if (idx < 0 || idx >= 1024) return -1;
    return arr[idx]; // index-too-large-bound-positive
}
int IndexNegativeAllowed(MessageParcel &data) {
    int idx = data.ReadInt32();
    int arr[16];
    if (idx >= 16) return -1;
    return arr[idx]; // index-negative-allowed-positive
}
int CopyNegativeAllowed(MessageParcel &data, char *dst) {
    int len = data.ReadInt32();
    if (len > 100) return -1;
    memcpy(dst, data.ReadBuffer(), len); // length-negative-allowed-positive
    return len;
}

int CopyWeakCapacity(MessageParcel &data) {
    int len = data.ReadInt32();
    char dst[16];
    if (len < 0 || len > 1024) return -1;
    memcpy(dst, data.ReadBuffer(), len); // length-too-large-bound-positive
    return len;
}
int CopyCorrectCapacity(MessageParcel &data) {
    int len = data.ReadInt32();
    char dst[16];
    if (len < 0 || len > 16) return -1;
    memcpy(dst, data.ReadBuffer(), len); // length-capacity-negative
    return len;
}
int SafeLibraryWrongCapacity(MessageParcel &data) {
    int len = data.ReadInt32();
    char dst[16];
    memcpy_s(dst, 1024, data.ReadBuffer(), len); // securec-wrong-capacity-positive
    return len;
}

// Descriptor ownership includes LiteOS-style direct syscall release.
#include <sys/socket.h>
#include <sys/syscall.h>
extern "C" long __syscall(long, long);
int LeakedSocket() {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    return 0; // descriptor-leak-positive
}
int ClosedSocketViaSyscall() {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    __syscall(SYS_close, fd);
    return 0; // descriptor-syscall-negative
}

// A pointer-to-helper contract from mksh CVE-2025-25218.
static unsigned hash(const char *p) { return static_cast<unsigned>(*p); }
int UnguardedHashCall(const char *name) {
    return hash(name); // null-helper-positive
}
int GuardedHashCall(const char *name) {
    if (name == 0) return -1;
    return hash(name); // null-helper-negative
}
