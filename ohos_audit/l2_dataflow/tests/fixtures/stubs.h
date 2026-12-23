// OpenHarmony IPC 接口的最小化替身，仅用于验证查询能命中
#include <cstdint>
#include <cstring>

struct MessageParcel {
    int32_t ReadInt32();
    uint32_t ReadUint32();
    int32_t ReadInterfaceToken();
    bool WriteInterfaceToken(int32_t descriptor);
    bool WriteInt32(int32_t value);
    const char *ReadBuffer();
    void *ReadParcelable();
    void *ReadRemoteObject();
    int32_t ReadType();
};

struct IRemoteObject {
    void *target;
    // 真实签名是
    //   virtual int SendRequest(uint32_t code, MessageParcel &data,
    //                           MessageParcel &reply, MessageOption &option)
    // 样例里 option 简化为 int —— 接口令牌规则的判据落在**第 2 个实参**
    // 那个 MessageParcel 上，与 option 的类型无关。
    int SendRequest(uint32_t code, MessageParcel &data, MessageParcel &reply, int option);
};

// IPC Stub 基类的最小化替身。真实实现是
//   template <typename T> class IRemoteStub : public IPCObjectStub, public T
// 「服务接口是 Stub 的基类」这一点是 OHOS-SA-002 判据的落点，
// 所以样例里必须如实建模，否则测不出真实结构。
class IPCObjectStub {
public:
    // 真实签名是 `virtual const char *GetDescriptor() const`（IRemoteBroker）。
    // 样例里与 ReadInterfaceToken() 同型（int32_t）—— 接口令牌规则判的是
    // 「有没有把读到的令牌拿来比对」，两边类型一致才编得过。
    virtual int32_t GetDescriptor() const { return 0x1234; }

    virtual int OnRemoteRequest(int code, MessageParcel &data, MessageParcel &reply) {
        (void)code; (void)data; (void)reply;
        return 0;
    }
};

template <typename T> class IRemoteStub : public IPCObjectStub, public T {};

class IPCSkeleton {
public:
    static int GetCallingUid();
    static int GetCallingTokenID();
};

class AccessTokenKit {
public:
    static bool VerifyAccessToken(int);
};

// 引用计数智能指针的最小化替身
template <typename T> class sptr {
public:
    sptr(T *p) : ptr_(p) {}
    T *operator->() const { return ptr_; }
private:
    T *ptr_;
};
