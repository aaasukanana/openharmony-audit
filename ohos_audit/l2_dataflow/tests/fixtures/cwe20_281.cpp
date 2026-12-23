struct Parcel { unsigned ReadUint32(); };
struct ObserverMap { int find(int); void insert(int); };
struct ObserverSet { void insert(int); };

struct UnboundedObserverService {
    ObserverMap observerMap;
    ObserverSet observers;
    void AddObserver(int userId, int observer) {
        observerMap.find(userId);
        observers.insert(observer); // CWE20_BAD
    }
};
struct BoundedObserverService {
    ObserverMap observerMap;
    ObserverSet observers;
    int GetAllObserversSize(int, int);
    int GetCallingPid();
    void AddObserver(int userId, int observer) {
        observerMap.find(userId);
        int pid = GetCallingPid();
        if (GetAllObserversSize(userId, pid) >= 100) return;
        observers.insert(observer); // CWE20_GOOD
    }
};
struct UncheckedTokenStub {
    int GetReqPermissions(unsigned);
    unsigned GetCallingTokenID();
    void GetReqPermissionsInner(Parcel& data) {
        unsigned caller = GetCallingTokenID();
        (void)caller;
        unsigned tokenId = data.ReadUint32();
        GetReqPermissions(tokenId); // CWE281_BAD
    }
};
struct CheckedTokenStub {
    int GetReqPermissions(unsigned);
    unsigned GetCallingTokenID();
    int VerifyAccessToken(unsigned);
    void GetReqPermissionsInner(Parcel& data) {
        unsigned caller = GetCallingTokenID();
        if (!VerifyAccessToken(caller)) return;
        unsigned tokenId = data.ReadUint32();
        GetReqPermissions(tokenId); // CWE281_GOOD
    }
};
