#include <stdint.h>
#include <stddef.h>

typedef const void *CFTypeRef;
typedef const void *CFStringRef;
typedef const void *CFArrayRef;
typedef const void *CFDictionaryRef;
typedef const void *CFNumberRef;
typedef void *CFMutableDictionaryRef;
typedef void *dispatch_queue_t;
typedef void *SCDynamicStoreRef;
typedef void *SCNetworkReachabilityRef;
typedef void *CFNotificationCenterRef;

typedef struct {
    long version;
    void *info;
    const void *(*retain)(const void *);
    void (*release)(const void *);
    CFStringRef (*copyDescription)(const void *);
} SCDynamicStoreContext;

typedef void (*SCDynamicStoreCallBack)(SCDynamicStoreRef store, CFArrayRef changedKeys, void *info);
typedef void (*CFNotificationCallback)(CFNotificationCenterRef center, void *observer, CFStringRef name, const void *object, CFDictionaryRef userInfo);

extern int puts(const char *);
extern int usleep(uint32_t);
extern int strcmp(const char *, const char *);
extern dispatch_queue_t dispatch_queue_create(const char *, void *);

extern uint32_t notify_register_check(const char *name, int *out_token);
extern uint32_t notify_check(int token, int *check);
extern uint32_t notify_post(const char *name);
extern uint32_t notify_set_state(int token, uint64_t state64);
extern uint32_t notify_get_state(int token, uint64_t *state64);
extern uint32_t notify_register_mach_port(const char *name, uint32_t *notify_port, int flags, int *out_token);
extern uint32_t notify_register_dispatch(const char *name, int *out_token, dispatch_queue_t queue, void (^handler)(int token));
extern uint32_t notify_cancel(int token);
extern int mach_msg(void *msg, int option, uint32_t send_size, uint32_t rcv_size, uint32_t rcv_name, uint32_t timeout, uint32_t notify);

extern CFStringRef CFStringCreateWithCString(const void *, const char *, uint32_t);
extern int CFStringGetCString(CFStringRef, char *, long, uint32_t);
extern CFArrayRef CFArrayCreate(const void *, const void **, long, const void *);
extern long CFArrayGetCount(CFArrayRef);
extern const void *CFArrayGetValueAtIndex(CFArrayRef, long);
extern CFMutableDictionaryRef CFDictionaryCreateMutable(const void *, long, const void *, const void *);
extern void CFDictionarySetValue(CFMutableDictionaryRef, const void *, const void *);
extern const void *CFDictionaryGetValue(CFDictionaryRef, const void *);
extern long CFDictionaryGetCount(CFDictionaryRef);
extern CFNumberRef CFNumberCreate(const void *, long, const void *);
extern int CFNumberGetValue(CFNumberRef, long, void *);
extern void CFRelease(CFTypeRef);
extern const void *kCFTypeArrayCallBacks;
extern const void *kCFTypeDictionaryKeyCallBacks;
extern const void *kCFTypeDictionaryValueCallBacks;
extern CFNotificationCenterRef CFNotificationCenterGetDarwinNotifyCenter(void);
extern void CFNotificationCenterAddObserver(CFNotificationCenterRef, const void *, CFNotificationCallback, CFStringRef, const void *, long);
extern void CFNotificationCenterPostNotification(CFNotificationCenterRef, CFStringRef, const void *, CFDictionaryRef, uint8_t);
extern void CFNotificationCenterRemoveObserver(CFNotificationCenterRef, const void *, CFStringRef, const void *);
extern int32_t CFRunLoopRunInMode(CFStringRef mode, double seconds, uint8_t returnAfterSourceHandled);
extern const CFStringRef kCFRunLoopDefaultMode;

extern SCDynamicStoreRef SCDynamicStoreCreate(const void *, CFStringRef name, SCDynamicStoreCallBack callout, SCDynamicStoreContext *ctx);
extern CFStringRef SCDynamicStoreCopyComputerName(SCDynamicStoreRef, uint32_t *nameEncoding);
extern CFStringRef SCDynamicStoreCopyLocalHostName(SCDynamicStoreRef);
extern CFStringRef SCDynamicStoreCopyConsoleUser(SCDynamicStoreRef, uint32_t *uid, uint32_t *gid);
extern CFDictionaryRef SCDynamicStoreCopyProxies(SCDynamicStoreRef);
extern CFArrayRef SCDynamicStoreCopyKeyList(SCDynamicStoreRef, CFStringRef pattern);
extern CFTypeRef SCDynamicStoreCopyValue(SCDynamicStoreRef, CFStringRef key);
extern uint8_t SCDynamicStoreAddValue(SCDynamicStoreRef, CFStringRef key, CFTypeRef value);
extern uint8_t SCDynamicStoreAddTemporaryValue(SCDynamicStoreRef, CFStringRef key, CFTypeRef value);
extern uint8_t SCDynamicStoreSetValue(SCDynamicStoreRef, CFStringRef key, CFTypeRef value);
extern uint8_t SCDynamicStoreRemoveValue(SCDynamicStoreRef, CFStringRef key);
extern CFDictionaryRef SCDynamicStoreCopyMultiple(SCDynamicStoreRef, CFArrayRef keys, CFArrayRef patterns);
extern uint8_t SCDynamicStoreSetMultiple(SCDynamicStoreRef, CFDictionaryRef keysToSet, CFArrayRef keysToRemove, CFArrayRef keysToNotify);
extern uint8_t SCDynamicStoreSetNotificationKeys(SCDynamicStoreRef, CFArrayRef keys, CFArrayRef patterns);
extern uint8_t SCDynamicStoreSetDispatchQueue(SCDynamicStoreRef, dispatch_queue_t queue);
extern SCNetworkReachabilityRef SCNetworkReachabilityCreateWithAddress(const void *, const void *addr);
extern uint8_t SCNetworkReachabilityGetFlags(SCNetworkReachabilityRef, uint32_t *flags);

static CFStringRef cfstr(const char *s) {
    return CFStringCreateWithCString(0, s, 0x08000100U);
}

static volatile int g_notify_dispatch_hits = 0;
static volatile int g_notify_dispatch_tok = -1;
static volatile int g_darwin_cf_hits = 0;
static volatile int g_sc_cb_hits = 0;
static char g_sc_cb_key[128] = {0};

static void darwin_cf_cb(CFNotificationCenterRef c, void *obs, CFStringRef name, const void *obj, CFDictionaryRef ui) {
    (void)c; (void)obs; (void)name; (void)obj; (void)ui;
    __atomic_fetch_add(&g_darwin_cf_hits, 1, __ATOMIC_SEQ_CST);
}

static void sc_store_cb(SCDynamicStoreRef store, CFArrayRef changedKeys, void *info) {
    (void)store; (void)info;
    if (changedKeys && CFArrayGetCount(changedKeys) > 0) {
        CFStringRef k = (CFStringRef)CFArrayGetValueAtIndex(changedKeys, 0);
        if (k) CFStringGetCString(k, g_sc_cb_key, sizeof(g_sc_cb_key), 0x08000100U);
    }
    __atomic_fetch_add(&g_sc_cb_hits, 1, __ATOMIC_SEQ_CST);
}

int main(void) {
    // 1. libsystem_notify: POSIX shm notify_register_check + notify_check + notify_post.
    int tok_chk = -1;
    if (notify_register_check("com.macosarm.probe.ping", &tok_chk) != 0 || tok_chk < 0) return 1;
    int c0 = -1, c1 = -1, c2 = -1;
    if (notify_check(tok_chk, &c0) != 0 || c0 != 1) return 2;
    if (notify_check(tok_chk, &c1) != 0 || c1 != 0) return 3;
    if (notify_post("com.macosarm.probe.ping") != 0) return 4;
    if (notify_check(tok_chk, &c2) != 0 || c2 != 1) return 5;

    // 2. libsystem_notify: 64-bit state set/get.
    if (notify_set_state(tok_chk, 0x1122334455667788ULL) != 0) return 6;
    uint64_t got_state = 0;
    if (notify_get_state(tok_chk, &got_state) != 0 || got_state != 0x1122334455667788ULL) return 7;

    // 3. libsystem_notify: Mach port notification delivery.
    uint32_t mport = 0;
    int tok_mp = -1;
    if (notify_register_mach_port("com.macosarm.probe.mp", &mport, 0, &tok_mp) != 0 || mport == 0 || tok_mp < 0) return 8;
    if (notify_post("com.macosarm.probe.mp") != 0) return 9;
    uint32_t rcv_buf[16] = {0};
    if (mach_msg(rcv_buf, 0x2 | 0x100, 0, sizeof(rcv_buf), mport, 500, 0) != 0 || (int)rcv_buf[5] != tok_mp) return 10;

    // 4. libsystem_notify: async libdispatch callback delivery via common port.
    dispatch_queue_t q = dispatch_queue_create("com.macosarm.probe.q", 0);
    int tok_disp = -1;
    if (notify_register_dispatch("com.macosarm.probe.disp", &tok_disp, q, ^(int t) {
        g_notify_dispatch_tok = t;
        __atomic_fetch_add(&g_notify_dispatch_hits, 1, __ATOMIC_SEQ_CST);
    }) != 0 || tok_disp < 0) return 11;
    if (notify_post("com.macosarm.probe.disp") != 0) return 12;
    for (int i = 0; i < 100 && g_notify_dispatch_hits == 0; i++) usleep(5000);
    if (g_notify_dispatch_hits < 1 || g_notify_dispatch_tok != tok_disp) return 13;

    // 5. CoreFoundation: CFNotificationCenterGetDarwinNotifyCenter live delivery.
    CFNotificationCenterRef dnc = CFNotificationCenterGetDarwinNotifyCenter();
    CFStringRef dname = cfstr("com.macosarm.probe.darwin.cf");
    CFNotificationCenterAddObserver(dnc, (void *)0x1234, darwin_cf_cb, dname, 0, 4);
    CFNotificationCenterPostNotification(dnc, dname, 0, 0, 1);
    for (int i = 0; i < 80 && g_darwin_cf_hits == 0; i++) {
        CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.01, 1);
    }
    CFNotificationCenterRemoveObserver(dnc, (void *)0x1234, dname, 0);
    if (g_darwin_cf_hits < 1) return 14;

    if (notify_cancel(tok_chk) != 0 || notify_cancel(tok_mp) != 0 || notify_cancel(tok_disp) != 0) return 15;

    // 6. SystemConfiguration: SCDynamicStore system info queries.
    SCDynamicStoreContext sctx = {0, 0, 0, 0, 0};
    SCDynamicStoreRef store = SCDynamicStoreCreate(0, cfstr("macosarm-sc-probe"), sc_store_cb, &sctx);
    if (!store) return 16;

    uint32_t enc = 0;
    CFStringRef compName = SCDynamicStoreCopyComputerName(store, &enc);
    CFStringRef localHost = SCDynamicStoreCopyLocalHostName(store);
    uint32_t uid = 0, gid = 0;
    CFStringRef user = SCDynamicStoreCopyConsoleUser(store, &uid, &gid);
    char cbuf[64] = {0}, lbuf[64] = {0}, ubuf[64] = {0};
    if (!compName || !CFStringGetCString(compName, cbuf, sizeof(cbuf), 0x08000100U) || strcmp(cbuf, "mac-os-arm") != 0) return 17;
    if (!localHost || !CFStringGetCString(localHost, lbuf, sizeof(lbuf), 0x08000100U) || strcmp(lbuf, "mac-os-arm") != 0) return 18;
    if (!user || !CFStringGetCString(user, ubuf, sizeof(ubuf), 0x08000100U) || strcmp(ubuf, "macosarm") != 0 || uid != 501 || gid != 20) return 19;
    CFRelease(compName);
    CFRelease(localHost);
    CFRelease(user);

    CFDictionaryRef proxies = SCDynamicStoreCopyProxies(store);
    if (!proxies || CFDictionaryGetCount(proxies) < 4) return 20;
    CFNumberRef httpEn = (CFNumberRef)CFDictionaryGetValue(proxies, cfstr("HTTPEnable"));
    int32_t httpVal = -1;
    if (!httpEn || !CFNumberGetValue(httpEn, 3, &httpVal) || httpVal != 0) return 21;
    CFRelease(proxies);

    CFArrayRef netKeys = SCDynamicStoreCopyKeyList(store, cfstr("State:/Network/.*"));
    if (!netKeys || CFArrayGetCount(netKeys) < 5) return 22;
    CFRelease(netKeys);

    // 7. SystemConfiguration: AddValue/duplicate rejection, SetValue, CopyValue, live watched-key dispatch callback!
    CFStringRef watchKey = cfstr("State:/MacOSArm/WatchKey");
    const void *watchArr[1] = { watchKey };
    CFArrayRef watchKeys = CFArrayCreate(0, watchArr, 1, &kCFTypeArrayCallBacks);
    if (!SCDynamicStoreSetNotificationKeys(store, watchKeys, 0)) return 23;
    if (!SCDynamicStoreSetDispatchQueue(store, q)) return 24;

    CFMutableDictionaryRef valDict = CFDictionaryCreateMutable(0, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFDictionarySetValue(valDict, cfstr("Status"), cfstr("LiveConfigdOK"));
    int32_t n42 = 42;
    CFNumberRef num42 = CFNumberCreate(0, 3, &n42);
    CFDictionarySetValue(valDict, cfstr("Code"), num42);
    if (!SCDynamicStoreAddValue(store, watchKey, valDict)) return 25;
    if (SCDynamicStoreAddValue(store, watchKey, valDict)) return 26; // duplicate add must fail
    if (!SCDynamicStoreSetValue(store, watchKey, valDict)) return 27;

    CFDictionaryRef gotDict = (CFDictionaryRef)SCDynamicStoreCopyValue(store, watchKey);
    char vbuf[64] = {0};
    if (!gotDict) return 28;
    CFStringRef sv = (CFStringRef)CFDictionaryGetValue(gotDict, cfstr("Status"));
    if (!sv || !CFStringGetCString(sv, vbuf, sizeof(vbuf), 0x08000100U) || strcmp(vbuf, "LiveConfigdOK") != 0) return 29;
    CFRelease(gotDict);

    for (int i = 0; i < 100 && g_sc_cb_hits == 0; i++) usleep(5000);
    if (g_sc_cb_hits < 1 || strcmp(g_sc_cb_key, "State:/MacOSArm/WatchKey") != 0) return 30;

    // 8. CopyMultiple + SetMultiple + RemoveValue.
    CFMutableDictionaryRef batch = CFDictionaryCreateMutable(0, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFDictionarySetValue(batch, cfstr("State:/MacOSArm/BatchKey"), valDict);
    if (!SCDynamicStoreSetMultiple(store, batch, 0, 0)) return 31;
    const void *patArr[1] = { cfstr("State:/MacOSArm/.*") };
    CFArrayRef patKeys = CFArrayCreate(0, patArr, 1, &kCFTypeArrayCallBacks);
    CFDictionaryRef mult = SCDynamicStoreCopyMultiple(store, 0, patKeys);
    if (!mult || CFDictionaryGetCount(mult) != 2) return 32;
    CFRelease(mult);
    CFRelease(patKeys);
    CFRelease(batch);

    if (!SCDynamicStoreRemoveValue(store, watchKey)) return 33;
    if (SCDynamicStoreCopyValue(store, watchKey) != 0) return 34;

    // 9. SCNetworkReachabilityCreateWithAddress(127.0.0.1).
    struct { uint8_t len, family; uint16_t port; uint32_t addr; uint8_t zero[8]; } sa = {16, 2, 0, 0x0100007fU, {0}};
    SCNetworkReachabilityRef reach = SCNetworkReachabilityCreateWithAddress(0, &sa);
    uint32_t rflags = 0;
    if (!reach || !SCNetworkReachabilityGetFlags(reach, &rflags) || (rflags & 0x2U) == 0U) return 35;
    CFRelease(reach);

    SCDynamicStoreSetDispatchQueue(store, 0);
    CFRelease(store);
    puts("stock notify sysconfig ok");
    return 43;
}
