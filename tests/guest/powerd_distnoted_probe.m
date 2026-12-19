#include <stddef.h>
#include <stdint.h>

extern int puts(const char* s);
extern int strcmp(const char* a, const char* b);
extern void* memset(void* b, int c, size_t len);

typedef const void* CFTypeRef;
typedef const void* CFAllocatorRef;
typedef const struct __CFString* CFStringRef;
typedef const struct __CFArray* CFArrayRef;
typedef const struct __CFDictionary* CFDictionaryRef;
typedef struct __CFDictionary* CFMutableDictionaryRef;
typedef const struct __CFNumber* CFNumberRef;
typedef const struct __CFBoolean* CFBooleanRef;
typedef struct __CFNotificationCenter* CFNotificationCenterRef;
typedef long CFIndex;
typedef double CFTimeInterval;
typedef uint32_t CFStringEncoding;

extern const CFStringRef kCFRunLoopDefaultMode;
extern const void* kCFTypeDictionaryKeyCallBacks;
extern const void* kCFTypeDictionaryValueCallBacks;

extern CFStringRef CFStringCreateWithCString(CFAllocatorRef alloc, const char* cStr, CFStringEncoding encoding);
extern unsigned char CFStringGetCString(CFStringRef str, char* buf, CFIndex bufSize, CFStringEncoding encoding);
extern CFArrayRef CFArrayCreate(CFAllocatorRef alloc, const void** values, CFIndex numValues, const void* callbacks);
extern CFIndex CFArrayGetCount(CFArrayRef arr);
extern const void* CFArrayGetValueAtIndex(CFArrayRef arr, CFIndex idx);
extern CFMutableDictionaryRef CFDictionaryCreateMutable(CFAllocatorRef alloc, CFIndex capacity, const void* keyCB, const void* valCB);
extern void CFDictionarySetValue(CFMutableDictionaryRef dict, const void* key, const void* value);
extern const void* CFDictionaryGetValue(CFDictionaryRef dict, const void* key);
extern CFIndex CFDictionaryGetCount(CFDictionaryRef dict);
extern CFNumberRef CFNumberCreate(CFAllocatorRef alloc, CFIndex theType, const void* valuePtr);
extern unsigned char CFNumberGetValue(CFNumberRef number, CFIndex theType, void* valuePtr);
extern unsigned char CFBooleanGetValue(CFBooleanRef boolean);
extern void CFRelease(CFTypeRef cf);
extern int32_t CFRunLoopRunInMode(CFStringRef mode, CFTimeInterval seconds, unsigned char returnAfterSourceHandled);

typedef void (*CFNotificationCallback)(
    CFNotificationCenterRef center,
    void* observer,
    CFStringRef name,
    const void* object,
    CFDictionaryRef userInfo);

extern CFNotificationCenterRef CFNotificationCenterGetDistributedCenter(void);
extern void CFNotificationCenterAddObserver(
    CFNotificationCenterRef center,
    const void* observer,
    CFNotificationCallback callBack,
    CFStringRef name,
    const void* object,
    CFIndex suspensionBehavior);
extern void CFNotificationCenterPostNotification(
    CFNotificationCenterRef center,
    CFStringRef name,
    const void* object,
    CFDictionaryRef userInfo,
    unsigned char deliverImmediately);
extern void CFNotificationCenterRemoveObserver(
    CFNotificationCenterRef center,
    const void* observer,
    CFStringRef name,
    const void* object);

// IOKit PowerManagement API
typedef uint32_t IOPMAssertionID;
typedef uint32_t IOPMAssertionLevel;
typedef int32_t IOReturn;
typedef struct __IOPMConnection* IOPMConnection;
typedef uint32_t IOPMSystemPowerStateCapabilities;

extern IOReturn IOPMAssertionCreateWithName(
    CFStringRef AssertionType,
    IOPMAssertionLevel AssertionLevel,
    CFStringRef AssertionName,
    IOPMAssertionID* AssertionID);
extern IOReturn IOPMAssertionRetain(IOPMAssertionID theAssertion);
extern IOReturn IOPMAssertionRelease(IOPMAssertionID AssertionID);
extern CFDictionaryRef IOPMAssertionCopyProperties(IOPMAssertionID theAssertion);
extern IOReturn IOPMCopyAssertionsStatus(CFDictionaryRef* AssertionsStatus);
extern IOReturn IOPMCopyAssertionsByProcess(CFDictionaryRef* AssertionsByPID);
extern IOReturn IOPMConnectionCreate(CFStringRef myName, IOPMSystemPowerStateCapabilities interests, IOPMConnection* newConnection);
extern IOPMSystemPowerStateCapabilities IOPMConnectionGetSystemCapabilities(void);
extern IOReturn IOPMConnectionRelease(IOPMConnection connection);
extern IOReturn IOPMGetUUID(int whichUUID, char* putTheUUIDHere, int sizeOfBuffer);

// IOKit PowerSources API
extern CFTypeRef IOPSCopyPowerSourcesInfo(void);
extern CFArrayRef IOPSCopyPowerSourcesList(CFTypeRef blob);
extern CFDictionaryRef IOPSGetPowerSourceDescription(CFTypeRef blob, CFTypeRef ps);
extern CFTimeInterval IOPSGetTimeRemainingEstimate(void);

// Objective-C runtime for NSProcessInfo activity test
extern void* objc_getClass(const char* name);
extern void* sel_registerName(const char* str);
extern void* objc_msgSend(void* self, void* op, ...);
extern void* objc_autoreleasePoolPush(void);
extern void objc_autoreleasePoolPop(void* pool);

static int fail(const char* msg) {
    puts(msg);
    return 1;
}

typedef struct DistObsState {
    int count;
    int matched_payload;
    int matched_object;
} DistObsState;

static void dist_cb(
    CFNotificationCenterRef center,
    void* observer,
    CFStringRef name,
    const void* object,
    CFDictionaryRef userInfo) {
    (void)center;
    (void)name;
    DistObsState* st = (DistObsState*)observer;
    st->count++;
    if (object) {
        char obuf[64] = {0};
        if (CFStringGetCString((CFStringRef)object, obuf, sizeof(obuf), 0x08000100U) &&
            strcmp(obuf, "com.macosarm.sender") == 0) {
            st->matched_object++;
        }
    }
    if (userInfo) {
        CFStringRef k_mode = CFStringCreateWithCString(NULL, "mode", 0x08000100U);
        CFStringRef k_gen = CFStringCreateWithCString(NULL, "gen", 0x08000100U);
        CFStringRef v_mode = (CFStringRef)CFDictionaryGetValue(userInfo, k_mode);
        CFNumberRef v_gen = (CFNumberRef)CFDictionaryGetValue(userInfo, k_gen);
        char mbuf[32] = {0};
        int64_t gval = 0;
        if (v_mode && CFStringGetCString(v_mode, mbuf, sizeof(mbuf), 0x08000100U) &&
            strcmp(mbuf, "dark") == 0 &&
            v_gen && CFNumberGetValue(v_gen, 4 /* kCFNumberSInt64Type */, &gval) && gval == 42) {
            st->matched_payload++;
        }
        CFRelease(k_mode);
        CFRelease(k_gen);
    }
}

int main(void) {
    // --- Part 1: IOKit powerd (IOPMAssertion + IOPMConnection + IOPMGetUUID + IOPS) ---
    CFStringRef type_display = CFStringCreateWithCString(NULL, "PreventUserIdleDisplaySleep", 0x08000100U);
    CFStringRef name_video = CFStringCreateWithCString(NULL, "Video Playback", 0x08000100U);
    IOPMAssertionID aid = 0;
    if (IOPMAssertionCreateWithName(type_display, 255 /* kIOPMAssertionLevelOn */, name_video, &aid) != 0 || aid == 0) {
        return fail("IOPMAssertionCreateWithName failed");
    }

    CFDictionaryRef props = IOPMAssertionCopyProperties(aid);
    if (!props) return fail("IOPMAssertionCopyProperties returned NULL");
    CFStringRef k_type = CFStringCreateWithCString(NULL, "AssertType", 0x08000100U);
    CFStringRef got_type = (CFStringRef)CFDictionaryGetValue(props, k_type);
    char buf[128] = {0};
    if (!got_type || !CFStringGetCString(got_type, buf, sizeof(buf), 0x08000100U) ||
        strcmp(buf, "PreventUserIdleDisplaySleep") != 0) {
        return fail("IOPMAssertionCopyProperties AssertType mismatch");
    }
    CFRelease(k_type);
    CFRelease(props);

    CFDictionaryRef status_dict = NULL;
    if (IOPMCopyAssertionsStatus(&status_dict) != 0 || !status_dict) {
        return fail("IOPMCopyAssertionsStatus failed");
    }
    CFNumberRef status_cnt = (CFNumberRef)CFDictionaryGetValue(status_dict, type_display);
    int64_t cnt_val = 0;
    if (!status_cnt || !CFNumberGetValue(status_cnt, 4, &cnt_val) || cnt_val < 1) {
        return fail("IOPMCopyAssertionsStatus missing active assertion");
    }
    CFRelease(status_dict);

    CFDictionaryRef by_proc = NULL;
    if (IOPMCopyAssertionsByProcess(&by_proc) != 0 || !by_proc || CFDictionaryGetCount(by_proc) < 1) {
        return fail("IOPMCopyAssertionsByProcess failed");
    }
    CFRelease(by_proc);

    // Refcount test: retain -> release -> release -> third release must fail (kIOReturnNotFound)
    if (IOPMAssertionRetain(aid) != 0) return fail("IOPMAssertionRetain failed");
    if (IOPMAssertionRelease(aid) != 0) return fail("first IOPMAssertionRelease failed");
    if (IOPMAssertionRelease(aid) != 0) return fail("second IOPMAssertionRelease failed");
    if (IOPMAssertionRelease(aid) == 0) return fail("third IOPMAssertionRelease unexpectedly succeeded");
    CFRelease(type_display);
    CFRelease(name_video);

    // IOPMConnection + capabilities + UUID
    IOPMConnection conn = NULL;
    CFStringRef conn_name = CFStringCreateWithCString(NULL, "macosarm-pm-probe", 0x08000100U);
    if (IOPMConnectionCreate(conn_name, 0x1fU, &conn) != 0 || !conn) {
        return fail("IOPMConnectionCreate failed");
    }
    if ((IOPMConnectionGetSystemCapabilities() & 0x1U) == 0) {
        return fail("IOPMConnectionGetSystemCapabilities missing CPU bit");
    }
    if (IOPMConnectionRelease(conn) != 0) return fail("IOPMConnectionRelease failed");
    CFRelease(conn_name);

    char uuid_buf[64] = {0};
    if (!IOPMGetUUID(1001 /* kIOPMUUIDGraphics */, uuid_buf, (int)sizeof(uuid_buf)) ||
        strcmp(uuid_buf, "6B7C8D9E-0F1A-4B2C-8D3E-4F5A6B7C8D9E") != 0) {
        return fail("IOPMGetUUID mismatch");
    }

    // PowerSources (IOPS)
    CFTypeRef ps_blob = IOPSCopyPowerSourcesInfo();
    if (!ps_blob) return fail("IOPSCopyPowerSourcesInfo returned NULL");
    CFArrayRef ps_list = IOPSCopyPowerSourcesList(ps_blob);
    if (!ps_list || CFArrayGetCount(ps_list) < 1) return fail("IOPSCopyPowerSourcesList empty");
    CFDictionaryRef ps_desc = IOPSGetPowerSourceDescription(ps_blob, CFArrayGetValueAtIndex(ps_list, 0));
    if (!ps_desc) return fail("IOPSGetPowerSourceDescription returned NULL");
    CFStringRef k_state = CFStringCreateWithCString(NULL, "Power Source State", 0x08000100U);
    CFStringRef k_cur = CFStringCreateWithCString(NULL, "Current Capacity", 0x08000100U);
    CFStringRef k_pres = CFStringCreateWithCString(NULL, "Is Present", 0x08000100U);
    CFStringRef state_val = (CFStringRef)CFDictionaryGetValue(ps_desc, k_state);
    CFNumberRef cur_val = (CFNumberRef)CFDictionaryGetValue(ps_desc, k_cur);
    CFBooleanRef pres_val = (CFBooleanRef)CFDictionaryGetValue(ps_desc, k_pres);
    int64_t cap_pct = 0;
    if (!state_val || !CFStringGetCString(state_val, buf, sizeof(buf), 0x08000100U) || strcmp(buf, "AC Power") != 0) {
        return fail("Power Source State != AC Power");
    }
    if (!cur_val || !CFNumberGetValue(cur_val, 4, &cap_pct) || cap_pct != 100) {
        return fail("Current Capacity != 100");
    }
    if (!pres_val || !CFBooleanGetValue(pres_val)) return fail("Is Present != true");
    CFRelease(k_state);
    CFRelease(k_cur);
    CFRelease(k_pres);
    CFRelease(ps_list);
    CFRelease(ps_blob);

    CFTimeInterval rem = IOPSGetTimeRemainingEstimate();
    if (rem != -2.0) return fail("IOPSGetTimeRemainingEstimate != kIOPSTimeRemainingUnlimited");

    // Foundation NSProcessInfo beginActivityWithOptions:reason: / endActivity:
    {
        void* pool = objc_autoreleasePoolPush();
        void* cls_pi = objc_getClass("NSProcessInfo");
        void* pi = ((void* (*)(void*, void*))objc_msgSend)(cls_pi, sel_registerName("processInfo"));
        CFStringRef reason = CFStringCreateWithCString(NULL, "mac-os-arm-activity", 0x08000100U);
        void* token = ((void* (*)(void*, void*, uint64_t, void*))objc_msgSend)(
            pi, sel_registerName("beginActivityWithOptions:reason:"),
            (uint64_t)0x00FFFFFFULL /* NSActivityUserInitiated */, (void*)reason);
        if (!token) return fail("NSProcessInfo beginActivityWithOptions returned nil");
        ((void (*)(void*, void*, void*))objc_msgSend)(pi, sel_registerName("endActivity:"), token);
        CFRelease(reason);
        objc_autoreleasePoolPop(pool);
    }

    // --- Part 2: CoreFoundation Distributed Notification Center (distnoted XPC) ---
    CFNotificationCenterRef dnc = CFNotificationCenterGetDistributedCenter();
    if (!dnc) return fail("CFNotificationCenterGetDistributedCenter returned NULL");

    CFStringRef n_name = CFStringCreateWithCString(NULL, "com.macosarm.dist.probe", 0x08000100U);
    CFStringRef n_obj = CFStringCreateWithCString(NULL, "com.macosarm.sender", 0x08000100U);

    DistObsState exact_obs;
    DistObsState any_obs;
    memset(&exact_obs, 0, sizeof(exact_obs));
    memset(&any_obs, 0, sizeof(any_obs));

    CFNotificationCenterAddObserver(dnc, &exact_obs, dist_cb, n_name, n_obj, 4 /* DeliverImmediately */);
    CFNotificationCenterAddObserver(dnc, &any_obs, dist_cb, n_name, NULL, 4);

    CFMutableDictionaryRef info = CFDictionaryCreateMutable(
        NULL, 2, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFStringRef k_mode = CFStringCreateWithCString(NULL, "mode", 0x08000100U);
    CFStringRef v_mode = CFStringCreateWithCString(NULL, "dark", 0x08000100U);
    CFStringRef k_gen = CFStringCreateWithCString(NULL, "gen", 0x08000100U);
    int64_t gen42 = 42;
    CFNumberRef v_gen = CFNumberCreate(NULL, 4 /* kCFNumberSInt64Type */, &gen42);
    CFDictionarySetValue(info, k_mode, v_mode);
    CFDictionarySetValue(info, k_gen, v_gen);

    CFNotificationCenterPostNotification(dnc, n_name, n_obj, info, 1);

    for (int i = 0; i < 40 && (exact_obs.count < 1 || any_obs.count < 1); ++i) {
        CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.02, 1);
    }

    if (exact_obs.count != 1 || exact_obs.matched_object != 1 || exact_obs.matched_payload != 1) {
        return fail("exact distributed observer did not receive expected notification+userInfo");
    }
    if (any_obs.count != 1 || any_obs.matched_object != 1 || any_obs.matched_payload != 1) {
        return fail("wildcard distributed observer did not receive expected notification+userInfo");
    }

    // Remove exact observer, post again -> only wildcard observer should fire!
    CFNotificationCenterRemoveObserver(dnc, &exact_obs, n_name, n_obj);
    CFNotificationCenterPostNotification(dnc, n_name, n_obj, info, 1);
    for (int i = 0; i < 40 && any_obs.count < 2; ++i) {
        CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.02, 1);
    }
    CFNotificationCenterRemoveObserver(dnc, &any_obs, n_name, NULL);

    if (exact_obs.count != 1 || any_obs.count != 2) {
        return fail("unregistered distributed observer fired unexpectedly or wildcard missed second post");
    }

    CFRelease(info);
    CFRelease(k_mode);
    CFRelease(v_mode);
    CFRelease(k_gen);
    CFRelease(v_gen);
    CFRelease(n_name);
    CFRelease(n_obj);

    puts("stock powerd distnoted ok");
    return 43;
}
