#include <stddef.h>
#include <stdint.h>

extern int puts(const char* s);
extern int strcmp(const char* a, const char* b);
extern int memcmp(const void* a, const void* b, size_t n);

// Darwin ARM64 <pwd.h> and <grp.h>
struct darwin_passwd {
    char* pw_name;
    char* pw_passwd;
    uint32_t pw_uid;
    uint32_t pw_gid;
    int64_t pw_change;
    char* pw_class;
    char* pw_gecos;
    char* pw_dir;
    char* pw_shell;
    int64_t pw_expire;
};

struct darwin_group {
    char* gr_name;
    char* gr_passwd;
    uint32_t gr_gid;
    char** gr_mem;
};

extern struct darwin_passwd* getpwuid(uint32_t uid);
extern struct darwin_passwd* getpwnam(const char* name);
extern struct darwin_group* getgrgid(uint32_t gid);
extern struct darwin_group* getgrnam(const char* name);

// CoreFoundation + CFPreferences
typedef const void* CFTypeRef;
typedef const void* CFAllocatorRef;
typedef const struct __CFString* CFStringRef;
typedef const struct __CFArray* CFArrayRef;
typedef const struct __CFDictionary* CFDictionaryRef;
typedef struct __CFDictionary* CFMutableDictionaryRef;
typedef const struct __CFNumber* CFNumberRef;
typedef const struct __CFBoolean* CFBooleanRef;
typedef const struct __CFData* CFDataRef;
typedef CFTypeRef CFPropertyListRef;
typedef long CFIndex;
typedef uint32_t CFStringEncoding;

extern const CFStringRef kCFPreferencesAnyApplication;
extern const CFStringRef kCFPreferencesCurrentUser;
extern const CFStringRef kCFPreferencesAnyHost;
extern const CFBooleanRef kCFBooleanTrue;
extern const void* kCFTypeArrayCallBacks;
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
extern CFNumberRef CFNumberCreate(CFAllocatorRef alloc, CFIndex theType, const void* valuePtr);
extern unsigned char CFNumberGetValue(CFNumberRef number, CFIndex theType, void* valuePtr);
extern unsigned char CFBooleanGetValue(CFBooleanRef boolean);
extern CFDataRef CFDataCreate(CFAllocatorRef alloc, const uint8_t* bytes, CFIndex length);
extern CFIndex CFDataGetLength(CFDataRef data);
extern const uint8_t* CFDataGetBytePtr(CFDataRef data);
extern void CFRelease(CFTypeRef cf);

extern void CFPreferencesSetValue(
    CFStringRef key,
    CFPropertyListRef value,
    CFStringRef applicationID,
    CFStringRef userName,
    CFStringRef hostName);
extern CFPropertyListRef CFPreferencesCopyValue(
    CFStringRef key,
    CFStringRef applicationID,
    CFStringRef userName,
    CFStringRef hostName);
extern unsigned char CFPreferencesSynchronize(
    CFStringRef applicationID,
    CFStringRef userName,
    CFStringRef hostName);
extern CFArrayRef CFPreferencesCopyKeyList(
    CFStringRef applicationID,
    CFStringRef userName,
    CFStringRef hostName);

// Foundation user helpers & Objective-C runtime
extern CFStringRef NSUserName(void);
extern CFStringRef NSFullUserName(void);
extern CFStringRef NSHomeDirectory(void);
extern void* objc_getClass(const char* name);
extern void* sel_registerName(const char* str);
extern void* objc_msgSend(void* self, void* op, ...);
extern void* objc_autoreleasePoolPush(void);
extern void objc_autoreleasePoolPop(void* pool);

static int fail(const char* msg) {
    puts(msg);
    return 1;
}

static int cfstr_eq(CFStringRef s, const char* expected) {
    char buf[256] = {0};
    return s && CFStringGetCString(s, buf, sizeof(buf), 0x08000100U) && strcmp(buf, expected) == 0;
}

int main(void) {
    // --- Part 1: libsystem_info (getpwuid/getpwnam/getgrgid/getgrnam) & Foundation NSUserName/NSHomeDirectory ---
    struct darwin_passwd* pw = getpwuid(501);
    if (!pw || !pw->pw_name || strcmp(pw->pw_name, "macosarm") != 0 ||
        pw->pw_uid != 501 || pw->pw_gid != 20 ||
        !pw->pw_dir || strcmp(pw->pw_dir, "/Users/macosarm") != 0) {
        return fail("getpwuid(501) mismatch");
    }
    struct darwin_passwd* pw2 = getpwnam("macosarm");
    if (!pw2 || pw2->pw_uid != 501) return fail("getpwnam(macosarm) mismatch");
    struct darwin_passwd* pw_root = getpwuid(0);
    if (!pw_root || !pw_root->pw_name || strcmp(pw_root->pw_name, "root") != 0) {
        return fail("getpwuid(0) mismatch");
    }
    struct darwin_group* gr = getgrgid(20);
    if (!gr || !gr->gr_name || strcmp(gr->gr_name, "staff") != 0 || gr->gr_gid != 20) {
        return fail("getgrgid(20) mismatch");
    }
    struct darwin_group* gr2 = getgrnam("staff");
    if (!gr2 || gr2->gr_gid != 20) return fail("getgrnam(staff) mismatch");

    void* pool = objc_autoreleasePoolPush();
    if (!cfstr_eq(NSUserName(), "macosarm")) return fail("NSUserName != macosarm");
    if (!cfstr_eq(NSFullUserName(), "mac-os-arm User")) return fail("NSFullUserName mismatch");
    if (!cfstr_eq(NSHomeDirectory(), "/Users/macosarm")) return fail("NSHomeDirectory != /Users/macosarm");

    // --- Part 2: CFPreferences via cfprefsd XPC + apple.cfprefs.501v1 POSIX shm ---
    CFStringRef k_locale = CFStringCreateWithCString(NULL, "AppleLocale", 0x08000100U);
    CFStringRef got_locale = (CFStringRef)CFPreferencesCopyValue(
        k_locale, kCFPreferencesAnyApplication, kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
    if (!cfstr_eq(got_locale, "en_US")) return fail("global AppleLocale != en_US");
    CFRelease(got_locale);
    CFRelease(k_locale);

    CFStringRef app_id = CFStringCreateWithCString(NULL, "com.macosarm.prefs.test", 0x08000100U);
    CFStringRef k_theme = CFStringCreateWithCString(NULL, "Theme", 0x08000100U);
    CFStringRef v_theme = CFStringCreateWithCString(NULL, "Midnight", 0x08000100U);
    CFStringRef k_count = CFStringCreateWithCString(NULL, "LaunchCount", 0x08000100U);
    int64_t count_val = 7;
    CFNumberRef v_count = CFNumberCreate(NULL, 4 /* kCFNumberSInt64Type */, &count_val);
    CFStringRef k_scale = CFStringCreateWithCString(NULL, "Scale", 0x08000100U);
    double scale_val = 2.25;
    CFNumberRef v_scale = CFNumberCreate(NULL, 6 /* kCFNumberFloat64Type */, &scale_val);
    CFStringRef k_enabled = CFStringCreateWithCString(NULL, "Enabled", 0x08000100U);
    CFStringRef k_blob = CFStringCreateWithCString(NULL, "Blob", 0x08000100U);
    const uint8_t raw_blob[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
    CFDataRef v_blob = CFDataCreate(NULL, raw_blob, 4);
    CFStringRef k_temp = CFStringCreateWithCString(NULL, "TemporaryKey", 0x08000100U);

    CFPreferencesSetValue(k_theme, v_theme, app_id, kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
    CFPreferencesSetValue(k_count, v_count, app_id, kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
    CFPreferencesSetValue(k_scale, v_scale, app_id, kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
    CFPreferencesSetValue(k_enabled, kCFBooleanTrue, app_id, kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
    CFPreferencesSetValue(k_blob, v_blob, app_id, kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
    CFPreferencesSetValue(k_temp, v_theme, app_id, kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
    if (!CFPreferencesSynchronize(app_id, kCFPreferencesCurrentUser, kCFPreferencesAnyHost)) {
        return fail("CFPreferencesSynchronize write failed");
    }

    // Delete TemporaryKey and synchronize
    CFPreferencesSetValue(k_temp, NULL, app_id, kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
    if (!CFPreferencesSynchronize(app_id, kCFPreferencesCurrentUser, kCFPreferencesAnyHost)) {
        return fail("CFPreferencesSynchronize delete failed");
    }
    if (CFPreferencesCopyValue(k_temp, app_id, kCFPreferencesCurrentUser, kCFPreferencesAnyHost) != NULL) {
        return fail("deleted TemporaryKey still present");
    }

    // Verify CFPreferencesCopyKeyList sees all 5 remaining keys
    CFArrayRef keys = CFPreferencesCopyKeyList(app_id, kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
    if (!keys || CFArrayGetCount(keys) != 5) return fail("CFPreferencesCopyKeyList count != 5");
    CFRelease(keys);

    // Verify NSUserDefaults suite reads back the exact values through cfprefsd + shm sync!
    void* cls_ud = objc_getClass("NSUserDefaults");
    void* ud_alloc = ((void* (*)(void*, void*))objc_msgSend)(cls_ud, sel_registerName("alloc"));
    void* ud = ((void* (*)(void*, void*, void*))objc_msgSend)(
        ud_alloc, sel_registerName("initWithSuiteName:"), (void*)app_id);
    if (!ud) return fail("NSUserDefaults initWithSuiteName returned nil");

    CFStringRef ud_theme = (CFStringRef)((void* (*)(void*, void*, void*))objc_msgSend)(
        ud, sel_registerName("stringForKey:"), (void*)k_theme);
    if (!cfstr_eq(ud_theme, "Midnight")) return fail("NSUserDefaults stringForKey Theme != Midnight");

    int64_t ud_count = ((int64_t (*)(void*, void*, void*))objc_msgSend)(
        ud, sel_registerName("integerForKey:"), (void*)k_count);
    if (ud_count != 7) return fail("NSUserDefaults integerForKey LaunchCount != 7");

    double ud_scale = ((double (*)(void*, void*, void*))objc_msgSend)(
        ud, sel_registerName("doubleForKey:"), (void*)k_scale);
    if (ud_scale < 2.24 || ud_scale > 2.26) return fail("NSUserDefaults doubleForKey Scale != 2.25");

    unsigned char ud_enabled = ((unsigned char (*)(void*, void*, void*))objc_msgSend)(
        ud, sel_registerName("boolForKey:"), (void*)k_enabled);
    if (!ud_enabled) return fail("NSUserDefaults boolForKey Enabled != YES");

    CFDataRef ud_blob = (CFDataRef)((void* (*)(void*, void*, void*))objc_msgSend)(
        ud, sel_registerName("dataForKey:"), (void*)k_blob);
    if (!ud_blob || CFDataGetLength(ud_blob) != 4 || memcmp(CFDataGetBytePtr(ud_blob), raw_blob, 4) != 0) {
        return fail("NSUserDefaults dataForKey Blob mismatch");
    }

    // Write via NSUserDefaults and read back via CFPreferencesCopyValue (cross-source shm invalidation!)
    CFStringRef k_from_ud = CFStringCreateWithCString(NULL, "WrittenByNSUserDefaults", 0x08000100U);
    CFStringRef v_from_ud = CFStringCreateWithCString(NULL, "SyncedViaShm", 0x08000100U);
    ((void (*)(void*, void*, void*, void*))objc_msgSend)(
        ud, sel_registerName("setObject:forKey:"), (void*)v_from_ud, (void*)k_from_ud);
    (void)((unsigned char (*)(void*, void*))objc_msgSend)(ud, sel_registerName("synchronize"));

    CFStringRef got_from_ud = (CFStringRef)CFPreferencesCopyValue(
        k_from_ud, app_id, kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
    if (!cfstr_eq(got_from_ud, "SyncedViaShm")) {
        return fail("CFPreferencesCopyValue did not see NSUserDefaults write via cfprefsd");
    }
    CFRelease(got_from_ud);

    ((void (*)(void*, void*))objc_msgSend)(ud, sel_registerName("release"));
    CFRelease(k_from_ud);
    CFRelease(v_from_ud);
    CFRelease(k_temp);
    CFRelease(v_blob);
    CFRelease(k_blob);
    CFRelease(k_enabled);
    CFRelease(v_scale);
    CFRelease(k_scale);
    CFRelease(v_count);
    CFRelease(k_count);
    CFRelease(v_theme);
    CFRelease(k_theme);
    CFRelease(app_id);
    objc_autoreleasePoolPop(pool);

    puts("stock cfprefs userinfo ok");
    return 43;
}
