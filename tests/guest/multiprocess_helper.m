#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

extern int puts(const char *s);
extern int strcmp(const char *a, const char *b);
extern int memcmp(const void *a, const void *b, size_t n);
extern void *memcpy(void *dst, const void *src, size_t n);
extern size_t strlen(const char *s);

extern int shm_open(const char *name, int oflag, uint32_t mode);
extern void *mmap(void *addr, size_t len, int prot, int flags, int fd, int64_t offset);
extern int munmap(void *addr, size_t len);
extern int close(int fd);

extern uint32_t notify_register_check(const char *name, int *out_token);
extern uint32_t notify_set_state(int token, uint64_t state64);
extern uint32_t notify_post(const char *name);
extern uint32_t notify_cancel(int token);

typedef unsigned char uuid_t[16];
struct darwin_passwd {
    char *pw_name;
    char *pw_passwd;
    uint32_t pw_uid;
    uint32_t pw_gid;
    int64_t pw_change;
    char *pw_class;
    char *pw_gecos;
    char *pw_dir;
    char *pw_shell;
    int64_t pw_expire;
};
extern struct darwin_passwd *getpwuid(uint32_t uid);
extern int mbr_uid_to_uuid(uint32_t uid, uuid_t uu);

typedef void *os_log_t;
extern unsigned char __dso_handle[];
extern os_log_t os_log_create(const char *subsystem, const char *category);
extern void _os_log_impl(void *dso, os_log_t log, uint8_t type, const char *format, uint8_t *buf, uint32_t size);
extern void os_release(void *object);

typedef const void *CFTypeRef;
typedef const void *CFAllocatorRef;
typedef const struct __CFString *CFStringRef;
typedef const struct __CFData *CFDataRef;
typedef struct __CFDictionary *CFMutableDictionaryRef;
typedef const struct __CFDictionary *CFDictionaryRef;
typedef const struct __CFBoolean *CFBooleanRef;
typedef long CFIndex;

extern const CFStringRef kCFPreferencesCurrentUser;
extern const CFStringRef kCFPreferencesAnyHost;
extern const CFBooleanRef kCFBooleanTrue;
extern const void *kCFTypeDictionaryKeyCallBacks;
extern const void *kCFTypeDictionaryValueCallBacks;

extern CFStringRef CFStringCreateWithCString(CFAllocatorRef alloc, const char *cStr, uint32_t enc);
extern unsigned char CFStringGetCString(CFStringRef str, char *buf, CFIndex bufSize, uint32_t enc);
extern CFIndex CFDataGetLength(CFDataRef theData);
extern const uint8_t *CFDataGetBytePtr(CFDataRef theData);
extern CFMutableDictionaryRef CFDictionaryCreateMutable(CFAllocatorRef alloc, CFIndex cap, const void *kcb, const void *vcb);
extern void CFDictionarySetValue(CFMutableDictionaryRef dict, const void *key, const void *value);
extern void CFRelease(CFTypeRef cf);
extern void CFPreferencesSetValue(CFStringRef key, CFTypeRef value, CFStringRef appID, CFStringRef user, CFStringRef host);
extern CFTypeRef CFPreferencesCopyValue(CFStringRef key, CFStringRef appID, CFStringRef user, CFStringRef host);
extern unsigned char CFPreferencesSynchronize(CFStringRef appID, CFStringRef user, CFStringRef host);

extern const CFStringRef kSecClass;
extern const CFStringRef kSecClassGenericPassword;
extern const CFStringRef kSecAttrService;
extern const CFStringRef kSecAttrAccount;
extern const CFStringRef kSecReturnData;
extern const CFStringRef kSecUseDataProtectionKeychain;
extern int32_t SecItemCopyMatching(CFDictionaryRef query, CFTypeRef *result);

static int fail(const char *msg) {
    puts(msg);
    return 1;
}

int main(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "--verify") != 0) {
        return fail("helper missing --verify arg");
    }

    // 1. Open shared POSIX shm created by parent, verify parent message, write child reply!
    int shm_fd = shm_open("/macosarm_mp_ipc", 2 /* O_RDWR */, 0600U);
    if (shm_fd < 0) return fail("helper shm_open failed");
    char *shm_ptr = (char *)mmap(NULL, 4096U, 3 /* PROT_READ|PROT_WRITE */, 1 /* MAP_SHARED */, shm_fd, 0);
    close(shm_fd);
    if (!shm_ptr || shm_ptr == (void *)-1) return fail("helper mmap failed");
    if (strcmp(shm_ptr, "FROM_PARENT_501") != 0) return fail("helper shm content mismatch");
    memcpy(shm_ptr, "FROM_CHILD_OK", 14U);
    munmap(shm_ptr, 4096U);

    // 2. Read parent's CFPreferences value and write child's reply key!
    CFStringRef suite = CFStringCreateWithCString(NULL, "com.macosarm.mpipc", 0x08000100U);
    CFStringRef k_parent = CFStringCreateWithCString(NULL, "ParentToken", 0x08000100U);
    CFStringRef k_child = CFStringCreateWithCString(NULL, "ChildReply", 0x08000100U);
    CFStringRef v_child = CFStringCreateWithCString(NULL, "CHILD_DONE_43", 0x08000100U);

    CFTypeRef got = CFPreferencesCopyValue(k_parent, suite, kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
    char buf[64];
    if (!got || !CFStringGetCString((CFStringRef)got, buf, (CFIndex)sizeof(buf), 0x08000100U) ||
        strcmp(buf, "HELLO_CHILD") != 0) {
        return fail("helper CFPreferences ParentToken mismatch");
    }
    CFRelease(got);
    CFPreferencesSetValue(k_child, v_child, suite, kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
    if (!CFPreferencesSynchronize(suite, kCFPreferencesCurrentUser, kCFPreferencesAnyHost)) {
        return fail("helper CFPreferencesSynchronize failed");
    }
    CFRelease(v_child);
    CFRelease(k_child);
    CFRelease(k_parent);
    CFRelease(suite);

    // 3. Read parent's Keychain secret via SecItemCopyMatching!
    CFMutableDictionaryRef q = CFDictionaryCreateMutable(
        NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFStringRef svc = CFStringCreateWithCString(NULL, "com.macosarm.mpipc.sec", 0x08000100U);
    CFStringRef acct = CFStringCreateWithCString(NULL, "shared", 0x08000100U);
    CFDictionarySetValue(q, kSecClass, kSecClassGenericPassword);
    CFDictionarySetValue(q, kSecAttrService, svc);
    CFDictionarySetValue(q, kSecAttrAccount, acct);
    CFDictionarySetValue(q, kSecReturnData, kCFBooleanTrue);
    CFDictionarySetValue(q, kSecUseDataProtectionKeychain, kCFBooleanTrue);
    CFTypeRef sec_res = NULL;
    if (SecItemCopyMatching(q, &sec_res) != 0 || !sec_res) {
        return fail("helper SecItemCopyMatching failed");
    }
    if (CFDataGetLength((CFDataRef)sec_res) != 9 ||
        memcmp(CFDataGetBytePtr((CFDataRef)sec_res), "SECRET_43", 9U) != 0) {
        return fail("helper Keychain secret mismatch");
    }
    CFRelease(sec_res);
    CFRelease(acct);
    CFRelease(svc);
    CFRelease(q);

    // 4. Verify opendirectoryd + logd work in child process!
    struct darwin_passwd *pw = getpwuid(501U);
    uuid_t uu;
    if (!pw || !pw->pw_name || strcmp(pw->pw_name, "macosarm") != 0 || mbr_uid_to_uuid(501U, uu) != 0) {
        return fail("helper opendirectoryd lookup failed");
    }
    os_log_t lg = os_log_create("com.macosarm.mpipc", "helper");
    if (lg) {
        uint8_t lbuf[__builtin_os_log_format_buffer_size("child helper done=%{public}d", 43)];
        __builtin_os_log_format(lbuf, "child helper done=%{public}d", 43);
        _os_log_impl(__dso_handle, lg, 0x00, "child helper done=%{public}d", lbuf, (uint32_t)sizeof(lbuf));
        os_release(lg);
    }

    // 5. Set 64-bit notifyd state and post notification to parent!
    int tok = -1;
    if (notify_register_check("com.macosarm.mpipc.child_ready", &tok) != 0 || tok < 0) {
        return fail("helper notify_register_check failed");
    }
    if (notify_set_state(tok, 0x4343ULL) != 0) return fail("helper notify_set_state failed");
    if (notify_post("com.macosarm.mpipc.child_ready") != 0) return fail("helper notify_post failed");
    (void)notify_cancel(tok);

    puts("helper stdout ok");
    return 0;
}
