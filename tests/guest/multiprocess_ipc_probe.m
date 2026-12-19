#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef bool BOOL;

extern int puts(const char *s);
extern int strcmp(const char *a, const char *b);
extern int memcmp(const void *a, const void *b, size_t n);
extern void *memcpy(void *dst, const void *src, size_t n);

extern int shm_open(const char *name, int oflag, uint32_t mode);
extern int shm_unlink(const char *name);
extern int ftruncate(int fd, int64_t length);
extern void *mmap(void *addr, size_t len, int prot, int flags, int fd, int64_t offset);
extern int munmap(void *addr, size_t len);
extern int close(int fd);

extern uint32_t notify_register_check(const char *name, int *out_token);
extern uint32_t notify_check(int token, int *check);
extern uint32_t notify_get_state(int token, uint64_t *state64);
extern uint32_t notify_cancel(int token);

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
extern CFDataRef CFDataCreate(CFAllocatorRef alloc, const uint8_t *bytes, CFIndex length);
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
extern const CFStringRef kSecValueData;
extern const CFStringRef kSecUseDataProtectionKeychain;
extern int32_t SecItemAdd(CFDictionaryRef attributes, CFTypeRef *result);

extern void *objc_autoreleasePoolPush(void);
extern void objc_autoreleasePoolPop(void *pool);

@interface NSObject
+ (id)alloc;
- (id)init;
- (oneway void)release;
@end

@interface NSString : NSObject
@end

@interface NSArray : NSObject
+ (NSArray *)arrayWithObject:(id)obj;
@end

@interface NSURL : NSObject
+ (NSURL *)fileURLWithPath:(NSString *)path;
@end

@interface NSData : NSObject
- (const void *)bytes;
- (size_t)length;
@end

@interface NSFileHandle : NSObject
- (NSData *)readDataToEndOfFile;
@end

@interface NSPipe : NSObject
+ (NSPipe *)pipe;
- (NSFileHandle *)fileHandleForReading;
@end

@interface NSTask : NSObject
- (void)setExecutableURL:(NSURL *)url;
- (void)setArguments:(NSArray *)arguments;
- (void)setStandardOutput:(id)output;
- (BOOL)launchAndReturnError:(id *)error;
- (void)waitUntilExit;
- (int32_t)terminationStatus;
@end

static int fail(const char *msg) {
    puts(msg);
    return 1;
}

int main(void) {
    void *pool = objc_autoreleasePoolPush();

    // 1. Create POSIX shared memory segment & write parent payload.
    (void)shm_unlink("/macosarm_mp_ipc");
    int shm_fd = shm_open("/macosarm_mp_ipc", 0x0202 /* O_CREAT|O_RDWR */, 0600U);
    if (shm_fd < 0) return fail("parent shm_open failed");
    if (ftruncate(shm_fd, 4096) != 0) return fail("parent ftruncate failed");
    char *shm_ptr = (char *)mmap(NULL, 4096U, 3 /* PROT_READ|PROT_WRITE */, 1 /* MAP_SHARED */, shm_fd, 0);
    close(shm_fd);
    if (!shm_ptr || shm_ptr == (void *)-1) return fail("parent mmap failed");
    memcpy(shm_ptr, "FROM_PARENT_501", 16U);

    // 2. Write CFPreferences value for child to read.
    CFStringRef suite = CFStringCreateWithCString(NULL, "com.macosarm.mpipc", 0x08000100U);
    CFStringRef k_parent = CFStringCreateWithCString(NULL, "ParentToken", 0x08000100U);
    CFStringRef v_parent = CFStringCreateWithCString(NULL, "HELLO_CHILD", 0x08000100U);
    CFStringRef k_child = CFStringCreateWithCString(NULL, "ChildReply", 0x08000100U);
    CFPreferencesSetValue(k_parent, v_parent, suite, kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
    if (!CFPreferencesSynchronize(suite, kCFPreferencesCurrentUser, kCFPreferencesAnyHost)) {
        return fail("parent CFPreferencesSynchronize failed");
    }

    // 3. Store Keychain secret for child to retrieve.
    CFMutableDictionaryRef add = CFDictionaryCreateMutable(
        NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFStringRef svc = CFStringCreateWithCString(NULL, "com.macosarm.mpipc.sec", 0x08000100U);
    CFStringRef acct = CFStringCreateWithCString(NULL, "shared", 0x08000100U);
    CFDataRef sec_data = CFDataCreate(NULL, (const uint8_t *)"SECRET_43", 9);
    CFDictionarySetValue(add, kSecClass, kSecClassGenericPassword);
    CFDictionarySetValue(add, kSecAttrService, svc);
    CFDictionarySetValue(add, kSecAttrAccount, acct);
    CFDictionarySetValue(add, kSecValueData, sec_data);
    CFDictionarySetValue(add, kSecUseDataProtectionKeychain, kCFBooleanTrue);
    if (SecItemAdd(add, NULL) != 0) return fail("parent SecItemAdd failed");
    CFRelease(sec_data);
    CFRelease(acct);
    CFRelease(svc);
    CFRelease(add);

    // 4. Register notifyd listener before spawning child and clear baseline check.
    int tok = -1, changed = 0;
    if (notify_register_check("com.macosarm.mpipc.child_ready", &tok) != 0 || tok < 0) {
        return fail("parent notify_register_check failed");
    }
    (void)notify_check(tok, &changed);

    // 5. Launch child helper via unmodified stock Foundation NSTask + NSPipe!
    NSPipe *pipe = [NSPipe pipe];
    NSTask *task = [[NSTask alloc] init];
    [task setExecutableURL:[NSURL fileURLWithPath:@"/usr/local/bin/macosarm_helper"]];
    [task setArguments:[NSArray arrayWithObject:@"--verify"]];
    [task setStandardOutput:pipe];
    id err = NULL;
    if (![task launchAndReturnError:&err]) {
        return fail("NSTask launchAndReturnError failed");
    }
    [task waitUntilExit];
    if ([task terminationStatus] != 0) {
        return fail("NSTask child exited non-zero");
    }
    NSData *out_data = [[pipe fileHandleForReading] readDataToEndOfFile];
    if (!out_data || [out_data length] != 17U ||
        memcmp([out_data bytes], "helper stdout ok\n", 17U) != 0) {
        return fail("NSTask NSPipe stdout mismatch");
    }
    [task release];

    // 6. Verify child's live writes across POSIX shm, notifyd, and CFPreferences!
    if (strcmp(shm_ptr, "FROM_CHILD_OK") != 0) {
        return fail("parent did not observe child's MAP_SHARED shm write");
    }
    munmap(shm_ptr, 4096U);
    (void)shm_unlink("/macosarm_mp_ipc");

    changed = 0;
    uint64_t nstate = 0;
    if (notify_check(tok, &changed) != 0 || changed != 1) {
        return fail("parent notify_check did not observe child post");
    }
    if (notify_get_state(tok, &nstate) != 0 || nstate != 0x4343ULL) {
        return fail("parent notify_get_state mismatch");
    }
    (void)notify_cancel(tok);

    CFTypeRef got_reply = CFPreferencesCopyValue(k_child, suite, kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
    char rbuf[64];
    if (!got_reply || !CFStringGetCString((CFStringRef)got_reply, rbuf, (CFIndex)sizeof(rbuf), 0x08000100U) ||
        strcmp(rbuf, "CHILD_DONE_43") != 0) {
        return fail("parent CFPreferences did not observe child's ChildReply");
    }
    CFRelease(got_reply);
    CFRelease(k_child);
    CFRelease(v_parent);
    CFRelease(k_parent);
    CFRelease(suite);

    objc_autoreleasePoolPop(pool);
    puts("stock multiprocess ipc ok");
    return 43;
}
