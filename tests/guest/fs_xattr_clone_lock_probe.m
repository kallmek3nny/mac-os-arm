#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef bool BOOL;

extern int puts(const char *s);
extern int strcmp(const char *a, const char *b);
extern int memcmp(const void *a, const void *b, size_t n);
extern size_t strlen(const char *s);

extern int open(const char *path, int oflag, ...);
extern int64_t read(int fd, void *buf, size_t nbyte);
extern int64_t write(int fd, const void *buf, size_t nbyte);
extern int close(int fd);
extern int mkdir(const char *path, uint16_t mode);
extern int fcntl(int fd, int cmd, ...);
extern int flock(int fd, int operation);
extern int *__error(void);

extern int64_t getxattr(const char *path, const char *name, void *value, size_t size, uint32_t position, int options);
extern int64_t fgetxattr(int fd, const char *name, void *value, size_t size, uint32_t position, int options);
extern int setxattr(const char *path, const char *name, const void *value, size_t size, uint32_t position, int options);
extern int fsetxattr(int fd, const char *name, const void *value, size_t size, uint32_t position, int options);
extern int64_t listxattr(const char *path, char *namebuf, size_t size, int options);
extern int64_t flistxattr(int fd, char *namebuf, size_t size, int options);
extern int removexattr(const char *path, const char *name, int options);
extern int fremovexattr(int fd, const char *name, int options);

extern int clonefile(const char *src, const char *dst, uint32_t flags);
extern int fclonefileat(int srcfd, int dst_dirfd, const char *dst, uint32_t flags);
extern int copyfile(const char *from, const char *to, void *state, uint32_t flags);

typedef const void *CFTypeRef;
typedef const void *CFAllocatorRef;
typedef const struct __CFString *CFStringRef;
typedef const struct __CFData *CFDataRef;
typedef long CFIndex;
typedef struct OpaquePasteboardRef *PasteboardRef;
typedef void *PasteboardItemID;
typedef uint32_t PasteboardSyncFlags;
typedef uint32_t PasteboardFlavorFlags;

extern CFStringRef CFStringCreateWithCString(CFAllocatorRef alloc, const char *cStr, uint32_t enc);
extern CFDataRef CFDataCreate(CFAllocatorRef alloc, const uint8_t *bytes, CFIndex length);
extern CFIndex CFDataGetLength(CFDataRef theData);
extern const uint8_t *CFDataGetBytePtr(CFDataRef theData);
extern void CFRelease(CFTypeRef cf);

extern int32_t PasteboardCreate(CFStringRef inName, PasteboardRef *outPasteboard);
extern int32_t PasteboardClear(PasteboardRef inPasteboard);
extern int32_t PasteboardPutItemFlavor(PasteboardRef inPasteboard, PasteboardItemID inItem,
                                       CFStringRef inFlavorType, CFDataRef inData,
                                       PasteboardFlavorFlags inFlags);
extern PasteboardSyncFlags PasteboardSynchronize(PasteboardRef inPasteboard);
extern int32_t PasteboardGetItemCount(PasteboardRef inPasteboard, size_t *outItemCount);
extern int32_t PasteboardGetItemIdentifier(PasteboardRef inPasteboard, CFIndex inIndex,
                                           PasteboardItemID *outItem);
extern int32_t PasteboardCopyItemFlavorData(PasteboardRef inPasteboard, PasteboardItemID inItem,
                                            CFStringRef inFlavorType, CFDataRef *outData);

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

@interface NSFileManager : NSObject
+ (NSFileManager *)defaultManager;
- (BOOL)copyItemAtURL:(NSURL *)srcURL toURL:(NSURL *)dstURL error:(id *)error;
@end

struct darwin_flock {
    int64_t l_start;
    int64_t l_len;
    int32_t l_pid;
    int16_t l_type;
    int16_t l_whence;
};

static int fail(const char *msg) {
    puts(msg);
    return 1;
}

static bool write_all_file(const char *path, const char *data, size_t len) {
    int fd = open(path, 0x0602 /* O_RDWR|O_CREAT|O_TRUNC */, 0644U);
    if (fd < 0) return false;
    int64_t w = write(fd, data, len);
    close(fd);
    return w == (int64_t)len;
}

static bool read_expect_file(const char *path, const char *expected, size_t len) {
    int fd = open(path, 0 /* O_RDONLY */);
    if (fd < 0) return false;
    char buf[128];
    int64_t n = read(fd, buf, sizeof(buf));
    close(fd);
    return n == (int64_t)len && memcmp(buf, expected, len) == 0;
}

int main(void) {
    void *pool = objc_autoreleasePoolPush();

    if (mkdir("/work", 0755U) != 0) return fail("mkdir /work failed");
    if (!write_all_file("/work/origin.txt", "HELLO_APFS_XATTR", 16U)) {
        return fail("write origin.txt failed");
    }

    // 1. Extended attributes: CREATE / EEXIST / REPLACE / ENOATTR / ERANGE / ResourceFork / f*xattr!
    if (setxattr("/work/origin.txt", "user.author", "parent_v1", 9U, 0, 2 /* XATTR_CREATE */) != 0) {
        return fail("setxattr CREATE failed");
    }
    *__error() = 0;
    if (setxattr("/work/origin.txt", "user.author", "dup", 3U, 0, 2 /* XATTR_CREATE */) == 0 ||
        *__error() != 17 /* EEXIST */) {
        return fail("setxattr duplicate CREATE did not return EEXIST");
    }
    *__error() = 0;
    if (setxattr("/work/origin.txt", "user.missing", "x", 1U, 0, 4 /* XATTR_REPLACE */) == 0 ||
        *__error() != 93 /* ENOATTR */) {
        return fail("setxattr REPLACE missing did not return ENOATTR");
    }
    if (setxattr("/work/origin.txt", "user.author", "parent_v2!", 10U, 0, 4 /* XATTR_REPLACE */) != 0) {
        return fail("setxattr REPLACE existing failed");
    }
    if (getxattr("/work/origin.txt", "user.author", NULL, 0U, 0, 0) != 10) {
        return fail("getxattr size query mismatch");
    }
    char tiny[4];
    *__error() = 0;
    if (getxattr("/work/origin.txt", "user.author", tiny, sizeof(tiny), 0, 0) >= 0 ||
        *__error() != 34 /* ERANGE */) {
        return fail("getxattr tiny buffer did not return ERANGE");
    }
    if (setxattr("/work/origin.txt", "com.apple.ResourceFork", "RSRC", 4U, 8U, 0) != 0) {
        return fail("ResourceFork setxattr failed");
    }
    char rbuf[16];
    if (getxattr("/work/origin.txt", "com.apple.ResourceFork", rbuf, sizeof(rbuf), 8U, 0) != 4 ||
        memcmp(rbuf, "RSRC", 4U) != 0) {
        return fail("ResourceFork getxattr mismatch");
    }

    int ofd = open("/work/origin.txt", 2 /* O_RDWR */);
    if (ofd < 0) return fail("open origin.txt failed");
    if (fsetxattr(ofd, "user.temp", "tmp", 3U, 0, 0) != 0) return fail("fsetxattr failed");
    char tbuf[16];
    if (fgetxattr(ofd, "user.temp", tbuf, sizeof(tbuf), 0, 0) != 3 || memcmp(tbuf, "tmp", 3U) != 0) {
        return fail("fgetxattr mismatch");
    }
    if (flistxattr(ofd, NULL, 0U, 0) <= 20) return fail("flistxattr size too small");
    if (fremovexattr(ofd, "user.temp", 0) != 0) return fail("fremovexattr failed");
    close(ofd);

    char lbuf[128];
    int64_t lsz = listxattr("/work/origin.txt", lbuf, sizeof(lbuf), 0);
    if (lsz <= 0) return fail("listxattr failed");

    // 2. APFS clonefile + independence + EEXIST + directory fclonefileat!
    if (clonefile("/work/origin.txt", "/work/cloned.txt", 0U) != 0) {
        return fail("clonefile failed");
    }
    *__error() = 0;
    if (clonefile("/work/origin.txt", "/work/cloned.txt", 0U) == 0 || *__error() != 17 /* EEXIST */) {
        return fail("duplicate clonefile did not return EEXIST");
    }
    if (!read_expect_file("/work/cloned.txt", "HELLO_APFS_XATTR", 16U)) {
        return fail("cloned.txt bytes mismatch");
    }
    char cbuf[32];
    if (getxattr("/work/cloned.txt", "user.author", cbuf, sizeof(cbuf), 0, 0) != 10 ||
        memcmp(cbuf, "parent_v2!", 10U) != 0) {
        return fail("cloned.txt xattr not preserved");
    }
    // Mutate cloned.txt data + xattr; origin.txt must stay untouched!
    if (!write_all_file("/work/cloned.txt", "MUTATED_CLONE_OK", 16U)) {
        return fail("mutate cloned.txt failed");
    }
    if (setxattr("/work/cloned.txt", "user.author", "clone_mut!", 10U, 0, 0) != 0) {
        return fail("mutate cloned.txt xattr failed");
    }
    if (!read_expect_file("/work/origin.txt", "HELLO_APFS_XATTR", 16U)) {
        return fail("origin.txt was modified by clone write");
    }
    if (getxattr("/work/origin.txt", "user.author", cbuf, sizeof(cbuf), 0, 0) != 10 ||
        memcmp(cbuf, "parent_v2!", 10U) != 0) {
        return fail("origin.txt xattr was modified by clone xattr");
    }

    // Directory tree clone via fclonefileat!
    if (mkdir("/work/tree", 0755U) != 0) return fail("mkdir /work/tree failed");
    if (!write_all_file("/work/tree/leaf.txt", "TREE_LEAF", 9U)) return fail("write tree/leaf failed");
    if (setxattr("/work/tree/leaf.txt", "user.leaf", "L1", 2U, 0, 0) != 0) return fail("setxattr leaf failed");
    int tfd = open("/work/tree", 0 /* O_RDONLY */);
    if (tfd < 0) return fail("open /work/tree failed");
    if (fclonefileat(tfd, -2 /* AT_FDCWD */, "/work/tree_clone", 0U) != 0) {
        close(tfd);
        return fail("fclonefileat dir failed");
    }
    close(tfd);
    if (!read_expect_file("/work/tree_clone/leaf.txt", "TREE_LEAF", 9U)) {
        return fail("tree_clone/leaf.txt bytes mismatch");
    }
    if (getxattr("/work/tree_clone/leaf.txt", "user.leaf", cbuf, sizeof(cbuf), 0, 0) != 2 ||
        memcmp(cbuf, "L1", 2U) != 0) {
        return fail("tree_clone/leaf.txt xattr mismatch");
    }

    // 3. Stock copyfile(3) (COPYFILE_ALL = 0x0f) preserving data + xattrs!
    if (copyfile("/work/origin.txt", "/work/copyfile_dst.txt", NULL, 0x0fU /* COPYFILE_ALL */) != 0) {
        int e = *__error();
        char emsg[64] = "copyfile failed errno=000";
        emsg[22] = (char)('0' + ((e / 100) % 10));
        emsg[23] = (char)('0' + ((e / 10) % 10));
        emsg[24] = (char)('0' + (e % 10));
        return fail(emsg);
    }
    if (!read_expect_file("/work/copyfile_dst.txt", "HELLO_APFS_XATTR", 16U)) {
        return fail("copyfile_dst bytes mismatch");
    }
    if (getxattr("/work/copyfile_dst.txt", "user.author", cbuf, sizeof(cbuf), 0, 0) != 10 ||
        memcmp(cbuf, "parent_v2!", 10U) != 0) {
        return fail("copyfile_dst xattr mismatch");
    }

    // 4. Unmodified stock Foundation NSFileManager copyItemAtURL:toURL:error:!
    NSFileManager *fm = [NSFileManager defaultManager];
    id fm_err = NULL;
    if (![fm copyItemAtURL:[NSURL fileURLWithPath:@"/work/origin.txt"]
                     toURL:[NSURL fileURLWithPath:@"/work/nsfm_copy.txt"]
                     error:&fm_err]) {
        return fail("NSFileManager copyItemAtURL failed");
    }
    if (!read_expect_file("/work/nsfm_copy.txt", "HELLO_APFS_XATTR", 16U)) {
        return fail("nsfm_copy bytes mismatch");
    }
    if (getxattr("/work/nsfm_copy.txt", "user.author", cbuf, sizeof(cbuf), 0, 0) != 10 ||
        memcmp(cbuf, "parent_v2!", 10U) != 0) {
        return fail("nsfm_copy xattr mismatch");
    }

    // 5. Single-process dual-open OFD byte-range locks + split unlock!
    if (!write_all_file("/work/ofd.dat", "0123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789", 100U)) {
        return fail("write ofd.dat failed");
    }
    int ofd1 = open("/work/ofd.dat", 2 /* O_RDWR */);
    int ofd2 = open("/work/ofd.dat", 2 /* O_RDWR */);
    if (ofd1 < 0 || ofd2 < 0) return fail("open ofd.dat failed");
    struct darwin_flock olk = {0, 100, 0, 3 /* F_WRLCK */, 0};
    if (fcntl(ofd1, 90 /* F_OFD_SETLK */, &olk) != 0) return fail("ofd1 F_OFD_SETLK failed");
    struct darwin_flock split = {30, 30, 0, 2 /* F_UNLCK */, 0};
    if (fcntl(ofd1, 90 /* F_OFD_SETLK */, &split) != 0) return fail("ofd1 split unlock failed");
    struct darwin_flock q1 = {40, 10, 0, 3, 0};
    if (fcntl(ofd2, 92 /* F_OFD_GETLK */, &q1) != 0 || q1.l_type != 2 /* F_UNLCK */) {
        return fail("ofd2 hole check did not see F_UNLCK");
    }
    struct darwin_flock q2 = {10, 10, 0, 1 /* F_RDLCK */, 0};
    if (fcntl(ofd2, 92 /* F_OFD_GETLK */, &q2) != 0 ||
        q2.l_type != 3 || q2.l_start != 0 || q2.l_len != 30) {
        return fail("ofd2 left fragment check mismatch");
    }
    close(ofd1);
    struct darwin_flock q3 = {10, 10, 0, 3, 0};
    if (fcntl(ofd2, 92 /* F_OFD_GETLK */, &q3) != 0 || q3.l_type != 2 /* F_UNLCK */) {
        return fail("ofd2 did not see release after ofd1 closed");
    }
    close(ofd2);

    // 6. Hold POSIX F_SETLK [10,49] + BSD flock(LOCK_EX) + write shared Pasteboard -> spawn child helper!
    if (!write_all_file("/work/lock.dat", "LOCK_FILE_BYTES_0123456789_0123456789_0123456789_0123456789_0123456789", 70U)) {
        return fail("write lock.dat failed");
    }
    if (!write_all_file("/work/flock.dat", "FLOCK_FILE", 10U)) return fail("write flock.dat failed");
    int lock_fd = open("/work/lock.dat", 2 /* O_RDWR */);
    int flock_fd = open("/work/flock.dat", 2 /* O_RDWR */);
    if (lock_fd < 0 || flock_fd < 0) return fail("open lock files failed");
    struct darwin_flock plk = {10, 40, 0, 3 /* F_WRLCK */, 0};
    if (fcntl(lock_fd, 8 /* F_SETLK */, &plk) != 0) return fail("parent F_SETLK failed");
    if (flock(flock_fd, 2 | 4 /* LOCK_EX | LOCK_NB */) != 0) return fail("parent flock failed");

    CFStringRef pb_name = CFStringCreateWithCString(NULL, "com.apple.pasteboard.clipboard", 0x08000100U);
    CFStringRef flavor = CFStringCreateWithCString(NULL, "public.utf8-plain-text", 0x08000100U);
    PasteboardRef pb = NULL;
    if (PasteboardCreate(pb_name, &pb) != 0 || !pb) return fail("parent PasteboardCreate failed");
    if (PasteboardClear(pb) != 0) return fail("parent PasteboardClear failed");
    CFDataRef pclip = CFDataCreate(NULL, (const uint8_t *)"CLIP_FROM_PARENT", 16);
    if (PasteboardPutItemFlavor(pb, (PasteboardItemID)1, flavor, pclip, 0U) != 0) {
        return fail("parent PasteboardPutItemFlavor failed");
    }
    CFRelease(pclip);
    // Use a nonconsecutive identifier to distinguish item IDs from 1-based
    // positions. The helper must be able to fetch both values by identifier.
    static const char second[] = "SECOND_CLIP";
    CFDataRef second_clip = CFDataCreate(NULL, (const uint8_t *)second, sizeof(second) - 1);
    if (!second_clip || PasteboardPutItemFlavor(pb, (PasteboardItemID)7, flavor, second_clip, 0U) != 0) {
        return fail("parent second PasteboardPutItemFlavor failed");
    }
    CFRelease(second_clip);

    NSPipe *pipe = [NSPipe pipe];
    NSTask *task = [[NSTask alloc] init];
    [task setExecutableURL:[NSURL fileURLWithPath:@"/usr/local/bin/macosarm_fs_helper"]];
    [task setArguments:[NSArray arrayWithObject:@"--verify-fs"]];
    [task setStandardOutput:pipe];
    id task_err = NULL;
    if (![task launchAndReturnError:&task_err]) return fail("NSTask launch failed");
    [task waitUntilExit];
    NSData *out_data = [[pipe fileHandleForReading] readDataToEndOfFile];
    if ([task terminationStatus] != 0) {
        if (out_data && [out_data length] > 0) {
            (void)write(1, [out_data bytes], [out_data length]);
        }
        return fail("fs helper exited non-zero");
    }
    if (!out_data || [out_data length] != 13U ||
        memcmp([out_data bytes], "fs helper ok\n", 13U) != 0) {
        return fail("fs helper stdout mismatch");
    }
    [task release];
    close(lock_fd);
    close(flock_fd);

    // 7. Verify child's xattr write and child's Pasteboard reply!
    if (getxattr("/work/origin.txt", "user.from_child", cbuf, sizeof(cbuf), 0, 0) != 11 ||
        memcmp(cbuf, "CHILD_XATTR", 11U) != 0) {
        return fail("parent did not see child's xattr write");
    }

    (void)PasteboardSynchronize(pb);
    size_t count = 0;
    if (PasteboardGetItemCount(pb, &count) != 0 || count != 1U) {
        return fail("child replacement must leave exactly one pasteboard item");
    }
    PasteboardItemID item_id = NULL;
    if (PasteboardGetItemIdentifier(pb, 1, &item_id) != 0) {
        return fail("parent PasteboardGetItemIdentifier after child failed");
    }
    CFDataRef child_clip = NULL;
    if (PasteboardCopyItemFlavorData(pb, item_id, flavor, &child_clip) != 0 || !child_clip) {
        return fail("parent PasteboardCopyItemFlavorData after child failed");
    }
    if (CFDataGetLength(child_clip) != 15 ||
        memcmp(CFDataGetBytePtr(child_clip), "CLIP_FROM_CHILD", 15U) != 0) {
        return fail("parent clipboard content from child mismatch");
    }
    CFRelease(child_clip);
    CFRelease(pb);
    CFRelease(flavor);
    CFRelease(pb_name);

    objc_autoreleasePoolPop(pool);
    puts("stock fs xattr clone lock ok");
    return 43;
}
