#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

extern int puts(const char *s);
extern int strcmp(const char *a, const char *b);
extern int memcmp(const void *a, const void *b, size_t n);
extern int open(const char *path, int oflag, ...);
extern int close(int fd);
extern int fcntl(int fd, int cmd, ...);
extern int flock(int fd, int operation);
extern int32_t getpid(void);
extern int *__error(void);

extern int64_t getxattr(const char *path, const char *name, void *value, size_t size, uint32_t position, int options);
extern int setxattr(const char *path, const char *name, const void *value, size_t size, uint32_t position, int options);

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

int main(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "--verify-fs") != 0) {
        return fail("fs helper missing --verify-fs");
    }

    // 1. Verify parent's extended attributes are visible across processes, including on cloned & NSFileManager-copied files.
    char buf[64];
    int64_t n = getxattr("/work/origin.txt", "user.author", buf, sizeof(buf), 0, 0);
    if (n != 10 || memcmp(buf, "parent_v2!", 10U) != 0) {
        return fail("helper origin xattr mismatch");
    }
    n = getxattr("/work/cloned.txt", "user.author", buf, sizeof(buf), 0, 0);
    if (n != 10 || memcmp(buf, "clone_mut!", 10U) != 0) {
        return fail("helper cloned xattr mismatch");
    }
    n = getxattr("/work/nsfm_copy.txt", "user.author", buf, sizeof(buf), 0, 0);
    if (n != 10 || memcmp(buf, "parent_v2!", 10U) != 0) {
        return fail("helper nsfm_copy xattr mismatch");
    }
    if (setxattr("/work/origin.txt", "user.from_child", "CHILD_XATTR", 11U, 0, 0) != 0) {
        return fail("helper setxattr failed");
    }

    // 2. Verify parent's POSIX F_SETLK write lock [10, 49] on /work/lock.dat conflicts with child!
    int lfd = open("/work/lock.dat", 2 /* O_RDWR */);
    if (lfd < 0) return fail("helper open lock.dat failed");
    struct darwin_flock fl = {20, 10, 0, 3 /* F_WRLCK */, 0 /* SEEK_SET */};
    if (fcntl(lfd, 7 /* F_GETLK */, &fl) != 0) return fail("helper F_GETLK failed");
    if (fl.l_type != 3 || fl.l_start != 10 || fl.l_len != 40 || fl.l_pid <= 0 || fl.l_pid == getpid()) {
        return fail("helper F_GETLK did not report parent's WRLCK [10,49]");
    }
    struct darwin_flock try_fl = {20, 10, 0, 3 /* F_WRLCK */, 0 /* SEEK_SET */};
    *__error() = 0;
    if (fcntl(lfd, 8 /* F_SETLK */, &try_fl) == 0 || *__error() != 35 /* EAGAIN */) {
        return fail("helper overlapping F_SETLK did not fail with EAGAIN");
    }
    struct darwin_flock ok_fl = {60, 20, 0, 3 /* F_WRLCK */, 0 /* SEEK_SET */};
    if (fcntl(lfd, 8 /* F_SETLK */, &ok_fl) != 0) {
        return fail("helper non-overlapping F_SETLK failed");
    }
    ok_fl.l_type = 2; // F_UNLCK
    (void)fcntl(lfd, 8 /* F_SETLK */, &ok_fl);
    close(lfd);

    // 3. Verify parent's BSD flock(LOCK_EX) on /work/flock.dat blocks child LOCK_EX|LOCK_NB with EAGAIN!
    int ffd = open("/work/flock.dat", 2 /* O_RDWR */);
    if (ffd < 0) return fail("helper open flock.dat failed");
    *__error() = 0;
    if (flock(ffd, 2 | 4 /* LOCK_EX | LOCK_NB */) == 0 || *__error() != 35 /* EAGAIN */) {
        close(ffd);
        return fail("helper flock LOCK_EX|LOCK_NB did not fail with EAGAIN");
    }
    close(ffd);

    // 4. Verify shared multi-process Pasteboard (HIServices -> CFPasteboard -> com.apple.pasteboard.1)!
    CFStringRef pb_name = CFStringCreateWithCString(NULL, "com.apple.pasteboard.clipboard", 0x08000100U);
    CFStringRef flavor = CFStringCreateWithCString(NULL, "public.utf8-plain-text", 0x08000100U);
    PasteboardRef pb = NULL;
    if (PasteboardCreate(pb_name, &pb) != 0 || !pb) return fail("helper PasteboardCreate failed");
    (void)PasteboardSynchronize(pb);
    size_t count = 0;
    if (PasteboardGetItemCount(pb, &count) != 0 || count != 2U) {
        return fail("helper expected two distinct pasteboard items");
    }
    // Read the second item first. Both items advertise the same text type.
    PasteboardItemID second_id = NULL;
    CFDataRef second_clip = NULL;
    if (PasteboardGetItemIdentifier(pb, 2, &second_id) != 0 ||
        PasteboardCopyItemFlavorData(pb, second_id, flavor, &second_clip) != 0 || !second_clip) {
        return fail("helper second clipboard read failed");
    }
    if (CFDataGetLength(second_clip) != 11 || memcmp(CFDataGetBytePtr(second_clip), "SECOND_CLIP", 11U) != 0) {
        return fail("helper second clipboard content mismatch");
    }
    CFRelease(second_clip);
    PasteboardItemID item_id = NULL;
    if (PasteboardGetItemIdentifier(pb, 1, &item_id) != 0 || item_id == second_id) {
        return fail("helper PasteboardGetItemIdentifier failed");
    }
    CFDataRef got_clip = NULL;
    if (PasteboardCopyItemFlavorData(pb, item_id, flavor, &got_clip) != 0 || !got_clip) {
        return fail("helper PasteboardCopyItemFlavorData failed");
    }
    if (CFDataGetLength(got_clip) != 16 ||
        memcmp(CFDataGetBytePtr(got_clip), "CLIP_FROM_PARENT", 16U) != 0) {
        return fail("helper clipboard content mismatch");
    }
    CFRelease(got_clip);

    // Child replaces clipboard for parent to read back!
    if (PasteboardClear(pb) != 0) return fail("helper PasteboardClear failed");
    CFDataRef reply_clip = CFDataCreate(NULL, (const uint8_t *)"CLIP_FROM_CHILD", 15);
    if (PasteboardPutItemFlavor(pb, (PasteboardItemID)2, flavor, reply_clip, 0U) != 0) {
        return fail("helper PasteboardPutItemFlavor failed");
    }
    CFRelease(reply_clip);
    CFRelease(pb);
    CFRelease(flavor);
    CFRelease(pb_name);

    puts("fs helper ok");
    return 0;
}
