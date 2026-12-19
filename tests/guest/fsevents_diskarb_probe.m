#include <stddef.h>
#include <stdint.h>

extern int puts(const char* s);
extern int strcmp(const char* a, const char* b);
extern char* strstr(const char* haystack, const char* needle);
extern void* memset(void* b, int c, size_t len);
extern int open(const char* path, int oflag, ...);
extern long write(int fd, const void* buf, size_t count);
extern int close(int fd);
extern int mkdir(const char* path, uint16_t mode);
extern int rmdir(const char* path);
extern int unlink(const char* path);
extern int rename(const char* oldpath, const char* newpath);

enum {
    O_RDWR  = 0x0002,
    O_CREAT = 0x0200,
    O_TRUNC = 0x0400,
};

typedef const void* CFTypeRef;
typedef const void* CFAllocatorRef;
typedef const struct __CFString* CFStringRef;
typedef const struct __CFArray* CFArrayRef;
typedef const struct __CFDictionary* CFDictionaryRef;
typedef const struct __CFURL* CFURLRef;
typedef const struct __CFUUID* CFUUIDRef;
typedef const struct __CFNumber* CFNumberRef;
typedef const struct __CFBoolean* CFBooleanRef;
typedef struct __CFRunLoop* CFRunLoopRef;
typedef long CFIndex;
typedef double CFTimeInterval;
typedef uint32_t CFStringEncoding;

extern const CFAllocatorRef kCFAllocatorDefault;
extern const CFStringRef kCFRunLoopDefaultMode;
extern const void* kCFTypeArrayCallBacks;

extern CFStringRef CFStringCreateWithCString(CFAllocatorRef alloc, const char* cStr, CFStringEncoding encoding);
extern unsigned char CFStringGetCString(CFStringRef str, char* buf, CFIndex bufSize, CFStringEncoding encoding);
extern CFArrayRef CFArrayCreate(CFAllocatorRef alloc, const void** values, CFIndex numValues, const void* callbacks);
extern CFIndex CFArrayGetCount(CFArrayRef arr);
extern const void* CFArrayGetValueAtIndex(CFArrayRef arr, CFIndex idx);
extern const void* CFDictionaryGetValue(CFDictionaryRef dict, const void* key);
extern CFURLRef CFURLCreateWithFileSystemPath(CFAllocatorRef alloc, CFStringRef filePath, CFIndex pathStyle, unsigned char isDir);
extern unsigned char CFURLGetFileSystemRepresentation(CFURLRef url, unsigned char resolveAgainstBase, uint8_t* buffer, CFIndex maxBufLen);
extern CFStringRef CFUUIDCreateString(CFAllocatorRef alloc, CFUUIDRef uuid);
extern unsigned char CFNumberGetValue(CFNumberRef number, CFIndex theType, void* valuePtr);
extern unsigned char CFBooleanGetValue(CFBooleanRef boolean);
extern void CFRelease(CFTypeRef cf);
extern CFRunLoopRef CFRunLoopGetCurrent(void);
extern int32_t CFRunLoopRunInMode(CFStringRef mode, CFTimeInterval seconds, unsigned char returnAfterSourceHandled);

typedef void* dispatch_queue_t;
typedef void* dispatch_semaphore_t;
extern dispatch_queue_t dispatch_queue_create(const char* label, void* attr);
extern dispatch_semaphore_t dispatch_semaphore_create(long value);
extern long dispatch_semaphore_signal(dispatch_semaphore_t dsema);
extern long dispatch_semaphore_wait(dispatch_semaphore_t dsema, uint64_t timeout);
extern uint64_t dispatch_time(uint64_t when, int64_t delta);

// FSEvents API
typedef uint32_t FSEventStreamCreateFlags;
typedef uint32_t FSEventStreamEventFlags;
typedef uint64_t FSEventStreamEventId;
typedef struct __FSEventStream* FSEventStreamRef;
typedef const struct __FSEventStream* ConstFSEventStreamRef;

typedef struct FSEventStreamContext {
    CFIndex version;
    void* info;
    const void* (*retain)(const void* info);
    void (*release)(const void* info);
    CFStringRef (*copyDescription)(const void* info);
} FSEventStreamContext;

typedef void (*FSEventStreamCallback)(
    ConstFSEventStreamRef streamRef,
    void* clientCallBackInfo,
    size_t numEvents,
    void* eventPaths,
    const FSEventStreamEventFlags eventFlags[],
    const FSEventStreamEventId eventIds[]);

enum {
    kFSEventStreamCreateFlagUseCFTypes  = 0x00000001,
    kFSEventStreamCreateFlagNoDefer     = 0x00000002,
    kFSEventStreamCreateFlagFileEvents  = 0x00000010,

    kFSEventStreamEventFlagHistoryDone  = 0x00000010,
    kFSEventStreamEventFlagItemCreated  = 0x00000100,
    kFSEventStreamEventFlagItemRemoved  = 0x00000200,
    kFSEventStreamEventFlagItemRenamed  = 0x00000800,
    kFSEventStreamEventFlagItemModified = 0x00001000,
    kFSEventStreamEventFlagItemIsFile   = 0x00010000,
    kFSEventStreamEventFlagItemIsDir    = 0x00020000,
};

#define kFSEventStreamEventIdSinceNow 0xFFFFFFFFFFFFFFFFULL

extern CFUUIDRef FSEventsCopyUUIDForDevice(int32_t dev);
extern FSEventStreamEventId FSEventsGetCurrentEventId(void);
extern FSEventStreamRef FSEventStreamCreate(
    CFAllocatorRef allocator,
    FSEventStreamCallback callback,
    FSEventStreamContext* context,
    CFArrayRef pathsToWatch,
    FSEventStreamEventId sinceWhen,
    CFTimeInterval latency,
    FSEventStreamCreateFlags flags);
extern unsigned char FSEventStreamSetExclusionPaths(FSEventStreamRef streamRef, CFArrayRef pathsToExclude);
extern void FSEventStreamSetDispatchQueue(FSEventStreamRef streamRef, dispatch_queue_t q);
extern void FSEventStreamScheduleWithRunLoop(FSEventStreamRef streamRef, CFRunLoopRef runLoop, CFStringRef runLoopMode);
extern void FSEventStreamUnscheduleFromRunLoop(FSEventStreamRef streamRef, CFRunLoopRef runLoop, CFStringRef runLoopMode);
extern unsigned char FSEventStreamStart(FSEventStreamRef streamRef);
extern void FSEventStreamFlushSync(FSEventStreamRef streamRef);
extern void FSEventStreamStop(FSEventStreamRef streamRef);
extern void FSEventStreamInvalidate(FSEventStreamRef streamRef);
extern void FSEventStreamRelease(FSEventStreamRef streamRef);

// DiskArbitration API
typedef struct __DASession* DASessionRef;
typedef struct __DADisk* DADiskRef;
typedef void (*DADiskAppearedCallback)(DADiskRef disk, void* context);

extern const CFDictionaryRef kDADiskDescriptionMatchVolumeMountable;
extern const CFStringRef kDADiskDescriptionVolumeNameKey;
extern const CFStringRef kDADiskDescriptionVolumeKindKey;
extern const CFStringRef kDADiskDescriptionVolumePathKey;
extern const CFStringRef kDADiskDescriptionVolumeUUIDKey;
extern const CFStringRef kDADiskDescriptionMediaBSDNameKey;
extern const CFStringRef kDADiskDescriptionMediaUUIDKey;
extern const CFStringRef kDADiskDescriptionMediaSizeKey;
extern const CFStringRef kDADiskDescriptionMediaBlockSizeKey;
extern const CFStringRef kDADiskDescriptionMediaWholeKey;

extern DASessionRef DASessionCreate(CFAllocatorRef allocator);
extern void DASessionSetDispatchQueue(DASessionRef session, dispatch_queue_t queue);
extern DADiskRef DADiskCreateFromVolumePath(CFAllocatorRef allocator, DASessionRef session, CFURLRef path);
extern DADiskRef DADiskCreateFromBSDName(CFAllocatorRef allocator, DASessionRef session, const char* name);
extern CFDictionaryRef DADiskCopyDescription(DADiskRef disk);
extern CFArrayRef DACopyAllDiskDescriptions(void);
extern void DARegisterDiskAppearedCallback(
    DASessionRef session,
    CFDictionaryRef match,
    DADiskAppearedCallback callback,
    void* context);
extern void DAUnregisterCallback(DASessionRef session, void* callback, void* context);

static int fail(const char* msg) {
    puts(msg);
    return 1;
}

typedef struct LiveFsState {
    int saw_file_created;
    int saw_file_modified;
    int saw_file_renamed_src;
    int saw_file_renamed_dst;
    int saw_dir_created;
    int saw_file_removed;
    int saw_dir_removed;
    int saw_excluded;
    int total_events;
} LiveFsState;

static void live_fsevents_cb(
    ConstFSEventStreamRef streamRef,
    void* info,
    size_t numEvents,
    void* eventPaths,
    const FSEventStreamEventFlags eventFlags[],
    const FSEventStreamEventId eventIds[]) {
    (void)streamRef;
    (void)eventIds;
    LiveFsState* st = (LiveFsState*)info;
    CFArrayRef paths = (CFArrayRef)eventPaths;
    for (size_t i = 0; i < numEvents; ++i) {
        CFStringRef s = (CFStringRef)CFArrayGetValueAtIndex(paths, (CFIndex)i);
        char buf[512];
        if (!s || !CFStringGetCString(s, buf, sizeof(buf), 0x08000100U)) continue;
        FSEventStreamEventFlags f = eventFlags[i];
        st->total_events++;
        if (strstr(buf, "/ignored/") != NULL) {
            st->saw_excluded++;
        }
        if (strstr(buf, "/hello.txt") != NULL &&
            (f & kFSEventStreamEventFlagItemCreated) && (f & kFSEventStreamEventFlagItemIsFile)) {
            st->saw_file_created++;
        }
        if (strstr(buf, "/hello.txt") != NULL &&
            (f & kFSEventStreamEventFlagItemModified) && (f & kFSEventStreamEventFlagItemIsFile)) {
            st->saw_file_modified++;
        }
        if (strstr(buf, "/hello.txt") != NULL && (f & kFSEventStreamEventFlagItemRenamed)) {
            st->saw_file_renamed_src++;
        }
        if (strstr(buf, "/renamed.txt") != NULL && (f & kFSEventStreamEventFlagItemRenamed)) {
            st->saw_file_renamed_dst++;
        }
        if (strstr(buf, "/sub") != NULL &&
            (f & kFSEventStreamEventFlagItemCreated) && (f & kFSEventStreamEventFlagItemIsDir)) {
            st->saw_dir_created++;
        }
        if (strstr(buf, "/renamed.txt") != NULL &&
            (f & kFSEventStreamEventFlagItemRemoved) && (f & kFSEventStreamEventFlagItemIsFile)) {
            st->saw_file_removed++;
        }
        if (strstr(buf, "/sub") != NULL &&
            (f & kFSEventStreamEventFlagItemRemoved) && (f & kFSEventStreamEventFlagItemIsDir)) {
            st->saw_dir_removed++;
        }
    }
}

typedef struct HistoryFsState {
    int saw_history_event;
    int saw_history_done;
} HistoryFsState;

static void history_fsevents_cb(
    ConstFSEventStreamRef streamRef,
    void* info,
    size_t numEvents,
    void* eventPaths,
    const FSEventStreamEventFlags eventFlags[],
    const FSEventStreamEventId eventIds[]) {
    (void)streamRef;
    (void)eventIds;
    HistoryFsState* st = (HistoryFsState*)info;
    CFArrayRef paths = (CFArrayRef)eventPaths;
    for (size_t i = 0; i < numEvents; ++i) {
        if (eventFlags[i] & kFSEventStreamEventFlagHistoryDone) {
            st->saw_history_done++;
            continue;
        }
        CFStringRef s = (CFStringRef)CFArrayGetValueAtIndex(paths, (CFIndex)i);
        char buf[512];
        if (s && CFStringGetCString(s, buf, sizeof(buf), 0x08000100U)) {
            if (strstr(buf, "/hello.txt") != NULL) {
                st->saw_history_event++;
            }
        }
    }
}

typedef struct DaAppearedState {
    dispatch_semaphore_t sem;
    int count;
    int saw_root_volume;
    int saw_whole_disk;
} DaAppearedState;

static void da_appeared_cb(DADiskRef disk, void* context) {
    DaAppearedState* st = (DaAppearedState*)context;
    CFDictionaryRef desc = DADiskCopyDescription(disk);
    if (desc) {
        CFStringRef bsd = (CFStringRef)CFDictionaryGetValue(desc, kDADiskDescriptionMediaBSDNameKey);
        CFStringRef vname = (CFStringRef)CFDictionaryGetValue(desc, kDADiskDescriptionVolumeNameKey);
        char bsd_buf[64] = {0};
        char vname_buf[128] = {0};
        if (bsd) CFStringGetCString(bsd, bsd_buf, sizeof(bsd_buf), 0x08000100U);
        if (vname) CFStringGetCString(vname, vname_buf, sizeof(vname_buf), 0x08000100U);
        if (strcmp(bsd_buf, "disk3s1s1") == 0 && strcmp(vname_buf, "Macintosh HD") == 0) {
            st->saw_root_volume++;
        }
        if (strcmp(bsd_buf, "disk3") == 0) {
            st->saw_whole_disk++;
        }
        CFRelease(desc);
    }
    st->count++;
    dispatch_semaphore_signal(st->sem);
}

int main(void) {
    // --- Part 1: FSEvents ---
    CFUUIDRef dev_uuid = FSEventsCopyUUIDForDevice(1);
    if (!dev_uuid) return fail("FSEventsCopyUUIDForDevice returned NULL");
    CFStringRef uuid_str = CFUUIDCreateString(NULL, dev_uuid);
    char uuid_buf[64] = {0};
    if (!uuid_str || !CFStringGetCString(uuid_str, uuid_buf, sizeof(uuid_buf), 0x08000100U) ||
        strcmp(uuid_buf, "5A1B2C3D-4E5F-46A7-8B9C-0D1E2F3A4B5C") != 0) {
        return fail("FSEventsCopyUUIDForDevice unexpected UUID");
    }
    CFRelease(uuid_str);
    CFRelease(dev_uuid);

    FSEventStreamEventId start_id = FSEventsGetCurrentEventId();
    if (start_id == 0) return fail("FSEventsGetCurrentEventId returned 0");

    const char* root_dir = "/tmp/fsevents_probe_dir";
    const char* ignored_dir = "/tmp/fsevents_probe_dir/ignored";
    mkdir("/tmp", 0755);
    mkdir(root_dir, 0755);
    mkdir(ignored_dir, 0755);

    FSEventStreamEventId before_mutations_id = FSEventsGetCurrentEventId();

    CFStringRef watch_str = CFStringCreateWithCString(NULL, root_dir, 0x08000100U);
    CFStringRef excl_str = CFStringCreateWithCString(NULL, ignored_dir, 0x08000100U);
    const void* watch_vals[1] = { watch_str };
    const void* excl_vals[1] = { excl_str };
    CFArrayRef watch_arr = CFArrayCreate(NULL, watch_vals, 1, &kCFTypeArrayCallBacks);
    CFArrayRef excl_arr = CFArrayCreate(NULL, excl_vals, 1, &kCFTypeArrayCallBacks);

    LiveFsState live_st;
    memset(&live_st, 0, sizeof(live_st));
    FSEventStreamContext ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.info = &live_st;

    FSEventStreamRef stream = FSEventStreamCreate(
        NULL,
        live_fsevents_cb,
        &ctx,
        watch_arr,
        kFSEventStreamEventIdSinceNow,
        0.01,
        kFSEventStreamCreateFlagUseCFTypes | kFSEventStreamCreateFlagNoDefer | kFSEventStreamCreateFlagFileEvents);
    if (!stream) return fail("FSEventStreamCreate failed");
    if (!FSEventStreamSetExclusionPaths(stream, excl_arr)) return fail("FSEventStreamSetExclusionPaths failed");

    dispatch_queue_t fs_queue = dispatch_queue_create("com.macosarm.fsevents.probe", NULL);
    FSEventStreamSetDispatchQueue(stream, fs_queue);
    if (!FSEventStreamStart(stream)) return fail("FSEventStreamStart failed");

    // Mutate real files under watched and excluded directories!
    int fd = open("/tmp/fsevents_probe_dir/hello.txt", O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (fd < 0) return fail("open hello.txt failed");
    if (write(fd, "fsevents-live", 13) != 13) return fail("write hello.txt failed");
    close(fd);

    int efd = open("/tmp/fsevents_probe_dir/ignored/skip.txt", O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (efd >= 0) {
        (void)write(efd, "skip", 4);
        close(efd);
        unlink("/tmp/fsevents_probe_dir/ignored/skip.txt");
    }

    if (rename("/tmp/fsevents_probe_dir/hello.txt", "/tmp/fsevents_probe_dir/renamed.txt") != 0) {
        return fail("rename hello.txt failed");
    }
    if (mkdir("/tmp/fsevents_probe_dir/sub", 0755) != 0) return fail("mkdir sub failed");
    if (unlink("/tmp/fsevents_probe_dir/renamed.txt") != 0) return fail("unlink renamed.txt failed");
    if (rmdir("/tmp/fsevents_probe_dir/sub") != 0) return fail("rmdir sub failed");

    FSEventStreamFlushSync(stream);
    FSEventStreamStop(stream);
    FSEventStreamInvalidate(stream);
    FSEventStreamRelease(stream);

    if (!live_st.saw_file_created) return fail("did not receive ItemCreated|ItemIsFile for hello.txt");
    if (!live_st.saw_file_modified) return fail("did not receive ItemModified|ItemIsFile for hello.txt");
    if (!live_st.saw_file_renamed_src || !live_st.saw_file_renamed_dst) return fail("did not receive ItemRenamed pair");
    if (!live_st.saw_dir_created) return fail("did not receive ItemCreated|ItemIsDir for sub");
    if (!live_st.saw_file_removed) return fail("did not receive ItemRemoved|ItemIsFile for renamed.txt");
    if (!live_st.saw_dir_removed) return fail("did not receive ItemRemoved|ItemIsDir for sub");
    if (live_st.saw_excluded != 0) return fail("received excluded path event");

    // History replay stream scheduled on CFRunLoop!
    HistoryFsState hist_st;
    memset(&hist_st, 0, sizeof(hist_st));
    FSEventStreamContext hctx;
    memset(&hctx, 0, sizeof(hctx));
    hctx.info = &hist_st;
    FSEventStreamRef hstream = FSEventStreamCreate(
        NULL,
        history_fsevents_cb,
        &hctx,
        watch_arr,
        before_mutations_id,
        0.01,
        kFSEventStreamCreateFlagUseCFTypes | kFSEventStreamCreateFlagNoDefer | kFSEventStreamCreateFlagFileEvents);
    if (!hstream) return fail("history FSEventStreamCreate failed");
    FSEventStreamScheduleWithRunLoop(hstream, CFRunLoopGetCurrent(), kCFRunLoopDefaultMode);
    if (!FSEventStreamStart(hstream)) return fail("history FSEventStreamStart failed");
    FSEventStreamFlushSync(hstream);
    FSEventStreamStop(hstream);
    FSEventStreamUnscheduleFromRunLoop(hstream, CFRunLoopGetCurrent(), kCFRunLoopDefaultMode);
    FSEventStreamInvalidate(hstream);
    FSEventStreamRelease(hstream);
    if (!hist_st.saw_history_event && !hist_st.saw_history_done) return fail("history: saw NEITHER event NOR HistoryDone");
    if (!hist_st.saw_history_event) return fail("history: saw HistoryDone ONLY, no hello.txt");
    if (!hist_st.saw_history_done) return fail("history: saw hello.txt ONLY, no HistoryDone");

    CFRelease(watch_arr);
    CFRelease(excl_arr);
    CFRelease(watch_str);
    CFRelease(excl_str);
    rmdir(ignored_dir);
    rmdir(root_dir);

    // --- Part 2: DiskArbitration ---
    DASessionRef session = DASessionCreate(NULL);
    if (!session) return fail("DASessionCreate failed");

    CFStringRef slash_str = CFStringCreateWithCString(NULL, "/", 0x08000100U);
    CFURLRef root_url = CFURLCreateWithFileSystemPath(NULL, slash_str, 0, 1);
    DADiskRef root_disk = DADiskCreateFromVolumePath(NULL, session, root_url);
    CFRelease(root_url);
    CFRelease(slash_str);
    if (!root_disk) return fail("DADiskCreateFromVolumePath(/) failed");

    CFDictionaryRef desc = DADiskCopyDescription(root_disk);
    if (!desc) return fail("DADiskCopyDescription(/) returned NULL");

    CFStringRef vname = (CFStringRef)CFDictionaryGetValue(desc, kDADiskDescriptionVolumeNameKey);
    CFStringRef vkind = (CFStringRef)CFDictionaryGetValue(desc, kDADiskDescriptionVolumeKindKey);
    CFStringRef bsd = (CFStringRef)CFDictionaryGetValue(desc, kDADiskDescriptionMediaBSDNameKey);
    CFURLRef vpath = (CFURLRef)CFDictionaryGetValue(desc, kDADiskDescriptionVolumePathKey);
    CFUUIDRef vuuid = (CFUUIDRef)CFDictionaryGetValue(desc, kDADiskDescriptionVolumeUUIDKey);
    CFUUIDRef muuid = (CFUUIDRef)CFDictionaryGetValue(desc, kDADiskDescriptionMediaUUIDKey);
    CFNumberRef msize = (CFNumberRef)CFDictionaryGetValue(desc, kDADiskDescriptionMediaSizeKey);
    CFNumberRef bsize = (CFNumberRef)CFDictionaryGetValue(desc, kDADiskDescriptionMediaBlockSizeKey);
    char sbuf[128] = {0};
    if (!vname || !CFStringGetCString(vname, sbuf, sizeof(sbuf), 0x08000100U) || strcmp(sbuf, "Macintosh HD") != 0) {
        return fail("DAVolumeName mismatch");
    }
    if (!vkind || !CFStringGetCString(vkind, sbuf, sizeof(sbuf), 0x08000100U) || strcmp(sbuf, "apfs") != 0) {
        return fail("DAVolumeKind mismatch");
    }
    if (!bsd || !CFStringGetCString(bsd, sbuf, sizeof(sbuf), 0x08000100U) || strcmp(sbuf, "disk3s1s1") != 0) {
        return fail("DAMediaBSDName mismatch");
    }
    uint8_t pbuf[128] = {0};
    if (!vpath || !CFURLGetFileSystemRepresentation(vpath, 0, pbuf, sizeof(pbuf)) || strcmp((const char*)pbuf, "/") != 0) {
        return fail("DAVolumePath CFURL mismatch");
    }
    if (!vuuid || !muuid) return fail("DAVolumeUUID or DAMediaUUID missing");
    int64_t sz_val = 0, bsz_val = 0;
    if (!msize || !CFNumberGetValue(msize, 4 /* kCFNumberSInt64Type */, &sz_val) || sz_val <= 0) {
        return fail("DAMediaSize invalid");
    }
    if (!bsize || !CFNumberGetValue(bsize, 4, &bsz_val) || bsz_val <= 0) {
        return fail("DAMediaBlockSize invalid");
    }
    CFRelease(desc);
    CFRelease(root_disk);

    // Whole disk lookup via BSD name
    DADiskRef whole_disk = DADiskCreateFromBSDName(NULL, session, "disk3");
    if (!whole_disk) return fail("DADiskCreateFromBSDName(disk3) failed");
    CFDictionaryRef wdesc = DADiskCopyDescription(whole_disk);
    if (!wdesc) return fail("DADiskCopyDescription(disk3) returned NULL");
    CFBooleanRef is_whole = (CFBooleanRef)CFDictionaryGetValue(wdesc, kDADiskDescriptionMediaWholeKey);
    if (!is_whole || !CFBooleanGetValue(is_whole)) return fail("disk3 DAMediaWhole not true");
    CFRelease(wdesc);
    CFRelease(whole_disk);

    // Unknown BSD name returns NULL description
    DADiskRef missing_disk = DADiskCreateFromBSDName(NULL, session, "disk99s99");
    if (missing_disk) {
        CFDictionaryRef mdesc = DADiskCopyDescription(missing_disk);
        if (mdesc != NULL) {
            CFRelease(mdesc);
            return fail("expected NULL description for unknown disk99s99");
        }
        CFRelease(missing_disk);
    }

    // DACopyAllDiskDescriptions returns both whole disk and root APFS volume
    CFArrayRef all_disks = DACopyAllDiskDescriptions();
    if (!all_disks || CFArrayGetCount(all_disks) < 2) {
        return fail("DACopyAllDiskDescriptions returned fewer than 2 disks");
    }
    CFRelease(all_disks);

    // Live async DARegisterDiskAppearedCallback filtered to mountable volumes!
    DaAppearedState da_st;
    memset(&da_st, 0, sizeof(da_st));
    da_st.sem = dispatch_semaphore_create(0);
    dispatch_queue_t da_queue = dispatch_queue_create("com.macosarm.da.probe", NULL);
    DARegisterDiskAppearedCallback(session, kDADiskDescriptionMatchVolumeMountable, da_appeared_cb, &da_st);
    DASessionSetDispatchQueue(session, da_queue);
    long wait_rc = dispatch_semaphore_wait(da_st.sem, dispatch_time(0, 3000000000LL));
    DAUnregisterCallback(session, (void*)da_appeared_cb, &da_st);
    DASessionSetDispatchQueue(session, NULL);
    CFRelease(session);

    if (wait_rc != 0 || da_st.saw_root_volume != 1 || da_st.saw_whole_disk != 0) {
        return fail("DARegisterDiskAppearedCallback did not deliver mountable root volume exclusively");
    }

    puts("stock fsevents diskarb ok");
    return 43;
}
