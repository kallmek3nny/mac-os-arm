#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

extern int puts(const char* s);
extern void* memset(void* dst, int c, size_t n);
extern int memcmp(const void* a, const void* b, size_t n);
extern int strcmp(const char* a, const char* b);
extern int fcntl(int fd, int cmd, ...);
extern int getpid(void);
extern int* __error(void);

// Mach VM
extern uint32_t mach_task_self_;
struct mach_vm_read_entry { uint64_t address; uint64_t size; };
extern int mach_vm_read_list(uint32_t task, struct mach_vm_read_entry list[256], uint32_t count);
extern int mach_vm_deallocate(uint32_t task, uint64_t addr, uint64_t size);

// libapple_nghttp2.dylib
struct nghttp2_info { int age; int version_num; const char* version_str; const char* proto_str; };
typedef void nghttp2_session_callbacks;
typedef void nghttp2_session;
extern struct nghttp2_info* nghttp2_version(int least_version);
extern int nghttp2_session_callbacks_new(nghttp2_session_callbacks** callbacks_ptr);
extern void nghttp2_session_callbacks_del(nghttp2_session_callbacks* callbacks);
extern int nghttp2_session_client_new(nghttp2_session** session_ptr, const nghttp2_session_callbacks* callbacks, void* user_data);
extern void nghttp2_session_del(nghttp2_session* session);
extern int nghttp2_submit_settings(nghttp2_session* session, uint8_t flags, const void* iv, size_t niv);
extern long nghttp2_session_mem_send(nghttp2_session* session, const uint8_t** data_ptr);

// Headerless ObjC declarations for Foundation, FileProvider, CoreHaptics, QuickLookThumbnailing, SoundAnalysis, Speech
__attribute__((objc_root_class))
@interface NSObject
+ (instancetype)alloc;
- (instancetype)init;
@end

@interface NSString : NSObject
+ (instancetype)stringWithUTF8String:(const char*)s;
- (const char*)UTF8String;
@end

@interface NSURL : NSObject
+ (instancetype)fileURLWithPath:(NSString*)path;
@end

@interface NSArray : NSObject
+ (instancetype)arrayWithObject:(id)obj;
- (unsigned long)count;
@end

@interface NSFileProviderDomain : NSObject
- (instancetype)initWithIdentifier:(NSString*)identifier displayName:(NSString*)displayName;
@property (nonatomic, readonly, copy) NSString* identifier;
@property (nonatomic, readonly, copy) NSString* displayName;
@end

@interface CHHapticEventParameter : NSObject
- (instancetype)initWithParameterID:(NSString*)parameterID value:(float)value;
@property (nonatomic) float value;
@end

@interface CHHapticEvent : NSObject
- (instancetype)initWithEventType:(NSString*)type parameters:(NSArray*)params relativeTime:(double)time;
@property (nonatomic) double relativeTime;
@end

struct CGSize { double width; double height; };

@interface QLThumbnailGenerationRequest : NSObject
- (instancetype)initWithFileAtURL:(NSURL*)url size:(struct CGSize)size scale:(double)scale representationTypes:(unsigned long)types;
@property (nonatomic, readonly) double scale;
@end

struct CMTime { int64_t value; int32_t timescale; uint32_t flags; int64_t epoch; };
struct CMTimeRange { struct CMTime start; struct CMTime duration; };

@interface SNTimeDurationConstraint : NSObject
- (instancetype)initWithDurationRange:(struct CMTimeRange)range;
@property (nonatomic, readonly) long type;
@end

@interface SFSpeechURLRecognitionRequest : NSObject
- (instancetype)initWithURL:(NSURL*)url;
@property (nonatomic) bool shouldReportPartialResults;
@end

int main(void) {
    @autoreleasepool {
        int pid = getpid();

        // 1. Extended fcntl (F_SETOWN, F_GETOWN, F_CHKCLEAN, F_GLOBAL_NOCACHE, F_GETPROTECTIONLEVEL, F_GETSIGSINFO)
        {
            if (fcntl(1, 6 /* F_SETOWN */, pid) != 0) return 10;
            if (fcntl(1, 5 /* F_GETOWN */) != pid) return 11;
            if (fcntl(1, 41 /* F_CHKCLEAN */) != 1) return 12;
            if (fcntl(1, 55 /* F_GLOBAL_NOCACHE */, 0) != 0) return 13;
            if (fcntl(1, 77 /* F_GETPROTECTIONLEVEL */) != 0) return 14;
            if (fcntl(1, 105 /* F_GETSIGSINFO */, 0) != -1 || *__error() != 45 /* ENOTSUP */) return 15;
        }

        // 2. mach_vm_read_list (MIG 4805) round-trip
        {
            static const char kMagic[] = "mach-vm-read-list-m67";
            struct mach_vm_read_entry list[256];
            memset(list, 0, sizeof(list));
            list[0].address = (uint64_t)(uintptr_t)kMagic;
            list[0].size = sizeof(kMagic);
            if (mach_vm_read_list(mach_task_self_, list, 1) != 0 || list[0].address == 0) return 20;
            if (memcmp((const void*)(uintptr_t)list[0].address, kMagic, sizeof(kMagic)) != 0) return 21;
            if (mach_vm_deallocate(mach_task_self_, list[0].address, 16384) != 0) return 22;
        }

        // 3. Unmodified stock libapple_nghttp2.dylib: HTTP/2 client preface + SETTINGS frame
        {
            struct nghttp2_info* info = nghttp2_version(0);
            if (!info || !info->proto_str || strcmp(info->proto_str, "h2") != 0) return 30;
            nghttp2_session_callbacks* cbs = NULL;
            nghttp2_session* sess = NULL;
            if (nghttp2_session_callbacks_new(&cbs) != 0 || !cbs) return 31;
            if (nghttp2_session_client_new(&sess, cbs, NULL) != 0 || !sess) return 32;
            if (nghttp2_submit_settings(sess, 0, NULL, 0) != 0) return 33;
            const uint8_t* wire = NULL;
            long n1 = nghttp2_session_mem_send(sess, &wire);
            // Expect HTTP/2 client connection preface "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" (24 bytes), then SETTINGS frame (9+ bytes)
            if (n1 < 24 || !wire || memcmp(wire, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24) != 0) return 34;
            if (n1 == 24) {
                long n2 = nghttp2_session_mem_send(sess, &wire);
                if (n2 < 9 || !wire || wire[3] != 4 /* SETTINGS frame type */) return 35;
            }
            nghttp2_session_del(sess);
            nghttp2_session_callbacks_del(cbs);
        }

        // 4. Unmodified stock FileProvider + CoreHaptics + QuickLookThumbnailing + SoundAnalysis + Speech
        {
            NSFileProviderDomain* dom =
                [[NSFileProviderDomain alloc] initWithIdentifier:[NSString stringWithUTF8String:"dom-67"]
                                                     displayName:[NSString stringWithUTF8String:"MacOSArm Drive"]];
            if (!dom || strcmp([dom.identifier UTF8String], "dom-67") != 0 ||
                strcmp([dom.displayName UTF8String], "MacOSArm Drive") != 0) return 40;

            CHHapticEventParameter* param =
                [[CHHapticEventParameter alloc] initWithParameterID:[NSString stringWithUTF8String:"HapticIntensity"] value:0.8f];
            CHHapticEvent* ev =
                [[CHHapticEvent alloc] initWithEventType:[NSString stringWithUTF8String:"HapticTransient"]
                                              parameters:[NSArray arrayWithObject:param]
                                            relativeTime:0.25];
            if (!param || !ev || param.value < 0.79f || ev.relativeTime < 0.24) return 50;

            NSURL* url = [NSURL fileURLWithPath:[NSString stringWithUTF8String:"/tmp/demo.png"]];
            struct CGSize tsz = {128.0, 128.0};
            QLThumbnailGenerationRequest* qreq =
                [[QLThumbnailGenerationRequest alloc] initWithFileAtURL:url size:tsz scale:2.0 representationTypes:4];
            if (!qreq || qreq.scale < 1.99) return 60;

            struct CMTime start = {1, 1, 1, 0};
            struct CMTime dur = {5, 1, 1, 0};
            struct CMTimeRange range = {start, dur};
            SNTimeDurationConstraint* scon = [[SNTimeDurationConstraint alloc] initWithDurationRange:range];
            if (!scon || scon.type != 2 /* SNTimeDurationConstraintTypeRange */) return 70;

            SFSpeechURLRecognitionRequest* sreq = [[SFSpeechURLRecognitionRequest alloc] initWithURL:url];
            if (!sreq) return 80;
            sreq.shouldReportPartialResults = false;
            if (sreq.shouldReportPartialResults) return 81;
        }

        puts("stock vm migs fcntl nghttp2 haptics speech ok");
    }
    return 43;
}
