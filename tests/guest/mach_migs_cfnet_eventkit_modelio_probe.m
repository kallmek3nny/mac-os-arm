#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

extern int puts(const char* s);
extern void* memset(void* dst, int c, size_t n);
extern int strcmp(const char* a, const char* b);

// Mach kernel stubs
extern uint32_t mach_host_self(void);
extern uint32_t mach_task_self_;
extern uint32_t mach_thread_self(void);
extern int host_get_clock_service(uint32_t host, int clock_id, uint32_t* clock_serv);
extern int clock_get_attributes(uint32_t clock_serv, int flavor, int* attr, uint32_t* count);
extern int task_info(uint32_t task, uint32_t flavor, void* info, uint32_t* count);
extern int task_policy_set(uint32_t task, uint32_t flavor, const void* info, uint32_t count);
extern int task_policy_get(uint32_t task, uint32_t flavor, void* info, uint32_t* count, int* get_default);
extern int task_resume(uint32_t task);
extern int thread_abort(uint32_t thread);
extern int thread_abort_safely(uint32_t thread);
extern int thread_depress_abort(uint32_t thread);
extern int thread_get_special_port(uint32_t thread, int which, uint32_t* port);

// CoreFoundation + CFNetwork
typedef const void* CFTypeRef;
typedef const void* CFStringRef;
typedef const void* CFURLRef;
typedef const void* CFDataRef;
typedef void* CFHTTPMessageRef;
extern CFStringRef CFStringCreateWithCString(void* alloc, const char* cStr, uint32_t encoding);
extern bool CFStringGetCString(CFStringRef str, char* buf, long bufSize, uint32_t encoding);
extern CFURLRef CFURLCreateWithString(void* alloc, CFStringRef urlStr, CFURLRef base);
extern CFDataRef CFDataCreate(void* alloc, const uint8_t* bytes, long length);
extern long CFDataGetLength(CFDataRef data);
extern const uint8_t* CFDataGetBytePtr(CFDataRef data);
extern void CFRelease(CFTypeRef cf);

extern const CFStringRef kCFHTTPVersion1_1;
extern CFHTTPMessageRef CFHTTPMessageCreateRequest(void* alloc, CFStringRef method, CFURLRef url, CFStringRef version);
extern void CFHTTPMessageSetHeaderFieldValue(CFHTTPMessageRef msg, CFStringRef field, CFStringRef val);
extern void CFHTTPMessageSetBody(CFHTTPMessageRef msg, CFDataRef body);
extern CFDataRef CFHTTPMessageCopySerializedMessage(CFHTTPMessageRef msg);
extern CFHTTPMessageRef CFHTTPMessageCreateEmpty(void* alloc, bool isRequest);
extern bool CFHTTPMessageAppendBytes(CFHTTPMessageRef msg, const uint8_t* bytes, long length);
extern bool CFHTTPMessageIsHeaderComplete(CFHTTPMessageRef msg);
extern CFStringRef CFHTTPMessageCopyHeaderFieldValue(CFHTTPMessageRef msg, CFStringRef field);

// Headerless ObjC declarations for Foundation, EventKit, ModelIO
__attribute__((objc_root_class))
@interface NSObject
+ (instancetype)alloc;
- (instancetype)init;
@end

@interface NSArray : NSObject
+ (instancetype)arrayWithObject:(id)obj;
- (unsigned long)count;
@end

@interface EKRecurrenceEnd : NSObject
+ (instancetype)recurrenceEndWithOccurrenceCount:(unsigned long)count;
@property (nonatomic, readonly) unsigned long occurrenceCount;
@end

@interface EKRecurrenceDayOfWeek : NSObject
+ (instancetype)dayOfWeek:(long)dayOfTheWeek;
@end

@interface EKRecurrenceRule : NSObject
- (instancetype)initRecurrenceWithFrequency:(long)type
                                   interval:(long)interval
                              daysOfTheWeek:(NSArray*)days
                             daysOfTheMonth:(NSArray*)monthDays
                            monthsOfTheYear:(NSArray*)months
                             weeksOfTheYear:(NSArray*)weeks
                              daysOfTheYear:(NSArray*)daysOfYear
                               setPositions:(NSArray*)positions
                                        end:(EKRecurrenceEnd*)end;
@property (nonatomic, readonly) long frequency;
@property (nonatomic, readonly) long interval;
@property (nonatomic, readonly) EKRecurrenceEnd* recurrenceEnd;
@property (nonatomic, readonly) NSArray* daysOfTheWeek;
@end

@interface MDLMeshBufferDataAllocator : NSObject
@end

typedef float float3 __attribute__((ext_vector_type(3)));
typedef uint32_t uint2 __attribute__((ext_vector_type(2)));
typedef uint32_t uint3 __attribute__((ext_vector_type(3)));

@interface MDLMesh : NSObject
+ (instancetype)newBoxWithDimensions:(float3)dimensions
                            segments:(uint3)segments
                        geometryType:(long)geometryType
                       inwardNormals:(bool)inwardNormals
                           allocator:(id)allocator;
@property (nonatomic, readonly) unsigned long vertexCount;
@property (nonatomic, readonly) NSArray* submeshes;
@end

int main(void) {
    @autoreleasepool {
        uint32_t task = mach_task_self_;
        uint32_t thread = mach_thread_self();

        // 1. clock_get_attributes (1001)
        {
            uint32_t clk = 0;
            if (host_get_clock_service(mach_host_self(), 0 /* SYSTEM_CLOCK */, &clk) != 0 || clk == 0) return 10;
            int attr = 0;
            uint32_t cnt = 1;
            if (clock_get_attributes(clk, 1 /* CLOCK_GET_TIME_RES */, &attr, &cnt) != 0 || cnt != 1 || attr <= 0) {
                return 11;
            }
        }

        // 2. task_info flavors 1, 16, 21, 28 + task_policy_set/get + task_resume
        {
            uint64_t abs_info[4];
            uint32_t cnt = 8;
            if (task_info(task, 1 /* TASK_ABSOLUTETIME_INFO */, abs_info, &cnt) != 0 || cnt != 8 || abs_info[0] == 0) return 20;
            uint32_t aff[4];
            cnt = 4;
            if (task_info(task, 16 /* TASK_AFFINITY_TAG_INFO */, aff, &cnt) != 0 || cnt != 4) return 21;
            uint64_t pwr[6];
            cnt = 12;
            if (task_info(task, 21 /* TASK_POWER_INFO */, pwr, &cnt) != 0 || cnt != 12 || pwr[0] == 0) return 22;
            uint32_t flags = 0;
            cnt = 1;
            if (task_info(task, 28 /* TASK_FLAGS_INFO */, &flags, &cnt) != 0 || flags != 3) return 23;

            uint32_t role = 2;
            if (task_policy_set(task, 1 /* TASK_CATEGORY_POLICY */, &role, 1) != 0) return 24;
            uint32_t out_role = 0;
            cnt = 1;
            int get_def = 0;
            if (task_policy_get(task, 1, &out_role, &cnt, &get_def) != 0 || out_role != 2) return 25;
            uint32_t qos_in[2] = {0x00ff0001U, 0x00fe0002U};
            if (task_policy_set(task, 8 /* TASK_BASE_QOS_POLICY */, qos_in, 2) != 0) return 26;
            uint32_t qos_out[2] = {0, 0};
            cnt = 2;
            get_def = 0;
            if (task_policy_get(task, 8, qos_out, &cnt, &get_def) != 0 ||
                qos_out[0] != 0x00ff0001U || qos_out[1] != 0x00fe0002U) return 27;
            uint32_t state_buf[16];
            cnt = 16;
            get_def = 0;
            if (task_policy_get(task, 4 /* TASK_POLICY_STATE */, state_buf, &cnt, &get_def) != 2 /* KERN_PROTECTION_FAILURE */) {
                return 28;
            }
            if (task_resume(task) != 5 /* KERN_FAILURE */) return 29;
        }

        // 3. thread_abort, thread_abort_safely, thread_depress_abort, thread_get_special_port
        {
            if (thread_abort(thread) != 0) return 30;
            if (thread_abort_safely(thread) != 0) return 31;
            if (thread_depress_abort(thread) != 0) return 32;
            uint32_t kport = 0;
            if (thread_get_special_port(thread, 1 /* THREAD_KERNEL_PORT */, &kport) != 0 || kport != thread) return 33;
        }

        // 4. Unmodified stock CFNetwork.framework: HTTP/1.1 serialize + parse round-trip
        {
            const uint32_t kUTF8 = 0x08000100U;
            CFStringRef method = CFStringCreateWithCString(NULL, "POST", kUTF8);
            CFStringRef urlStr = CFStringCreateWithCString(NULL, "https://example.test/api/v1", kUTF8);
            CFURLRef url = CFURLCreateWithString(NULL, urlStr, NULL);
            CFHTTPMessageRef req = CFHTTPMessageCreateRequest(NULL, method, url, kCFHTTPVersion1_1);
            if (!req) return 40;
            CFStringRef hdrName = CFStringCreateWithCString(NULL, "X-MacOS-Arm", kUTF8);
            CFStringRef hdrVal = CFStringCreateWithCString(NULL, "m62-ok", kUTF8);
            CFHTTPMessageSetHeaderFieldValue(req, hdrName, hdrVal);
            const uint8_t payload[] = "hello-cfnetwork";
            CFDataRef body = CFDataCreate(NULL, payload, 15);
            CFHTTPMessageSetBody(req, body);
            CFDataRef wire = CFHTTPMessageCopySerializedMessage(req);
            if (!wire || CFDataGetLength(wire) < 40) return 41;

            CFHTTPMessageRef parsed = CFHTTPMessageCreateEmpty(NULL, true);
            if (!parsed || !CFHTTPMessageAppendBytes(parsed, CFDataGetBytePtr(wire), CFDataGetLength(wire))) return 42;
            if (!CFHTTPMessageIsHeaderComplete(parsed)) return 43;
            CFStringRef got = CFHTTPMessageCopyHeaderFieldValue(parsed, hdrName);
            char buf[32];
            memset(buf, 0, sizeof(buf));
            if (!got || !CFStringGetCString(got, buf, sizeof(buf), kUTF8) || strcmp(buf, "m62-ok") != 0) return 44;

            CFRelease(got);
            CFRelease(parsed);
            CFRelease(wire);
            CFRelease(body);
            CFRelease(hdrVal);
            CFRelease(hdrName);
            CFRelease(req);
            CFRelease(url);
            CFRelease(urlStr);
            CFRelease(method);
        }

        // 5. Unmodified stock EventKit.framework: EKRecurrenceRule weekly schedule
        {
            EKRecurrenceEnd* end = [EKRecurrenceEnd recurrenceEndWithOccurrenceCount:12];
            EKRecurrenceDayOfWeek* mon = [EKRecurrenceDayOfWeek dayOfWeek:2 /* Monday */];
            NSArray* days = [NSArray arrayWithObject:mon];
            EKRecurrenceRule* rule = [[EKRecurrenceRule alloc] initRecurrenceWithFrequency:1 /* Weekly */
                                                                                  interval:2
                                                                             daysOfTheWeek:days
                                                                            daysOfTheMonth:NULL
                                                                           monthsOfTheYear:NULL
                                                                            weeksOfTheYear:NULL
                                                                             daysOfTheYear:NULL
                                                                              setPositions:NULL
                                                                                       end:end];
            if (!rule || rule.frequency != 1 || rule.interval != 2 ||
                rule.recurrenceEnd.occurrenceCount != 12 || [rule.daysOfTheWeek count] != 1) {
                return 50;
            }
        }

        // 6. Unmodified stock ModelIO.framework: procedural 3D MDLMesh box
        {
            MDLMeshBufferDataAllocator* alloc = [[MDLMeshBufferDataAllocator alloc] init];
            float3 dims = {2.0f, 3.0f, 4.0f};
            uint3 segs = {2U, 2U, 2U};
            MDLMesh* box = [MDLMesh newBoxWithDimensions:dims
                                                segments:segs
                                            geometryType:2 /* MDLGeometryTypeTriangles */
                                           inwardNormals:false
                                               allocator:alloc];
            if (!box || box.vertexCount < 24 || [box.submeshes count] < 1) return 60;
        }

        puts("stock mach migs cfnet eventkit modelio ok");
    }
    return 43;
}
