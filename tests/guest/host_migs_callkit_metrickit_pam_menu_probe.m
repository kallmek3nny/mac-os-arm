#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

extern int puts(const char* s);
extern void* memset(void* dst, int c, size_t n);
extern int strcmp(const char* a, const char* b);
extern const char* strstr(const char* hay, const char* needle);
extern int ioctl(int fd, unsigned long req, ...);
extern int socket(int domain, int type, int proto);
extern int close(int fd);

// Mach host & port stubs
extern uint32_t mach_host_self(void);
extern uint32_t mach_task_self_;
extern int host_kernel_version(uint32_t host, char out_ver[512]);
extern int host_info(uint32_t host, int flavor, int* info, uint32_t* count);
extern int host_get_atm_diagnostic_flag(uint32_t host, uint32_t* flag);
extern int host_get_multiuser_config_flags(uint32_t host, uint32_t* flags);
extern int host_check_multiuser_mode(uint32_t host, uint32_t* mode);
extern int mach_port_allocate(uint32_t task, int right, uint32_t* name);
extern int mach_port_guard(uint32_t task, uint32_t name, uint64_t guard, int strict);
extern int mach_port_unguard(uint32_t task, uint32_t name, uint64_t guard);
extern int mach_port_assert_attributes(uint32_t task, uint32_t name, int flavor, const int* info, uint32_t count);
extern int mach_port_destroy(uint32_t task, uint32_t name);

// libpam.2.dylib & libmenu.5.4.dylib
extern const char* pam_strerror(void* pamh, int errnum);
extern void* new_item(const char* name, const char* desc);
extern const char* item_name(const void* item);
extern int free_item(void* item);

// Headerless ObjC declarations for Foundation, CallKit, MediaPlayer, MetricKit, OSLog, Automator
__attribute__((objc_root_class))
@interface NSObject
+ (instancetype)alloc;
- (instancetype)init;
@end

@interface NSString : NSObject
+ (instancetype)stringWithUTF8String:(const char*)s;
- (const char*)UTF8String;
@end

@interface CXHandle : NSObject
- (instancetype)initWithType:(long)type value:(NSString*)value;
@property (nonatomic, readonly) long type;
@property (nonatomic, readonly, copy) NSString* value;
@end

@interface CXCallUpdate : NSObject
@property (nonatomic, copy) CXHandle* remoteHandle;
@property (nonatomic) bool hasVideo;
@end

@interface MPMediaPropertyPredicate : NSObject
+ (instancetype)predicateWithValue:(id)value forProperty:(NSString*)property;
@property (nonatomic, readonly, copy) NSString* property;
@end

@interface MXMetricManager : NSObject
+ (instancetype)sharedManager;
@end

@interface AMWorkflow : NSObject
@end

int main(void) {
    @autoreleasepool {
        // 1. Host MIGs: host_kernel_version (201), host_info (3/7/8/11), atm/multiuser (226/229/230), mach_port_assert_attributes (3242)
        {
            uint32_t host = mach_host_self();
            char kver[512];
            memset(kver, 0, sizeof(kver));
            if (host_kernel_version(host, kver) != 0 || strstr(kver, "Darwin Kernel Version 27") == NULL) return 10;

            int sched[2] = {0, 0};
            uint32_t cnt = 2;
            if (host_info(host, 3 /* HOST_SCHED_INFO */, sched, &cnt) != 0 || cnt != 2 || sched[0] != 10) return 11;
            int dbg = 99;
            cnt = 1;
            if (host_info(host, 11 /* HOST_CAN_HAS_DEBUGGER */, &dbg, &cnt) != 0 || dbg != 0) return 12;

            uint32_t flag = 99;
            int kr_atm = host_get_atm_diagnostic_flag(host, &flag);
            if (kr_atm != 0 && kr_atm != 46 /* KERN_NOT_SUPPORTED */) return 13;
            int kr_mu = host_get_multiuser_config_flags(host, &flag);
            if (kr_mu != 0 && kr_mu != 46 /* KERN_NOT_SUPPORTED */) return 14;
            int kr_chk = host_check_multiuser_mode(host, &flag);
            if (kr_chk != 0 && kr_chk != 46 /* KERN_NOT_SUPPORTED */) return 15;

            uint32_t p = 0;
            if (mach_port_allocate(mach_task_self_, 1 /* RECEIVE */, &p) != 0 || p == 0) return 16;
            int lim = 5;
            if (mach_port_assert_attributes(mach_task_self_, p, 1, &lim, 1) != 4) return 17;
            const int guard[2] = {5, 1};
            if (mach_port_guard(mach_task_self_, p, 0x100000005ULL, 1) ||
                mach_port_assert_attributes(mach_task_self_, p, 8, guard, 2)) return 18;
            if (mach_port_unguard(mach_task_self_, p, 0x100000005ULL) || mach_port_destroy(mach_task_self_, p)) return 19;
        }

        // 2. ioctl FIONWRITE, FIONSPACE, SIOCGIFINDEX
        {
            int wq = 99, sp = 0;
            if (ioctl(1, 0x40046677UL /* FIONWRITE */, &wq) != 0 || wq != 0) return 20;
            if (ioctl(1, 0x40046676UL /* FIONSPACE */, &sp) != 0 || sp != 65536) return 21;

            int s = socket(2 /* AF_INET */, 2 /* SOCK_DGRAM */, 0);
            if (s < 0) return 22;
            uint8_t ifr[32];
            memset(ifr, 0, sizeof(ifr));
            ifr[0] = 'e'; ifr[1] = 'n'; ifr[2] = '0';
            if (ioctl(s, 0xc0206920UL /* SIOCGIFINDEX */, ifr) != 0 || ifr[16] != 2) return 23;
            close(s);
        }

        // 3. Unmodified stock libpam.2.dylib & libmenu.5.4.dylib
        {
            const char* ok_str = pam_strerror(NULL, 0 /* PAM_SUCCESS */);
            if (!ok_str || strstr(ok_str, "uccess") == NULL) return 30;
            void* item = new_item("launch", "Run ARM64");
            if (!item || strcmp(item_name(item), "launch") != 0) return 31;
            if (free_item(item) != 0) return 32;
        }

        // 4. Unmodified stock CallKit + MediaPlayer + MetricKit + Automator
        {
            CXHandle* h = [[CXHandle alloc] initWithType:3 /* EmailAddress */
                                                   value:[NSString stringWithUTF8String:"dev@macosarm.test"]];
            CXCallUpdate* upd = [[CXCallUpdate alloc] init];
            if (!h || !upd || h.type != 3 || strcmp([h.value UTF8String], "dev@macosarm.test") != 0) return 40;
            upd.remoteHandle = h;
            upd.hasVideo = true;
            if (!upd.hasVideo) return 41;

            MPMediaPropertyPredicate* pred =
                [MPMediaPropertyPredicate predicateWithValue:[NSString stringWithUTF8String:"Synth"]
                                                 forProperty:[NSString stringWithUTF8String:"title"]];
            if (!pred || strcmp([pred.property UTF8String], "title") != 0) return 50;

            MXMetricManager* mgr = [MXMetricManager sharedManager];
            if (!mgr) return 60;

            AMWorkflow* wf = [[AMWorkflow alloc] init];
            if (!wf) return 70;
        }

        puts("stock host migs callkit metrickit pam menu ok");
    }
    return 43;
}
