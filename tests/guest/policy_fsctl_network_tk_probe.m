#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

extern int puts(const char* s);
extern int strcmp(const char* a, const char* b);
extern void* memset(void* dst, int c, size_t n);
extern int getpid(void);
extern int* __error(void);
extern int mkdir(const char* path, uint16_t mode);
extern int open(const char* path, int flags, ...);
extern int close(int fd);

extern int memorystatus_control(uint32_t command, int32_t pid, uint32_t flags, void* buffer, size_t buffersize);
extern int __process_policy(int scope, int action, int policy, int subtype, void* attrp, int target_pid, uint64_t target_tid);
extern int fsctl(const char* path, unsigned long cmd, void* data, unsigned int options);
extern int ffsctl(int fd, unsigned long cmd, void* data, unsigned int options);
extern int vm_pressure_monitor(int wait_for_pressure, int nsecs_monitored, uint32_t* pages_reclaimed);
extern int proc_uuid_policy(uint32_t op, uint8_t* uuid, size_t uuidlen, uint32_t flags);
extern int vfs_purge(void);

// Network.framework
extern void* nw_endpoint_create_host(const char* hostname, const char* port);
extern const char* nw_endpoint_get_hostname(void* endpoint);
extern uint16_t nw_endpoint_get_port(void* endpoint);
extern uint32_t nw_endpoint_get_type(void* endpoint);
extern void* nw_parameters_create(void);
extern void nw_parameters_set_include_peer_to_peer(void* params, bool include);
extern bool nw_parameters_get_include_peer_to_peer(void* params);
extern void nw_release(void* obj);

// Accelerate/vecLib libvMisc.dylib
extern void vvsinf(float* out, const float* in, const int* n);
extern void vvexpf(float* out, const float* in, const int* n);

// Headerless Objective-C declarations for Foundation + CryptoTokenKit
__attribute__((objc_root_class))
@interface NSObject
+ (instancetype)alloc;
@end

@interface NSData : NSObject
+ (instancetype)dataWithBytes:(const void*)bytes length:(size_t)length;
- (size_t)length;
- (bool)isEqualToData:(NSData*)other;
@end

@interface TKTLVRecord : NSObject
- (uint64_t)tag;
- (NSData*)value;
- (NSData*)data;
+ (instancetype)recordFromData:(NSData*)data;
@end

@interface TKBERTLVRecord : TKTLVRecord
- (instancetype)initWithTag:(uint64_t)tag value:(NSData*)value;
@end

int main(void) {
    @autoreleasepool {
        (void)mkdir("/tmp", 0755);
        (void)mkdir("/tmp/m59dir", 0755);
        int pid = getpid();

        // 1. memorystatus_control (#440)
        if (memorystatus_control(19 /* GET_PROCESS_IS_FREEZABLE */, pid, 0, 0, 0) != 1) return 10;
        if (memorystatus_control(24 /* GET_PROCESS_IS_FROZEN */, pid, 0, 0, 0) != 0) return 11;
        if (memorystatus_control(18 /* SET_PROCESS_IS_FREEZABLE */, pid, 0, 0, 0) != 0) return 12;
        if (memorystatus_control(19, pid, 0, 0, 0) != 0) return 13;
        if (memorystatus_control(18, pid, 1, 0, 0) != -1 || *__error() != 1 /* EPERM */) return 14;

        // 2. __process_policy (#323), vm_pressure_monitor (#296), proc_uuid_policy (#452), vfs_purge (#455)
        struct { uint32_t attr; uint32_t pct; uint64_t interval; uint64_t deadline; } cpu = {1, 75, 30, 0};
        if (__process_policy(1, 10 /* SET */, 4 /* RUSAGE */, 3 /* CPU */, &cpu, pid, 0) != 0) return 20;
        memset(&cpu, 0, sizeof(cpu));
        if (__process_policy(1, 11 /* GET */, 4, 3, &cpu, pid, 0) != 0 || cpu.pct != 75 || cpu.interval != 30) return 21;
        if (__process_policy(1, 1 /* APPLY */, 8 /* NO_SMT */, 0, 0, pid, 0) != 0) return 22;
        if (__process_policy(1, 1, 1 /* BACKGROUND */, 0, 0, pid, 0) != -1 || *__error() != 45 /* ENOTSUP */) return 23;

        uint32_t reclaimed = 0xdeadbeefU;
        if (vm_pressure_monitor(0, 1, &reclaimed) != 0 || reclaimed != 0) return 24;
        uint8_t uuid[16];
        memset(uuid, 0x59, sizeof(uuid));
        if (proc_uuid_policy(1, uuid, sizeof(uuid), 0) != -1 || *__error() != 1) return 25;
        if (vfs_purge() != -1 || *__error() != 1) return 26;

        // 3. fsctl (#242) & ffsctl (#245)
        int fd = open("/tmp/m59dir/probe.bin", 0x0602, 0644);
        if (fd < 0) return 30;
        uint32_t val = 0;
        if (fsctl("/tmp/m59dir/probe.bin", 0xc0044115UL /* FSIOC_FD_ONLY_OPEN_ONCE */, &val, 0) != -1 || *__error() != 22) return 31;
        if (ffsctl(fd, 0xc0044115UL, &val, 0) != 0 || val != 1) return 32;
        uint32_t sflags = 0;
        if (fsctl("/tmp/m59dir/probe.bin", 0x80044101UL /* FSIOC_SYNC_VOLUME */, &sflags, 0) != 0) return 33;
        close(fd);

        // 4. Unmodified stock Network.framework endpoint & parameters
        void* ep = nw_endpoint_create_host("api.macosarm.test", "8443");
        if (!ep) return 40;
        const char* hn = nw_endpoint_get_hostname(ep);
        if (!hn || strcmp(hn, "api.macosarm.test") != 0) return 41;
        if (nw_endpoint_get_port(ep) != 8443 || nw_endpoint_get_type(ep) != 2 /* nw_endpoint_type_host */) return 42;
        nw_release(ep);

        void* params = nw_parameters_create();
        if (!params) return 44;
        nw_parameters_set_include_peer_to_peer(params, true);
        if (!nw_parameters_get_include_peer_to_peer(params)) return 45;
        nw_release(params);

        // 5. Unmodified stock CryptoTokenKit.framework TKBERTLVRecord encode + decode
        const uint8_t payload[4] = {0xde, 0xad, 0xbe, 0xef};
        NSData* valData = [NSData dataWithBytes:payload length:sizeof(payload)];
        TKBERTLVRecord* rec = [[TKBERTLVRecord alloc] initWithTag:0x5f2a value:valData];
        if (!rec || ![rec data] || [[rec data] length] != 7) return 50;
        TKBERTLVRecord* parsed = [TKBERTLVRecord recordFromData:[rec data]];
        if (!parsed || [parsed tag] != 0x5f2a || ![[parsed value] isEqualToData:valData]) return 51;

        // 6. Unmodified stock Accelerate/vecLib libvMisc.dylib vectorized math (vvsinf / vvexpf)
        const int n = 4;
        const float xin[4] = {0.0f, 1.5707963f, 0.0f, 1.0f};
        float sout[4] = {0}, eout[4] = {0};
        vvsinf(sout, xin, &n);
        vvexpf(eout, xin, &n);
        if (sout[0] < -0.01f || sout[0] > 0.01f || sout[1] < 0.99f || sout[1] > 1.01f) return 60;
        if (eout[0] < 0.99f || eout[0] > 1.01f || eout[3] < 2.71f || eout[3] > 2.73f) return 61;

        puts("stock policy fsctl network tk ok");
    }
    return 43;
}
