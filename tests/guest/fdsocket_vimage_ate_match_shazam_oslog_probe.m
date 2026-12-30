#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

extern int puts(const char* s);
extern void* memset(void* dst, int c, size_t n);
extern int strcmp(const char* a, const char* b);
extern int getpid(void);
extern int socket(int domain, int type, int proto);
extern int socketpair(int domain, int type, int proto, int sv[2]);
extern int close(int fd);
extern int proc_pidfdinfo(int pid, int fd, int flavor, void* buffer, int buffersize);

// Mach thread_info
extern uint32_t mach_thread_self(void);
extern int thread_info(uint32_t thread, int flavor, int* info, uint32_t* count);

// libdispatch DISPATCH_SOURCE_TYPE_MEMORYPRESSURE (exercises EVFILT_VM -12!)
extern const struct dispatch_source_type_s _dispatch_source_type_memorypressure;
extern void* dispatch_get_global_queue(long identifier, unsigned long flags);
extern void* dispatch_source_create(const void* type, uintptr_t handle, unsigned long mask, void* queue);
extern void dispatch_resume(void* obj);
extern void dispatch_source_cancel(void* src);
extern void dispatch_release(void* obj);

// Accelerate / vImage
struct vImage_Buffer { void* data; unsigned long height; unsigned long width; size_t rowBytes; };
extern long vImageBoxConvolve_Planar8(const struct vImage_Buffer* src, const struct vImage_Buffer* dest,
                                      void* tempBuffer, unsigned int srcOffsetToROI_X, unsigned int srcOffsetToROI_Y,
                                      uint32_t kernel_height, uint32_t kernel_width, uint8_t backgroundColor, uint32_t flags);

// libate.dylib (Apple Texture Encoder)
extern uint32_t at_encoder_get_version(void);

// Headerless ObjC declarations for Foundation, PushKit
__attribute__((objc_root_class))
@interface NSObject
+ (instancetype)alloc;
- (instancetype)init;
@end

@interface PKPushRegistry : NSObject
- (instancetype)initWithQueue:(void*)queue;
@end

int main(void) {
    @autoreleasepool {
        int pid = getpid();

        // 1. thread_info flavors 10 (TIMESHARE), 11 (RR), 12 (FIFO)
        {
            uint32_t th = mach_thread_self();
            int ts[5] = {0};
            uint32_t cnt = 5;
            if (thread_info(th, 10 /* THREAD_SCHED_TIMESHARE_INFO */, ts, &cnt) != 0 || cnt != 5 || ts[0] != 63 || ts[1] != 31) return 10;
            int rr[5] = {0};
            cnt = 5;
            if (thread_info(th, 11 /* THREAD_SCHED_RR_INFO */, rr, &cnt) != 0 || cnt != 5 || rr[2] != 10) return 11;
            int ff[4] = {0};
            cnt = 4;
            if (thread_info(th, 12 /* THREAD_SCHED_FIFO_INFO */, ff, &cnt) != 0 || cnt != 4 || ff[0] != 63) return 12;
        }

        // 2. proc_pidfdinfo(PROC_PIDFDSOCKETINFO = 3) on AF_INET TCP and AF_UNIX sockets
        {
            int s = socket(2 /* AF_INET */, 1 /* SOCK_STREAM */, 6);
            if (s < 0) return 20;
            uint8_t sfi[792];
            memset(sfi, 0, sizeof(sfi));
            if (proc_pidfdinfo(pid, s, 3 /* PROC_PIDFDSOCKETINFO */, sfi, (int)sizeof(sfi)) != 792) return 21;
            uint32_t fdtype = (uint32_t)(sfi[16] | (sfi[17] << 8));
            uint32_t soi_kind = (uint32_t)(sfi[24 + 232] | (sfi[24 + 233] << 8));
            if (fdtype != 2 || soi_kind != 2 /* SOCKINFO_TCP */) return 22;
            close(s);

            int sv[2] = {-1, -1};
            if (socketpair(1 /* AF_UNIX */, 1 /* SOCK_STREAM */, 0, sv) != 0) return 23;
            memset(sfi, 0, sizeof(sfi));
            if (proc_pidfdinfo(pid, sv[0], 3, sfi, (int)sizeof(sfi)) != 792) return 24;
            soi_kind = (uint32_t)(sfi[24 + 232] | (sfi[24 + 233] << 8));
            if (soi_kind != 3 /* SOCKINFO_UN */) return 25;
            close(sv[0]);
            close(sv[1]);
        }

        // 3. Stock libdispatch DISPATCH_SOURCE_TYPE_MEMORYPRESSURE (uses EVFILT_VM -12)
        {
            void* q = dispatch_get_global_queue(0, 0);
            void* src = dispatch_source_create(&_dispatch_source_type_memorypressure, 0, 2 /* WARN */, q);
            if (!src) return 30;
            dispatch_resume(src);
            dispatch_source_cancel(src);
            dispatch_release(src);
        }

        // 4. Unmodified stock Accelerate/vImage: 8x8 Planar8 3x3 box convolution
        {
            uint8_t src_px[64], dst_px[64];
            memset(src_px, 180, sizeof(src_px));
            memset(dst_px, 0, sizeof(dst_px));
            struct vImage_Buffer sbuf = { src_px, 8, 8, 8 };
            struct vImage_Buffer dbuf = { dst_px, 8, 8, 8 };
            long err = vImageBoxConvolve_Planar8(&sbuf, &dbuf, NULL, 0, 0, 3, 3, 0, 8 /* kvImageEdgeExtend */);
            if (err != 0 || dst_px[27] != 180 || dst_px[0] != 180) return 40;
        }

        // 5. Unmodified stock libate.dylib + PushKit.framework
        {
            if (at_encoder_get_version() == 0) return 50;

            void* q = dispatch_get_global_queue(0, 0);
            PKPushRegistry* reg = [[PKPushRegistry alloc] initWithQueue:q];
            if (!reg) return 60;
        }

        puts("stock fdsocket vimage ate pushkit mempressure ok");
    }
    return 43;
}
