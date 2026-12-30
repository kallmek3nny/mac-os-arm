#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

extern int puts(const char* s);
extern void* memset(void* dst, int c, size_t n);
extern int strcmp(const char* a, const char* b);
extern size_t strlen(const char* s);
extern int getpid(void);
extern int kqueue(void);
extern int close(int fd);
extern int socketpair(int domain, int type, int proto, int sv[2]);
extern int setsockopt(int s, int level, int optname, const void* optval, uint32_t optlen);
extern int getsockopt(int s, int level, int optname, void* optval, uint32_t* optlen);

struct kevent64_s {
    uint64_t ident;
    int16_t filter;
    uint16_t flags;
    uint32_t fflags;
    int64_t data;
    uint64_t udata;
    uint64_t ext[2];
};
struct timespec { int64_t tv_sec; int64_t tv_nsec; };
extern int kevent64(int kq, const struct kevent64_s* changelist, int nchanges,
                    struct kevent64_s* eventlist, int nevents, unsigned int flags,
                    const struct timespec* timeout);

// CoreFoundation
typedef const void* CFTypeRef;
typedef const void* CFStringRef;
typedef const void* CFArrayRef;
extern CFStringRef CFStringCreateWithCString(void* alloc, const char* cStr, uint32_t encoding);
extern bool CFStringGetCString(CFStringRef str, char* buf, long bufSize, uint32_t encoding);
extern long CFArrayGetCount(CFArrayRef arr);
extern void CFRelease(CFTypeRef cf);

// CoreVideo.framework
typedef void* CVPixelBufferRef;
extern int CVPixelBufferCreate(void* alloc, size_t width, size_t height, uint32_t pixelFormatType, void* attrs, CVPixelBufferRef* out);
extern size_t CVPixelBufferGetWidth(CVPixelBufferRef pb);
extern size_t CVPixelBufferGetHeight(CVPixelBufferRef pb);
extern int CVPixelBufferLockBaseAddress(CVPixelBufferRef pb, uint64_t lockFlags);
extern void* CVPixelBufferGetBaseAddress(CVPixelBufferRef pb);
extern int CVPixelBufferUnlockBaseAddress(CVPixelBufferRef pb, uint64_t unlockFlags);
extern void CVPixelBufferRelease(CVPixelBufferRef pb);

// ImageIO.framework
extern CFArrayRef CGImageSourceCopyTypeIdentifiers(void);
extern CFArrayRef CGImageDestinationCopyTypeIdentifiers(void);

// LaunchServices.framework
extern const CFStringRef kUTTagClassFilenameExtension;
extern const CFStringRef kUTTypeData;
extern CFStringRef UTTypeCreatePreferredIdentifierForTag(CFStringRef tagClass, CFStringRef tag, CFStringRef conformingTo);
extern bool UTTypeConformsTo(CFStringRef inUTI, CFStringRef inConformsToUTI);

// libmecab.dylib & libxar.1.dylib
extern const char* mecab_version(void);
extern void* xar_open(const char* file, int32_t flags);

int main(void) {
    // 1. kqueue EVFILT_FS (-9), EVFILT_VM (-12), EVFILT_MEMORYSTATUS (-14), EVFILT_EXCEPT (-15) + Unix socket options
    {
        int sv[2] = {-1, -1};
        if (socketpair(1 /* AF_UNIX */, 1 /* SOCK_STREAM */, 0, sv) != 0) return 10;

        uint32_t lowat = 64, got = 0, len = 4;
        if (setsockopt(sv[0], 0xffff, 0x1004 /* SO_RCVLOWAT */, &lowat, 4) != 0 ||
            getsockopt(sv[0], 0xffff, 0x1004, &got, &len) != 0 || got != 64) return 11;
        uint32_t tok[8];
        uint32_t tlen = sizeof(tok);
        if (getsockopt(sv[0], 0 /* SOL_LOCAL */, 6 /* LOCAL_PEERTOKEN */, tok, &tlen) != 0 ||
            tlen != 32 || (int)tok[5] != getpid()) return 12;

        int kq = kqueue();
        if (kq < 0) return 13;
        struct kevent64_s ch[4], ev[4];
        memset(ch, 0, sizeof(ch));
        memset(ev, 0, sizeof(ev));
        ch[0].ident = 0; ch[0].filter = -9;  ch[0].flags = 0x0001 | 0x0040; // EVFILT_FS | EV_ADD | EV_RECEIPT
        ch[1].ident = 0; ch[1].filter = -12; ch[1].flags = 0x0001 | 0x0040; ch[1].fflags = 0x80000000U; // EVFILT_VM
        ch[2].ident = 0; ch[2].filter = -14; ch[2].flags = 0x0001 | 0x0040; // EVFILT_MEMORYSTATUS
        ch[3].ident = (uint64_t)sv[0]; ch[3].filter = -15; ch[3].flags = 0x0001 | 0x0040; ch[3].fflags = 2; // EVFILT_EXCEPT
        struct timespec ts = {0, 0};
        if (kevent64(kq, ch, 4, ev, 4, 0, &ts) != 4) return 14;
        for (int i = 0; i < 4; ++i) {
            if ((ev[i].flags & 0x4000U) == 0 || ev[i].data != 0) return 15;
        }
        close(kq);
        close(sv[0]);
        close(sv[1]);
    }

    // 2. Unmodified stock CoreVideo.framework: CVPixelBuffer 64x64 BGRA lock/write/unlock
    {
        CVPixelBufferRef pb = NULL;
        if (CVPixelBufferCreate(NULL, 64, 64, 0x42475241U /* 'BGRA' */, NULL, &pb) != 0 || !pb) return 20;
        if (CVPixelBufferGetWidth(pb) != 64 || CVPixelBufferGetHeight(pb) != 64) return 21;
        if (CVPixelBufferLockBaseAddress(pb, 0) != 0) return 22;
        uint32_t* pixels = (uint32_t*)CVPixelBufferGetBaseAddress(pb);
        if (!pixels) return 23;
        pixels[0] = 0xff112233U;
        if (pixels[0] != 0xff112233U) return 24;
        CVPixelBufferUnlockBaseAddress(pb, 0);
        CVPixelBufferRelease(pb);
    }

    // 3. Unmodified stock ImageIO.framework + LaunchServices.framework UTI
    {
        CFArrayRef srcs = CGImageSourceCopyTypeIdentifiers();
        CFArrayRef dsts = CGImageDestinationCopyTypeIdentifiers();
        if (!srcs || !dsts || CFArrayGetCount(srcs) < 5 || CFArrayGetCount(dsts) < 5) return 30;
        CFRelease(srcs);
        CFRelease(dsts);

        const uint32_t kUTF8 = 0x08000100U;
        CFStringRef ext = CFStringCreateWithCString(NULL, "png", kUTF8);
        CFStringRef uti = UTTypeCreatePreferredIdentifierForTag(kUTTagClassFilenameExtension, ext, NULL);
        char buf[64];
        memset(buf, 0, sizeof(buf));
        if (!uti || !CFStringGetCString(uti, buf, sizeof(buf), kUTF8) || strlen(buf) < 4) return 31;
        if (!UTTypeConformsTo(uti, uti)) return 32;
        CFRelease(uti);
        CFRelease(ext);
    }

    // 4. Unmodified stock libmecab.dylib & libxar.1.dylib
    {
        const char* mv = mecab_version();
        if (!mv || strlen(mv) < 3) return 40;
        if (xar_open("/nonexistent-m72.xar", 0) != NULL) return 41;
    }

    puts("stock kqueue vm fs cv imageio ls mecab ok");
    return 43;
}
