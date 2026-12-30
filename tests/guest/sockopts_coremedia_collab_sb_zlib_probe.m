#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

extern int puts(const char* s);
extern void* memset(void* dst, int c, size_t n);
extern int memcmp(const void* a, const void* b, size_t n);
extern size_t strlen(const char* s);
extern int socket(int domain, int type, int proto);
extern int setsockopt(int s, int level, int optname, const void* optval, uint32_t optlen);
extern int getsockopt(int s, int level, int optname, void* optval, uint32_t* optlen);
extern int close(int fd);

// libz.1.dylib
extern int compress2(uint8_t* dest, unsigned long* destLen, const uint8_t* source, unsigned long sourceLen, int level);
extern int uncompress(uint8_t* dest, unsigned long* destLen, const uint8_t* source, unsigned long sourceLen);
extern unsigned long crc32(unsigned long crc, const uint8_t* buf, unsigned int len);

// libcharset.1.dylib & libenergytrace.dylib
extern const char* locale_charset(void);
extern bool entr_shouldtrace(void);

// CoreMedia.framework
struct CMTime { int64_t value; int32_t timescale; uint32_t flags; int64_t epoch; };
extern struct CMTime CMTimeMake(int64_t value, int32_t timescale);
extern struct CMTime CMTimeAdd(struct CMTime lhs, struct CMTime rhs);
extern double CMTimeGetSeconds(struct CMTime time);

// DirectoryService.framework
struct tDataList { uint32_t fDataNodeCount; void* fDataListHead; };
extern uint32_t dsGetDataLength(const struct tDataList* inDataList);

// Headerless ObjC declarations for Foundation, ScriptingBridge, Collaboration
__attribute__((objc_root_class))
@interface NSObject
+ (instancetype)alloc;
- (instancetype)init;
@end

@interface SBObject : NSObject
@end

@interface CBIdentityAuthority : NSObject
+ (instancetype)localIdentityAuthority;
@end

int main(void) {
    @autoreleasepool {
        // 1. Extended Darwin socket options across SOL_SOCKET, IPPROTO_TCP, IPPROTO_IP, IPPROTO_IPV6
        {
            int s4 = socket(2 /* AF_INET */, 1 /* SOCK_STREAM */, 6 /* IPPROTO_TCP */);
            if (s4 < 0) return 10;
            uint32_t one = 1, got = 0, len = 4;
            if (setsockopt(s4, 0xffff, 0x1022 /* SO_NOSIGPIPE */, &one, 4) != 0 ||
                getsockopt(s4, 0xffff, 0x1022, &got, &len) != 0 || got != 1) return 11;
            uint32_t nst = 6;
            if (setsockopt(s4, 0xffff, 0x1116 /* SO_NET_SERVICE_TYPE */, &nst, 4) != 0 ||
                getsockopt(s4, 0xffff, 0x1116, &got, &len) != 0 || got != 6) return 12;
            uint32_t lowat = 8192;
            if (setsockopt(s4, 6, 0x201 /* TCP_NOTSENT_LOWAT */, &lowat, 4) != 0 ||
                getsockopt(s4, 6, 0x201, &got, &len) != 0 || got != 8192) return 13;
            if (setsockopt(s4, 6, 0x04 /* TCP_NOPUSH */, &one, 4) != 0 ||
                getsockopt(s4, 6, 0x04, &got, &len) != 0 || got != 1) return 14;
            uint8_t tcpi[112];
            memset(tcpi, 0, sizeof(tcpi));
            uint32_t tlen = sizeof(tcpi);
            if (getsockopt(s4, 6, 0x106 /* TCP_CONNECTION_INFO */, tcpi, &tlen) != 0 || tlen != 112) return 15;
            if (setsockopt(s4, 0, 28 /* IP_DONTFRAG */, &one, 4) != 0 ||
                getsockopt(s4, 0, 28, &got, &len) != 0 || got != 1) return 16;
            close(s4);

            int s6 = socket(30 /* AF_INET6 */, 2 /* SOCK_DGRAM */, 0);
            if (s6 < 0) return 17;
            uint32_t tc = 0x28;
            if (setsockopt(s6, 41, 36 /* IPV6_TCLASS */, &tc, 4) != 0 ||
                getsockopt(s6, 41, 36, &got, &len) != 0 || got != 0x28) return 18;
            if (setsockopt(s6, 41, 62 /* IPV6_DONTFRAG */, &one, 4) != 0 ||
                getsockopt(s6, 41, 62, &got, &len) != 0 || got != 1) return 19;
            close(s6);
        }

        // 2. Unmodified stock libz.1.dylib + libcharset.1.dylib + libenergytrace.dylib
        {
            const uint8_t src[] = "zlib-mac27-arm64-roundtrip-payload-repeated-repeated!";
            unsigned long slen = (unsigned long)(sizeof(src) - 1);
            uint8_t comp[256], dec[256];
            unsigned long clen = sizeof(comp), dlen = sizeof(dec);
            if (compress2(comp, &clen, src, slen, 6) != 0 || clen == 0) return 20;
            if (uncompress(dec, &dlen, comp, clen) != 0 || dlen != slen || memcmp(dec, src, slen) != 0) return 21;
            unsigned long c1 = crc32(0, src, (unsigned int)slen);
            unsigned long c2 = crc32(0, dec, (unsigned int)dlen);
            if (c1 == 0 || c1 != c2) return 22;

            const char* cs = locale_charset();
            if (!cs || strlen(cs) == 0) return 23;
            (void)entr_shouldtrace();
        }

        // 3. Unmodified stock CoreMedia.framework: exact rational CMTime math
        {
            struct CMTime a = CMTimeMake(30, 60);  // 0.5s
            struct CMTime b = CMTimeMake(150, 60); // 2.5s
            struct CMTime sum = CMTimeAdd(a, b);   // 3.0s
            double secs = CMTimeGetSeconds(sum);
            if (secs < 2.99 || secs > 3.01) return 30;
        }

        // 4. Unmodified stock ScriptingBridge + Collaboration + DirectoryService
        {
            SBObject* sb = [[SBObject alloc] init];
            if (!sb) return 40;
            CBIdentityAuthority* auth = [CBIdentityAuthority localIdentityAuthority];
            if (!auth) return 50;
            struct tDataList empty_dl = {0, NULL};
            if (dsGetDataLength(&empty_dl) != 0) return 60;
        }

        puts("stock sockopts coremedia collab sb zlib ok");
    }
    return 43;
}
