#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

extern int puts(const char* s);
extern void* memset(void* dst, int c, size_t n);
extern int memcmp(const void* a, const void* b, size_t n);
extern int strcmp(const char* a, const char* b);
extern size_t strlen(const char* s);
extern int semsys(int which, ...);
extern int msgsys(int which, ...);
extern int shmsys(int which, ...);

static int raw_sys2(uint64_t num, uint64_t a0, uint64_t a1, uint64_t* err_out) {
    register uint64_t x0 __asm__("x0") = a0;
    register uint64_t x1 __asm__("x1") = a1;
    register uint64_t x16 __asm__("x16") = num;
    uint32_t cflag = 0;
    __asm__ volatile(
        "svc #0x80\n"
        "cset %w[c], cs\n"
        : "+r"(x0), [c] "=r"(cflag)
        : "r"(x1), "r"(x16)
        : "memory", "cc");
    if (err_out) *err_out = cflag ? x0 : 0;
    return cflag ? -1 : (int)x0;
}

// libcompression.dylib (LZFSE = 0x801, LZ4 = 0x100)
extern size_t compression_encode_buffer(uint8_t* dst, size_t dst_size, const uint8_t* src, size_t src_size, void* scratch, int algo);
extern size_t compression_decode_buffer(uint8_t* dst, size_t dst_size, const uint8_t* src, size_t src_size, void* scratch, int algo);

// libexslt.0.dylib
extern void exsltRegisterAll(void);

// Headerless ObjC declarations for Foundation, LocalAuthentication, Photos, StoreKit, LinkPresentation, GameController
__attribute__((objc_root_class))
@interface NSObject
+ (instancetype)alloc;
- (instancetype)init;
@end

@interface NSString : NSObject
+ (instancetype)stringWithUTF8String:(const char*)s;
- (const char*)UTF8String;
@end

@interface LAContext : NSObject
- (bool)canEvaluatePolicy:(long)policy error:(id*)error;
- (void)invalidate;
@end

@interface PHFetchOptions : NSObject
@property (nonatomic) unsigned long fetchLimit;
@property (nonatomic) bool includeHiddenAssets;
@end

@interface SKMutablePayment : NSObject
@property (nonatomic, copy) NSString* productIdentifier;
@property (nonatomic) long quantity;
@end

@interface LPLinkMetadata : NSObject
@property (nonatomic, copy) NSString* title;
@end

@interface GCColor : NSObject
- (instancetype)initWithRed:(float)red green:(float)green blue:(float)blue;
@property (nonatomic, readonly) float red;
@property (nonatomic, readonly) float green;
@property (nonatomic, readonly) float blue;
@end

int main(void) {
    @autoreleasepool {
        // 1. Legacy stat (#188), legacy statfs (#157), SysV multiplexers (semsys/msgsys/shmsys)
        {
            uint8_t stbuf[120];
            memset(stbuf, 0, sizeof(stbuf));
            uint64_t err = 0;
            if (raw_sys2(188 /* stat */, (uint64_t)(uintptr_t)"/", (uint64_t)(uintptr_t)stbuf, &err) != 0) return 10;
            uint16_t mode = (uint16_t)(stbuf[8] | ((uint16_t)stbuf[9] << 8));
            if ((mode & 0170000U) != 0040000U) return 11;

            uint8_t sfsbuf[336];
            memset(sfsbuf, 0, sizeof(sfsbuf));
            if (raw_sys2(157 /* statfs */, (uint64_t)(uintptr_t)"/", (uint64_t)(uintptr_t)sfsbuf, &err) != 0) return 12;

            int semid = semsys(1 /* semget */, 0, 1, 0x200 | 0600);
            if (semid < 0 || semsys(0 /* semctl */, semid, 0, 0 /* IPC_RMID */, 0) != 0) return 13;
            int msqid = msgsys(1 /* msgget */, 0, 0x200 | 0600);
            if (msqid < 0 || msgsys(0 /* msgctl */, msqid, 0 /* IPC_RMID */, 0) != 0) return 14;
            int shmid = shmsys(3 /* shmget */, 0, 4096, 0x200 | 0600);
            if (shmid < 0 || shmsys(4 /* shmctl */, shmid, 0 /* IPC_RMID */, 0) != 0) return 15;
        }

        // 2. Unmodified stock libcompression.dylib: Apple LZFSE, LZ4, and ZLIB round-trips
        {
            uint8_t src[512];
            const char* pat = "mac-os-arm64-stock-libcompression-payload-";
            size_t plen = strlen(pat);
            for (size_t i = 0; i < sizeof(src); ++i) src[i] = (uint8_t)pat[i % plen];
            size_t slen = sizeof(src);
            uint8_t comp[1024], dec[1024];
            int algos[3] = { 0x801 /* COMPRESSION_LZFSE */, 0x100 /* COMPRESSION_LZ4 */, 0x205 /* COMPRESSION_ZLIB */ };
            for (int i = 0; i < 3; ++i) {
                size_t clen = compression_encode_buffer(comp, sizeof(comp), src, slen, NULL, algos[i]);
                if (clen == 0 || clen >= slen) return 20 + i * 2;
                size_t dlen = compression_decode_buffer(dec, sizeof(dec), comp, clen, NULL, algos[i]);
                if (dlen != slen || memcmp(dec, src, slen) != 0) return 21 + i * 2;
            }
        }

        // 3. Unmodified stock libexslt.0.dylib
        exsltRegisterAll();

        // 4. Unmodified stock LocalAuthentication + Photos + StoreKit + LinkPresentation + GameController
        {
            LAContext* lac = [[LAContext alloc] init];
            if (!lac) return 30;
            id laErr = NULL;
            bool ok = [lac canEvaluatePolicy:1 /* LAPolicyDeviceOwnerAuthenticationWithBiometrics */ error:&laErr];
            if (ok || !laErr) return 31;
            [lac invalidate];

            PHFetchOptions* opts = [[PHFetchOptions alloc] init];
            if (!opts) return 40;
            opts.fetchLimit = 25;
            opts.includeHiddenAssets = true;
            if (opts.fetchLimit != 25 || !opts.includeHiddenAssets) return 41;

            SKMutablePayment* pay = [[SKMutablePayment alloc] init];
            if (!pay) return 50;
            pay.productIdentifier = [NSString stringWithUTF8String:"com.macosarm.pro"];
            pay.quantity = 3;
            NSString* pids = pay.productIdentifier;
            if (pay.quantity != 3 || !pids || strcmp([pids UTF8String], "com.macosarm.pro") != 0) return 51;

            LPLinkMetadata* meta = [[LPLinkMetadata alloc] init];
            if (!meta) return 60;
            meta.title = [NSString stringWithUTF8String:"macOS 27 ARM64"];
            NSString* mt = meta.title;
            if (!mt || strcmp([mt UTF8String], "macOS 27 ARM64") != 0) return 61;

            GCColor* col = [[GCColor alloc] initWithRed:0.25f green:0.5f blue:0.75f];
            if (!col || col.red < 0.24f || col.green < 0.49f || col.blue < 0.74f) return 70;
        }

        puts("stock sysv compression la photos storekit ok");
    }
    return 43;
}
