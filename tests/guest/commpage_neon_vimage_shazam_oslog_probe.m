#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

extern int puts(const char* s);
extern void* memset(void* dst, int c, size_t n);
extern void* calloc(size_t n, size_t sz);
extern int strcmp(const char* a, const char* b);

// Accelerate / vImage
struct vImage_Buffer { void* data; unsigned long height; unsigned long width; size_t rowBytes; };
extern long vImageBoxConvolve_Planar8(const struct vImage_Buffer* src, const struct vImage_Buffer* dest,
                                      void* tempBuffer, unsigned long srcOffsetToROI_X, unsigned long srcOffsetToROI_Y,
                                      uint32_t kernel_height, uint32_t kernel_width, uint8_t backgroundColor, uint32_t flags);

// Headerless ObjC declarations for Foundation, ShazamKit, OSLog, AdServices
__attribute__((objc_root_class))
@interface NSObject
+ (instancetype)alloc;
- (instancetype)init;
@end

@interface NSString : NSObject
+ (instancetype)stringWithUTF8String:(const char*)s;
- (const char*)UTF8String;
@end

@interface NSDictionary : NSObject
+ (instancetype)dictionaryWithObject:(id)obj forKey:(id)key;
@end

@interface SHMediaItem : NSObject
+ (instancetype)mediaItemWithProperties:(NSDictionary*)props;
@property (nonatomic, readonly, copy) NSString* title;
@end

@interface OSLogStore : NSObject
+ (instancetype)localStoreAndReturnError:(id*)error;
@end

int main(void) {
    @autoreleasepool {
        // 1. Verify ARM64 commpage capabilities directly from guest userspace
        {
            const volatile uint8_t* cp = (const volatile uint8_t*)0x0000000fffffc000ULL;
            uint16_t ver = (uint16_t)(cp[0x01e] | ((uint16_t)cp[0x01f] << 8));
            uint32_t caps32 = *(const volatile uint32_t*)(cp + 0x020);
            uint16_t clsz = *(const volatile uint16_t*)(cp + 0x026);
            uint32_t fam = *(const volatile uint32_t*)(cp + 0x080);
            if (ver != 3 || clsz != 128 || fam != 0x1b588bb3U) return 10;
            if ((caps32 & 0x00000308U) != 0x00000308U) return 11; // FP16 | AdvSIMD | AdvSIMD_HPFPCvt
        }

        // 2. Accelerate/vImage ARM64 NEON fast path: tempBufferSize == 64, zero heap corruption
        {
            uint8_t s[1024], dpx[1024];
            memset(s, 180, sizeof(s));
            memset(dpx, 0, sizeof(dpx));
            struct vImage_Buffer sb8 = { s, 8, 8, 8 }, db8 = { dpx, 8, 8, 8 };
            long tsz = vImageBoxConvolve_Planar8(&sb8, &db8, NULL, 0, 0, 3, 3, 0, 8 | 128 /* EdgeExtend | GetTempBufferSize */);
            if (tsz != 64) return 20;
            if (vImageBoxConvolve_Planar8(&sb8, &db8, NULL, 0, 0, 3, 3, 0, 8 | 16) != 0 || dpx[0] != 180 || dpx[63] != 180) return 21;

            // Verify zero dirty 32-byte calloc blocks after vImage internal tempBuffer allocation
            for (int k = 0; k < 24; ++k) {
                uint64_t* z = (uint64_t*)calloc(1, 32);
                if (!z || z[0] || z[1] || z[2] || z[3]) return 22;
            }

            // Also run 32x32 box convolve
            memset(dpx, 0, sizeof(dpx));
            struct vImage_Buffer sb32 = { s, 32, 32, 32 }, db32 = { dpx, 32, 32, 32 };
            if (vImageBoxConvolve_Planar8(&sb32, &db32, NULL, 0, 0, 5, 5, 0, 8) != 0 || dpx[500] != 180) return 23;
        }

        // 3. Unmodified stock ShazamKit.framework (previously corrupted by pre-NEON vImage fallback!)
        {
            NSDictionary* props = [NSDictionary dictionaryWithObject:[NSString stringWithUTF8String:"Neon Pulse"]
                                                              forKey:[NSString stringWithUTF8String:"sh_title"]];
            SHMediaItem* item = [SHMediaItem mediaItemWithProperties:props];
            if (!item || !item.title || strcmp([item.title UTF8String], "Neon Pulse") != 0) return 30;
        }

        // 4. Unmodified stock OSLog.framework (previously corrupted by pre-NEON vImage fallback!)
        {
            id logErr = NULL;
            (void)[OSLogStore localStoreAndReturnError:&logErr];
        }

        puts("stock commpage neon vimage shazam oslog ok");
    }
    return 43;
}
