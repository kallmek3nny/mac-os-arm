#include <stddef.h>
#include <stdint.h>

// Verify stock macOS 27 SkyLight + IOKit + IOSurface + CoreGraphics + Metal
// discovery over the host Mach bootstrap / WindowServer / IOKit services:
//   1. SkyLight SLSNewConnection -> kCGErrorSuccess & live CGSConnectionID
//   2. IOSurfaceCreate -> IOSurfaceLock/Unlock (trap -100) -> CoreGraphics
//      CGBitmapContext rendering directly into IOSurface guest backing memory
//   3. IOSurfaceCreateMachPort + IOSurfaceLookupFromMachPort pixel verification
//   4. Metal MTLCopyAllDevices clean IOKit notification initialization
typedef struct { double x, y, w, h; } CGRect;

extern void *CFDictionaryCreateMutable(void *, long, const void *, const void *);
extern void CFDictionarySetValue(void *, const void *, const void *);
extern void *CFNumberCreate(void *, long, const void *);
extern long CFArrayGetCount(void *);
extern void CFRelease(void *);
extern const void *kCFTypeDictionaryKeyCallBacks;
extern const void *kCFTypeDictionaryValueCallBacks;

extern const void *kIOSurfaceWidth;
extern const void *kIOSurfaceHeight;
extern const void *kIOSurfaceBytesPerElement;
extern const void *kIOSurfacePixelFormat;
extern void *IOSurfaceCreate(void *);
extern void *IOSurfaceLookup(uint32_t);
extern uint32_t IOSurfaceCreateMachPort(void *);
extern void *IOSurfaceLookupFromMachPort(uint32_t);
extern uint32_t IOSurfaceGetID(void *);
extern size_t IOSurfaceGetWidth(void *);
extern size_t IOSurfaceGetHeight(void *);
extern size_t IOSurfaceGetBytesPerRow(void *);
extern void *IOSurfaceGetBaseAddress(void *);
extern int IOSurfaceLock(void *, uint32_t, uint32_t *);
extern int IOSurfaceUnlock(void *, uint32_t, uint32_t *);

extern void *CGColorSpaceCreateDeviceRGB(void);
extern void *CGBitmapContextCreate(void *, size_t, size_t, size_t, size_t, void *, uint32_t);
extern void CGContextSetRGBFillColor(void *, double, double, double, double);
extern void CGContextFillRect(void *, CGRect);

extern int SLSNewConnection(void *, int *);
extern void *MTLCopyAllDevices(void);
extern int puts(const char *);

int main(void) {
    int cid = -1;
    if (SLSNewConnection(0, &cid) != 0 || cid <= 0) return 1;

    void *props = CFDictionaryCreateMutable(0, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    if (!props) return 2;
    int w = 64, h = 64, bpe = 4;
    uint32_t pf = 0x42475241U; // 'BGRA'
    CFDictionarySetValue(props, kIOSurfaceWidth, CFNumberCreate(0, 3, &w));
    CFDictionarySetValue(props, kIOSurfaceHeight, CFNumberCreate(0, 3, &h));
    CFDictionarySetValue(props, kIOSurfaceBytesPerElement, CFNumberCreate(0, 3, &bpe));
    CFDictionarySetValue(props, kIOSurfacePixelFormat, CFNumberCreate(0, 3, &pf));

    void *surf = IOSurfaceCreate(props);
    CFRelease(props);
    if (!surf) return 3;
    if (IOSurfaceGetWidth(surf) != 64 || IOSurfaceGetHeight(surf) != 64 || IOSurfaceGetBytesPerRow(surf) != 256) {
        return 4;
    }

    uint32_t seed1 = 0, seed2 = 0;
    if (IOSurfaceLock(surf, 0, &seed1) != 0) return 5;
    void *cs = CGColorSpaceCreateDeviceRGB();
    void *ctx = CGBitmapContextCreate(IOSurfaceGetBaseAddress(surf), 64, 64, 8, IOSurfaceGetBytesPerRow(surf), cs, 0x2002U);
    if (!ctx) return 6;
    CGContextSetRGBFillColor(ctx, 1.0, 0.25, 0.5, 1.0);
    CGContextFillRect(ctx, (CGRect){0.0, 0.0, 64.0, 64.0});
    CFRelease(ctx);
    CFRelease(cs);
    if (IOSurfaceUnlock(surf, 0, &seed2) != 0 || seed2 != seed1 + 1) return 7;

    uint32_t sid = IOSurfaceGetID(surf);
    void *by_id = IOSurfaceLookup(sid);
    if (!by_id) return 8;
    uint32_t px_id = ((uint32_t *)IOSurfaceGetBaseAddress(by_id))[0];
    CFRelease(by_id);
    if (px_id != 0xffff4080U) return 9;

    uint32_t mp = IOSurfaceCreateMachPort(surf);
    if (mp == 0) return 10;
    void *by_port = IOSurfaceLookupFromMachPort(mp);
    if (!by_port) return 11;
    uint32_t px_port = ((uint32_t *)IOSurfaceGetBaseAddress(by_port))[64 * 64 - 1];
    CFRelease(by_port);
    CFRelease(surf);
    if (px_port != 0xffff4080U) return 12;

    void *devs = MTLCopyAllDevices();
    if (!devs || CFArrayGetCount(devs) < 0) return 13;
    CFRelease(devs);

    puts("stock IOKit IOSurface SkyLight");
    return 43;
}
