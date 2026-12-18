#include <stddef.h>
#include <stdint.h>

typedef void *id;
typedef void *SEL;

typedef struct {
    int64_t value;
    int32_t timescale;
    uint32_t flags;
    int64_t epoch;
} CMTime;

extern id objc_getClass(const char *);
extern SEL sel_registerName(const char *);
extern id objc_msgSend(id, SEL, ...);
extern void *objc_autoreleasePoolPush(void);
extern void objc_autoreleasePoolPop(void *);
extern int puts(const char *);
extern int usleep(uint32_t);

extern void *CGColorSpaceCreateDeviceRGB(void);
extern void *CGBitmapContextCreate(void *, size_t, size_t, size_t, size_t, void *, uint32_t);
extern void CGContextSetRGBFillColor(void *, double, double, double, double);
extern void CGContextFillRect(void *, double, double, double, double);
extern void *CGBitmapContextCreateImage(void *);
extern size_t CGImageGetWidth(void *);
extern size_t CGImageGetHeight(void *);

extern void *CFDataCreateMutable(const void *, long);
extern long CFDataGetLength(const void *);
extern const void *CFStringCreateWithCString(const void *, const char *, uint32_t);
extern void CFRelease(const void *);

extern void *CGImageDestinationCreateWithData(void *, const void *, size_t, const void *);
extern void CGImageDestinationAddImage(void *, void *, const void *);
extern uint8_t CGImageDestinationFinalize(void *);
extern void *CGImageSourceCreateWithData(const void *, const void *);
extern void *CGImageSourceCreateImageAtIndex(void *, size_t, const void *);

extern int32_t CVPixelBufferCreate(const void *, size_t, size_t, uint32_t, const void *, void **);
extern int32_t CVPixelBufferLockBaseAddress(void *, uint64_t);
extern int32_t CVPixelBufferUnlockBaseAddress(void *, uint64_t);
extern void *CVPixelBufferGetBaseAddress(void *);
extern size_t CVPixelBufferGetBytesPerRow(void *);
extern void *CMSampleBufferGetImageBuffer(void *);

extern int32_t VTApplyRestrictions(int32_t);
extern int32_t VTPixelTransferSessionCreate(const void *, void **);
extern int32_t VTPixelTransferSessionTransferImage(void *, void *, void *);
extern void VTPixelTransferSessionInvalidate(void *);

static id nsstr(const char *s) {
    return ((id(*)(id, SEL, const char *))objc_msgSend)(
        objc_getClass("NSString"), sel_registerName("stringWithUTF8String:"), s);
}

static id nsnum(int v) {
    return ((id(*)(id, SEL, int))objc_msgSend)(
        objc_getClass("NSNumber"), sel_registerName("numberWithInt:"), v);
}

static int check_imageio(void) {
    static uint8_t pixels[32 * 32 * 4];
    void *cs = CGColorSpaceCreateDeviceRGB();
    void *ctx = CGBitmapContextCreate(pixels, 32U, 32U, 8U, 32U * 4U, cs, 1U);
    if (!cs || !ctx) return 10;
    CGContextSetRGBFillColor(ctx, 0.9, 0.2, 0.1, 1.0);
    CGContextFillRect(ctx, 0.0, 0.0, 32.0, 32.0);
    void *img = CGBitmapContextCreateImage(ctx);
    if (!img) return 11;

    const char *utis[2] = {"public.png", "public.jpeg"};
    for (int i = 0; i < 2; ++i) {
        void *data = CFDataCreateMutable(0, 0);
        const void *uti = CFStringCreateWithCString(0, utis[i], 0x08000100U);
        void *dest = CGImageDestinationCreateWithData(data, uti, 1U, 0);
        if (!data || !uti || !dest) return 12 + i;
        CGImageDestinationAddImage(dest, img, 0);
        uint8_t ok = CGImageDestinationFinalize(dest);
        long len = CFDataGetLength(data);
        void *src = CGImageSourceCreateWithData(data, 0);
        void *dec = src ? CGImageSourceCreateImageAtIndex(src, 0U, 0) : 0;
        size_t w = dec ? CGImageGetWidth(dec) : 0U;
        size_t h = dec ? CGImageGetHeight(dec) : 0U;
        if (dec) CFRelease(dec);
        if (src) CFRelease(src);
        CFRelease(dest);
        CFRelease(uti);
        CFRelease(data);
        if (!ok || len < 100 || w != 32U || h != 32U) return 14 + i;
    }
    CFRelease(img);
    CFRelease(ctx);
    CFRelease(cs);
    return 0;
}

static int check_vt_transfer(void) {
    void *src = 0;
    void *dst = 0;
    void *xfer = 0;
    if (CVPixelBufferCreate(0, 64U, 48U, 0x42475241U, 0, &src) != 0 || !src) return 20;
    if (CVPixelBufferCreate(0, 32U, 24U, 0x42475241U, 0, &dst) != 0 || !dst) return 21;
    CVPixelBufferLockBaseAddress(src, 0ULL);
    uint8_t *sp = (uint8_t *)CVPixelBufferGetBaseAddress(src);
    size_t sbpr = CVPixelBufferGetBytesPerRow(src);
    for (size_t y = 0U; y < 48U; ++y) {
        for (size_t x = 0U; x < 64U; ++x) {
            sp[y * sbpr + x * 4U + 0U] = 30U;
            sp[y * sbpr + x * 4U + 1U] = 180U;
            sp[y * sbpr + x * 4U + 2U] = 240U;
            sp[y * sbpr + x * 4U + 3U] = 255U;
        }
    }
    CVPixelBufferUnlockBaseAddress(src, 0ULL);
    if (VTPixelTransferSessionCreate(0, &xfer) != 0 || !xfer) return 22;
    int32_t tst = VTPixelTransferSessionTransferImage(xfer, src, dst);
    VTPixelTransferSessionInvalidate(xfer);
    CFRelease(xfer);
    if (tst != 0) return 23;
    CVPixelBufferLockBaseAddress(dst, 1ULL);
    const uint8_t *dp = (const uint8_t *)CVPixelBufferGetBaseAddress(dst);
    int ok = (dp[0] >= 25U && dp[0] <= 35U && dp[1] >= 175U && dp[1] <= 185U &&
              dp[2] >= 235U && dp[2] <= 245U && dp[3] == 255U);
    CVPixelBufferUnlockBaseAddress(dst, 1ULL);
    CFRelease(dst);
    CFRelease(src);
    return ok ? 0 : 24;
}

static int check_avfaudio_file(void) {
    id fmt = ((id(*)(id, SEL, double, uint32_t))objc_msgSend)(
        ((id(*)(id, SEL))objc_msgSend)(objc_getClass("AVAudioFormat"), sel_registerName("alloc")),
        sel_registerName("initStandardFormatWithSampleRate:channels:"), 44100.0, 2U);
    id buf = ((id(*)(id, SEL, id, uint32_t))objc_msgSend)(
        ((id(*)(id, SEL))objc_msgSend)(objc_getClass("AVAudioPCMBuffer"), sel_registerName("alloc")),
        sel_registerName("initWithPCMFormat:frameCapacity:"), fmt, 256U);
    if (!fmt || !buf) return 30;
    ((void(*)(id, SEL, uint32_t))objc_msgSend)(buf, sel_registerName("setFrameLength:"), 256U);
    float *const *ch = ((float *const *(*)(id, SEL))objc_msgSend)(buf, sel_registerName("floatChannelData"));
    if (!ch || !ch[0] || !ch[1]) return 31;
    for (int i = 0; i < 256; ++i) {
        ch[0][i] = 0.25f;
        ch[1][i] = -0.25f;
    }
    id settings = ((id(*)(id, SEL))objc_msgSend)(fmt, sel_registerName("settings"));
    id url = ((id(*)(id, SEL, id))objc_msgSend)(
        objc_getClass("NSURL"), sel_registerName("fileURLWithPath:"), nsstr("/av_probe.caf"));
    id err = 0;
    id file = ((id(*)(id, SEL, id, id, id *))objc_msgSend)(
        ((id(*)(id, SEL))objc_msgSend)(objc_getClass("AVAudioFile"), sel_registerName("alloc")),
        sel_registerName("initForWriting:settings:error:"), url, settings, &err);
    if (!file || err) return 32;
    uint8_t ok = ((uint8_t(*)(id, SEL, id, id *))objc_msgSend)(
        file, sel_registerName("writeFromBuffer:error:"), buf, &err);
    return (ok && !err) ? 0 : 33;
}

int main(void) {
    if (VTApplyRestrictions(0x11) != 0) return 5;
    int rc = check_imageio();
    if (rc != 0) return rc;
    rc = check_vt_transfer();
    if (rc != 0) return rc;

    void *pool = objc_autoreleasePoolPush();
    rc = check_avfaudio_file();
    if (rc != 0) return rc;

    // AVFoundation + VideoToolbox + CoreMedia QuickTime .mov encode -> decode round-trip!
    id url = ((id(*)(id, SEL, id))objc_msgSend)(
        objc_getClass("NSURL"), sel_registerName("fileURLWithPath:"), nsstr("/media_probe.mov"));
    id err = 0;
    id writer = ((id(*)(id, SEL, id, id, id *))objc_msgSend)(
        ((id(*)(id, SEL))objc_msgSend)(objc_getClass("AVAssetWriter"), sel_registerName("alloc")),
        sel_registerName("initWithURL:fileType:error:"), url, nsstr("com.apple.quicktime-movie"), &err);
    if (!writer || err) return 40;

    id vkeys[3] = {nsstr("AVVideoCodecKey"), nsstr("AVVideoWidthKey"), nsstr("AVVideoHeightKey")};
    id vvals[3] = {nsstr("jpeg"), nsnum(64), nsnum(48)};
    id vsettings = ((id(*)(id, SEL, id *, id *, unsigned long))objc_msgSend)(
        objc_getClass("NSDictionary"), sel_registerName("dictionaryWithObjects:forKeys:count:"),
        vvals, vkeys, 3UL);
    id input = ((id(*)(id, SEL, id, id))objc_msgSend)(
        objc_getClass("AVAssetWriterInput"), sel_registerName("assetWriterInputWithMediaType:outputSettings:"),
        nsstr("vide"), vsettings);
    id pkeys[1] = {nsstr("PixelFormatType")};
    id pvals[1] = {nsnum(0x42475241)};
    id pattrs = ((id(*)(id, SEL, id *, id *, unsigned long))objc_msgSend)(
        objc_getClass("NSDictionary"), sel_registerName("dictionaryWithObjects:forKeys:count:"),
        pvals, pkeys, 1UL);
    id adaptor = ((id(*)(id, SEL, id, id))objc_msgSend)(
        objc_getClass("AVAssetWriterInputPixelBufferAdaptor"),
        sel_registerName("assetWriterInputPixelBufferAdaptorWithAssetWriterInput:sourcePixelBufferAttributes:"),
        input, pattrs);
    ((void(*)(id, SEL, id))objc_msgSend)(writer, sel_registerName("addInput:"), input);
    if (!((uint8_t(*)(id, SEL))objc_msgSend)(writer, sel_registerName("startWriting"))) return 41;
    CMTime zero = {0, 30, 1U, 0};
    ((void(*)(id, SEL, CMTime))objc_msgSend)(writer, sel_registerName("startSessionAtSourceTime:"), zero);

    const uint8_t exp_b[3] = {40U, 100U, 160U};
    const uint8_t exp_r[3] = {220U, 170U, 120U};
    for (int f = 0; f < 3; ++f) {
        void *pb = 0;
        if (CVPixelBufferCreate(0, 64U, 48U, 0x42475241U, 0, &pb) != 0 || !pb) return 42;
        CVPixelBufferLockBaseAddress(pb, 0ULL);
        uint8_t *p = (uint8_t *)CVPixelBufferGetBaseAddress(pb);
        size_t bpr = CVPixelBufferGetBytesPerRow(pb);
        for (size_t y = 0U; y < 48U; ++y) {
            for (size_t x = 0U; x < 64U; ++x) {
                p[y * bpr + x * 4U + 0U] = exp_b[f];
                p[y * bpr + x * 4U + 1U] = 160U;
                p[y * bpr + x * 4U + 2U] = exp_r[f];
                p[y * bpr + x * 4U + 3U] = 255U;
            }
        }
        CVPixelBufferUnlockBaseAddress(pb, 0ULL);
        CMTime pts = {f, 30, 1U, 0};
        uint8_t appended = ((uint8_t(*)(id, SEL, void *, CMTime))objc_msgSend)(
            adaptor, sel_registerName("appendPixelBuffer:withPresentationTime:"), pb, pts);
        CFRelease(pb);
        if (!appended) return 44;
    }
    ((void(*)(id, SEL))objc_msgSend)(input, sel_registerName("markAsFinished"));
    static volatile int done = 0;
    ((void(*)(id, SEL, void (^)(void)))objc_msgSend)(
        writer, sel_registerName("finishWritingWithCompletionHandler:"), ^{ done = 1; });
    for (int k = 0; k < 50 && !done; ++k) usleep(10000U);
    long wst = ((long(*)(id, SEL))objc_msgSend)(writer, sel_registerName("status"));
    if (!done || wst != 2L) return 45;

    id asset = ((id(*)(id, SEL, id, id))objc_msgSend)(
        objc_getClass("AVURLAsset"), sel_registerName("URLAssetWithURL:options:"), url, 0);
    id tracks = ((id(*)(id, SEL, id))objc_msgSend)(asset, sel_registerName("tracksWithMediaType:"), nsstr("vide"));
    unsigned long ntracks = tracks ? ((unsigned long(*)(id, SEL))objc_msgSend)(tracks, sel_registerName("count")) : 0UL;
    if (ntracks < 1UL) return 46;
    id track = ((id(*)(id, SEL, unsigned long))objc_msgSend)(tracks, sel_registerName("objectAtIndex:"), 0UL);
    id rerr = 0;
    id reader = ((id(*)(id, SEL, id, id *))objc_msgSend)(
        objc_getClass("AVAssetReader"), sel_registerName("assetReaderWithAsset:error:"), asset, &rerr);
    id out = ((id(*)(id, SEL, id, id))objc_msgSend)(
        objc_getClass("AVAssetReaderTrackOutput"),
        sel_registerName("assetReaderTrackOutputWithTrack:outputSettings:"), track, pattrs);
    ((void(*)(id, SEL, id))objc_msgSend)(reader, sel_registerName("addOutput:"), out);
    if (!((uint8_t(*)(id, SEL))objc_msgSend)(reader, sel_registerName("startReading")) || rerr) return 47;

    int frames_read = 0;
    for (;;) {
        void *sb = ((void *(*)(id, SEL))objc_msgSend)(out, sel_registerName("copyNextSampleBuffer"));
        if (!sb) break;
        void *ib = CMSampleBufferGetImageBuffer(sb);
        if (!ib || frames_read >= 3) {
            CFRelease(sb);
            return 48;
        }
        CVPixelBufferLockBaseAddress(ib, 1ULL);
        const uint8_t *p = (const uint8_t *)CVPixelBufferGetBaseAddress(ib);
        size_t bpr = CVPixelBufferGetBytesPerRow(ib);
        const uint8_t *mid = p + 24U * bpr + 32U * 4U;
        int db = (int)mid[0] - (int)exp_b[frames_read];
        int dg = (int)mid[1] - 160;
        int dr = (int)mid[2] - (int)exp_r[frames_read];
        CVPixelBufferUnlockBaseAddress(ib, 1ULL);
        CFRelease(sb);
        if (db < -10 || db > 10 || dg < -10 || dg > 10 || dr < -10 || dr > 10) return 49;
        ++frames_read;
    }
    if (frames_read != 3) return 50;

    objc_autoreleasePoolPop(pool);
    puts("stock avfoundation media ok");
    return 43;
}
