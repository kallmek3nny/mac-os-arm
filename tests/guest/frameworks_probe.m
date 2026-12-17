typedef struct { double x, y, w, h; } Rect;
typedef struct { unsigned long loc, len; } Range;

extern int puts(const char *);
extern void free(void *);
extern char *strstr(const char *, const char *);
extern int memcmp(const void *, const void *, unsigned long);

// CommonCrypto
extern unsigned char *CC_SHA256(const void *, unsigned int, unsigned char *);
// libz
extern int compress2(unsigned char *, unsigned long *, const unsigned char *, unsigned long, int);
extern int uncompress(unsigned char *, unsigned long *, const unsigned char *, unsigned long);
// libcompression (LZFSE = 0x801)
extern unsigned long compression_encode_buffer(unsigned char *, unsigned long, const unsigned char *, unsigned long, void *, int);
extern unsigned long compression_decode_buffer(unsigned char *, unsigned long, const unsigned char *, unsigned long, void *, int);
// libxml2
extern void *xmlReadMemory(const char *, int, const char *, const char *, int);
extern void *xmlDocGetRootElement(void *);
extern void xmlFreeDoc(void *);
// Accelerate vDSP
extern void vDSP_vadd(const float *, long, const float *, long, float *, long, unsigned long);
extern void vDSP_dotpr(const float *, long, const float *, long, float *, unsigned long);
// libswiftCore
extern char *swift_demangle(const char *, unsigned long, char *, unsigned long *, unsigned int);
// CoreFoundation RunLoop
extern void *CFRunLoopGetCurrent(void);
extern void *CFRunLoopTimerCreate(const void *, double, double, unsigned long, long, void (*)(void *, void *), void *);
extern void CFRunLoopAddTimer(void *, void *, const void *);
extern void CFRunLoopRunInMode(const void *, double, signed char);
extern void CFRunLoopStop(void *);
extern void CFRelease(const void *);
extern double CFAbsoluteTimeGetCurrent(void);
extern const void *kCFRunLoopDefaultMode;
// CoreGraphics + ImageIO + QuartzCore
extern void *CGColorSpaceCreateDeviceRGB(void);
extern void CGColorSpaceRelease(void *);
extern void *CGBitmapContextCreate(void *, unsigned long, unsigned long, unsigned long, unsigned long, void *, unsigned int);
extern void *CGBitmapContextCreateImage(void *);
extern void CGContextRelease(void *);
extern void CGImageRelease(void *);
extern unsigned long CGImageGetWidth(void *);
extern unsigned long CGImageGetHeight(void *);
extern void *CFDataCreateMutable(const void *, long);
extern long CFDataGetLength(const void *);
extern void *CGImageDestinationCreateWithData(void *, const void *, unsigned long, const void *);
extern void CGImageDestinationAddImage(void *, void *, const void *);
extern signed char CGImageDestinationFinalize(void *);
extern void *CGImageSourceCreateWithData(const void *, const void *);
extern void *CGImageSourceCreateImageAtIndex(void *, unsigned long, const void *);
extern void *CFStringCreateWithCString(const void *, const char *, unsigned int);

@interface NSObject
+ (instancetype)new;
@end
@interface NSString : NSObject
- (unsigned long)length;
@end
@interface NSRegularExpression : NSObject
+ (instancetype)regularExpressionWithPattern:(NSString *)pat options:(unsigned long)opt error:(id *)err;
- (unsigned long)numberOfMatchesInString:(NSString *)s options:(unsigned long)opt range:(Range)r;
@end
@interface NSCondition : NSObject
- (void)lock;
- (void)unlock;
- (void)wait;
- (void)signal;
@end
@interface NSThread : NSObject
+ (void)detachNewThreadWithBlock:(void (^)(void))block;
@end
@interface CALayer : NSObject
+ (instancetype)layer;
- (void)setBounds:(Rect)r;
- (void)setBackgroundColor:(void *)c;
- (void)renderInContext:(void *)ctx;
@end
@interface NSApplication : NSObject
+ (instancetype)sharedApplication;
@end
extern void *CGColorCreate(void *, const double *);
extern void CGColorRelease(void *);

static volatile int rl_fired;
static void on_rl_timer(void *t, void *info) {
    (void)t;
    (void)info;
    rl_fired = 1;
    CFRunLoopStop(CFRunLoopGetCurrent());
}

static unsigned char fb[16 * 16 * 4];

int main(void) {
    // 1) CommonCrypto SHA-256("abc") -> ba7816bf...
    unsigned char digest[32] = {0};
    CC_SHA256("abc", 3, digest);
    if (digest[0] != 0xba || digest[1] != 0x78 || digest[2] != 0x16 || digest[3] != 0xbf) return 1;

    // 2) zlib compress2 + uncompress
    const unsigned char src[] = "macOS 27 ARM64 on Windows x64! macOS 27 ARM64 on Windows x64!";
    unsigned char zbuf[256] = {0}, zout[256] = {0};
    unsigned long zlen = sizeof(zbuf), ulen = sizeof(zout);
    if (compress2(zbuf, &zlen, src, sizeof(src) - 1, 6) != 0) return 2;
    if (uncompress(zout, &ulen, zbuf, zlen) != 0 || ulen != sizeof(src) - 1 || memcmp(zout, src, ulen) != 0) return 3;

    // 3) libcompression LZFSE
    unsigned char lbuf[256] = {0}, lout[256] = {0};
    unsigned long clen = compression_encode_buffer(lbuf, sizeof(lbuf), src, sizeof(src) - 1, 0, 0x801);
    if (clen == 0) return 4;
    unsigned long dlen = compression_decode_buffer(lout, sizeof(lout), lbuf, clen, 0, 0x801);
    if (dlen != sizeof(src) - 1 || memcmp(lout, src, dlen) != 0) return 5;

    // 4) libxml2 DOM parse
    const char *xml = "<mac os='27'><arch>arm64</arch></mac>";
    void *doc = xmlReadMemory(xml, 37, "test.xml", 0, 0);
    if (!doc || !xmlDocGetRootElement(doc)) return 6;
    xmlFreeDoc(doc);

    // 5) Accelerate vDSP SIMD
    float a[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    float b[8] = {8, 7, 6, 5, 4, 3, 2, 1};
    float c[8] = {0};
    vDSP_vadd(a, 1, b, 1, c, 1, 8);
    float dot = 0.0f;
    vDSP_dotpr(a, 1, b, 1, &dot, 8);
    if (c[0] != 9.0f || dot != 120.0f) return 7;

    // 6) libswiftCore demangler
    char *dem = swift_demangle("$sSi", 4, 0, 0, 0);
    if (!dem || !strstr(dem, "Swift.Int")) return 8;
    free(dem);

    // 7) CoreFoundation CFRunLoop + CFRunLoopTimer
    void *rl = CFRunLoopGetCurrent();
    void *timer = CFRunLoopTimerCreate(0, CFAbsoluteTimeGetCurrent() + 0.005, 0.0, 0, 0, on_rl_timer, 0);
    CFRunLoopAddTimer(rl, timer, kCFRunLoopDefaultMode);
    CFRunLoopRunInMode(kCFRunLoopDefaultMode, 1.0, 0);
    CFRelease(timer);
    if (!rl_fired) return 9;

    // 8) Foundation NSRegularExpression + NSCondition + NSThread + QuartzCore CALayer + ImageIO JPEG + AppKit NSApplication
    @autoreleasepool {
        id err = 0;
        NSRegularExpression *re = [NSRegularExpression regularExpressionWithPattern:@"[a-z]+[0-9]+" options:0 error:&err];
        NSString *txt = @"arm64 x64 mac27";
        if ([re numberOfMatchesInString:txt options:0 range:(Range){0, [txt length]}] != 3) return 10;

        NSCondition *cond = [NSCondition new];
        __block int ready = 0;
        [NSThread detachNewThreadWithBlock:^{
            [cond lock];
            ready = 1;
            [cond signal];
            [cond unlock];
        }];
        [cond lock];
        while (!ready) [cond wait];
        [cond unlock];

        void *cs = CGColorSpaceCreateDeviceRGB();
        void *ctx = CGBitmapContextCreate(fb, 16, 16, 8, 16 * 4, cs, 0x4001);
        double green[4] = {0.0, 1.0, 0.0, 1.0};
        void *col = CGColorCreate(cs, green);
        CALayer *layer = [CALayer layer];
        [layer setBounds:(Rect){0, 0, 16, 16}];
        [layer setBackgroundColor:col];
        [layer renderInContext:ctx];
        CGColorRelease(col);
        if (fb[1] < 240 || fb[0] > 15) return 11;

        void *img = CGBitmapContextCreateImage(ctx);
        void *data = CFDataCreateMutable(0, 0);
        void *uti = CFStringCreateWithCString(0, "public.jpeg", 0x08000100);
        void *dst = CGImageDestinationCreateWithData(data, uti, 1, 0);
        CGImageDestinationAddImage(dst, img, 0);
        if (!CGImageDestinationFinalize(dst) || CFDataGetLength(data) < 100) return 12;
        void *src_img = CGImageSourceCreateWithData(data, 0);
        void *decoded = CGImageSourceCreateImageAtIndex(src_img, 0, 0);
        if (!decoded || CGImageGetWidth(decoded) != 16 || CGImageGetHeight(decoded) != 16) return 13;
        CGImageRelease(decoded);
        CFRelease(src_img);
        CFRelease(dst);
        CFRelease(uti);
        CFRelease(data);
        CGImageRelease(img);
        CGContextRelease(ctx);
        CGColorSpaceRelease(cs);

        if (![NSApplication sharedApplication]) return 14;
    }

    return puts("stock frameworks") < 0 ? 15 : 43;
}
