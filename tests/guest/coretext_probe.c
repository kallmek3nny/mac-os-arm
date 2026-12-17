typedef struct { double x, y, w, h; } Rect;
typedef const void *CFTypeRef;

extern void *CGDataProviderCreateWithFilename(const char *);
extern void CGDataProviderRelease(void *);
extern void *CGFontCreateWithDataProvider(void *);
extern void CGFontRelease(void *);
extern void *CTFontCreateWithGraphicsFont(void *, double, const void *, const void *);
extern void *CFStringCreateWithCString(const void *, const char *, unsigned int);
extern void *CFDictionaryCreate(const void *, const void **, const void **, long, const void *, const void *);
extern void *CFAttributedStringCreate(const void *, const void *, const void *);
extern void *CTLineCreateWithAttributedString(const void *);
extern void CTLineDraw(const void *, void *);
extern double CTLineGetTypographicBounds(const void *, double *, double *, double *);
extern void CFRelease(CFTypeRef);
extern const void *kCTFontAttributeName;
extern const void *kCTForegroundColorAttributeName;
extern const char kCFTypeDictionaryKeyCallBacks[];
extern const char kCFTypeDictionaryValueCallBacks[];
extern void *CGColorSpaceCreateDeviceRGB(void);
extern void CGColorSpaceRelease(void *);
extern void *CGColorCreate(void *, const double *);
extern void CGColorRelease(void *);
extern void *CGBitmapContextCreate(void *, unsigned long, unsigned long, unsigned long, unsigned long, void *, unsigned int);
extern void CGContextSetRGBFillColor(void *, double, double, double, double);
extern void CGContextFillRect(void *, Rect);
extern void CGContextSetTextPosition(void *, double, double);
extern void CGContextSetShouldSmoothFonts(void *, signed char);
extern void CGContextSetAllowsFontSmoothing(void *, signed char);
extern void CGContextRelease(void *);
extern int puts(const char *);

static unsigned char pixels[256 * 64 * 4];

int main(void) {
    void *prov = CGDataProviderCreateWithFilename("/font.ttf");
    if (!prov) return 1;
    void *cgfont = CGFontCreateWithDataProvider(prov);
    CGDataProviderRelease(prov);
    if (!cgfont) return 2;
    void *ctfont = CTFontCreateWithGraphicsFont(cgfont, 28.0, 0, 0);
    CGFontRelease(cgfont);
    if (!ctfont) return 3;

    void *cs = CGColorSpaceCreateDeviceRGB();
    void *ctx = CGBitmapContextCreate(pixels, 256, 64, 8, 256 * 4, cs, 0x4001);
    CGContextSetAllowsFontSmoothing(ctx, 0);
    CGContextSetShouldSmoothFonts(ctx, 0);
    CGContextSetRGBFillColor(ctx, 0.08, 0.1, 0.16, 1.0);
    CGContextFillRect(ctx, (Rect){0, 0, 256, 64});
    double white[4] = {1.0, 1.0, 1.0, 1.0};
    void *fg = CGColorCreate(cs, white);

    void *text = CFStringCreateWithCString(0, "macOS 27 x64", 0x08000100);
    const void *keys[2] = {kCTFontAttributeName, kCTForegroundColorAttributeName};
    const void *vals[2] = {ctfont, fg};
    void *attrs = CFDictionaryCreate(0, keys, vals, 2, kCFTypeDictionaryKeyCallBacks, kCFTypeDictionaryValueCallBacks);
    void *astr = CFAttributedStringCreate(0, text, attrs);
    void *line = CTLineCreateWithAttributedString(astr);
    if (!line) return 4;

    double ascent = 0.0, descent = 0.0, leading = 0.0;
    double width = CTLineGetTypographicBounds(line, &ascent, &descent, &leading);
    if (width < 50.0 || ascent < 10.0) return 5;
    CGContextSetTextPosition(ctx, 16.0, 20.0);
    CTLineDraw(line, ctx);

    CFRelease(line);
    CFRelease(astr);
    CFRelease(attrs);
    CFRelease(text);
    CFRelease(ctfont);
    CGColorRelease(fg);
    CGContextRelease(ctx);
    CGColorSpaceRelease(cs);

    unsigned lit = 0;
    for (unsigned i = 0; i < 256 * 64; ++i) {
        if (pixels[i * 4] > 200 && pixels[i * 4 + 1] > 200 && pixels[i * 4 + 2] > 200) ++lit;
    }
    if (lit < 200) return 6;
    return puts("stock CoreText") < 0 ? 7 : 43;
}
