#include <stddef.h>
#include <stdint.h>

typedef void *id;
typedef void *SEL;
typedef void *Class;
typedef const void *CFTypeRef;
typedef struct { double x, y; } CGPoint;
typedef struct { double width, height; } CGSize;
typedef struct { CGPoint origin; CGSize size; } CGRect;

extern Class objc_getClass(const char *);
extern SEL sel_registerName(const char *);
extern id objc_msgSend(id, SEL, ...);
extern void *objc_autoreleasePoolPush(void);
extern void objc_autoreleasePoolPop(void *);

extern void *CFDataCreateMutable(CFTypeRef, long);
extern long CFDataGetLength(void *);
extern void *CGDataConsumerCreateWithCFData(void *);
extern void CGDataConsumerRelease(void *);
extern void *CGPDFContextCreate(void *, const CGRect *, CFTypeRef);
extern void CGPDFContextBeginPage(void *, CFTypeRef);
extern void CGPDFContextEndPage(void *);
extern void CGPDFContextClose(void *);
extern void CGContextRelease(void *);
extern void CGContextSetRGBFillColor(void *, double, double, double, double);
extern void CGContextFillRect(void *, CGRect);
extern void CGContextSetTextPosition(void *, double, double);
extern void *CTFontCreateUIFontForLanguage(unsigned int, double, CFTypeRef);
extern void *CFStringCreateWithCString(CFTypeRef, const char *, unsigned int);
extern void *CFDictionaryCreate(CFTypeRef, const void **, const void **, long, const void *, const void *);
extern void *CFAttributedStringCreate(CFTypeRef, CFTypeRef, CFTypeRef);
extern void *CTLineCreateWithAttributedString(CFTypeRef);
extern void CTLineDraw(void *, void *);
extern void CFRelease(CFTypeRef);
extern const void *kCTFontAttributeName;
extern const char kCFTypeDictionaryKeyCallBacks[];
extern const char kCFTypeDictionaryValueCallBacks[];

extern int puts(const char *);
extern int fflush(void *);
extern char *strstr(const char *, const char *);

static id make_str(const char *s) {
    return ((id (*)(id, SEL, const char *))objc_msgSend)(
        (id)objc_getClass("NSString"), sel_registerName("stringWithUTF8String:"), s);
}

static void draw_pdf_text(void *ctx, const char *s, unsigned int ui_font, double size, double x, double y) {
    void *font = CTFontCreateUIFontForLanguage(ui_font, size, 0);
    void *txt = CFStringCreateWithCString(0, s, 0x08000100);
    const void *ks[1] = {kCTFontAttributeName};
    const void *vs[1] = {font};
    void *attrs = CFDictionaryCreate(0, ks, vs, 1, kCFTypeDictionaryKeyCallBacks, kCFTypeDictionaryValueCallBacks);
    void *astr = CFAttributedStringCreate(0, txt, attrs);
    void *line = CTLineCreateWithAttributedString(astr);
    CGContextSetTextPosition(ctx, x, y);
    CTLineDraw(line, ctx);
    CFRelease(line);
    CFRelease(astr);
    CFRelease(attrs);
    CFRelease(txt);
    CFRelease(font);
}

int main(void) {
    void *pool = objc_autoreleasePoolPush();

    // 1. Generate a 2-page vector + CoreText PDF in memory using CoreGraphics CGPDFContext.
    void *pdfData = CFDataCreateMutable(0, 0);
    void *cons = CGDataConsumerCreateWithCFData(pdfData);
    CGRect media = {{0.0, 0.0}, {400.0, 260.0}};
    void *ctx = CGPDFContextCreate(cons, &media, 0);
    CGDataConsumerRelease(cons);
    if (!ctx) return 1;

    // Page 1: blue header, bold title, subtitle, emerald green vector card
    CGPDFContextBeginPage(ctx, 0);
    CGContextSetRGBFillColor(ctx, 0.97, 0.98, 1.0, 1.0);
    CGContextFillRect(ctx, media);
    CGContextSetRGBFillColor(ctx, 0.12, 0.38, 0.85, 1.0);
    CGContextFillRect(ctx, (CGRect){{20.0, 188.0}, {360.0, 52.0}});
    CGContextSetRGBFillColor(ctx, 0.10, 0.68, 0.35, 1.0);
    CGContextFillRect(ctx, (CGRect){{20.0, 24.0}, {180.0, 62.0}});
    CGContextSetRGBFillColor(ctx, 0.08, 0.10, 0.16, 1.0);
    draw_pdf_text(ctx, "macOS 27 PDFKit", 3, 22.0, 28.0, 134.0);
    draw_pdf_text(ctx, "Vector + CoreText + IOSurface Tile", 2, 13.0, 28.0, 108.0);
    CGPDFContextEndPage(ctx);

    // Page 2: searchable text page
    CGPDFContextBeginPage(ctx, 0);
    CGContextSetRGBFillColor(ctx, 1.0, 0.98, 0.95, 1.0);
    CGContextFillRect(ctx, media);
    CGContextSetRGBFillColor(ctx, 0.92, 0.45, 0.12, 1.0);
    CGContextFillRect(ctx, (CGRect){{20.0, 188.0}, {360.0, 52.0}});
    CGContextSetRGBFillColor(ctx, 0.10, 0.10, 0.12, 1.0);
    draw_pdf_text(ctx, "Page 2 Searchable Content", 3, 18.0, 28.0, 130.0);
    CGPDFContextEndPage(ctx);

    CGPDFContextClose(ctx);
    CGContextRelease(ctx);
    if (CFDataGetLength(pdfData) < 1000) return 2;

    // 2. Parse with stock PDFDocument, verify page count, text extraction, and full-text search.
    id doc = ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("PDFDocument"), sel_registerName("alloc"));
    doc = ((id (*)(id, SEL, id))objc_msgSend)(doc, sel_registerName("initWithData:"), (id)pdfData);
    if (!doc) return 3;
    long pages = ((long (*)(id, SEL))objc_msgSend)(doc, sel_registerName("pageCount"));
    if (pages != 2) return 4;
    id extracted = ((id (*)(id, SEL))objc_msgSend)(doc, sel_registerName("string"));
    const char *es = extracted ? ((const char *(*)(id, SEL))objc_msgSend)(extracted, sel_registerName("UTF8String")) : 0;
    if (!es || !strstr(es, "macOS 27 PDFKit") || !strstr(es, "Searchable")) return 5;
    id hits = ((id (*)(id, SEL, id, unsigned long))objc_msgSend)(
        doc, sel_registerName("findString:withOptions:"), make_str("Searchable"), 0UL);
    unsigned long hitCount = hits ? ((unsigned long (*)(id, SEL))objc_msgSend)(hits, sel_registerName("count")) : 0UL;
    if (hitCount < 1UL) return 6;

    // 3. Present inside unmodified AppKit NSWindow + PDFView (autoScales + background PDFTilePool IOSurface).
    id app = ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSApplication"), sel_registerName("sharedApplication"));
    ((signed char (*)(id, SEL, long))objc_msgSend)(app, sel_registerName("setActivationPolicy:"), 0L);

    id win = ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSWindow"), sel_registerName("alloc"));
    CGRect fr = {{60.0, 60.0}, {460.0, 320.0}};
    win = ((id (*)(id, SEL, CGRect, unsigned long, unsigned long, signed char))objc_msgSend)(
        win, sel_registerName("initWithContentRect:styleMask:backing:defer:"), fr, 15UL, 2UL, 0);
    ((void (*)(id, SEL, id))objc_msgSend)(win, sel_registerName("setTitle:"), make_str("PDFKit macOS 27"));

    id pv = ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("PDFView"), sel_registerName("alloc"));
    CGRect pfr = {{0.0, 0.0}, {460.0, 320.0}};
    pv = ((id (*)(id, SEL, CGRect))objc_msgSend)(pv, sel_registerName("initWithFrame:"), pfr);
    if (!pv) return 7;
    ((void (*)(id, SEL, id))objc_msgSend)(pv, sel_registerName("setDocument:"), doc);
    ((void (*)(id, SEL, signed char))objc_msgSend)(pv, sel_registerName("setAutoScales:"), 1);
    ((void (*)(id, SEL, long))objc_msgSend)(pv, sel_registerName("setDisplayMode:"), 0L /* SinglePage */);

    id cv = ((id (*)(id, SEL))objc_msgSend)(win, sel_registerName("contentView"));
    ((void (*)(id, SEL, id))objc_msgSend)(cv, sel_registerName("addSubview:"), pv);
    ((void (*)(id, SEL, id))objc_msgSend)(win, sel_registerName("makeKeyAndOrderFront:"), 0);
    ((void (*)(id, SEL, signed char))objc_msgSend)(app, sel_registerName("activateIgnoringOtherApps:"), 1);
    ((void (*)(id, SEL))objc_msgSend)(win, sel_registerName("display"));
    ((void (*)(id, SEL))objc_msgSend)((id)objc_getClass("CATransaction"), sel_registerName("flush"));

    // Pump runloop briefly so PDFTilePool renders page 1 into its IOSurface tile and commits via CARenderServer.
    id rl = ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSRunLoop"), sel_registerName("currentRunLoop"));
    id mode = make_str("kCFRunLoopDefaultMode");
    for (int i = 0; i < 12; ++i) {
        id dt = ((id (*)(id, SEL, double))objc_msgSend)((id)objc_getClass("NSDate"), sel_registerName("dateWithTimeIntervalSinceNow:"), 0.04);
        ((void (*)(id, SEL, id, id))objc_msgSend)(rl, sel_registerName("runMode:beforeDate:"), mode, dt);
    }
    ((void (*)(id, SEL))objc_msgSend)(win, sel_registerName("display"));
    ((void (*)(id, SEL))objc_msgSend)((id)objc_getClass("CATransaction"), sel_registerName("flush"));

    CFRelease(pdfData);
    objc_autoreleasePoolPop(pool);
    puts("stock pdfkit ok");
    fflush(0);
    return 43;
}
