#include <stddef.h>
#include <stdint.h>

typedef void *id;
typedef void *SEL;
typedef void *Class;
typedef void *IMP;
typedef struct { double x, y; } CGPoint;
typedef struct { double width, height; } CGSize;
typedef struct { CGPoint origin; CGSize size; } CGRect;

extern Class objc_getClass(const char *);
extern Class objc_allocateClassPair(Class, const char *, unsigned long);
extern void objc_registerClassPair(Class);
extern signed char class_addMethod(Class, SEL, IMP, const char *);
extern SEL sel_registerName(const char *);
extern id objc_msgSend(id, SEL, ...);
extern void *objc_autoreleasePoolPush(void);
extern void objc_autoreleasePoolPop(void *);

extern void *CGDataProviderCreateWithFilename(const char *);
extern void CGDataProviderRelease(void *);
extern void *CGFontCreateWithDataProvider(void *);
extern void CGFontRelease(void *);
extern void *CTFontCreateWithGraphicsFont(void *, double, const void *, void *);
extern void CGContextSetRGBFillColor(void *, double, double, double, double);
extern void CGContextFillRect(void *, CGRect);

extern int puts(const char *);
extern int fflush(void *);

static id g_app = 0;
static id g_win = 0;
static id g_banner = 0;
static id g_btn = 0;
static id g_tf = 0;
static int g_clicks = 0;
static int g_banner_draws = 0;
static char g_typed[16];
static int g_typed_len = 0;
static unsigned short g_keycodes[16];
static int g_scroll_events = 0;
static double g_scroll_dy_sum = 0.0;

static id make_str(const char *s) {
    return ((id (*)(id, SEL, const char *))objc_msgSend)(
        (id)objc_getClass("NSString"), sel_registerName("stringWithUTF8String:"), s);
}

static id load_font(const char *path, double size) {
    void *prov = CGDataProviderCreateWithFilename(path);
    if (!prov) return 0;
    void *cgf = CGFontCreateWithDataProvider(prov);
    CGDataProviderRelease(prov);
    if (!cgf) return 0;
    void *ctf = CTFontCreateWithGraphicsFont(cgf, size, 0, 0);
    CGFontRelease(cgf);
    return (id)ctf;
}

static void banner_draw_rect(id self, SEL _cmd, CGRect dirty) {
    (void)self;
    (void)_cmd;
    (void)dirty;
    ++g_banner_draws;
    id gfx = ((id (*)(id, SEL))objc_msgSend)(
        (id)objc_getClass("NSGraphicsContext"), sel_registerName("currentContext"));
    void *cg = gfx ? ((void *(*)(id, SEL))objc_msgSend)(gfx, sel_registerName("CGContext")) : 0;
    if (cg) {
        CGRect bounds = ((CGRect (*)(id, SEL))objc_msgSend)(self, sel_registerName("bounds"));
        if (g_clicks > 0) {
            CGContextSetRGBFillColor(cg, 0.14, 0.71, 0.39, 1.0); // emerald green after click
            CGContextFillRect(cg, bounds);
            CGContextSetRGBFillColor(cg, 0.08, 0.49, 0.26, 1.0); // accent footer stripe
            CGRect stripe = {{0.0, 0.0}, {bounds.size.width, 8.0}};
            CGContextFillRect(cg, stripe);
            CGContextSetRGBFillColor(cg, 0.96, 0.99, 0.97, 1.0); // status indicator badge
            CGRect badge = {{16.0, 22.0}, {20.0, 20.0}};
            CGContextFillRect(cg, badge);
        } else {
            CGContextSetRGBFillColor(cg, 0.17, 0.47, 0.89, 1.0); // macOS blue before click
            CGContextFillRect(cg, bounds);
            CGContextSetRGBFillColor(cg, 0.10, 0.31, 0.68, 1.0);
            CGRect stripe = {{0.0, 0.0}, {bounds.size.width, 8.0}};
            CGContextFillRect(cg, stripe);
        }
    }
}

static signed char banner_accepts_first_responder(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    return 1;
}

static void banner_key_down(id self, SEL _cmd, id event) {
    (void)self;
    (void)_cmd;
    if (!event) return;
    unsigned short kc = ((unsigned short (*)(id, SEL))objc_msgSend)(event, sel_registerName("keyCode"));
    id chars = ((id (*)(id, SEL))objc_msgSend)(event, sel_registerName("characters"));
    const char *utf8 = chars ? ((const char *(*)(id, SEL))objc_msgSend)(chars, sel_registerName("UTF8String")) : 0;
    if (utf8 && utf8[0] && g_typed_len < 15) {
        g_keycodes[g_typed_len] = kc;
        g_typed[g_typed_len++] = utf8[0];
        g_typed[g_typed_len] = '\0';
        if (g_tf) {
            ((void (*)(id, SEL, id))objc_msgSend)(g_tf, sel_registerName("setStringValue:"), make_str(g_typed));
        }
    }
}

static void banner_scroll_wheel(id self, SEL _cmd, id event) {
    (void)self;
    (void)_cmd;
    if (!event) return;
    double dy = ((double (*)(id, SEL))objc_msgSend)(event, sel_registerName("scrollingDeltaY"));
    g_scroll_dy_sum += dy;
    ++g_scroll_events;
}

static void on_button_click(id self, SEL _cmd, id sender) {
    (void)self;
    (void)_cmd;
    (void)sender;
    ++g_clicks;
    ((void (*)(id, SEL, id))objc_msgSend)(g_btn, sel_registerName("setTitle:"), make_str("Clicked!"));
    ((void (*)(id, SEL, signed char))objc_msgSend)(g_banner, sel_registerName("setNeedsDisplay:"), 1);
    ((void (*)(id, SEL))objc_msgSend)(g_win, sel_registerName("displayIfNeeded"));
    ((void (*)(id, SEL))objc_msgSend)((id)objc_getClass("CATransaction"), sel_registerName("flush"));
    ((void (*)(id, SEL, id))objc_msgSend)(g_app, sel_registerName("stop:"), 0);
}

int main(void) {
    void *pool = objc_autoreleasePoolPush();

    Class bannerCls = objc_allocateClassPair(objc_getClass("NSView"), "ProbeStatusBannerView", 0);
    class_addMethod(bannerCls, sel_registerName("drawRect:"), (IMP)banner_draw_rect, "v@:{CGRect={CGPoint=dd}{CGSize=dd}}");
    class_addMethod(bannerCls, sel_registerName("acceptsFirstResponder"), (IMP)banner_accepts_first_responder, "c@:");
    class_addMethod(bannerCls, sel_registerName("keyDown:"), (IMP)banner_key_down, "v@:@");
    class_addMethod(bannerCls, sel_registerName("scrollWheel:"), (IMP)banner_scroll_wheel, "v@:@");
    objc_registerClassPair(bannerCls);

    Class targetCls = objc_allocateClassPair(objc_getClass("NSObject"), "ProbeButtonTarget", 0);
    class_addMethod(targetCls, sel_registerName("onButtonClick:"), (IMP)on_button_click, "v@:@");
    objc_registerClassPair(targetCls);
    id target = ((id (*)(id, SEL))objc_msgSend)((id)targetCls, sel_registerName("new"));

    g_app = ((id (*)(id, SEL))objc_msgSend)(
        (id)objc_getClass("NSApplication"), sel_registerName("sharedApplication"));
    ((signed char (*)(id, SEL, long))objc_msgSend)(g_app, sel_registerName("setActivationPolicy:"), 0L);

    g_win = ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSWindow"), sel_registerName("alloc"));
    CGRect frame = {{100.0, 100.0}, {420.0, 260.0}};
    g_win = ((id (*)(id, SEL, CGRect, unsigned long, unsigned long, signed char))objc_msgSend)(
        g_win, sel_registerName("initWithContentRect:styleMask:backing:defer:"), frame, 15UL, 2UL, 0);
    ((void (*)(id, SEL, id))objc_msgSend)(g_win, sel_registerName("setTitle:"), make_str("macOS 27 AppKit"));

    id cv = ((id (*)(id, SEL))objc_msgSend)(g_win, sel_registerName("contentView"));
    id font = load_font("/System/Library/Fonts/Arial.ttf", 13.0);

    g_banner = ((id (*)(id, SEL))objc_msgSend)((id)bannerCls, sel_registerName("alloc"));
    CGRect bannerRect = {{24.0, 168.0}, {372.0, 64.0}};
    g_banner = ((id (*)(id, SEL, CGRect))objc_msgSend)(g_banner, sel_registerName("initWithFrame:"), bannerRect);
    ((void (*)(id, SEL, signed char))objc_msgSend)(g_banner, sel_registerName("setWantsLayer:"), 1);
    ((void (*)(id, SEL, id))objc_msgSend)(cv, sel_registerName("addSubview:"), g_banner);

    g_btn = ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSButton"), sel_registerName("alloc"));
    CGRect btnRect = {{120.0, 100.0}, {180.0, 36.0}};
    g_btn = ((id (*)(id, SEL, CGRect))objc_msgSend)(g_btn, sel_registerName("initWithFrame:"), btnRect);
    ((void (*)(id, SEL, id))objc_msgSend)(g_btn, sel_registerName("setTitle:"), make_str("Click Me"));
    if (font) ((void (*)(id, SEL, id))objc_msgSend)(g_btn, sel_registerName("setFont:"), font);
    ((void (*)(id, SEL, id))objc_msgSend)(g_btn, sel_registerName("setTarget:"), target);
    ((void (*)(id, SEL, SEL))objc_msgSend)(g_btn, sel_registerName("setAction:"), sel_registerName("onButtonClick:"));
    ((void (*)(id, SEL, id))objc_msgSend)(cv, sel_registerName("addSubview:"), g_btn);

    g_tf = ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSTextField"), sel_registerName("alloc"));
    CGRect tfRect = {{120.0, 44.0}, {180.0, 24.0}};
    g_tf = ((id (*)(id, SEL, CGRect))objc_msgSend)(g_tf, sel_registerName("initWithFrame:"), tfRect);
    ((void (*)(id, SEL, signed char))objc_msgSend)(g_tf, sel_registerName("setEditable:"), 1);
    ((void (*)(id, SEL, signed char))objc_msgSend)(g_tf, sel_registerName("setSelectable:"), 1);
    ((void (*)(id, SEL, id))objc_msgSend)(g_tf, sel_registerName("setStringValue:"), make_str(""));
    if (font) ((void (*)(id, SEL, id))objc_msgSend)(g_tf, sel_registerName("setFont:"), font);
    ((void (*)(id, SEL, id))objc_msgSend)(cv, sel_registerName("addSubview:"), g_tf);

    ((void (*)(id, SEL, id))objc_msgSend)(g_win, sel_registerName("makeKeyAndOrderFront:"), 0);
    ((signed char (*)(id, SEL, id))objc_msgSend)(g_win, sel_registerName("makeFirstResponder:"), g_banner);
    ((void (*)(id, SEL))objc_msgSend)(g_win, sel_registerName("display"));
    ((void (*)(id, SEL))objc_msgSend)((id)objc_getClass("CATransaction"), sel_registerName("flush"));

    // Standard unmodified AppKit event loop: host keyboard, scroll and mouse events
    // enter via SkyLight _CGSSnarfAndDispatchDatagrams -> HIToolbox -> NSEvent -> NSView/NSTextField/NSButton.
    ((void (*)(id, SEL))objc_msgSend)(g_app, sel_registerName("run"));

    id tfStr = ((id (*)(id, SEL))objc_msgSend)(g_tf, sel_registerName("stringValue"));
    const char *tfUtf8 = tfStr ? ((const char *(*)(id, SEL))objc_msgSend)(tfStr, sel_registerName("UTF8String")) : 0;
    int tf_ok = tfUtf8 && tfUtf8[0] == 'h' && tfUtf8[1] == 'i' && tfUtf8[2] == '\0';

    if (g_clicks == 1 && g_banner_draws >= 2 && tf_ok &&
        g_typed_len == 2 && g_keycodes[0] == 0x04 && g_keycodes[1] == 0x22 &&
        g_scroll_events >= 1 && g_scroll_dy_sum != 0.0) {
        puts("unmodified appkit ok");
        fflush(0);
        objc_autoreleasePoolPop(pool);
        return 43;
    }

    objc_autoreleasePoolPop(pool);
    return 1;
}
