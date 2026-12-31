#include <stddef.h>
#include <stdint.h>

// SDK-free Objective-C signatures keep CGRect, floating point and integer
// returns in the ARM64 registers expected by the stock frameworks.
typedef signed char BOOL;
typedef struct { double x, y; } CGPoint;
typedef struct { double width, height; } CGSize;
typedef struct { CGPoint origin; CGSize size; } CGRect;

@interface NSObject
+ (id)alloc;
+ (id)new;
@end
@interface NSString : NSObject
+ (id)stringWithUTF8String:(const char *)s;
- (const char *)UTF8String;
@end
@interface NSApplication : NSObject
+ (id)sharedApplication;
- (BOOL)setActivationPolicy:(long)policy;
- (void)stop:(id)sender;
- (void)run;
@end
@interface NSView : NSObject
- (id)initWithFrame:(CGRect)frame;
- (CGRect)bounds;
- (void)setWantsLayer:(BOOL)value;
- (void)setNeedsDisplay:(BOOL)value;
- (void)addSubview:(id)view;
@end
@interface NSWindow : NSObject
- (id)initWithContentRect:(CGRect)frame styleMask:(unsigned long)style backing:(unsigned long)backing defer:(BOOL)defer;
- (NSView *)contentView;
- (void)setTitle:(id)title;
- (void)makeKeyAndOrderFront:(id)sender;
- (BOOL)makeFirstResponder:(id)responder;
- (void)display;
- (void)displayIfNeeded;
@end
@interface NSButton : NSView
- (void)setTitle:(id)title;
- (void)setFont:(id)font;
- (void)setTarget:(id)target;
- (void)setAction:(SEL)action;
@end
@interface NSTextField : NSView
- (void)setFont:(id)font;
- (void)setEditable:(BOOL)value;
- (void)setSelectable:(BOOL)value;
- (void)setStringValue:(id)string;
- (NSString *)stringValue;
@end
@interface NSEvent : NSObject
- (unsigned short)keyCode;
- (unsigned long)modifierFlags;
- (NSString *)characters;
- (double)scrollingDeltaY;
@end
@interface NSGraphicsContext : NSObject
+ (id)currentContext;
- (void *)CGContext;
@end
@interface CATransaction : NSObject
+ (void)flush;
@end


typedef void *IMP;
extern Class objc_getClass(const char *);
extern Class objc_allocateClassPair(Class, const char *, unsigned long);
extern void objc_registerClassPair(Class);
extern signed char class_addMethod(Class, SEL, IMP, const char *);
extern SEL sel_registerName(const char *);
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

static NSApplication *g_app;
static NSWindow *g_win;
static NSView *g_banner;
static NSButton *g_btn;
static NSTextField *g_tf;
static int g_clicks = 0;
static int g_banner_draws = 0;
static char g_typed[16];
static int g_typed_len = 0;
static unsigned short g_keycodes[16];
static unsigned long g_modifiers[16];
static int g_scroll_events = 0;
static double g_scroll_dy_sum = 0.0;

static id make_str(const char *s) {
    return [NSString stringWithUTF8String:s];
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

static void banner_draw_rect(NSView *self, SEL _cmd, CGRect dirty) {
    (void)_cmd;
    (void)dirty;
    ++g_banner_draws;
    void *cg = [[NSGraphicsContext currentContext] CGContext];
    if (cg) {
        CGRect bounds = [self bounds];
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

static void banner_key_down(id self, SEL _cmd, NSEvent *event) {
    (void)self;
    (void)_cmd;
    const char *utf8 = [[event characters] UTF8String];
    if (utf8 && utf8[0] && g_typed_len < 15) {
        g_keycodes[g_typed_len] = [event keyCode];
        g_modifiers[g_typed_len] = [event modifierFlags];
        g_typed[g_typed_len++] = utf8[0];
        g_typed[g_typed_len] = '\0';
        [g_tf setStringValue:make_str(g_typed)];
    }
}

static void banner_scroll_wheel(id self, SEL _cmd, NSEvent *event) {
    (void)self;
    (void)_cmd;
    if (!event) return;
    g_scroll_dy_sum += [event scrollingDeltaY];
    ++g_scroll_events;
}

static void on_button_click(id self, SEL _cmd, id sender) {
    (void)self;
    (void)_cmd;
    (void)sender;
    ++g_clicks;
    [g_btn setTitle:make_str("Clicked!")];
    [g_banner setNeedsDisplay:1];
    [g_win displayIfNeeded];
    [CATransaction flush];
    [g_app stop:0];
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
    id target = [targetCls new];

    g_app = [NSApplication sharedApplication];
    [g_app setActivationPolicy:0];
    CGRect frame = {{100.0, 100.0}, {420.0, 260.0}};
    g_win = [[NSWindow alloc] initWithContentRect:frame styleMask:15 backing:2 defer:0];
    [g_win setTitle:make_str("macOS 27 AppKit")];
    NSView *cv = [g_win contentView];
    id font = load_font("/System/Library/Fonts/Arial.ttf", 13.0);

    CGRect bannerRect = {{24.0, 168.0}, {372.0, 64.0}};
    g_banner = [[bannerCls alloc] initWithFrame:bannerRect];
    [g_banner setWantsLayer:1];
    [cv addSubview:g_banner];

    CGRect btnRect = {{120.0, 100.0}, {180.0, 36.0}};
    g_btn = [[NSButton alloc] initWithFrame:btnRect];
    [g_btn setTitle:make_str("Click Me")];
    if (font) [g_btn setFont:font];
    [g_btn setTarget:target];
    [g_btn setAction:sel_registerName("onButtonClick:")];
    [cv addSubview:g_btn];

    CGRect tfRect = {{120.0, 44.0}, {180.0, 24.0}};
    g_tf = [[NSTextField alloc] initWithFrame:tfRect];
    [g_tf setEditable:1];
    [g_tf setSelectable:1];
    [g_tf setStringValue:make_str("")];
    if (font) [g_tf setFont:font];
    [cv addSubview:g_tf];

    [g_win makeKeyAndOrderFront:0];
    if (![g_win makeFirstResponder:g_banner]) return 19;
    [g_win display];
    [CATransaction flush];
    [g_app run];

    const char *tfUtf8 = [[g_tf stringValue] UTF8String];
    // Observe the physical key and Shift state through stock NSEvent in
    // addition to the text that reached the field. End with Shift released.
    static const char expected[] = "Hi!+_?7";
    static const unsigned short codes[] = {0x04, 0x22, 0x12, 0x18, 0x1b, 0x2c, 0x1a};
    if (!tfUtf8 || g_typed_len != (int)sizeof(expected) - 1) return 20;
    for (int i = 0; i < g_typed_len; ++i) {
        if (tfUtf8[i] != expected[i]) return 21;
        if (g_keycodes[i] != codes[i]) return 22;
        if (!!(g_modifiers[i] & (1UL << 17)) != (i != 1 && i != 6)) return 23;
    }
    if (tfUtf8[g_typed_len]) return 24;

    if (g_clicks == 1 && g_banner_draws >= 2 && g_scroll_events >= 1 && g_scroll_dy_sum != 0.0) {
        puts("unmodified appkit ok");
        fflush(0);
        objc_autoreleasePoolPop(pool);
        return 43;
    }

    objc_autoreleasePoolPop(pool);
    return 1;
}
