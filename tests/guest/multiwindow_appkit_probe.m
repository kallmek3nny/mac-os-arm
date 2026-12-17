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
extern int snprintf(char *, size_t, const char *, ...);

static id g_app = 0;
static id g_win_a = 0;
static id g_win_b = 0;
static id g_banner_a = 0;
static id g_banner_b = 0;
static id g_tf_a = 0;
static id g_tf_b = 0;
static id g_ping_item = 0;
static id g_font = 0;
static int g_clicks_a = 0;
static int g_clicks_b = 0;
static int g_menu_pings = 0;
static int g_menu_quits = 0;
static int g_timer_ticks = 0;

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

static signed char view_accepts_first(id self, SEL _cmd) {
    (void)self; (void)_cmd;
    return 1;
}

static id make_str(const char *s) {
    return ((id (*)(id, SEL, const char *))objc_msgSend)(
        (id)objc_getClass("NSString"), sel_registerName("stringWithUTF8String:"), s);
}

static void red_view_draw(id self, SEL _cmd, CGRect dirty) {
    (void)_cmd; (void)dirty;
    id gfx = ((id (*)(id, SEL))objc_msgSend)(
        (id)objc_getClass("NSGraphicsContext"), sel_registerName("currentContext"));
    void *cg = gfx ? ((void *(*)(id, SEL))objc_msgSend)(gfx, sel_registerName("CGContext")) : 0;
    if (cg) {
        CGRect b = ((CGRect (*)(id, SEL))objc_msgSend)(self, sel_registerName("bounds"));
        if (g_clicks_a > 0) CGContextSetRGBFillColor(cg, 0.95, 0.45, 0.10, 1.0); // orange after click
        else CGContextSetRGBFillColor(cg, 0.85, 0.16, 0.16, 1.0); // red initially
        CGContextFillRect(cg, b);
    }
}

static void blue_view_draw(id self, SEL _cmd, CGRect dirty) {
    (void)_cmd; (void)dirty;
    id gfx = ((id (*)(id, SEL))objc_msgSend)(
        (id)objc_getClass("NSGraphicsContext"), sel_registerName("currentContext"));
    void *cg = gfx ? ((void *(*)(id, SEL))objc_msgSend)(gfx, sel_registerName("CGContext")) : 0;
    if (cg) {
        CGRect b = ((CGRect (*)(id, SEL))objc_msgSend)(self, sel_registerName("bounds"));
        if (g_clicks_b > 0) CGContextSetRGBFillColor(cg, 0.14, 0.72, 0.36, 1.0); // emerald green after click
        else CGContextSetRGBFillColor(cg, 0.14, 0.36, 0.86, 1.0); // blue initially
        CGContextFillRect(cg, b);
    }
}

static void on_click_a(id self, SEL _cmd, id sender) {
    (void)self; (void)_cmd; (void)sender;
    ++g_clicks_a;
    if (g_banner_a) ((void (*)(id, SEL, signed char))objc_msgSend)(g_banner_a, sel_registerName("setNeedsDisplay:"), 1);
    ((void (*)(id, SEL))objc_msgSend)(g_win_a, sel_registerName("displayIfNeeded"));
    ((void (*)(id, SEL))objc_msgSend)((id)objc_getClass("CATransaction"), sel_registerName("flush"));
}

static void on_click_b(id self, SEL _cmd, id sender) {
    (void)self; (void)_cmd; (void)sender;
    ++g_clicks_b;
    if (g_banner_b) ((void (*)(id, SEL, signed char))objc_msgSend)(g_banner_b, sel_registerName("setNeedsDisplay:"), 1);
    ((void (*)(id, SEL))objc_msgSend)(g_win_b, sel_registerName("displayIfNeeded"));
    ((void (*)(id, SEL))objc_msgSend)((id)objc_getClass("CATransaction"), sel_registerName("flush"));
}

static void on_menu_ping(id self, SEL _cmd, id sender) {
    (void)self; (void)_cmd; (void)sender;
    ++g_menu_pings;
}

static void on_menu_quit(id self, SEL _cmd, id sender) {
    (void)self; (void)_cmd; (void)sender;
    ++g_menu_quits;
    ((void (*)(id, SEL, id))objc_msgSend)(g_app, sel_registerName("stop:"), 0);
}

static void on_timer(id self, SEL _cmd, id timer) {
    (void)self; (void)_cmd;
    ++g_timer_ticks;
    if (g_timer_ticks >= 8) {
        ((void (*)(id, SEL))objc_msgSend)(timer, sel_registerName("invalidate"));
        ((void (*)(id, SEL, id))objc_msgSend)(g_app, sel_registerName("stop:"), 0);
        id dummy = ((id (*)(id, SEL, long, CGPoint, unsigned long, double, long, id, short, long, long))objc_msgSend)(
            (id)objc_getClass("NSEvent"),
            sel_registerName("otherEventWithType:location:modifierFlags:timestamp:windowNumber:context:subtype:data1:data2:"),
            15L, (CGPoint){0.0, 0.0}, 0UL, 0.0, 0L, 0, (short)0, 0L, 0L);
        if (dummy) ((void (*)(id, SEL, id, signed char))objc_msgSend)(g_app, sel_registerName("postEvent:atStart:"), dummy, 1);
    }
}

static id make_window(CGRect frame, const char *title, Class viewCls, id target, SEL action, const char *btnTitle, id *out_banner) {
    id win = ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSWindow"), sel_registerName("alloc"));
    win = ((id (*)(id, SEL, CGRect, unsigned long, unsigned long, signed char))objc_msgSend)(
        win, sel_registerName("initWithContentRect:styleMask:backing:defer:"),
        frame, 15UL /* Titled|Closable|Miniaturizable|Resizable */, 2UL /* Buffered */, 0);
    ((void (*)(id, SEL, id))objc_msgSend)(win, sel_registerName("setTitle:"), make_str(title));
    id cv = ((id (*)(id, SEL))objc_msgSend)(win, sel_registerName("contentView"));

    CGRect banner_rect = {{16.0, 82.0}, {frame.size.width - 32.0, frame.size.height - 102.0}};
    id banner = ((id (*)(id, SEL))objc_msgSend)((id)viewCls, sel_registerName("alloc"));
    banner = ((id (*)(id, SEL, CGRect))objc_msgSend)(banner, sel_registerName("initWithFrame:"), banner_rect);
    ((void (*)(id, SEL, signed char))objc_msgSend)(banner, sel_registerName("setWantsLayer:"), 1);
    ((void (*)(id, SEL, id))objc_msgSend)(cv, sel_registerName("addSubview:"), banner);
    if (out_banner) *out_banner = banner;

    CGRect btn_rect = {{80.0, 20.0}, {160.0, 36.0}};
    id btn = ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSButton"), sel_registerName("alloc"));
    btn = ((id (*)(id, SEL, CGRect))objc_msgSend)(btn, sel_registerName("initWithFrame:"), btn_rect);
    ((void (*)(id, SEL, id))objc_msgSend)(btn, sel_registerName("setTitle:"), make_str(btnTitle));
    if (g_font) ((void (*)(id, SEL, id))objc_msgSend)(btn, sel_registerName("setFont:"), g_font);
    ((void (*)(id, SEL, id))objc_msgSend)(btn, sel_registerName("setTarget:"), target);
    ((void (*)(id, SEL, SEL))objc_msgSend)(btn, sel_registerName("setAction:"), action);
    ((void (*)(id, SEL, id))objc_msgSend)(cv, sel_registerName("addSubview:"), btn);
    ((signed char (*)(id, SEL, id))objc_msgSend)(win, sel_registerName("makeFirstResponder:"), banner);
    return win;
}

int main(void) {
    void *pool = objc_autoreleasePoolPush();

    Class redCls = objc_allocateClassPair(objc_getClass("NSView"), "MultiWinRedView", 0);
    class_addMethod(redCls, sel_registerName("drawRect:"), (IMP)red_view_draw, "v@:{CGRect={CGPoint=dd}{CGSize=dd}}");
    class_addMethod(redCls, sel_registerName("acceptsFirstResponder"), (IMP)view_accepts_first, "c@:");
    objc_registerClassPair(redCls);

    Class blueCls = objc_allocateClassPair(objc_getClass("NSView"), "MultiWinBlueView", 0);
    class_addMethod(blueCls, sel_registerName("drawRect:"), (IMP)blue_view_draw, "v@:{CGRect={CGPoint=dd}{CGSize=dd}}");
    class_addMethod(blueCls, sel_registerName("acceptsFirstResponder"), (IMP)view_accepts_first, "c@:");
    objc_registerClassPair(blueCls);

    Class ctrlCls = objc_allocateClassPair(objc_getClass("NSObject"), "MultiWinController", 0);
    class_addMethod(ctrlCls, sel_registerName("clickA:"), (IMP)on_click_a, "v@:@");
    class_addMethod(ctrlCls, sel_registerName("clickB:"), (IMP)on_click_b, "v@:@");
    class_addMethod(ctrlCls, sel_registerName("menuPing:"), (IMP)on_menu_ping, "v@:@");
    class_addMethod(ctrlCls, sel_registerName("menuQuit:"), (IMP)on_menu_quit, "v@:@");
    class_addMethod(ctrlCls, sel_registerName("onTimer:"), (IMP)on_timer, "v@:@");
    objc_registerClassPair(ctrlCls);
    id ctrl = ((id (*)(id, SEL))objc_msgSend)((id)ctrlCls, sel_registerName("new"));

    g_app = ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSApplication"), sel_registerName("sharedApplication"));
    ((signed char (*)(id, SEL, long))objc_msgSend)(g_app, sel_registerName("setActivationPolicy:"), 0L);

    // Build unmodified NSMenu main menu bar with Cmd+1 (Ping) and Cmd+Q (Quit)!
    id mainMenu = ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSMenu"), sel_registerName("new"));
    id appMenuItem = ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSMenuItem"), sel_registerName("new"));
    ((void (*)(id, SEL, id))objc_msgSend)(mainMenu, sel_registerName("addItem:"), appMenuItem);
    id appMenu = ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSMenu"), sel_registerName("new"));

    id pingItem = ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSMenuItem"), sel_registerName("alloc"));
    pingItem = ((id (*)(id, SEL, id, SEL, id))objc_msgSend)(
        pingItem, sel_registerName("initWithTitle:action:keyEquivalent:"),
        make_str("Ping"), sel_registerName("menuPing:"), make_str("1"));
    ((void (*)(id, SEL, id))objc_msgSend)(pingItem, sel_registerName("setTarget:"), ctrl);
    ((void (*)(id, SEL, id))objc_msgSend)(appMenu, sel_registerName("addItem:"), pingItem);
    g_ping_item = pingItem;

    id quitItem = ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSMenuItem"), sel_registerName("alloc"));
    quitItem = ((id (*)(id, SEL, id, SEL, id))objc_msgSend)(
        quitItem, sel_registerName("initWithTitle:action:keyEquivalent:"),
        make_str("Quit"), sel_registerName("menuQuit:"), make_str("q"));
    ((void (*)(id, SEL, id))objc_msgSend)(quitItem, sel_registerName("setTarget:"), ctrl);
    ((void (*)(id, SEL, id))objc_msgSend)(appMenu, sel_registerName("addItem:"), quitItem);

    ((void (*)(id, SEL, id))objc_msgSend)(appMenuItem, sel_registerName("setSubmenu:"), appMenu);

    // Standard unmodified macOS clipboard actions (Select All Cmd+A, Copy Cmd+C, Paste Cmd+V -> First Responder chain!)
    id editMenuItem = ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSMenuItem"), sel_registerName("new"));
    ((void (*)(id, SEL, id))objc_msgSend)(mainMenu, sel_registerName("addItem:"), editMenuItem);
    id editMenu = ((id (*)(id, SEL, id))objc_msgSend)(
        ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSMenu"), sel_registerName("alloc")),
        sel_registerName("initWithTitle:"), make_str("Clipboard"));
    const struct { const char *title; const char *sel; const char *key; } edit_items[] = {
        {"Select All", "selectAll:", "a"},
        {"Copy", "copy:", "c"},
        {"Paste", "paste:", "v"},
    };
    for (int i = 0; i < 3; ++i) {
        id it = ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSMenuItem"), sel_registerName("alloc"));
        it = ((id (*)(id, SEL, id, SEL, id))objc_msgSend)(
            it, sel_registerName("initWithTitle:action:keyEquivalent:"),
            make_str(edit_items[i].title), sel_registerName(edit_items[i].sel), make_str(edit_items[i].key));
        ((void (*)(id, SEL, id))objc_msgSend)(editMenu, sel_registerName("addItem:"), it);
    }
    ((void (*)(id, SEL, id))objc_msgSend)(editMenuItem, sel_registerName("setSubmenu:"), editMenu);
    ((void (*)(id, SEL, id))objc_msgSend)(g_app, sel_registerName("setMainMenu:"), mainMenu);

    g_font = load_font("/System/Library/Fonts/Arial.ttf", 13.0);

    // Create TWO simultaneous NSWindows side-by-side on the 1280x800 display!
    // Cocoa bottom-left y=380, h=220 (total frame with 28px titlebar = 248px) => screen top-left y = 800 - (380 + 248) = 172.
    CGRect frame_a = {{60.0, 380.0}, {320.0, 220.0}};
    CGRect frame_b = {{440.0, 380.0}, {320.0, 220.0}};
    g_win_a = make_window(frame_a, "Window A", redCls, ctrl, sel_registerName("clickA:"), "Action A", &g_banner_a);
    g_win_b = make_window(frame_b, "Window B", blueCls, ctrl, sel_registerName("clickB:"), "Action B", &g_banner_b);

    CGRect tf_rect = {{16.0, 56.0}, {288.0, 22.0}};
    id cv_a = ((id (*)(id, SEL))objc_msgSend)(g_win_a, sel_registerName("contentView"));
    g_tf_a = ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSTextField"), sel_registerName("alloc"));
    g_tf_a = ((id (*)(id, SEL, CGRect))objc_msgSend)(g_tf_a, sel_registerName("initWithFrame:"), tf_rect);
    ((void (*)(id, SEL, signed char))objc_msgSend)(g_tf_a, sel_registerName("setEditable:"), 1);
    ((void (*)(id, SEL, signed char))objc_msgSend)(g_tf_a, sel_registerName("setSelectable:"), 1);
    if (g_font) ((void (*)(id, SEL, id))objc_msgSend)(g_tf_a, sel_registerName("setFont:"), g_font);
    ((void (*)(id, SEL, id))objc_msgSend)(cv_a, sel_registerName("addSubview:"), g_tf_a);

    id cv_b = ((id (*)(id, SEL))objc_msgSend)(g_win_b, sel_registerName("contentView"));
    g_tf_b = ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSTextField"), sel_registerName("alloc"));
    g_tf_b = ((id (*)(id, SEL, CGRect))objc_msgSend)(g_tf_b, sel_registerName("initWithFrame:"), tf_rect);
    ((void (*)(id, SEL, signed char))objc_msgSend)(g_tf_b, sel_registerName("setEditable:"), 1);
    ((void (*)(id, SEL, signed char))objc_msgSend)(g_tf_b, sel_registerName("setSelectable:"), 1);
    if (g_font) ((void (*)(id, SEL, id))objc_msgSend)(g_tf_b, sel_registerName("setFont:"), g_font);
    ((void (*)(id, SEL, id))objc_msgSend)(cv_b, sel_registerName("addSubview:"), g_tf_b);

    ((void (*)(id, SEL, id))objc_msgSend)(g_win_a, sel_registerName("makeKeyAndOrderFront:"), 0);
    ((void (*)(id, SEL, id))objc_msgSend)(g_win_b, sel_registerName("makeKeyAndOrderFront:"), 0);
    ((signed char (*)(id, SEL, id))objc_msgSend)(g_win_b, sel_registerName("makeFirstResponder:"), g_tf_b);
    ((void (*)(id, SEL))objc_msgSend)(g_win_a, sel_registerName("display"));
    ((void (*)(id, SEL))objc_msgSend)(g_win_b, sel_registerName("display"));
    ((void (*)(id, SEL))objc_msgSend)((id)objc_getClass("CATransaction"), sel_registerName("flush"));
    ((void (*)(id, SEL, signed char))objc_msgSend)(g_app, sel_registerName("activateIgnoringOtherApps:"), 1);

    // Schedule an NSTimer inside [NSApp run]!
    ((id (*)(id, SEL, double, id, SEL, id, signed char))objc_msgSend)(
        (id)objc_getClass("NSTimer"),
        sel_registerName("scheduledTimerWithTimeInterval:target:selector:userInfo:repeats:"),
        0.04, ctrl, sel_registerName("onTimer:"), 0, 1);

    ((void (*)(id, SEL))objc_msgSend)(g_app, sel_registerName("run"));

    id tf_str_b = g_tf_b ? ((id (*)(id, SEL))objc_msgSend)(g_tf_b, sel_registerName("stringValue")) : 0;
    const char *tf_cb = tf_str_b ? ((const char *(*)(id, SEL))objc_msgSend)(tf_str_b, sel_registerName("UTF8String")) : "";
    int tf_b_ok = tf_cb && tf_cb[0] == 'o' && tf_cb[1] == 'k' && tf_cb[2] == '\0';

    id tf_str_a = g_tf_a ? ((id (*)(id, SEL))objc_msgSend)(g_tf_a, sel_registerName("stringValue")) : 0;
    const char *tf_ca = tf_str_a ? ((const char *(*)(id, SEL))objc_msgSend)(tf_str_a, sel_registerName("UTF8String")) : "";
    int tf_a_ok = tf_ca && tf_ca[0] == 'o' && tf_ca[1] == 'k' && tf_ca[2] == '\0';

    id pb = ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSPasteboard"), sel_registerName("generalPasteboard"));
    id pb_str = pb ? ((id (*)(id, SEL, id))objc_msgSend)(pb, sel_registerName("stringForType:"), make_str("public.utf8-plain-text")) : 0;
    if (!pb_str && pb) pb_str = ((id (*)(id, SEL, id))objc_msgSend)(pb, sel_registerName("stringForType:"), make_str("NSStringPboardType"));
    const char *pb_c = pb_str ? ((const char *(*)(id, SEL))objc_msgSend)(pb_str, sel_registerName("UTF8String")) : "";
    int pb_ok = pb_c && pb_c[0] == 'o' && pb_c[1] == 'k' && pb_c[2] == '\0';

    if (g_clicks_a < 1 || g_clicks_b < 1 || g_menu_pings < 1 || g_menu_quits < 1 || g_timer_ticks < 1 ||
        !tf_b_ok || !tf_a_ok || !pb_ok) {
        char dbg[240];
        snprintf(dbg, sizeof(dbg), "multiwindow fail: a=%d b=%d menu=%d quit=%d timer=%d tfB='%s' tfA='%s' pb='%s'",
                 g_clicks_a, g_clicks_b, g_menu_pings, g_menu_quits, g_timer_ticks,
                 tf_cb ? tf_cb : "", tf_ca ? tf_ca : "", pb_c ? pb_c : "");
        puts(dbg);
        objc_autoreleasePoolPop(pool);
        return 10;
    }

    puts("stock multiwindow appkit");
    objc_autoreleasePoolPop(pool);
    return 43;
}
