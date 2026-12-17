// Interactive stock macOS 27 AppKit NSWindow + controls + CoreText app:
// Discovers com.apple.macosarm.display through TASK_BOOTSTRAP_PORT + bootstrap_look_up,
// presents rendered RGBA frames via Mach OOL IPC, polls host mouse/close events via
// Mach IPC, performs real AppKit [NSThemeFrame hitTest:] + target/action callbacks,
// and re-renders updated UI state on every click.
typedef unsigned int uint32_t;
typedef void *id;
typedef void *SEL;
typedef void *Class;
typedef void *IMP;
typedef struct { double x, y; } CGPoint;
typedef struct { double width, height; } CGSize;
typedef struct { CGPoint origin; CGSize size; } CGRect;

typedef struct {
    uint32_t msgh_bits;
    uint32_t msgh_size;
    uint32_t msgh_remote_port;
    uint32_t msgh_local_port;
    uint32_t msgh_voucher_port;
    int msgh_id;
} mach_msg_header_t;

typedef struct __attribute__((packed)) {
    void *address;
    unsigned char deallocate;
    unsigned char copy;
    unsigned char pad1;
    unsigned char type;
    uint32_t size;
} mach_msg_ool_descriptor_t;

typedef struct {
    mach_msg_header_t header;
    uint32_t msgh_descriptor_count;
    mach_msg_ool_descriptor_t pixels;
    uint32_t width;
    uint32_t height;
    uint32_t stride;
    uint32_t title_len;
    char title[64];
} display_present_msg_t;

typedef struct {
    mach_msg_header_t header;
    uint32_t timeout_ms;
    uint32_t pad[10];
} display_poll_req_t;

typedef struct {
    mach_msg_header_t header;
    unsigned char ndr[8];
    uint32_t kind;
    int x;
    int y;
    uint32_t button_or_key;
    uint32_t modifiers;
    uint32_t char_code;
} display_poll_rep_t;

extern uint32_t mach_task_self_;
extern int task_get_special_port(uint32_t, int, uint32_t *);
extern int bootstrap_look_up(uint32_t, const char *, uint32_t *);
extern uint32_t mig_get_reply_port(void);
extern int mach_msg(mach_msg_header_t *, int, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t);
extern Class objc_getClass(const char *);
extern Class objc_allocateClassPair(Class, const char *, unsigned long);
extern void objc_registerClassPair(Class);
extern signed char class_addMethod(Class, SEL, IMP, const char *);
extern SEL sel_registerName(const char *);
extern id objc_msgSend(id, SEL, ...);
extern void *objc_autoreleasePoolPush(void);
extern void objc_autoreleasePoolPop(void *);
extern void *CGColorSpaceCreateDeviceRGB(void);
extern void CGColorSpaceRelease(void *);
extern void *CGBitmapContextCreate(void *, unsigned long, unsigned long, unsigned long, unsigned long, void *, unsigned int);
extern void CGContextRelease(void *);
extern void CGContextSetRGBFillColor(void *, double, double, double, double);
extern void CGContextFillRect(void *, CGRect);
extern void *CGDataProviderCreateWithData(void *, const void *, unsigned long, void *);
extern void *CGFontCreateWithDataProvider(void *);
extern void *CTFontCreateWithGraphicsFont(void *, double, const void *, void *);
extern void *fopen(const char *, const char *);
extern int fseek(void *, long, int);
extern long ftell(void *);
extern unsigned long fread(void *, unsigned long, unsigned long, void *);
extern int fclose(void *);
extern void *malloc(unsigned long);
extern void *calloc(unsigned long, unsigned long);
extern void free(void *);
extern void *memcpy(void *, const void *, unsigned long);
extern unsigned long strlen(const char *);
extern int snprintf(char *, unsigned long, const char *, ...);
extern int puts(const char *);
extern int fflush(void *);
extern void _exit(int);

static id g_status_lbl = 0;
static id g_slider = 0;
static volatile int g_clicks = 0;

static void on_button_click(id self, SEL _cmd, id sender) {
    (void)self; (void)_cmd; (void)sender;
    ++g_clicks;
    char buf[64];
    snprintf(buf, sizeof(buf), "Interactive AppKit Clicks: %d", g_clicks);
    id nsstr = ((id (*)(id, SEL, const char *))objc_msgSend)(
        (id)objc_getClass("NSString"), sel_registerName("stringWithUTF8String:"), buf);
    if (g_status_lbl) {
        ((void (*)(id, SEL, id))objc_msgSend)(g_status_lbl, sel_registerName("setStringValue:"), nsstr);
    }
    if (g_slider) {
        ((void (*)(id, SEL, double))objc_msgSend)(g_slider, sel_registerName("setDoubleValue:"), 40.0 + 35.0 * g_clicks);
    }
}

static id load_font(const char *path, double size) {
    void *f = fopen(path, "rb");
    if (!f) return 0;
    fseek(f, 0, 2);
    long sz = ftell(f);
    fseek(f, 0, 0);
    if (sz <= 0) { fclose(f); return 0; }
    void *buf = malloc((unsigned long)sz);
    if (!buf) { fclose(f); return 0; }
    (void)fread(buf, 1, (unsigned long)sz, f);
    fclose(f);
    void *prov = CGDataProviderCreateWithData(0, buf, (unsigned long)sz, 0);
    void *cgf = prov ? CGFontCreateWithDataProvider(prov) : 0;
    return cgf ? (id)CTFontCreateWithGraphicsFont(cgf, size, 0, 0) : 0;
}

static int render_and_present(uint32_t disp, uint32_t reply_port, id view, unsigned char *pixels, uint32_t w, uint32_t h) {
    void *cs = CGColorSpaceCreateDeviceRGB();
    void *cg = CGBitmapContextCreate(pixels, w, h, 8, w * 4, cs, 1);
    CGColorSpaceRelease(cs);
    CGRect bg = {{0, 0}, {(double)w, (double)h}};
    CGContextSetRGBFillColor(cg, 0.94, 0.94, 0.95, 1.0);
    CGContextFillRect(cg, bg);
    id gc = ((id (*)(id, SEL, void *, signed char))objc_msgSend)(
        (id)objc_getClass("NSGraphicsContext"), sel_registerName("graphicsContextWithCGContext:flipped:"), cg, 0);
    ((void (*)(id, SEL, CGRect, id))objc_msgSend)(view,
        sel_registerName("displayRectIgnoringOpacity:inContext:"), bg, gc);
    CGContextRelease(cg);

    display_present_msg_t msg;
    for (unsigned long i = 0; i < sizeof(msg); ++i) ((unsigned char *)&msg)[i] = 0;
    msg.header.msgh_bits = 0x80000000U | 19U | (20U << 8);
    msg.header.msgh_size = sizeof(msg);
    msg.header.msgh_remote_port = disp;
    msg.header.msgh_local_port = reply_port;
    msg.header.msgh_id = 0x4d414344; // "MACD"
    msg.msgh_descriptor_count = 1;
    msg.pixels.address = pixels;
    msg.pixels.deallocate = 0;
    msg.pixels.copy = 1;
    msg.pixels.type = 1;
    msg.pixels.size = w * h * 4;
    msg.width = w;
    msg.height = h;
    msg.stride = w * 4;
    const char *win_title = "macOS 27 Interactive AppKit";
    msg.title_len = (uint32_t)strlen(win_title);
    memcpy(msg.title, win_title, msg.title_len);
    return mach_msg(&msg.header, 3, sizeof(msg), sizeof(msg), reply_port, 0, 0);
}

static int poll_host_event(uint32_t disp, uint32_t reply_port, uint32_t timeout_ms, display_poll_rep_t *out) {
    union {
        display_poll_req_t req;
        display_poll_rep_t rep;
    } buf;
    for (unsigned long i = 0; i < sizeof(buf); ++i) ((unsigned char *)&buf)[i] = 0;
    buf.req.header.msgh_bits = 19U | (20U << 8);
    buf.req.header.msgh_size = sizeof(mach_msg_header_t) + 4U;
    buf.req.header.msgh_remote_port = disp;
    buf.req.header.msgh_local_port = reply_port;
    buf.req.header.msgh_id = 0x4d414345; // "MACE"
    buf.req.timeout_ms = timeout_ms;
    int mr = mach_msg(&buf.req.header, 3, buf.req.header.msgh_size, sizeof(buf), reply_port, 0, 0);
    if (mr == 0) *out = buf.rep;
    return mr;
}

int main(void) {
    uint32_t bp = 0, disp = 0, missing = 0;
    if (task_get_special_port(mach_task_self_, 4, &bp) != 0 || !bp) _exit(1);
    if (bootstrap_look_up(bp, "com.apple.macosarm.display", &disp) != 0 || !disp) _exit(2);
    if (bootstrap_look_up(bp, "com.apple.nonexistent.service", &missing) == 0) _exit(3);

    void *pool = objc_autoreleasePoolPush();
    Class handlerCls = objc_allocateClassPair(objc_getClass("NSObject"), "AppKitClickHandler", 0);
    SEL clickSel = sel_registerName("onButtonClick:");
    class_addMethod(handlerCls, clickSel, (IMP)on_button_click, "v@:@");
    objc_registerClassPair(handlerCls);
    id handler = ((id (*)(id, SEL))objc_msgSend)((id)handlerCls, sel_registerName("new"));

    id font = load_font("/System/Library/Fonts/Arial.ttf", 13.0);
    id boldFont = load_font("/System/Library/Fonts/Arial-Bold.ttf", 13.5);

    id app = ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSApplication"), sel_registerName("sharedApplication"));
    if (!app) _exit(4);
    id win = ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSWindow"), sel_registerName("alloc"));
    CGRect frame = {{0.0, 0.0}, {420.0, 220.0}};
    win = ((id (*)(id, SEL, CGRect, unsigned long, unsigned long, signed char))objc_msgSend)(
        win, sel_registerName("initWithContentRect:styleMask:backing:defer:"), frame, 15UL, 2UL, 0);
    if (!win) _exit(5);

    id strClass = (id)objc_getClass("NSString");
    id emptyTitle = ((id (*)(id, SEL, const char *))objc_msgSend)(strClass, sel_registerName("stringWithUTF8String:"), "");
    ((void (*)(id, SEL, id))objc_msgSend)(win, sel_registerName("setTitle:"), emptyTitle);
    id cv = ((id (*)(id, SEL))objc_msgSend)(win, sel_registerName("contentView"));
    id themeFrame = ((id (*)(id, SEL))objc_msgSend)(cv, sel_registerName("superview"));

    id winTitle = ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSTextField"), sel_registerName("alloc"));
    CGRect wtRect = {{80.0, 223.0}, {260.0, 20.0}};
    winTitle = ((id (*)(id, SEL, CGRect))objc_msgSend)(winTitle, sel_registerName("initWithFrame:"), wtRect);
    ((void (*)(id, SEL, id))objc_msgSend)(winTitle, sel_registerName("setStringValue:"),
        ((id (*)(id, SEL, const char *))objc_msgSend)(strClass, sel_registerName("stringWithUTF8String:"), "macOS 27 Interactive AppKit"));
    ((void (*)(id, SEL, signed char))objc_msgSend)(winTitle, sel_registerName("setBezeled:"), 0);
    ((void (*)(id, SEL, signed char))objc_msgSend)(winTitle, sel_registerName("setDrawsBackground:"), 0);
    ((void (*)(id, SEL, signed char))objc_msgSend)(winTitle, sel_registerName("setEditable:"), 0);
    ((void (*)(id, SEL, long))objc_msgSend)(winTitle, sel_registerName("setAlignment:"), 1L);
    if (boldFont) ((void (*)(id, SEL, id))objc_msgSend)(winTitle, sel_registerName("setFont:"), boldFont);
    if (themeFrame) ((void (*)(id, SEL, id))objc_msgSend)(themeFrame, sel_registerName("addSubview:"), winTitle);

    g_status_lbl = ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSTextField"), sel_registerName("alloc"));
    CGRect lblRect = {{30.0, 174.0}, {360.0, 24.0}};
    g_status_lbl = ((id (*)(id, SEL, CGRect))objc_msgSend)(g_status_lbl, sel_registerName("initWithFrame:"), lblRect);
    ((void (*)(id, SEL, id))objc_msgSend)(g_status_lbl, sel_registerName("setStringValue:"),
        ((id (*)(id, SEL, const char *))objc_msgSend)(strClass, sel_registerName("stringWithUTF8String:"), "Interactive AppKit Clicks: 0"));
    ((void (*)(id, SEL, signed char))objc_msgSend)(g_status_lbl, sel_registerName("setBezeled:"), 0);
    ((void (*)(id, SEL, signed char))objc_msgSend)(g_status_lbl, sel_registerName("setDrawsBackground:"), 0);
    ((void (*)(id, SEL, signed char))objc_msgSend)(g_status_lbl, sel_registerName("setEditable:"), 0);
    if (boldFont) ((void (*)(id, SEL, id))objc_msgSend)(g_status_lbl, sel_registerName("setFont:"), boldFont);
    ((void (*)(id, SEL, id))objc_msgSend)(cv, sel_registerName("addSubview:"), g_status_lbl);

    id chk = ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSButton"), sel_registerName("alloc"));
    CGRect chkRect = {{30.0, 134.0}, {360.0, 24.0}};
    chk = ((id (*)(id, SEL, CGRect))objc_msgSend)(chk, sel_registerName("initWithFrame:"), chkRect);
    ((void (*)(id, SEL, unsigned long))objc_msgSend)(chk, sel_registerName("setButtonType:"), 3UL);
    ((void (*)(id, SEL, id))objc_msgSend)(chk, sel_registerName("setTitle:"),
        ((id (*)(id, SEL, const char *))objc_msgSend)(strClass, sel_registerName("stringWithUTF8String:"), "Toggle via Host Mouse Click"));
    ((void (*)(id, SEL, long))objc_msgSend)(chk, sel_registerName("setState:"), 0L);
    if (font) ((void (*)(id, SEL, id))objc_msgSend)(chk, sel_registerName("setFont:"), font);
    ((void (*)(id, SEL, id))objc_msgSend)(cv, sel_registerName("addSubview:"), chk);

    id btn = ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSButton"), sel_registerName("alloc"));
    CGRect btnRect = {{110.0, 82.0}, {200.0, 32.0}};
    btn = ((id (*)(id, SEL, CGRect))objc_msgSend)(btn, sel_registerName("initWithFrame:"), btnRect);
    ((void (*)(id, SEL, id))objc_msgSend)(btn, sel_registerName("setTitle:"),
        ((id (*)(id, SEL, const char *))objc_msgSend)(strClass, sel_registerName("stringWithUTF8String:"), "Click Me (Mach IPC)"));
    ((void (*)(id, SEL, unsigned long))objc_msgSend)(btn, sel_registerName("setBezelStyle:"), 1UL);
    ((void (*)(id, SEL, id))objc_msgSend)(btn, sel_registerName("setTarget:"), handler);
    ((void (*)(id, SEL, SEL))objc_msgSend)(btn, sel_registerName("setAction:"), clickSel);
    if (font) ((void (*)(id, SEL, id))objc_msgSend)(btn, sel_registerName("setFont:"), font);
    ((void (*)(id, SEL, id))objc_msgSend)(cv, sel_registerName("addSubview:"), btn);

    g_slider = ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSSlider"), sel_registerName("alloc"));
    CGRect sliderRect = {{40.0, 30.0}, {340.0, 24.0}};
    g_slider = ((id (*)(id, SEL, CGRect))objc_msgSend)(g_slider, sel_registerName("initWithFrame:"), sliderRect);
    ((void (*)(id, SEL, double))objc_msgSend)(g_slider, sel_registerName("setDoubleValue:"), 40.0);
    ((void (*)(id, SEL, id))objc_msgSend)(cv, sel_registerName("addSubview:"), g_slider);

    uint32_t w = 420, h = 248;
    unsigned char *pixels = (unsigned char *)calloc((unsigned long)w * h, 4);
    if (!pixels) _exit(6);
    uint32_t reply_port = mig_get_reply_port();
    id rootView = themeFrame ? themeFrame : cv;

    // Frame 1: initial unclicked window state.
    if (render_and_present(disp, reply_port, rootView, pixels, w, h) != 0) _exit(7);

    // Interactive event loop over Mach IPC ("MACE"): handle clicks & re-render!
    int dirty = 0;
    for (int step = 0; step < 32; ++step) {
        display_poll_rep_t ev;
        if (poll_host_event(disp, reply_port, 0, &ev) != 0) _exit(8);
        if (ev.kind == 0 /* kNone */ || ev.kind == 6 /* kClose */) break;
        if (ev.kind == 1 /* kMouseDown */) {
            CGPoint pt = { (double)ev.x, (double)(h - 1 - (uint32_t)ev.y) };
            id hit = ((id (*)(id, SEL, CGPoint))objc_msgSend)(rootView, sel_registerName("hitTest:"), pt);
            if (hit && ((signed char (*)(id, SEL, SEL))objc_msgSend)(
                    hit, sel_registerName("respondsToSelector:"), sel_registerName("performClick:"))) {
                ((void (*)(id, SEL, id))objc_msgSend)(hit, sel_registerName("performClick:"), 0);
                dirty = 1;
            }
        }
    }

    // Frame 2: re-render updated window state after processing host mouse clicks!
    if (dirty && render_and_present(disp, reply_port, rootView, pixels, w, h) != 0) _exit(9);

    long chkState = ((long (*)(id, SEL))objc_msgSend)(chk, sel_registerName("state"));
    ((void (*)(id, SEL, id))objc_msgSend)(win, sel_registerName("makeKeyAndOrderFront:"), 0);
    free(pixels);
    objc_autoreleasePoolPop(pool);
    if (g_clicks != 1 || chkState != 1) _exit(10);
    if (puts("stock NSWindow Mach display") < 0) _exit(11);
    fflush(0);
    _exit(43);
    return 0;
}
