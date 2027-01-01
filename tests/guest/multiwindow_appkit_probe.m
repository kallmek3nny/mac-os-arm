#include "appkit_probe.h"

extern int snprintf(char *, size_t, const char *, ...);

static NSApplication *app;
static NSWindow *windows[2];
static NSView *banners[2];
static NSTextField *fields[2];
static int clicks[2], pings, quits, ticks;

// Host desktop origins are (60,172) and (440,172). At y=260, both
// 248-point windows see y=160 in Cocoa's bottom-left coordinate space.
// Left travels from A into B; right travels from B back into A.
struct Gesture {
    int down, dragged, up, crossed, invalid;
    long number;
    double last_x;
};
static struct Gesture gestures[2];

static void pointer_event(NSView *view, SEL action, NSEvent *event) {
    (void)action;
    const unsigned long type = [event type];
    const int right = type == 3 || type == 4 || type == 7;
    struct Gesture *g = &gestures[right];
    const CGPoint p = [event locationInWindow];
    if (view != banners[right] || [event window] != windows[right] || [event buttonNumber] != right || p.y != 160) {
        g->invalid = 1;
    }
    if (type == 1 || type == 3) {
        g->number = [event eventNumber];
        if (g->down++ || p.x != (right ? 160 : 100) || g->number <= 0 ||
            g->number == gestures[!right].number) g->invalid = 1;
    } else {
        if (!g->down || g->up || [event eventNumber] != g->number) g->invalid = 1;
        if (type == 6 || type == 7) {
            ++g->dragged;
            const double dx = right ? -110 : 110;
            if (p.x != g->last_x + dx || [event deltaX] != dx || [event deltaY] != 0) g->invalid = 1;
            if (right ? p.x < -60 : p.x >= 380) g->crossed = 1;
        } else if (type == 2 || type == 4) {
            if (p.x != (right ? -280 : 540)) g->invalid = 1;
            ++g->up;
        } else {
            g->invalid = 1;
        }
    }
    g->last_x = p.x;
}

static BOOL accepts_first(id self, SEL action) {
    (void)self; (void)action;
    return 1;
}

static BOOL accepts_click(id self, SEL action, NSEvent *event) {
    (void)event;
    return accepts_first(self, action);
}

static void draw_banner(NSView *view, SEL action, CGRect dirty) {
    (void)action; (void)dirty;
    void *cg = [[NSGraphicsContext currentContext] CGContext];
    if (!cg) return;
    if (view == banners[0]) {
        if (clicks[0]) CGContextSetRGBFillColor(cg, 0.95, 0.45, 0.10, 1.0);
        else CGContextSetRGBFillColor(cg, 0.85, 0.16, 0.16, 1.0);
    } else {
        if (clicks[1]) CGContextSetRGBFillColor(cg, 0.14, 0.72, 0.36, 1.0);
        else CGContextSetRGBFillColor(cg, 0.14, 0.36, 0.86, 1.0);
    }
    CGContextFillRect(cg, [view bounds]);
}

static void on_click(id self, SEL action, id sender) {
    (void)self; (void)sender;
    const int i = action == sel_registerName("clickB:");
    ++clicks[i];
    [banners[i] setNeedsDisplay:1];
    [windows[i] displayIfNeeded];
    [CATransaction flush];
}

static void on_menu(id self, SEL action, id sender) {
    (void)self; (void)sender;
    if (action == sel_registerName("menuPing:")) ++pings;
    else {
        ++quits;
        [app stop:0];
    }
}

static void on_timer(id self, SEL action, NSTimer *timer) {
    (void)self; (void)action;
    // A slow translated display can take several ticks to deliver a drag.
    // Keep the eight-tick stall limit and also bound the whole interaction.
    static int last_progress, idle_ticks;
    const int progress = clicks[0] + clicks[1] + pings + quits +
        gestures[0].down + gestures[0].dragged + gestures[0].up +
        gestures[1].down + gestures[1].dragged + gestures[1].up;
    idle_ticks = progress == last_progress ? idle_ticks + 1 : 0;
    last_progress = progress;
    if (++ticks >= 64 || idle_ticks >= 8) {
        [timer invalidate];
        [app stop:0];
        id wake = [NSEvent otherEventWithType:15 location:(CGPoint){0, 0} modifierFlags:0 timestamp:0
                                windowNumber:0 context:0 subtype:0 data1:0 data2:0];
        if (wake) [app postEvent:wake atStart:1];
    }
}

static void make_window(int i, Class banner_class, id target, id font) {
    const CGRect frame = {{i ? 440 : 60, 380}, {320, 220}};
    NSWindow *win = [[NSWindow alloc] initWithContentRect:frame styleMask:15 backing:2 defer:0];
    windows[i] = win;
    [win setTitle:make_str(i ? "Window B" : "Window A")];
    NSView *content = [win contentView];
    banners[i] = [[banner_class alloc] initWithFrame:(CGRect){{16, 82}, {288, 118}}];
    [banners[i] setWantsLayer:1];
    [content addSubview:banners[i]];
    NSButton *button = [[NSButton alloc] initWithFrame:(CGRect){{80, 20}, {160, 36}}];
    [button setTitle:make_str(i ? "Action B" : "Action A")];
    if (font) [button setFont:font];
    [button setTarget:target];
    [button setAction:sel_registerName(i ? "clickB:" : "clickA:")];
    [content addSubview:button];
    [win makeFirstResponder:banners[i]];
    fields[i] = [[NSTextField alloc] initWithFrame:(CGRect){{16, 56}, {288, 22}}];
    [fields[i] setEditable:1];
    [fields[i] setSelectable:1];
    if (font) [fields[i] setFont:font];
    [content addSubview:fields[i]];
}

static void set_menu(id controller) {
    NSMenu *bar = [NSMenu new];
    NSMenuItem *app_item = [NSMenuItem new];
    NSMenuItem *edit_item = [NSMenuItem new];
    [bar addItem:app_item];
    [bar addItem:edit_item];
    NSMenu *main = [NSMenu new];
    NSMenu *edit = [[NSMenu alloc] initWithTitle:make_str("Clipboard")];
    const struct { const char *title, *action, *key; NSMenu *menu; } items[] = {
        {"Ping", "menuPing:", "1", main}, {"Quit", "menuQuit:", "q", main},
        {"Select All", "selectAll:", "a", edit}, {"Copy", "copy:", "c", edit}, {"Paste", "paste:", "v", edit},
    };
    for (size_t i = 0; i < sizeof(items) / sizeof(items[0]); ++i) {
        NSMenuItem *item = [[NSMenuItem alloc] initWithTitle:make_str(items[i].title)
                                                    action:sel_registerName(items[i].action)
                                             keyEquivalent:make_str(items[i].key)];
        if (items[i].menu == main) [item setTarget:controller];
        [items[i].menu addItem:item];
    }
    [app_item setSubmenu:main];
    [edit_item setSubmenu:edit];
    [app setMainMenu:bar];
}

static int text_ok(NSString *text) {
    const char *s = [text UTF8String];
    return s && s[0] == 'o' && s[1] == 'k' && s[2] == '\0';
}

int main(void) {
    void *pool = objc_autoreleasePoolPush();
    Class banner = objc_allocateClassPair(objc_getClass("NSView"), "MultiWinBanner", 0);
    class_addMethod(banner, sel_registerName("drawRect:"), (IMP)draw_banner, "v@:{CGRect={CGPoint=dd}{CGSize=dd}}");
    class_addMethod(banner, sel_registerName("acceptsFirstResponder"), (IMP)accepts_first, "c@:");
    class_addMethod(banner, sel_registerName("acceptsFirstMouse:"), (IMP)accepts_click, "c@:@");
    const char *actions[] = {"mouseDown:", "mouseDragged:", "mouseUp:",
                             "rightMouseDown:", "rightMouseDragged:", "rightMouseUp:"};
    for (size_t i = 0; i < sizeof(actions) / sizeof(actions[0]); ++i) {
        if (!class_addMethod(banner, sel_registerName(actions[i]), (IMP)pointer_event, "v@:@")) return 2;
    }
    objc_registerClassPair(banner);
    Class ctrl = objc_allocateClassPair(objc_getClass("NSObject"), "MultiWinController", 0);
    class_addMethod(ctrl, sel_registerName("clickA:"), (IMP)on_click, "v@:@");
    class_addMethod(ctrl, sel_registerName("clickB:"), (IMP)on_click, "v@:@");
    class_addMethod(ctrl, sel_registerName("menuPing:"), (IMP)on_menu, "v@:@");
    class_addMethod(ctrl, sel_registerName("menuQuit:"), (IMP)on_menu, "v@:@");
    class_addMethod(ctrl, sel_registerName("onTimer:"), (IMP)on_timer, "v@:@");
    objc_registerClassPair(ctrl);
    id controller = [ctrl new];
    app = [NSApplication sharedApplication];
    [app setActivationPolicy:0];
    set_menu(controller);
    id font = load_font("/System/Library/Fonts/Arial.ttf", 13.0);
    make_window(0, banner, controller, font);
    make_window(1, banner, controller, font);
    [windows[0] makeKeyAndOrderFront:0];
    [windows[1] makeKeyAndOrderFront:0];
    [windows[1] makeFirstResponder:fields[1]];
    [windows[0] display];
    [windows[1] display];
    [CATransaction flush];
    [app activateIgnoringOtherApps:1];
    // Inspect every movement sample. AppKit can otherwise coalesce motion
    // across both queued gestures before dispatching the first callback.
    [NSEvent setMouseCoalescingEnabled:0];
    [NSTimer scheduledTimerWithTimeInterval:0.04 target:controller selector:sel_registerName("onTimer:") userInfo:0 repeats:1];
    [app run];

    NSPasteboard *pb = [NSPasteboard generalPasteboard];
    NSString *value = [pb stringForType:make_str("public.utf8-plain-text")];
    if (!value) value = [pb stringForType:make_str("NSStringPboardType")];
    char info[256];
    int status = 43;
    const int a = text_ok([fields[0] stringValue]), b = text_ok([fields[1] stringValue]), pasted = text_ok(value);
    if (!clicks[0] || !clicks[1] || !pings || !quits || !ticks || !a || !b || !pasted) {
        snprintf(info, sizeof(info), "multiwindow fail: a=%d b=%d menu=%d quit=%d timer=%d tfA=%d tfB=%d pb=%d",
                 clicks[0], clicks[1], pings, quits, ticks, a, b, pasted);
        puts(info);
        status = 10;
    }
    for (int i = 0; i < 2; ++i) {
        const struct Gesture *g = &gestures[i];
        if (g->down != 1 || g->dragged != 4 || !g->crossed || g->up != 1 || g->invalid) {
            snprintf(info, sizeof(info), "drag %d: down=%d dragged=%d crossed=%d up=%d invalid=%d lastX=%.1f",
                     i, g->down, g->dragged, g->crossed, g->up, g->invalid, g->last_x);
            puts(info);
            status = 11 + i;
        }
    }
    if (status == 43) puts("stock multiwindow appkit");
    objc_autoreleasePoolPop(pool);
    return status;
}
