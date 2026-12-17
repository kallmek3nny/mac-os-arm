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

extern int puts(const char *);
extern int snprintf(char *, size_t, const char *, ...);
extern char *strstr(const char *, const char *);

static id g_app = 0, g_win = 0, g_slider = 0, g_check = 0;
static id g_tv = 0, g_tv_scroll = 0, g_table = 0, g_tbl_scroll = 0;
static int g_slider_actions = 0;
static double g_slider_val = 0.0;
static int g_check_actions = 0;
static long g_check_state = 0;
static int g_resize_count = 0;
static CGSize g_last_size = {0.0, 0.0};
static int g_table_rows_queried = 0;
static long g_selected_row = -1;

static id make_str(const char *s) {
    return ((id (*)(id, SEL, const char *))objc_msgSend)(
        (id)objc_getClass("NSString"), sel_registerName("stringWithUTF8String:"), s);
}

static void on_slider(id self, SEL _cmd, id sender) {
    (void)self; (void)_cmd;
    ++g_slider_actions;
    g_slider_val = ((double (*)(id, SEL))objc_msgSend)(sender, sel_registerName("doubleValue"));
}

static void on_check(id self, SEL _cmd, id sender) {
    (void)self; (void)_cmd;
    ++g_check_actions;
    g_check_state = ((long (*)(id, SEL))objc_msgSend)(sender, sel_registerName("state"));
}

static void on_win_resize(id self, SEL _cmd, id notif) {
    (void)self; (void)_cmd; (void)notif;
    ++g_resize_count;
    CGRect fr = ((CGRect (*)(id, SEL))objc_msgSend)(g_win, sel_registerName("frame"));
    g_last_size = fr.size;
}

static void on_table_sel(id self, SEL _cmd, id notif) {
    (void)self; (void)_cmd; (void)notif;
    g_selected_row = ((long (*)(id, SEL))objc_msgSend)(g_table, sel_registerName("selectedRow"));
}

static long ds_num_rows(id self, SEL _cmd, id tv) {
    (void)self; (void)_cmd; (void)tv;
    ++g_table_rows_queried;
    return 12;
}

static id ds_obj_val(id self, SEL _cmd, id tv, id col, long row) {
    (void)self; (void)_cmd; (void)tv; (void)col;
    char buf[32];
    snprintf(buf, sizeof(buf), "Row %ld", row);
    return make_str(buf);
}

static void on_menu_quit(id self, SEL _cmd, id sender) {
    (void)self; (void)_cmd; (void)sender;
    CGRect nf = {{40.0, 40.0}, {560.0, 420.0}};
    ((void (*)(id, SEL, CGRect, signed char))objc_msgSend)(g_win, sel_registerName("setFrame:display:"), nf, 1);
    ((void (*)(id, SEL, id))objc_msgSend)(g_app, sel_registerName("stop:"), 0);
}

int main(void) {
    void *pool = objc_autoreleasePoolPush();
    g_app = ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSApplication"), sel_registerName("sharedApplication"));
    if (!g_app) return 1;
    ((signed char (*)(id, SEL, long))objc_msgSend)(g_app, sel_registerName("setActivationPolicy:"), 0L);

    Class ctlCls = objc_allocateClassPair(objc_getClass("NSObject"), "ControlsProbeDelegate", 0);
    class_addMethod(ctlCls, sel_registerName("sliderChanged:"), (IMP)on_slider, "v@:@");
    class_addMethod(ctlCls, sel_registerName("checkToggled:"), (IMP)on_check, "v@:@");
    class_addMethod(ctlCls, sel_registerName("windowDidResize:"), (IMP)on_win_resize, "v@:@");
    class_addMethod(ctlCls, sel_registerName("tableViewSelectionDidChange:"), (IMP)on_table_sel, "v@:@");
    class_addMethod(ctlCls, sel_registerName("numberOfRowsInTableView:"), (IMP)ds_num_rows, "q@:@");
    class_addMethod(ctlCls, sel_registerName("tableView:objectValueForTableColumn:row:"), (IMP)ds_obj_val, "@@:@@q");
    class_addMethod(ctlCls, sel_registerName("menuQuit:"), (IMP)on_menu_quit, "v@:@");
    objc_registerClassPair(ctlCls);
    id del = ((id (*)(id, SEL))objc_msgSend)((id)ctlCls, sel_registerName("new"));

    // Main menu with genuine Cmd+Q -> menuQuit:
    id mainMenu = ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSMenu"), sel_registerName("new"));
    id appItem = ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSMenuItem"), sel_registerName("new"));
    id appMenu = ((id (*)(id, SEL, id))objc_msgSend)(
        ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSMenu"), sel_registerName("alloc")),
        sel_registerName("initWithTitle:"), make_str("Controls"));
    id qItem = ((id (*)(id, SEL, id, SEL, id))objc_msgSend)(
        ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSMenuItem"), sel_registerName("alloc")),
        sel_registerName("initWithTitle:action:keyEquivalent:"), make_str("Quit"), sel_registerName("menuQuit:"), make_str("q"));
    ((void (*)(id, SEL, id))objc_msgSend)(qItem, sel_registerName("setTarget:"), del);
    ((void (*)(id, SEL, id))objc_msgSend)(appMenu, sel_registerName("addItem:"), qItem);
    ((void (*)(id, SEL, id))objc_msgSend)(appItem, sel_registerName("setSubmenu:"), appMenu);
    ((void (*)(id, SEL, id))objc_msgSend)(mainMenu, sel_registerName("addItem:"), appItem);
    ((void (*)(id, SEL, id))objc_msgSend)(g_app, sel_registerName("setMainMenu:"), mainMenu);

    // Resizable 480x360 window (content 480x332 + 28px titlebar)
    CGRect wrect = {{40.0, 40.0}, {480.0, 332.0}};
    g_win = ((id (*)(id, SEL, CGRect, unsigned long, unsigned long, signed char))objc_msgSend)(
        ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSWindow"), sel_registerName("alloc")),
        sel_registerName("initWithContentRect:styleMask:backing:defer:"), wrect, 15UL, 2UL, 0);
    if (!g_win) return 2;
    ((void (*)(id, SEL, id))objc_msgSend)(g_win, sel_registerName("setTitle:"), make_str("Controls Probe"));
    ((void (*)(id, SEL, id))objc_msgSend)(g_win, sel_registerName("setDelegate:"), del);
    id cv = ((id (*)(id, SEL))objc_msgSend)(g_win, sel_registerName("contentView"));

    // 1. NSSlider (dragged from ~20% to ~85% in NSEventTrackingRunLoopMode)
    CGRect srect = {{20.0, 290.0}, {240.0, 24.0}};
    g_slider = ((id (*)(id, SEL, CGRect))objc_msgSend)(
        ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSSlider"), sel_registerName("alloc")),
        sel_registerName("initWithFrame:"), srect);
    ((void (*)(id, SEL, double))objc_msgSend)(g_slider, sel_registerName("setMinValue:"), 0.0);
    ((void (*)(id, SEL, double))objc_msgSend)(g_slider, sel_registerName("setMaxValue:"), 100.0);
    ((void (*)(id, SEL, double))objc_msgSend)(g_slider, sel_registerName("setDoubleValue:"), 20.0);
    ((void (*)(id, SEL, signed char))objc_msgSend)(g_slider, sel_registerName("setContinuous:"), 1);
    ((void (*)(id, SEL, id))objc_msgSend)(g_slider, sel_registerName("setTarget:"), del);
    ((void (*)(id, SEL, SEL))objc_msgSend)(g_slider, sel_registerName("setAction:"), sel_registerName("sliderChanged:"));
    ((void (*)(id, SEL, id))objc_msgSend)(cv, sel_registerName("addSubview:"), g_slider);

    // 2. NSButton checkbox (NSButtonTypeSwitch = 3)
    CGRect crect = {{280.0, 290.0}, {170.0, 24.0}};
    g_check = ((id (*)(id, SEL, CGRect))objc_msgSend)(
        ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSButton"), sel_registerName("alloc")),
        sel_registerName("initWithFrame:"), crect);
    ((void (*)(id, SEL, unsigned long))objc_msgSend)(g_check, sel_registerName("setButtonType:"), 3UL);
    ((void (*)(id, SEL, id))objc_msgSend)(g_check, sel_registerName("setTitle:"), make_str("Enable Option"));
    ((void (*)(id, SEL, long))objc_msgSend)(g_check, sel_registerName("setState:"), 0L);
    ((void (*)(id, SEL, id))objc_msgSend)(g_check, sel_registerName("setTarget:"), del);
    ((void (*)(id, SEL, SEL))objc_msgSend)(g_check, sel_registerName("setAction:"), sel_registerName("checkToggled:"));
    ((void (*)(id, SEL, id))objc_msgSend)(cv, sel_registerName("addSubview:"), g_check);

    // 3. NSScrollView + multi-line NSTextView
    CGRect tvScrollRect = {{20.0, 150.0}, {440.0, 120.0}};
    g_tv_scroll = ((id (*)(id, SEL, CGRect))objc_msgSend)(
        ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSScrollView"), sel_registerName("alloc")),
        sel_registerName("initWithFrame:"), tvScrollRect);
    ((void (*)(id, SEL, signed char))objc_msgSend)(g_tv_scroll, sel_registerName("setHasVerticalScroller:"), 1);
    ((void (*)(id, SEL, unsigned long))objc_msgSend)(g_tv_scroll, sel_registerName("setBorderType:"), 2UL);
    CGRect tvRect = {{0.0, 0.0}, {420.0, 400.0}};
    g_tv = ((id (*)(id, SEL, CGRect))objc_msgSend)(
        ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSTextView"), sel_registerName("alloc")),
        sel_registerName("initWithFrame:"), tvRect);
    ((void (*)(id, SEL, signed char))objc_msgSend)(g_tv, sel_registerName("setEditable:"), 1);
    ((void (*)(id, SEL, signed char))objc_msgSend)(g_tv, sel_registerName("setRichText:"), 0);
    ((void (*)(id, SEL, id))objc_msgSend)(g_tv, sel_registerName("setString:"),
        make_str("A\nB\nC\nD\nE\nF\nG\nH\nI\nJ\nK\nL\nM\nN\nO\nP\n"));
    ((void (*)(id, SEL, id))objc_msgSend)(g_tv_scroll, sel_registerName("setDocumentView:"), g_tv);
    ((void (*)(id, SEL, id))objc_msgSend)(cv, sel_registerName("addSubview:"), g_tv_scroll);

    // 4. NSScrollView + NSTableView with live DataSource & Delegate
    CGRect tblScrollRect = {{20.0, 16.0}, {440.0, 120.0}};
    g_tbl_scroll = ((id (*)(id, SEL, CGRect))objc_msgSend)(
        ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSScrollView"), sel_registerName("alloc")),
        sel_registerName("initWithFrame:"), tblScrollRect);
    ((void (*)(id, SEL, signed char))objc_msgSend)(g_tbl_scroll, sel_registerName("setHasVerticalScroller:"), 1);
    g_table = ((id (*)(id, SEL, CGRect))objc_msgSend)(
        ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSTableView"), sel_registerName("alloc")),
        sel_registerName("initWithFrame:"), tblScrollRect);
    id col = ((id (*)(id, SEL, id))objc_msgSend)(
        ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSTableColumn"), sel_registerName("alloc")),
        sel_registerName("initWithIdentifier:"), make_str("col0"));
    ((void (*)(id, SEL, double))objc_msgSend)(col, sel_registerName("setWidth:"), 400.0);
    ((void (*)(id, SEL, id))objc_msgSend)(g_table, sel_registerName("addTableColumn:"), col);
    ((void (*)(id, SEL, double))objc_msgSend)(g_table, sel_registerName("setRowHeight:"), 22.0);
    ((void (*)(id, SEL, id))objc_msgSend)(g_table, sel_registerName("setDataSource:"), del);
    ((void (*)(id, SEL, id))objc_msgSend)(g_table, sel_registerName("setDelegate:"), del);
    ((void (*)(id, SEL, id))objc_msgSend)(g_tbl_scroll, sel_registerName("setDocumentView:"), g_table);
    ((void (*)(id, SEL, id))objc_msgSend)(cv, sel_registerName("addSubview:"), g_tbl_scroll);

    ((void (*)(id, SEL, id))objc_msgSend)(g_win, sel_registerName("makeKeyAndOrderFront:"), 0);
    ((void (*)(id, SEL, signed char))objc_msgSend)(g_app, sel_registerName("activateIgnoringOtherApps:"), 1);
    ((void (*)(id, SEL))objc_msgSend)(g_app, sel_registerName("run"));

    // Verify every interactive control outcome!
    if (g_slider_actions < 2 || g_slider_val < 75.0) return 10;
    if (g_check_actions < 1 || g_check_state != 1L) return 11;
    id tvStr = ((id (*)(id, SEL))objc_msgSend)(g_tv, sel_registerName("string"));
    const char *tvC = tvStr ? ((const char *(*)(id, SEL))objc_msgSend)(tvStr, sel_registerName("UTF8String")) : 0;
    if (!tvC || !strstr(tvC, "hi\nok")) return 12;
    id clip = ((id (*)(id, SEL))objc_msgSend)(g_tv_scroll, sel_registerName("contentView"));
    CGRect clipBounds = ((CGRect (*)(id, SEL))objc_msgSend)(clip, sel_registerName("bounds"));
    if (clipBounds.origin.y < 10.0) return 13;
    if (g_table_rows_queried < 1 || g_selected_row < 0) return 14;
    if (g_resize_count < 1 || g_last_size.width < 559.0 || g_last_size.height < 419.0) return 15;

    objc_autoreleasePoolPop(pool);
    return puts("stock appkit controls") < 0 ? 16 : 43;
}
