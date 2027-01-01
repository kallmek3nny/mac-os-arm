#include "appkit_probe.h"

extern int snprintf(char *, size_t, const char *, ...);
extern char *strstr(const char *, const char *);

@interface NSSlider : NSView
- (void)setMinValue:(double)value;
- (void)setMaxValue:(double)value;
- (void)setDoubleValue:(double)value;
- (double)doubleValue;
- (void)setContinuous:(BOOL)continuous;
- (void)setTarget:(id)target;
- (void)setAction:(SEL)action;
@end
@interface NSScrollView : NSView
- (void)setHasVerticalScroller:(BOOL)value;
- (void)setBorderType:(unsigned long)type;
- (void)setDocumentView:(NSView *)view;
- (NSView *)contentView;
@end
@interface NSTextView : NSView
- (void)setEditable:(BOOL)editable;
- (void)setRichText:(BOOL)rich;
- (void)setString:(NSString *)text;
- (NSString *)string;
@end
@interface NSTableColumn : NSObject
- (id)initWithIdentifier:(NSString *)identifier;
- (void)setWidth:(double)width;
@end
@interface NSTableView : NSView
- (void)addTableColumn:(NSTableColumn *)column;
- (void)setRowHeight:(double)height;
- (void)setDataSource:(id)source;
- (void)setDelegate:(id)delegate;
- (long)selectedRow;
@end

static NSApplication *app;
static NSWindow *window;
static NSTableView *table;
static int slider_actions, check_actions, row_queries, resize_count;
static double slider_value;
static long check_state, selected_row = -1;
static CGSize last_size;

// The old window ends at x=480. After the resize, the client pixel (516,60)
// is at (516,360) in Cocoa and in the center of a newly installed view.
static NSView *marker;
static int downs, ups, invalid, quits;
static long press_number;

static void draw_marker(NSView *view, SEL action, CGRect dirty) {
    (void)action; (void)dirty;
    void *cg = [[NSGraphicsContext currentContext] CGContext];
    if (!cg) return;
    if (ups == 1 && !invalid) CGContextSetRGBFillColor(cg, 0.14, 0.72, 0.36, 1.0);
    else CGContextSetRGBFillColor(cg, 0.85, 0.16, 0.16, 1.0);
    CGContextFillRect(cg, [view bounds]);
}

static void marker_event(NSView *view, SEL action, NSEvent *event) {
    const CGPoint point = [event locationInWindow];
    if (view != marker || [event window] != window || [event buttonNumber] != 0 ||
        point.x != 516 || point.y != 360 || !resize_count) invalid = 1;
    if (action == sel_registerName("mouseDown:")) {
        press_number = [event eventNumber];
        if (++downs != 1 || [event type] != 1 || press_number <= 0) invalid = 1;
    } else {
        if (++ups != 1 || downs != 1 || [event type] != 2 || [event eventNumber] != press_number) invalid = 1;
        [view setNeedsDisplay:1];
        [window displayIfNeeded];
        [CATransaction flush];
    }
}

static void on_slider(id self, SEL action, NSSlider *sender) {
    (void)self; (void)action;
    ++slider_actions;
    slider_value = [sender doubleValue];
}

static void on_check(id self, SEL action, NSButton *sender) {
    (void)self; (void)action;
    ++check_actions;
    check_state = [sender state];
}

static void on_resize(id self, SEL action, id notification) {
    (void)self; (void)action; (void)notification;
    ++resize_count;
    last_size = [window frame].size;
}

static void on_selection(id self, SEL action, id notification) {
    (void)self; (void)action; (void)notification;
    selected_row = [table selectedRow];
}

static long number_of_rows(id self, SEL action, id sender) {
    (void)self; (void)action; (void)sender;
    ++row_queries;
    return 12;
}

static id row_value(id self, SEL action, id sender, id column, long row) {
    (void)self; (void)action; (void)sender; (void)column;
    char text[32];
    snprintf(text, sizeof(text), "Row %ld", row);
    return make_str(text);
}

static void on_menu(id self, SEL action, id sender) {
    (void)self; (void)sender;
    if (action == sel_registerName("menuQuit:")) {
        ++quits;
        [app stop:0];
        return;
    }
    if (marker) invalid = 1;
    [window setFrame:(CGRect){{40, 40}, {560, 420}} display:1];
    marker = [[objc_getClass("ControlsMarker") alloc] initWithFrame:(CGRect){{488, 340}, {56, 40}}];
    [marker setWantsLayer:1];
    [[window contentView] addSubview:marker];
    [window display];
    [CATransaction flush];
}

static void make_menu(id delegate) {
    NSMenu *bar = [NSMenu new];
    NSMenuItem *item = [NSMenuItem new];
    NSMenu *menu = [[NSMenu alloc] initWithTitle:make_str("Controls")];
    const struct { const char *title, *action, *key; } items[] = {
        {"Resize", "menuResize:", "r"}, {"Quit", "menuQuit:", "q"},
    };
    for (size_t i = 0; i < sizeof(items) / sizeof(items[0]); ++i) {
        NSMenuItem *entry = [[NSMenuItem alloc] initWithTitle:make_str(items[i].title)
                                                       action:sel_registerName(items[i].action)
                                                keyEquivalent:make_str(items[i].key)];
        [entry setTarget:delegate];
        [menu addItem:entry];
    }
    [item setSubmenu:menu];
    [bar addItem:item];
    [app setMainMenu:bar];
}

int main(void) {
    void *pool = objc_autoreleasePoolPush();
    app = [NSApplication sharedApplication];
    if (!app) return 1;
    [app setActivationPolicy:0];

    Class view = objc_allocateClassPair(objc_getClass("NSView"), "ControlsMarker", 0);
    if (!view || !class_addMethod(view, sel_registerName("drawRect:"), (IMP)draw_marker,
                                  "v@:{CGRect={CGPoint=dd}{CGSize=dd}}") ||
        !class_addMethod(view, sel_registerName("mouseDown:"), (IMP)marker_event, "v@:@") ||
        !class_addMethod(view, sel_registerName("mouseUp:"), (IMP)marker_event, "v@:@")) return 3;
    objc_registerClassPair(view);
    Class cls = objc_allocateClassPair(objc_getClass("NSObject"), "ControlsProbeDelegate", 0);
    const struct { const char *name; IMP implementation; const char *types; } methods[] = {
        {"sliderChanged:", (IMP)on_slider, "v@:@"}, {"checkToggled:", (IMP)on_check, "v@:@"},
        {"windowDidResize:", (IMP)on_resize, "v@:@"}, {"tableViewSelectionDidChange:", (IMP)on_selection, "v@:@"},
        {"numberOfRowsInTableView:", (IMP)number_of_rows, "q@:@"},
        {"tableView:objectValueForTableColumn:row:", (IMP)row_value, "@@:@@q"},
        {"menuResize:", (IMP)on_menu, "v@:@"}, {"menuQuit:", (IMP)on_menu, "v@:@"},
    };
    for (size_t i = 0; i < sizeof(methods) / sizeof(methods[0]); ++i) {
        if (!cls || !class_addMethod(cls, sel_registerName(methods[i].name), methods[i].implementation,
                                     methods[i].types)) return 4;
    }
    objc_registerClassPair(cls);
    id delegate = [cls new];
    make_menu(delegate);

    window = [[NSWindow alloc] initWithContentRect:(CGRect){{40, 40}, {480, 332}} styleMask:15 backing:2 defer:0];
    if (!window) return 2;
    [window setTitle:make_str("Controls Probe")];
    [window setDelegate:delegate];
    NSView *content = [window contentView];

    NSSlider *slider = [[NSSlider alloc] initWithFrame:(CGRect){{20, 290}, {240, 24}}];
    [slider setMinValue:0];
    [slider setMaxValue:100];
    [slider setDoubleValue:20];
    [slider setContinuous:1];
    [slider setTarget:delegate];
    [slider setAction:sel_registerName("sliderChanged:")];
    [content addSubview:slider];

    NSButton *check = [[NSButton alloc] initWithFrame:(CGRect){{280, 290}, {170, 24}}];
    [check setButtonType:3]; // NSButtonTypeSwitch
    [check setTitle:make_str("Enable Option")];
    id font = load_font("/System/Library/Fonts/Arial.ttf", 13);
    if (font) [check setFont:font];
    [check setState:0];
    [check setTarget:delegate];
    [check setAction:sel_registerName("checkToggled:")];
    [content addSubview:check];

    NSScrollView *scroll = [[NSScrollView alloc] initWithFrame:(CGRect){{20, 150}, {440, 120}}];
    [scroll setHasVerticalScroller:1];
    [scroll setBorderType:2];
    NSTextView *text = [[NSTextView alloc] initWithFrame:(CGRect){{0, 0}, {420, 400}}];
    [text setEditable:1];
    [text setRichText:0];
    [text setString:make_str("A\nB\nC\nD\nE\nF\nG\nH\nI\nJ\nK\nL\nM\nN\nO\nP\n")];
    [scroll setDocumentView:text];
    [content addSubview:scroll];

    const CGRect rect = {{20, 16}, {440, 120}};
    NSScrollView *rows = [[NSScrollView alloc] initWithFrame:rect];
    [rows setHasVerticalScroller:1];
    table = [[NSTableView alloc] initWithFrame:rect];
    NSTableColumn *column = [[NSTableColumn alloc] initWithIdentifier:make_str("col0")];
    [column setWidth:400];
    [table addTableColumn:column];
    [table setRowHeight:22];
    [table setDataSource:delegate];
    [table setDelegate:delegate];
    [rows setDocumentView:table];
    [content addSubview:rows];

    [window makeKeyAndOrderFront:0];
    [app activateIgnoringOtherApps:1];
    [app run];

    if (slider_actions < 2 || !(slider_value >= 75 && slider_value <= 100)) return 10;
    if (check_actions != 1 || check_state != 1) return 11;
    const char *value = [[text string] UTF8String];
    if (!value || !strstr(value, "hi\nok")) return 12;
    if (!([[scroll contentView] bounds].origin.y >= 10)) return 13;
    if (!row_queries || selected_row < 0 || selected_row >= 12) return 14;
    if (!resize_count || last_size.width != 560 || last_size.height != 420) return 15;
    if (!marker || downs != 1 || ups != 1 || invalid || quits != 1) return 16;
    objc_autoreleasePoolPop(pool);
    return puts("stock appkit controls") < 0 ? 17 : 43;
}
