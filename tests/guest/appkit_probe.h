#pragma once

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
- (void)setMainMenu:(id)menu;
- (void)activateIgnoringOtherApps:(BOOL)value;
- (void)postEvent:(id)event atStart:(BOOL)value;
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
- (void)setDelegate:(id)delegate;
- (CGRect)frame;
- (void)setFrame:(CGRect)frame display:(BOOL)display;
- (BOOL)makeFirstResponder:(id)responder;
- (void)display;
- (void)displayIfNeeded;
@end
@interface NSButton : NSView
- (void)setButtonType:(unsigned long)type;
- (void)setState:(long)state;
- (long)state;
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
+ (void)setMouseCoalescingEnabled:(BOOL)enabled;
- (unsigned long)type;
- (long)eventNumber;
- (long)buttonNumber;
- (CGPoint)locationInWindow;
- (double)deltaX;
- (double)deltaY;
- (NSWindow *)window;
+ (id)otherEventWithType:(unsigned long)type location:(CGPoint)location modifierFlags:(unsigned long)flags
               timestamp:(double)time windowNumber:(long)number context:(id)context
                 subtype:(short)subtype data1:(long)data1 data2:(long)data2;
- (unsigned short)keyCode;
- (unsigned long)modifierFlags;
- (NSString *)characters;
- (double)scrollingDeltaY;
@end
@interface NSTimer : NSObject
+ (id)scheduledTimerWithTimeInterval:(double)interval target:(id)target selector:(SEL)selector
                            userInfo:(id)info repeats:(BOOL)repeat;
- (void)invalidate;
@end
@interface NSMenu : NSObject
- (id)initWithTitle:(id)title;
- (void)addItem:(id)item;
@end
@interface NSMenuItem : NSObject
- (id)initWithTitle:(id)title action:(SEL)action keyEquivalent:(id)key;
- (void)setSubmenu:(id)menu;
- (void)setTarget:(id)target;
@end
@interface NSPasteboard : NSObject
+ (id)generalPasteboard;
- (NSString *)stringForType:(id)type;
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
