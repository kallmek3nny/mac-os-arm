#include <stddef.h>
#include <stdint.h>

typedef void *id;
typedef void *SEL;
typedef void *Class;
typedef void *IMP;
typedef signed char BOOL;
typedef struct { double x, y; } CGPoint;
typedef struct { double width, height; } CGSize;
typedef struct { CGPoint origin; CGSize size; } CGRect;
typedef struct { double red, green, blue, alpha; } MTLClearColor;

extern Class objc_getClass(const char *);
extern Class objc_allocateClassPair(Class, const char *, unsigned long);
extern void objc_registerClassPair(Class);
extern signed char class_addMethod(Class, SEL, IMP, const char *);
extern SEL sel_registerName(const char *);
extern id objc_msgSend(id, SEL, ...);
extern void *objc_autoreleasePoolPush(void);
extern void objc_autoreleasePoolPop(void *);

extern void *MTLCreateSystemDefaultDevice(void);
extern void *CFDictionaryCreateMutable(void *, long, const void *, const void *);
extern void CFDictionarySetValue(void *, const void *, const void *);
extern void *CFNumberCreate(void *, long, const void *);
extern void CFRelease(void *);
extern const void *kCFTypeDictionaryKeyCallBacks;
extern const void *kCFTypeDictionaryValueCallBacks;
extern const void *kIOSurfaceWidth;
extern const void *kIOSurfaceHeight;
extern const void *kIOSurfaceBytesPerElement;
extern const void *kIOSurfacePixelFormat;
extern void *IOSurfaceCreate(void *);
extern int puts(const char *);
extern int fflush(void *);

typedef struct {
    float x, y, z, w;
    float r, g, b, a;
} Vertex;

static id g_app = 0;
static int g_got_close = 0;

static id make_str(const char *s) {
    return ((id (*)(id, SEL, const char *))objc_msgSend)(
        (id)objc_getClass("NSString"), sel_registerName("stringWithUTF8String:"), s);
}

static signed char gpu_view_accepts_first_responder(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    return 1;
}

static void gpu_view_key_down(id self, SEL _cmd, id event) {
    (void)self;
    (void)_cmd;
    (void)event;
    g_got_close = 1;
    ((void (*)(id, SEL, id))objc_msgSend)(g_app, sel_registerName("stop:"), 0);
}

int main(void) {
    void *pool = objc_autoreleasePoolPush();

    // 1. Discover unmodified Metal.framework system GPU -> MacOSArmMetal.bundle -> D3D11 RTX 4060!
    id dev = (id)MTLCreateSystemDefaultDevice();
    if (!dev) return 1;
    id queue = ((id (*)(id, SEL))objc_msgSend)(dev, sel_registerName("newCommandQueue"));
    if (!queue) return 2;

    // 2. Create 128x128 BGRA IOSurface and wrap zero-copy as an MTLTexture.
    void *sprops = CFDictionaryCreateMutable(0, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    int w = 128, h = 128, bpe = 4;
    uint32_t pf = 0x42475241U; // 'BGRA'
    CFDictionarySetValue(sprops, kIOSurfaceWidth, CFNumberCreate(0, 3, &w));
    CFDictionarySetValue(sprops, kIOSurfaceHeight, CFNumberCreate(0, 3, &h));
    CFDictionarySetValue(sprops, kIOSurfaceBytesPerElement, CFNumberCreate(0, 3, &bpe));
    CFDictionarySetValue(sprops, kIOSurfacePixelFormat, CFNumberCreate(0, 3, &pf));
    void *surf = IOSurfaceCreate(sprops);
    CFRelease(sprops);
    if (!surf) return 3;

    id tdesc = ((id (*)(id, SEL, unsigned long, size_t, size_t, BOOL))objc_msgSend)(
        (id)objc_getClass("MTLTextureDescriptor"),
        sel_registerName("texture2DDescriptorWithPixelFormat:width:height:mipmapped:"),
        80UL /* BGRA8Unorm */, 128, 128, 0);
    id tex = ((id (*)(id, SEL, id, void *, size_t))objc_msgSend)(
        dev, sel_registerName("newTextureWithDescriptor:iosurface:plane:"), tdesc, surf, 0);
    if (!tex) return 4;

    // 3. Render a vibrant 3D RGB triangle onto the IOSurface via Metal on the host GPU!
    Vertex tri[3] = {
        { 0.0f,  0.82f, 0.25f, 1.0f,  1.0f, 0.08f, 0.08f, 1.0f}, // top: bright red
        {-0.82f, -0.78f, 0.25f, 1.0f,  0.08f, 1.0f, 0.16f, 1.0f}, // bottom-left: bright green
        { 0.82f, -0.78f, 0.25f, 1.0f,  0.10f, 0.28f, 1.0f, 1.0f}, // bottom-right: bright blue
    };
    float identity[16] = {
        1.0f, 0.0f, 0.0f, 0.0f,
        0.0f, 1.0f, 0.0f, 0.0f,
        0.0f, 0.0f, 1.0f, 0.0f,
        0.0f, 0.0f, 0.0f, 1.0f,
    };
    id vbuf = ((id (*)(id, SEL, const void *, size_t, unsigned long))objc_msgSend)(
        dev, sel_registerName("newBufferWithBytes:length:options:"), tri, sizeof(tri), 0UL);
    id ubuf = ((id (*)(id, SEL, const void *, size_t, unsigned long))objc_msgSend)(
        dev, sel_registerName("newBufferWithBytes:length:options:"), identity, sizeof(identity), 0UL);
    if (!vbuf || !ubuf) return 5;

    id rpd = ((id (*)(id, SEL))objc_msgSend)(
        (id)objc_getClass("MTLRenderPassDescriptor"), sel_registerName("renderPassDescriptor"));
    id colorArr = ((id (*)(id, SEL))objc_msgSend)(rpd, sel_registerName("colorAttachments"));
    id att0 = ((id (*)(id, SEL, size_t))objc_msgSend)(colorArr, sel_registerName("objectAtIndexedSubscript:"), 0);
    ((void (*)(id, SEL, id))objc_msgSend)(att0, sel_registerName("setTexture:"), tex);
    ((void (*)(id, SEL, unsigned long))objc_msgSend)(att0, sel_registerName("setLoadAction:"), 2UL /* Clear */);
    ((void (*)(id, SEL, unsigned long))objc_msgSend)(att0, sel_registerName("setStoreAction:"), 1UL /* Store */);
    MTLClearColor bg = {0.06, 0.09, 0.18, 1.0};
    ((void (*)(id, SEL, MTLClearColor))objc_msgSend)(att0, sel_registerName("setClearColor:"), bg);

    id cmd = ((id (*)(id, SEL))objc_msgSend)(queue, sel_registerName("commandBuffer"));
    id enc = ((id (*)(id, SEL, id))objc_msgSend)(cmd, sel_registerName("renderCommandEncoderWithDescriptor:"), rpd);
    ((void (*)(id, SEL, id, size_t, size_t))objc_msgSend)(enc, sel_registerName("setVertexBuffer:offset:atIndex:"), vbuf, 0, 0);
    ((void (*)(id, SEL, id, size_t, size_t))objc_msgSend)(enc, sel_registerName("setVertexBuffer:offset:atIndex:"), ubuf, 0, 1);
    ((void (*)(id, SEL, unsigned long, size_t, size_t))objc_msgSend)(
        enc, sel_registerName("drawPrimitives:vertexStart:vertexCount:"), 3UL /* Triangle */, 0, 3);
    ((void (*)(id, SEL))objc_msgSend)(enc, sel_registerName("endEncoding"));
    ((void (*)(id, SEL))objc_msgSend)(cmd, sel_registerName("commit"));
    ((void (*)(id, SEL))objc_msgSend)(cmd, sel_registerName("waitUntilCompleted"));

    // 4. Create unmodified AppKit NSWindow + CALayer-backed NSView hosting the live Metal IOSurface!
    Class gpuViewCls = objc_allocateClassPair(objc_getClass("NSView"), "MetalViewportView", 0);
    class_addMethod(gpuViewCls, sel_registerName("acceptsFirstResponder"), (IMP)gpu_view_accepts_first_responder, "c@:");
    class_addMethod(gpuViewCls, sel_registerName("keyDown:"), (IMP)gpu_view_key_down, "v@:@");
    objc_registerClassPair(gpuViewCls);

    g_app = ((id (*)(id, SEL))objc_msgSend)(
        (id)objc_getClass("NSApplication"), sel_registerName("sharedApplication"));
    ((signed char (*)(id, SEL, long))objc_msgSend)(g_app, sel_registerName("setActivationPolicy:"), 0L);

    id win = ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSWindow"), sel_registerName("alloc"));
    CGRect frame = {{100.0, 100.0}, {420.0, 260.0}};
    win = ((id (*)(id, SEL, CGRect, unsigned long, unsigned long, signed char))objc_msgSend)(
        win, sel_registerName("initWithContentRect:styleMask:backing:defer:"), frame, 15UL, 2UL, 0);
    ((void (*)(id, SEL, id))objc_msgSend)(win, sel_registerName("setTitle:"), make_str("Metal 3D + AppKit"));

    id cv = ((id (*)(id, SEL))objc_msgSend)(win, sel_registerName("contentView"));
    id gpuView = ((id (*)(id, SEL))objc_msgSend)((id)gpuViewCls, sel_registerName("alloc"));
    CGRect viewRect = {{146.0, 56.0}, {128.0, 128.0}};
    gpuView = ((id (*)(id, SEL, CGRect))objc_msgSend)(gpuView, sel_registerName("initWithFrame:"), viewRect);
    ((void (*)(id, SEL, signed char))objc_msgSend)(gpuView, sel_registerName("setWantsLayer:"), 1);
    id layer = ((id (*)(id, SEL))objc_msgSend)(gpuView, sel_registerName("layer"));
    if (!layer) return 6;
    ((void (*)(id, SEL, id))objc_msgSend)(layer, sel_registerName("setContents:"), (id)surf);
    ((void (*)(id, SEL, id))objc_msgSend)(cv, sel_registerName("addSubview:"), gpuView);

    ((void (*)(id, SEL, id))objc_msgSend)(win, sel_registerName("makeKeyAndOrderFront:"), 0);
    ((signed char (*)(id, SEL, id))objc_msgSend)(win, sel_registerName("makeFirstResponder:"), gpuView);
    ((void (*)(id, SEL))objc_msgSend)(win, sel_registerName("display"));
    ((void (*)(id, SEL))objc_msgSend)((id)objc_getClass("CATransaction"), sel_registerName("flush"));

    // 5. Run unmodified AppKit event loop until host closes window.
    ((void (*)(id, SEL))objc_msgSend)(g_app, sel_registerName("run"));

    if (g_got_close) {
        puts("stock appkit metal ok");
        fflush(0);
        objc_autoreleasePoolPop(pool);
        return 43;
    }

    objc_autoreleasePoolPop(pool);
    return 7;
}
