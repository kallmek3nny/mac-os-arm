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
extern int puts(const char *);
extern int fflush(void *);

typedef struct {
    float x, y, z, w;
    float r, g, b, a;
    float u, v;
} VertexUv;

static id g_app = 0;
static id g_dev = 0;
static id g_queue = 0;
static id g_pso = 0;
static id g_metal_layer = 0;
static id g_vbuf = 0;
static int g_frames = 0;
static int g_got_close = 0;

static id make_str(const char *s) {
    return ((id (*)(id, SEL, const char *))objc_msgSend)(
        (id)objc_getClass("NSString"), sel_registerName("stringWithUTF8String:"), s);
}

static int render_frame(float scale_x, float scale_y) {
    id drawable = ((id (*)(id, SEL))objc_msgSend)(g_metal_layer, sel_registerName("nextDrawable"));
    if (!drawable) return 0;
    id tex = ((id (*)(id, SEL))objc_msgSend)(drawable, sel_registerName("texture"));
    if (!tex) return 0;
    void *surf = ((void *(*)(id, SEL))objc_msgSend)(tex, sel_registerName("iosurface"));
    if (!surf) return 0;

    float mvp[16] = {
        scale_x, 0.0f,    0.0f, 0.0f,
        0.0f,    scale_y, 0.0f, 0.0f,
        0.0f,    0.0f,    1.0f, 0.0f,
        0.0f,    0.0f,    0.0f, 1.0f,
    };
    float tint[4] = {1.0f, 1.0f, 1.0f, 1.0f};
    id ubuf = ((id (*)(id, SEL, const void *, size_t, unsigned long))objc_msgSend)(
        g_dev, sel_registerName("newBufferWithBytes:length:options:"), mvp, sizeof(mvp), 0UL);
    if (!ubuf) return 0;

    id rpd = ((id (*)(id, SEL))objc_msgSend)(
        (id)objc_getClass("MTLRenderPassDescriptor"), sel_registerName("renderPassDescriptor"));
    id colorArr = ((id (*)(id, SEL))objc_msgSend)(rpd, sel_registerName("colorAttachments"));
    id att0 = ((id (*)(id, SEL, size_t))objc_msgSend)(colorArr, sel_registerName("objectAtIndexedSubscript:"), 0);
    ((void (*)(id, SEL, id))objc_msgSend)(att0, sel_registerName("setTexture:"), tex);
    ((void (*)(id, SEL, unsigned long))objc_msgSend)(att0, sel_registerName("setLoadAction:"), 2UL /* Clear */);
    ((void (*)(id, SEL, unsigned long))objc_msgSend)(att0, sel_registerName("setStoreAction:"), 1UL /* Store */);
    MTLClearColor bg = {0.06, 0.09, 0.18, 1.0};
    ((void (*)(id, SEL, MTLClearColor))objc_msgSend)(att0, sel_registerName("setClearColor:"), bg);

    id cmd = ((id (*)(id, SEL))objc_msgSend)(g_queue, sel_registerName("commandBuffer"));
    id enc = ((id (*)(id, SEL, id))objc_msgSend)(cmd, sel_registerName("renderCommandEncoderWithDescriptor:"), rpd);
    ((void (*)(id, SEL, id))objc_msgSend)(enc, sel_registerName("setRenderPipelineState:"), g_pso);
    ((void (*)(id, SEL, id, size_t, size_t))objc_msgSend)(enc, sel_registerName("setVertexBuffer:offset:atIndex:"), g_vbuf, 0, 0);
    ((void (*)(id, SEL, id, size_t, size_t))objc_msgSend)(enc, sel_registerName("setVertexBuffer:offset:atIndex:"), ubuf, 0, 1);
    ((void (*)(id, SEL, const void *, size_t, size_t))objc_msgSend)(
        enc, sel_registerName("setFragmentBytes:length:atIndex:"), tint, sizeof(tint), 0);
    ((void (*)(id, SEL, unsigned long, size_t, size_t))objc_msgSend)(
        enc, sel_registerName("drawPrimitives:vertexStart:vertexCount:"), 3UL /* Triangle */, 0, 3);
    ((void (*)(id, SEL))objc_msgSend)(enc, sel_registerName("endEncoding"));
    ((void (*)(id, SEL, id))objc_msgSend)(cmd, sel_registerName("presentDrawable:"), drawable);
    ((void (*)(id, SEL))objc_msgSend)(cmd, sel_registerName("commit"));
    ((void (*)(id, SEL))objc_msgSend)(cmd, sel_registerName("waitUntilCompleted"));
    ++g_frames;
    return 1;
}

static signed char gpu_view_accepts_first_responder(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    return 1;
}

static void gpu_view_key_down(id self, SEL _cmd, id event) {
    (void)self;
    (void)_cmd;
    id chars = event ? ((id (*)(id, SEL))objc_msgSend)(event, sel_registerName("characters")) : 0;
    const char *utf8 = chars ? ((const char *(*)(id, SEL))objc_msgSend)(chars, sel_registerName("UTF8String")) : 0;
    if (utf8 && utf8[0] == 'r') {
        // Live Frame 2 inside [NSApp run]: acquire next CAMetalDrawable and rotate 180 deg!
        // No manual CATransaction flush — presentDrawable: immediately re-composites!
        render_frame(-1.0f, -1.0f);
        return;
    }
    g_got_close = 1;
    ((void (*)(id, SEL, id))objc_msgSend)(g_app, sel_registerName("stop:"), 0);
}

int main(void) {
    void *pool = objc_autoreleasePoolPush();

    // 1. Discover unmodified Metal.framework system GPU -> MacOSArmMetal.bundle -> D3D11 RTX 4060!
    g_dev = (id)MTLCreateSystemDefaultDevice();
    if (!g_dev) return 1;
    g_queue = ((id (*)(id, SEL))objc_msgSend)(g_dev, sel_registerName("newCommandQueue"));
    if (!g_queue) return 2;

    // 2. Load precompiled Apple MTLB /graphics.metallib containing real LLVM/AIR Vertex + Fragment shaders!
    id err = 0;
    id binLib = ((id (*)(id, SEL, id, id *))objc_msgSend)(
        g_dev, sel_registerName("newLibraryWithFile:error:"), make_str("/graphics.metallib"), &err);
    if (!binLib) return 3;
    id vsFn = ((id (*)(id, SEL, id))objc_msgSend)(binLib, sel_registerName("newFunctionWithName:"), make_str("air_vs"));
    id fsFn = ((id (*)(id, SEL, id))objc_msgSend)(binLib, sel_registerName("newFunctionWithName:"), make_str("air_fs"));
    if (!vsFn || !fsFn) return 4;

    id rpdDesc = ((id (*)(id, SEL))objc_msgSend)(
        (id)objc_getClass("MTLRenderPipelineDescriptor"), sel_registerName("alloc"));
    rpdDesc = ((id (*)(id, SEL))objc_msgSend)(rpdDesc, sel_registerName("init"));
    ((void (*)(id, SEL, id))objc_msgSend)(rpdDesc, sel_registerName("setVertexFunction:"), vsFn);
    ((void (*)(id, SEL, id))objc_msgSend)(rpdDesc, sel_registerName("setFragmentFunction:"), fsFn);
    id psoColorArr = ((id (*)(id, SEL))objc_msgSend)(rpdDesc, sel_registerName("colorAttachments"));
    id psoAtt0 = ((id (*)(id, SEL, size_t))objc_msgSend)(psoColorArr, sel_registerName("objectAtIndexedSubscript:"), 0);
    ((void (*)(id, SEL, unsigned long))objc_msgSend)(psoAtt0, sel_registerName("setPixelFormat:"), 80UL /* BGRA8Unorm */);
    g_pso = ((id (*)(id, SEL, id, id *))objc_msgSend)(
        g_dev, sel_registerName("newRenderPipelineStateWithDescriptor:error:"), rpdDesc, &err);
    if (!g_pso) return 5;

    // 3. Create real stock QuartzCore CAMetalLayer + upload 3D RGB triangle vertex buffer.
    g_metal_layer = ((id (*)(id, SEL))objc_msgSend)(
        (id)objc_getClass("CAMetalLayer"), sel_registerName("layer"));
    if (!g_metal_layer) return 6;
    ((void (*)(id, SEL, id))objc_msgSend)(g_metal_layer, sel_registerName("setDevice:"), g_dev);
    ((void (*)(id, SEL, unsigned long))objc_msgSend)(g_metal_layer, sel_registerName("setPixelFormat:"), 80UL /* BGRA8Unorm */);
    ((void (*)(id, SEL, BOOL))objc_msgSend)(g_metal_layer, sel_registerName("setFramebufferOnly:"), 0);
    CGSize dsize = {128.0, 128.0};
    ((void (*)(id, SEL, CGSize))objc_msgSend)(g_metal_layer, sel_registerName("setDrawableSize:"), dsize);

    VertexUv tri[3] = {
        { 0.0f,  0.82f, 0.25f, 1.0f,  1.0f, 0.08f, 0.08f, 1.0f,  0.5f, 0.0f}, // top: bright red
        {-0.82f, -0.78f, 0.25f, 1.0f,  0.08f, 1.0f, 0.16f, 1.0f,  0.0f, 1.0f}, // bottom-left: bright green
        { 0.82f, -0.78f, 0.25f, 1.0f,  0.10f, 0.28f, 1.0f, 1.0f,  1.0f, 1.0f}, // bottom-right: bright blue
    };
    g_vbuf = ((id (*)(id, SEL, const void *, size_t, unsigned long))objc_msgSend)(
        g_dev, sel_registerName("newBufferWithBytes:length:options:"), tri, sizeof(tri), 0UL);
    if (!g_vbuf) return 7;

    // Frame 1 (upright RGB triangle)
    if (!render_frame(1.0f, 1.0f)) return 8;

    // 4. Create unmodified AppKit NSWindow + NSView hosting CAMetalLayer directly!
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
    ((void (*)(id, SEL, id))objc_msgSend)(gpuView, sel_registerName("setLayer:"), g_metal_layer);
    ((void (*)(id, SEL, signed char))objc_msgSend)(gpuView, sel_registerName("setWantsLayer:"), 1);
    ((void (*)(id, SEL, id))objc_msgSend)(cv, sel_registerName("addSubview:"), gpuView);

    ((void (*)(id, SEL, id))objc_msgSend)(win, sel_registerName("makeKeyAndOrderFront:"), 0);
    ((signed char (*)(id, SEL, id))objc_msgSend)(win, sel_registerName("makeFirstResponder:"), gpuView);
    ((void (*)(id, SEL))objc_msgSend)(win, sel_registerName("display"));
    ((void (*)(id, SEL))objc_msgSend)((id)objc_getClass("CATransaction"), sel_registerName("flush"));

    // 5. Run unmodified AppKit event loop: 'r' animates Frame 2 live, 'q' exits!
    ((void (*)(id, SEL))objc_msgSend)(g_app, sel_registerName("run"));

    if (g_got_close && g_frames == 2) {
        puts("stock appkit metal ok");
        fflush(0);
        objc_autoreleasePoolPop(pool);
        return 43;
    }

    objc_autoreleasePoolPop(pool);
    return 12;
}
