#include <stddef.h>
#include <stdint.h>

typedef signed char BOOL;
typedef struct { double x, y; } CGPoint;
typedef struct { double width, height; } CGSize;
typedef struct { CGPoint origin; CGSize size; } CGRect;
typedef struct { double red, green, blue, alpha; } MTLClearColor;
typedef struct { size_t x, y, z; } MTLOrigin;
typedef struct { size_t width, height, depth; } MTLSize;
typedef struct { MTLOrigin origin; MTLSize size; } MTLRegion;

extern void *objc_autoreleasePoolPush(void);
extern void objc_autoreleasePoolPop(void *);

// Minimal SDK-independent declarations keep calls typed, including ARM64
// aggregate arguments such as MTLRegion and MTLClearColor.
@interface NSObject
+ (id)alloc;
- (id)init;
- (void)release;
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
@interface NSWindow : NSObject
- (id)initWithContentRect:(CGRect)rect styleMask:(unsigned long)style backing:(unsigned long)backing defer:(BOOL)defer;
- (id)contentView;
- (void)setTitle:(id)title;
- (void)makeKeyAndOrderFront:(id)sender;
- (BOOL)makeFirstResponder:(id)responder;
- (void)display;
@end
@interface NSView : NSObject
- (id)initWithFrame:(CGRect)frame;
- (void)setLayer:(id)layer;
- (void)setWantsLayer:(BOOL)value;
- (void)addSubview:(id)view;
@end
@interface NSEvent : NSObject
- (NSString *)characters;
@end
@interface CATransaction : NSObject
+ (void)flush;
@end
@interface CAMetalLayer : NSObject
+ (id)layer;
- (void)setDevice:(id)device;
- (void)setPixelFormat:(unsigned long)format;
- (void)setFramebufferOnly:(BOOL)flag;
- (void)setDrawableSize:(CGSize)size;
- (id)nextDrawable;
@end
@interface MTLRenderPassDescriptor : NSObject
+ (id)renderPassDescriptor;
- (id)colorAttachments;
@end
@interface MTLRenderPipelineDescriptor : NSObject
- (void)setVertexFunction:(id)fn;
- (void)setFragmentFunction:(id)fn;
- (id)colorAttachments;
@end
@protocol MetalObjects
- (id)newCommandQueue;
- (id)newLibraryWithFile:(id)file error:(id *)error;
- (id)newFunctionWithName:(id)name;
- (id)newRenderPipelineStateWithDescriptor:(id)desc error:(id *)error;
- (id)newBufferWithBytes:(const void *)bytes length:(size_t)length options:(unsigned long)options;
- (id)texture;
- (void *)iosurface;
- (void)getBytes:(void *)data bytesPerRow:(size_t)pitch fromRegion:(MTLRegion)region mipmapLevel:(size_t)level;
- (id)objectAtIndexedSubscript:(size_t)index;
- (void)setTexture:(id)tex;
- (void)setLoadAction:(unsigned long)action;
- (void)setStoreAction:(unsigned long)action;
- (void)setClearColor:(MTLClearColor)color;
- (id)commandBuffer;
- (id)renderCommandEncoderWithDescriptor:(id)descriptor;
- (void)setRenderPipelineState:(id)state;
- (void)setVertexBuffer:(id)buf offset:(size_t)offset atIndex:(size_t)slot;
- (void)setFragmentBytes:(const void *)data length:(size_t)length atIndex:(size_t)slot;
- (void)drawPrimitives:(unsigned long)type vertexStart:(size_t)start vertexCount:(size_t)count;
- (void)endEncoding;
- (void)addCompletedHandler:(void (^)(id))handler;
- (unsigned long)status;
- (void)presentDrawable:(id)drawable;
- (void)commit;
- (void)waitUntilCompleted;
@end

extern id MTLCreateSystemDefaultDevice(void);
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
static int g_completed = 0;
static int g_error = 0;

// The BGRA drawable is CPU-readable. Follow the red tip across four distinct
// frames so presenting an old surface twice cannot satisfy the final PNG check.
static int check_surface(id texture, int frame) {
    static const int min_y[] = {10, 34, 75, 94};
    static const int max_y[] = {33, 52, 93, 117};
    if (frame < 0 || frame >= 4) return 0;
    uint8_t column[128][4] = {{0}};
    MTLRegion region = {{64, 0, 0}, {1, 128, 1}};
    [texture getBytes:column bytesPerRow:4 fromRegion:region mipmapLevel:0];
    int brightest = 0;
    for (int y = 1; y < 128; ++y) {
        if (column[y][2] > column[brightest][2]) brightest = y;
    }
    return brightest >= min_y[frame] && brightest <= max_y[frame] && column[brightest][2] > 200 &&
           column[brightest][0] < 80 && column[brightest][1] < 80;
}

static id make_str(const char *s) {
    return [NSString stringWithUTF8String:s];
}

static int render_frame(float scale_x, float scale_y) {
    id drawable = [g_metal_layer nextDrawable];
    if (!drawable) return 0;
    id tex = [drawable texture];
    if (!tex || ![tex iosurface]) return 0;

    float mvp[32] = {
        [16] = scale_x, 0.0f, 0.0f, 0.0f,
        0.0f,    scale_y, 0.0f, 0.0f,
        0.0f,    0.0f,    1.0f, 0.0f,
        0.0f,    0.0f,    0.0f, 1.0f,
    };
    float tint[4] = {1.0f, 1.0f, 1.0f, 1.0f};
    id ubuf = [g_dev newBufferWithBytes:mvp length:sizeof(mvp) options:0];
    if (!ubuf) return 0;

    id rpd = [MTLRenderPassDescriptor renderPassDescriptor];
    id att0 = [[rpd colorAttachments] objectAtIndexedSubscript:0];
    [att0 setTexture:tex];
    [att0 setLoadAction:2];
    [att0 setStoreAction:1];
    [att0 setClearColor:(MTLClearColor){0.06, 0.09, 0.18, 1.0}];
    id cmd = [g_queue commandBuffer];
    id enc = [cmd renderCommandEncoderWithDescriptor:rpd];
    [enc setRenderPipelineState:g_pso];
    [enc setVertexBuffer:g_vbuf offset:0 atIndex:0];
    [enc setVertexBuffer:ubuf offset:64 atIndex:1];
    [enc setFragmentBytes:tint length:sizeof(tint) atIndex:0];
    [enc drawPrimitives:3 vertexStart:0 vertexCount:3];
    [enc endEncoding];
    [ubuf release];
    const int frame = g_frames;
    [cmd addCompletedHandler:^(id completed) {
        if ([completed status] != 4 || g_completed != frame) g_error = 1;
        ++g_completed;
    }];
    [cmd presentDrawable:drawable];
    [cmd commit];
    [cmd waitUntilCompleted];
    if (g_error || g_completed != frame + 1 || !check_surface(tex, frame)) return 0;
    ++g_frames;
    return 1;
}

@interface MetalViewportView : NSView
@end
@implementation MetalViewportView
- (BOOL)acceptsFirstResponder { return 1; }
- (void)keyDown:(NSEvent *)event {
    const char *utf8 = [[event characters] UTF8String];
    if (utf8 && utf8[0] == 'r') {
        static const float scales[] = {1.0f, 0.5f, -0.5f, -1.0f};
        void *pool = objc_autoreleasePoolPush();
        if (g_frames >= 4 || !render_frame(scales[g_frames], scales[g_frames])) g_error = 1;
        objc_autoreleasePoolPop(pool);
        return;
    }
    g_got_close = utf8 && utf8[0] == 'q';
    [g_app stop:0];
}
@end

int main(void) {
    void *pool = objc_autoreleasePoolPush();

    // Discover the runtime's device through stock Metal.framework.
    g_dev = MTLCreateSystemDefaultDevice();
    if (!g_dev) return 1;
    g_queue = [g_dev newCommandQueue];
    if (!g_queue) return 2;

    // 2. Load precompiled Apple MTLB /graphics.metallib containing real LLVM/AIR Vertex + Fragment shaders!
    id err = 0;
    id binLib = [g_dev newLibraryWithFile:make_str("/graphics.metallib") error:&err];
    if (!binLib) return 3;
    id vsFn = [binLib newFunctionWithName:make_str("air_vs")];
    id fsFn = [binLib newFunctionWithName:make_str("air_fs")];
    if (!vsFn || !fsFn) return 4;

    id rpdDesc = [[MTLRenderPipelineDescriptor alloc] init];
    [rpdDesc setVertexFunction:vsFn];
    [rpdDesc setFragmentFunction:fsFn];
    [[[rpdDesc colorAttachments] objectAtIndexedSubscript:0] setPixelFormat:80];
    g_pso = [g_dev newRenderPipelineStateWithDescriptor:rpdDesc error:&err];
    if (!g_pso) return 5;

    // 3. Create real stock QuartzCore CAMetalLayer + upload 3D RGB triangle vertex buffer.
    g_metal_layer = [CAMetalLayer layer];
    if (!g_metal_layer) return 6;
    [g_metal_layer setDevice:g_dev];
    [g_metal_layer setPixelFormat:80];
    [g_metal_layer setFramebufferOnly:0];
    [g_metal_layer setDrawableSize:(CGSize){128.0, 128.0}];

    VertexUv tri[3] = {
        { 0.0f,  0.82f, 0.25f, 1.0f,  1.0f, 0.08f, 0.08f, 1.0f,  0.5f, 0.0f}, // top: bright red
        {-0.82f, -0.78f, 0.25f, 1.0f,  0.08f, 1.0f, 0.16f, 1.0f,  0.0f, 1.0f}, // bottom-left: bright green
        { 0.82f, -0.78f, 0.25f, 1.0f,  0.10f, 0.28f, 1.0f, 1.0f,  1.0f, 1.0f}, // bottom-right: bright blue
    };
    g_vbuf = [g_dev newBufferWithBytes:tri length:sizeof(tri) options:0];
    if (!g_vbuf) return 7;

    // Frame 1 (upright RGB triangle)
    if (!render_frame(1.0f, 1.0f)) return 8;

    g_app = [NSApplication sharedApplication];
    [g_app setActivationPolicy:0];
    CGRect frame = {{100.0, 100.0}, {420.0, 260.0}};
    id win = [[NSWindow alloc] initWithContentRect:frame styleMask:15 backing:2 defer:0];
    [win setTitle:make_str("Metal 3D + AppKit")];
    CGRect viewRect = {{146.0, 56.0}, {128.0, 128.0}};
    id gpuView = [[MetalViewportView alloc] initWithFrame:viewRect];
    [gpuView setLayer:g_metal_layer];
    [gpuView setWantsLayer:1];
    [[win contentView] addSubview:gpuView];
    [win makeKeyAndOrderFront:0];
    if (![win makeFirstResponder:gpuView]) return 9;
    [win display];
    [CATransaction flush];

    // Three AppKit key events advance the drawable sequence, then 'q' exits.
    [g_app run];

    if (g_got_close && !g_error && g_frames == 4 && g_completed == 4) {
        puts("stock appkit metal ok");
        fflush(0);
        objc_autoreleasePoolPop(pool);
        return 43;
    }

    objc_autoreleasePoolPop(pool);
    return 12;
}
