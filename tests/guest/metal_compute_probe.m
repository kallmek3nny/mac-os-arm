// Unmodified stock macOS 27 Metal.framework structured MSL compute probe:
// exercises runtime MSL compilation (`newLibraryWithSource:`) for:
//   1. 2D GEMM matrix multiply with uniform struct, early-exit bounds check, and `for` loop
//   2. 2D compute texture read/write filter (`texture2d<float, access::read/write>`)
//   3. Integer bitwise/while/if-else/break/ternary kernel
//   4. Geometry, refraction and vector interpolation

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

extern int puts(const char *s);
extern void *objc_autoreleasePoolPush(void);
extern void objc_autoreleasePoolPop(void *pool);
extern void *MTLCreateSystemDefaultDevice(void);

typedef struct {
    size_t width;
    size_t height;
    size_t depth;
} MTLSize;

typedef struct {
    size_t x;
    size_t y;
    size_t z;
} MTLOrigin;

typedef struct {
    MTLOrigin origin;
    MTLSize size;
} MTLRegion;

@interface NSObject
@end

@interface NSString : NSObject
+ (id)stringWithUTF8String:(const char *)cstr;
@end

@interface MTLTextureDescriptor : NSObject
+ (id)texture2DDescriptorWithPixelFormat:(unsigned long)pixelFormat
                                   width:(size_t)width
                                  height:(size_t)height
                               mipmapped:(int)mipmapped;
@end

@protocol GuestMTLBuffer
- (void *)contents;
- (void)release;
@end

@protocol GuestMTLTexture
- (void)replaceRegion:(MTLRegion)region mipmapLevel:(size_t)level withBytes:(const void *)bytes bytesPerRow:(size_t)bpr;
- (void)getBytes:(void *)bytes bytesPerRow:(size_t)bpr fromRegion:(MTLRegion)region mipmapLevel:(size_t)level;
@end

@protocol GuestMTLComputeEncoder
- (void)setComputePipelineState:(id)state;
- (void)setBuffer:(id)buf offset:(size_t)off atIndex:(size_t)idx;
- (void)setBufferOffset:(size_t)off atIndex:(size_t)idx;
- (void)setTexture:(id)tex atIndex:(size_t)idx;
- (void)setBytes:(const void *)bytes length:(size_t)len atIndex:(size_t)idx;
- (void)dispatchThreads:(MTLSize)grid threadsPerThreadgroup:(MTLSize)tg;
- (void)endEncoding;
@end

@protocol GuestMTLCommandBuffer
- (id<GuestMTLComputeEncoder>)computeCommandEncoder;
- (signed char)retainedReferences;
- (void)addScheduledHandler:(void (^)(id<GuestMTLCommandBuffer>))handler;
- (void)addCompletedHandler:(void (^)(id<GuestMTLCommandBuffer>))handler;
- (unsigned long)status;
- (void)enqueue;
- (void)commit;
- (void)waitUntilScheduled;
- (void)waitUntilCompleted;
@end

@protocol GuestMTLCommandQueue
- (id<GuestMTLCommandBuffer>)commandBuffer;
- (id<GuestMTLCommandBuffer>)commandBufferWithUnretainedReferences;
@end

@protocol GuestMTLLibrary
- (id)newFunctionWithName:(id)name;
@end

@protocol GuestMTLDevice
- (id<GuestMTLCommandQueue>)newCommandQueue;
- (id<GuestMTLBuffer>)newBufferWithLength:(size_t)len options:(unsigned long)opts;
- (id<GuestMTLBuffer>)newBufferWithBytes:(const void *)ptr length:(size_t)len options:(unsigned long)opts;
- (id<GuestMTLTexture>)newTextureWithDescriptor:(id)desc;
- (id<GuestMTLLibrary>)newLibraryWithSource:(id)src options:(id)opts error:(id *)err;
- (id)newComputePipelineStateWithFunction:(id)fn error:(id *)err;
@end

struct GemmParams {
    uint32_t M;
    uint32_t N;
    uint32_t K;
    float alpha;
    float beta;
};

static int fail(const char *msg) {
    puts(msg);
    return 1;
}

static float my_fabs(float x) { return x < 0.0f ? -x : x; }

// Register stack blocks in a different frame to exercise block copying.
__attribute__((noinline)) static void observe(id<GuestMTLCommandBuffer> cmd, unsigned long *events) {
    [cmd addScheduledHandler:^(id<GuestMTLCommandBuffer> el) { *events = *events * 10 + [el status]; }];
    [cmd addCompletedHandler:^(id<GuestMTLCommandBuffer> el) { *events = *events * 10 + [el status]; }];
    [cmd addCompletedHandler:^(id<GuestMTLCommandBuffer> el) { *events = *events * 10 + [el status] + 1; }];
}

int main(void) {
    void *pool = objc_autoreleasePoolPush();
    id<GuestMTLDevice> dev = (id<GuestMTLDevice>)MTLCreateSystemDefaultDevice();
    if (!dev) return fail("MTLCreateSystemDefaultDevice failed");
    id<GuestMTLCommandQueue> queue = [dev newCommandQueue];
    if (!queue) return fail("newCommandQueue failed");

    id msl = [NSString stringWithUTF8String:
#include "metal_geometry.inc"
        "struct GemmParams { uint M; uint N; uint K; float alpha; float beta; };\n"
        "kernel void gemm_f32(device const float* A [[buffer(0)]], device const float* B [[buffer(1)]],"
        " device float* C [[buffer(2)]], constant GemmParams& p [[buffer(3)]], uint2 gid [[thread_position_in_grid]]) {\n"
        "  if (gid.x >= p.N || gid.y >= p.M) return;\n"
        "  float acc = 0.0f;\n"
        "  for (uint k = 0; k < p.K; ++k) { acc += A[gid.y * p.K + k] * B[k * p.N + gid.x]; }\n"
        "  uint idx = gid.y * p.N + gid.x;\n"
        "  C[idx] = p.alpha * acc + p.beta * C[idx];\n"
        "}\n"
        "kernel void tex_filter(texture2d<float, access::read> inTex [[texture(0)]],"
        " texture2d<float, access::write> outTex [[texture(1)]], uint2 gid [[thread_position_in_grid]]) {\n"
        "  float4 c = inTex.read(gid);\n"
        "  outTex.write(float4(1.0f - c.r, c.g * 0.5f, saturate(c.b + 0.25f), 1.0f), gid);\n"
        "}\n"
        "kernel void bit_collatz(device const uint* inp [[buffer(0)]], device uint* outp [[buffer(1)]],"
        " uint tid [[thread_position_in_grid]]) {\n"
        "  uint v = inp[tid]; uint steps = 0;\n"
        "  while (v > 1) { if ((v & 1) == 0) { v = v >> 1; } else { v = v * 3 + 1; } steps++; if (steps >= 100) break; }\n"
        "  outp[tid] = (steps % 2 == 0) ? (steps ^ 0x10) : (steps + 1000);\n"
        "}\n"];

    id err = 0;
    id<GuestMTLLibrary> lib = [dev newLibraryWithSource:msl options:0 error:&err];
    if (!lib) return fail("newLibraryWithSource failed");
    id fnGemm = [lib newFunctionWithName:[NSString stringWithUTF8String:"gemm_f32"]];
    id fnTex = [lib newFunctionWithName:[NSString stringWithUTF8String:"tex_filter"]];
    id fnBit = [lib newFunctionWithName:[NSString stringWithUTF8String:"bit_collatz"]];
    id fnSurface = [lib newFunctionWithName:[NSString stringWithUTF8String:"surface_vectors"]];
    id fnVectors = [lib newFunctionWithName:[NSString stringWithUTF8String:"vector_buffers"]];
    id psoGemm = [dev newComputePipelineStateWithFunction:fnGemm error:&err];
    id psoTex = [dev newComputePipelineStateWithFunction:fnTex error:&err];
    id psoBit = [dev newComputePipelineStateWithFunction:fnBit error:&err];
    id psoSurface = [dev newComputePipelineStateWithFunction:fnSurface error:&err];
    id psoVectors = [dev newComputePipelineStateWithFunction:fnVectors error:&err];
    if (!psoGemm || !psoTex || !psoBit || !psoSurface || !psoVectors) return fail("newComputePipelineStateWithFunction failed");

    // 1. 2x3 * 3x2 GEMM: alpha=2.0, beta=0.5
    float A[6] = {1.0f, 2.0f, 3.0f,  4.0f, 5.0f, 6.0f};
    float B[6] = {7.0f, 8.0f,  9.0f, 10.0f,  11.0f, 12.0f};
    float C[4] = {2.0f, 4.0f,  6.0f, 8.0f};
    // A*B = [[58, 64], [139, 154]]; 2*(A*B) + 0.5*C = [117, 130, 281, 312]
    float C_want[4] = {117.0f, 130.0f, 281.0f, 312.0f};
    id<GuestMTLBuffer> bA = [dev newBufferWithBytes:A length:sizeof(A) options:0];
    id<GuestMTLBuffer> bB = [dev newBufferWithBytes:B length:sizeof(B) options:0];
    id<GuestMTLBuffer> bC = [dev newBufferWithBytes:C length:sizeof(C) options:0];
    struct GemmParams params = {2U, 2U, 3U, 2.0f, 0.5f};

    // 2. 4x4 RGBA8 compute textures
    id tdesc = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:70UL /* RGBA8Unorm */
                                                                  width:4 height:4 mipmapped:0];
    id<GuestMTLTexture> tIn = [dev newTextureWithDescriptor:tdesc];
    id<GuestMTLTexture> tOut = [dev newTextureWithDescriptor:tdesc];
    if (!tIn || !tOut) return fail("newTextureWithDescriptor failed");
    uint8_t srcPx[4 * 4 * 4];
    for (int y = 0; y < 4; ++y) {
        for (int x = 0; x < 4; ++x) {
            int o = (y * 4 + x) * 4;
            srcPx[o + 0] = (uint8_t)(x * 64);
            srcPx[o + 1] = (uint8_t)(y * 64);
            srcPx[o + 2] = 64;
            srcPx[o + 3] = 255;
        }
    }
    MTLRegion reg = {{0, 0, 0}, {4, 4, 1}};
    [tIn replaceRegion:reg mipmapLevel:0 withBytes:srcPx bytesPerRow:16];

    // 3. Bitwise Collatz inputs
    uint32_t uIn[4] = {3U, 6U, 7U, 16U};
    uint32_t uWant[4] = {1007U, 24U, 0U, 20U};
    id<GuestMTLBuffer> bUIn = [dev newBufferWithBytes:uIn length:sizeof(uIn) options:0];
    id<GuestMTLBuffer> bUOut = [dev newBufferWithLength:sizeof(uIn) options:0];

    const float rays[] = {-9, -9, -0.8f, 0.5f, 0.8f, 2.0f};
    const float surfaceWant[] = {
        0.6f, 0.8f, 0.3f, -0.9539392f, 3, 2, 1, 1, 0, 1.3125f, 2.5f, 4,
        0.6f, -0.8f, 0, 0, -3, -2, -1, 1, 0, 1.3125f, 2.5f, 4};
    id<GuestMTLBuffer> bRays = [dev newBufferWithBytes:rays length:sizeof(rays) options:0];
    id<GuestMTLBuffer> bSurface = [dev newBufferWithLength:sizeof(surfaceWant) + 32 options:0];
    if (!bRays || !bSurface) return fail("surface buffer allocation failed");
    float *surfaceData = (float *)[bSurface contents];
    if (!surfaceData) return fail("surface contents unavailable");
    for (unsigned i = 0; i < 32; ++i) surfaceData[i] = -99.0f;

    const float xy[] = {1, 2, 3, 4}, rgb[] = {5, 6, 7, 8, 9, 10};
    const float initial[] = {0, 0, 0, -17, 0, 0, 0, -23};
    const float padWant[] = {8, 8, 6, -17, 13, 13, 9, -23}, rgbaWant[] = {8, 16, 18, 1, 13, 26, 27, 1};
    id<GuestMTLBuffer> bXY = [dev newBufferWithBytes:xy length:sizeof(xy) options:0];
    id<GuestMTLBuffer> bRGB = [dev newBufferWithBytes:rgb length:sizeof(rgb) options:0];
    id<GuestMTLBuffer> bPad = [dev newBufferWithBytes:initial length:sizeof(initial) options:0];
    id<GuestMTLBuffer> bRGBA = [dev newBufferWithLength:sizeof(rgbaWant) options:0];
    if (!bXY || !bRGB || !bPad || !bRGBA) return fail("vector buffer allocation failed");

    // Encode all five dispatches in one command buffer.
    id<GuestMTLCommandBuffer> cb = [queue commandBuffer];
    unsigned long events = 0;
    if (![cb retainedReferences] || [cb status]) return fail("command buffer defaults");
    observe(cb, &events);
    [cb enqueue];
    if ([cb status] != 1 || events) return fail("enqueue did not defer work");
    id<GuestMTLComputeEncoder> enc = [cb computeCommandEncoder];

    [enc setComputePipelineState:psoGemm];
    [enc setBuffer:bA offset:0 atIndex:0];
    [enc setBuffer:bB offset:0 atIndex:1];
    [enc setBuffer:bC offset:0 atIndex:2];
    [enc setBytes:&params length:sizeof(params) atIndex:3];
    MTLSize gemmGrid = {4, 4, 1}; // oversized to verify early return!
    MTLSize tg1 = {1, 1, 1};
    [enc dispatchThreads:gemmGrid threadsPerThreadgroup:tg1];

    [enc setComputePipelineState:psoTex];
    [enc setTexture:tIn atIndex:0];
    [enc setTexture:tOut atIndex:1];
    MTLSize texGrid = {4, 4, 1};
    [enc dispatchThreads:texGrid threadsPerThreadgroup:tg1];

    [enc setComputePipelineState:psoBit];
    [enc setBuffer:bUIn offset:0 atIndex:0];
    [enc setBuffer:bUOut offset:0 atIndex:1];
    MTLSize bitGrid = {4, 1, 1};
    [enc dispatchThreads:bitGrid threadsPerThreadgroup:tg1];

    [enc setComputePipelineState:psoSurface];
    [enc setBuffer:bRays offset:8 atIndex:0];
    [enc setBuffer:bSurface offset:0 atIndex:1];
    [enc setBufferOffset:16 atIndex:1];
    MTLSize surfaceGrid = {2, 1, 1};
    [enc dispatchThreads:surfaceGrid threadsPerThreadgroup:tg1];

    [enc setComputePipelineState:psoVectors];
    [enc setBuffer:bXY offset:0 atIndex:0];
    [enc setBuffer:bRGB offset:0 atIndex:1];
    [enc setBuffer:bPad offset:0 atIndex:2];
    [enc setBuffer:bRGBA offset:0 atIndex:3];
    [enc dispatchThreads:surfaceGrid threadsPerThreadgroup:tg1];

    [enc endEncoding];
    // Earlier bindings must survive both rebinding and caller release.
    [bA release]; [bB release]; [bUIn release]; [bRays release]; [bXY release]; [bRGB release];
    [cb commit];
    [cb waitUntilScheduled];
    [cb waitUntilCompleted];
    if (events != 345 || [cb status] != 4) return fail("scheduled and completed handler order");

    id<GuestMTLCommandBuffer> empty = [queue commandBufferWithUnretainedReferences];
    if (!empty || [empty retainedReferences]) return fail("unretained command buffer");
    events = 0;
    observe(empty, &events);
    [empty commit];
    [empty waitUntilCompleted];
    if (events != 345) return fail("empty submission callbacks");

    id<GuestMTLCommandBuffer> rejected = [queue commandBuffer];
    id<GuestMTLComputeEncoder> invalid = [rejected computeCommandEncoder];
    [invalid setComputePipelineState:psoBit];
    [invalid setBuffer:bUOut offset:sizeof(uIn) atIndex:0];
    [invalid dispatchThreads:bitGrid threadsPerThreadgroup:tg1];
    [invalid endEncoding];
    events = 0;
    observe(rejected, &events);
    [rejected commit];
    [rejected waitUntilCompleted];
    if (events != 356 || [rejected status] != 5) return fail("failed submission completion status");

    const float *gotC = (const float *)[bC contents];
    for (int i = 0; i < 4; ++i) {
        if (my_fabs(gotC[i] - C_want[i]) > 1e-3f) return fail("stock Metal GEMM mismatch");
    }

    uint8_t dstPx[4 * 4 * 4];
    [tOut getBytes:dstPx bytesPerRow:16 fromRegion:reg mipmapLevel:0];
    for (int y = 0; y < 4; ++y) {
        for (int x = 0; x < 4; ++x) {
            int o = (y * 4 + x) * 4;
            int wr = 255 - x * 64;
            int wg = (y * 64) / 2;
            int wb = 128;
            int dr = (int)dstPx[o + 0] - wr; if (dr < 0) dr = -dr;
            int dg = (int)dstPx[o + 1] - wg; if (dg < 0) dg = -dg;
            int db = (int)dstPx[o + 2] - wb; if (db < 0) db = -db;
            if (dr > 2 || dg > 2 || db > 2 || dstPx[o + 3] != 255) {
                return fail("stock Metal 2D compute texture mismatch");
            }
        }
    }

    const uint32_t *gotU = (const uint32_t *)[bUOut contents];
    for (int i = 0; i < 4; ++i) {
        if (gotU[i] != uWant[i]) return fail("stock Metal bitwise Collatz mismatch");
    }

    const float *surface = (const float *)[bSurface contents];
    if (!surface) return fail("surface readback unavailable");
    for (unsigned i = 0; i < 4; ++i) {
        if (surface[i] != -99.0f || surface[28 + i] != -99.0f) return fail("stock Metal buffer sentinel mismatch");
    }
    for (size_t i = 0; i < sizeof(surfaceWant) / sizeof(surfaceWant[0]); ++i) {
        if (!(my_fabs(surface[4 + i] - surfaceWant[i]) < 1e-4f)) return fail("stock Metal surface vectors mismatch");
    }

    const float *padded = (const float *)[bPad contents], *rgba = (const float *)[bRGBA contents];
    for (int i = 0; i < 8; ++i) {
        if (!padded || !rgba || padded[i] != padWant[i] || rgba[i] != rgbaWant[i]) return fail("stock Metal vector stride mismatch");
    }
    objc_autoreleasePoolPop(pool);
    puts("stock metal compute ok");
    return 43;
}
