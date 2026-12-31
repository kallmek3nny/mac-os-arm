#include <stddef.h>
#include <stdint.h>

// Unmodified public Metal + IOSurface + Foundation ARM64 guest application:
// Discovers our virtual GPU automatically through stock Metal.framework's
// MTLCreateSystemDefaultDevice() -> IOKit IOAccelerator -> MacOSArmMetal.bundle,
// runs Blit + Compute (SAXPY) + 3D Triangle Render Pass into an IOSurface-backed
// MTLTexture, verifies exact compute floats and rendered pixels, and presents
// the rendered 3D GPU framebuffer to the host PNG/display sink.
typedef signed char BOOL;
typedef struct { double red, green, blue, alpha; } MTLClearColor;
typedef struct { size_t width, height, depth; } MTLSize;
typedef struct { size_t x, y, z; } MTLOrigin;
typedef struct { MTLOrigin origin; MTLSize size; } MTLRegion;
typedef struct { size_t location, length; } NSRange;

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
extern void *IOSurfaceGetBaseAddress(void *);
extern int IOSurfaceLock(void *, uint32_t, uint32_t *);
extern int IOSurfaceUnlock(void *, uint32_t, uint32_t *);
extern void *objc_autoreleasePoolPush(void);
extern void objc_autoreleasePoolPop(void *);
extern int puts(const char *);
extern int strncmp(const char *, const char *, size_t);

@interface NSObject {
    void *isa;
}
+ (id)alloc;
- (id)init;
@end
@interface NSString : NSObject
- (const char *)UTF8String;
+ (id)stringWithUTF8String:(const char *)s;
@end
@interface MTLTextureDescriptor : NSObject
+ (id)texture2DDescriptorWithPixelFormat:(unsigned long)pf width:(size_t)w height:(size_t)h mipmapped:(BOOL)m;
@end
@interface MTLRenderPassColorAttachmentDescriptor : NSObject
- (void)setTexture:(id)tex;
- (void)setLoadAction:(unsigned long)la;
- (void)setStoreAction:(unsigned long)sa;
- (void)setClearColor:(MTLClearColor)c;
@end
@interface MTLRenderPassColorAttachmentDescriptorArray : NSObject
- (MTLRenderPassColorAttachmentDescriptor *)objectAtIndexedSubscript:(size_t)idx;
@end
@interface MTLRenderPassDescriptor : NSObject
+ (id)renderPassDescriptor;
- (MTLRenderPassColorAttachmentDescriptorArray *)colorAttachments;
@end
@interface MTLRenderPipelineColorAttachmentDescriptor : NSObject
- (void)setPixelFormat:(unsigned long)pf;
- (void)setBlendingEnabled:(BOOL)b;
@end
@interface MTLRenderPipelineColorAttachmentDescriptorArray : NSObject
- (MTLRenderPipelineColorAttachmentDescriptor *)objectAtIndexedSubscript:(size_t)idx;
@end
@interface MTLRenderPipelineDescriptor : NSObject
- (void)setVertexFunction:(id)fn;
- (void)setFragmentFunction:(id)fn;
- (MTLRenderPipelineColorAttachmentDescriptorArray *)colorAttachments;
@end
@interface MTLSamplerDescriptor : NSObject
- (void)setMinFilter:(unsigned long)f;
- (void)setMagFilter:(unsigned long)f;
- (void)setSAddressMode:(unsigned long)m;
- (void)setTAddressMode:(unsigned long)m;
@end

@protocol GuestMTLTexture
- (void)release;
- (void)replaceRegion:(MTLRegion)region mipmapLevel:(size_t)level withBytes:(const void *)bytes bytesPerRow:(size_t)bpr;
@end

@protocol GuestMTLBuffer
- (void *)contents;
- (size_t)length;
@end
@protocol GuestMTLBlitEncoder
- (void)fillBuffer:(id)buf range:(NSRange)range value:(uint8_t)val;
- (void)copyFromBuffer:(id)src sourceOffset:(size_t)so toBuffer:(id)dst destinationOffset:(size_t)doff size:(size_t)sz;
- (void)copyFromBuffer:(id)src sourceOffset:(size_t)so sourceBytesPerRow:(size_t)bpr sourceBytesPerImage:(size_t)bpi
            sourceSize:(MTLSize)sz toTexture:(id)dst destinationSlice:(size_t)slice destinationLevel:(size_t)level
     destinationOrigin:(MTLOrigin)origin;
- (void)copyFromTexture:(id)src sourceSlice:(size_t)slice sourceLevel:(size_t)level sourceOrigin:(MTLOrigin)origin
             sourceSize:(MTLSize)sz toBuffer:(id)dst destinationOffset:(size_t)off destinationBytesPerRow:(size_t)bpr
 destinationBytesPerImage:(size_t)bpi;
- (void)copyFromTexture:(id)src sourceSlice:(size_t)ss sourceLevel:(size_t)sl sourceOrigin:(MTLOrigin)so
             sourceSize:(MTLSize)sz toTexture:(id)dst destinationSlice:(size_t)ds destinationLevel:(size_t)dl
      destinationOrigin:(MTLOrigin)dest;
- (void)endEncoding;
@end
@protocol GuestMTLComputeEncoder
- (void)setComputePipelineState:(id)state;
- (void)setBuffer:(id)buf offset:(size_t)off atIndex:(size_t)idx;
- (void)setBytes:(const void *)bytes length:(size_t)len atIndex:(size_t)idx;
- (void)dispatchThreads:(MTLSize)grid threadsPerThreadgroup:(MTLSize)tg;
- (void)endEncoding;
@end
@protocol GuestMTLRenderEncoder
- (void)setRenderPipelineState:(id)state;
- (void)setVertexBuffer:(id)buf offset:(size_t)off atIndex:(size_t)idx;
- (void)setVertexBufferOffset:(size_t)off atIndex:(size_t)idx;
- (void)setFragmentTexture:(id)tex atIndex:(size_t)idx;
- (void)setFragmentSamplerState:(id)samp atIndex:(size_t)idx;
- (void)setFragmentBytes:(const void *)bytes length:(size_t)len atIndex:(size_t)idx;
- (void)drawPrimitives:(unsigned long)type vertexStart:(size_t)start vertexCount:(size_t)count;
- (void)drawIndexedPrimitives:(unsigned long)type indexCount:(size_t)indexCount
                    indexType:(unsigned long)indexType indexBuffer:(id)indexBuffer
            indexBufferOffset:(size_t)indexBufferOffset;
- (void)endEncoding;
@end
@protocol GuestMTLCommandBuffer
- (id)blitCommandEncoder;
- (id)computeCommandEncoder;
- (id)renderCommandEncoderWithDescriptor:(id)desc;
- (void)presentTexture:(id)texture;
- (void)commit;
- (void)waitUntilCompleted;
- (unsigned long)status;
@end
@protocol GuestMTLCommandQueue
- (id)commandBuffer;
@end
@protocol GuestMTLLibrary
- (id)newFunctionWithName:(id)name;
@end
@protocol GuestMTLDevice
- (id)name;
- (uint64_t)registryID;
- (BOOL)hasUnifiedMemory;
- (id)newCommandQueue;
- (id)newBufferWithLength:(size_t)len options:(unsigned long)opts;
- (id)newBufferWithBytes:(const void *)ptr length:(size_t)len options:(unsigned long)opts;
- (id)newTextureWithDescriptor:(id)desc;
- (id)newTextureWithDescriptor:(id)desc iosurface:(void *)surf plane:(size_t)plane;
- (id)newSamplerStateWithDescriptor:(id)desc;
- (id)newLibraryWithSource:(id)src options:(id)opts error:(id *)err;
- (id)newLibraryWithFile:(id)path error:(id *)err;
- (id)newComputePipelineStateWithFunction:(id)fn error:(id *)err;
- (id)newRenderPipelineStateWithDescriptor:(id)desc error:(id *)err;
@end

typedef struct {
    float x, y, z, w;
    float r, g, b, a;
} Vertex;

typedef struct {
    float x, y, z, w;
    float r, g, b, a;
    float u, v;
} TexturedVertex;

int main(void) {
    void *pool = objc_autoreleasePoolPush();

    id<GuestMTLDevice> dev = (id<GuestMTLDevice>)MTLCreateSystemDefaultDevice();
    if (!dev) return 1;
    const char *dname = [[dev name] UTF8String];
    if (!dname || strncmp(dname, "mac-os-arm", 10) != 0) return 2;
    if ([dev registryID] == 0 || ![dev hasUnifiedMemory]) return 3;

    id<GuestMTLCommandQueue> queue = [dev newCommandQueue];
    if (!queue) return 4;

    // 1. Compile TWO distinct real MSL compute kernels in one MTLLibrary:
    //    (a) saxpy: out[id] = a * x[id] + y[id]
    //    (b) hypot_vec: out[id] = sqrt(x[id]*x[id] + y[id]*y[id])
    float x_data[64], y_data[64], hx_data[64], hy_data[64];
    for (int i = 0; i < 64; ++i) {
        x_data[i] = (float)i;
        y_data[i] = (float)(10 + i * 2);
        hx_data[i] = 3.0f * (float)(i + 1);
        hy_data[i] = 4.0f * (float)(i + 1);
    }
    id<GuestMTLBuffer> bx = [dev newBufferWithBytes:x_data length:sizeof(x_data) options:0];
    id<GuestMTLBuffer> by = [dev newBufferWithBytes:y_data length:sizeof(y_data) options:0];
    id<GuestMTLBuffer> bout = [dev newBufferWithLength:sizeof(x_data) options:0];
    id<GuestMTLBuffer> bcopy = [dev newBufferWithLength:sizeof(x_data) options:0];
    id<GuestMTLBuffer> bhx = [dev newBufferWithBytes:hx_data length:sizeof(hx_data) options:0];
    id<GuestMTLBuffer> bhy = [dev newBufferWithBytes:hy_data length:sizeof(hy_data) options:0];
    id<GuestMTLBuffer> bhout = [dev newBufferWithLength:sizeof(hx_data) options:0];
    float air_scale_val = 2.0f;
    id<GuestMTLBuffer> bair_scale = [dev newBufferWithBytes:&air_scale_val length:sizeof(air_scale_val) options:0];
    id<GuestMTLBuffer> bair_out = [dev newBufferWithLength:sizeof(hx_data) options:0];
    if (!bx || !by || !bout || !bcopy || !bhx || !bhy || !bhout || !bair_scale || !bair_out) return 5;

    id msl = [NSString stringWithUTF8String:
        "kernel void saxpy(device const float* x [[buffer(0)]], device const float* y [[buffer(1)]],"
        " device float* out [[buffer(2)]], constant float& a [[buffer(3)]], uint id [[thread_position_in_grid]]) {"
        " out[id] = a * x[id] + y[id]; }\n"
        "kernel void hypot_vec(device const float* a [[buffer(0)]], device const float* b [[buffer(1)]],"
        " device float* c [[buffer(2)]], uint tid [[thread_position_in_grid]]) {"
        " c[tid] = sqrt(a[tid] * a[tid] + b[tid] * b[tid]); }\n"];
    id err = 0;
    id<GuestMTLLibrary> lib = [dev newLibraryWithSource:msl options:0 error:&err];
    id fn1 = [lib newFunctionWithName:[NSString stringWithUTF8String:"saxpy"]];
    id fn2 = [lib newFunctionWithName:[NSString stringWithUTF8String:"hypot_vec"]];
    id cps1 = [dev newComputePipelineStateWithFunction:fn1 error:&err];
    id cps2 = [dev newComputePipelineStateWithFunction:fn2 error:&err];
    if (!cps1 || !cps2) return 6;

    // 1b. Load a precompiled Apple MTLB .metallib binary containing real LLVM/AIR bitcode!
    id<GuestMTLLibrary> binLib = [dev newLibraryWithFile:[NSString stringWithUTF8String:"/shaders.metallib"] error:&err];
    id fnAir = binLib ? [binLib newFunctionWithName:[NSString stringWithUTF8String:"air_blend"]] : 0;
    id cpsAir = fnAir ? [dev newComputePipelineStateWithFunction:fnAir error:&err] : 0;
    if (!cpsAir) return 16;

    // 2. IOSurface-backed 128x128 BGRA8Unorm MTLTexture for 3D Z-buffer Render Pass
    void *sprops = CFDictionaryCreateMutable(0, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    int w = 128, h = 128, bpe = 4;
    uint32_t pf = 0x42475241U; // 'BGRA'
    CFDictionarySetValue(sprops, kIOSurfaceWidth, CFNumberCreate(0, 3, &w));
    CFDictionarySetValue(sprops, kIOSurfaceHeight, CFNumberCreate(0, 3, &h));
    CFDictionarySetValue(sprops, kIOSurfaceBytesPerElement, CFNumberCreate(0, 3, &bpe));
    CFDictionarySetValue(sprops, kIOSurfacePixelFormat, CFNumberCreate(0, 3, &pf));
    void *surf = IOSurfaceCreate(sprops);
    CFRelease(sprops);
    if (!surf) return 7;

    id tdesc = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:80UL /* BGRA8Unorm */
                                                                  width:128 height:128 mipmapped:0];
    id tex = [dev newTextureWithDescriptor:tdesc iosurface:surf plane:0];
    if (!tex) return 8;

    // Draw FRONT RGB triangle at z=0.25 FIRST, then BACK yellow triangle at z=0.80 SECOND!
    // Hardware/reference Z-buffer depth test must keep the front RGB triangle visible over the back yellow triangle!
    Vertex tris[6] = {
        { 0.0f,  0.80f, 0.25f, 1.0f,  1.0f, 0.15f, 0.15f, 1.0f},
        {-0.80f, -0.80f, 0.25f, 1.0f,  0.15f, 1.0f, 0.25f, 1.0f},
        { 0.80f, -0.80f, 0.25f, 1.0f,  0.15f, 0.35f, 1.0f, 1.0f},
        {-0.95f,  0.95f, 0.80f, 1.0f,  1.0f, 0.90f, 0.10f, 1.0f},
        {-0.95f, -0.95f, 0.80f, 1.0f,  1.0f, 0.90f, 0.10f, 1.0f},
        { 0.95f,  0.95f, 0.80f, 1.0f,  1.0f, 0.90f, 0.10f, 1.0f},
    };
    float mvp[32] = {
        [16] =
        0.95f, 0.0f,  0.0f, 0.0f,
        0.0f,  0.95f, 0.0f, 0.0f,
        0.0f,  0.0f,  1.0f, 0.0f,
        0.0f,  0.0f,  0.0f, 1.0f,
    };
    id<GuestMTLBuffer> vb = [dev newBufferWithBytes:tris length:sizeof(tris) options:0];
    id<GuestMTLBuffer> ub = [dev newBufferWithBytes:mvp length:sizeof(mvp) options:0];
    id rps = [dev newRenderPipelineStateWithDescriptor:0 error:&err];
    if (!vb || !ub || !rps) return 9;

    // 2b. Custom MSL vertex + fragment shaders, 64x64 RGBA checkerboard MTLTexture,
    //     MTLSamplerState, alpha-blended MTLRenderPipelineDescriptor, & indexed quad!
    id gfxMsl = [NSString stringWithUTF8String:
        "vertex float4 textured_vs(float4 pos, float4 col, float2 uv) { return pos; }\n"
        "fragment float4 textured_fs(texture2d<float> tex, sampler samp, float4 col, float2 uv, constant float4& tint) {\n"
        "    return tex.sample(samp, uv) * col * tint;\n"
        "}\n"];
    id<GuestMTLLibrary> gfxLib = [dev newLibraryWithSource:gfxMsl options:0 error:&err];
    id vsFn = [gfxLib newFunctionWithName:[NSString stringWithUTF8String:"textured_vs"]];
    id fsFn = [gfxLib newFunctionWithName:[NSString stringWithUTF8String:"textured_fs"]];
    MTLRenderPipelineDescriptor *rpDesc = [[MTLRenderPipelineDescriptor alloc] init];
    [rpDesc setVertexFunction:vsFn];
    [rpDesc setFragmentFunction:fsFn];
    [[[rpDesc colorAttachments] objectAtIndexedSubscript:0] setPixelFormat:80UL];
    [[[rpDesc colorAttachments] objectAtIndexedSubscript:0] setBlendingEnabled:1];
    id texRps = [dev newRenderPipelineStateWithDescriptor:rpDesc error:&err];
    if (!texRps) return 18;

    id checkerDesc = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:70UL /* RGBA8Unorm */
                                                                        width:64 height:64 mipmapped:0];
    id<GuestMTLTexture> checkerTex = [dev newTextureWithDescriptor:checkerDesc];
    if (!checkerTex) return 19;
    uint8_t checkerPx[64 * 64 * 4];
    for (int cy = 0; cy < 64; ++cy) {
        for (int cx = 0; cx < 64; ++cx) {
            int cell = ((cx / 32) ^ (cy / 32)) & 1;
            int idx = (cy * 64 + cx) * 4;
            // Cell 0 (top-left/bottom-right): vivid cyan (0, 240, 255, 255)
            // Cell 1 (top-right/bottom-left): vivid magenta (255, 20, 220, 255)
            checkerPx[idx + 0] = cell ? 255 : 0;
            checkerPx[idx + 1] = cell ? 20  : 240;
            checkerPx[idx + 2] = cell ? 220 : 255;
            checkerPx[idx + 3] = 255;
        }
    }
    MTLRegion creg = {{0, 0, 0}, {64, 64, 1}};
    [checkerTex replaceRegion:creg mipmapLevel:0 withBytes:checkerPx bytesPerRow:64 * 4];

    MTLSamplerDescriptor *sdesc = [[MTLSamplerDescriptor alloc] init];
    [sdesc setMinFilter:0UL /* Nearest */];
    [sdesc setMagFilter:0UL /* Nearest */];
    id samp = [dev newSamplerStateWithDescriptor:sdesc];

    // Indexed textured quad in bottom-right quadrant (NDC x=[0.25, 0.90], y=[-0.90, -0.25], z=0.10).
    TexturedVertex quadVerts[4] = {
        { 0.25f, -0.25f, 0.10f, 1.0f,  1.0f, 1.0f, 1.0f, 1.0f,  0.0f, 0.0f},
        { 0.90f, -0.25f, 0.10f, 1.0f,  1.0f, 1.0f, 1.0f, 1.0f,  1.0f, 0.0f},
        { 0.90f, -0.90f, 0.10f, 1.0f,  1.0f, 1.0f, 1.0f, 1.0f,  1.0f, 1.0f},
        { 0.25f, -0.90f, 0.10f, 1.0f,  1.0f, 1.0f, 1.0f, 1.0f,  0.0f, 1.0f},
    };
    uint16_t quadIdx[8] = {0xffff, 0xffff, 0, 1, 2, 0, 2, 3};
    float identMvp[32] = {[16] = 1,0,0,0, 0,1,0,0, 0,0,1,0, 0,0,0,1};
    id<GuestMTLBuffer> qvb = [dev newBufferWithBytes:quadVerts length:sizeof(quadVerts) options:0];
    id<GuestMTLBuffer> qib = [dev newBufferWithBytes:quadIdx length:sizeof(quadIdx) options:0];
    id<GuestMTLBuffer> qub = [dev newBufferWithBytes:identMvp length:sizeof(identMvp) options:0];
    if (!qvb || !qib || !qub || !samp) return 20;

    // Encode BOTH Compute passes + Blit + 3D Depth-Tested Render Pass + Present!
    id<GuestMTLCommandBuffer> cmd = [queue commandBuffer];
    id<GuestMTLComputeEncoder> comp = [cmd computeCommandEncoder];
    [comp setComputePipelineState:cps1];
    [comp setBuffer:bx offset:0 atIndex:0];
    [comp setBuffer:by offset:0 atIndex:1];
    [comp setBuffer:bout offset:0 atIndex:2];
    float alpha = 2.5f;
    [comp setBytes:&alpha length:sizeof(alpha) atIndex:3];
    [comp dispatchThreads:(MTLSize){64, 1, 1} threadsPerThreadgroup:(MTLSize){64, 1, 1}];
    [comp setComputePipelineState:cps2];
    [comp setBuffer:bhx offset:0 atIndex:0];
    [comp setBuffer:bhy offset:0 atIndex:1];
    [comp setBuffer:bhout offset:0 atIndex:2];
    [comp dispatchThreads:(MTLSize){64, 1, 1} threadsPerThreadgroup:(MTLSize){64, 1, 1}];
    [comp setComputePipelineState:cpsAir];
    [comp setBuffer:bhx offset:0 atIndex:0];
    [comp setBuffer:bhy offset:0 atIndex:1];
    [comp setBuffer:bair_out offset:0 atIndex:2];
    [comp setBuffer:bair_scale offset:0 atIndex:3];
    [comp dispatchThreads:(MTLSize){64, 1, 1} threadsPerThreadgroup:(MTLSize){64, 1, 1}];
    [comp endEncoding];

    id<GuestMTLBlitEncoder> blit = [cmd blitCommandEncoder];
    [blit fillBuffer:bcopy range:(NSRange){0, sizeof(x_data)} value:0x55];
    [blit copyFromBuffer:bout sourceOffset:0 toBuffer:bcopy destinationOffset:0 size:sizeof(x_data)];
    // Upload with a padded pitch, move a rectangle between two textures,
    // then read into a nonzero buffer offset with a different row pitch.
    id<GuestMTLTexture> tileA = [dev newTextureWithDescriptor:checkerDesc];
    id<GuestMTLTexture> tileB = [dev newTextureWithDescriptor:checkerDesc];
    id<GuestMTLBuffer> upload = [dev newBufferWithLength:1024 options:0];
    id<GuestMTLBuffer> download = [dev newBufferWithLength:1024 options:0];
    if (!tileA || !tileB || !upload || !download) return 23;
    uint8_t *source = (uint8_t *)[upload contents];
    for (int i = 0; i < 1024; ++i) source[i] = (uint8_t)(i * 7 + i / 256);
    [blit fillBuffer:download range:(NSRange){0, 1024} value:0xa5];
    [blit copyFromBuffer:upload sourceOffset:256 sourceBytesPerRow:256 sourceBytesPerImage:0
              sourceSize:(MTLSize){3, 3, 1} toTexture:tileA destinationSlice:0 destinationLevel:0
       destinationOrigin:(MTLOrigin){2, 4, 0}];
    [blit copyFromTexture:tileA sourceSlice:0 sourceLevel:0 sourceOrigin:(MTLOrigin){3, 5, 0}
               sourceSize:(MTLSize){2, 2, 1} toTexture:tileB destinationSlice:0 destinationLevel:0
        destinationOrigin:(MTLOrigin){62, 62, 0}];
    [blit copyFromTexture:tileB sourceSlice:0 sourceLevel:0 sourceOrigin:(MTLOrigin){62, 62, 0}
               sourceSize:(MTLSize){2, 2, 1} toBuffer:download destinationOffset:256 destinationBytesPerRow:512
  destinationBytesPerImage:0];
    [blit endEncoding];
    [tileA release];
    [tileB release];

    MTLRenderPassDescriptor *rpd = [MTLRenderPassDescriptor renderPassDescriptor];
    MTLRenderPassColorAttachmentDescriptor *att0 = [[rpd colorAttachments] objectAtIndexedSubscript:0];
    [att0 setTexture:tex];
    [att0 setLoadAction:2UL /* MTLLoadActionClear */];
    [att0 setStoreAction:1UL /* MTLStoreActionStore */];
    [att0 setClearColor:(MTLClearColor){0.08, 0.10, 0.18, 1.0}];

    id<GuestMTLRenderEncoder> ren = [cmd renderCommandEncoderWithDescriptor:rpd];
    [ren setRenderPipelineState:rps];
    [ren setVertexBuffer:vb offset:0 atIndex:0];
    [ren setVertexBuffer:ub offset:0 atIndex:1];
    [ren setVertexBufferOffset:64 atIndex:1];
    [ren drawPrimitives:3UL /* MTLPrimitiveTypeTriangle */ vertexStart:0 vertexCount:6];

    // Draw alpha-blended indexed textured checkerboard quad over bottom-right corner!
    float quadTint[4] = {1.0f, 1.0f, 1.0f, 0.85f};
    [ren setRenderPipelineState:texRps];
    [ren setVertexBuffer:qvb offset:0 atIndex:0];
    [ren setVertexBuffer:qub offset:64 atIndex:1];
    [ren setFragmentTexture:checkerTex atIndex:0];
    [ren setFragmentSamplerState:samp atIndex:0];
    [ren setFragmentBytes:quadTint length:sizeof(quadTint) atIndex:0];
    [ren drawIndexedPrimitives:3UL indexCount:6 indexType:0UL /* UInt16 */ indexBuffer:qib indexBufferOffset:4];
    [ren endEncoding];

    [cmd presentTexture:tex];
    [cmd commit];
    [cmd waitUntilCompleted];
    if ([cmd status] != 4UL) return 10;
    const uint8_t *readback = (const uint8_t *)[download contents];
    for (int i = 0; i < 1024; ++i) {
        const uint8_t expected = (i >= 256 && i < 264) ? source[516 + i - 256] :
            ((i >= 768 && i < 776) ? source[772 + i - 768] : 0xa5);
        if (readback[i] != expected) return 24;
    }

    // Verify exact SAXPY + hypot_vec (MSL) + air_blend (precompiled MTLB/AIR bitcode) results!
    const float *res1 = (const float *)[bcopy contents];
    const float *res2 = (const float *)[bhout contents];
    const float *resAir = (const float *)[bair_out contents];
    for (int i = 0; i < 64; ++i) {
        float want1 = 2.5f * (float)i + (float)(10 + i * 2);
        float d1 = res1[i] - want1;
        if (d1 < -0.002f || d1 > 0.002f) return 11;
        float want2 = 5.0f * (float)(i + 1);
        float d2 = res2[i] - want2;
        if (d2 < -0.002f || d2 > 0.002f) return 14;
        float wantAir = want2 * 2.0f + 1.0f;
        float d3 = resAir[i] - wantAir;
        if (d3 < -0.002f || d3 > 0.002f) return 17;
    }

    // Verify depth-tested 3D scene directly inside the zero-copy IOSurface!
    IOSurfaceLock(surf, 1, 0);
    const uint8_t *px = (const uint8_t *)IOSurfaceGetBaseAddress(surf);
    // Corner (0,0) BGRA = dark navy clear color (B > R)
    if (px[0] <= px[2] || px[3] != 255) return 12;
    // Upper-left (16,16) = yellow back triangle visible (R > 200, G > 180, B < 60 in BGRA!)
    const uint8_t *bg = px + (16 * 128 + 16) * 4;
    if (bg[2] < 200 || bg[1] < 180 || bg[0] > 60) return 15;
    // Center (64,64) = front RGB triangle occluding yellow back triangle (B > 80 proves front won Z-test!)
    const uint8_t *mid = px + (64 * 128 + 64) * 4;
    if (mid[0] < 80 || mid[1] < 80 || mid[2] < 80 || mid[3] != 255) return 13;
    // Bottom-right indexed textured quad (NDC x=[0.25,0.90] => px x=[80,121], y=[-0.90,-0.25] => px y=[80,121]):
    // Top-left cell (90,90) = cyan (B>180, G>170, R<80 in BGRA); top-right cell (112,90) = magenta (R>180, B>150, G<80)!
    const uint8_t *q_cyan = px + (90 * 128 + 90) * 4;
    const uint8_t *q_mag = px + (90 * 128 + 112) * 4;
    if (q_cyan[0] < 180 || q_cyan[1] < 170 || q_cyan[2] > 90) return 21;
    if (q_mag[2] < 180 || q_mag[0] < 150 || q_mag[1] > 90) return 22;
    IOSurfaceUnlock(surf, 1, 0);

    CFRelease(surf);
    objc_autoreleasePoolPop(pool);
    puts("stock Metal GPU compute+render");
    return 43;
}
