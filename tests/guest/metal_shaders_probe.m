// Unmodified stock macOS 27 Metal.framework custom MSL vertex + fragment shaders probe:
// exercises runtime MSL compilation (`newLibraryWithSource:`) for:
//   1. Custom struct-returning vertex shader (BGR color swap + explicit mvp * pos)
//   2. Custom procedural SDF circle fragment shader (`FragIn [[stage_in]]`, distance, smoothstep, mix, .rgb)
//   3. Custom textured luminance color-grading fragment shader (`tex.sample`, `dot`, `mix`)

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

extern int puts(const char *s);
extern void *objc_autoreleasePoolPush(void);
extern void objc_autoreleasePoolPop(void *pool);
extern void *MTLCreateSystemDefaultDevice(void);

typedef struct { double red, green, blue, alpha; } MTLClearColor;
typedef struct { size_t x, y, z; } MTLOrigin;
typedef struct { size_t width, height, depth; } MTLSize;
typedef struct { MTLOrigin origin; MTLSize size; } MTLRegion;

@interface NSObject
+ (id)alloc;
- (id)init;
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

@interface MTLRenderPassColorAttachmentDescriptor : NSObject
- (void)setTexture:(id)tex;
- (void)setLoadAction:(unsigned long)action;
- (void)setClearColor:(MTLClearColor)color;
@end

@interface MTLRenderPassColorAttachmentDescriptorArray : NSObject
- (MTLRenderPassColorAttachmentDescriptor *)objectAtIndexedSubscript:(size_t)idx;
@end

@interface MTLRenderPassDescriptor : NSObject
+ (id)renderPassDescriptor;
- (MTLRenderPassColorAttachmentDescriptorArray *)colorAttachments;
@end

@interface MTLRenderPipelineColorAttachmentDescriptor : NSObject
- (void)setPixelFormat:(unsigned long)fmt;
@end

@interface MTLRenderPipelineColorAttachmentDescriptorArray : NSObject
- (MTLRenderPipelineColorAttachmentDescriptor *)objectAtIndexedSubscript:(size_t)idx;
@end

@interface MTLRenderPipelineDescriptor : NSObject
- (void)setVertexFunction:(id)fn;
- (void)setFragmentFunction:(id)fn;
- (MTLRenderPipelineColorAttachmentDescriptorArray *)colorAttachments;
@end

@protocol GuestMTLTexture
- (void)replaceRegion:(MTLRegion)region mipmapLevel:(size_t)level withBytes:(const void *)bytes bytesPerRow:(size_t)bpr;
- (void)getBytes:(void *)bytes bytesPerRow:(size_t)bpr fromRegion:(MTLRegion)region mipmapLevel:(size_t)level;
@end

@protocol GuestMTLRenderEncoder
- (void)setRenderPipelineState:(id)state;
- (void)setVertexBuffer:(id)buf offset:(size_t)off atIndex:(size_t)idx;
- (void)setFragmentTexture:(id)tex atIndex:(size_t)idx;
- (void)setFragmentBytes:(const void *)bytes length:(size_t)len atIndex:(size_t)idx;
- (void)drawPrimitives:(unsigned long)type vertexStart:(size_t)start vertexCount:(size_t)count;
- (void)endEncoding;
@end

@protocol GuestMTLCommandBuffer
- (id<GuestMTLRenderEncoder>)renderCommandEncoderWithDescriptor:(id)desc;
- (void)commit;
- (void)waitUntilCompleted;
@end

@protocol GuestMTLCommandQueue
- (id<GuestMTLCommandBuffer>)commandBuffer;
@end

@protocol GuestMTLLibrary
- (id)newFunctionWithName:(id)name;
@end

@protocol GuestMTLDevice
- (id<GuestMTLCommandQueue>)newCommandQueue;
- (id)newBufferWithBytes:(const void *)ptr length:(size_t)len options:(unsigned long)opts;
- (id<GuestMTLTexture>)newTextureWithDescriptor:(id)desc;
- (id<GuestMTLLibrary>)newLibraryWithSource:(id)src options:(id)opts error:(id *)err;
- (id)newRenderPipelineStateWithDescriptor:(id)desc error:(id *)err;
@end

typedef struct {
    float x, y, z, w;
    float r, g, b, a;
    float u, v;
} Vertex;

static int fail(const char *msg) {
    puts(msg);
    return 1;
}

static int iabs(int v) { return v < 0 ? -v : v; }

int main(void) {
    void *pool = objc_autoreleasePoolPush();
    id<GuestMTLDevice> dev = (id<GuestMTLDevice>)MTLCreateSystemDefaultDevice();
    if (!dev) return fail("MTLCreateSystemDefaultDevice failed");
    id<GuestMTLCommandQueue> queue = [dev newCommandQueue];
    if (!queue) return fail("newCommandQueue failed");

    id msl = [NSString stringWithUTF8String:
        "struct VSOut { float4 position [[position]]; float4 color; float2 uv; };\n"
        "vertex VSOut swap_vs(float4 pos, float4 col, float2 uv, constant float4x4& mvp) {\n"
        "  VSOut o;\n"
        "  o.position = mvp * pos;\n"
        "  o.color = float4(col.b, col.g, col.r, col.a);\n"
        "  o.uv = uv;\n"
        "  return o;\n"
        "}\n"
        "struct FragIn { float4 position [[position]]; float4 color; float2 uv; };\n"
        "fragment float4 sdf_circle_fs(FragIn in [[stage_in]], constant float4& tint [[buffer(0)]]) {\n"
        "  float d = distance(in.uv, float2(0.5f, 0.5f));\n"
        "  float mask = 1.0f - smoothstep(0.28f, 0.32f, d);\n"
        "  float3 rgb = mix(float3(0.1f, 0.2f, 0.8f), in.color.rgb * tint.rgb, mask);\n"
        "  return float4(rgb, 1.0f);\n"
        "}\n"
        "vertex float4 pass_vs(float4 pos, float4 col, float2 uv) { return pos; }\n"
        "fragment float4 luma_grade_fs(texture2d<float> tex, sampler samp, float4 col, float2 uv, constant float4& tint) {\n"
        "  float4 s = tex.sample(samp, uv);\n"
        "  float luma = dot(s.rgb, float3(0.25f, 0.5f, 0.25f));\n"
        "  return float4(mix(s.rgb, float3(luma), tint.x), 1.0f);\n"
        "}\n"];

    id err = 0;
    id<GuestMTLLibrary> lib = [dev newLibraryWithSource:msl options:0 error:&err];
    if (!lib) return fail("newLibraryWithSource failed");

    MTLRenderPipelineDescriptor *d1 = [[MTLRenderPipelineDescriptor alloc] init];
    [d1 setVertexFunction:[lib newFunctionWithName:[NSString stringWithUTF8String:"swap_vs"]]];
    [d1 setFragmentFunction:[lib newFunctionWithName:[NSString stringWithUTF8String:"sdf_circle_fs"]]];
    [[[d1 colorAttachments] objectAtIndexedSubscript:0] setPixelFormat:70UL];
    id pso1 = [dev newRenderPipelineStateWithDescriptor:d1 error:&err];
    if (!pso1) return fail("create SDF render pipeline failed");

    MTLRenderPipelineDescriptor *d2 = [[MTLRenderPipelineDescriptor alloc] init];
    [d2 setVertexFunction:[lib newFunctionWithName:[NSString stringWithUTF8String:"pass_vs"]]];
    [d2 setFragmentFunction:[lib newFunctionWithName:[NSString stringWithUTF8String:"luma_grade_fs"]]];
    [[[d2 colorAttachments] objectAtIndexedSubscript:0] setPixelFormat:70UL];
    id pso2 = [dev newRenderPipelineStateWithDescriptor:d2 error:&err];
    if (!pso2) return fail("create luma-grade render pipeline failed");

    id tdesc = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:70UL /* RGBA8Unorm */
                                                                  width:64 height:64 mipmapped:0];
    id<GuestMTLTexture> target = [dev newTextureWithDescriptor:tdesc];
    id sdesc = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:70UL width:4 height:4 mipmapped:0];
    id<GuestMTLTexture> srcTex = [dev newTextureWithDescriptor:sdesc];
    if (!target || !srcTex) return fail("create textures failed");

    uint8_t solid[4 * 4 * 4];
    for (int i = 0; i < 16; ++i) {
        solid[i * 4 + 0] = 200;
        solid[i * 4 + 1] = 100;
        solid[i * 4 + 2] = 40;
        solid[i * 4 + 3] = 255;
    }
    MTLRegion sreg = {{0, 0, 0}, {4, 4, 1}};
    [srcTex replaceRegion:sreg mipmapLevel:0 withBytes:solid bytesPerRow:16];

    Vertex quad[6] = {
        {-1.0f,  1.0f, 0.2f, 1.0f,  0.0f, 0.5f, 1.0f, 1.0f,  0.0f, 0.0f},
        { 1.0f,  1.0f, 0.2f, 1.0f,  0.0f, 0.5f, 1.0f, 1.0f,  1.0f, 0.0f},
        { 1.0f, -1.0f, 0.2f, 1.0f,  0.0f, 0.5f, 1.0f, 1.0f,  1.0f, 1.0f},
        {-1.0f,  1.0f, 0.2f, 1.0f,  0.0f, 0.5f, 1.0f, 1.0f,  0.0f, 0.0f},
        { 1.0f, -1.0f, 0.2f, 1.0f,  0.0f, 0.5f, 1.0f, 1.0f,  1.0f, 1.0f},
        {-1.0f, -1.0f, 0.2f, 1.0f,  0.0f, 0.5f, 1.0f, 1.0f,  0.0f, 1.0f},
    };
    float identity[16] = {1,0,0,0, 0,1,0,0, 0,0,1,0, 0,0,0,1};
    id vb = [dev newBufferWithBytes:quad length:sizeof(quad) options:0];
    id ub = [dev newBufferWithBytes:identity length:sizeof(identity) options:0];

    // Pass 1: Custom struct VS + SDF circle FS!
    MTLRenderPassDescriptor *rp = [MTLRenderPassDescriptor renderPassDescriptor];
    MTLRenderPassColorAttachmentDescriptor *att = [[rp colorAttachments] objectAtIndexedSubscript:0];
    [att setTexture:target];
    [att setLoadAction:2UL /* Clear */];
    MTLClearColor blk = {0.0, 0.0, 0.0, 1.0};
    [att setClearColor:blk];

    float tint1[4] = {0.8f, 1.0f, 1.0f, 1.0f};
    id<GuestMTLCommandBuffer> cb1 = [queue commandBuffer];
    id<GuestMTLRenderEncoder> enc1 = [cb1 renderCommandEncoderWithDescriptor:rp];
    [enc1 setRenderPipelineState:pso1];
    [enc1 setVertexBuffer:vb offset:0 atIndex:0];
    [enc1 setVertexBuffer:ub offset:0 atIndex:1];
    [enc1 setFragmentBytes:tint1 length:sizeof(tint1) atIndex:0];
    [enc1 drawPrimitives:3UL vertexStart:0 vertexCount:6];
    [enc1 endEncoding];
    [cb1 commit];
    [cb1 waitUntilCompleted];

    uint8_t fb[64 * 64 * 4];
    MTLRegion freg = {{0, 0, 0}, {64, 64, 1}};
    [target getBytes:fb bytesPerRow:256 fromRegion:freg mipmapLevel:0];
    const uint8_t *center = fb + (32 * 64 + 32) * 4;
    const uint8_t *corner = fb + (2 * 64 + 2) * 4;
    if (iabs((int)center[0] - 204) > 3 || iabs((int)center[1] - 128) > 3 ||
        iabs((int)center[2] - 0) > 3 || center[3] != 255) {
        return fail("stock Metal SDF center pixel mismatch");
    }
    if (iabs((int)corner[0] - 26) > 3 || iabs((int)corner[1] - 51) > 3 ||
        iabs((int)corner[2] - 204) > 3 || corner[3] != 255) {
        return fail("stock Metal SDF corner pixel mismatch");
    }

    // Pass 2: Custom textured luminance color-grading FS!
    float tint2[4] = {1.0f, 0.0f, 0.0f, 1.0f};
    id<GuestMTLCommandBuffer> cb2 = [queue commandBuffer];
    id<GuestMTLRenderEncoder> enc2 = [cb2 renderCommandEncoderWithDescriptor:rp];
    [enc2 setRenderPipelineState:pso2];
    [enc2 setVertexBuffer:vb offset:0 atIndex:0];
    [enc2 setVertexBuffer:ub offset:0 atIndex:1];
    [enc2 setFragmentTexture:srcTex atIndex:0];
    [enc2 setFragmentBytes:tint2 length:sizeof(tint2) atIndex:0];
    [enc2 drawPrimitives:3UL vertexStart:0 vertexCount:6];
    [enc2 endEncoding];
    [cb2 commit];
    [cb2 waitUntilCompleted];

    [target getBytes:fb bytesPerRow:256 fromRegion:freg mipmapLevel:0];
    if (iabs((int)center[0] - 110) > 3 || iabs((int)center[1] - 110) > 3 ||
        iabs((int)center[2] - 110) > 3 || center[3] != 255) {
        return fail("stock Metal luma-grade pixel mismatch");
    }

    objc_autoreleasePoolPop(pool);
    puts("stock metal shaders ok");
    return 43;
}
