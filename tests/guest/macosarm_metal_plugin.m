#include <stddef.h>
#include <stdint.h>

typedef signed char BOOL;
#define YES ((BOOL)1)
#define NO  ((BOOL)0)

extern uint32_t mach_task_self_;
extern int IOServiceOpen(uint32_t service, uint32_t owningTask, uint32_t type, uint32_t *connect);
extern int IOServiceClose(uint32_t connect);
extern int IOConnectCallMethod(uint32_t connection, uint32_t selector,
                               const uint64_t *input, uint32_t inputCnt,
                               const void *inputStruct, size_t inputStructCnt,
                               uint64_t *output, uint32_t *outputCnt,
                               void *outputStruct, size_t *outputStructCnt);
extern uint32_t IOSurfaceGetID(void *surface);
extern void *malloc(size_t n);
extern void *realloc(void *p, size_t n);
extern void free(void *p);
extern void *_Block_copy(const void *block);
extern void _Block_release(const void *block);
extern void *memcpy(void *dst, const void *src, size_t n);
extern size_t strlen(const char *s);
extern const char *strstr(const char *hay, const char *needle);
extern int open(const char *path, int oflag, ...);
extern long read(int fd, void *buf, size_t nbyte);
extern int close(int fd);
extern void *dispatch_data_create_map(void *data, const void **buffer_ptr, size_t *size_ptr);
extern void dispatch_release(void *obj);

typedef struct { double red, green, blue, alpha; } MTLClearColor;
typedef struct { size_t width, height, depth; } MTLSize;
typedef struct { size_t x, y, z; } MTLOrigin;
typedef struct { MTLOrigin origin; MTLSize size; } MTLRegion;
typedef struct { size_t location, length; } NSRange;

// Minimal Objective-C base declarations without requiring an Apple SDK.
@interface NSObject {
    void *isa;
}
+ (id)alloc;
- (id)init;
- (id)retain;
- (id)autorelease;
- (void)release;
- (void)dealloc;
@end

@interface NSString : NSObject
- (const char *)UTF8String;
+ (id)stringWithUTF8String:(const char *)cstr;
@end

@interface _MTLDevice : NSObject
- (id)init;
@end

// Host GPU IOKit selectors (include/macosarm/host_gpu.hpp)
enum {
    kGpuMethodGetCaps = 0,
    kGpuMethodCreateBuffer = 1,
    kGpuMethodDestroyBuffer = 2,
    kGpuMethodCreateTexture = 3,
    kGpuMethodDestroyTexture = 4,
    kGpuMethodCreateKernel = 5,
    kGpuMethodSubmitCommandBuffer = 6,
    kGpuMethodCompileShader = 7,
    kGpuMethodCompileMetallib = 8,
    kGpuMethodCreateRenderPipeline = 9,
};

enum {
    kGpuCmdBlitFillBuffer = 1,
    kGpuCmdBlitCopyBuffer = 2,
    kGpuCmdBlitCopyBufferToTexture = 3,
    kGpuCmdBlitCopyTextureToBuffer = 4,
    kGpuCmdComputeDispatch = 5,
    kGpuCmdRenderBeginPass = 6,
    kGpuCmdRenderDrawPrimitives = 7,
    kGpuCmdRenderDrawIndexed = 8,
    kGpuCmdRenderEndPass = 9,
    kGpuCmdPresentTexture = 10,
    kGpuCmdRenderSetFragmentState = 11,
    kGpuCmdPresentDrawable = 12,
    kGpuCmdBlitCopyTexture = 13,
};

enum {
    kIrRet = 1,
    kIrGetTidX = 4,
    kIrLoadF32 = 8,
    kIrStoreF32 = 9,
    kIrFmaF32 = 16,
    kIrLoadUniformF32 = 28,
};

typedef struct {
    uint8_t op;
    uint8_t dst;
    uint8_t src1;
    uint8_t src2;
    uint32_t imm;
} GpuIrInsn;

typedef struct {
    uint8_t *data;
    size_t size;
    size_t cap;
    BOOL invalid;
} CmdBuf;

static void cmd_reserve(CmdBuf *c, size_t extra) {
    if (c->invalid) return;
    if (extra > SIZE_MAX - c->size) { c->invalid = YES; return; }
    if (c->size + extra <= c->cap) return;
    size_t ncap = c->cap ? c->cap : 512;
    while (ncap < c->size + extra) {
        if (ncap > SIZE_MAX / 2) { c->invalid = YES; return; }
        ncap *= 2;
    }
    uint8_t *data = (uint8_t *)realloc(c->data, ncap);
    if (!data) { c->invalid = YES; return; }
    c->data = data;
    c->cap = ncap;
}

static void cmd_u32(CmdBuf *c, uint32_t v) {
    cmd_reserve(c, 4);
    if (c->invalid) return;
    c->data[c->size + 0] = (uint8_t)(v & 0xffU);
    c->data[c->size + 1] = (uint8_t)((v >> 8) & 0xffU);
    c->data[c->size + 2] = (uint8_t)((v >> 16) & 0xffU);
    c->data[c->size + 3] = (uint8_t)((v >> 24) & 0xffU);
    c->size += 4;
}

static void cmd_u64(CmdBuf *c, uint64_t v) {
    cmd_u32(c, (uint32_t)v);
    cmd_u32(c, (uint32_t)(v >> 32));
}

static void cmd_f32(CmdBuf *c, float v) {
    uint32_t bits = 0;
    memcpy(&bits, &v, 4);
    cmd_u32(c, bits);
}

@protocol MTLDevice
@end
@protocol MTLDeviceSPI
@end
@protocol MTLBuffer
@end
@protocol MTLTexture
@end
@protocol MTLTextureImplementation
@end
@protocol MTLFunction
@end

// ---------- MTLBuffer ----------
@interface MacOSArmMTLBuffer : NSObject <MTLBuffer> {
    uint32_t _connect;
    uint32_t _bufferID;
    void *_contents;
    size_t _length;
}
- (id)initWithConnect:(uint32_t)conn bufferID:(uint32_t)bid contents:(void *)ptr length:(size_t)len;
- (void *)contents;
- (size_t)length;
- (uint32_t)gpuBufferID;
@end

@implementation MacOSArmMTLBuffer
- (id)initWithConnect:(uint32_t)conn bufferID:(uint32_t)bid contents:(void *)ptr length:(size_t)len {
    self = [super init];
    if (self) {
        _connect = conn;
        _bufferID = bid;
        _contents = ptr;
        _length = len;
    }
    return self;
}
- (void *)contents { return _contents; }
- (size_t)length { return _length; }
- (uint32_t)gpuBufferID { return _bufferID; }
- (void)dealloc {
    if (_bufferID != 0) {
        uint64_t in_s[1] = {_bufferID};
        IOConnectCallMethod(_connect, kGpuMethodDestroyBuffer, in_s, 1, 0, 0, 0, 0, 0, 0);
        _bufferID = 0;
    }
    [super dealloc];
}
@end

// ---------- MTLTexture ----------
@interface MacOSArmMTLTexture : NSObject <MTLTexture, MTLTextureImplementation> {
    uint32_t _connect;
    uint32_t _textureID;
    size_t _width;
    size_t _height;
    unsigned long _pixelFormat;
    uint32_t _bytesPerRow;
    void *_baseAddress;
    void *_iosurface;
    size_t _iosurfacePlane;
    id _device;
    id _label;
}
- (id)initWithConnect:(uint32_t)conn textureID:(uint32_t)tid width:(size_t)w height:(size_t)h
          pixelFormat:(unsigned long)pf bytesPerRow:(uint32_t)bpr baseAddress:(void *)base
            iosurface:(void *)surf plane:(size_t)plane device:(id)dev;
- (size_t)width;
- (size_t)height;
- (size_t)depth;
- (size_t)mipmapLevelCount;
- (size_t)sampleCount;
- (size_t)arrayLength;
- (unsigned long)textureType;
- (unsigned long)pixelFormat;
- (unsigned long)usage;
- (unsigned long)storageMode;
- (BOOL)isFramebufferOnly;
- (BOOL)allowGPUOptimizedContents;
- (void *)iosurface;
- (size_t)iosurfacePlane;
- (id)device;
- (uint32_t)gpuTextureID;
- (void)replaceRegion:(MTLRegion)region mipmapLevel:(size_t)level withBytes:(const void *)bytes bytesPerRow:(size_t)bpr;
- (void)getBytes:(void *)pixelBytes bytesPerRow:(size_t)bpr fromRegion:(MTLRegion)region mipmapLevel:(size_t)level;
@end

@implementation MacOSArmMTLTexture
- (id)initWithConnect:(uint32_t)conn textureID:(uint32_t)tid width:(size_t)w height:(size_t)h
          pixelFormat:(unsigned long)pf bytesPerRow:(uint32_t)bpr baseAddress:(void *)base
            iosurface:(void *)surf plane:(size_t)plane device:(id)dev {
    self = [super init];
    if (self) {
        _connect = conn;
        _textureID = tid;
        _width = w;
        _height = h;
        _pixelFormat = pf;
        _bytesPerRow = bpr;
        _baseAddress = base;
        _iosurface = surf;
        _iosurfacePlane = plane;
        _device = dev;
    }
    return self;
}
- (size_t)width { return _width; }
- (size_t)height { return _height; }
- (size_t)depth { return 1; }
- (size_t)mipmapLevelCount { return 1; }
- (size_t)sampleCount { return 1; }
- (size_t)arrayLength { return 1; }
- (unsigned long)textureType { return 2UL; /* MTLTextureType2D */ }
- (unsigned long)pixelFormat { return _pixelFormat; }
- (unsigned long)usage { return 5UL; /* ShaderRead | RenderTarget */ }
- (unsigned long)storageMode { return 0UL; /* MTLStorageModeShared */ }
- (BOOL)isFramebufferOnly { return NO; }
- (BOOL)allowGPUOptimizedContents { return NO; }
- (void *)iosurface { return _iosurface; }
- (size_t)iosurfacePlane { return _iosurfacePlane; }
- (id)device { return _device; }
- (id)label { return _label; }
- (void)setLabel:(id)l { _label = l; }
- (uint32_t)gpuTextureID { return _textureID; }
- (void)getBytes:(void *)pixelBytes bytesPerRow:(size_t)bpr fromRegion:(MTLRegion)region mipmapLevel:(size_t)level {
    (void)level;
    if (!_baseAddress || !pixelBytes) return;
    size_t max_w = region.origin.x < _width ? _width - region.origin.x : 0;
    size_t max_h = region.origin.y < _height ? _height - region.origin.y : 0;
    size_t copy_w = region.size.width < max_w ? region.size.width : max_w;
    size_t copy_h = region.size.height < max_h ? region.size.height : max_h;
    size_t row_bytes = copy_w * 4;
    const uint8_t *src = (const uint8_t *)_baseAddress;
    uint8_t *dst = (uint8_t *)pixelBytes;
    for (size_t y = 0; y < copy_h; ++y) {
        memcpy(dst + y * bpr,
               src + (region.origin.y + y) * _bytesPerRow + region.origin.x * 4, row_bytes);
    }
}
- (void)replaceRegion:(MTLRegion)region mipmapLevel:(size_t)level withBytes:(const void *)bytes bytesPerRow:(size_t)bpr {
    (void)level;
    if (!_baseAddress || !bytes) return;
    size_t max_w = region.origin.x < _width ? _width - region.origin.x : 0;
    size_t max_h = region.origin.y < _height ? _height - region.origin.y : 0;
    size_t copy_w = region.size.width < max_w ? region.size.width : max_w;
    size_t copy_h = region.size.height < max_h ? region.size.height : max_h;
    size_t row_bytes = copy_w * 4;
    uint8_t *dst = (uint8_t *)_baseAddress;
    const uint8_t *src = (const uint8_t *)bytes;
    for (size_t y = 0; y < copy_h; ++y) {
        memcpy(dst + (region.origin.y + y) * _bytesPerRow + region.origin.x * 4,
               src + y * bpr, row_bytes);
    }
}
- (void)dealloc {
    if (_textureID != 0) {
        uint64_t in_s[1] = {_textureID};
        IOConnectCallMethod(_connect, kGpuMethodDestroyTexture, in_s, 1, 0, 0, 0, 0, 0, 0);
        _textureID = 0;
    }
    [super dealloc];
}
@end

// ---------- MTLFunction / MTLLibrary / Pipeline States ----------
@interface MacOSArmMTLFunction : NSObject <MTLFunction> {
    id _name;
    uint32_t _kernelID;
    unsigned long _funcType; // 1=Vertex, 2=Fragment, 3=Kernel
}
- (id)initWithName:(id)name kernelID:(uint32_t)kid functionType:(unsigned long)ftype;
- (id)name;
- (uint32_t)gpuKernelID;
- (unsigned long)functionType;
- (unsigned long)patchType;
@end

@implementation MacOSArmMTLFunction
- (id)initWithName:(id)name kernelID:(uint32_t)kid functionType:(unsigned long)ftype {
    self = [super init];
    if (self) { _name = name; _kernelID = kid; _funcType = ftype; }
    return self;
}
- (id)name { return _name; }
- (uint32_t)gpuKernelID { return _kernelID; }
- (unsigned long)functionType { return _funcType; }
- (unsigned long)patchType { return 0UL; }
@end

@interface MacOSArmMTLLibrary : NSObject {
    uint32_t _connect;
    id _source;
    uint8_t *_metallibBytes;
    size_t _metallibLen;
}
- (id)initWithConnect:(uint32_t)conn source:(id)src;
- (id)initWithConnect:(uint32_t)conn metallibBytes:(const void *)bytes length:(size_t)len;
- (id)newFunctionWithName:(id)name;
@end

@implementation MacOSArmMTLLibrary
- (id)initWithConnect:(uint32_t)conn source:(id)src {
    self = [super init];
    if (self) { _connect = conn; _source = src; _metallibBytes = 0; _metallibLen = 0; }
    return self;
}
- (id)initWithConnect:(uint32_t)conn metallibBytes:(const void *)bytes length:(size_t)len {
    self = [super init];
    if (self) {
        _connect = conn;
        _source = 0;
        _metallibBytes = 0;
        _metallibLen = 0;
        if (bytes && len > 0) {
            _metallibBytes = (uint8_t *)malloc(len);
            if (_metallibBytes) {
                memcpy(_metallibBytes, bytes, len);
                _metallibLen = len;
            }
        }
    }
    return self;
}
- (void)dealloc {
    if (_metallibBytes) free(_metallibBytes);
    [super dealloc];
}
- (id)newFunctionWithName:(id)name {
    const char *cname = name ? [name UTF8String] : "";
    uint32_t kid = 0;
    size_t nlen = cname ? strlen(cname) : 0;
    if (_metallibBytes && _metallibLen > 0 && nlen > 0) {
        size_t total = 4 + nlen + _metallibLen;
        uint8_t *payload = (uint8_t *)malloc(total);
        if (payload) {
            payload[0] = (uint8_t)(nlen & 0xffU);
            payload[1] = (uint8_t)((nlen >> 8) & 0xffU);
            payload[2] = (uint8_t)((nlen >> 16) & 0xffU);
            payload[3] = (uint8_t)((nlen >> 24) & 0xffU);
            memcpy(payload + 4, cname, nlen);
            memcpy(payload + 4 + nlen, _metallibBytes, _metallibLen);
            uint64_t out_s[1] = {0};
            uint32_t out_cnt = 1;
            if (IOConnectCallMethod(_connect, kGpuMethodCompileMetallib, 0, 0,
                                    payload, total, out_s, &out_cnt, 0, 0) == 0) {
                kid = (uint32_t)out_s[0];
            }
            free(payload);
        }
        return kid ? [[MacOSArmMTLFunction alloc] initWithName:name kernelID:kid functionType:3UL] : 0;
    }
    const char *csrc = _source ? [_source UTF8String] : "";
    size_t slen = csrc ? strlen(csrc) : 0;
    uint32_t stage = 0; // compute
    if (nlen > 0 && slen > 0) {
        size_t total = 8 + nlen + slen;
        uint8_t *payload = (uint8_t *)malloc(total);
        if (payload) {
            // Determine shader stage (kernel=0, vertex=1, fragment=2) from keyword preceding `cname`.
            const char *name_pos = strstr(csrc, cname);
            if (name_pos) {
                const char *scan = name_pos;
                while (scan > csrc && *scan != ';' && *scan != '}' && *scan != '\n') --scan;
                const char *kw_v = strstr(scan, "vertex ");
                const char *kw_f = strstr(scan, "fragment ");
                const char *kw_k = strstr(scan, "kernel ");
                if (kw_v && kw_v < name_pos) stage = 1;
                else if (kw_f && kw_f < name_pos) stage = 2;
                else if (kw_k && kw_k < name_pos) stage = 0;
            }
            payload[0] = (uint8_t)(stage & 0xffU);
            payload[1] = (uint8_t)((stage >> 8) & 0xffU);
            payload[2] = (uint8_t)((stage >> 16) & 0xffU);
            payload[3] = (uint8_t)((stage >> 24) & 0xffU);
            payload[4] = (uint8_t)(nlen & 0xffU);
            payload[5] = (uint8_t)((nlen >> 8) & 0xffU);
            payload[6] = (uint8_t)((nlen >> 16) & 0xffU);
            payload[7] = (uint8_t)((nlen >> 24) & 0xffU);
            memcpy(payload + 8, cname, nlen);
            memcpy(payload + 8 + nlen, csrc, slen);
            uint64_t out_s[1] = {0};
            uint32_t out_cnt = 1;
            if (IOConnectCallMethod(_connect, kGpuMethodCompileShader, 0, 0,
                                    payload, total, out_s, &out_cnt, 0, 0) == 0) {
                kid = (uint32_t)out_s[0];
            }
            free(payload);
        }
    }
    unsigned long ftype = (stage == 1U) ? 1UL : ((stage == 2U) ? 2UL : 3UL);
    return [[MacOSArmMTLFunction alloc] initWithName:name kernelID:kid functionType:ftype];
}
@end

@interface MacOSArmMTLComputePipelineState : NSObject {
    uint32_t _kernelID;
}
- (id)initWithKernelID:(uint32_t)kid;
- (uint32_t)gpuKernelID;
- (size_t)maxTotalThreadsPerThreadgroup;
@end

@implementation MacOSArmMTLComputePipelineState
- (id)initWithKernelID:(uint32_t)kid {
    self = [super init];
    if (self) _kernelID = kid;
    return self;
}
- (uint32_t)gpuKernelID { return _kernelID; }
- (size_t)maxTotalThreadsPerThreadgroup { return 1024; }
@end

@interface MacOSArmMTLSamplerState : NSObject {
    uint32_t _flags; // bit0=linear, bit1=repeat
}
- (id)initWithFlags:(uint32_t)flags;
- (uint32_t)samplerFlags;
@end

@implementation MacOSArmMTLSamplerState
- (id)initWithFlags:(uint32_t)flags {
    self = [super init];
    if (self) _flags = flags;
    return self;
}
- (uint32_t)samplerFlags { return _flags; }
@end

@interface MacOSArmMTLRenderPipelineState : NSObject {
    uint32_t _pipelineID;
    uint32_t _flags;
    uint32_t _vertexStride;
}
- (id)initWithPipelineID:(uint32_t)pid flags:(uint32_t)flags vertexStride:(uint32_t)stride;
- (uint32_t)gpuPipelineID;
- (uint32_t)gpuFlags;
- (uint32_t)gpuVertexStride;
@end

@implementation MacOSArmMTLRenderPipelineState
- (id)initWithPipelineID:(uint32_t)pid flags:(uint32_t)flags vertexStride:(uint32_t)stride {
    self = [super init];
    if (self) { _pipelineID = pid; _flags = flags; _vertexStride = stride; }
    return self;
}
- (uint32_t)gpuPipelineID { return _pipelineID; }
- (uint32_t)gpuFlags { return _flags; }
- (uint32_t)gpuVertexStride { return _vertexStride; }
@end

// ---------- Encoders ----------
typedef void (^CommandHandler)(id);
typedef struct HandlerNode {
    CommandHandler callback;
    struct HandlerNode *next;
} HandlerNode;

static BOOL append_handler(HandlerNode **list, CommandHandler callback) {
    if (!callback) return NO;
    HandlerNode *node = (HandlerNode *)malloc(sizeof(*node));
    if (!node) return NO;
    node->callback = (CommandHandler)_Block_copy(callback);
    if (!node->callback) { free(node); return NO; }
    node->next = 0;
    while (*list) list = &(*list)->next;
    *list = node;
    return YES;
}

static void drain_handlers(HandlerNode **list, id command) {
    HandlerNode *node = *list;
    *list = 0;
    while (node) {
        HandlerNode *next = node->next;
        if (command) node->callback(command);
        _Block_release(node->callback);
        free(node);
        node = next;
    }
}

@interface MacOSArmMTLCommandBuffer : NSObject {
    uint32_t _connect;
    CmdBuf _cmds;
    unsigned long _status;
    id _presentDrawable;
    id _device;
    id _queue;
    BOOL _retainResources;
    id *_resources;
    size_t _resourceCount, _resourceCapacity;
    HandlerNode *_scheduled, *_completed;
}
- (id)initWithConnect:(uint32_t)conn device:(id)dev queue:(id)q retained:(BOOL)retained;
- (BOOL)retainedReferences;
- (void)holdResource:(id)resource;
- (void)addScheduledHandler:(CommandHandler)callback;
- (void)addCompletedHandler:(CommandHandler)callback;
- (CmdBuf *)cmdStream;
- (id)device;
- (id)commandQueue;
- (id)blitCommandEncoder;
- (id)computeCommandEncoder;
- (id)renderCommandEncoderWithDescriptor:(id)desc;
- (void)presentTexture:(id)texture;
- (void)presentDrawable:(id)drawable;
- (void)presentDrawable:(id)drawable atTime:(double)presentationTime;
- (void)presentDrawable:(id)drawable afterMinimumDuration:(double)duration;
- (void)enqueue;
- (void)commit;
- (void)waitUntilScheduled;
- (void)waitUntilCompleted;
- (unsigned long)status;
@end

@interface MacOSArmMTLBlitEncoder : NSObject {
    MacOSArmMTLCommandBuffer *_cb;
}
- (id)initWithCommandBuffer:(MacOSArmMTLCommandBuffer *)cb;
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
- (void)copyFromTexture:(id)src toTexture:(id)dst;
- (void)endEncoding;
@end

// The current device exposes single-level, single-slice 2D textures. Reject
// unsupported regions on commit before narrowing the LP64 API to the wire.
static void blit_region(CmdBuf *cmd, uint32_t op, uint32_t src, uint32_t dst, size_t a, size_t b,
                        MTLOrigin origin, MTLSize size, size_t slice, size_t level) {
    if (slice || level || origin.z || size.depth != 1 || a > UINT32_MAX || b > UINT32_MAX ||
        origin.x > UINT32_MAX || origin.y > UINT32_MAX || size.width > UINT32_MAX || size.height > UINT32_MAX) {
        cmd->invalid = YES;
        return;
    }
    cmd_u32(cmd, op);
    cmd_u32(cmd, 40);
    cmd_u32(cmd, src); cmd_u32(cmd, dst);
    cmd_u32(cmd, (uint32_t)a); cmd_u32(cmd, (uint32_t)b);
    cmd_u32(cmd, (uint32_t)origin.x); cmd_u32(cmd, (uint32_t)origin.y);
    cmd_u32(cmd, (uint32_t)size.width); cmd_u32(cmd, (uint32_t)size.height);
}

@implementation MacOSArmMTLBlitEncoder
- (id)initWithCommandBuffer:(MacOSArmMTLCommandBuffer *)cb {
    self = [super init];
    if (self) _cb = [cb retain];
    return self;
}
- (void)dealloc { [_cb release]; [super dealloc]; }
- (void)fillBuffer:(id)buf range:(NSRange)range value:(uint8_t)val {
    [_cb holdResource:buf];
    CmdBuf *c = [_cb cmdStream];
    cmd_u32(c, kGpuCmdBlitFillBuffer);
    cmd_u32(c, 8 + 24);
    cmd_u32(c, [(MacOSArmMTLBuffer *)buf gpuBufferID]);
    cmd_u32(c, (uint32_t)val);
    cmd_u64(c, (uint64_t)range.location);
    cmd_u64(c, (uint64_t)range.length);
}
- (void)copyFromBuffer:(id)src sourceOffset:(size_t)so toBuffer:(id)dst destinationOffset:(size_t)doff size:(size_t)sz {
    [_cb holdResource:src]; [_cb holdResource:dst];
    CmdBuf *c = [_cb cmdStream];
    cmd_u32(c, kGpuCmdBlitCopyBuffer);
    cmd_u32(c, 8 + 32);
    cmd_u32(c, [(MacOSArmMTLBuffer *)src gpuBufferID]);
    cmd_u32(c, [(MacOSArmMTLBuffer *)dst gpuBufferID]);
    cmd_u64(c, (uint64_t)so);
    cmd_u64(c, (uint64_t)doff);
    cmd_u64(c, (uint64_t)sz);
}
- (void)copyFromBuffer:(id)src sourceOffset:(size_t)so sourceBytesPerRow:(size_t)bpr sourceBytesPerImage:(size_t)bpi
            sourceSize:(MTLSize)sz toTexture:(id)dst destinationSlice:(size_t)slice destinationLevel:(size_t)level
     destinationOrigin:(MTLOrigin)origin {
    (void)bpi;
    [_cb holdResource:src]; [_cb holdResource:dst];
    blit_region([_cb cmdStream], kGpuCmdBlitCopyBufferToTexture, [(MacOSArmMTLBuffer *)src gpuBufferID],
                [(MacOSArmMTLTexture *)dst gpuTextureID], so, bpr, origin, sz, slice, level);
}
- (void)copyFromTexture:(id)src sourceSlice:(size_t)slice sourceLevel:(size_t)level sourceOrigin:(MTLOrigin)origin
             sourceSize:(MTLSize)sz toBuffer:(id)dst destinationOffset:(size_t)off destinationBytesPerRow:(size_t)bpr
 destinationBytesPerImage:(size_t)bpi {
    (void)bpi;
    [_cb holdResource:src]; [_cb holdResource:dst];
    blit_region([_cb cmdStream], kGpuCmdBlitCopyTextureToBuffer, [(MacOSArmMTLBuffer *)dst gpuBufferID],
                [(MacOSArmMTLTexture *)src gpuTextureID], off, bpr, origin, sz, slice, level);
}
- (void)copyFromTexture:(id)src sourceSlice:(size_t)ss sourceLevel:(size_t)sl sourceOrigin:(MTLOrigin)so
             sourceSize:(MTLSize)sz toTexture:(id)dst destinationSlice:(size_t)ds destinationLevel:(size_t)dl
      destinationOrigin:(MTLOrigin)dest {
    [_cb holdResource:src]; [_cb holdResource:dst];
    blit_region([_cb cmdStream], kGpuCmdBlitCopyTexture, [(MacOSArmMTLTexture *)src gpuTextureID],
                [(MacOSArmMTLTexture *)dst gpuTextureID], so.x, so.y, dest, sz, ss | ds | so.z, sl | dl);
}
- (void)copyFromTexture:(id)src toTexture:(id)dst {
    MTLSize size = {[(MacOSArmMTLTexture *)src width], [(MacOSArmMTLTexture *)src height], 1};
    [self copyFromTexture:src sourceSlice:0 sourceLevel:0 sourceOrigin:(MTLOrigin){0, 0, 0} sourceSize:size
                toTexture:dst destinationSlice:0 destinationLevel:0 destinationOrigin:(MTLOrigin){0, 0, 0}];
}
- (void)endEncoding {}
@end

@interface MacOSArmMTLComputeEncoder : NSObject {
    MacOSArmMTLCommandBuffer *_cb;
    uint32_t _kernelID;
    uint32_t _buffers[8];
    uint64_t _bufferOffsets[8];
    uint32_t _textures[4];
    float _uniforms[16];
}
- (id)initWithCommandBuffer:(MacOSArmMTLCommandBuffer *)cb;
- (void)setComputePipelineState:(id)state;
- (void)setBuffer:(id)buf offset:(size_t)off atIndex:(size_t)idx;
- (void)setBufferOffset:(size_t)off atIndex:(size_t)idx;
- (void)setTexture:(id)tex atIndex:(size_t)idx;
- (void)setBytes:(const void *)bytes length:(size_t)len atIndex:(size_t)idx;
- (void)dispatchThreads:(MTLSize)grid threadsPerThreadgroup:(MTLSize)tg;
- (void)dispatchThreadgroups:(MTLSize)groups threadsPerThreadgroup:(MTLSize)tg;
- (void)endEncoding;
@end

@implementation MacOSArmMTLComputeEncoder
- (id)initWithCommandBuffer:(MacOSArmMTLCommandBuffer *)cb {
    self = [super init];
    if (self) {
        _cb = [cb retain];
        _kernelID = 0;
        for (int i = 0; i < 8; ++i) { _buffers[i] = 0; _bufferOffsets[i] = 0; }
        for (int i = 0; i < 4; ++i) _textures[i] = 0;
        for (int i = 0; i < 16; ++i) _uniforms[i] = 0.0f;
    }
    return self;
}
- (void)dealloc { [_cb release]; [super dealloc]; }
- (void)setComputePipelineState:(id)state {
    [_cb holdResource:state];
    _kernelID = [(MacOSArmMTLComputePipelineState *)state gpuKernelID];
}
- (void)setBuffer:(id)buf offset:(size_t)off atIndex:(size_t)idx {
    if (idx >= 8) return;
    [_cb holdResource:buf];
    _buffers[idx] = buf ? [(MacOSArmMTLBuffer *)buf gpuBufferID] : 0;
    _bufferOffsets[idx] = buf ? off : 0;
}
- (void)setBufferOffset:(size_t)off atIndex:(size_t)idx {
    if (idx < 8 && _buffers[idx]) _bufferOffsets[idx] = off;
}
- (void)setTexture:(id)tex atIndex:(size_t)idx {
    if (idx >= 4) return;
    [_cb holdResource:tex];
    _textures[idx] = tex ? [(MacOSArmMTLTexture *)tex gpuTextureID] : 0;
}
- (void)setBytes:(const void *)bytes length:(size_t)len atIndex:(size_t)idx {
    if (!bytes || len == 0) return;
    if (idx < 8) { _buffers[idx] = 0; _bufferOffsets[idx] = 0; }
    size_t count = len / 4;
    if (count > 16) count = 16;
    memcpy(_uniforms, bytes, count * 4);
}
- (void)dispatchThreads:(MTLSize)grid threadsPerThreadgroup:(MTLSize)tg {
    (void)tg;
    CmdBuf *c = [_cb cmdStream];
    cmd_u32(c, kGpuCmdComputeDispatch);
    cmd_u32(c, 8 + 48 + 64 + 16 + 64);
    cmd_u32(c, _kernelID);
    cmd_u32(c, (uint32_t)(grid.width ? grid.width : 1));
    cmd_u32(c, (uint32_t)(grid.height ? grid.height : 1));
    cmd_u32(c, (uint32_t)(grid.depth ? grid.depth : 1));
    for (int i = 0; i < 8; ++i) cmd_u32(c, _buffers[i]);
    for (int i = 0; i < 16; ++i) cmd_f32(c, _uniforms[i]);
    for (int i = 0; i < 4; ++i) cmd_u32(c, _textures[i]);
    for (int i = 0; i < 8; ++i) cmd_u64(c, _bufferOffsets[i]);
}
- (void)dispatchThreadgroups:(MTLSize)groups threadsPerThreadgroup:(MTLSize)tg {
    MTLSize total = {
        groups.width * (tg.width ? tg.width : 1),
        groups.height * (tg.height ? tg.height : 1),
        groups.depth * (tg.depth ? tg.depth : 1),
    };
    [self dispatchThreads:total threadsPerThreadgroup:tg];
}
- (void)endEncoding {}
@end

@interface MacOSArmMTLRenderEncoder : NSObject {
    MacOSArmMTLCommandBuffer *_cb;
    uint32_t _vertexBufID;
    uint32_t _vertexOffset;
    uint32_t _vertexStride;
    uint32_t _uniformBufID;
    uint32_t _uniformOffset;
    uint32_t _pipelineID;
    uint32_t _fragTexID;
    uint32_t _samplerFlags;
    float _fragTint[4];
    uint32_t _flags;
}
- (id)initWithCommandBuffer:(MacOSArmMTLCommandBuffer *)cb descriptor:(id)desc;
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

// Stock MTLRenderPassDescriptor / Pipeline / Sampler accessors used dynamically.
@interface MTLRenderPassAttachmentLike : NSObject
- (id)texture;
- (unsigned long)loadAction;
- (MTLClearColor)clearColor;
@end
@interface MTLRenderPassAttachmentsLike : NSObject
- (id)objectAtIndexedSubscript:(size_t)idx;
@end
@interface MTLRenderPassDescriptorLike : NSObject
- (id)colorAttachments;
@end
@interface MTLRenderPipelineColorAttachmentLike : NSObject
- (BOOL)isBlendingEnabled;
@end
@interface MTLRenderPipelineDescriptorLike : NSObject
- (id)vertexFunction;
- (id)fragmentFunction;
- (id)colorAttachments;
@end
@interface MTLSamplerDescriptorLike : NSObject
- (unsigned long)minFilter;
- (unsigned long)magFilter;
- (unsigned long)sAddressMode;
@end

@implementation MacOSArmMTLRenderEncoder
- (id)initWithCommandBuffer:(MacOSArmMTLCommandBuffer *)cb descriptor:(id)desc {
    self = [super init];
    if (self) {
        _cb = [cb retain];
        _vertexBufID = 0;
        _vertexOffset = 0;
        _vertexStride = 32;
        _uniformBufID = 0;
        _pipelineID = 0;
        _fragTexID = 0;
        _samplerFlags = 1; // linear, clamp
        _fragTint[0] = 1.0f; _fragTint[1] = 1.0f; _fragTint[2] = 1.0f; _fragTint[3] = 1.0f;
        _flags = 1; // depth test enabled
        id attachments = [(MTLRenderPassDescriptorLike *)desc colorAttachments];
        id att0 = [(MTLRenderPassAttachmentsLike *)attachments objectAtIndexedSubscript:0];
        id tex = [(MTLRenderPassAttachmentLike *)att0 texture];
        [_cb holdResource:tex];
        unsigned long load = [(MTLRenderPassAttachmentLike *)att0 loadAction];
        MTLClearColor cc = [(MTLRenderPassAttachmentLike *)att0 clearColor];
        CmdBuf *c = [_cb cmdStream];
        cmd_u32(c, kGpuCmdRenderBeginPass);
        cmd_u32(c, 8 + 32);
        cmd_u32(c, tex ? [(MacOSArmMTLTexture *)tex gpuTextureID] : 0);
        cmd_u32(c, (uint32_t)load);
        cmd_f32(c, (float)cc.red);
        cmd_f32(c, (float)cc.green);
        cmd_f32(c, (float)cc.blue);
        cmd_f32(c, (float)cc.alpha);
        cmd_u32(c, 0);
        cmd_f32(c, 1.0f);
    }
    return self;
}
- (void)dealloc { [_cb release]; [super dealloc]; }
- (void)emitFragmentState {
    CmdBuf *c = [_cb cmdStream];
    cmd_u32(c, kGpuCmdRenderSetFragmentState);
    cmd_u32(c, 8 + 28);
    cmd_u32(c, _pipelineID);
    cmd_u32(c, _fragTexID);
    cmd_u32(c, _samplerFlags);
    cmd_f32(c, _fragTint[0]);
    cmd_f32(c, _fragTint[1]);
    cmd_f32(c, _fragTint[2]);
    cmd_f32(c, _fragTint[3]);
}
- (void)setRenderPipelineState:(id)state {
    [_cb holdResource:state];
    _pipelineID = state ? [(MacOSArmMTLRenderPipelineState *)state gpuPipelineID] : 0;
    _flags = state ? [(MacOSArmMTLRenderPipelineState *)state gpuFlags] : 1;
    _vertexStride = state ? [(MacOSArmMTLRenderPipelineState *)state gpuVertexStride] : 32;
}
- (void)setVertexBuffer:(id)buf offset:(size_t)off atIndex:(size_t)idx {
    if (idx <= 1) [_cb holdResource:buf];
    if (idx == 0) {
        _vertexBufID = buf ? [(MacOSArmMTLBuffer *)buf gpuBufferID] : 0;
    } else if (idx == 1) {
        _uniformBufID = buf ? [(MacOSArmMTLBuffer *)buf gpuBufferID] : 0;
    }
    [self setVertexBufferOffset:buf ? off : 0 atIndex:idx];
}
- (void)setVertexBufferOffset:(size_t)off atIndex:(size_t)idx {
    if (off > UINT32_MAX) { [_cb cmdStream]->invalid = YES; return; }
    if (idx == 0) _vertexOffset = (uint32_t)off;
    if (idx == 1) _uniformOffset = (uint32_t)off;
}
- (void)setFragmentTexture:(id)tex atIndex:(size_t)idx {
    if (idx == 0) {
        [_cb holdResource:tex];
        _fragTexID = tex ? [(MacOSArmMTLTexture *)tex gpuTextureID] : 0;
        if (_fragTexID != 0) _vertexStride = 40;
    }
}
- (void)setFragmentSamplerState:(id)samp atIndex:(size_t)idx {
    if (idx == 0) _samplerFlags = samp ? [(MacOSArmMTLSamplerState *)samp samplerFlags] : 1;
}
- (void)setFragmentBytes:(const void *)bytes length:(size_t)len atIndex:(size_t)idx {
    (void)idx;
    if (!bytes || len < 16) return;
    memcpy(_fragTint, bytes, 16);
}
- (void)drawPrimitives:(unsigned long)type vertexStart:(size_t)start vertexCount:(size_t)count {
    [self emitFragmentState];
    uint32_t stride = _vertexStride ? _vertexStride : 32;
    CmdBuf *c = [_cb cmdStream];
    if (start > (UINT32_MAX - _vertexOffset) / stride || count > UINT32_MAX || type > UINT32_MAX) {
        c->invalid = YES;
        return;
    }
    cmd_u32(c, kGpuCmdRenderDrawPrimitives);
    cmd_u32(c, 8 + 32);
    cmd_u32(c, (uint32_t)type);
    cmd_u32(c, _vertexBufID);
    cmd_u32(c, stride);
    cmd_u32(c, _vertexOffset + (uint32_t)(start * stride));
    cmd_u32(c, (uint32_t)count);
    cmd_u32(c, _uniformBufID);
    cmd_u32(c, _flags);
    cmd_u32(c, _uniformOffset);
}
- (void)drawIndexedPrimitives:(unsigned long)type indexCount:(size_t)indexCount
                    indexType:(unsigned long)indexType indexBuffer:(id)indexBuffer
            indexBufferOffset:(size_t)indexBufferOffset {
    [_cb holdResource:indexBuffer];
    [self emitFragmentState];
    uint32_t stride = _vertexStride ? _vertexStride : 32;
    uint32_t itype = (indexType == 0UL /* MTLIndexTypeUInt16 */) ? 1U : 2U;
    CmdBuf *c = [_cb cmdStream];
    if (indexType > 1 || indexCount > UINT32_MAX || indexBufferOffset > UINT32_MAX || type > UINT32_MAX) {
        c->invalid = YES;
        return;
    }
    cmd_u32(c, kGpuCmdRenderDrawIndexed);
    cmd_u32(c, 8 + 44);
    cmd_u32(c, (uint32_t)type);
    cmd_u32(c, _vertexBufID);
    cmd_u32(c, stride);
    cmd_u32(c, _vertexOffset);
    cmd_u32(c, indexBuffer ? [(MacOSArmMTLBuffer *)indexBuffer gpuBufferID] : 0);
    cmd_u32(c, itype);
    cmd_u32(c, (uint32_t)indexBufferOffset);
    cmd_u32(c, (uint32_t)indexCount);
    cmd_u32(c, _uniformBufID);
    cmd_u32(c, _flags);
    cmd_u32(c, _uniformOffset);
}
- (void)endEncoding {
    CmdBuf *c = [_cb cmdStream];
    cmd_u32(c, kGpuCmdRenderEndPass);
    cmd_u32(c, 8);
}
@end

@interface MTLDrawableLike : NSObject
- (id)texture;
- (void)present;
- (void)addPresentedHandler:(id)block;
@end

@implementation MacOSArmMTLCommandBuffer
- (id)initWithConnect:(uint32_t)conn device:(id)dev queue:(id)q retained:(BOOL)retained {
    self = [super init];
    if (self) {
        _connect = conn;
        _cmds.data = 0;
        _cmds.size = 0;
        _cmds.cap = 0;
        _cmds.invalid = NO;
        _status = 0; // MTLCommandBufferStatusNotEnqueued
        _presentDrawable = 0;
        _device = dev;
        _queue = [q retain];
        _retainResources = retained;
    }
    return self;
}
- (CmdBuf *)cmdStream { return &_cmds; }
- (id)device { return _device; }
- (id)commandQueue { return _queue; }
- (BOOL)retainedReferences { return _retainResources; }
- (void)holdResource:(id)resource {
    if (!resource || !_retainResources || _status >= 2 || _cmds.invalid) return;
    for (size_t i = 0; i < _resourceCount; ++i) if (_resources[i] == resource) return;
    if (_resourceCount == _resourceCapacity) {
        if (_resourceCapacity > SIZE_MAX / (2 * sizeof(id))) { _cmds.invalid = YES; return; }
        size_t capacity = _resourceCapacity ? 2 * _resourceCapacity : 16;
        id *items = (id *)realloc(_resources, capacity * sizeof(id));
        if (!items) { _cmds.invalid = YES; return; }
        _resources = items;
        _resourceCapacity = capacity;
    }
    _resources[_resourceCount++] = [resource retain];
}
- (void)releaseResources {
    _presentDrawable = 0;
    while (_resourceCount) [_resources[--_resourceCount] release];
    free(_resources);
    _resources = 0;
    _resourceCapacity = 0;
}
- (void)addScheduledHandler:(CommandHandler)callback {
    if (_status < 2 && !append_handler(&_scheduled, callback)) _cmds.invalid = YES;
}
- (void)addCompletedHandler:(CommandHandler)callback {
    if (_status < 2 && !append_handler(&_completed, callback)) _cmds.invalid = YES;
}
- (id)blitCommandEncoder { return [[[MacOSArmMTLBlitEncoder alloc] initWithCommandBuffer:self] autorelease]; }
- (id)computeCommandEncoder { return [[[MacOSArmMTLComputeEncoder alloc] initWithCommandBuffer:self] autorelease]; }
- (id)renderCommandEncoderWithDescriptor:(id)desc {
    return [[[MacOSArmMTLRenderEncoder alloc] initWithCommandBuffer:self descriptor:desc] autorelease];
}
- (void)presentTexture:(id)texture {
    [self holdResource:texture];
    cmd_u32(&_cmds, kGpuCmdPresentTexture);
    cmd_u32(&_cmds, 12);
    cmd_u32(&_cmds, texture ? [(MacOSArmMTLTexture *)texture gpuTextureID] : 0);
}
- (void)presentDrawable:(id)drawable {
    [self holdResource:drawable];
    _presentDrawable = drawable;
    if (drawable) {
        id tex = [(MTLDrawableLike *)drawable texture];
        if (tex) {
            [self holdResource:tex];
            cmd_u32(&_cmds, kGpuCmdPresentDrawable);
            cmd_u32(&_cmds, 12);
            cmd_u32(&_cmds, [(MacOSArmMTLTexture *)tex gpuTextureID]);
        }
    }
}
- (void)presentDrawable:(id)drawable atTime:(double)presentationTime {
    (void)presentationTime;
    [self presentDrawable:drawable];
}
- (void)presentDrawable:(id)drawable afterMinimumDuration:(double)duration {
    (void)duration;
    [self presentDrawable:drawable];
}
- (void)enqueue {
    if (_status == 0UL) _status = 1UL;
}
- (void)commit {
    if (_status >= 2) return;
    // Submission is synchronous. Keep the command and resources alive while
    // client blocks run, including callbacks that release their own references.
    [self retain];
    _status = 2; // committed
    if (_cmds.invalid) {
        _status = 5;
        drain_handlers(&_scheduled, 0);
    } else {
        _status = 3; // scheduled
        drain_handlers(&_scheduled, self);
        uint64_t out_s[1] = {0};
        uint32_t out_cnt = 1;
        int kr = _cmds.size ? IOConnectCallMethod(_connect, kGpuMethodSubmitCommandBuffer, 0, 0,
            _cmds.data, _cmds.size, out_s, &out_cnt, 0, 0) : 0;
        if (kr == 0 && _presentDrawable) [(MTLDrawableLike *)_presentDrawable present];
        _status = kr == 0 ? 4UL : 5UL;
    }
    drain_handlers(&_completed, self);
    [self releaseResources];
    [self release];
}
- (void)waitUntilScheduled {}
- (void)waitUntilCompleted {}
- (id)label { return 0; }
- (void)setLabel:(id)l { (void)l; }
- (unsigned long)status { return _status; }
- (void)dealloc {
    drain_handlers(&_scheduled, 0);
    drain_handlers(&_completed, 0);
    [self releaseResources];
    [_queue release];
    if (_cmds.data) free(_cmds.data);
    [super dealloc];
}
@end

// ---------- MTLCommandQueue ----------
@interface MacOSArmMTLCommandQueue : NSObject {
    uint32_t _connect;
    id _device;
}
- (id)initWithConnect:(uint32_t)conn device:(id)dev;
- (id)device;
- (id)commandBuffer;
- (id)commandBufferWithUnretainedReferences;
@end

@implementation MacOSArmMTLCommandQueue
- (id)initWithConnect:(uint32_t)conn device:(id)dev {
    self = [super init];
    if (self) { _connect = conn; _device = [dev retain]; }
    return self;
}
- (id)device { return _device; }
- (id)commandBuffer { return [[[MacOSArmMTLCommandBuffer alloc] initWithConnect:_connect device:_device queue:self retained:YES] autorelease]; }
- (id)commandBufferWithUnretainedReferences {
    return [[[MacOSArmMTLCommandBuffer alloc] initWithConnect:_connect device:_device queue:self retained:NO] autorelease];
}
- (void)dealloc { [_device release]; [super dealloc]; }
@end

// Stock MTLTextureDescriptor accessors.
@interface MTLTextureDescriptorLike : NSObject
- (size_t)width;
- (size_t)height;
- (unsigned long)pixelFormat;
@end

@interface NSURLLike : NSObject
- (id)path;
@end

// ---------- MacOSArmMTLDevice : _MTLDevice ----------
@interface MacOSArmMTLDevice : _MTLDevice <MTLDevice, MTLDeviceSPI> {
    uint32_t _accelPort;
    uint32_t _connect;
    id _accelService;
    uint64_t _registryID;
    uint64_t _maxBufLen;
    uint64_t _unified;
    char _deviceName[128];
}
- (id)initWithAcceleratorPort:(uint32_t)port;
- (void)_setAcceleratorService:(id)service;
- (id)name;
- (uint64_t)registryID;
- (BOOL)hasUnifiedMemory;
- (BOOL)isLowPower;
- (BOOL)isHeadless;
- (BOOL)isRemovable;
- (uint64_t)recommendedMaxWorkingSetSize;
- (id)newCommandQueue;
- (id)newBufferWithLength:(size_t)len options:(unsigned long)opts;
- (id)newBufferWithBytes:(const void *)ptr length:(size_t)len options:(unsigned long)opts;
- (id)newTextureWithDescriptor:(id)desc;
- (id)newTextureWithDescriptor:(id)desc iosurface:(void *)surf plane:(size_t)plane;
- (id)newLibraryWithSource:(id)source options:(id)opts error:(id *)err;
- (id)newLibraryWithFile:(id)filepath error:(id *)err;
- (id)newLibraryWithURL:(id)url error:(id *)err;
- (id)newLibraryWithData:(id)data error:(id *)err;
- (id)newComputePipelineStateWithFunction:(id)fn error:(id *)err;
- (id)newRenderPipelineStateWithDescriptor:(id)desc error:(id *)err;
- (id)newSamplerStateWithDescriptor:(id)desc;
@end

@implementation MacOSArmMTLDevice
- (id)initWithAcceleratorPort:(uint32_t)port {
    self = [super init];
    if (!self) return 0;
    _accelPort = port;
    _connect = 0;
    if (IOServiceOpen(port, mach_task_self_, 0, &_connect) != 0 || _connect == 0) {
        return 0;
    }
    uint64_t caps[4] = {0};
    uint32_t caps_cnt = 4;
    size_t name_cap = sizeof(_deviceName) - 1;
    _deviceName[0] = 0;
    if (IOConnectCallMethod(_connect, kGpuMethodGetCaps, 0, 0, 0, 0, caps, &caps_cnt, _deviceName, &name_cap) == 0) {
        _registryID = caps[0];
        _maxBufLen = caps[1];
        _unified = caps[3];
        _deviceName[sizeof(_deviceName) - 1] = 0;
    }
    return self;
}
- (void)_setAcceleratorService:(id)service { _accelService = service; }
- (id)name {
    return [NSString stringWithUTF8String:_deviceName[0] ? _deviceName : "mac-os-arm Virtual GPU"];
}
- (uint32_t)acceleratorPort { return _accelPort; }
- (unsigned long)featureProfile { return 10002UL; }
- (uint64_t)registryID { return _registryID; }
- (uint64_t)maxBufferLength { return _maxBufLen ? _maxBufLen : (256ULL << 20); }
- (MTLSize)maxThreadsPerThreadgroup { return (MTLSize){1024, 1024, 64}; }
- (unsigned long)maxThreadgroupMemoryLength { return 32768UL; }
- (BOOL)hasUnifiedMemory { return _unified != 0 ? YES : NO; }
- (BOOL)isLowPower { return NO; }
- (BOOL)isHeadless { return NO; }
- (BOOL)isRemovable { return NO; }
- (BOOL)isDepth24Stencil8PixelFormatSupported { return NO; }
- (BOOL)areProgrammableSamplePositionsSupported { return NO; }
- (BOOL)areRasterOrderGroupsSupported { return NO; }
- (BOOL)supports32BitFloatFiltering { return YES; }
- (BOOL)supportsBCTextureCompression { return NO; }
- (BOOL)supportsPullModelInterpolation { return NO; }
- (BOOL)supportsRaytracing { return NO; }
- (BOOL)supportsFunctionPointers { return NO; }
- (BOOL)supportsDynamicLibraries { return NO; }
- (BOOL)supportsShaderBarycentricCoordinates { return NO; }
- (BOOL)supportsPrimitiveMotionBlur { return NO; }
- (BOOL)supportsFamily:(long)family { return (family == 1001 || family == 2001 || family == 2002 || family == 3001) ? YES : NO; }
- (BOOL)supportsFeatureSet:(unsigned long)fs { return (fs == 10000UL || fs == 10001UL || fs == 10002UL) ? YES : NO; }
- (BOOL)supportsTextureSampleCount:(size_t)sampleCount { return sampleCount == 1 ? YES : NO; }
- (unsigned long)readWriteTextureSupport { return 0UL; }
- (id)newDepthStencilStateWithDescriptor:(id)desc { (void)desc; return [[NSObject alloc] init]; }
- (uint64_t)recommendedMaxWorkingSetSize { return _maxBufLen ? _maxBufLen : (256ULL << 20); }
- (id)newCommandQueue { return [[MacOSArmMTLCommandQueue alloc] initWithConnect:_connect device:self]; }

- (id)newBufferWithLength:(size_t)len options:(unsigned long)opts {
    (void)opts;
    uint64_t in_s[1] = {(uint64_t)len};
    uint64_t out_s[2] = {0, 0};
    uint32_t out_cnt = 2;
    if (IOConnectCallMethod(_connect, kGpuMethodCreateBuffer, in_s, 1, 0, 0, out_s, &out_cnt, 0, 0) != 0) {
        return 0;
    }
    return [[MacOSArmMTLBuffer alloc] initWithConnect:_connect
                                             bufferID:(uint32_t)out_s[0]
                                             contents:(void *)(uintptr_t)out_s[1]
                                               length:len];
}

- (id)newBufferWithBytes:(const void *)ptr length:(size_t)len options:(unsigned long)opts {
    id buf = [self newBufferWithLength:len options:opts];
    if (buf && ptr && len) memcpy([buf contents], ptr, len);
    return buf;
}

- (id)newTextureWithDescriptor:(id)desc iosurface:(void *)surf plane:(size_t)plane {
    (void)plane;
    size_t w = [(MTLTextureDescriptorLike *)desc width];
    size_t h = [(MTLTextureDescriptorLike *)desc height];
    unsigned long pf = [(MTLTextureDescriptorLike *)desc pixelFormat];
    uint32_t sid = surf ? IOSurfaceGetID(surf) : 0;
    uint64_t in_s[4] = {(uint64_t)w, (uint64_t)h, (uint64_t)pf, (uint64_t)sid};
    uint64_t out_s[3] = {0, 0, 0};
    uint32_t out_cnt = 3;
    if (IOConnectCallMethod(_connect, kGpuMethodCreateTexture, in_s, 4, 0, 0, out_s, &out_cnt, 0, 0) != 0) {
        return 0;
    }
    return [[MacOSArmMTLTexture alloc] initWithConnect:_connect
                                             textureID:(uint32_t)out_s[0]
                                                 width:w
                                                height:h
                                           pixelFormat:pf
                                           bytesPerRow:(uint32_t)out_s[2]
                                           baseAddress:(void *)(uintptr_t)out_s[1]
                                             iosurface:surf
                                                 plane:plane
                                                device:self];
}

- (id)newTextureWithDescriptor:(id)desc {
    return [self newTextureWithDescriptor:desc iosurface:0 plane:0];
}

- (id)newLibraryWithSource:(id)source options:(id)opts error:(id *)err {
    (void)opts;
    if (err) *err = 0;
    return [[MacOSArmMTLLibrary alloc] initWithConnect:_connect source:source];
}

- (id)newLibraryWithFile:(id)filepath error:(id *)err {
    if (err) *err = 0;
    const char *cpath = filepath ? [filepath UTF8String] : 0;
    if (!cpath) return 0;
    int fd = open(cpath, 0 /* O_RDONLY */);
    if (fd < 0) return 0;
    uint8_t *buf = 0;
    size_t len = 0, cap = 0;
    uint8_t chunk[4096];
    for (;;) {
        long n = read(fd, chunk, sizeof(chunk));
        if (n <= 0) break;
        if (len + (size_t)n > cap) {
            size_t ncap = cap ? cap * 2 : 8192;
            while (ncap < len + (size_t)n) ncap *= 2;
            uint8_t *nb = (uint8_t *)realloc(buf, ncap);
            if (!nb) { free(buf); close(fd); return 0; }
            buf = nb;
            cap = ncap;
        }
        memcpy(buf + len, chunk, (size_t)n);
        len += (size_t)n;
    }
    close(fd);
    if (!buf || len < 4) { if (buf) free(buf); return 0; }
    id lib = [[MacOSArmMTLLibrary alloc] initWithConnect:_connect metallibBytes:buf length:len];
    free(buf);
    return lib;
}

- (id)newLibraryWithURL:(id)url error:(id *)err {
    if (!url) { if (err) *err = 0; return 0; }
    return [self newLibraryWithFile:[(NSURLLike *)url path] error:err];
}

- (id)newLibraryWithData:(id)data error:(id *)err {
    if (err) *err = 0;
    if (!data) return 0;
    const void *ptr = 0;
    size_t len = 0;
    void *mapped = dispatch_data_create_map(data, &ptr, &len);
    if (!mapped || !ptr || len < 4) {
        if (mapped) dispatch_release(mapped);
        return 0;
    }
    id lib = [[MacOSArmMTLLibrary alloc] initWithConnect:_connect metallibBytes:ptr length:len];
    dispatch_release(mapped);
    return lib;
}

- (id)newComputePipelineStateWithFunction:(id)fn error:(id *)err {
    if (err) *err = 0;
    if (!fn) return 0;
    return [[MacOSArmMTLComputePipelineState alloc] initWithKernelID:[(MacOSArmMTLFunction *)fn gpuKernelID]];
}

- (id)newSamplerStateWithDescriptor:(id)desc {
    uint32_t flags = 1U; // default linear, clamp
    if (desc) {
        unsigned long mag = [(MTLSamplerDescriptorLike *)desc magFilter];
        unsigned long addr = [(MTLSamplerDescriptorLike *)desc sAddressMode];
        flags = (mag != 0UL ? 1U : 0U) | (addr == 2UL /* MTLSamplerAddressModeRepeat */ ? 2U : 0U);
    }
    return [[MacOSArmMTLSamplerState alloc] initWithFlags:flags];
}

- (id)newRenderPipelineStateWithDescriptor:(id)desc error:(id *)err {
    if (err) *err = 0;
    uint32_t flags = 1U; // depth test enabled
    uint32_t pid = 0U;
    uint32_t stride = 32U;
    if (desc) {
        id ca = [(MTLRenderPipelineDescriptorLike *)desc colorAttachments];
        id att0 = ca ? [(MTLRenderPassAttachmentsLike *)ca objectAtIndexedSubscript:0] : 0;
        if (att0 && [(MTLRenderPipelineColorAttachmentLike *)att0 isBlendingEnabled]) {
            flags |= 2U; // alpha blend
        }
        id vfn = [(MTLRenderPipelineDescriptorLike *)desc vertexFunction];
        id ffn = [(MTLRenderPipelineDescriptorLike *)desc fragmentFunction];
        if (vfn && ffn) {
            uint64_t in_s[3] = {
                [(MacOSArmMTLFunction *)vfn gpuKernelID],
                [(MacOSArmMTLFunction *)ffn gpuKernelID],
                flags,
            };
            uint64_t out_s[1] = {0};
            uint32_t out_cnt = 1;
            if (IOConnectCallMethod(_connect, kGpuMethodCreateRenderPipeline, in_s, 3,
                                    0, 0, out_s, &out_cnt, 0, 0) == 0) {
                pid = (uint32_t)out_s[0];
                stride = 40U;
            }
        }
    }
    return [[MacOSArmMTLRenderPipelineState alloc] initWithPipelineID:pid flags:flags vertexStride:stride];
}

- (void)dealloc {
    if (_connect) {
        IOServiceClose(_connect);
        _connect = 0;
    }
    [super dealloc];
}
@end
