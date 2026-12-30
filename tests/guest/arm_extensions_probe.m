#include <stddef.h>
#include <stdint.h>

extern int puts(const char*);
extern int sysctlbyname(const char*, void*, size_t*, void*, size_t);

__attribute__((objc_root_class))
@interface NSObject
+ (instancetype)alloc;
- (instancetype)init;
- (void)release;
@end

@interface SCStreamConfiguration : NSObject
@property unsigned long width, height;
@property long queueDepth;
@end

@interface VZVirtualMachineConfiguration : NSObject
@property unsigned long CPUCount;
@property uint64_t memorySize;
@end

@interface CMMotionActivity : NSObject
@property (readonly) long confidence;
@end

static int check_features(void) {
    const uint64_t caps = *(const volatile uint64_t*)0xfffffc010ULL;
    const uint32_t legacy = *(const volatile uint32_t*)0xfffffc020ULL;
    if ((uint32_t)caps != legacy) return 10;
    static const struct { const char* name; unsigned bit; } features[] = {
        {"hw.optional.arm.FEAT_FHM", 14}, {"hw.optional.arm.FEAT_FlagM", 40},
        {"hw.optional.arm.FEAT_FlagM2", 41}, {"hw.optional.arm.FEAT_FRINTTS", 46},
        {"hw.optional.arm.FEAT_LRCPC2", 49},
    };
    for (unsigned i = 0; i < sizeof(features) / sizeof(features[0]); ++i) {
        int enabled = 0;
        size_t size = sizeof(enabled);
        if (!(caps & (1ULL << features[i].bit)) ||
            sysctlbyname(features[i].name, &enabled, &size, NULL, 0) ||
            size != sizeof(enabled) || enabled != 1) return 11 + i;
    }

    uint32_t words[] = {1, 2};
    uint64_t value;
    __asm__ volatile("stlur %w2, [%1, #-4]\n\tldapursw %0, [%1, #-4]"
                     : "=r"(value) : "r"(&words[1]), "r"(-123) : "memory");
    if (value != (uint64_t)-123 || words[0] != (uint32_t)-123 || words[1] != 2) return 20;

    uint64_t flags;
    __asm__ volatile("cmp %w1, %w1\n\tsetf8 %w1\n\tmrs %0, nzcv" : "=r"(flags) : "r"(0x80) : "cc");
    if (flags != 0xb0000000U) return 21;
    __asm__ volatile("fcmp %d1, %d1\n\taxflag\n\txaflag\n\tmrs %0, nzcv" : "=r"(flags) : "w"(1.0) : "cc");
    if (flags != 0x60000000U) return 22;

    double rounded;
    __asm__ volatile("frint32x %d0, %d1" : "=w"(rounded) : "w"(3.5));
    if (rounded != 4.0) return 23;
    typedef float float4 __attribute__((vector_size(16)));
    typedef __fp16 half8 __attribute__((vector_size(16)));
    const half8 a = {1, 2, 3, 4, 5, 6, 7, 8}, b = {0, 0, 0, 0, 4, 3, 2, 1};
    float4 acc = {1, 1, 1, 1};
    __asm__ volatile("fmlal2 %0.4s, %1.4h, %2.4h" : "+w"(acc) : "w"(a), "w"(b));
    if (acc[0] != 21 || acc[1] != 19 || acc[2] != 15 || acc[3] != 9) return 24;
    return 0;
}

int main(void) {
    int error = check_features();
    if (error) return error;
    @autoreleasepool {
        // These objects are local; no recording, virtual machine or sensors are started.
        SCStreamConfiguration* stream = [[SCStreamConfiguration alloc] init];
        stream.width = 1280;
        stream.height = 720;
        stream.queueDepth = 4;
        if (!stream || stream.width != 1280 || stream.height != 720 || stream.queueDepth != 4) return 30;
        [stream release];

        VZVirtualMachineConfiguration* config = [[VZVirtualMachineConfiguration alloc] init];
        config.CPUCount = 2;
        config.memorySize = 2ULL << 30;
        if (!config || config.CPUCount != 2 || config.memorySize != (2ULL << 30)) return 31;
        [config release];

        CMMotionActivity* activity = [[CMMotionActivity alloc] init];
        if (!activity || (unsigned long)activity.confidence > 2) return 32;
        [activity release];
    }
    puts("stock arm extensions screen capture virtualization motion ok");
    return 43;
}
