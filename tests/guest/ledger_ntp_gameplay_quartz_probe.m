#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

extern int puts(const char* s);
extern int strcmp(const char* a, const char* b);
extern void* memset(void* dst, int c, size_t n);
extern int getpid(void);
extern int* __error(void);

extern int ledger(int cmd, void* arg1, void* arg2, void* arg3);
extern int ntp_gettime(void* ntvp);
extern int ntp_adjtime(void* tp);
extern int necp_match_policy(const uint8_t* params, size_t params_size, void* result);

// QuartzCore.framework
struct CATransform3D {
    double m11, m12, m13, m14;
    double m21, m22, m23, m24;
    double m31, m32, m33, m34;
    double m41, m42, m43, m44;
};
extern struct CATransform3D CATransform3DMakeRotation(double angle, double x, double y, double z);
extern struct CATransform3D CATransform3DConcat(struct CATransform3D a, struct CATransform3D b);

// Headerless ObjC declarations for Foundation, GameplayKit, QuartzCore
__attribute__((objc_root_class))
@interface NSObject
+ (instancetype)alloc;
- (instancetype)init;
@end

@interface NSData : NSObject
+ (instancetype)dataWithBytes:(const void*)bytes length:(size_t)length;
@end

@interface GKARC4RandomSource : NSObject
- (instancetype)initWithSeed:(NSData*)seed;
- (long)nextIntWithUpperBound:(unsigned long)upperBound;
@end

@interface GKNoiseSource : NSObject
@end

@interface GKPerlinNoiseSource : GKNoiseSource
- (instancetype)initWithFrequency:(double)frequency octaveCount:(long)octaves persistence:(double)persistence lacunarity:(double)lacunarity seed:(int32_t)seed;
@end

@interface GKNoise : NSObject
+ (instancetype)noiseWithNoiseSource:(GKNoiseSource*)source;
- (float)valueAtPosition:(float __attribute__((ext_vector_type(2))))pos;
@end

@interface CAMediaTimingFunction : NSObject
+ (instancetype)functionWithControlPoints:(float)c1x :(float)c1y :(float)c2x :(float)c2y;
- (void)getControlPointAtIndex:(size_t)idx values:(float[2])ptr;
@end

int main(void) {
    @autoreleasepool {
        int pid = getpid();

        // 1. ledger (#373)
        {
            uint8_t linfo[48];
            memset(linfo, 0, sizeof(linfo));
            if (ledger(0 /* LEDGER_INFO */, (void*)(intptr_t)pid, linfo, 0) != 0) return 10;
            if (strcmp((const char*)linfo, "task") != 0) return 11;
            int cnt = 8;
            uint8_t tmpls[96 * 8];
            memset(tmpls, 0, sizeof(tmpls));
            if (ledger(2 /* LEDGER_TEMPLATE_INFO */, tmpls, &cnt, 0) != 0 || cnt != 3) return 12;
            if (strcmp((const char*)tmpls, "cpu_time") != 0) return 13;
            cnt = 8;
            uint8_t ents[88 * 8];
            memset(ents, 0, sizeof(ents));
            if (ledger(4 /* LEDGER_ENTRY_INFO_V2 */, (void*)(intptr_t)pid, ents, &cnt) != 0 || cnt != 3) return 14;
        }

        // 2. ntp_gettime (#528), ntp_adjtime (#527), necp_match_policy (#460)
        {
            uint64_t ntv[6];
            memset(ntv, 0, sizeof(ntv));
            if (ntp_gettime(ntv) != 0 || ntv[0] == 0) return 20;

            uint8_t tx[136];
            memset(tx, 0, sizeof(tx));
            if (ntp_adjtime(tx) != 0) return 21;
            tx[0] = 1; // MOD_OFFSET -> EPERM
            if (ntp_adjtime(tx) != -1 || *__error() != 1) return 22;

            uint8_t params[8] = {1, 0, 4, 0, 0, 0, 0, 0};
            uint8_t nres[688];
            memset(nres, 0, sizeof(nres));
            if (necp_match_policy(params, sizeof(params), nres) != 0 || nres[0] != 1) return 23;
        }

        // 3. Unmodified stock GameplayKit.framework: deterministic GKARC4RandomSource + GKPerlinNoiseSource/GKNoise
        {
            const uint8_t seed_bytes[8] = {1, 2, 3, 4, 5, 6, 7, 8};
            NSData* seed = [NSData dataWithBytes:seed_bytes length:sizeof(seed_bytes)];
            GKARC4RandomSource* r1 = [[GKARC4RandomSource alloc] initWithSeed:seed];
            GKARC4RandomSource* r2 = [[GKARC4RandomSource alloc] initWithSeed:seed];
            if (!r1 || !r2) return 30;
            for (int i = 0; i < 8; ++i) {
                long v1 = [r1 nextIntWithUpperBound:1000];
                long v2 = [r2 nextIntWithUpperBound:1000];
                if (v1 < 0 || v1 >= 1000 || v1 != v2) return 31;
            }
            GKPerlinNoiseSource* pns =
                [[GKPerlinNoiseSource alloc] initWithFrequency:1.0 octaveCount:4 persistence:0.5 lacunarity:2.0 seed:61];
            GKNoise* noise = [GKNoise noiseWithNoiseSource:pns];
            if (!noise) return 32;
            typedef float float2 __attribute__((ext_vector_type(2)));
            float2 pt = {0.25f, 0.75f};
            float nv1 = [noise valueAtPosition:pt];
            float nv2 = [noise valueAtPosition:pt];
            if (nv1 != nv2 || nv1 < -2.0f || nv1 > 2.0f) return 33;
        }

        // 4. Unmodified stock QuartzCore.framework: CATransform3DMakeRotation + CATransform3DConcat + CAMediaTimingFunction
        {
            // Rotate 90 deg (pi/2) around Z twice == 180 deg around Z -> m11 ~= -1, m22 ~= -1, m33 ~= 1
            const double half_pi = 1.5707963267948966;
            struct CATransform3D r90 = CATransform3DMakeRotation(half_pi, 0.0, 0.0, 1.0);
            struct CATransform3D r180 = CATransform3DConcat(r90, r90);
            if (r180.m11 < -1.01 || r180.m11 > -0.99 || r180.m22 < -1.01 || r180.m22 > -0.99 ||
                r180.m33 < 0.99 || r180.m33 > 1.01) {
                return 40;
            }
            CAMediaTimingFunction* fn = [CAMediaTimingFunction functionWithControlPoints:0.25f :0.1f :0.25f :1.0f];
            if (!fn) return 41;
            float cp[2] = {0.0f, 0.0f};
            [fn getControlPointAtIndex:1 values:cp];
            if (cp[0] < 0.24f || cp[0] > 0.26f || cp[1] < 0.09f || cp[1] > 0.11f) return 42;
        }

        puts("stock ledger ntp gameplay quartz ok");
    }
    return 43;
}
