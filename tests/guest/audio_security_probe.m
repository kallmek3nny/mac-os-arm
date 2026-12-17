#include <stddef.h>
#include <stdint.h>

typedef void *id;
typedef void *SEL;
typedef void *Class;
typedef signed char BOOL;
typedef struct { double x, y; } CGPoint;
typedef struct { double width, height; } CGSize;
typedef struct { CGPoint origin; CGSize size; } CGRect;

// CoreAudio AudioStreamBasicDescription (exact 40-byte Darwin ABI)
typedef struct {
    double mSampleRate;
    uint32_t mFormatID;
    uint32_t mFormatFlags;
    uint32_t mBytesPerPacket;
    uint32_t mFramesPerPacket;
    uint32_t mBytesPerFrame;
    uint32_t mChannelsPerFrame;
    uint32_t mBitsPerChannel;
    uint32_t mReserved;
} AudioStreamBasicDescription;

extern Class objc_getClass(const char *);
extern SEL sel_registerName(const char *);
extern id objc_msgSend(id, SEL, ...);
extern void *objc_autoreleasePoolPush(void);
extern void objc_autoreleasePoolPop(void *);

extern int SecRandomCopyBytes(void *rnd, size_t count, void *bytes);
extern void *kSecRandomDefault;
extern const void *kSecAttrKeyType;
extern const void *kSecAttrKeyTypeECSECPrimeRandom;
extern const void *kSecAttrKeySizeInBits;
extern const void *kSecAttrIsPermanent;
extern const void *kSecUseDataProtectionKeychain;
extern const void *kSecKeyAlgorithmECDSASignatureMessageX962SHA256;
extern const void *kCFBooleanTrue;
extern const void *kCFBooleanFalse;
extern const void *kCIContextUseSoftwareRenderer;
extern void *SecKeyCreateRandomKey(void *params, void **error);
extern void *SecKeyCopyPublicKey(void *key);
extern void *SecKeyCreateSignature(void *key, const void *alg, void *data, void **error);
extern signed char SecKeyVerifySignature(void *key, const void *alg, void *data, void *sig, void **error);

extern void *CFDictionaryCreateMutable(void *, long, const void *, const void *);
extern void CFDictionarySetValue(void *, const void *, const void *);
extern void *CFNumberCreate(void *, long, const void *);
extern void *CFDataCreate(void *, const uint8_t *, long);
extern void CFRelease(void *);
extern const void *kCFTypeDictionaryKeyCallBacks;
extern const void *kCFTypeDictionaryValueCallBacks;

extern void *CGColorSpaceCreateDeviceRGB(void);
extern void CGColorSpaceRelease(void *);
extern void *CGBitmapContextCreate(void *data, size_t w, size_t h, size_t bpc, size_t bpr, void *cs, uint32_t bitmapInfo);
extern void CGContextRelease(void *);

extern int32_t AudioConverterNew(const AudioStreamBasicDescription *inFmt,
                                 const AudioStreamBasicDescription *outFmt,
                                 void **outConverter);
extern int32_t AudioConverterConvertBuffer(void *converter, uint32_t inSize, const void *inData,
                                           uint32_t *ioOutSize, void *outData);
extern int32_t AudioConverterDispose(void *converter);

extern uint32_t bootstrap_port;
extern uint32_t mach_task_self_;
extern int bootstrap_look_up(uint32_t bp, const char *name, uint32_t *sp);
extern int mach_port_allocate(uint32_t task, uint32_t right, uint32_t *name);
extern int mach_msg(void *msg, uint32_t option, uint32_t send_size, uint32_t rcv_size,
                    uint32_t rcv_name, uint32_t timeout, uint32_t notify);
extern double sin(double);
extern int puts(const char *);

static id make_str(const char *s) {
    return ((id (*)(id, SEL, const char *))objc_msgSend)(
        (id)objc_getClass("NSString"), sel_registerName("stringWithUTF8String:"), s);
}

int main(void) {
    void *pool = objc_autoreleasePoolPush();

    // 1. Stock Security.framework: CSPRNG + P-256 ECDSA keygen + sign + verify (+ tamper rejection)!
    uint8_t rnd[32] = {0};
    if (SecRandomCopyBytes(kSecRandomDefault, sizeof(rnd), rnd) != 0) return 1;
    int any_nz = 0;
    for (int i = 0; i < 32; ++i) if (rnd[i] != 0) any_nz = 1;
    if (!any_nz) return 2;

    void *kparams = CFDictionaryCreateMutable(0, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    int bits = 256;
    void *bitsNum = CFNumberCreate(0, 3 /* kCFNumberSInt32Type */, &bits);
    CFDictionarySetValue(kparams, kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom);
    CFDictionarySetValue(kparams, kSecAttrKeySizeInBits, bitsNum);
    CFDictionarySetValue(kparams, kSecAttrIsPermanent, kCFBooleanFalse);
    CFDictionarySetValue(kparams, kSecUseDataProtectionKeychain, kCFBooleanTrue);
    void *secErr = 0;
    void *privKey = SecKeyCreateRandomKey(kparams, &secErr);
    if (!privKey && secErr) {
        id desc = ((id (*)(id, SEL))objc_msgSend)((id)secErr, sel_registerName("description"));
        if (desc) puts(((const char *(*)(id, SEL))objc_msgSend)(desc, sel_registerName("UTF8String")));
    }
    CFRelease(bitsNum);
    CFRelease(kparams);
    if (!privKey) return 3;
    void *pubKey = SecKeyCopyPublicKey(privKey);
    if (!pubKey) return 4;

    const uint8_t msg[] = "mac-os-arm macOS 27 Security ECDSA P-256 verification";
    uint8_t bad_msg[sizeof(msg)];
    for (size_t i = 0; i < sizeof(msg); ++i) bad_msg[i] = msg[i];
    bad_msg[0] ^= 0xff;
    void *msgData = CFDataCreate(0, msg, (long)(sizeof(msg) - 1));
    void *badData = CFDataCreate(0, bad_msg, (long)(sizeof(msg) - 1));
    void *sig = SecKeyCreateSignature(privKey, kSecKeyAlgorithmECDSASignatureMessageX962SHA256, msgData, &secErr);
    if (!sig) return 5;
    if (!SecKeyVerifySignature(pubKey, kSecKeyAlgorithmECDSASignatureMessageX962SHA256, msgData, sig, &secErr)) return 6;
    if (SecKeyVerifySignature(pubKey, kSecKeyAlgorithmECDSASignatureMessageX962SHA256, badData, sig, &secErr)) return 7;
    CFRelease(sig);
    CFRelease(badData);
    CFRelease(msgData);
    CFRelease(pubKey);
    CFRelease(privKey);

    // 2. Stock CoreImage.framework: CIColor + CIImage + CIFilter("CIColorInvert") filter graph!
    id ciColor = ((id (*)(id, SEL, double, double, double, double))objc_msgSend)(
        (id)objc_getClass("CIColor"), sel_registerName("colorWithRed:green:blue:alpha:"), 0.2, 0.6, 0.9, 1.0);
    id ciImg = ((id (*)(id, SEL, id))objc_msgSend)(
        (id)objc_getClass("CIImage"), sel_registerName("imageWithColor:"), ciColor);
    id filter = ((id (*)(id, SEL, id))objc_msgSend)(
        (id)objc_getClass("CIFilter"), sel_registerName("filterWithName:"), make_str("CIColorInvert"));
    if (!ciColor || !ciImg || !filter) return 8;
    ((void (*)(id, SEL, id, id))objc_msgSend)(filter, sel_registerName("setValue:forKey:"), ciImg, make_str("inputImage"));
    id outImg = ((id (*)(id, SEL, id))objc_msgSend)(filter, sel_registerName("valueForKey:"), make_str("outputImage"));
    if (!outImg) return 91;
    double cr = ((double (*)(id, SEL))objc_msgSend)(ciColor, sel_registerName("red"));
    double cg = ((double (*)(id, SEL))objc_msgSend)(ciColor, sel_registerName("green"));
    double cb = ((double (*)(id, SEL))objc_msgSend)(ciColor, sel_registerName("blue"));
    if (cr < 0.19 || cr > 0.21 || cg < 0.59 || cg > 0.61 || cb < 0.89 || cb > 0.91) return 10;

    // 3. Stock AudioToolboxCore: Float32 stereo 440Hz+554Hz -> AudioConverterConvertBuffer -> Int16 PCM!
    AudioStreamBasicDescription inFmt = {
        44100.0, 0x6c70636dU /* 'lpcm' */, 0x9U /* Float | Packed */,
        8U, 1U, 8U, 2U, 32U, 0U
    };
    AudioStreamBasicDescription outFmt = {
        44100.0, 0x6c70636dU /* 'lpcm' */, 0xcU /* SignedInt | Packed */,
        4U, 1U, 4U, 2U, 16U, 0U
    };
    void *conv = 0;
    if (AudioConverterNew(&inFmt, &outFmt, &conv) != 0 || !conv) return 11;

    static float f32_buf[2048 * 2];
    static int16_t s16_buf[2048 * 2];
    for (int i = 0; i < 2048; ++i) {
        double t = (double)i / 44100.0;
        f32_buf[i * 2 + 0] = (float)(0.5 * sin(2.0 * 3.141592653589793 * 440.0 * t));
        f32_buf[i * 2 + 1] = (float)(0.5 * sin(2.0 * 3.141592653589793 * 554.37 * t));
    }
    uint32_t outSize = (uint32_t)sizeof(s16_buf);
    if (AudioConverterConvertBuffer(conv, (uint32_t)sizeof(f32_buf), f32_buf, &outSize, s16_buf) != 0) return 12;
    AudioConverterDispose(conv);
    if (outSize != (uint32_t)sizeof(s16_buf)) return 13;

    // 4. Stream AudioConverter PCM16 output to host com.apple.macosarm.audio -> RIFF/WAVE WAV!
    uint32_t audioPort = 0;
    if (bootstrap_look_up(bootstrap_port, "com.apple.macosarm.audio", &audioPort) != 0 || audioPort == 0) return 14;
    uint32_t replyPort = 0;
    if (mach_port_allocate(mach_task_self_, 1U /* MACH_PORT_RIGHT_RECEIVE */, &replyPort) != 0) return 15;

    union {
        struct {
            uint32_t bits, size, remote, local, voucher, id;
            uint32_t rate, ch, bps, is_float;
        } req;
        uint8_t raw[64];
    } cfg;
    cfg.req.bits = 19U | (20U << 8U);
    cfg.req.size = 40U;
    cfg.req.remote = audioPort;
    cfg.req.local = replyPort;
    cfg.req.voucher = 0U;
    cfg.req.id = 0x41554443U /* AUDC */;
    cfg.req.rate = 44100U;
    cfg.req.ch = 2U;
    cfg.req.bps = 16U;
    cfg.req.is_float = 0U;
    if (mach_msg(&cfg, 3U /* SEND|RCV */, 40U, 64U, replyPort, 0U, 0U) != 0) return 16;

    union {
        struct {
            uint32_t bits, size, remote, local, voucher, id;
            uint32_t desc_count;
            uint64_t ool_addr;
            uint8_t dealloc, copy, pad, type;
            uint32_t ool_size;
        } __attribute__((packed)) req;
        uint8_t raw[64];
    } sub;
    sub.req.bits = 0x80000000U | 19U | (20U << 8U);
    sub.req.size = 44U;
    sub.req.remote = audioPort;
    sub.req.local = replyPort;
    sub.req.voucher = 0U;
    sub.req.id = 0x41554450U /* AUDP */;
    sub.req.desc_count = 1U;
    sub.req.ool_addr = (uint64_t)(uintptr_t)s16_buf;
    sub.req.dealloc = 0U;
    sub.req.copy = 0U;
    sub.req.pad = 0U;
    sub.req.type = 1U;
    sub.req.ool_size = outSize;
    if (mach_msg(&sub, 3U /* SEND|RCV */, 44U, 64U, replyPort, 0U, 0U) != 0) return 17;

    puts("stock audio coreimage security");
    objc_autoreleasePoolPop(pool);
    return 43;
}
