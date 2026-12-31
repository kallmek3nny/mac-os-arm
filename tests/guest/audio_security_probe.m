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
@protocol ProbeValues
- (const char *)UTF8String;
- (void)setValue:(id)value forKey:(id)key;
- (double)red;
- (double)green;
- (double)blue;
@end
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
extern const void *kSecClass;
extern const void *kSecClassGenericPassword;
extern const void *kSecAttrService;
extern const void *kSecAttrAccount;
extern const void *kSecValueData;
extern const void *kSecReturnData;
extern const void *kSecReturnAttributes;
extern const void *kCFBooleanTrue;
extern const void *kCFBooleanFalse;
extern const void *kCIContextUseSoftwareRenderer;
extern void *SecKeyCreateRandomKey(void *params, void **error);
extern void *SecKeyCopyPublicKey(void *key);
extern void *SecKeyCreateSignature(void *key, const void *alg, void *data, void **error);
extern signed char SecKeyVerifySignature(void *key, const void *alg, void *data, void *sig, void **error);
extern int32_t SecItemAdd(void *attributes, void **result);
extern int32_t SecItemCopyMatching(void *query, void **result);
extern int32_t SecItemUpdate(void *query, void *attributesToUpdate);
extern int32_t SecItemDelete(void *query);

extern void *CFDictionaryCreateMutable(void *, long, const void *, const void *);
extern void CFDictionarySetValue(void *, const void *, const void *);
extern const void *CFDictionaryGetValue(void *, const void *);
extern void *CFNumberCreate(void *, long, const void *);
extern void *CFDataCreate(void *, const uint8_t *, long);
extern const uint8_t *CFDataGetBytePtr(void *);
extern long CFDataGetLength(void *);
extern void *CFStringCreateWithCString(void *, const char *, uint32_t);
extern signed char CFStringGetCString(void *, char *, long, uint32_t);
extern void *CFURLCreateWithFileSystemPath(void *, void *, long, signed char);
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
extern int32_t AudioFileCreateWithURL(void *url, uint32_t fileType, const AudioStreamBasicDescription *fmt,
                                      uint32_t flags, void **outAudioFile);
extern int32_t AudioFileOpenURL(void *url, int8_t perms, uint32_t fileTypeHint, void **outAudioFile);
extern int32_t AudioFileWriteBytes(void *audioFile, signed char useCache, int64_t startingByte,
                                   uint32_t *ioNumBytes, const void *buf);
extern int32_t AudioFileReadBytes(void *audioFile, signed char useCache, int64_t startingByte,
                                  uint32_t *ioNumBytes, void *outBuf);
extern int32_t AudioFileClose(void *audioFile);

extern int memcmp(const void *, const void *, size_t);
extern int strcmp(const char *, const char *);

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
        if (desc) puts([desc UTF8String]);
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
    [filter setValue:ciImg forKey:make_str("inputImage")];
    id outImg = ((id (*)(id, SEL, id))objc_msgSend)(filter, sel_registerName("valueForKey:"), make_str("outputImage"));
    if (!outImg) return 91;
    double cr = [ciColor red];
    double cg = [ciColor green];
    double cb = [ciColor blue];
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

    // 4. Send the same AudioConverter output as consecutive PCM16, packed
    // PCM24 and PCM32 chunks. The harness compares every captured sample
    // with the stock AudioFile output written below.
    uint32_t audioPort = 0;
    if (bootstrap_look_up(bootstrap_port, "com.apple.macosarm.audio", &audioPort) != 0 || audioPort == 0) return 14;
    uint32_t replyPort = 0;
    if (mach_port_allocate(mach_task_self_, 1U /* MACH_PORT_RIGHT_RECEIVE */, &replyPort) != 0) return 15;

    union {
        struct {
            uint32_t bits, size, remote, local, voucher, id;
            uint32_t rate, ch, bps, is_float;
        } req;
        uint32_t reply[16];
    } cfg;

    union {
        struct {
            uint32_t bits, size, remote, local, voucher, id;
            uint32_t desc_count;
            uint64_t ool_addr;
            uint8_t dealloc, copy, pad, type;
            uint32_t ool_size;
        } __attribute__((packed)) req;
        uint32_t reply[16];
    } sub;
    static uint8_t packed[4096];
    for (unsigned width = 2; width <= 4; ++width) {
        cfg.req.bits = 19U | (20U << 8U);
        cfg.req.size = 40;
        cfg.req.remote = audioPort;
        cfg.req.local = replyPort;
        cfg.req.voucher = 0;
        cfg.req.id = 0x41554443U; // AUDC
        cfg.req.rate = 44100;
        cfg.req.ch = 2;
        cfg.req.bps = width * 8;
        cfg.req.is_float = 0;
        if (mach_msg(&cfg, 3, 40, 64, replyPort, 0, 0) || cfg.reply[8]) return 16;
        const unsigned count = width == 2 ? 2048 : 1024;
        const unsigned first = width == 2 ? 0 : (width - 1) * 1024;
        for (unsigned i = 0; i < count; ++i) {
            const uint16_t sample = (uint16_t)s16_buf[first + i];
            for (unsigned byte = 0; byte < width - 2; ++byte) packed[i * width + byte] = 0;
            packed[i * width + width - 2] = (uint8_t)sample;
            packed[i * width + width - 1] = (uint8_t)(sample >> 8);
        }
        sub.req.bits = 0x80000000U | 19U | (20U << 8U);
        sub.req.size = 44;
        sub.req.remote = audioPort;
        sub.req.local = replyPort;
        sub.req.voucher = 0;
        sub.req.id = 0x41554450U; // AUDP
        sub.req.desc_count = 1;
        sub.req.ool_addr = (uint64_t)(uintptr_t)packed;
        sub.req.dealloc = sub.req.copy = sub.req.pad = 0;
        sub.req.type = 1;
        sub.req.ool_size = count * width;
        if (mach_msg(&sub, 3, 44, 64, replyPort, 0, 0) || sub.reply[8]) return 17;
    }

    // 5. Stock Security.framework Data Protection Keychain (com.apple.securityd.xpc):
    //    SecItemAdd -> duplicate (-25299) -> SecItemCopyMatching -> SecItemUpdate -> SecItemDelete -> not-found (-25300)!
    void *svcStr = CFStringCreateWithCString(0, "com.macosarm.keychain.probe", 0x08000100U);
    void *acctStr = CFStringCreateWithCString(0, "alice", 0x08000100U);
    void *sec1 = CFDataCreate(0, (const uint8_t *)"s3cr3t!", 7);
    void *sec2 = CFDataCreate(0, (const uint8_t *)"r0tat3d!", 8);

    void *addDict = CFDictionaryCreateMutable(0, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFDictionarySetValue(addDict, kSecClass, kSecClassGenericPassword);
    CFDictionarySetValue(addDict, kSecUseDataProtectionKeychain, kCFBooleanTrue);
    CFDictionarySetValue(addDict, kSecAttrService, svcStr);
    CFDictionarySetValue(addDict, kSecAttrAccount, acctStr);
    CFDictionarySetValue(addDict, kSecValueData, sec1);
    if (SecItemAdd(addDict, 0) != 0) return 20;
    if (SecItemAdd(addDict, 0) != -25299 /* errSecDuplicateItem */) return 21;

    void *qDict = CFDictionaryCreateMutable(0, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFDictionarySetValue(qDict, kSecClass, kSecClassGenericPassword);
    CFDictionarySetValue(qDict, kSecUseDataProtectionKeychain, kCFBooleanTrue);
    CFDictionarySetValue(qDict, kSecAttrService, svcStr);
    CFDictionarySetValue(qDict, kSecAttrAccount, acctStr);
    CFDictionarySetValue(qDict, kSecReturnData, kCFBooleanTrue);
    void *foundData = 0;
    if (SecItemCopyMatching(qDict, &foundData) != 0 || !foundData) return 22;
    if (CFDataGetLength(foundData) != 7 || memcmp(CFDataGetBytePtr(foundData), "s3cr3t!", 7) != 0) return 23;
    CFRelease(foundData);

    void *updQuery = CFDictionaryCreateMutable(0, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFDictionarySetValue(updQuery, kSecClass, kSecClassGenericPassword);
    CFDictionarySetValue(updQuery, kSecUseDataProtectionKeychain, kCFBooleanTrue);
    CFDictionarySetValue(updQuery, kSecAttrService, svcStr);
    CFDictionarySetValue(updQuery, kSecAttrAccount, acctStr);
    void *updAttrs = CFDictionaryCreateMutable(0, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFDictionarySetValue(updAttrs, kSecValueData, sec2);
    if (SecItemUpdate(updQuery, updAttrs) != 0) return 24;

    CFDictionarySetValue(qDict, kSecReturnAttributes, kCFBooleanTrue);
    void *foundDict = 0;
    if (SecItemCopyMatching(qDict, &foundDict) != 0 || !foundDict) return 25;
    void *gotV = (void *)CFDictionaryGetValue(foundDict, kSecValueData);
    void *gotA = (void *)CFDictionaryGetValue(foundDict, kSecAttrAccount);
    char abuf[32] = {0};
    if (!gotV || CFDataGetLength(gotV) != 8 || memcmp(CFDataGetBytePtr(gotV), "r0tat3d!", 8) != 0) return 26;
    if (!gotA || !CFStringGetCString(gotA, abuf, sizeof(abuf), 0x08000100U) || strcmp(abuf, "alice") != 0) return 27;
    CFRelease(foundDict);

    if (SecItemDelete(updQuery) != 0) return 28;
    void *afterDel = 0;
    if (SecItemCopyMatching(qDict, &afterDel) != -25300 /* errSecItemNotFound */) return 29;
    CFRelease(updAttrs);
    CFRelease(updQuery);
    CFRelease(qDict);
    CFRelease(addDict);
    CFRelease(sec2);
    CFRelease(sec1);
    CFRelease(acctStr);
    CFRelease(svcStr);

    // 6. Stock AudioToolboxCore AudioFileCreateWithURL / WriteBytes / OpenURL / ReadBytes WAV round-trip!
    void *wavPath = CFStringCreateWithCString(0, "/audiofile_probe.wav", 0x08000100U);
    void *wavUrl = CFURLCreateWithFileSystemPath(0, wavPath, 0 /* kCFURLPOSIXPathStyle */, 0);
    void *af = 0;
    if (AudioFileCreateWithURL(wavUrl, 0x57415645U /* 'WAVE' */, &outFmt, 1U /* eraseFile */, &af) != 0 || !af) return 30;
    uint32_t wb = outSize;
    if (AudioFileWriteBytes(af, 0, 0, &wb, s16_buf) != 0 || wb != outSize) return 31;
    if (AudioFileClose(af) != 0) return 32;

    void *afRead = 0;
    if (AudioFileOpenURL(wavUrl, 1 /* kAudioFileReadPermission */, 0x57415645U, &afRead) != 0 || !afRead) return 33;
    static int16_t read_back[2048 * 2];
    uint32_t rb = (uint32_t)sizeof(read_back);
    if (AudioFileReadBytes(afRead, 0, 0, &rb, read_back) != 0 || rb != outSize) return 34;
    if (AudioFileClose(afRead) != 0) return 35;
    if (memcmp(read_back, s16_buf, outSize) != 0) return 36;
    CFRelease(wavUrl);
    CFRelease(wavPath);

    puts("stock audio coreimage security");
    objc_autoreleasePoolPop(pool);
    return 43;
}
