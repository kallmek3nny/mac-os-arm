#include <stddef.h>
#include <stdint.h>

typedef void* id;
typedef void* SEL;
typedef const void* CFTypeRef;
typedef const void* CFURLRef;
typedef const void* CFStringRef;
typedef struct { double x, y; } CGPoint;
typedef struct { double width, height; } CGSize;
typedef struct { CGPoint origin; CGSize size; } CGRect;

extern id objc_getClass(const char* name);
extern SEL sel_registerName(const char* name);
extern id objc_msgSend(id, SEL, ...);
extern void* objc_autoreleasePoolPush(void);
extern void objc_autoreleasePoolPop(void* pool);

extern int puts(const char* s);
extern int strcmp(const char* a, const char* b);
extern int memcmp(const void* a, const void* b, size_t n);
extern void* memset(void* dst, int c, size_t n);
extern void* memcpy(void* dst, const void* src, size_t n);
extern int mkdir(const char* path, uint16_t mode);
extern int getpid(void);
extern int sysctl(int* name, unsigned int namelen, void* oldp, size_t* oldlenp, void* newp, size_t newlen);
extern int sysctlbyname(const char* name, void* oldp, size_t* oldlenp, void* newp, size_t newlen);

// libcompression
extern size_t compression_encode_buffer(uint8_t* dst, size_t dst_size, const uint8_t* src, size_t src_size, void* scratch, int algo);
extern size_t compression_decode_buffer(uint8_t* dst, size_t dst_size, const uint8_t* src, size_t src_size, void* scratch, int algo);

// libz
extern int compress2(uint8_t* dest, unsigned long* destLen, const uint8_t* source, unsigned long sourceLen, int level);
extern int uncompress(uint8_t* dest, unsigned long* destLen, const uint8_t* source, unsigned long sourceLen);

// CommonCrypto
extern unsigned char* CC_SHA256(const void* data, uint32_t len, unsigned char* md);
extern void CCHmac(uint32_t alg, const void* key, size_t keyLen, const void* data, size_t dataLen, void* macOut);
extern int CCKeyDerivationPBKDF(uint32_t alg, const char* pwd, size_t pwdLen, const uint8_t* salt, size_t saltLen,
                                uint32_t prf, unsigned rounds, uint8_t* derivedKey, size_t derivedKeyLen);
extern int32_t CCCrypt(uint32_t op, uint32_t alg, uint32_t options, const void* key, size_t keyLen,
                       const void* iv, const void* dataIn, size_t dataInLen, void* dataOut,
                       size_t dataOutAvail, size_t* dataOutMoved);

// libxml2
struct xmlNode_head {
    void* _private;
    int type;
    const unsigned char* name;
};
extern void* xmlReadMemory(const char* buffer, int size, const char* url, const char* encoding, int options);
extern struct xmlNode_head* xmlDocGetRootElement(void* doc);
extern unsigned char* xmlNodeGetContent(struct xmlNode_head* cur);
extern void xmlFreeDoc(void* doc);

// CoreFoundation / CoreImage
extern CFStringRef CFStringCreateWithCString(CFTypeRef alloc, const char* cStr, uint32_t encoding);
extern CFURLRef CFURLCreateWithFileSystemPath(CFTypeRef alloc, CFStringRef path, int64_t style, uint8_t isDir);
extern void CFRelease(CFTypeRef cf);
extern id kCIInputImageKey;

// AudioToolboxCore ExtAudioFile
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

typedef struct {
    uint32_t mNumberChannels;
    uint32_t mDataByteSize;
    void* mData;
} AudioBuffer;

typedef struct {
    uint32_t mNumberBuffers;
    AudioBuffer mBuffers[1];
} AudioBufferList;

typedef void* ExtAudioFileRef;
extern int32_t ExtAudioFileCreateWithURL(CFURLRef url, uint32_t fileType, const AudioStreamBasicDescription* streamDesc,
                                         const void* channelLayout, uint32_t flags, ExtAudioFileRef* outExtAudioFile);
extern int32_t ExtAudioFileOpenURL(CFURLRef url, ExtAudioFileRef* outExtAudioFile);
extern int32_t ExtAudioFileWrite(ExtAudioFileRef inExtAudioFile, uint32_t inNumberFrames, const AudioBufferList* ioData);
extern int32_t ExtAudioFileRead(ExtAudioFileRef inExtAudioFile, uint32_t* ioNumberFrames, AudioBufferList* ioData);
extern int32_t ExtAudioFileDispose(ExtAudioFileRef inExtAudioFile);

static id nsstr(const char* s) {
    id cls = objc_getClass("NSString");
    return ((id(*)(id, SEL, const char*))objc_msgSend)(cls, sel_registerName("stringWithUTF8String:"), s);
}

int main(void) {
    (void)mkdir("/tmp", 0755);

    // 0. Stock sysctl: kern.boottime (stable), kern.bootargs, and CTL_KERN/KERN_PROC/KERN_PROC_PID (648B kinfo_proc)
    struct { int64_t tv_sec; int32_t tv_usec; int32_t pad; } bt1, bt2;
    size_t btlen = sizeof(bt1);
    if (sysctlbyname("kern.boottime", &bt1, &btlen, 0, 0) != 0 || btlen != 16 || bt1.tv_sec <= 0) return 5;
    btlen = sizeof(bt2);
    if (sysctlbyname("kern.boottime", &bt2, &btlen, 0, 0) != 0 || bt1.tv_sec != bt2.tv_sec || bt1.tv_usec != bt2.tv_usec) return 6;
    char bootargs[32];
    size_t balen = sizeof(bootargs);
    if (sysctlbyname("kern.bootargs", bootargs, &balen, 0, 0) != 0 || balen < 1 || bootargs[0] != '\0') return 7;

    int me = getpid();
    int mib[4] = { 1 /* CTL_KERN */, 14 /* KERN_PROC */, 1 /* KERN_PROC_PID */, me };
    uint8_t kinfo[648];
    size_t klen = sizeof(kinfo);
    memset(kinfo, 0, sizeof(kinfo));
    if (sysctl(mib, 4, kinfo, &klen, 0, 0) != 0 || klen != 648) return 8;
    uint32_t kp_pid = 0;
    memcpy(&kp_pid, kinfo + 40, 4);
    if ((int)kp_pid != me || strcmp((const char*)(kinfo + 616), "macosarm") != 0) return 9;

    // 1. libcompression (LZFSE=0x801, LZ4=0x100, ZLIB=0x205, LZMA=0x306) + libz
    uint8_t plain[1024];
    for (int i = 0; i < 1024; ++i) plain[i] = (uint8_t)((i * 7 + (i / 16)) & 0xff);
    uint8_t comp[2048], decomp[1024];
    const int algos[4] = { 0x801, 0x100, 0x205, 0x306 };
    for (int a = 0; a < 4; ++a) {
        size_t clen = compression_encode_buffer(comp, sizeof(comp), plain, sizeof(plain), 0, algos[a]);
        if (clen == 0 || clen >= sizeof(plain)) return 10 + a;
        memset(decomp, 0, sizeof(decomp));
        size_t dlen = compression_decode_buffer(decomp, sizeof(decomp), comp, clen, 0, algos[a]);
        if (dlen != sizeof(plain) || memcmp(decomp, plain, sizeof(plain)) != 0) return 15 + a;
    }
    unsigned long zlen = sizeof(comp);
    if (compress2(comp, &zlen, plain, sizeof(plain), 6) != 0 || zlen == 0) return 20;
    unsigned long udlen = sizeof(decomp);
    memset(decomp, 0, sizeof(decomp));
    if (uncompress(decomp, &udlen, comp, zlen) != 0 || udlen != sizeof(plain) ||
        memcmp(decomp, plain, sizeof(plain)) != 0) return 21;

    // 2. CommonCrypto: SHA-256 (NIST "abc"), HMAC-SHA256 (RFC 4231 #2), PBKDF2, AES-256-CBC
    uint8_t sha[32];
    CC_SHA256("abc", 3, sha);
    const uint8_t exp_sha[8] = { 0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea };
    if (memcmp(sha, exp_sha, 8) != 0) return 25;

    uint8_t hmac[32];
    CCHmac(2 /* kCCHmacAlgSHA256 */, "Jefe", 4, "what do ya want for nothing?", 28, hmac);
    const uint8_t exp_hmac[8] = { 0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e };
    if (memcmp(hmac, exp_hmac, 8) != 0) return 26;

    uint8_t dk1[32], dk2[32];
    if (CCKeyDerivationPBKDF(2 /* kCCPBKDF2 */, "password", 8, (const uint8_t*)"salt1234", 8,
                             3 /* kCCPRFHmacAlgSHA256 */, 1000, dk1, 32) != 0) return 27;
    if (CCKeyDerivationPBKDF(2, "password", 8, (const uint8_t*)"salt1234", 8,
                             3, 1000, dk2, 32) != 0 || memcmp(dk1, dk2, 32) != 0) return 28;

    const uint8_t iv[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
    const char msg[] = "Hello macOS 27 CommonCrypto AES-256-CBC!";
    uint8_t ct[128], pt[128];
    size_t ct_len = 0, pt_len = 0;
    if (CCCrypt(0 /* Encrypt */, 0 /* AES */, 1 /* PKCS7 */, dk1, 32, iv,
                msg, sizeof(msg), ct, sizeof(ct), &ct_len) != 0 || ct_len < sizeof(msg)) return 29;
    if (CCCrypt(1 /* Decrypt */, 0 /* AES */, 1 /* PKCS7 */, dk1, 32, iv,
                ct, ct_len, pt, sizeof(pt), &pt_len) != 0 ||
        pt_len != sizeof(msg) || memcmp(pt, msg, sizeof(msg)) != 0) return 30;

    // 3. libxml2 DOM parse
    const char xml[] = "<macosarm version=\"27\">hello-xml</macosarm>";
    void* doc = xmlReadMemory(xml, (int)(sizeof(xml) - 1), "test.xml", 0, 0);
    if (!doc) return 35;
    struct xmlNode_head* root = xmlDocGetRootElement(doc);
    if (!root || !root->name || strcmp((const char*)root->name, "macosarm") != 0) return 36;
    unsigned char* txt = xmlNodeGetContent(root);
    if (!txt || strcmp((const char*)txt, "hello-xml") != 0) return 37;
    xmlFreeDoc(doc);

    // 4. CoreImage filter graph (CIColor + CIImage + CIFilter CIColorInvert + CIGaussianBlur) + NSProcessInfo.systemUptime
    void* pool = objc_autoreleasePoolPush();
    id pinfo = ((id(*)(id, SEL))objc_msgSend)(
        objc_getClass("NSProcessInfo"), sel_registerName("processInfo"));
    double uptime = ((double(*)(id, SEL))objc_msgSend)(pinfo, sel_registerName("systemUptime"));
    if (uptime < 0.0) return 39;

    id color = ((id(*)(id, SEL, double, double, double, double))objc_msgSend)(
        objc_getClass("CIColor"), sel_registerName("colorWithRed:green:blue:alpha:"),
        0.2, 0.6, 0.8, 1.0);
    if (!color) return 40;
    double cr = ((double(*)(id, SEL))objc_msgSend)(color, sel_registerName("red"));
    double cg = ((double(*)(id, SEL))objc_msgSend)(color, sel_registerName("green"));
    double cb = ((double(*)(id, SEL))objc_msgSend)(color, sel_registerName("blue"));
    if (cr < 0.19 || cr > 0.21 || cg < 0.59 || cg > 0.61 || cb < 0.79 || cb > 0.81) return 41;

    id src_img = ((id(*)(id, SEL, id))objc_msgSend)(
        objc_getClass("CIImage"), sel_registerName("imageWithColor:"), color);
    CGRect crop_rect = { {0.0, 0.0}, {16.0, 16.0} };
    src_img = ((id(*)(id, SEL, CGRect))objc_msgSend)(
        src_img, sel_registerName("imageByCroppingToRect:"), crop_rect);
    if (!src_img) return 42;

    id filter = ((id(*)(id, SEL, id))objc_msgSend)(
        objc_getClass("CIFilter"), sel_registerName("filterWithName:"), nsstr("CIColorInvert"));
    if (!filter) return 43;
    ((void(*)(id, SEL, id, id))objc_msgSend)(
        filter, sel_registerName("setValue:forKey:"), src_img, kCIInputImageKey);
    id out_img = ((id(*)(id, SEL))objc_msgSend)(filter, sel_registerName("outputImage"));
    if (!out_img) return 44;
    CGRect ext = ((CGRect(*)(id, SEL))objc_msgSend)(out_img, sel_registerName("extent"));
    if (ext.size.width != 16.0 || ext.size.height != 16.0) return 45;

    id blur = ((id(*)(id, SEL, id))objc_msgSend)(
        objc_getClass("CIFilter"), sel_registerName("filterWithName:"), nsstr("CIGaussianBlur"));
    if (!blur) return 46;
    ((void(*)(id, SEL, id, id))objc_msgSend)(
        blur, sel_registerName("setValue:forKey:"), out_img, kCIInputImageKey);
    id blurred = ((id(*)(id, SEL))objc_msgSend)(blur, sel_registerName("outputImage"));
    if (!blurred) return 47;
    CGRect bext = ((CGRect(*)(id, SEL))objc_msgSend)(blurred, sel_registerName("extent"));
    if (bext.size.width <= 16.0 || bext.size.height <= 16.0) return 48;

    // 5. AudioToolboxCore ExtAudioFile WAV write + read roundtrip!
    CFStringRef path_cf = CFStringCreateWithCString(0, "/tmp/m50_tone.wav", 0x08000100U);
    CFURLRef url_cf = CFURLCreateWithFileSystemPath(0, path_cf, 0 /* POSIX */, 0);
    AudioStreamBasicDescription asbd;
    memset(&asbd, 0, sizeof(asbd));
    asbd.mSampleRate = 44100.0;
    asbd.mFormatID = 0x6c70636dU; // 'lpcm'
    asbd.mFormatFlags = 0x0000000cU; // kLinearPCMFormatFlagIsSignedInteger | kLinearPCMFormatFlagIsPacked
    asbd.mBytesPerPacket = 2;
    asbd.mFramesPerPacket = 1;
    asbd.mBytesPerFrame = 2;
    asbd.mChannelsPerFrame = 1;
    asbd.mBitsPerChannel = 16;

    ExtAudioFileRef wfile = 0;
    if (ExtAudioFileCreateWithURL(url_cf, 0x57415645U /* 'WAVE' */, &asbd, 0, 1 /* EraseFile */, &wfile) != 0 || !wfile) {
        return 50;
    }
    int16_t pcm_out[256];
    for (int i = 0; i < 256; ++i) pcm_out[i] = (int16_t)((i - 128) * 200);
    AudioBufferList wabl;
    wabl.mNumberBuffers = 1;
    wabl.mBuffers[0].mNumberChannels = 1;
    wabl.mBuffers[0].mDataByteSize = sizeof(pcm_out);
    wabl.mBuffers[0].mData = pcm_out;
    if (ExtAudioFileWrite(wfile, 256, &wabl) != 0) return 51;
    if (ExtAudioFileDispose(wfile) != 0) return 52;

    ExtAudioFileRef rfile = 0;
    if (ExtAudioFileOpenURL(url_cf, &rfile) != 0 || !rfile) return 53;
    int16_t pcm_in[256];
    memset(pcm_in, 0, sizeof(pcm_in));
    AudioBufferList rabl;
    rabl.mNumberBuffers = 1;
    rabl.mBuffers[0].mNumberChannels = 1;
    rabl.mBuffers[0].mDataByteSize = sizeof(pcm_in);
    rabl.mBuffers[0].mData = pcm_in;
    uint32_t frames = 256;
    if (ExtAudioFileRead(rfile, &frames, &rabl) != 0 || frames != 256) return 54;
    if (memcmp(pcm_in, pcm_out, sizeof(pcm_out)) != 0) return 55;
    ExtAudioFileDispose(rfile);
    CFRelease(url_cf);
    CFRelease(path_cf);
    objc_autoreleasePoolPop(pool);

    puts("stock coreimage crypto audio ok");
    return 43;
}
