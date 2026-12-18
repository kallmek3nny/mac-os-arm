#include <stddef.h>
#include <stdint.h>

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
    void *mData;
} AudioBuffer;

typedef struct {
    uint32_t mNumberBuffers;
    AudioBuffer mBuffers[2];
} AudioBufferList;

typedef struct {
    uint32_t componentType;
    uint32_t componentSubType;
    uint32_t componentManufacturer;
    uint32_t componentFlags;
    uint32_t componentFlagsMask;
} AudioComponentDescription;

typedef int32_t (*AURenderCallback)(
    void *inRefCon,
    uint32_t *ioActionFlags,
    const void *inTimeStamp,
    uint32_t inBusNumber,
    uint32_t inNumberFrames,
    AudioBufferList *ioData);

typedef struct {
    AURenderCallback inputProc;
    void *inputProcRefCon;
} AURenderCallbackStruct;

typedef struct {
    int32_t (*Open)(void *self, void *mInstance);
    int32_t (*Close)(void *self);
    void *(*Lookup)(int16_t selector);
    void *reserved;
} AudioComponentPlugInInterface;

typedef struct {
    const uint32_t mAudioDataBytesCapacity;
    void *const mAudioData;
    uint32_t mAudioDataByteSize;
    void *mUserData;
    const uint32_t mPacketDescriptionCapacity;
    void *const mPacketDescriptions;
    uint32_t mPacketDescriptionCount;
} AudioQueueBuffer;

typedef struct {
    AudioComponentPlugInInterface iface;
    AudioStreamBasicDescription inFmt[8];
    AudioStreamBasicDescription outFmt;
    AURenderCallbackStruct cb[8];
    uint32_t elemCount;
    uint32_t maxFrames;
    float gain[8];
    float outGain;
    int initialized;
} CleanRoomMixerUnit;

extern void *malloc(size_t);
extern void free(void *);
extern void *memset(void *, int, size_t);
extern int puts(const char *);
extern int usleep(uint32_t);
extern float sinf(float);
extern void *dispatch_get_global_queue(long, unsigned long);

extern const void *CFURLCreateFromFileSystemRepresentation(const void *, const uint8_t *, long, uint8_t);
extern const void *CFStringCreateWithCString(const void *, const char *, uint32_t);
extern void CFRelease(const void *);

extern int32_t AudioFileCreateWithURL(const void *, uint32_t, const AudioStreamBasicDescription *, uint32_t, void **);
extern int32_t AudioFileWriteBytes(void *, uint8_t, int64_t, uint32_t *, const void *);
extern int32_t AudioFileClose(void *);
extern int32_t AudioFileOpenURL(const void *, int8_t, uint32_t, void **);
extern int32_t AudioFileReadBytes(void *, uint8_t, int64_t, uint32_t *, void *);
extern int32_t AudioFileGetProperty(void *, uint32_t, uint32_t *, void *);

extern int32_t AudioConverterNew(const AudioStreamBasicDescription *, const AudioStreamBasicDescription *, void **);
extern int32_t AudioConverterConvertBuffer(void *, uint32_t, const void *, uint32_t *, void *);
extern int32_t AudioConverterDispose(void *);

extern void *AudioComponentRegister(
    const AudioComponentDescription *,
    const void *,
    uint32_t,
    AudioComponentPlugInInterface *(*)(const AudioComponentDescription *));

extern int32_t AudioQueueNewOutputWithDispatchQueue(
    void **,
    const AudioStreamBasicDescription *,
    uint32_t,
    void *,
    void (^)(void *, AudioQueueBuffer *));
extern int32_t AudioQueueAllocateBuffer(void *, uint32_t, AudioQueueBuffer **);
extern int32_t AudioQueueEnqueueBuffer(void *, AudioQueueBuffer *, uint32_t, const void *);
extern int32_t AudioQueuePrime(void *, uint32_t, uint32_t *);
extern int32_t AudioQueueStart(void *, const void *);
extern int32_t AudioQueueStop(void *, uint8_t);
extern int32_t AudioQueueDispose(void *, uint8_t);

static int32_t mixer_init(void *s) { ((CleanRoomMixerUnit *)s)->initialized = 1; return 0; }
static int32_t mixer_uninit(void *s) { ((CleanRoomMixerUnit *)s)->initialized = 0; return 0; }
static int32_t mixer_reset(void *s, uint32_t sc, uint32_t el) { (void)s; (void)sc; (void)el; return 0; }

static int32_t mixer_get_prop_info(void *s, uint32_t id, uint32_t sc, uint32_t el, uint32_t *sz, uint8_t *wr) {
    (void)s; (void)sc; (void)el;
    if (sz) {
        if (id == 8U) *sz = (uint32_t)sizeof(AudioStreamBasicDescription);
        else if (id == 11U || id == 14U) *sz = 4U;
        else if (id == 23U) *sz = (uint32_t)sizeof(AURenderCallbackStruct);
        else if (id == 19U) *sz = 12U;
        else if (id == 5U || id == 17U || id == 26U) *sz = 8U;
        else *sz = 4U;
    }
    if (wr) *wr = 1U;
    return 0;
}

static int32_t mixer_get_prop(void *s, uint32_t id, uint32_t sc, uint32_t el, void *out, uint32_t *sz) {
    CleanRoomMixerUnit *m = (CleanRoomMixerUnit *)s;
    if (id == 8U) {
        if (!out || !sz || *sz < sizeof(AudioStreamBasicDescription)) return -50;
        *(AudioStreamBasicDescription *)out = (sc == 1U && el < 8U) ? m->inFmt[el] : m->outFmt;
        *sz = (uint32_t)sizeof(AudioStreamBasicDescription);
        return 0;
    }
    if (id == 11U) {
        if (!out || !sz || *sz < 4U) return -50;
        *(uint32_t *)out = (sc == 1U) ? m->elemCount : 1U;
        *sz = 4U;
        return 0;
    }
    if (id == 14U) {
        if (!out || !sz || *sz < 4U) return -50;
        *(uint32_t *)out = m->maxFrames;
        *sz = 4U;
        return 0;
    }
    if (id == 5U || id == 17U) {
        if (!out || !sz || *sz < 8U) return -50;
        *(double *)out = 0.0;
        *sz = 8U;
        return 0;
    }
    if (id == 19U) {
        if (!out || !sz || *sz < 12U) return -50;
        uint32_t *p = (uint32_t *)out;
        p[0] = (101U << 16U) | 2U; /* kAudioChannelLayoutTag_Stereo */
        p[1] = 0U;
        p[2] = 0U;
        *sz = 12U;
        return 0;
    }
    if (out && sz && *sz > 0U) memset(out, 0, *sz);
    return 0;
}

static int32_t mixer_set_prop(void *s, uint32_t id, uint32_t sc, uint32_t el, const void *in, uint32_t sz) {
    CleanRoomMixerUnit *m = (CleanRoomMixerUnit *)s;
    if (id == 8U && in && sz >= sizeof(AudioStreamBasicDescription)) {
        if (sc == 1U && el < 8U) m->inFmt[el] = *(const AudioStreamBasicDescription *)in;
        else m->outFmt = *(const AudioStreamBasicDescription *)in;
        return 0;
    }
    if (id == 11U && in && sz >= 4U) {
        if (sc == 1U) {
            uint32_t c = *(const uint32_t *)in;
            if (c > 8U) c = 8U;
            m->elemCount = c;
        }
        return 0;
    }
    if (id == 14U && in && sz >= 4U) {
        m->maxFrames = *(const uint32_t *)in;
        return 0;
    }
    if (id == 23U && in && sz >= sizeof(AURenderCallbackStruct) && el < 8U) {
        m->cb[el] = *(const AURenderCallbackStruct *)in;
        return 0;
    }
    return 0;
}

static int32_t mixer_get_param(void *s, uint32_t id, uint32_t sc, uint32_t el, float *val) {
    CleanRoomMixerUnit *m = (CleanRoomMixerUnit *)s;
    (void)id;
    if (val) *val = (sc == 2U) ? m->outGain : (el < 8U ? m->gain[el] : 1.0f);
    return 0;
}

static int32_t mixer_set_param(void *s, uint32_t id, uint32_t sc, uint32_t el, float val, uint32_t off) {
    CleanRoomMixerUnit *m = (CleanRoomMixerUnit *)s;
    (void)id; (void)off;
    if (sc == 2U) m->outGain = val;
    else if (el < 8U) m->gain[el] = val;
    return 0;
}

static int32_t mixer_noop4(void *s, uint32_t id, void *fn, void *u) { (void)s; (void)id; (void)fn; (void)u; return 0; }
static int32_t mixer_noop3(void *s, void *fn, void *u) { (void)s; (void)fn; (void)u; return 0; }
static int32_t mixer_sched(void *s, const void *ev, uint32_t n) { (void)s; (void)ev; (void)n; return 0; }

static int32_t mixer_render(
    void *s, uint32_t *flags, const void *ts, uint32_t bus, uint32_t frames, AudioBufferList *io) {
    CleanRoomMixerUnit *m = (CleanRoomMixerUnit *)s;
    (void)bus;
    if (!io || io->mNumberBuffers == 0U) return 0;
    for (uint32_t b = 0U; b < io->mNumberBuffers; ++b) {
        if (io->mBuffers[b].mData && io->mBuffers[b].mDataByteSize > 0U) {
            memset(io->mBuffers[b].mData, 0, io->mBuffers[b].mDataByteSize);
        }
    }
    static float tmpL[4096];
    static float tmpR[4096];
    uint32_t n = frames <= 4096U ? frames : 4096U;
    for (uint32_t i = 0U; i < m->elemCount && i < 8U; ++i) {
        if (!m->cb[i].inputProc) continue;
        AudioBufferList abl;
        uint32_t f = 0U;
        int ni = (m->inFmt[i].mFormatFlags & 0x20U) != 0U;
        if (ni) {
            abl.mNumberBuffers = 2U;
            abl.mBuffers[0].mNumberChannels = 1U;
            abl.mBuffers[0].mDataByteSize = n * 4U;
            abl.mBuffers[0].mData = tmpL;
            abl.mBuffers[1].mNumberChannels = 1U;
            abl.mBuffers[1].mDataByteSize = n * 4U;
            abl.mBuffers[1].mData = tmpR;
        } else {
            abl.mNumberBuffers = 1U;
            abl.mBuffers[0].mNumberChannels = 2U;
            abl.mBuffers[0].mDataByteSize = n * 8U;
            abl.mBuffers[0].mData = tmpL;
        }
        if (m->cb[i].inputProc(m->cb[i].inputProcRefCon, &f, ts, i, n, &abl) != 0) continue;
        int out_ni = (io->mNumberBuffers >= 2U);
        if (ni && out_ni) {
            float *dL = (float *)io->mBuffers[0].mData;
            float *dR = (float *)io->mBuffers[1].mData;
            float *sL = (float *)abl.mBuffers[0].mData;
            float *sR = (float *)abl.mBuffers[1].mData;
            for (uint32_t k = 0U; k < n; ++k) { dL[k] += sL[k]; dR[k] += sR[k]; }
        } else if (!ni && out_ni) {
            float *dL = (float *)io->mBuffers[0].mData;
            float *dR = (float *)io->mBuffers[1].mData;
            float *src = (float *)abl.mBuffers[0].mData;
            for (uint32_t k = 0U; k < n; ++k) { dL[k] += src[2U * k]; dR[k] += src[2U * k + 1U]; }
        } else if (ni && !out_ni) {
            float *dst = (float *)io->mBuffers[0].mData;
            float *sL = (float *)abl.mBuffers[0].mData;
            float *sR = (float *)abl.mBuffers[1].mData;
            for (uint32_t k = 0U; k < n; ++k) { dst[2U * k] += sL[k]; dst[2U * k + 1U] += sR[k]; }
        } else {
            float *dst = (float *)io->mBuffers[0].mData;
            float *src = (float *)abl.mBuffers[0].mData;
            for (uint32_t k = 0U; k < 2U * n; ++k) dst[k] += src[k];
        }
    }
    if (flags) *flags &= ~0x10U;
    return 0;
}

static void *mixer_lookup(int16_t sel) {
    switch (sel) {
    case 0x0001: return (void *)mixer_init;
    case 0x0002: return (void *)mixer_uninit;
    case 0x0003: return (void *)mixer_get_prop_info;
    case 0x0004: return (void *)mixer_get_prop;
    case 0x0005: return (void *)mixer_set_prop;
    case 0x0006: return (void *)mixer_get_param;
    case 0x0007: return (void *)mixer_set_param;
    case 0x0009: return (void *)mixer_reset;
    case 0x000a: return (void *)mixer_noop4;
    case 0x000e: return (void *)mixer_render;
    case 0x000f: return (void *)mixer_noop3;
    case 0x0010: return (void *)mixer_noop3;
    case 0x0011: return (void *)mixer_sched;
    case 0x0012: return (void *)mixer_noop4;
    default: return 0;
    }
}

static int32_t mixer_open(void *self, void *inst) { (void)self; (void)inst; return 0; }
static int32_t mixer_close(void *self) { free(self); return 0; }

static AudioComponentPlugInInterface *mixer_factory(const AudioComponentDescription *d) {
    (void)d;
    CleanRoomMixerUnit *m = (CleanRoomMixerUnit *)malloc(sizeof(CleanRoomMixerUnit));
    if (!m) return 0;
    memset(m, 0, sizeof(*m));
    m->iface.Open = mixer_open;
    m->iface.Close = mixer_close;
    m->iface.Lookup = mixer_lookup;
    m->elemCount = 8U;
    m->maxFrames = 4096U;
    m->outGain = 1.0f;
    AudioStreamBasicDescription def = {44100.0, 0x6c70636dU, 0x29U, 4U, 1U, 4U, 2U, 32U, 0U};
    m->outFmt = def;
    for (int i = 0; i < 8; ++i) { m->inFmt[i] = def; m->gain[i] = 1.0f; }
    return &m->iface;
}

static volatile int g_aq_callbacks = 0;
static uint32_t g_phase = 0U;

static void fill_sine(AudioQueueBuffer *buf) {
    float *p = (float *)buf->mAudioData;
    uint32_t frames = buf->mAudioDataBytesCapacity / 8U;
    for (uint32_t i = 0U; i < frames; ++i) {
        float s = 0.5f * sinf(6.2831853f * 440.0f * (float)(g_phase++) / 44100.0f);
        p[2U * i] = s;
        p[2U * i + 1U] = s;
    }
    buf->mAudioDataByteSize = frames * 8U;
}

static int check_audiofile_roundtrip(void) {
    const char *path = "/aq_file_test.wav";
    const void *url = CFURLCreateFromFileSystemRepresentation(0, (const uint8_t *)path, 17, 0);
    if (!url) return 10;
    AudioStreamBasicDescription fmt = {44100.0, 0x6c70636dU, 0x0cU, 4U, 1U, 4U, 2U, 16U, 0U};
    void *af = 0;
    if (AudioFileCreateWithURL(url, 0x57415645U /* 'WAVE' */, &fmt, 1U, &af) != 0 || !af) {
        CFRelease(url);
        return 11;
    }
    int16_t pcm[256];
    for (int i = 0; i < 256; ++i) pcm[i] = (int16_t)(i * 100 - 12800);
    uint32_t nb = (uint32_t)sizeof(pcm);
    int32_t wst = AudioFileWriteBytes(af, 0U, 0, &nb, pcm);
    AudioFileClose(af);
    if (wst != 0 || nb != sizeof(pcm)) {
        CFRelease(url);
        return 12;
    }

    void *af2 = 0;
    if (AudioFileOpenURL(url, 1, 0U, &af2) != 0 || !af2) {
        CFRelease(url);
        return 13;
    }
    AudioStreamBasicDescription rfmt;
    memset(&rfmt, 0, sizeof(rfmt));
    uint32_t rsz = (uint32_t)sizeof(rfmt);
    int32_t pst = AudioFileGetProperty(af2, 0x64666d74U /* 'dfmt' */, &rsz, &rfmt);
    int16_t rpcm[256];
    memset(rpcm, 0, sizeof(rpcm));
    uint32_t rnb = (uint32_t)sizeof(rpcm);
    int32_t rst = AudioFileReadBytes(af2, 0U, 0, &rnb, rpcm);
    AudioFileClose(af2);
    CFRelease(url);
    if (pst != 0 || rst != 0 || rnb != sizeof(rpcm)) return 14;
    if (rfmt.mSampleRate != 44100.0 || rfmt.mChannelsPerFrame != 2U || rfmt.mBitsPerChannel != 16U) return 15;
    if (rpcm[0] != pcm[0] || rpcm[127] != pcm[127] || rpcm[255] != pcm[255]) return 16;
    return 0;
}

static int check_audioconverter(void) {
    AudioStreamBasicDescription in16 = {44100.0, 0x6c70636dU, 0x0cU, 4U, 1U, 4U, 2U, 16U, 0U};
    AudioStreamBasicDescription out32 = {44100.0, 0x6c70636dU, 0x09U, 8U, 1U, 8U, 2U, 32U, 0U};
    void *conv = 0;
    if (AudioConverterNew(&in16, &out32, &conv) != 0 || !conv) return 20;
    int16_t src[4] = {16384, -16384, 32767, -32768};
    float dst[4] = {0.0f, 0.0f, 0.0f, 0.0f};
    uint32_t out_sz = (uint32_t)sizeof(dst);
    int32_t st = AudioConverterConvertBuffer(conv, (uint32_t)sizeof(src), src, &out_sz, dst);
    AudioConverterDispose(conv);
    if (st != 0 || out_sz != sizeof(dst)) return 21;
    if (dst[0] < 0.49f || dst[0] > 0.51f || dst[1] > -0.49f || dst[1] < -0.51f ||
        dst[2] < 0.99f || dst[3] > -0.99f) {
        return 22;
    }
    return 0;
}

int main(void) {
    int rc = check_audiofile_roundtrip();
    if (rc != 0) return rc;
    rc = check_audioconverter();
    if (rc != 0) return rc;

    AudioComponentDescription desc = {
        0x61756d78U, /* kAudioUnitType_Mixer ('aumx') */
        0x6d636d78U, /* kAudioUnitSubType_MultiChannelMixer ('mcmx') */
        0x6170706cU, /* kAudioUnitManufacturer_Apple ('appl') */
        0U,
        0U,
    };
    const void *comp_name = CFStringCreateWithCString(0, "macosarm: AUMultiChannelMixer", 0x08000100U);
    void *comp = AudioComponentRegister(&desc, comp_name, 1U, mixer_factory);
    if (comp_name) CFRelease(comp_name);
    if (!comp) return 30;

    AudioStreamBasicDescription fmt = {44100.0, 0x6c70636dU, 0x09U, 8U, 1U, 8U, 2U, 32U, 0U};
    void *q = 0;
    int32_t st = AudioQueueNewOutputWithDispatchQueue(
        &q, &fmt, 0U, dispatch_get_global_queue(0, 0UL), ^(void *qq, AudioQueueBuffer *bb) {
            ++g_aq_callbacks;
            if (g_aq_callbacks <= 6) {
                fill_sine(bb);
                (void)AudioQueueEnqueueBuffer(qq, bb, 0U, 0);
            }
        });
    if (st != 0 || !q) return 31;

    AudioQueueBuffer *bufs[3] = {0, 0, 0};
    for (int i = 0; i < 3; ++i) {
        st = AudioQueueAllocateBuffer(q, 512U * 8U, &bufs[i]);
        if (st != 0 || !bufs[i]) return 32;
        fill_sine(bufs[i]);
        st = AudioQueueEnqueueBuffer(q, bufs[i], 0U, 0);
        if (st != 0) return 33;
    }
    uint32_t prepared = 0U;
    if (AudioQueuePrime(q, 0U, &prepared) != 0 || prepared < 1024U) return 34;
    if (AudioQueueStart(q, 0) != 0) return 35;

    for (int k = 0; k < 25 && g_aq_callbacks < 4; ++k) {
        usleep(15000U);
    }
    (void)AudioQueueStop(q, 1U);
    (void)AudioQueueDispose(q, 1U);
    if (g_aq_callbacks < 2) return 36;

    puts("stock audioqueue ok");
    return 43;
}
