#include <stddef.h>
#include <stdint.h>

extern int strcmp(const char* a, const char* b);
extern void* memset(void* dst, int c, size_t n);

typedef struct {
    uint32_t mSelector;
    uint32_t mScope;
    uint32_t mElement;
} AudioObjectPropertyAddress;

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

typedef int32_t (*AudioDeviceIOProc)(
    uint32_t inDevice,
    const void* inNow,
    const AudioBufferList* inInputData,
    const void* inInputTime,
    AudioBufferList* outOutputData,
    const void* inOutputTime,
    void* inClientData);

extern int32_t AudioObjectGetPropertyData(
    uint32_t inObjectID,
    const AudioObjectPropertyAddress* inAddress,
    uint32_t inQualifierDataSize,
    const void* inQualifierData,
    uint32_t* ioDataSize,
    void* outData);
extern int32_t AudioObjectSetPropertyData(uint32_t object, const AudioObjectPropertyAddress* address,
    uint32_t qualifierSize, const void* qualifier, uint32_t dataSize, const void* data);
extern int32_t AudioDeviceCreateIOProcID(
    uint32_t inDevice,
    AudioDeviceIOProc inProc,
    void* inClientData,
    void** outIOProcID);
extern int32_t AudioDeviceStart(uint32_t inDevice, void* inProcID);
extern int32_t AudioDeviceStop(uint32_t inDevice, void* inProcID);
extern int32_t AudioDeviceDestroyIOProcID(uint32_t inDevice, void* inProcID);

extern int CFStringGetCString(const void* theString, char* buffer, long bufferSize, uint32_t encoding);
extern void CFRelease(const void* cf);
extern int puts(const char* s);
extern int usleep(uint32_t usec);
extern float sinf(float x);

static volatile int g_io_calls = 0;
static volatile uint32_t g_last_bytes = 0;
static uint32_t g_sample_cursor = 0;

static int32_t sine_io_proc(
    uint32_t inDevice,
    const void* inNow,
    const AudioBufferList* inInputData,
    const void* inInputTime,
    AudioBufferList* outOutputData,
    const void* inOutputTime,
    void* inClientData) {
    (void)inDevice;
    (void)inNow;
    (void)inInputData;
    (void)inInputTime;
    (void)inOutputTime;
    (void)inClientData;

    if (outOutputData != NULL && outOutputData->mNumberBuffers > 0U &&
        outOutputData->mBuffers[0].mData != NULL && outOutputData->mBuffers[0].mDataByteSize >= 8U) {
        float* samples = (float*)outOutputData->mBuffers[0].mData;
        const uint32_t frames = outOutputData->mBuffers[0].mDataByteSize / 8U;
        for (uint32_t i = 0U; i < frames; ++i) {
            const float angle = 6.283185307f * 440.0f * (float)(g_sample_cursor++) / 44100.0f;
            const float v = 0.5f * sinf(angle);
            samples[i * 2U + 0U] = v;
            samples[i * 2U + 1U] = v;
        }
        g_last_bytes = outOutputData->mBuffers[0].mDataByteSize;
    }
    ++g_io_calls;
    return 0;
}

int main(void) {
    const AudioObjectPropertyAddress addr_devs = {0x64657623U /* 'dev#' */, 0x676c6f62U /* 'glob' */, 0U};
    uint32_t devs[8] = {0};
    uint32_t sz = (uint32_t)sizeof(devs);
    if (AudioObjectGetPropertyData(1U, &addr_devs, 0U, NULL, &sz, devs) != 0 || sz < 4U || devs[0] == 0U) {
        return 10;
    }

    const AudioObjectPropertyAddress addr_dout = {0x644f7574U /* 'dOut' */, 0x676c6f62U, 0U};
    uint32_t def_dev = 0U;
    sz = (uint32_t)sizeof(def_dev);
    if (AudioObjectGetPropertyData(1U, &addr_dout, 0U, NULL, &sz, &def_dev) != 0 || def_dev != devs[0]) {
        return 11;
    }

    const AudioObjectPropertyAddress addr_name = {0x6c6e616dU /* 'lnam' */, 0x676c6f62U, 0U};
    const void* cf_name = NULL;
    sz = (uint32_t)sizeof(cf_name);
    if (AudioObjectGetPropertyData(def_dev, &addr_name, 0U, NULL, &sz, &cf_name) != 0 || cf_name == NULL) {
        return 12;
    }
    char name_buf[128] = {0};
    const int got_str = CFStringGetCString(cf_name, name_buf, (long)sizeof(name_buf), 0x08000100U);
    CFRelease(cf_name);
    if (!got_str || strcmp(name_buf, "macOS ARM Host Output") != 0) {
        return 13;
    }

    const AudioObjectPropertyAddress addr_sr = {0x6e737274U /* 'nsrt' */, 0x676c6f62U, 0U};
    double sr = 0.0;
    sz = (uint32_t)sizeof(sr);
    if (AudioObjectGetPropertyData(def_dev, &addr_sr, 0U, NULL, &sz, &sr) != 0 || sr < 44099.0 || sr > 44101.0) {
        return 14;
    }

    const AudioObjectPropertyAddress addr_fmt = {0x73666d74U /* 'sfmt' */, 0x6f757470U /* 'outp' */, 0U};
    AudioStreamBasicDescription asbd;
    memset(&asbd, 0, sizeof(asbd));
    sz = (uint32_t)sizeof(asbd);
    if (AudioObjectGetPropertyData(def_dev, &addr_fmt, 0U, NULL, &sz, &asbd) != 0 ||
        asbd.mChannelsPerFrame != 2U || asbd.mBitsPerChannel != 32U || asbd.mFormatID != 0x6c70636dU) {
        return 15;
    }

    void* proc_id = NULL;
    if (AudioDeviceCreateIOProcID(def_dev, sine_io_proc, NULL, &proc_id) != 0 || proc_id == NULL) {
        return 16;
    }
    if (AudioDeviceStart(def_dev, proc_id) != 0) {
        return 17;
    }
    for (int k = 0; k < 40 && g_io_calls < 4; ++k) {
        usleep(10000U);
    }
    const int calls = g_io_calls;
    const uint32_t bytes = g_last_bytes;
    if (AudioDeviceStop(def_dev, proc_id) != 0) {
        return 18;
    }
    // Reuse the same IOProc at a new frame size and verify what the stock
    // HAL actually delivers to the callback after the restart.
    const AudioObjectPropertyAddress frame_size = {0x6673697aU /* 'fsiz' */, 0x676c6f62U, 0};
    const uint32_t requested = 256;
    if (AudioObjectSetPropertyData(def_dev, &frame_size, 0, NULL, sizeof(requested), &requested)) return 21;
    uint32_t observed = 0;
    sz = sizeof(observed);
    if (AudioObjectGetPropertyData(def_dev, &frame_size, 0, NULL, &sz, &observed) || observed != requested) return 22;
    g_last_bytes = 0;
    g_io_calls = 0;
    if (AudioDeviceStart(def_dev, proc_id)) return 23;
    for (int k = 0; k < 40 && g_io_calls < 4; ++k) usleep(10000U);
    if (AudioDeviceStop(def_dev, proc_id)) return 24;
    if (g_io_calls < 4 || g_last_bytes != requested * 8) return 25;
    if (AudioDeviceDestroyIOProcID(def_dev, proc_id) != 0) {
        return 19;
    }
    // A replacement IOProc must get a live work queue and a fresh mapping.
    proc_id = NULL;
    g_io_calls = 0;
    if (AudioDeviceCreateIOProcID(def_dev, sine_io_proc, NULL, &proc_id) || !proc_id) return 26;
    if (AudioDeviceStart(def_dev, proc_id)) return 27;
    for (int k = 0; k < 40 && g_io_calls < 3; ++k) usleep(10000U);
    if (AudioDeviceStop(def_dev, proc_id) || g_io_calls < 3) return 28;
    if (AudioDeviceDestroyIOProcID(def_dev, proc_id)) return 29;
    if (calls < 4 || bytes != 4096U) {
        return 20;
    }
    puts("stock coreaudio ok");
    return 43;
}
