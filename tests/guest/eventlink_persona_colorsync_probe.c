#include <stddef.h>
#include <stdint.h>

extern int puts(const char* s);
extern int strcmp(const char* a, const char* b);
extern int memcmp(const void* a, const void* b, size_t n);
extern void* memset(void* dst, int c, size_t n);
extern size_t strlen(const char* s);
extern int getpid(void);
extern int* __error(void);

extern uint32_t mach_task_self_;
extern uint32_t mach_thread_self(void);
extern int mach_eventlink_create(uint32_t task, uint32_t option, uint32_t pair[2]);
extern int mach_eventlink_destroy(uint32_t eventlink);
extern int mach_eventlink_associate(uint32_t eventlink, uint32_t thread,
                                    uint64_t copyin_addr_wait, uint64_t copyin_mask_wait,
                                    uint64_t copyin_addr_signal, uint64_t copyin_mask_signal,
                                    uint32_t option);
extern int mach_eventlink_disassociate(uint32_t eventlink, uint32_t option);
extern int mach_eventlink_signal(uint32_t eventlink, uint64_t signal_count);
extern int mach_eventlink_wait_until(uint32_t eventlink, uint64_t* count_ptr,
                                     uint32_t option, uint32_t clock_id, uint64_t deadline);
extern int mach_eventlink_signal_wait_until(uint32_t eventlink, uint64_t* count_ptr, uint64_t signal_count,
                                            uint32_t option, uint32_t clock_id, uint64_t deadline);

extern int pthread_create(void** thread, const void* attr, void* (*start)(void*), void* arg);
extern int pthread_join(void* thread, void** retval);

struct kpersona_info_t {
    uint32_t persona_info_version;
    uint32_t persona_id;
    int32_t persona_type;
    uint32_t persona_gid;
    uint32_t persona_ngroups;
    uint32_t persona_groups[16];
    uint32_t persona_gmuid;
    char persona_name[256];
    uint32_t persona_uid;
} __attribute__((packed));

extern int kpersona_get(uint32_t* id);
extern int kpersona_info(uint32_t id, struct kpersona_info_t* info);
extern int kpersona_pidinfo(int pid, struct kpersona_info_t* info);
extern int coalition_info_resource_usage(uint64_t cid, void* cru, size_t sz);
extern int coalition_info_debug_info(uint64_t cid, void* dbg, size_t sz);
extern int coalition_policy_get(uint64_t cid, uint32_t flavor);

// /usr/lib/libbsm.0.dylib & /usr/lib/libutil.dylib
struct au_token_t {
    uint8_t* t_data;
    size_t len;
    void* next;
    void* prev;
};
extern struct au_token_t* au_to_text(const char* text);
extern struct au_token_t* au_to_arg32(char n, const char* text, uint32_t v);
extern int au_fetch_tok(void* tok, uint8_t* buf, int len);
extern int humanize_number(char* buf, size_t len, int64_t bytes, const char* suffix, int scale, int flags);

// /usr/lib/libpcre2-8.0.dylib
extern void* pcre2_compile_8(const uint8_t* pattern, size_t len, uint32_t options,
                             int* errorcode, size_t* erroroffset, void* ccontext);
extern void* pcre2_match_data_create_from_pattern_8(const void* code, void* gcontext);
extern int pcre2_match_8(const void* code, const uint8_t* subject, size_t length,
                         size_t startoffset, uint32_t options, void* match_data, void* mcontext);
extern size_t* pcre2_get_ovector_pointer_8(void* match_data);
extern void pcre2_match_data_free_8(void* match_data);
extern void pcre2_code_free_8(void* code);

// CoreFoundation + ColorSync.framework
extern const void* kCFTypeArrayCallBacks;
extern const void* kCFTypeDictionaryKeyCallBacks;
extern const void* kCFTypeDictionaryValueCallBacks;
extern void* CFArrayCreate(void* alloc, const void** values, long numValues, const void* callbacks);
extern void* CFDictionaryCreate(void* alloc, const void** keys, const void** values, long numValues,
                                const void* keyCallbacks, const void* valueCallbacks);
extern void CFRelease(void* cf);

extern const void* kColorSyncSRGBProfile;
extern const void* kColorSyncDisplayP3Profile;
extern const void* kColorSyncProfile;
extern const void* kColorSyncRenderingIntent;
extern const void* kColorSyncRenderingIntentPerceptual;
extern const void* kColorSyncTransformTag;
extern const void* kColorSyncTransformDeviceToPCS;
extern const void* kColorSyncTransformPCSToDevice;
extern void* ColorSyncProfileCreateWithName(const void* name);
extern void* ColorSyncProfileCopyDescriptionString(void* prof);
extern void* ColorSyncTransformCreate(void* profileSequence, void* options);
extern int ColorSyncTransformConvert(void* transform, size_t width, size_t height,
                                     void* dst, uint32_t dstDepth, uint32_t dstLayout, size_t dstBytesPerRow,
                                     const void* src, uint32_t srcDepth, uint32_t srcLayout, size_t srcBytesPerRow,
                                     void* options);

struct pingpong_ctx {
    uint32_t peer_el;
    int rounds;
};

static void* eventlink_worker(void* arg) {
    struct pingpong_ctx* c = (struct pingpong_ctx*)arg;
    if (mach_eventlink_associate(c->peer_el, mach_thread_self(), 0, 0, 0, 0, 0 /* MELA_OPTION_NONE */) != 0) {
        return (void*)1;
    }
    uint64_t cnt = 0;
    for (int i = 0; i < c->rounds; ++i) {
        int kr = mach_eventlink_wait_until(c->peer_el, &cnt, 0, 1 /* KERN_CLOCK_MACH_ABSOLUTE_TIME */, 0);
        if (kr != 0) return (void*)2;
        if (mach_eventlink_signal(c->peer_el, 0) != 0) return (void*)3;
    }
    if (mach_eventlink_disassociate(c->peer_el, 0) != 0) return (void*)4;
    return (void*)0;
}

int main(void) {
    // 1. Live multi-threaded mach_eventlink ping-pong through unmodified libsystem_kernel.dylib
    {
        uint32_t pair[2] = {0, 0};
        if (mach_eventlink_create(mach_task_self_, 1 /* MELC_OPTION_NO_COPYIN */, pair) != 0) return 10;
        if (pair[0] == 0 || pair[1] == 0) return 11;
        if (mach_eventlink_associate(pair[0], mach_thread_self(), 0, 0, 0, 0, 0) != 0) return 12;

        // MELSW_OPTION_NO_WAIT before peer signals -> KERN_OPERATION_TIMED_OUT (49)
        uint64_t cnt = 0;
        if (mach_eventlink_wait_until(pair[0], &cnt, 1 /* NO_WAIT */, 1, 0) != 49 || cnt != 0) return 13;

        struct pingpong_ctx pctx = {pair[1], 4};
        void* th = 0;
        if (pthread_create(&th, 0, eventlink_worker, &pctx) != 0) return 14;
        for (int i = 0; i < 4; ++i) {
            if (mach_eventlink_signal_wait_until(pair[0], &cnt, 0, 0, 1, 0) != 0) return 15;
        }
        if (cnt != 4) return 16;
        void* tret = (void*)99;
        if (pthread_join(th, &tret) != 0 || tret != (void*)0) return 17;

        if (mach_eventlink_disassociate(pair[0], 0) != 0) return 18;
        if (mach_eventlink_destroy(pair[0]) != 0) return 19;
        if (mach_eventlink_destroy(pair[1]) != 0) return 20;
    }

    // 2. BSD Personas (#494) & Coalitions (#459, #557)
    {
        uint32_t pid_persona = 0;
        if (kpersona_get(&pid_persona) != 0 || pid_persona != 501U) return 25;
        struct kpersona_info_t info;
        memset(&info, 0, sizeof(info));
        info.persona_info_version = 2;
        if (kpersona_info(pid_persona, &info) != 0 || info.persona_id != 501U ||
            info.persona_type != 5 || strcmp(info.persona_name, "macosarm") != 0) return 26;
        memset(&info, 0, sizeof(info));
        info.persona_info_version = 2;
        if (kpersona_pidinfo(getpid(), &info) != 0 || info.persona_uid != 501U) return 27;

        uint64_t cru[45];
        memset(cru, 0, sizeof(cru));
        if (coalition_info_resource_usage(1ULL, cru, sizeof(cru)) != 0 ||
            cru[0] != 1ULL || cru[23] != 7ULL || cru[40] == 0ULL) return 28;
        uint32_t dbg[8];
        memset(dbg, 0, sizeof(dbg));
        if (coalition_info_debug_info(1ULL, dbg, sizeof(dbg)) != 0 || dbg[4] != 1U) return 29;
        if (coalition_policy_get(2ULL, 1U) != -1 || *__error() != 1 /* EPERM */) return 30;
    }

    // 3. Unmodified stock /usr/lib/libbsm.0.dylib (OpenBSM token encode+decode) + /usr/lib/libutil.dylib (humanize_number)
    {
        struct au_token_t* t1 = au_to_text("m57-audit");
        struct au_token_t* t2 = au_to_arg32(1, "id", 57U);
        if (!t1 || !t1->t_data || t1->len != 13 || !t2 || !t2->t_data || t2->len < 10) return 71;
        // AUT_TEXT = 0x28, AUT_ARG32 = 0x2d
        if (t1->t_data[0] != 0x28 || t2->t_data[0] != 0x2d) return 72;
        uint8_t parsed[256];
        memset(parsed, 0, sizeof(parsed));
        if (au_fetch_tok(parsed, t1->t_data, (int)t1->len) != 0) return 73;
        if (parsed[0] != 0x28) return 74;
        if (memcmp(t1->t_data + 3, "m57-audit", 9) != 0) return 75;

        char hbuf[16];
        memset(hbuf, 0, sizeof(hbuf));
        // Explicit scale=2 (MiB), HN_NOSPACE (0x02) | HN_B (0x04)
        if (humanize_number(hbuf, sizeof(hbuf), 4096LL * 1024LL, "B", 2, 0x06) < 0) return 77;
        if (strcmp(hbuf, "4MB") != 0) return 78;
    }

    // 4. Unmodified stock /usr/lib/libpcre2-8.0.dylib regex compile + capture groups
    {
        const uint8_t* pat = (const uint8_t*)"([a-z]+)-([0-9]+)";
        const uint8_t* subj = (const uint8_t*)"ready:milestone-57:ok";
        int errcode = 0;
        size_t erroff = 0;
        void* re = pcre2_compile_8(pat, strlen((const char*)pat), 0, &errcode, &erroff, 0);
        if (!re) return 50;
        void* md = pcre2_match_data_create_from_pattern_8(re, 0);
        if (!md) return 51;
        int rc = pcre2_match_8(re, subj, strlen((const char*)subj), 0, 0, md, 0);
        if (rc != 3) return 52;
        size_t* ov = pcre2_get_ovector_pointer_8(md);
        // Group 1: "milestone" [6..15), Group 2: "57" [16..18)
        if (ov[2] != 6 || ov[3] != 15 || memcmp(subj + ov[2], "milestone", 9) != 0) return 53;
        if (ov[4] != 16 || ov[5] != 18 || memcmp(subj + ov[4], "57", 2) != 0) return 54;
        pcre2_match_data_free_8(md);
        pcre2_code_free_8(re);
    }

    // 5. Unmodified stock ColorSync.framework sRGB -> Display P3 ICC profile transform
    {
        void* srgb = ColorSyncProfileCreateWithName(kColorSyncSRGBProfile);
        void* p3 = ColorSyncProfileCreateWithName(kColorSyncDisplayP3Profile);
        if (!srgb || !p3) return 60;
        void* desc = ColorSyncProfileCopyDescriptionString(p3);
        if (!desc) return 61;
        CFRelease(desc);

        const void* keys[3] = {kColorSyncProfile, kColorSyncRenderingIntent, kColorSyncTransformTag};
        const void* vals0[3] = {srgb, kColorSyncRenderingIntentPerceptual, kColorSyncTransformDeviceToPCS};
        const void* vals1[3] = {p3, kColorSyncRenderingIntentPerceptual, kColorSyncTransformPCSToDevice};
        void* d0 = CFDictionaryCreate(0, keys, vals0, 3, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
        void* d1 = CFDictionaryCreate(0, keys, vals1, 3, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
        const void* seq_items[2] = {d0, d1};
        void* seq = CFArrayCreate(0, seq_items, 2, &kCFTypeArrayCallBacks);
        void* xform = ColorSyncTransformCreate(seq, 0);
        if (!xform) return 62;

        float src[3] = {1.0f, 0.0f, 0.0f}; // pure sRGB red
        float dst[3] = {0.0f, 0.0f, 0.0f};
        // kColorSync32BitFloat = 6, kColorSyncAlphaNone = 0
        if (!ColorSyncTransformConvert(xform, 1, 1, dst, 6, 0, sizeof(dst), src, 6, 0, sizeof(src), 0)) return 63;
        // sRGB red in Display P3 is approx (0.917, 0.200, 0.139)
        if (!(dst[0] > 0.85f && dst[0] < 0.96f && dst[1] > 0.12f && dst[1] < 0.28f && dst[2] > 0.08f && dst[2] < 0.22f)) {
            return 64;
        }
        CFRelease(xform);
        CFRelease(seq);
        CFRelease(d1);
        CFRelease(d0);
        CFRelease(p3);
        CFRelease(srgb);
    }

    puts("stock eventlink persona colorsync ok");
    return 43;
}
