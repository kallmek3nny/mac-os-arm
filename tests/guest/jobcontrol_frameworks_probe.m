#include <stddef.h>
#include <stdint.h>

typedef void* id;
typedef void* Class;
typedef void* SEL;
typedef struct { uint64_t location; uint64_t length; } NSRange;
struct iovec { void* iov_base; size_t iov_len; };

struct sigaction {
    void (*sa_handler)(int);
    uint32_t sa_mask;
    int sa_flags;
};

struct siginfo_min {
    int32_t si_signo;
    int32_t si_errno;
    int32_t si_code;
    int32_t si_pid;
    uint32_t si_uid;
    int32_t si_status;
    uint8_t pad[80];
};

typedef struct {
    uint32_t componentType;
    uint32_t componentSubType;
    uint32_t componentManufacturer;
    uint32_t componentFlags;
    uint32_t componentFlagsMask;
} AudioComponentDescription;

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

extern int puts(const char* s);
extern int strcmp(const char* a, const char* b);
extern void* memset(void* dst, int c, size_t n);
extern int* __error(void);
extern int getpid(void);
extern int getpgrp(void);
extern int getpgid(int pid);
extern int getsid(int pid);
extern int pipe(int fds[2]);
extern int open(const char* path, int flags, ...);
extern int close(int fd);
extern int fcntl(int fd, int cmd, ...);
extern long writev(int fd, const struct iovec* iov, int iovcnt);
extern int ioctl(int fd, unsigned long req, ...);
extern int posix_openpt(int oflag);
extern int grantpt(int fildes);
extern int unlockpt(int fildes);
extern char* ptsname(int fildes);
extern int tcgetpgrp(int fildes);
extern int tcsetpgrp(int fildes, int pgid);
extern int tcgetsid(int fildes);
extern int sigaction(int sig, const struct sigaction* act, struct sigaction* oact);
extern int kill(int pid, int sig);
extern int posix_spawnattr_init(void** attr);
extern int posix_spawnattr_destroy(void** attr);
extern int posix_spawnattr_setflags(void** attr, short flags);
extern int posix_spawnattr_setpgroup(void** attr, int pgroup);
extern int posix_spawn(int* pid, const char* path, const void* fa, const void* attrp, char* const argv[], char* const envp[]);
extern int wait4(int pid, int* status, int options, void* rusage);
extern int waitid(int idtype, uint32_t id, struct siginfo_min* infop, int options);

extern Class objc_getClass(const char* name);
extern SEL sel_registerName(const char* name);
extern void objc_msgSend(void);
extern void* objc_autoreleasePoolPush(void);
extern void objc_autoreleasePoolPop(void* pool);

extern id UTTypePNG;
extern id NLTagSchemeTokenType;
extern void* AudioComponentFindNext(void* inComponent, const AudioComponentDescription* inDesc);
extern int32_t AudioFormatGetProperty(uint32_t inPropertyID, uint32_t inSpecifierSize,
                                      const void* inSpecifier, uint32_t* ioPropertyDataSize, void* outPropertyData);
extern void CFRelease(const void* cf);

#define MSG0(r, s) ((id(*)(id, SEL))objc_msgSend)((r), sel_registerName(s))
#define MSG1(r, s, a) ((id(*)(id, SEL, id))objc_msgSend)((r), sel_registerName(s), (a))
#define MSG2(r, s, a, b) ((id(*)(id, SEL, id, id))objc_msgSend)((r), sel_registerName(s), (a), (b))
#define MSG3(r, s, a, b, c) ((id(*)(id, SEL, id, id, id))objc_msgSend)((r), sel_registerName(s), (a), (b), (c))

static volatile int g_sigpipe_hits = 0;
static volatile int g_sigusr1_hits = 0;

static void on_sigpipe(int sig) {
    if (sig == 13) g_sigpipe_hits++;
}

static void on_sigusr1(int sig) {
    if (sig == 30) g_sigusr1_hits++;
}

static id ns_str(const char* s) {
    return ((id(*)(id, SEL, const char*))objc_msgSend)(
        (id)objc_getClass("NSString"), sel_registerName("stringWithUTF8String:"), s);
}

static const char* ns_cstr(id s) {
    return ((const char*(*)(id, SEL))objc_msgSend)(s, sel_registerName("UTF8String"));
}

int main(void) {
    void* pool = objc_autoreleasePoolPush();
    int me = getpid();
    int my_pgid = getpgrp();
    int my_sid = getsid(0);

    // 1. Live SIGPIPE on writev() + F_SETNOSIGPIPE suppression
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sigpipe;
    if (sigaction(13 /* SIGPIPE */, &sa, 0) != 0) return 10;

    int pfd[2] = {-1, -1};
    if (pipe(pfd) != 0) return 11;
    close(pfd[0]);

    const char* msg = "broken";
    struct iovec iov = { (void*)msg, 6 };
    if (fcntl(pfd[1], 73 /* F_SETNOSIGPIPE */, 1) != 0) return 12;
    if (writev(pfd[1], &iov, 1) != -1 || *__error() != 32 /* EPIPE */) return 13;
    if (g_sigpipe_hits != 0) return 14;

    if (fcntl(pfd[1], 73 /* F_SETNOSIGPIPE */, 0) != 0) return 15;
    if (writev(pfd[1], &iov, 1) != -1 || *__error() != 32 /* EPIPE */) return 16;
    if (g_sigpipe_hits != 1) return 17;
    close(pfd[1]);

    // 2. PTY TIOCSCTTY + tcgetpgrp / tcsetpgrp / tcgetsid (TIOCGSID)
    int mfd = posix_openpt(0x0002 /* O_RDWR */ | 0x20000 /* O_NOCTTY */);
    if (mfd < 0) return 20;
    if (grantpt(mfd) != 0 || unlockpt(mfd) != 0) return 21;
    char* sname = ptsname(mfd);
    if (!sname) return 22;
    int sfd = open(sname, 0x0002 /* O_RDWR */);
    if (sfd < 0) return 23;
    if (ioctl(sfd, 0x20007461UL /* TIOCSCTTY */, 0) != 0) return 24;
    if (tcsetpgrp(sfd, my_pgid) != 0) return 25;
    if (tcgetpgrp(sfd) != my_pgid) return 26;
    if (tcgetsid(sfd) != my_sid) return 27;
    close(sfd);
    close(mfd);

    // 3. Job control: kill(-my_pgid, SIGUSR1) + posix_spawn(SETPGROUP) + getpgid/getsid + waitid(P_PGID) + wait4(-pgid)
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sigusr1;
    if (sigaction(30 /* SIGUSR1 */, &sa, 0) != 0) return 30;
    if (kill(-my_pgid, 30 /* SIGUSR1 */) != 0 || g_sigusr1_hits != 1) return 31;

    void* attr = 0;
    if (posix_spawnattr_init(&attr) != 0) return 32;
    if (posix_spawnattr_setflags(&attr, 0x0002 /* POSIX_SPAWN_SETPGROUP */) != 0) return 33;
    if (posix_spawnattr_setpgroup(&attr, 0) != 0) return 34;

    char* argv_true[] = { (char*)"/usr/bin/true", 0 };
    char* envp_min[] = { (char*)"PATH=/usr/bin", 0 };
    int c1 = 0, c2 = 0;
    if (posix_spawn(&c1, "/usr/bin/true", 0, &attr, argv_true, envp_min) != 0 || c1 <= 0) return 35;
    if (posix_spawn(&c2, "/usr/bin/true", 0, &attr, argv_true, envp_min) != 0 || c2 <= 0) return 36;
    posix_spawnattr_destroy(&attr);

    if (getpgid(c1) != c1 || getsid(c1) != my_sid) return 37;
    if (kill(-c1, 0) != 0) return 38;

    struct siginfo_min si;
    memset(&si, 0, sizeof(si));
    if (waitid(2 /* P_PGID */, 999999U, &si, 4 /* WEXITED */) != -1 || *__error() != 10 /* ECHILD */) return 39;

    memset(&si, 0, sizeof(si));
    if (waitid(2 /* P_PGID */, (uint32_t)c1, &si, 4 /* WEXITED */) != 0) return 40;
    if (si.si_pid != c1 || si.si_code != 1 /* CLD_EXITED */ || si.si_status != 0) return 41;

    int st2 = -1;
    if (wait4(-c2, &st2, 0, 0) != c2 || st2 != 0) return 42;

    // 4. Stock Foundation: NSJSONSerialization, NSRegularExpression, NSKeyedArchiver/Unarchiver
    id dict = ((id(*)(id, SEL, id, id))objc_msgSend)(
        (id)objc_getClass("NSDictionary"), sel_registerName("dictionaryWithObject:forKey:"),
        ns_str("macos27"), ns_str("runtime"));
    if (!dict) return 50;

    id err = 0;
    id json_cls = (id)objc_getClass("NSJSONSerialization");
    id jdata = ((id(*)(id, SEL, id, uint64_t, id*))objc_msgSend)(
        json_cls, sel_registerName("dataWithJSONObject:options:error:"), dict, 0ULL, &err);
    if (!jdata) return 51;
    id parsed = ((id(*)(id, SEL, id, uint64_t, id*))objc_msgSend)(
        json_cls, sel_registerName("JSONObjectWithData:options:error:"), jdata, 0ULL, &err);
    if (!parsed) return 52;
    id val = MSG1(parsed, "objectForKey:", ns_str("runtime"));
    if (!val || strcmp(ns_cstr(val), "macos27") != 0) return 53;

    // NSRegularExpression
    id rx_cls = (id)objc_getClass("NSRegularExpression");
    id rx = ((id(*)(id, SEL, id, uint64_t, id*))objc_msgSend)(
        rx_cls, sel_registerName("regularExpressionWithPattern:options:error:"),
        ns_str("([a-z]+)-([0-9]+)"), 0ULL, &err);
    if (!rx) return 54;
    id hay = ns_str("macos-27 darwin-26");
    uint64_t hay_len = ((uint64_t(*)(id, SEL))objc_msgSend)(hay, sel_registerName("length"));
    NSRange full = { 0ULL, hay_len };
    id matches = ((id(*)(id, SEL, id, uint64_t, NSRange))objc_msgSend)(
        rx, sel_registerName("matchesInString:options:range:"), hay, 0ULL, full);
    uint64_t mcount = ((uint64_t(*)(id, SEL))objc_msgSend)(matches, sel_registerName("count"));
    if (mcount != 2ULL) return 55;

    // NSKeyedArchiver / NSKeyedUnarchiver secure coding roundtrip
    id arch_cls = (id)objc_getClass("NSKeyedArchiver");
    id adata = ((id(*)(id, SEL, id, signed char, id*))objc_msgSend)(
        arch_cls, sel_registerName("archivedDataWithRootObject:requiringSecureCoding:error:"),
        dict, (signed char)1, &err);
    if (!adata) return 56;
    id unarch_cls = (id)objc_getClass("NSKeyedUnarchiver");
    id unarchived = ((id(*)(id, SEL, id, id, id*))objc_msgSend)(
        unarch_cls, sel_registerName("unarchivedObjectOfClass:fromData:error:"),
        (id)objc_getClass("NSDictionary"), adata, &err);
    if (!unarchived) return 57;
    id uval = MSG1(unarchived, "objectForKey:", ns_str("runtime"));
    if (!uval || strcmp(ns_cstr(uval), "macos27") != 0) return 58;

    // 5. Stock UniformTypeIdentifiers (UTType static table + conformance)
    id ut_cls = (id)objc_getClass("UTType");
    if (!ut_cls || !UTTypePNG) return 60;
    id png_id = MSG0(UTTypePNG, "identifier");
    if (!png_id || strcmp(ns_cstr(png_id), "public.png") != 0) return 61;
    id ut_by_id = MSG1(ut_cls, "typeWithIdentifier:", ns_str("public.png"));
    if (!ut_by_id) return 62;
    id by_id_str = MSG0(ut_by_id, "identifier");
    if (!by_id_str || strcmp(ns_cstr(by_id_str), "public.png") != 0) return 63;

    // 6. Stock NaturalLanguage (NLTagger tokenization)
    id tagger_cls = (id)objc_getClass("NLTagger");
    if (!tagger_cls || !NLTagSchemeTokenType) return 65;
    id schemes = MSG1((id)objc_getClass("NSArray"), "arrayWithObject:", NLTagSchemeTokenType);
    id tagger = MSG1(MSG0(tagger_cls, "alloc"), "initWithTagSchemes:", schemes);
    if (!tagger) return 66;
    ((void(*)(id, SEL, id))objc_msgSend)(tagger, sel_registerName("setString:"), ns_str("Hello macOS 27"));
    NSRange tok_range = { 0ULL, 0ULL };
    id tag = ((id(*)(id, SEL, uint64_t, int64_t, id, NSRange*))objc_msgSend)(
        tagger, sel_registerName("tagAtIndex:unit:scheme:tokenRange:"),
        0ULL, 0LL /* NLTokenUnitWord */, NLTagSchemeTokenType, &tok_range);
    if (!tag || tok_range.location != 0ULL || tok_range.length != 5ULL) return 67;

    // 7. Stock AudioToolboxCore (AudioFormatGetProperty + AudioComponentFindNext)
    AudioStreamBasicDescription asbd;
    memset(&asbd, 0, sizeof(asbd));
    asbd.mSampleRate = 48000.0;
    asbd.mFormatID = 0x6c70636dU; // 'lpcm'
    asbd.mFormatFlags = 0x0cU;    // kLinearPCMFormatFlagIsSignedInteger | kLinearPCMFormatFlagIsPacked
    asbd.mBytesPerPacket = 4;
    asbd.mFramesPerPacket = 1;
    asbd.mBytesPerFrame = 4;
    asbd.mChannelsPerFrame = 2;
    asbd.mBitsPerChannel = 16;
    const void* fmt_name = 0;
    uint32_t prop_sz = (uint32_t)sizeof(fmt_name);
    if (AudioFormatGetProperty(0x666e616dU /* 'fnam' */, (uint32_t)sizeof(asbd), &asbd, &prop_sz, &fmt_name) != 0 ||
        !fmt_name) return 70;
    CFRelease(fmt_name);

    AudioComponentDescription comp_desc;
    memset(&comp_desc, 0, sizeof(comp_desc));
    comp_desc.componentType = 0x61756663U;         // 'aufc' (kAudioUnitType_FormatConverter)
    comp_desc.componentSubType = 0x636f6e76U;      // 'conv' (kAudioUnitSubType_AUConverter)
    comp_desc.componentManufacturer = 0x6170706cU; // 'appl'
    (void)AudioComponentFindNext(0, &comp_desc);
    (void)me;

    objc_autoreleasePoolPop(pool);
    puts("stock jobcontrol frameworks ok");
    return 43;
}
