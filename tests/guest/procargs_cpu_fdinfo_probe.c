#include <stddef.h>
#include <stdint.h>

extern int puts(const char* s);
extern int strcmp(const char* a, const char* b);
extern const char* strstr(const char* hay, const char* needle);
extern size_t strlen(const char* s);
extern void* memset(void* dst, int c, size_t n);
extern void* memcpy(void* dst, const void* src, size_t n);

extern int getpid(void);
extern int mkdir(const char* path, uint16_t mode);
extern int open(const char* path, int flags, ...);
extern int close(int fd);
extern int pipe(int fds[2]);
extern int kqueue(void);
extern long write(int fd, const void* buf, size_t count);
extern int fileport_makeport(int fd, uint32_t* port);
extern uint32_t mach_task_self_;
extern int mach_port_deallocate(uint32_t task, uint32_t name);
extern int sysctl(int* name, unsigned int namelen, void* oldp, size_t* oldlenp, void* newp, size_t newlen);
extern int sysctlbyname(const char* name, void* oldp, size_t* oldlenp, void* newp, size_t newlen);
extern int proc_pidinfo(int pid, int flavor, uint64_t arg, void* buffer, int buffersize);
extern int proc_pidfdinfo(int pid, int fd, int flavor, void* buffer, int buffersize);

#define O_RDWR 0x0002
#define O_CREAT 0x0200
#define O_TRUNC 0x0400

int main(void) {
    int me = getpid();

    // 1. Stock sysctl KERN_PROCARGS2 ({1, 49, pid}) + kern.argmax
    uint32_t argmax = 0;
    size_t sz = sizeof(argmax);
    if (sysctlbyname("kern.argmax", &argmax, &sz, 0, 0) != 0 || argmax < 65536U) return 10;

    int mib[3] = { 1 /* CTL_KERN */, 49 /* KERN_PROCARGS2 */, me };
    char procargs[4096];
    memset(procargs, 0, sizeof(procargs));
    sz = sizeof(procargs);
    if (sysctl(mib, 3, procargs, &sz, 0, 0) != 0 || sz < 16) return 11;
    uint32_t argc = 0;
    memcpy(&argc, procargs, 4);
    if (argc < 1) return 12;
    const char* p = procargs + 4;
    const char* end = procargs + sz;
    if (strlen(p) == 0 || p[0] != '/') return 13; // exec_path
    const size_t argv_offset = (strlen(p) + 8) & ~(size_t)7;
    p += strlen(p) + 1;
    while (p < end && *p == '\0') ++p;
    if (p >= end || strlen(p) == 0 || p != procargs + 4 + argv_offset) return 14; // argv[0]

    // The argc header is separate from XNU's string area. Short requests
    // return the historical zero-padded suffix, and v1 has a path trailer.
    const size_t body = sz - 4;
    size_t estimate = 0;
    if (sysctl(mib, 3, 0, &estimate, 0, 0) || estimate != sz) return 54;
    uint32_t tiny[3] = {0, 1, 2};
    size_t short_len = 8;
    if (sysctl(mib, 3, tiny, &short_len, 0, 0) || short_len != 8 ||
        tiny[0] != argc || tiny[1] || tiny[2] != 2) return 55;
    mib[1] = 38; // KERN_PROCARGS
    if (sysctl(mib, 3, 0, &estimate, 0, 0) || estimate != body + 1024 + 24) return 56;
    uint32_t legacy[1024];
    size_t legacy_len = sizeof(legacy);
    if (sysctl(mib, 3, legacy, &legacy_len, 0, 0) || legacy_len < body + 16 + strlen(procargs + 4) + 1 ||
        legacy[body / 4 + 1] != 0xbfff0000U || strcmp((const char*)legacy + body + 12, procargs + 4)) return 57;

    // 2. Apple Silicon CPU feature & cache topology sysctls
    const char* feats[] = {
        "hw.optional.neon", "hw.optional.AdvSIMD", "hw.optional.armv8_1_atomics",
        "hw.optional.arm.FEAT_FP16", "hw.optional.arm.FEAT_LSE",
        "hw.optional.arm.FEAT_AES", "hw.optional.arm.FEAT_SHA256",
        "hw.optional.arm.FEAT_DotProd", "hw.optional.arm.FEAT_JSCVT",
        "hw.nperflevels", "machdep.cpu.core_count"
    };
    for (size_t i = 0; i < sizeof(feats) / sizeof(feats[0]); ++i) {
        uint32_t val = 0;
        sz = sizeof(val);
        if (sysctlbyname(feats[i], &val, &sz, 0, 0) != 0 || val != 1U) return 20 + (int)i;
    }
    uint64_t cacheline = 0, l2 = 0;
    sz = sizeof(cacheline);
    if (sysctlbyname("hw.cachelinesize", &cacheline, &sz, 0, 0) != 0 || cacheline != 128ULL) return 35;
    sz = sizeof(l2);
    if (sysctlbyname("hw.l2cachesize", &l2, &sz, 0, 0) != 0 || l2 != 4194304ULL) return 36;
    char brand[64];
    memset(brand, 0, sizeof(brand));
    sz = sizeof(brand);
    if (sysctlbyname("machdep.cpu.brand_string", brand, &sz, 0, 0) != 0 || !strstr(brand, "Apple M1")) return 37;

    // 3. Stock libproc proc_pidfdinfo (VNODEINFO=1, PIPEINFO=6, KQUEUEINFO=7) & PROC_PIDLISTFILEPORTS=14
    (void)mkdir("/tmp", 0755);
    int fd = open("/tmp/m51_vnode.txt", O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return 40;
    if (write(fd, "vnode51data", 11) != 11) return 41;
    uint8_t vbuf[176];
    memset(vbuf, 0, sizeof(vbuf));
    if (proc_pidfdinfo(me, fd, 1 /* PROC_PIDFDVNODEINFO */, vbuf, (int)sizeof(vbuf)) != (int)sizeof(vbuf)) return 42;
    uint32_t fi_type = 0;
    uint64_t vst_size = 0;
    memcpy(&fi_type, vbuf + 0x10, 4);
    memcpy(&vst_size, vbuf + 24 + 0x58, 8);
    if (fi_type != 1U || vst_size != 11ULL) return 43;

    // Pipe info with 9 buffered bytes
    int pfd[2] = {-1, -1};
    if (pipe(pfd) != 0) return 44;
    if (write(pfd[1], "pipe51buf", 9) != 9) return 45;
    uint8_t pbuf[184];
    memset(pbuf, 0, sizeof(pbuf));
    if (proc_pidfdinfo(me, pfd[0], 6 /* PROC_PIDFDPIPEINFO */, pbuf, (int)sizeof(pbuf)) != (int)sizeof(pbuf)) return 46;
    memcpy(&fi_type, pbuf + 0x10, 4);
    memcpy(&vst_size, pbuf + 24 + 0x58, 8);
    if (fi_type != 6U || vst_size != 9ULL) return 47;

    // Kqueue info
    int kq = kqueue();
    if (kq < 0) return 48;
    uint8_t kbuf[168];
    memset(kbuf, 0, sizeof(kbuf));
    if (proc_pidfdinfo(me, kq, 7 /* PROC_PIDFDKQUEUEINFO */, kbuf, (int)sizeof(kbuf)) != (int)sizeof(kbuf)) return 49;
    memcpy(&fi_type, kbuf + 0x10, 4);
    if (fi_type != 5U) return 50;

    // Fileport list via PROC_PIDLISTFILEPORTS (14)
    uint32_t fport = 0;
    if (fileport_makeport(fd, &fport) != 0 || fport == 0) return 51;
    uint32_t fplist[16];
    memset(fplist, 0, sizeof(fplist));
    int fpbytes = proc_pidinfo(me, 14 /* PROC_PIDLISTFILEPORTS */, 0, fplist, (int)sizeof(fplist));
    if (fpbytes < 8) return 52;
    int found_fp = 0;
    for (int i = 0; i < fpbytes / 8; ++i) {
        if (fplist[i * 2] == fport) found_fp = 1;
    }
    if (!found_fp) return 53;

    mach_port_deallocate(mach_task_self_, fport);
    close(kq);
    close(pfd[0]);
    close(pfd[1]);
    close(fd);

    puts("stock procargs cpu fdinfo ok");
    return 43;
}
