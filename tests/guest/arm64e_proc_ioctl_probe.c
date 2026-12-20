#include <stddef.h>
#include <stdint.h>

extern int puts(const char* s);
extern int strcmp(const char* a, const char* b);
extern int strncmp(const char* a, const char* b, size_t n);
extern size_t strlen(const char* s);
extern void* memset(void* dst, int c, size_t n);
extern void* memcpy(void* dst, const void* src, size_t n);
extern int* __error(void);

extern int getpid(void);
extern int close(int fd);
extern int pipe(int fds[2]);
extern long read(int fd, void* buf, size_t count);
extern long write(int fd, const void* buf, size_t count);
extern int socket(int domain, int type, int protocol);
extern int ioctl(int fd, unsigned long request, ...);
extern int proc_pidinfo(int pid, int flavor, uint64_t arg, void* buffer, int buffersize);
extern int proc_pid_rusage(int pid, int flavor, void* buffer);

typedef void* posix_spawn_file_actions_t;
typedef void* posix_spawnattr_t;
extern int posix_spawn_file_actions_init(posix_spawn_file_actions_t* fa);
extern int posix_spawn_file_actions_destroy(posix_spawn_file_actions_t* fa);
extern int posix_spawn_file_actions_adddup2(posix_spawn_file_actions_t* fa, int fd, int newfd);
extern int posix_spawn_file_actions_addclose(posix_spawn_file_actions_t* fa, int fd);
extern int posix_spawn(int* pid, const char* path, const posix_spawn_file_actions_t* fa,
                       const posix_spawnattr_t* attr, char* const argv[], char* const envp[]);
extern int waitpid(int pid, int* status, int options);

#define PROC_PIDREGIONINFO 7
#define PROC_PIDT_SHORTBSDINFO 13
#define PROC_PIDARCHINFO 19
#define RUSAGE_INFO_V4 4
#define RUSAGE_INFO_V6 6

#define FIONREAD 0x4004667fUL
#define SIOCGIFFLAGS 0xc0206911UL
#define SIOCGIFADDR 0xc0206921UL
#define SIOCGIFBRDADDR 0xc0206923UL
#define SIOCGIFCONF 0xc00c6924UL
#define SIOCGIFNETMASK 0xc0206925UL
#define SIOCGIFMTU 0xc0206933UL

struct proc_bsdshortinfo {
    uint32_t pbsi_pid;
    uint32_t pbsi_ppid;
    uint32_t pbsi_pgid;
    uint32_t pbsi_status;
    char pbsi_comm[16];
    uint32_t pbsi_flags;
    uint32_t pbsi_uid;
    uint32_t pbsi_gid;
    uint32_t pbsi_ruid;
    uint32_t pbsi_rgid;
    uint32_t pbsi_svuid;
    uint32_t pbsi_svgid;
    uint32_t pbsi_rfu;
};

struct proc_regioninfo {
    uint32_t pri_protection;
    uint32_t pri_max_protection;
    uint32_t pri_inheritance;
    uint32_t pri_flags;
    uint64_t pri_offset;
    uint32_t pri_behavior;
    uint32_t pri_user_wired_count;
    uint32_t pri_user_tag;
    uint32_t pri_pages_resident;
    uint32_t pri_pages_shared_now_private;
    uint32_t pri_pages_swapped_out;
    uint32_t pri_pages_dirtied;
    uint32_t pri_ref_count;
    uint32_t pri_shadow_depth;
    uint32_t pri_share_mode;
    uint32_t pri_private_pages_resident;
    uint32_t pri_shared_pages_resident;
    uint32_t pri_obj_id;
    uint32_t pri_depth;
    uint64_t pri_address;
    uint64_t pri_size;
};

struct proc_archinfo {
    int32_t p_cputype;
    int32_t p_cpusubtype;
};

struct sockaddr_in_raw {
    uint8_t sin_len;
    uint8_t sin_family;
    uint16_t sin_port;
    uint8_t sin_addr[4];
    uint8_t sin_zero[8];
};

struct ifreq_raw {
    char ifr_name[16];
    union {
        struct sockaddr_in_raw addr;
        int16_t flags;
        int32_t mtu;
    } u;
};

#pragma pack(push, 4)
struct ifconf_raw {
    int32_t ifc_len;
    void* ifc_buf;
};
#pragma pack(pop)

static int contains_str(const char* hay, const char* needle) {
    size_t nlen = strlen(needle);
    size_t hlen = strlen(hay);
    if (nlen > hlen) return 0;
    for (size_t i = 0; i + nlen <= hlen; ++i) {
        if (strncmp(hay + i, needle, nlen) == 0) return 1;
    }
    return 0;
}

static int run_capture(const char* path, char* const argv[], char* out, size_t out_cap) {
    int pfd[2] = {-1, -1};
    if (pipe(pfd) != 0) return -1;
    posix_spawn_file_actions_t fa;
    if (posix_spawn_file_actions_init(&fa) != 0) return -2;
    posix_spawn_file_actions_addclose(&fa, pfd[0]);
    posix_spawn_file_actions_adddup2(&fa, pfd[1], 1);
    posix_spawn_file_actions_addclose(&fa, pfd[1]);
    int child = -1;
    char* envp[] = { (char*)"PATH=/usr/bin:/bin", 0 };
    int rc = posix_spawn(&child, path, &fa, 0, argv, envp);
    posix_spawn_file_actions_destroy(&fa);
    close(pfd[1]);
    if (rc != 0) {
        close(pfd[0]);
        return -3;
    }
    size_t total = 0;
    while (total + 1 < out_cap) {
        long n = read(pfd[0], out + total, out_cap - 1 - total);
        if (n <= 0) break;
        total += (size_t)n;
    }
    out[total] = '\0';
    close(pfd[0]);
    int status = 0;
    if (waitpid(child, &status, 0) != child) return -4;
    if ((status & 0x7f) != 0 || ((status >> 8) & 0xff) != 0) return -5;
    return 0;
}

int main(void) {
    int me = getpid();

    // 1. Stock libproc PROC_PIDT_SHORTBSDINFO, PROC_PIDREGIONINFO, PROC_PIDARCHINFO
    struct proc_bsdshortinfo sbi;
    memset(&sbi, 0, sizeof(sbi));
    if (proc_pidinfo(me, PROC_PIDT_SHORTBSDINFO, 0, &sbi, (int)sizeof(sbi)) != (int)sizeof(sbi)) return 10;
    if ((int)sbi.pbsi_pid != me || sbi.pbsi_uid != 501U || (sbi.pbsi_flags & 0x10U) == 0U) return 11;

    struct proc_regioninfo ri;
    memset(&ri, 0, sizeof(ri));
    if (proc_pidinfo(me, PROC_PIDREGIONINFO, (uint64_t)(uintptr_t)&sbi, &ri, (int)sizeof(ri)) != (int)sizeof(ri)) return 12;
    if (ri.pri_size == 0 || ri.pri_address > (uint64_t)(uintptr_t)&sbi ||
        ri.pri_address + ri.pri_size <= (uint64_t)(uintptr_t)&sbi) return 13;

    struct proc_archinfo ai;
    memset(&ai, 0, sizeof(ai));
    if (proc_pidinfo(me, PROC_PIDARCHINFO, 0, &ai, (int)sizeof(ai)) != (int)sizeof(ai)) return 14;
    if (ai.p_cputype != 0x0100000c) return 15;

    // 2. Stock proc_pid_rusage (RUSAGE_INFO_V4 & V6)
    uint64_t ruv4[37];
    memset(ruv4, 0, sizeof(ruv4));
    if (proc_pid_rusage(me, RUSAGE_INFO_V4, ruv4) != 0) return 20;
    if (ruv4[8] == 0 || ruv4[9] == 0 || ruv4[30] == 0) return 21; // resident, phys_footprint, lifetime_max

    uint64_t ruv6[58];
    memset(ruv6, 0, sizeof(ruv6));
    if (proc_pid_rusage(me, RUSAGE_INFO_V6, ruv6) != 0) return 22;
    if (ruv6[8] == 0 || ruv6[30] == 0) return 23;

    // 3. Stock BSD ioctl: SIOCGIFCONF, SIOCGIFFLAGS, SIOCGIFADDR, SIOCGIFNETMASK, SIOCGIFBRDADDR, SIOCGIFMTU
    int s = socket(2 /* AF_INET */, 2 /* SOCK_DGRAM */, 0);
    if (s < 0) return 30;
    struct ifconf_raw ifc;
    ifc.ifc_len = 0;
    ifc.ifc_buf = 0;
    if (ioctl(s, SIOCGIFCONF, &ifc) != 0 || ifc.ifc_len < 64) return 31;
    struct ifreq_raw list[4];
    memset(list, 0, sizeof(list));
    ifc.ifc_len = (int)sizeof(list);
    ifc.ifc_buf = list;
    if (ioctl(s, SIOCGIFCONF, &ifc) != 0 || ifc.ifc_len != 64) return 32;
    if (strcmp(list[0].ifr_name, "lo0") != 0 || strcmp(list[1].ifr_name, "en0") != 0) return 33;

    struct ifreq_raw req;
    memset(&req, 0, sizeof(req));
    memcpy(req.ifr_name, "en0", 4);
    if (ioctl(s, SIOCGIFADDR, &req) != 0 || req.u.addr.sin_addr[0] != 10 || req.u.addr.sin_addr[3] != 15) return 34;
    if (ioctl(s, SIOCGIFNETMASK, &req) != 0 || req.u.addr.sin_addr[0] != 255 || req.u.addr.sin_addr[2] != 255) return 35;
    if (ioctl(s, SIOCGIFBRDADDR, &req) != 0 || req.u.addr.sin_addr[3] != 255) return 36;
    if (ioctl(s, SIOCGIFMTU, &req) != 0 || req.u.mtu != 1500) return 37;
    if (ioctl(s, SIOCGIFFLAGS, &req) != 0 || (req.u.flags & 0x41) != 0x41) return 38;
    close(s);

    // 4. FIONREAD on pipe
    int pfd[2] = {-1, -1};
    if (pipe(pfd) != 0) return 40;
    if (write(pfd[1], "hello46", 7) != 7) return 41;
    int avail = 0;
    if (ioctl(pfd[0], FIONREAD, &avail) != 0 || avail != 7) return 42;
    close(pfd[0]);
    close(pfd[1]);

    // 5. Spawn unmodified Apple ARM64e stock CLI binaries (/usr/bin/true, /usr/bin/uname -a, /usr/bin/id)
    char buf[512];
    char* argv_true[] = { (char*)"true", 0 };
    if (run_capture("/usr/bin/true", argv_true, buf, sizeof(buf)) != 0) return 50;

    char* argv_uname[] = { (char*)"uname", (char*)"-a", 0 };
    if (run_capture("/usr/bin/uname", argv_uname, buf, sizeof(buf)) != 0) return 51;
    if (!contains_str(buf, "Darwin macosarm") || !contains_str(buf, "arm64")) return 52;

    char* argv_id[] = { (char*)"id", 0 };
    if (run_capture("/usr/bin/id", argv_id, buf, sizeof(buf)) != 0) return 53;
    if (!contains_str(buf, "uid=501(macosarm)") || !contains_str(buf, "gid=20(staff)")) return 54;

    puts("stock arm64e proc ioctl ok");
    return 43;
}
