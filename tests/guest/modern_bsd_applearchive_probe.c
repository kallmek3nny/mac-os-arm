#include <stddef.h>
#include <stdint.h>

extern int puts(const char* s);
extern int strcmp(const char* a, const char* b);
extern int memcmp(const void* a, const void* b, size_t n);
extern void* memset(void* dst, int c, size_t n);
extern size_t strlen(const char* s);

extern int* __error(void);
extern int getpid(void);
extern int mkdir(const char* path, uint16_t mode);
extern int open(const char* path, int flags, ...);
extern int close(int fd);
extern long read(int fd, void* buf, size_t n);
extern long write(int fd, const void* buf, size_t n);
extern int symlink(const char* target, const char* linkpath);
extern int fstat(int fd, void* sb);
extern int fstatat(int dirfd, const char* path, void* sb, int flag);
extern int statfs(const char* path, void* buf);
extern int freadlink(int fd, char* buf, size_t bufsize);
extern int mkfifoat(int dirfd, const char* path, uint16_t mode);
extern long fsgetpath_ext(char* buf, size_t bufsize, void* fsid, uint64_t objid, uint32_t options);

extern uint64_t __thread_selfusage(void);
extern int thread_selfcounts(uint32_t kind, void* buf, size_t size);
extern int memorystatus_get_level(int32_t* level);
extern size_t os_proc_available_memory(void);
extern int os_fault_with_payload(uint32_t ns, uint64_t code, void* payload, uint32_t payload_size,
                                 const char* reason, uint64_t flags);

extern uint32_t mach_task_self_;
extern int task_inspect_for_pid(uint32_t target_tport, int pid, uint32_t* t);
extern int task_read_for_pid(uint32_t target_tport, int pid, uint32_t* t);

// libAppleArchive.dylib
typedef struct {
    char chr[4];
} AAFieldKey;
extern void* AAHeaderCreate(void);
extern void AAHeaderDestroy(void* header);
extern int AAHeaderSetFieldString(void* header, uint32_t index, AAFieldKey key, const char* s, size_t len);
extern int AAHeaderGetFieldString(void* header, uint32_t index, size_t max_len, char* s, size_t* len);
extern int AAHeaderSetFieldUInt(void* header, uint32_t index, AAFieldKey key, uint64_t value);
extern int AAHeaderGetFieldUInt(void* header, uint32_t index, uint64_t* value);
extern int AAHeaderGetKeyIndex(void* header, AAFieldKey key);
extern size_t AAHeaderGetEncodedSize(void* header);
extern const uint8_t* AAHeaderGetEncodedData(void* header);
extern void* AAHeaderCreateWithEncodedData(size_t size, const uint8_t* data);

extern void* AAFileStreamOpenWithPath(const char* path, int open_flags, uint16_t open_mode);
extern void* AACompressionOutputStreamOpen(void* compressed_stream, uint32_t alg, size_t block_size, uint64_t flags, int n_threads);
extern void* AADecompressionInputStreamOpen(void* compressed_stream, uint64_t flags, int n_threads);
extern long AAByteStreamWrite(void* stream, const void* buf, size_t nbyte);
extern long AAByteStreamRead(void* stream, void* buf, size_t nbyte);
extern int AAByteStreamClose(void* stream);

int main(void) {
    (void)mkdir("/tmp", 0755);
    (void)mkdir("/tmp/m55dir", 0755);

    // 1. O_SYMLINK (0x200000) + fstat(S_IFLNK) + freadlink (#551)
    {
        int rfd = open("/tmp/m55dir/real.txt", 0x0602 /* O_RDWR|O_CREAT|O_TRUNC */, 0644);
        if (rfd < 0) return 10;
        if (write(rfd, "hello-m55", 9) != 9) return 11;
        // freadlink on non-symlink must fail (-1)
        char tmp[32];
        if (freadlink(rfd, tmp, sizeof(tmp)) != -1) return 12;
        close(rfd);

        if (symlink("real.txt", "/tmp/m55dir/link.txt") != 0) return 13;
        int sfd = open("/tmp/m55dir/link.txt", 0x00200000 /* O_SYMLINK */);
        if (sfd < 0) return 14;
        uint8_t sb[144];
        memset(sb, 0, sizeof(sb));
        if (fstat(sfd, sb) != 0) return 15;
        uint16_t st_mode = (uint16_t)(sb[4] | ((uint16_t)sb[5] << 8));
        if ((st_mode & 0170000U) != 0120000U /* S_IFLNK */) return 16;

        char lbuf[32];
        memset(lbuf, 0, sizeof(lbuf));
        int llen = freadlink(sfd, lbuf, sizeof(lbuf) - 1);
        if (llen != 8 || strcmp(lbuf, "real.txt") != 0) return 17;
        if (read(sfd, lbuf, sizeof(lbuf)) != -1 || *__error() != 22 /* EINVAL */) return 18;
        close(sfd);
    }

    // 2. mkfifoat (#553) relative to open directory FD + fstatat(S_IFIFO)
    {
        int dfd = open("/tmp/m55dir", 0x00100000 /* O_DIRECTORY */);
        if (dfd < 0) return 20;
        if (mkfifoat(dfd, "sub_pipe", 0600) != 0) return 21;
        uint8_t sb[144];
        memset(sb, 0, sizeof(sb));
        if (fstatat(dfd, "sub_pipe", sb, 0) != 0) return 22;
        uint16_t st_mode = (uint16_t)(sb[4] | ((uint16_t)sb[5] << 8));
        if ((st_mode & 0170000U) != 0010000U /* S_IFIFO */) return 23;
        close(dfd);
    }

    // 3. fsgetpath_ext (#217) using real st_ino + statfs f_fsid
    {
        uint8_t sb[144];
        memset(sb, 0, sizeof(sb));
        if (fstatat(-2 /* AT_FDCWD */, "/tmp/m55dir/real.txt", sb, 0) != 0) return 30;
        uint64_t ino = 0;
        for (int i = 0; i < 8; ++i) ino |= ((uint64_t)sb[8 + i]) << (i * 8);
        uint8_t sfs[2168];
        memset(sfs, 0, sizeof(sfs));
        if (statfs("/tmp/m55dir/real.txt", sfs) != 0) return 31;
        // f_fsid is at offset 48 in struct statfs64 (Darwin arm64: 4+4+5*8)
        char pbuf[256];
        memset(pbuf, 0, sizeof(pbuf));
        long n = fsgetpath_ext(pbuf, sizeof(pbuf), sfs + 48, ino, 0x80U /* FSOPT_NOFIRMLINKPATH */);
        if (n <= 0 || strcmp(pbuf, "/tmp/m55dir/real.txt") != 0) return 32;
    }

    // 4. __thread_selfusage (#482), thread_selfcounts (#186), memorystatus (#453/#534), os_fault_with_payload (#529)
    {
        uint64_t before = __thread_selfusage();
        volatile uint32_t spin = 0;
        for (int i = 0; i < 2000; ++i) spin += (uint32_t)i;
        uint64_t after = __thread_selfusage();
        if (before == 0ULL || after < before + 2000ULL) return 40;
        uint64_t cpi[5];
        memset(cpi, 0xff, sizeof(cpi));
        if (thread_selfcounts(5 /* THSC_TIME_ENERGY_CPI */, cpi, sizeof(cpi)) != 0) return 41;
        if (cpi[0] < after || cpi[1] == 0 || cpi[2] < after) return 42;

        int32_t lvl = -1;
        if (memorystatus_get_level(&lvl) != 0 || lvl < 1 || lvl > 100) return 43;
        if (os_proc_available_memory() != 0) return 44; // no jetsam limit
        for (int i = 0; i < 5; ++i) {
            if (os_fault_with_payload(1, 0x55, 0, 0, "m55 probe", 0) != 0) return 45;
        }
        if (os_fault_with_payload(1, 0x55, 0, 0, "m55 probe", 0) != -1 || *__error() != 106 /* EQFULL */) return 46;
    }

    // 5. task_inspect_for_pid (#538) & task_read_for_pid (#539)
    {
        int pid = getpid();
        uint32_t ti = 0, tr = 0;
        if (task_inspect_for_pid(mach_task_self_, pid, &ti) != 0 || ti != mach_task_self_) return 50;
        if (task_read_for_pid(mach_task_self_, pid, &tr) != 0 || tr != mach_task_self_) return 51;
        uint32_t bad = 0xdeadU;
        if (task_inspect_for_pid(mach_task_self_, 0, &bad) == 0) return 52;
    }

    // 6. Unmodified stock /usr/lib/libAppleArchive.dylib: AAHeader binary encode/decode + LZFSE file stream roundtrip
    {
        AAFieldKey kPAT = {{'P', 'A', 'T', 0}};
        AAFieldKey kMOD = {{'M', 'O', 'D', 0}};
        void* h = AAHeaderCreate();
        if (!h) return 60;
        const char* entry_path = "docs/milestone55.txt";
        if (AAHeaderSetFieldString(h, UINT32_MAX /* append */, kPAT, entry_path, strlen(entry_path)) != 0) return 61;
        if (AAHeaderSetFieldUInt(h, UINT32_MAX, kMOD, 0644ULL) != 0) return 62;
        size_t esz = AAHeaderGetEncodedSize(h);
        const uint8_t* edata = AAHeaderGetEncodedData(h);
        if (esz == 0 || !edata) return 63;

        void* h2 = AAHeaderCreateWithEncodedData(esz, edata);
        if (!h2) return 64;
        int ipat = AAHeaderGetKeyIndex(h2, kPAT);
        int imod = AAHeaderGetKeyIndex(h2, kMOD);
        if (ipat < 0 || imod < 0) return 65;
        char decoded_path[64];
        memset(decoded_path, 0, sizeof(decoded_path));
        size_t dlen = 0;
        if (AAHeaderGetFieldString(h2, (uint32_t)ipat, sizeof(decoded_path) - 1, decoded_path, &dlen) != 0 ||
            strcmp(decoded_path, entry_path) != 0) return 66;
        uint64_t decoded_mod = 0;
        if (AAHeaderGetFieldUInt(h2, (uint32_t)imod, &decoded_mod) != 0 || decoded_mod != 0644ULL) return 67;
        AAHeaderDestroy(h2);
        AAHeaderDestroy(h);

        // Compressed LZFSE AAByteStream roundtrip on disk!
        const char* aa_file = "/tmp/m55dir/stream.lzfse";
        const char* payload = "AppleArchive LZFSE streaming roundtrip on mac-os-arm Milestone 55! Repeated repeated repeated 1234567890!";
        size_t plen = strlen(payload);
        void* fws = AAFileStreamOpenWithPath(aa_file, 0x0601 /* O_WRONLY|O_CREAT|O_TRUNC */, 0644);
        if (!fws) return 70;
        void* cws = AACompressionOutputStreamOpen(fws, 0x801U /* LZFSE */, 65536, 0, 1);
        if (!cws) return 71;
        if (AAByteStreamWrite(cws, payload, plen) != (long)plen) return 72;
        if (AAByteStreamClose(cws) != 0) return 73;
        if (AAByteStreamClose(fws) != 0) return 74;

        void* frs = AAFileStreamOpenWithPath(aa_file, 0 /* O_RDONLY */, 0);
        if (!frs) return 75;
        void* drs = AADecompressionInputStreamOpen(frs, 0, 1);
        if (!drs) return 76;
        char out[256];
        memset(out, 0, sizeof(out));
        long rbytes = AAByteStreamRead(drs, out, sizeof(out));
        if (rbytes != (long)plen || memcmp(out, payload, plen) != 0) return 77;
        if (AAByteStreamClose(drs) != 0) return 78;
        if (AAByteStreamClose(frs) != 0) return 79;
    }

    puts("stock modern bsd applearchive ok");
    return 43;
}
