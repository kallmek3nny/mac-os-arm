#include <stddef.h>
#include <stdint.h>

extern int puts(const char* s);
extern int strcmp(const char* a, const char* b);
extern int memcmp(const void* a, const void* b, size_t n);
extern void* memset(void* dst, int c, size_t n);
extern int* __error(void);

extern int mkdir(const char* path, uint16_t mode);
extern int open(const char* path, int flags, ...);
extern int close(int fd);
extern long write(int fd, const void* buf, size_t count);
extern long read(int fd, void* buf, size_t count);

struct timespec_raw {
    int64_t tv_sec;
    int64_t tv_nsec;
};

struct attrlist_raw {
    uint16_t bitmapcount;
    uint16_t reserved;
    uint32_t commonattr;
    uint32_t volattr;
    uint32_t dirattr;
    uint32_t fileattr;
    uint32_t forkattr;
};

extern int utimensat(int dirfd, const char* path, const struct timespec_raw times[2], int flags);
extern int futimens(int fd, const struct timespec_raw times[2]);
extern int getattrlistat(int dirfd, const char* path, struct attrlist_raw* al, void* buf, size_t bufsz, unsigned long opts);
extern int openbyid_np(const void* fsid, const void* objid, int oflags);
extern int getlogin_r(char* buf, size_t len);
extern int setuid(uint32_t uid);
extern int seteuid(uint32_t euid);
extern int setreuid(uint32_t ruid, uint32_t euid);
extern int setgid(uint32_t gid);
extern int setegid(uint32_t egid);
extern int setregid(uint32_t rgid, uint32_t egid);
extern void sync(void);
extern int minherit(void* addr, size_t len, int inherit);
extern void* mmap(void* addr, size_t len, int prot, int flags, int fd, int64_t off);
extern int munmap(void* addr, size_t len);
extern int kdebug_trace(uint32_t code, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4);
extern uint64_t kdebug_trace_string(uint32_t debugid, uint64_t str_id, const char* str);

#define O_RDONLY 0x0000
#define O_RDWR 0x0002
#define O_CREAT 0x0200
#define O_TRUNC 0x0400
#define O_DIRECTORY 0x100000
#define ATTR_CMN_FSID 0x00000004U
#define ATTR_CMN_OBJID 0x00000020U
#define ATTR_CMN_MODTIME 0x00000400U
#define EPERM 1

int main(void) {
    (void)mkdir("/tmp", 0755);
    (void)mkdir("/tmp/m49", 0755);

    int fd = open("/tmp/m49/target.txt", O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return 10;
    if (write(fd, "OPENBYID_49!", 12) != 12) return 11;

    // 1. futimens(fd, ...)
    struct timespec_raw ts[2];
    ts[0].tv_sec = 1710000100LL; ts[0].tv_nsec = 111000000LL;
    ts[1].tv_sec = 1710000200LL; ts[1].tv_nsec = 222000000LL;
    if (futimens(fd, ts) != 0) return 12;
    close(fd);

    // 2. utimensat(dirfd, "target.txt", ...) + getattrlistat(dirfd, "target.txt", FSID|OBJID|MODTIME)
    int dfd = open("/tmp/m49", O_RDONLY | O_DIRECTORY);
    if (dfd < 0) return 13;
    ts[0].tv_sec = 1720000300LL; ts[0].tv_nsec = 333000000LL;
    ts[1].tv_sec = 1720000400LL; ts[1].tv_nsec = 444000000LL;
    if (utimensat(dfd, "target.txt", ts, 0) != 0) return 14;

    struct attrlist_raw al;
    memset(&al, 0, sizeof(al));
    al.bitmapcount = 5;
    al.commonattr = ATTR_CMN_FSID | ATTR_CMN_OBJID | ATTR_CMN_MODTIME;
    struct {
        uint32_t length;
        int32_t fsid[2];
        uint64_t objid;
        struct timespec_raw mtime;
    } __attribute__((packed)) abuf;
    memset(&abuf, 0, sizeof(abuf));
    if (getattrlistat(dfd, "target.txt", &al, &abuf, sizeof(abuf), 0) != 0) return 15;
    close(dfd);
    if (abuf.mtime.tv_sec != 1720000400LL || abuf.objid == 0) return 16;

    // 3. openbyid_np(&fsid, &objid, O_RDONLY) -> read back exact file contents!
    int idfd = openbyid_np(abuf.fsid, &abuf.objid, O_RDONLY);
    if (idfd < 0) return 17;
    char data[32];
    long n = read(idfd, data, sizeof(data));
    close(idfd);
    if (n != 12 || memcmp(data, "OPENBYID_49!", 12) != 0) return 18;

    // 4. getlogin_r + credential syscalls
    char login[64];
    memset(login, 0, sizeof(login));
    if (getlogin_r(login, sizeof(login)) != 0 || strcmp(login, "macosarm") != 0) return 20;
    if (setuid(501) != 0 || seteuid(501) != 0 || setreuid((uint32_t)-1, 501) != 0) return 21;
    if (setgid(20) != 0 || setegid(20) != 0 || setregid(20, (uint32_t)-1) != 0) return 22;
    if (setuid(0) != -1 || *__error() != EPERM) return 23;
    if (setgid(0) != -1 || *__error() != EPERM) return 24;

    // 5. sync + minherit + kdebug_trace / kdebug_trace_string
    sync();
    void* mem = mmap(0, 16384, 3 /* RW */, 0x1002 /* PRIVATE|ANON */, -1, 0);
    if (mem == (void*)-1) return 30;
    if (minherit(mem, 16384, 1 /* VM_INHERIT_COPY */) != 0) return 31;
    munmap(mem, 16384);
    if (kdebug_trace(0x01020304U, 1, 2, 3, 4) != 0) return 32;
    (void)kdebug_trace_string(0x01020304U, 0, "m49_signpost");

    puts("stock vfs creds kdebug ok");
    return 43;
}
