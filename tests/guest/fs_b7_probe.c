#include <stddef.h>
#include <stdint.h>

extern int open(const char *, int, ...);
extern long read(int, void *, size_t);
extern long write(int, const void *, size_t);
extern int close(int);
extern int chmod(const char *, unsigned short);
extern int chown(const char *, unsigned int, unsigned int);
extern int chflags(const char *, unsigned int);
extern int renameatx_np(int, const char *, int, const char *, unsigned int);
extern int exchangedata(const char *, const char *, unsigned int);
extern int setattrlist(const char *, void *, void *, size_t, unsigned int);
extern int fsetattrlist(int, void *, void *, size_t, unsigned int);
extern long fsgetpath(char *, size_t, void *, uint64_t);
extern int stat(const char *, void *);
extern int memcmp(const void *, const void *, size_t);
extern int strcmp(const char *, const char *);
extern int puts(const char *);

struct attrlist {
    uint16_t bitmapcount;
    uint16_t reserved;
    uint32_t commonattr;
    uint32_t volattr;
    uint32_t dirattr;
    uint32_t fileattr;
    uint32_t forkattr;
};

struct darwin_stat64 {
    int32_t st_dev;
    uint16_t st_mode;
    uint16_t st_nlink;
    uint64_t st_ino;
    uint32_t st_uid;
    uint32_t st_gid;
    int32_t st_rdev;
    int64_t atime_s, atime_ns;
    int64_t mtime_s, mtime_ns;
    int64_t ctime_s, ctime_ns;
    int64_t btime_s, btime_ns;
    int64_t st_size;
    int64_t st_blocks;
    int32_t st_blksize;
    uint32_t st_flags;
    uint32_t st_gen;
    int32_t st_lspare;
    int64_t st_qspare[2];
};

int main(void) {
    // 1. Create /a.txt ("AAA") and /b.txt ("BBB").
    int fda = open("/a.txt", 0x0602 /* O_RDWR|O_CREAT|O_TRUNC */, 0644);
    if (fda < 0 || write(fda, "AAA", 3) != 3) return 1;
    close(fda);
    int fdb = open("/b.txt", 0x0602, 0644);
    if (fdb < 0 || write(fdb, "BBB", 3) != 3) return 2;
    close(fdb);

    // 2. RENAME_EXCL (4) must reject existing destination.
    if (renameatx_np(-2 /* AT_FDCWD */, "/a.txt", -2, "/b.txt", 4) == 0) return 3;

    // 3. RENAME_SWAP (2) atomically swaps /a.txt and /b.txt.
    if (renameatx_np(-2, "/a.txt", -2, "/b.txt", 2) != 0) return 4;
    char buf[4] = {0};
    fda = open("/a.txt", 0);
    if (fda < 0 || read(fda, buf, 3) != 3 || memcmp(buf, "BBB", 3) != 0) return 5;
    close(fda);
    fdb = open("/b.txt", 0);
    if (fdb < 0 || read(fdb, buf, 3) != 3 || memcmp(buf, "AAA", 3) != 0) return 6;
    close(fdb);

    // 4. exchangedata swaps them back.
    if (exchangedata("/a.txt", "/b.txt", 0) != 0) return 7;
    fda = open("/a.txt", 0);
    if (fda < 0 || read(fda, buf, 3) != 3 || memcmp(buf, "AAA", 3) != 0) return 8;
    close(fda);

    // 5. chmod / chown / chflags / setattrlist / fsetattrlist persist into stat64.
    if (chmod("/a.txt", 0751) != 0) return 9;
    if (chown("/a.txt", 501, 20) != 0) return 10;
    if (chown("/a.txt", 0, 0) == 0) return 11;
    if (chflags("/a.txt", 0x8000) != 0) return 12;
    if (chflags("/a.txt", 0x20000) == 0) return 13;

    struct attrlist al = {5, 0, 0x00060000U /* ACCESSMASK | FLAGS */, 0, 0, 0, 0};
    uint32_t abuf[2] = {0740U, 0x8001U};
    if (setattrlist("/a.txt", &al, abuf, sizeof(abuf), 0) != 0) return 14;

    fda = open("/a.txt", 0);
    if (fda < 0) return 15;
    uint32_t abuf2[2] = {0750U, 0x8001U};
    if (fsetattrlist(fda, &al, abuf2, sizeof(abuf2), 0) != 0) return 16;
    close(fda);

    struct darwin_stat64 st;
    if (stat("/a.txt", &st) != 0) return 17;
    if ((st.st_mode & 07777U) != 0750U) return 18;
    if (st.st_flags != 0x8001U) return 19;

    // 6. fsgetpath resolves /a.txt back from {st_dev, 0} + st_ino.
    int32_t fsid[2] = {st.st_dev, 0};
    char resolved[128] = {0};
    long rlen = fsgetpath(resolved, sizeof(resolved), fsid, st.st_ino);
    if (rlen <= 0 || strcmp(resolved, "/a.txt") != 0) return 20;

    puts("stock b7 filesystem");
    return 43;
}
