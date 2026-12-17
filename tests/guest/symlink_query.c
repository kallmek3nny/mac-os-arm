extern long file_open(const char*, unsigned, unsigned);
extern long file_close(int);
extern long file_write(int, const void*, unsigned long);
extern long file_seek(int, long, int);
extern long dir_chdir(const char*);
extern long dir_stat(const char*, void*);
extern long dir_entries(int, void*, unsigned long, long*);
extern long path_lstat(const char*, void*);
extern long path_readlink(const char*, void*, int);
extern long path_rename(const char*, const char*);
extern long path_unlink(const char*);

static char bytes[1200];
static unsigned long word(const unsigned char* p, unsigned n) {
    unsigned long value = 0;
    for (unsigned i = 0; i < n; ++i) value |= (unsigned long)p[i] << (i * 8);
    return value;
}
static int equal(const char* a, const char* b) {
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}
static unsigned long link_is(const char* path, const char* target) {
    unsigned long length = 0;
    while (target[length]) ++length;
    if (length >= sizeof(bytes)) return 0;
    for (unsigned i = 0; i < sizeof(bytes); ++i) bytes[i] = 'Z';
    if (path_readlink(path, bytes, sizeof(bytes)) != (long)length || bytes[length] != 'Z') return 0;
    for (unsigned long i = 0; i < length; ++i) if (bytes[i] != target[i]) return 0;
    unsigned char stat[144];
    if (path_lstat(path, stat) != 0 || (word(stat + 4, 2) & 0170000) != 0120000 || word(stat + 96, 8) != length) return 0;
    return word(stat + 8, 8);
}
static unsigned long listed_inode(int fd, const char* name) {
    unsigned char buffer[1024];
    for (;;) {
        long position;
        const long count = dir_entries(fd, buffer, sizeof(buffer), &position);
        if (count < 0) return 0;
        if (count == 0) return 0;
        for (unsigned long at = 0; at < (unsigned long)count;) {
            if ((unsigned long)count - at < 22) return 0;
            const unsigned long size = word(buffer + at + 16, 2), length = word(buffer + at + 18, 2);
            if (size < length + 22 || size > (unsigned long)count - at || buffer[at + 21 + length] != 0) return 0;
            if (equal((const char*)buffer + at + 21, name)) return word(buffer + at, 8);
            at += size;
        }
    }
}

int main(int argc, char** argv) {
    if (argc != 2 && argc != 3) return 64;
    if (dir_chdir(argv[1]) != 0) return 100;
    unsigned char regular[144], stat[144];
    if (dir_stat("regular", regular) != 0 || path_lstat("regular", stat) != 0 ||
        (word(stat + 4, 2) & 0170000) != 0100000 || word(stat + 8, 8) != word(regular + 8, 8)) return 101;
    if (path_readlink("regular", bytes, sizeof(bytes)) != -22 || path_readlink("dir", 0, 0) != -22 ||
        path_readlink("missing", bytes, 1) != -2 || path_readlink(0, 0, -1) != -22) return 102;
    const int plain = (int)file_open("regular", 0x01000104, 0); // O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK
    if (plain < 0 || file_close(plain) != 0) return 116;
    if (argc == 3 && argv[2][0] == 'b') return file_write(1, "symlinks ok\n", 12) == 12 ? 0 : 103;
    if (file_open("file-link", 0x100, 0) != -62 || file_open("dangling", 0x100, 0) != -62) return 117;
    const int through_dir = (int)file_open("dir-link/../regular", 0x100, 0);
    if (through_dir < 0 || file_close(through_dir) != 0 ||
        file_open("dir-link/../regular", 0x20000000, 0) != -62) return 118;
    const unsigned long link_id = link_is("file-link", "regular");
    if (!link_id || link_id == word(regular + 8, 8) || dir_stat("file-link", stat) != 0 ||
        word(stat + 8, 8) != word(regular + 8, 8)) return 104;
    const int directory = (int)file_open(".", 0x00100000, 0);
    if (directory < 0 || listed_inode(directory, "file-link") != link_id || file_close(directory) != 0) return 105;
    if (path_readlink("file-link", bytes, 3) != 3 || bytes[0] != 'r' || bytes[1] != 'e' || bytes[2] != 'g' ||
        path_readlink("file-link", 0, 0) != 0 || path_readlink("file-link", 0, 1) != -14) return 106;
    if (!link_is("dangling", "missing/target") || dir_stat("dangling", stat) != -2 ||
        path_lstat("dangling/", stat) != -2 || path_readlink("dangling/", bytes, 1) != -2) return 107;
    if (!link_is("dir-link", "dir") || path_lstat("dir-link/", stat) != 0 ||
        (word(stat + 4, 2) & 0170000) != 0040000 || path_readlink("dir-link/", bytes, 1) != -22 ||
        path_readlink("file-link/", bytes, 1) != -20) return 108;
    if (!link_is("chain", "file-link") || !link_is("sub/parent-link", "../regular")) return 109;
    if (!link_is("absolute", "/work/regular") || !link_is("absolute-dangling", "/work/absent")) return 110;
    if (path_lstat("outside", stat) != 0 || (word(stat + 4, 2) & 0170000) != 0120000 ||
        path_readlink("outside", bytes, sizeof(bytes)) != -13 || dir_stat("outside", stat) != -13) return 111;
    char long_target[1104];
    for (unsigned i = 0; i < 1100; ++i) long_target[i] = "part/"[i % 5];
    long_target[1100] = 'e'; long_target[1101] = 'n'; long_target[1102] = 'd'; long_target[1103] = 0;
    if (!link_is("long-link", long_target)) return 112;
    if (argc == 3 && argv[2][0] == 'w') {
        if (path_rename("file-link", "moved-link") != 0 || link_is("moved-link", "regular") != link_id ||
            path_lstat("file-link", stat) != -2 || path_unlink("moved-link") != 0 ||
            path_lstat("moved-link", stat) != -2) return 113;
    } else if (path_rename("file-link", "moved-link") != -30 || path_unlink("file-link") != -30 ||
               link_is("file-link", "regular") != link_id) return 114;
    return file_write(1, "symlinks ok\n", 12) == 12 ? 0 : 115;
}
