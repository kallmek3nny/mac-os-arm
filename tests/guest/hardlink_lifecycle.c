extern long file_open(const char*, unsigned, unsigned);
extern long file_close(int);
extern long file_read(int, void*, unsigned long);
extern long file_write(int, const void*, unsigned long);
extern long file_pread(int, void*, unsigned long, long);
extern long file_pwrite(int, const void*, unsigned long, long);
extern long file_seek(int, long, int);
extern long file_stat(int, void*);
extern long file_fcntl(int, int, long);
extern long file_truncate(int, long);
extern long dir_chdir(const char*);
extern long dir_entries(int, void*, unsigned long, long*);
extern long path_rename(const char*, const char*);
extern long at_open(int, const char*, unsigned, unsigned);
extern long at_stat(int, const char*, void*, unsigned);
extern long at_unlink(int, const char*, unsigned);
extern long path_link(const char*, const char*);
extern long at_link(int, const char*, int, const char*, unsigned);

static unsigned long word(const unsigned char* p, unsigned n) {
    unsigned long result = 0;
    for (unsigned i = 0; i < n; ++i) result |= (unsigned long)p[i] << (8 * i);
    return result;
}
static int equal(const char* a, const char* b) {
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}
static unsigned long inode(int fd) {
    unsigned char stat[144];
    return file_stat(fd, stat) == 0 ? word(stat + 8, 8) : 0;
}
static long links(int fd) {
    unsigned char stat[144];
    return file_stat(fd, stat) == 0 ? (long)word(stat + 6, 2) : -1;
}
static int linked(int dir, const char* path, unsigned long id, long count) {
    unsigned char stat[144];
    return at_stat(dir, path, stat, 0) == 0 && word(stat + 8, 8) == id && (long)word(stat + 6, 2) == count;
}
static int data_is(int fd, const char* expected, unsigned long length) {
    char bytes[32];
    if (length >= sizeof(bytes) || file_pread(fd, bytes, length, 0) != (long)length) return 0;
    bytes[length] = 0;
    return equal(bytes, expected);
}
static unsigned long listed_inode(int dir, const char* name) {
    unsigned char data[1024];
    if (file_seek(dir, 0, 0) != 0) return 0;
    for (;;) {
        long position;
        const long count = dir_entries(dir, data, sizeof(data), &position);
        if (count <= 0) return 0;
        for (unsigned long at = 0; at < (unsigned long)count;) {
            if ((unsigned long)count - at < 22) return 0;
            const unsigned long length = word(data + at + 16, 2), size = word(data + at + 18, 2);
            if (length < size + 22 || length > (unsigned long)count - at || data[at + 21 + size] != 0) return 0;
            if (equal((const char*)data + at + 21, name)) return word(data + at, 8);
            at += length;
        }
    }
}

int main(int argc, char** argv) {
    if (argc != 3 && argc != 4) return 64;
    const int writable = argv[2][0] == 'w', symlinks = argc == 3;
    if (dir_chdir(argv[1]) != 0) return 100;
    const int a = (int)file_open("a", 0x00100000, 0), b = (int)file_open("b", 0x00100000, 0);
    const int original = (int)at_open(a, "original", writable ? 2 : 0, 0);
    const int alias = (int)at_open(b, "existing", 0, 0);
    const unsigned long id = inode(original);
    if (a < 0 || b < 0 || original < 0 || alias < 0 || !id || inode(alias) != id ||
        links(original) != 2 || links(alias) != 2 || !linked(b, "existing", id, 2) || listed_inode(b, "existing") != id) return 101;
    if (at_link(-99, 0, -99, 0, 1) != -22) return 102;
    if (!writable) {
        if (path_link("a/original", "a/new") != -30 || at_link(a, "original", b, "created", 0) != -30 || links(original) != 2) return 103;
    } else {
        if (path_link("a", "new-dir-link") != -1 || path_link("missing", "new") != -2 ||
            path_link("a/original", "missing/new") != -2 || path_link("a/original", "b/existing") != -17) return 104;
        if (path_link("a/original", "a/new") != 0 || links(original) != 3 ||
            at_link(a, "original", b, "created", 0) != 0 || links(alias) != 4 || listed_inode(a, "new") != id) return 105;
        char byte, path[1024];
        if (file_read(original, &byte, 1) != 1 || byte != 'o' || path_rename("a", "moved-a") != 0 ||
            path_rename("moved-a/new", "b/moved") != 0 || !linked(a, "original", id, 4) || listed_inode(b, "moved") != id) return 106;
        if (path_rename("moved-a/original", "b/existing") != 0 || !linked(a, "original", id, 4) ||
            !linked(b, "existing", id, 4)) return 107;
        if (at_unlink(b, "existing", 0) != 0 || links(original) != 3 || links(alias) != 3 ||
            file_fcntl(alias, 50, (long)path) != -2) return 108;
        const int new_b = (int)at_open(b, "existing", 0x0a02, 0600);
        if (new_b < 0 || file_write(new_b, "newB", 4) != 4 || inode(new_b) == id ||
            file_pwrite(original, "X", 1, 1) != 1 || !data_is(alias, "oXiginal", 8) || file_seek(original, 0, 1) != 1) return 109;
        if (at_unlink(a, "original", 0) != 0 || links(alias) != 2 || at_unlink(b, "created", 0) != 0 ||
            links(original) != 1 || at_unlink(b, "moved", 0) != 0 || links(original) != 0 || links(alias) != 0) return 110;
        const int new_a = (int)at_open(a, "original", 0x0a02, 0600);
        if (new_a < 0 || file_write(new_a, "new", 3) != 3 || inode(new_a) == id || inode(new_a) == inode(new_b) ||
            file_truncate(original, 3) != 0 || !data_is(alias, "oXi", 3) || !data_is(new_b, "newB", 4) || !data_is(new_a, "new", 3)) return 111;
        if (symlinks) {
            if (path_link("moved-a/link", "b/from-link") != 0 || at_link(a, "link", b, "follow", 0x40) != 0 ||
                links(new_a) != 3 || !linked(b, "from-link", inode(new_a), 3) || !linked(b, "follow", inode(new_a), 3)) return 112;
            if (at_link(a, "link", b, "no-follow", 0) != -45 || at_link(a, "original", b, "dangling", 0) != -17 ||
                path_link("moved-a/outside", "b/escape") != -13 || path_link("moved-a/dir-link", "b/dir") != -1) return 113;
        }
        if (file_close(new_a) != 0 || file_close(new_b) != 0) return 114;
    }
    if (file_close(original) != 0 || file_close(alias) != 0 || file_close(a) != 0 || file_close(b) != 0) return 115;
    return file_write(1, "hardlinks ok\n", 13) == 13 ? 0 : 116;
}
