extern long file_open(const char*, unsigned, unsigned);
extern long file_close(int);
extern long file_dup(int);
extern long file_write(int, const void*, unsigned long);
extern long file_read(int, void*, unsigned long);
extern long file_pread(int, void*, unsigned long, long);
extern long file_stat(int, void*);
extern long file_fcntl(int, int, long);
extern long dir_chdir(const char*);
extern long dir_stat(const char*, void*);
extern long at_open(int, const char*, unsigned, unsigned);
extern long at_open_nocancel(int, const char*, unsigned, unsigned);
extern long at_stat(int, const char*, void*, unsigned);
extern long at_readlink(int, const char*, void*, unsigned long);
extern long at_mkdir(int, const char*, unsigned);
extern long at_unlink(int, const char*, unsigned);
extern long at_rename(int, const char*, int, const char*);

static unsigned long word(const unsigned char* p, unsigned n) {
    unsigned long value = 0;
    for (unsigned i = 0; i < n; ++i) value |= (unsigned long)p[i] << (8 * i);
    return value;
}
static int equal(const char* a, const char* b) {
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}
static int data_is(int fd, const char* expected, unsigned long length) {
    char bytes[32];
    if (fd < 0 || length >= sizeof(bytes) || file_pread(fd, bytes, length, 0) != (long)length) return 0;
    bytes[length] = 0;
    return equal(bytes, expected);
}
static int opened_data(int dir, const char* path, const char* expected, unsigned long length) {
    const int fd = (int)at_open(dir, path, 0, 0);
    return data_is(fd, expected, length) && file_close(fd) == 0;
}
static unsigned long inode_at(int dir, const char* path, unsigned flags) {
    unsigned char stat[144];
    return at_stat(dir, path, stat, flags) == 0 ? word(stat + 8, 8) : 0;
}
static int fd_path_is(int fd, const char* expected) {
    char path[1024];
    return file_fcntl(fd, 50, (long)path) == 0 && equal(path, expected);
}

int main(int argc, char** argv) {
    if (argc != 3 && argc != 4) return 64;
    const int writable = argv[2][0] == 'w';
    const int symlinks = argc == 3;
    if (dir_chdir(argv[1]) != 0) return 100;
    const int work = (int)file_open("/work", 0x00100000, 0);
    const int a = (int)at_open(work, "a", 0x01100000, 0);
    const int b = (int)at_open_nocancel(work, "b", 0x00100000, 0);
    const int duplicate_a = (int)file_dup(a);
    const int input = (int)at_open(a, "input", 0, 0);
    if (work < 0 || a < 0 || b < 0 || duplicate_a < 0 || input < 0) return 101;
    unsigned char initial_cwd[144], stat[144], by_fd[144];
    if (dir_stat(".", initial_cwd) != 0 || at_stat(a, "input", stat, 0) != 0 || file_stat(input, by_fd) != 0 ||
        word(stat + 8, 8) != word(by_fd + 8, 8) || word(stat + 96, 8) != 5) return 102;
    const unsigned long input_id = word(stat + 8, 8), cwd_id = word(initial_cwd + 8, 8);
    if (!opened_data(a, "input", "alpha", 5) || !opened_data(b, "input", "beta", 4) ||
        !opened_data(-2, "../a/input", "alpha", 5) || !opened_data(-99, "/work/a/input", "alpha", 5) ||
        !opened_data(input, "/work/b/input", "beta", 4)) return 103;
    if (at_open(input, "input", 0, 0) != -20 || at_open(9999, "input", 0, 0) != -9 ||
        at_stat(input, "input", stat, 0) != -20 || at_stat(9999, "input", stat, 0) != -9) return 104;
    if (inode_at(-99, "/work/a/input", 0) != input_id || inode_at(input, 0, 0x400) != input_id ||
        inode_at(input, 0, 0x420) != input_id || at_stat(-2, 0, stat, 0x400) != -9) return 105;
    if (at_stat(-99, 0, stat, 1) != -22 || at_unlink(-99, 0, 1) != -22 ||
        at_readlink(-99, 0, 0, 1UL << 40) != -22) return 106;
    const int sub = (int)at_open(a, "sub", 0x00100000, 0);
    if (sub < 0 || !opened_data(sub, "../input", "alpha", 5) || file_close(sub) != 0) return 107;
    char bytes[16];
    if (symlinks) {
        bytes[5] = 'Z';
        if (at_readlink(a, "link", bytes, 0x7fffffffUL) != 5 || bytes[5] != 'Z') return 108;
        bytes[5] = 0;
        if (!equal(bytes, "input") || at_readlink(-99, "/work/a/link", 0, 0) != 0 ||
            inode_at(a, "link", 0) != input_id || !inode_at(a, "link", 0x20) ||
            inode_at(a, "link", 0x20) == input_id) return 109;
        if (at_stat(a, "dangling", stat, 0x20) != 0 || (word(stat + 4, 2) & 0170000) != 0120000 ||
            at_stat(a, "dangling", stat, 0) != -2 || at_open(a, "outside/secret", 0, 0) != -13 ||
            at_stat(a, "outside", stat, 0x20) != 0) return 110;
    }
    if (!writable) {
        if (at_mkdir(a, "made", 0700) != -30 || at_unlink(a, "input", 0) != -30 ||
            at_unlink(a, "sub", 0x80) != -30 || at_rename(a, "input", b, "replaced") != -30 ||
            at_open(a, "new", 0x202, 0600) != -30) return 111;
    } else {
        if (at_mkdir(a, "made", 0750) != 0 || at_mkdir(a, "missing/child", 0700) != -2) return 112;
        const int made = (int)at_open(duplicate_a, "made", 0x00100000, 0);
        const unsigned long made_id = inode_at(made, 0, 0x400);
        const int created = (int)at_open_nocancel(made, "item", 0x0a02, 0600);
        const int old_target = (int)at_open(b, "replaced", 0, 0);
        if (made < 0 || !made_id || created < 0 || old_target < 0 || file_write(created, "created", 7) != 7 ||
            at_open(made, "item", 0x0a02, 0600) != -17 || at_unlink(a, "made", 0x80) != -66) return 113;
        const unsigned long created_id = inode_at(created, 0, 0x400);
        if (!created_id || at_rename(made, "item", b, "replaced") != 0 ||
            inode_at(b, "replaced", 0) != created_id || !fd_path_is(created, "/work/b/replaced") ||
            !data_is(old_target, "prior", 5) || at_stat(old_target, 0, stat, 0x400) != 0 || word(stat + 6, 2) != 0) return 114;
        if (at_unlink(a, "made", 0) != -1 || at_unlink(a, "input", 0x80) != -20 ||
            at_unlink(a, "made", 0x80) != 0 || at_open(made, "child", 0x202, 0600) != -2 ||
            at_mkdir(a, "made", 0700) != 0 || at_mkdir(made, "wrong", 0700) != -2) return 115;
        const int fresh_dir = (int)at_open(a, "made", 0x00100000, 0);
        if (fresh_dir < 0 || inode_at(fresh_dir, 0, 0x400) == made_id ||
            at_stat(made, 0, stat, 0x400) != 0 || word(stat + 6, 2) != 0 ||
            !opened_data(made, "/work/b/input", "beta", 4)) return 116;
        if (at_mkdir(made, "/work/a/absolute-child", 0700) != 0 ||
            at_unlink(-99, "/work/a/absolute-child", 0x80) != 0) return 117;
        if (file_read(input, bytes, 1) != 1 || bytes[0] != 'a' || at_rename(work, "a", work, "moved-a") != 0 ||
            !opened_data(duplicate_a, "input", "alpha", 5) || inode_at(a, "input", 0) != input_id ||
            !fd_path_is(input, "/work/moved-a/input") || !fd_path_is(fresh_dir, "/work/moved-a/made")) return 118;
        if (at_rename(-99, "/work/moved-a/made", -99, "/work/b/moved-dir") != 0 ||
            !fd_path_is(fresh_dir, "/work/b/moved-dir") || at_unlink(b, "moved-dir", 0x80) != 0 ||
            at_stat(fresh_dir, ".", stat, 0) != -2 || at_open(made, ".", 0, 0) != -2) return 119;
        if (symlinks) {
            if (at_unlink(a, "dirlink", 0x80) != -20 || at_readlink(a, "link", bytes, 2) != 2 ||
                bytes[0] != 'i' || bytes[1] != 'n' || at_unlink(a, "link", 0) != 0 ||
                at_unlink(a, "outside", 0) != 0 || !opened_data(a, "input", "alpha", 5)) return 120;
        }
        if (at_unlink(b, "replaced", 0) != 0 || !data_is(created, "created", 7) ||
            at_stat(created, 0, stat, 0x400) != 0 || word(stat + 6, 2) != 0) return 121;
        const int replacement = (int)at_open(b, "replaced", 0x0a02, 0600);
        if (replacement < 0 || inode_at(replacement, 0, 0x400) == created_id || file_write(replacement, "new", 3) != 3 ||
            file_close(replacement) != 0 || file_close(created) != 0 || file_close(old_target) != 0 ||
            file_close(made) != 0 || file_close(fresh_dir) != 0) return 122;
    }
    if (dir_stat(".", stat) != 0 || word(stat + 8, 8) != cwd_id || !opened_data(-2, "../b/input", "beta", 4)) return 123;
    if (file_close(input) != 0 || file_close(a) != 0 || file_close(duplicate_a) != 0 || file_close(b) != 0 || file_close(work) != 0) return 124;
    return file_write(1, "at filesystem ok\n", 17) == 17 ? 0 : 125;
}
