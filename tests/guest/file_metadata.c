extern long file_open(const char*, unsigned, unsigned);
extern long at_open(int, const char*, unsigned, unsigned);
extern long file_close(int);
extern long file_write(int, const void*, unsigned long);
extern long file_seek(int, long, int);
extern long file_stat(int, void*);
extern long dir_stat(const char*, void*);
extern long at_stat(int, const char*, void*, unsigned);
extern long path_lstat(const char*, void*);
extern long dir_chdir(const char*);
extern long path_rename(const char*, const char*);
extern long path_unlink(const char*);
extern long at_mkdir(int, const char*, unsigned);
extern long at_unlink(int, const char*, unsigned);
extern long path_access(const char*, unsigned);
extern long at_access(int, const char*, unsigned, unsigned);
extern long path_utimes(const char*, const void*);
extern long file_utimes(int, const void*);

struct timeval64 { long seconds; int microseconds; unsigned padding; };
_Static_assert(sizeof(struct timeval64) == 16, "Darwin LP64 timeval");
static int equal(const char* a, const char* b) {
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}
static unsigned long word(const unsigned char* p, unsigned n) {
    unsigned long value = 0;
    for (unsigned i = 0; i < n; ++i) value |= (unsigned long)p[i] << (8 * i);
    return value;
}
static int times_match(const unsigned char* stat, const struct timeval64* t) {
    return (long)word(stat + 32, 8) == t[0].seconds && word(stat + 40, 8) == (unsigned long)t[0].microseconds * 1000 &&
           (long)word(stat + 48, 8) == t[1].seconds && word(stat + 56, 8) == (unsigned long)t[1].microseconds * 1000;
}
static int fd_times(int fd, const struct timeval64* t, unsigned char* stat) {
    return file_stat(fd, stat) == 0 && times_match(stat, t);
}
static const struct timeval64 initial[2] = {{1500000222, 123456, 0}, {1600000111, 456789, 0}};
static const struct timeval64 first[2] = {{-123456789, 654321, 0xfefefefe}, {4294967307L, 123456, 0xfefefefe}};
static const struct timeval64 second[2] = {{-1, 999999, 0xabababab}, {2147483653L, 765432, 0xabababab}};
static const struct timeval64 retained[2] = {{1111111111, 222333, 0}, {2222222222L, 333444, 0}};
static const struct timeval64 replacement[2] = {{1333333333, 444555, 0}, {2333333333L, 555666, 0}};
static const struct timeval64 directory[2] = {{1222222222, 666777, 0}, {2444444444L, 777888, 0}};

static int access_checks(int fd, int dir, int writable, int locked_write, int links) {
    if (path_access("/work/dir/data", 0) != 0 || path_access("/work/dir/data", 5) != 0 ||
        path_access("/work/dir", 5) != 0 || path_access("/work/dir/data", 0x80000008U) != 0 ||
        path_access("/work/absent", 2) != -2 || path_access("/work/dir/data/child", 0) != -20) return 101;
    const int write_error = writable ? 0 : -30;
    const int locked_error = writable ? (locked_write ? 0 : -13) : -30;
    if (path_access("/work/dir/data", 6) != write_error || path_access("/work/locked", 2) != locked_error ||
        at_access(dir, "data", 4, 0x10) != 0 || at_access(-99, "/work/dir/data", 4, 0) != 0 ||
        at_access(-99, "data", 0, 0) != -9 || at_access(fd, "data", 0, 0) != -20 ||
        at_access(dir, "", 0, 0) != -2 || at_access(-99, (void*)1, 0, 0x40) != -22 ||
        path_access((void*)1, 0) != -14 || path_access("/work/dir/data", 0x200) != -45 ||
        at_access(dir, "data", 0, 0x2000) != -45) return 102;
    if (dir_chdir("/work") != 0 || path_access("dir/data", 4) != 0 || at_access(-2, "dir/data", 4, 0) != 0 ||
        dir_chdir("/") != 0) return 103;
    if (links && (path_access("/work/link", 4) != 0 || path_access("/work/dangling", 0) != -2 ||
        at_access(dir, "../dangling", 0, 0x20) != 0 || path_access("/work/cycle", 0) != -62 ||
        at_access(dir, "../cycle", 0, 0x20) != 0 || path_access("/work/outside", 0) != -13 ||
        at_access(dir, "../outside", 0, 0x20) != 0 || at_access(dir, "../link", 0, 0x800) != -62 ||
        at_access(dir, "../dir-link/data", 4, 0x20) != 0 || at_access(dir, "../dir-link/data", 4, 0x800) != -62)) return 104;
    return 0;
}

static int writable_checks(const char* path, int fd, int dir, int links, int windows) {
    unsigned char stat[144], named[144], link_before[144], link_after[144];
    if (file_stat(fd, stat) != 0 || file_seek(fd, 9, 0) != 9) return 120;
    const unsigned long birth_seconds = word(stat + 80, 8), birth_nanos = word(stat + 88, 8);
    if (links && path_lstat("/work/link", link_before) != 0) return 121;
    if (path_utimes(links ? "/work/link" : path, first) != 0 || !fd_times(fd, first, stat) ||
        dir_stat("/work/alias", named) != 0 || !times_match(named, first) ||
        at_stat(dir, "data", named, 0) != 0 || !times_match(named, first) ||
        word(stat + 80, 8) != birth_seconds || word(stat + 88, 8) != birth_nanos) return 122;
    if (links && (path_lstat("/work/link", link_after) != 0 ||
        word(link_before + 48, 8) != word(link_after + 48, 8) || word(link_before + 56, 8) != word(link_after + 56, 8))) return 123;
    if (file_utimes(fd, second) != 0 || !fd_times(fd, second, stat) || file_seek(fd, 0, 1) != 9) return 124;
    if (windows) {
        const struct timeval64 out_of_range[2] = {{1, 0, 0}, {0x7fffffffffffffffL, 0, 0}};
        if (file_utimes(fd, out_of_range) != -22 || !fd_times(fd, second, stat)) return 125;
    }
    if (dir_chdir("/work/dir") != 0 || path_rename("/work/dir", "/work/moved") != 0 ||
        path_access("data", 4) != 0 || at_access(dir, "data", 4, 0) != 0 || dir_chdir("/") != 0 ||
        file_utimes(fd, first) != 0 || !fd_times(fd, first, stat)) return 126;
    if (path_unlink("/work/moved/data") != 0 || path_unlink("/work/alias") != 0) return 127;
    const int fresh = (int)at_open(dir, "data", 0x0a02, 0600);
    if (fresh < 0 || file_write(fresh, "replacement", 11) != 11 ||
        path_utimes("/work/moved/data", replacement) != 0 || !fd_times(fresh, replacement, named)) return 128;
    if (file_utimes(fd, retained) != 0 || !fd_times(fd, retained, stat) || word(stat + 6, 2) != 0 ||
        !fd_times(fresh, replacement, named) || word(stat + 8, 8) == word(named + 8, 8) || file_seek(fd, 0, 1) != 9) return 129;
    if (at_mkdir(dir, "empty", 0700) != 0) return 130;
    const int removed = (int)at_open(dir, "empty", 0x100000, 0);
    unsigned char old_dir[144];
    if (removed < 0 || file_utimes(removed, second) != 0 || at_unlink(dir, "empty", 0x80) != 0 ||
        at_mkdir(dir, "empty", 0700) != 0 || file_utimes(removed, retained) != -2 ||
        at_access(removed, ".", 0, 0) != -2 || !fd_times(removed, second, old_dir) ||
        at_unlink(dir, "empty", 0x80) != 0 || file_close(removed) != 0) return 131;
    unsigned char dir_stat_record[144];
    if (file_utimes(dir, directory) != 0 || !fd_times(dir, directory, dir_stat_record) ||
        file_write(1, stat, 144) != 144 || file_write(1, named, 144) != 144 ||
        file_write(1, dir_stat_record, 144) != 144 || file_close(fresh) != 0) return 132;
    return 0;
}

int main(int argc, char** argv) {
    if (argc != 6) return 64;
    const int writable = !equal(argv[2], "read"), links = equal(argv[4], "links");
    const int fd = (int)file_open(argv[1], 0, 0);
    const int dir = (int)file_open("/work/dir", 0x100000, 0);
    if (fd < 0 || dir < 0) return 100;
    unsigned char stat[144], directory_stat[144];
    if (!fd_times(fd, initial, stat) || dir_stat(argv[1], stat) != 0 || !times_match(stat, initial) ||
        file_stat(dir, directory_stat) != 0) return 105;
    if (path_utimes("/work/absent", (void*)1) != -2 || path_utimes(argv[1], (void*)1) != -14 ||
        file_utimes(-1, (void*)1) != -14 || file_utimes(-1, first) != -9 || path_utimes((void*)1, first) != -14) return 106;
    const struct timeval64 invalid[2] = {{1, 0, 0}, {2, -1, 0}};
    if (file_utimes(fd, invalid) != -22 || path_utimes(argv[1], invalid) != -22 || !fd_times(fd, initial, stat)) return 107;
    const int access_result = access_checks(fd, dir, writable, argv[3][0] == '1', links);
    if (access_result != 0) return access_result;
    if (equal(argv[2], "write")) {
        const int result = writable_checks(argv[1], fd, dir, links, equal(argv[5], "windows"));
        if (result != 0) return result;
    } else {
        if (writable) {
            if (!equal(argv[2], "now") || file_utimes(fd, 0) != 0 || path_utimes("/work/dir", 0) != 0 ||
                file_stat(fd, stat) != 0 || file_stat(dir, directory_stat) != 0 ||
                word(stat + 32, 8) != word(stat + 48, 8) || word(stat + 40, 8) != word(stat + 56, 8)) return 108;
        } else if (path_utimes(argv[1], first) != -30 || file_utimes(fd, first) != -30 ||
                   file_utimes(dir, 0) != -30 || !fd_times(fd, initial, stat)) return 109;
        if (file_write(1, stat, 144) != 144 || file_write(1, directory_stat, 144) != 144) return 110;
    }
    return file_close(fd) == 0 && file_close(dir) == 0 ? 0 : 111;
}
