extern long file_open(const char*, unsigned, unsigned);
extern long file_close(int);
extern long file_write(int, const void*, unsigned long);
extern long file_pread(int, void*, unsigned long, long);
extern long dir_chdir(const char*);
extern long dir_stat(const char*, void*);
extern long path_lstat(const char*, void*);
extern long path_readlink(const char*, void*, int);
extern long path_rename(const char*, const char*);
extern long path_link(const char*, const char*);
extern long at_open(int, const char*, unsigned, unsigned);
extern long at_mkdir(int, const char*, unsigned);
extern long at_unlink(int, const char*, unsigned);
extern long path_symlink(const char*, const char*);
extern long at_symlink(const char*, int, const char*);

static int equal(const char* a, const char* b) {
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}
static int link_text_is(const char* name, const char* expected) {
    char text[1200];
    const long size = path_readlink(name, text, sizeof(text) - 1);
    if (size < 0) return 0;
    text[size] = 0;
    return equal(text, expected);
}
static int data_is(const char* path, const char* expected, unsigned long length) {
    const int fd = (int)file_open(path, 0, 0);
    char bytes[32];
    if (fd < 0 || length >= sizeof(bytes) || file_pread(fd, bytes, length, 0) != (long)length) return 0;
    bytes[length] = 0;
    return file_close(fd) == 0 && equal(bytes, expected);
}
static void chain_name(char* out, unsigned number) {
    out[0] = 'c'; out[1] = 'h'; out[2] = 'a'; out[3] = 'i'; out[4] = 'n';
    out[5] = (char)('0' + number / 10); out[6] = (char)('0' + number % 10); out[7] = 0;
}

int main(int argc, char** argv) {
    if (argc != 3 || dir_chdir(argv[1]) != 0) return 100;
    const int work = (int)file_open(".", 0x00100000, 0);
    const int a = (int)at_open(work, "a", 0x00100000, 0);
    if (work < 0 || a < 0) return 101;
    if (argv[2][0] != 'w') {
        const long error = argv[2][0] == 'r' ? -30 : -1;
        if (path_symlink("target", "file-link") != error || at_symlink("../target", a, "relative") != error) return 102;
        if (file_close(a) != 0 || file_close(work) != 0) return 103;
        return file_write(1, "symlink creation ok\n", 20) == 20 ? 0 : 104;
    }
    if (path_symlink("target", "file-link") != 0 || !link_text_is("file-link", "target") || !data_is("file-link", "payload", 7) ||
        path_symlink("/work/target", "abs-link") != 0 || !link_text_is("abs-link", "/work/target")) return 105;
    if (dir_chdir("b") != 0 || at_symlink("../target", a, "relative") != 0 || !data_is("../a/relative", "payload", 7) ||
        at_symlink("/work/target", -99, "/work/absolute-at") != 0 || dir_chdir("..") != 0) return 106;
    if (path_symlink("made-file", "dangling-file") != 0 || file_open("dangling-file", 0, 0) != -2 ||
        file_open("dangling-file", 0x0a02, 0600) != -17) return 107;
    unsigned char status[144];
    if (dir_stat("made-file", status) != -2) return 108;
    const int created = (int)file_open("dangling-file", 0x0202, 0600);
    if (created < 0 || file_write(created, "made", 4) != 4 || file_close(created) != 0 ||
        !link_text_is("dangling-file", "made-file") || !data_is("made-file", "made", 4)) return 109;
    if (path_symlink("future-dir", "dangling-dir") != 0 || at_mkdir(work, "future-dir", 0700) != 0) return 110;
    const int future = (int)file_open("dangling-dir", 0x00100000, 0);
    const int child = (int)at_open(future, "child", 0x0a02, 0600);
    if (future < 0 || child < 0 || file_write(child, "child", 5) != 5 || file_close(child) != 0 || file_close(future) != 0 ||
        !data_is("dangling-dir/child", "child", 5) || dir_chdir("dangling-dir") != 0 || dir_chdir("..") != 0) return 111;
    if (path_symlink("made-dir", "mkdir-link") != 0 || at_mkdir(work, "mkdir-link/", 0700) != 0 ||
        at_unlink(work, "mkdir-link/", 0x80) != 0 || !link_text_is("mkdir-link", "made-dir")) return 112;
    if (path_symlink("./target", "dot-link") != 0 || !link_text_is("dot-link", "./target") ||
        path_symlink("future-dir//../target", "verbatim") != 0 || !link_text_is("verbatim", "future-dir//../target") ||
        !data_is("verbatim", "payload", 7)) return 113;
    if (path_symlink("caf\xc3\xa9", "unicode-link") != 0 || !link_text_is("unicode-link", "caf\xc3\xa9") ||
        !data_is("unicode-link", "unicode", 7)) return 114;
    char previous[8], next[8];
    chain_name(previous, 0);
    if (path_symlink("target", previous) != 0) return 115;
    for (unsigned i = 1; i <= 32; ++i) {
        chain_name(next, i);
        if (path_symlink(previous, next) != 0) return 116;
        for (unsigned j = 0; j < sizeof(previous); ++j) previous[j] = next[j];
    }
    chain_name(next, 31);
    if (!data_is(next, "payload", 7) || file_open(previous, 0, 0) != -62 ||
        path_symlink("cycle", "cycle") != 0 || file_open("cycle", 0, 0) != -62) return 117;
    char long_target[1024];
    for (unsigned i = 0; i < 1023; ++i) long_target[i] = i % 2 ? '/' : 'p';
    long_target[1023] = 0;
    if (path_symlink(long_target, "long-link") != 0 || file_open("long-link/x", 0, 0) != -63) return 118;
    if (path_rename("abs-link", "b/abs-link") != 0 || !link_text_is("b/abs-link", "/work/target") ||
        !data_is("b/abs-link", "payload", 7) || path_rename("file-link", "b/file-link") != 0 ||
        !data_is("b/file-link", "other", 5) || path_link("b/abs-link", "hard-from-link") != 0) return 119;
    if (path_symlink("../../outside", "escape") != 0 || file_open("escape", 0, 0) != -13 ||
        path_symlink("/../escape", "bad-absolute") != -13 || at_symlink("target", -99, "bad-fd") != -9 ||
        path_symlink("target", "cycle") != -17 || path_symlink("target", "target") != -17 ||
        path_symlink("target", "missing/link") != -2) return 120;
    if (path_lstat("mkdir-link", status) != 0 || file_close(a) != 0 || file_close(work) != 0) return 121;
    return file_write(1, "symlink creation ok\n", 20) == 20 ? 0 : 122;
}
