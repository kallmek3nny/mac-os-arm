extern long file_open(const char*, unsigned, unsigned);
extern long file_read(int, void*, unsigned long);
extern long file_write(int, const void*, unsigned long);
extern long file_close(int);
extern long file_dup(int);
extern long file_fcntl(int, int, long);
extern long file_stat(int, void*);
extern long dir_chdir(const char*);
extern long dir_fchdir(int);
extern long dir_stat(const char*, void*);

static int equal(const char* a, const char* b) {
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}

static unsigned long word(const unsigned char* p, unsigned count) {
    unsigned long value = 0;
    for (unsigned i = 0; i < count; ++i) value |= (unsigned long)p[i] << (8 * i);
    return value;
}

// Apple's libc getcwd fast path: open '.', fstat, F_GETPATH, then stat the
// returned path and verify its nonzero device/inode identity.
static int getcwd_like(char* path) {
    const int fd = (int)file_open(".", 0x01000000, 0);
    unsigned char before[144], after[144];
    if (fd < 0 || file_stat(fd, before) != 0 || file_fcntl(fd, 50, (long)path) != 0 ||
        file_close(fd) != 0 || dir_stat(path, after) != 0) return -1;
    if (word(before, 4) == 0 || word(before + 8, 8) == 0 ||
        word(before, 4) != word(after, 4) || word(before + 8, 8) != word(after + 8, 8)) return -1;
    return 0;
}

int main(int argc, char** argv) {
    if (argc != 2 && argc != 3) return 64;
    const int readonly = argc == 3;
    char path[1024];
    if (getcwd_like(path) != 0 || !equal(path, "/")) return 100;
    const int root = (int)file_open("/", 0x01100000, 0); // O_DIRECTORY | O_CLOEXEC
    if (root < 0) return 101;
    const long changed = dir_chdir(argv[1]);
    if (changed < 0) return (int)-changed;
    if (getcwd_like(path) != 0 || !equal(path, "/work")) return 102;
    const int input = (int)file_open("input.bin", 0, 0);
    if (input < 0 || file_open("input.bin", 0x00100000, 0) != -20) return 103;
    if (dir_chdir("input.bin") != -20 || dir_chdir("input.bin/..") != -20 ||
        dir_chdir("missing/..") != -2 || getcwd_like(path) != 0 || !equal(path, "/work")) return 104;
    const int sub = (int)file_open("sub", 0x01100000, 0);
    const int saved = (int)file_dup(sub);
    if (sub < 0 || saved < 0 || file_close(sub) != 0) return 105;
    char byte;
    if (file_read(saved, &byte, 1) != -21 || dir_fchdir(saved) != 0 ||
        getcwd_like(path) != 0 || !equal(path, "/work/sub")) return 106;
    if (dir_fchdir(input) != -20 || file_fcntl(input, 50, (long)path) != 0 ||
        !equal(path, "/work/input.bin")) return 107;
    char data[6] = {0};
    if (file_read(input, data, 5) != 5 || !equal(data, "input") || file_close(input) != 0) return 108;
    const long output = file_open("result.bin", 0x601, 0600); // O_WRONLY | O_CREAT | O_TRUNC
    if (readonly) {
        if (output != -30) return 109;
    } else if (output < 0 || file_write((int)output, "cwd ok\n", 7) != 7 || file_close((int)output) != 0) {
        return 110;
    }
    if (file_open(".", 1, 0) != (readonly ? -30 : -21)) return 111;
    if (dir_chdir("../../..") != 0 || getcwd_like(path) != 0 || !equal(path, "/") ||
        dir_fchdir(saved) != 0 || getcwd_like(path) != 0 || !equal(path, "/work/sub")) return 112;
    if (file_close(saved) != 0 || dir_fchdir(saved) != -9 || dir_fchdir(root) != 0 || file_close(root) != 0) return 113;
    if (getcwd_like(path) != 0 || !equal(path, "/")) return 114;
    return file_write(1, "cwd ok\n", 7) == 7 ? 0 : 115;
}
