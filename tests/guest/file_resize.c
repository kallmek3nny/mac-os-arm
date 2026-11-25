extern long file_open(const char*, unsigned, unsigned);
extern long file_close(int);
extern long file_dup(int);
extern long file_read(int, void*, unsigned long);
extern long file_write(int, const void*, unsigned long);
extern long file_pread(int, void*, unsigned long, long);
extern long file_pwrite(int, const void*, unsigned long, long);
extern long file_seek(int, long, int);
extern long file_stat(int, void*);
extern long dir_chdir(const char*);
extern long path_rename(const char*, const char*);
extern long path_unlink(const char*);
extern long path_truncate(const char*, long);
extern long file_truncate(int, long);

static unsigned long word(const unsigned char* p, unsigned n) {
    unsigned long value = 0;
    for (unsigned i = 0; i < n; ++i) value |= (unsigned long)p[i] << (8 * i);
    return value;
}
static long size(int fd) {
    unsigned char stat[144];
    return file_stat(fd, stat) == 0 ? (long)word(stat + 96, 8) : -1;
}
static int zeros(const char* bytes, unsigned long count) {
    for (unsigned long i = 0; i < count; ++i) if (bytes[i] != 0) return 0;
    return 1;
}
static int data_is(int fd, const char* expected, unsigned long count) {
    char bytes[32];
    if (count > sizeof(bytes) || file_pread(fd, bytes, count, 0) != (long)count) return 0;
    for (unsigned long i = 0; i < count; ++i) if (bytes[i] != expected[i]) return 0;
    return 1;
}

int main(int argc, char** argv) {
    if (argc != 3 && argc != 4) return 64;
    if (dir_chdir(argv[1]) != 0) return 100;
    const int readonly = (int)file_open("file", 0, 0);
    if (readonly < 0 || file_truncate(readonly, 0) != -22 || file_truncate(-1, -1) != -22 ||
        file_truncate(-1, 0) != -9 || path_truncate(0, -1) != -22) return 101;
    if (argv[2][0] == 'r') {
        if (path_truncate("file", 3) != -30 || size(readonly) != 10 || !data_is(readonly, "abcdefghij", 10) ||
            file_close(readonly) != 0) return 102;
        return file_write(1, "resize ok\n", 10) == 10 ? 0 : 103;
    }
    const int file = (int)file_open("file", 2, 0);
    const int duplicate = (int)file_dup(file);
    char bytes[32];
    if (file < 0 || duplicate < 0 || file_read(file, bytes, 2) != 2 || bytes[0] != 'a' || bytes[1] != 'b' ||
        file_read(readonly, bytes, 3) != 3 || bytes[0] != 'a' || bytes[2] != 'c') return 104;
    if (file_pwrite(file, "XY", 2, 3) != 2 || file_read(readonly, bytes, 2) != 2 ||
        bytes[0] != 'X' || bytes[1] != 'Y' || file_pwrite(file, "de", 2, 3) != 2 ||
        file_seek(readonly, 3, 0) != 3) return 119;
    if (file_truncate(duplicate, 5) != 0 || size(file) != 5 || file_seek(file, 0, 1) != 2 ||
        file_seek(readonly, 0, 1) != 3 || file_read(readonly, bytes, 8) != 2 || bytes[0] != 'd' || bytes[1] != 'e' ||
        file_read(readonly, bytes, 1) != 0) return 105;
    if (file_truncate(file, 12) != 0 || size(readonly) != 12 || file_read(readonly, bytes, 7) != 7 || !zeros(bytes, 7)) return 106;
    if (file_read(duplicate, bytes, 10) != 10 || bytes[0] != 'c' || bytes[2] != 'e' || !zeros(bytes + 3, 7)) return 107;
    if (file_seek(file, 20, 0) != 20 || file_truncate(file, 4) != 0 || file_seek(duplicate, 0, 1) != 20 ||
        file_write(duplicate, "Z", 1) != 1 || size(file) != 21 || file_pread(file, bytes, 21, 0) != 21 ||
        bytes[0] != 'a' || bytes[3] != 'd' || !zeros(bytes + 4, 16) || bytes[20] != 'Z') return 108;
    if (file_seek(readonly, 1, 0) != 1 || file_read(readonly, bytes, 1) != 1 || bytes[0] != 'b' ||
        path_truncate("file", 3) != 0 || file_seek(file, 0, 1) != 21 || file_read(readonly, bytes, 8) != 1 ||
        bytes[0] != 'c') return 109;
    if (path_truncate("file", 8) != 0 || file_pread(file, bytes, 8, 0) != 8 || bytes[0] != 'a' || bytes[2] != 'c' ||
        !zeros(bytes + 3, 5) || file_seek(file, 0, 1) != 21) return 110;
    const int append = (int)file_open("file", 9, 0);
    if (append < 0 || file_truncate(append, 2) != 0 || file_write(append, "+", 1) != 1 ||
        !data_is(file, "ab+", 3) || size(file) != 3 || path_truncate("missing", 0) != -2 ||
        path_truncate("directory", 0) != -21) return 111;
    if (path_rename("/work/sub", "/work/moved") != 0 || file_truncate(file, 6) != 0 ||
        file_pread(file, bytes, 6, 0) != 6 || bytes[2] != '+' || !zeros(bytes + 3, 3)) return 112;
    if (file_seek(readonly, 0, 0) != 0 || file_read(readonly, bytes, 1) != 1 || bytes[0] != 'a') return 120;
    const int truncating = (int)file_open("file", 0x0401, 0);
    if (truncating < 0 || file_close(truncating) != 0 || file_read(readonly, bytes, 1) != 0 ||
        file_truncate(file, 6) != 0 || file_read(readonly, bytes, 5) != 5 || !zeros(bytes, 5) ||
        file_pwrite(file, "ab+", 3, 0) != 3) return 120;
    if (path_unlink("file") != 0) return 113;
    const int replacement = (int)file_open("file", 0x0a02, 0600);
    if (replacement < 0 || file_write(replacement, "newfile", 7) != 7 || file_truncate(file, 1) != 0 ||
        !data_is(file, "a", 1) || !data_is(replacement, "newfile", 7) || file_seek(file, 0, 1) != 21) return 114;
    if (file_write(append, "?", 1) != 1 || !data_is(file, "a?", 2) || size(replacement) != 7) return 115;
    if (argc == 3) {
        if (path_truncate("link", 4) != 0 || !data_is(replacement, "newf", 4) || size(replacement) != 4 ||
            path_truncate("outside/secret", 0) != -13) return 116;
    }
    if (file_close(file) != 0 || file_close(duplicate) != 0 || file_close(readonly) != 0 ||
        file_close(append) != 0 || file_close(replacement) != 0) return 117;
    return file_write(1, "resize ok\n", 10) == 10 ? 0 : 118;
}
