extern long file_open(const char*, unsigned, unsigned);
extern long file_write(int, const void*, unsigned long);
extern long file_close(int);
extern long file_dup(int);
extern long file_seek(int, long, int);
extern long file_stat(int, void*);
extern long file_fcntl(int, int, long);
extern long dir_chdir(const char*);
extern long dir_fchdir(int);
extern long dir_stat(const char*, void*);
extern long dir_entries(int, void*, unsigned long, long*);
extern long path_mkdir(const char*, unsigned);
extern long path_rmdir(const char*);

static unsigned char entries[1024];

static unsigned long word(const unsigned char* p, unsigned count) {
    unsigned long value = 0;
    for (unsigned i = 0; i < count; ++i) value |= (unsigned long)p[i] << (i * 8);
    return value;
}

static int equal(const char* a, const char* b) {
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}

static int contains(int directory, const char* name) {
    if (file_seek(directory, 0, 0) != 0) return -1;
    for (;;) {
        long position;
        const long count = dir_entries(directory, entries, sizeof(entries), &position);
        if (count < 0) return -1;
        if (count == 0) return 0;
        unsigned long at = 0;
        while (at < (unsigned long)count) {
            if ((unsigned long)count - at < 22) return -1;
            const unsigned long length = word(entries + at + 16, 2);
            const unsigned long size = word(entries + at + 18, 2);
            if (length == 0 || length > (unsigned long)count - at || 22 + size > length ||
                entries[at + 21 + size] != 0) return -1;
            if (equal((const char*)entries + at + 21, name)) return 1;
            at += length;
        }
    }
}

int main(int argc, char** argv) {
    if (argc != 2 && argc != 3) return 64;
    if (dir_chdir(argv[1]) != 0) return 100;
    if (argc == 3 && argv[2][0] == 'r') {
        if (path_mkdir("must-not-create", 0700) != -30 || path_rmdir("empty") != -30) return 101;
        return file_write(1, "namespace ok\n", 13) == 13 ? 0 : 102;
    }
    const int parent = (int)file_open(".", 0x00100000, 0);
    if (parent < 0) return 103;
    if (path_mkdir("empty", 0700) != -17 || path_mkdir("file", 0700) != -17 ||
        path_mkdir("missing/child", 0700) != -2 || path_mkdir("file/child", 0700) != -20 ||
        path_mkdir("file/", 0700) != -20 || path_mkdir("", 0700) != -2) return 104;
    if (path_rmdir("file") != -20 || path_rmdir("full") != -66 ||
        path_rmdir(".") != -22 || path_rmdir("/") != -16 || path_rmdir("") != -2) return 105;
    if (path_mkdir("newdir/", 0750) != 0 || contains(parent, "newdir") != 1 ||
        path_rmdir("newdir/") != 0 || contains(parent, "newdir") != 0) return 106;
    if (path_mkdir("held", 0700) != 0) return 107;
    const int original = (int)file_open("held", 0x01100000, 0);
    const int held = (int)file_dup(original);
    unsigned char before[144], after[144], replacement[144];
    if (original < 0 || held < 0 || file_close(original) != 0 || file_stat(held, before) != 0) return 108;
    const unsigned long old_inode = word(before + 8, 8);
    if (dir_chdir("held") != 0 || path_rmdir("/work/held") != 0 || dir_stat(".", after) != -2) return 109;
    if (path_mkdir("/work/held", 0700) != 0 || file_open(".", 0x00100000, 0) != -2) return 110;
    char path[1024];
    long position;
    if (file_fcntl(held, 50, (long)path) != -2 || dir_fchdir(held) != -2 ||
        dir_entries(held, entries, sizeof(entries), &position) != -2) return 111;
    if (file_stat(held, after) != 0 || word(after + 8, 8) != old_inode || word(after + 6, 2) != 0 ||
        dir_stat("/work/held", replacement) != 0 || word(replacement + 8, 8) == old_inode) return 112;
    if (dir_fchdir(parent) != 0 || file_close(held) != 0 || path_rmdir("held") != 0 ||
        dir_stat("held", replacement) != -2) return 113;
    if (argc == 3 && argv[2][0] == 'l') {
        if (path_rmdir("dir-link") != -20 || path_mkdir("dir-link/", 0700) != -17 ||
            path_mkdir("dir-link", 0700) != -17 || path_mkdir("dangling-link", 0700) != -17 ||
            path_mkdir("dangling-link/", 0700) != 0 || path_rmdir("dangling-link/") != 0 ||
            path_rmdir("dangling-link") != -20 || path_mkdir("outside/escape", 0700) != -13 ||
            path_rmdir("outside") != -20 || path_rmdir("outside/") != -13 ||
            path_rmdir("file-link/") != -20 || path_mkdir("file-link/", 0700) != -20) return 114;
        if (path_rmdir("dir-link///") != 0 || dir_stat("empty", after) != -2 ||
            path_mkdir("empty", 0700) != 0 || dir_stat("dir-link", after) != 0) return 117;
    }
    if (file_close(parent) != 0) return 115;
    return file_write(1, "namespace ok\n", 13) == 13 ? 0 : 116;
}
