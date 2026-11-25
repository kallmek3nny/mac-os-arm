extern long file_open(const char*, unsigned, unsigned);
extern long file_read(int, void*, unsigned long);
extern long file_write(int, const void*, unsigned long);
extern long file_pread(int, void*, unsigned long, long);
extern long file_pwrite(int, const void*, unsigned long, long);
extern long file_sync(int);
extern long file_close(int);
extern long file_dup(int);
extern long file_seek(int, long, int);
extern long file_stat(int, void*);
extern long file_fcntl(int, int, long);
extern long dir_chdir(const char*);
extern long dir_stat(const char*, void*);
extern long dir_entries(int, void*, unsigned long, long*);
extern long path_unlink(const char*);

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

/* Zero means absent; all-ones means an invalid listing. */
static unsigned long listed_inode(int directory, const char* name) {
    if (file_seek(directory, 0, 0) != 0) return ~0UL;
    for (;;) {
        long position;
        const long count = dir_entries(directory, entries, sizeof(entries), &position);
        if (count < 0) return ~0UL;
        if (count == 0) return 0;
        unsigned long at = 0;
        while (at < (unsigned long)count) {
            if ((unsigned long)count - at < 22) return ~0UL;
            const unsigned long length = word(entries + at + 16, 2);
            const unsigned long size = word(entries + at + 18, 2);
            if (length == 0 || length > (unsigned long)count - at || 22 + size > length ||
                entries[at + 21 + size] != 0) return ~0UL;
            if (equal((const char*)entries + at + 21, name)) return word(entries + at, 8);
            at += length;
        }
    }
}

int main(int argc, char** argv) {
    if (argc != 2 && argc != 3) return 64;
    if (dir_chdir(argv[1]) != 0) return 100;
    if (argc == 3 && argv[2][0] == 'r') {
        if (path_unlink("victim") != -30 || path_unlink("readonly") != -30) return 101;
        return file_write(1, "unlink ok\n", 10) == 10 ? 0 : 102;
    }
    if (path_unlink("") != -2 || path_unlink("missing") != -2 || path_unlink("dir") != -1 ||
        path_unlink("dir/") != -1 || path_unlink(".") != -1 || path_unlink("/") != -16 ||
        path_unlink("victim/") != -20) return 103;

    const int parent = (int)file_open(".", 0x00100000, 0);
    const int original = (int)file_open("victim", 0x01000002, 0);
    const int duplicate = (int)file_dup(original);
    const int independent = (int)file_open("victim", 0, 0);
    unsigned char before[144], status[144];
    char bytes[16], path[1024];
    if (parent < 0 || original < 0 || duplicate < 0 || independent < 0 ||
        file_stat(original, before) != 0) return 104;
    const unsigned long old_inode = word(before + 8, 8);
    if (old_inode == 0 || listed_inode(parent, "victim") != old_inode ||
        file_read(original, bytes, 2) != 2 || bytes[0] != 'o' || bytes[1] != 'r') return 105;
    if (path_unlink("victim") != 0 || dir_stat("victim", status) != -2 ||
        listed_inode(parent, "victim") != 0 || file_open("victim", 0, 0) != -2) return 106;
    if (file_stat(duplicate, status) != 0 || word(status + 8, 8) != old_inode || word(status + 6, 2) != 0 ||
        file_fcntl(duplicate, 50, (long)path) != -2) return 107;
    if (file_stat(independent, status) != 0 || word(status + 8, 8) != old_inode || word(status + 6, 2) != 0 ||
        file_fcntl(independent, 50, (long)path) != -2) return 108;
    if (file_read(duplicate, bytes, 3) != 3 || bytes[0] != 'i' || bytes[1] != 'g' || bytes[2] != 'i' ||
        file_seek(original, 0, 1) != 5) return 109;

    const int replacement = (int)file_open("victim", 0x0a02, 0600);
    if (replacement < 0 || file_write(replacement, "new", 3) != 3 || file_stat(replacement, status) != 0) return 110;
    const unsigned long new_inode = word(status + 8, 8);
    if (new_inode == 0 || new_inode == old_inode || word(status + 6, 2) != 1 ||
        listed_inode(parent, "victim") != new_inode) return 111;
    if (file_pwrite(original, "OLD", 3, 0) != 3 || file_seek(duplicate, 0, 1) != 5 || file_sync(original) != 0) return 112;
    if (file_seek(independent, 0, 0) != 0 || file_read(independent, bytes, 8) != 8) return 113;
    bytes[8] = 0;
    if (!equal(bytes, "OLDginal")) return 114;
    if (file_pread(replacement, bytes, 3, 0) != 3) return 115;
    bytes[3] = 0;
    if (!equal(bytes, "new") || file_fcntl(replacement, 50, (long)path) != 0 ||
        !equal(path, "/work/victim")) return 116;
    if (file_close(original) != 0 || file_read(duplicate, bytes, 3) != 3) return 117;
    bytes[3] = 0;
    if (!equal(bytes, "nal") || file_close(duplicate) != 0 || file_stat(independent, status) != 0 ||
        word(status + 8, 8) != old_inode || word(status + 96, 8) != 8 || file_close(independent) != 0) return 118;
    if (path_unlink("readonly") != 0 || path_unlink("readonly") != -2 || listed_inode(parent, "readonly") != 0) return 119;

    if (argc == 3 && argv[2][0] == 'l') {
        const int through_link = (int)file_open("target-link", 0, 0);
        if (through_link < 0 || path_unlink("target-link/") != -20 || path_unlink("dir-link/") != -1 ||
            path_unlink("dangling-link/") != -2 || path_unlink("outside-dir/keep") != -13) return 120;
        if (path_unlink("target-link") != 0 || path_unlink("dir-link") != 0 ||
            path_unlink("dangling-link") != 0 || path_unlink("outside-link") != 0 ||
            path_unlink("outside-dir") != 0) return 121;
        if (dir_stat("target", before) != 0 || file_stat(through_link, status) != 0 ||
            word(before + 8, 8) != word(status + 8, 8) || word(status + 6, 2) != 1 ||
            file_fcntl(through_link, 50, (long)path) != 0 || !equal(path, "/work/target")) return 122;
        if (file_read(through_link, bytes, 6) != 6) return 123;
        bytes[6] = 0;
        if (!equal(bytes, "target") || file_close(through_link) != 0) return 124;
    }
    if (file_close(replacement) != 0 || file_close(parent) != 0) return 125;
    return file_write(1, "unlink ok\n", 10) == 10 ? 0 : 126;
}
