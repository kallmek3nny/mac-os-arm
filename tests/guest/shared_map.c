extern long file_open(const char*, unsigned, unsigned);
extern long file_close(int);
extern long file_write(int, const void*, unsigned long);
extern long file_pread(int, void*, unsigned long, long);
extern long file_pwrite(int, const void*, unsigned long, long);
extern long file_seek(int, long, int);
extern long file_stat(int, void*);
extern long file_truncate(int, long);
extern long path_truncate(const char*, long);
extern long path_unlink(const char*);
extern long path_rename(const char*, const char*);
extern long vm_map(void*, unsigned long, unsigned, unsigned, int, long);
extern long vm_unmap(void*, unsigned long);
extern long vm_protect(void*, unsigned long, unsigned);
extern long vm_sync(void*, unsigned long, unsigned);
extern long vm_sync_nocancel(void*, unsigned long, unsigned);

enum { page = 16384, shared_unix = 0x40001, private_unix = 0x40002 };
static int equal(const char* a, const char* b) {
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}
static unsigned long word(const unsigned char* p, unsigned n) {
    unsigned long value = 0;
    for (unsigned i = 0; i < n; ++i) value |= (unsigned long)p[i] << (i * 8);
    return value;
}
static long file_size(int fd) {
    unsigned char stat[144];
    return file_stat(fd, stat) == 0 ? (long)word(stat + 96, 8) : -1;
}
static unsigned char pattern(unsigned long at) { return (unsigned char)(at * 7 + 3); }

static int resize_views(const char* path, int fd) {
    const unsigned long length = 2 * page + 37;
    const int alias = (int)file_open("/work/alias", 0x0a, 0); /* O_RDWR | O_APPEND */
    if (alias < 0 || file_seek(fd, 9, 0) != 9 || file_seek(alias, 11, 0) != 11) return 130;
    const long first = vm_map(0, 4 * page, 3, shared_unix, fd, 0);
    const long second = vm_map(0, 3 * page, 3, shared_unix | 2, alias, page);
    const long legacy = vm_map(0, page, 3, 1, alias, page + 3);
    if (first <= 0 || second <= 0 || legacy <= 0 || legacy % page != 3) return 131;
    volatile unsigned char* p = (volatile unsigned char*)first;
    volatile unsigned char* q = (volatile unsigned char*)second;
    volatile unsigned char* r = (volatile unsigned char*)legacy;
    if (q[3] != pattern(page + 3) || r[0] != q[3]) return 132;
    p[page + 3] = 0x91;
    p[length] = 0xda;
    if (file_truncate(fd, -1) != -22 || p[length] != 0xda || vm_sync((void*)p, 4 * page, 0x80000020U) != 0) return 133;
    if (path_truncate("/work/alias", page + 5) != 0 || p[page + 3] != 0x91 || q[3] != 0x91 ||
        p[page + 5] != 0 || q[5] != 0 || r[2] != 0) return 134;
    q[0] = 0xa7;
    q[5] = 0xb2;
    unsigned char value;
    if (file_size(fd) != page + 5 || file_pread(fd, &value, 1, page) != 1 || value != 0xa7 ||
        file_seek(fd, 0, 1) != 9 || file_seek(alias, 0, 1) != 11) return 135;
    if (file_truncate(fd, length) != 0 || q[5] != 0 || p[2 * page] != 0 || p[length] != 0) return 136;
    p[length] = 0xdc;
    const int truncated = (int)file_open(path, 0x402, 0); /* O_RDWR | O_TRUNC */
    if (truncated < 0 || file_close(truncated) != 0 || file_truncate(fd, length) != 0 ||
        p[0] != 0 || p[page + 3] != 0 || p[length] != 0) return 137;
    p[length] = 0xe4;
    if (file_close(fd) != 0 || file_close(alias) != 0 || path_truncate(path, page + 7) != 0 ||
        path_truncate(path, length) != 0 || p[length] != 0) return 138;
    p[0] = 'R';
    q[1] = 'S';
    r[2] = 'T';
    p[length] = 0xff;
    const int reader = (int)file_open(path, 0, 0);
    const long readonly = vm_map(0, length, 1, shared_unix, reader, 0);
    if (reader < 0 || readonly <= 0 || file_close(reader) != 0 || vm_unmap((void*)p, 4 * page) != 0 ||
        vm_unmap((void*)q, 3 * page) != 0 || vm_unmap((void*)(legacy - 3), 2 * page) != 0) return 139;
    if (vm_sync_nocancel((void*)readonly, 3 * page, 0x10) != 0 ||
        file_write(1, (void*)readonly, length) != (long)length || vm_unmap((void*)readonly, 3 * page) != 0) return 140;
    return 0;
}

static int replace_views(const char* path, int fd) {
    const unsigned long length = 2 * page + 37, new_length = page + 7;
    const int alias = (int)file_open("/work/alias", 0, 0);
    const int created = (int)file_open("/work/sub/new", 0x0a02, 0600);
    if (alias < 0 || created < 0 || file_truncate(created, new_length) != 0 || file_write(created, "new", 3) != 3) return 141;
    const long first = vm_map(0, length, 3, shared_unix, fd, 0);
    const long second = vm_map(0, length, 1, shared_unix, alias, 0);
    const long source = vm_map(0, new_length, 3, shared_unix, created, 0);
    if (first <= 0 || second <= 0 || source <= 0 || file_close(fd) != 0 || file_close(alias) != 0 ||
        file_close(created) != 0 || path_rename("/work/sub/new", path) != 0) return 142;
    const int reopened = (int)file_open(path, 2, 0);
    const long replacement = vm_map(0, new_length, 3, shared_unix, reopened, 0);
    if (reopened < 0 || replacement <= 0 || file_close(reopened) != 0) return 143;
    volatile unsigned char* old = (volatile unsigned char*)first;
    volatile unsigned char* old_alias = (volatile unsigned char*)second;
    volatile unsigned char* fresh = (volatile unsigned char*)source;
    volatile unsigned char* current = (volatile unsigned char*)replacement;
    if (old[0] != pattern(0) || old_alias[0] != pattern(0) || fresh[0] != 'n' || current[0] != 'n') return 144;
    old[0] = 'O';
    old[new_length] = 0x71;
    current[0] = 'N';
    current[new_length] = 0x7a;
    if (old_alias[0] != 'O' || old_alias[new_length] != 0x71 || fresh[0] != 'N' || fresh[new_length] != 0x7a) return 145;
    if (path_rename("/work/sub", "/work/moved") != 0 || path_unlink("/work/moved/data") != 0 ||
        path_unlink("/work/alias") != 0) return 146;
    const int third = (int)file_open("/work/moved/data", 0x0a02, 0600);
    if (third < 0 || file_write(third, "third", 5) != 5 || file_close(third) != 0 ||
        old[0] != 'O' || fresh[0] != 'N' || current[new_length] != 0x7a) return 147;
    if (vm_unmap((void*)old, 3 * page) != 0 || vm_unmap((void*)current, 2 * page) != 0 ||
        vm_sync_nocancel((void*)old_alias, 3 * page, 0x10) != 0 || vm_sync((void*)fresh, 2 * page, 0x10) != 0 ||
        file_write(1, (void*)old_alias, length) != (long)length || file_write(1, (void*)fresh, new_length) != (long)new_length ||
        vm_unmap((void*)old_alias, 3 * page) != 0 || vm_unmap((void*)fresh, 2 * page) != 0) return 148;
    return 0;
}

int main(int argc, char** argv) {
    if (argc != 3) return 64;
    const int readonly = equal(argv[2], "readonly") || equal(argv[2], "protect") || equal(argv[2], "eof") || equal(argv[2], "unmap");
    const int fd = (int)file_open(argv[1], readonly ? 0 : 2, 0);
    if (fd < 0) return 100;
    if (equal(argv[2], "resize")) return resize_views(argv[1], fd);
    if (equal(argv[2], "replace")) return replace_views(argv[1], fd);
    if (equal(argv[2], "protect") || equal(argv[2], "eof") || equal(argv[2], "shrink") ||
        equal(argv[2], "truncate-open") || equal(argv[2], "unmap")) {
        const int shrinking = equal(argv[2], "shrink");
        const long address = vm_map(0, 4 * page, shrinking ? 3 : 1, shared_unix, fd, 0);
        if (address <= 0) return 101;
        volatile unsigned char* p = (volatile unsigned char*)address;
        if (p[page] != pattern(page) || (shrinking && file_truncate(fd, page) != 0) || file_close(fd) != 0) return 102;
        if (equal(argv[2], "truncate-open")) {
            const int truncated = (int)file_open(argv[1], 0x400, 0); /* O_RDONLY | O_TRUNC */
            if (truncated < 0 || file_close(truncated) != 0) return 103;
        }
        if (equal(argv[2], "unmap") && vm_unmap((void*)p, 4 * page) != 0) return 104;
        if (equal(argv[2], "protect")) p[0] = 0;
        else { const unsigned char value = p[equal(argv[2], "eof") ? 3 * page : page]; return value ? 102 : 103; }
        return 104;
    }
    if (equal(argv[2], "grow")) {
        const long address = vm_map(0, 2 * page, 3, shared_unix, fd, 0);
        if (address <= 0 || file_truncate(fd, page + 5) != 0) return 105;
        volatile unsigned char* p = (volatile unsigned char*)address;
        if (p[0] != 0 || p[page + 4] != 0) return 106;
        p[0] = 'G'; p[page + 4] = 'Z'; p[page + 5] = 0xa5;
        if (file_size(fd) != page + 5 || vm_sync((void*)p, 2 * page, 0x10) != 0 || file_close(fd) != 0 ||
            p[0] != 'G' || vm_unmap((void*)p, 2 * page) != 0) return 107;
        return file_write(1, "shared grow ok\n", 15) == 15 ? 0 : 108;
    }
    const unsigned long length = 2 * page + 37;
    if (file_size(fd) != (long)length || file_seek(fd, 9, 0) != 9) return 109;
    if (readonly) {
        const long address = vm_map(0, length, 1, shared_unix, fd, 0);
        if (address <= 0 || vm_map(0, page, 3, shared_unix, fd, 0) != -13 ||
            vm_protect((void*)address, 3 * page, 3) != -13 || vm_sync((void*)address, 3 * page, 0) != 0 ||
            vm_sync_nocancel((void*)address, 3 * page, 0x10) != 0 || file_close(fd) != 0 ||
            file_write(1, (void*)address, length) != (long)length || vm_unmap((void*)address, 3 * page) != 0) return 110;
        return 0;
    }
    if (!equal(argv[2], "write")) return 64;
    const int alias = (int)file_open("/work/alias", 0, 0);
    if (alias < 0 || file_seek(alias, 11, 0) != 11) return 111;
    const long first = vm_map(0, 4 * page, 3, shared_unix, fd, 0);
    const long second = vm_map(0, 3 * page, 1, shared_unix, alias, 0);
    const long offset = vm_map(0, page, 3, shared_unix, fd, page);
    const long snapshot = vm_map(0, page, 3, private_unix, fd, 0);
    if (first <= 0 || second <= 0 || offset <= 0 || snapshot <= 0) return 112;
    volatile unsigned char* p = (volatile unsigned char*)first;
    volatile unsigned char* q = (volatile unsigned char*)second;
    volatile unsigned char* r = (volatile unsigned char*)offset;
    unsigned char* copy = (unsigned char*)snapshot;
    if (p[0] != pattern(0) || q[page + 17] != pattern(page + 17) || r[17] != pattern(page + 17)) return 113;
    p[0] = 0x5a;
    r[17] = 0x66;
    unsigned char value;
    if (q[0] != 0x5a || q[page + 17] != 0x66 || p[page + 17] != 0x66 ||
        file_pread(alias, &value, 1, 0) != 1 || value != 0x5a || copy[0] != pattern(0)) return 114;
    value = 0x77;
    if (file_pwrite(fd, &value, 1, 21) != 1 || p[21] != value || q[21] != value || copy[21] != pattern(21) ||
        file_seek(fd, 0, 1) != 9 || file_seek(alias, 0, 1) != 11) return 115;
    if (file_pread(alias, (void*)(p + 30), 1, 0) != 1 || q[30] != 0x5a || copy[30] != pattern(30) ||
        file_pread(alias, (void*)q, 1, 0) != -14 || file_pread(alias, (void*)(p + 3 * page), 1, 0) != -14 ||
        file_pwrite(fd, (void*)(p + 3 * page), 1, 17) != -14) return 128;
    copy[0] = 0xa1;
    if (p[0] != 0x5a || vm_sync(copy, page, 0x10) != 0 || vm_protect((void*)q, 3 * page, 3) != -13) return 116;
    p[length] = 0x99;
    if (q[length] != 0x99 || file_size(fd) != (long)length || file_pread(fd, &value, 1, length) != 0 ||
        vm_sync((void*)p, 3 * page, 0x10) != 0 || q[length] != 0x99 ||
        vm_sync_nocancel((void*)(p + 2 * page), page, 3) != 0 || p[length] != 0 || q[length] != 0) return 117;
    if (vm_sync((void*)(p + 1), page, 0) != -22 || vm_sync((void*)p, 0, 0) != -22 ||
        vm_sync((void*)p, page, 0x11) != -22 || vm_sync((void*)p, page, 4) != 0 ||
        vm_sync((void*)p, page, 0x80000020U) != 0) return 118;
    if (vm_protect((void*)(p + page), page, 1) != 0 ||
        vm_map((void*)(p + page), page, 3, 0x1012, -1, 0) != first + page) return 119;
    p[page + 17] = 0x33;
    if (q[page + 17] != 0x66 || r[17] != 0x66 || p[0] != 0x5a || p[2 * page] != pattern(2 * page)) return 120;
    p[2 * page + 5] = 0x88;
    if (q[2 * page + 5] != 0x88 || q[5] != pattern(5) || vm_unmap((void*)(p + page), page) != 0 ||
        vm_sync((void*)p, 3 * page, 0x10) != -12 || vm_sync((void*)(p + 2 * page), page, 0x10) != 0) return 121;
    if (file_close(fd) != 0 || file_close(alias) != 0 || path_rename("/work/sub", "/work/moved") != 0 ||
        p[0] != 0x5a || q[2 * page + 5] != 0x88) return 122;
    if (path_unlink("/work/moved/data") != 0 || path_unlink("/work/alias") != 0) return 123;
    const int replacement = (int)file_open("/work/alias", 0x0a02, 0600);
    if (replacement < 0 || file_write(replacement, "replacement", 11) != 11) return 124;
    r[1] = 0x44;
    char text[12];
    if (q[page + 1] != 0x44 || vm_sync_nocancel((void*)q, 3 * page, 0x10) != 0 ||
        file_pread(replacement, text, 11, 0) != 11) return 125;
    text[11] = 0;
    if (!equal(text, "replacement") || file_close(replacement) != 0 || file_write(1, (const void*)q, length) != (long)length) return 126;
    if (vm_unmap((void*)p, 4 * page) != 0 || vm_unmap((void*)q, 3 * page) != 0 ||
        vm_unmap((void*)r, page) != 0 || vm_unmap(copy, page) != 0) return 127;
    return 0;
}
