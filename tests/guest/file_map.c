extern long file_open(const char*, unsigned, unsigned);
extern long file_close(int);
extern long file_stat(int, void*);
extern long file_write(int, const void*, unsigned long);
extern long file_pread(int, void*, unsigned long, long);
extern long file_seek(int, long, int);
extern long path_unlink(const char*);
extern long vm_map(void*, unsigned long, unsigned, unsigned, int, long);
extern long vm_unmap(void*, unsigned long);
extern long vm_protect(void*, unsigned long, unsigned);

enum { page = 16384, private_unix = 0x40002 };
static unsigned long word(const unsigned char* p, unsigned n) {
    unsigned long value = 0;
    for (unsigned i = 0; i < n; ++i) value |= (unsigned long)p[i] << (i * 8);
    return value;
}
static int equal(const char* a, const char* b) {
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}
static unsigned char pattern(unsigned long position) { return (unsigned char)(position * 13 + 7); }

int main(int argc, char** argv) {
    if (argc != 3) return 64;
    const int fd = (int)file_open(argv[1], 0, 0);
    if (fd < 0) return 100;
    if (equal(argv[2], "fixed-eof")) {
        const long reserve = vm_map(0, 3 * page, 3, 0x1002, -1, 0);
        if (reserve <= 0 || vm_map((void*)(reserve + page), page, 3, private_unix | 0x10, fd, 3 * page) != reserve + page ||
            file_close(fd) != 0) return 128;
        const unsigned char value = *(volatile unsigned char*)(reserve + page);
        return value ? 129 : 130;
    }
    if (equal(argv[2], "eof") || equal(argv[2], "empty")) {
        const int empty = equal(argv[2], "empty");
        const long address = vm_map(0, empty ? page : 4 * page, 1, private_unix, fd, 0);
        if (address <= 0 || file_close(fd) != 0) return 101;
        volatile unsigned char* bytes = (volatile unsigned char*)address;
        const unsigned long offset = empty ? 0 : 3 * page;
        if (vm_protect((void*)(bytes + offset), page, 3) != 0) return 102;
        const unsigned char value = bytes[offset];
        return value ? 103 : 104;
    }
    if (equal(argv[2], "protect")) {
        const long address = vm_map(0, page, 1, private_unix, fd, 0);
        if (address <= 0 || file_close(fd) != 0) return 105;
        *(volatile unsigned char*)address = 0;
        return 106;
    }
    if (equal(argv[2], "unmap")) {
        const long address = vm_map(0, 3 * page, 1, private_unix, fd, 0);
        if (address <= 0 || file_close(fd) != 0 || vm_unmap((void*)(address + page), page) != 0) return 107;
        const unsigned char value = *(volatile unsigned char*)(address + page);
        return value ? 108 : 109;
    }
    unsigned char status[144];
    if (file_stat(fd, status) != 0 || word(status + 96, 8) != 2 * page + 37 || file_seek(fd, 9, 0) != 9) return 110;
    const unsigned long length = word(status + 96, 8);
    const long address = vm_map(0, length, 3, private_unix, fd, 0);
    if (address <= 0 || (address & (page - 1)) != 0) return 111;
    unsigned char* bytes = (unsigned char*)address;
    for (unsigned long i = 0; i < length; ++i) if (bytes[i] != pattern(i)) return 112;
    for (unsigned long i = length; i < 3 * page; ++i) if (bytes[i] != 0) return 113;
    bytes[0] ^= 0x80;
    bytes[length - 1] ^= 0x40;

    const long second_address = vm_map(0, page, 1, private_unix, fd, page);
    if (second_address <= 0 || second_address == address || vm_protect((void*)second_address, page, 3) != 0) return 114;
    unsigned char* second = (unsigned char*)second_address;
    if (second[0] != pattern(page) || second[page - 1] != pattern(2 * page - 1)) return 115;
    second[0] ^= 0xff;
    if (bytes[page] != pattern(page) || vm_unmap(second, page) != 0) return 116;

    const long none = vm_map(0, 17, 0, private_unix, fd, 0);
    if (none <= 0 || vm_protect((void*)none, page, 3) != 0 || *(unsigned char*)none != pattern(0) ||
        vm_unmap((void*)none, page) != 0) return 117;
    const long legacy = vm_map(0, 37, 1, 2, fd, page + 5);
    if (legacy <= 0 || (legacy & (page - 1)) != 5 || *(unsigned char*)legacy != pattern(page + 5) ||
        *((unsigned char*)legacy + 36) != pattern(page + 41) || vm_unmap((void*)(legacy & ~(long)(page - 1)), page) != 0) return 118;
    if (vm_map(0, page, 1, private_unix, fd, 1) != -22 || vm_map(0, 0, 1, private_unix, fd, 0) != -22 ||
        vm_map(0, page, 1, private_unix, -1, 0) != -9 || vm_map(0, page, 3, 0x40001, fd, 0) != -13 ||
        vm_map(bytes + 1, page, 3, private_unix | 0x10, fd, 0) != -22 || vm_map(0, page, 4, private_unix, fd, 0) != -78) return 119;
    const long reserved = vm_map(0, 3 * page, 3, 0x1002, -1, 0);
    if (reserved <= 0) return 131;
    unsigned char* replace = (unsigned char*)reserved;
    replace[0] = 0x41; replace[page] = 0x42; replace[2 * page] = 0x43;
    if (vm_map(replace + page, page, 1, private_unix | 0x10, fd, page) != reserved + page ||
        replace[0] != 0x41 || replace[page] != pattern(page) || replace[2 * page] != 0x43) return 132;
    if (vm_map(replace + page, page, 3, private_unix | 0x10, -1, 0) != -9 || replace[page] != pattern(page) ||
        vm_map(replace + page, page, 3, 0x1012, -1, 0) != reserved + page || replace[page] != 0 ||
        replace[0] != 0x41 || replace[2 * page] != 0x43 || vm_unmap(replace, 3 * page) != 0) return 133;
    if (file_seek(fd, 0, 1) != 9 || vm_protect(bytes, page, 1) != 0 || vm_protect(bytes, page, 4) != -13) return 120;
    unsigned char original;
    if (file_pread(fd, &original, 1, 0) != 1 || original != pattern(0) ||
        file_pread(fd, &original, 1, length - 1) != 1 || original != pattern(length - 1)) return 121;
    const int writable = equal(argv[2], "write");
    if (writable) {
        const int writeonly = (int)file_open(argv[1], 1, 0);
        if (writeonly < 0 || vm_map(0, page, 1, private_unix, writeonly, 0) != -13 || file_close(writeonly) != 0) return 122;
    }
    if (file_close(fd) != 0) return 123;
    if (writable) {
        if (path_unlink(argv[1]) != 0 || file_open(argv[1], 0, 0) != -2) return 124;
        const int replacement = (int)file_open(argv[1], 0x0a02, 0600);
        if (replacement < 0 || file_write(replacement, "replacement", 11) != 11 || file_close(replacement) != 0) return 125;
    }
    if (bytes[0] != (unsigned char)(pattern(0) ^ 0x80) || bytes[length - 1] != (unsigned char)(pattern(length - 1) ^ 0x40) ||
        file_write(1, bytes, length) != (long)length) return 126;
    if (vm_unmap(bytes + page, page) != 0 || bytes[0] != (unsigned char)(pattern(0) ^ 0x80) ||
        bytes[2 * page] != pattern(2 * page) || vm_unmap(bytes, page) != 0 || vm_unmap(bytes + 2 * page, page) != 0) return 127;
    return 0;
}
