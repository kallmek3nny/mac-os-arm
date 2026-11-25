extern long file_open(const char*, unsigned, unsigned);
extern long file_close(int);
extern long file_write(int, const void*, unsigned long);
extern long vm_map(void*, unsigned long, unsigned, unsigned, int, long);
extern long vm_unmap(void*, unsigned long);
extern long vm_protect(void*, unsigned long, unsigned);
extern long vm_sync(void*, unsigned long, unsigned);
extern long vm_advise(void*, unsigned long, unsigned);
extern long vm_mincore(void*, unsigned long, unsigned char*);

enum { page = 16384, anonymous = 0x41002, private_file = 0x40002, shared_file = 0x40001 };
static int equal(const char* a, const char* b) {
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}

static int anonymous_advice(void) {
    const long address = vm_map(0, 6 * page, 3, anonymous, -1, 0);
    if (address <= 0) return 100;
    volatile unsigned char* p = (volatile unsigned char*)address;
    unsigned char vec[8];
    if (vm_mincore((void*)p, 6 * page, vec) != 0) return 101;
    for (unsigned i = 0; i < 6; ++i) if (vec[i] != 0x80) return 102;
    for (unsigned i = 0; i < 5; ++i) {
        p[i * page] = (unsigned char)('A' + i);
        p[(i + 1) * page - 1] = (unsigned char)('a' + i);
    }
    if (vm_mincore((void*)p, 6 * page, vec) != 0) return 103;
    for (unsigned i = 0; i < 5; ++i) if (vec[i] != 0x87) return 104;
    if (vec[5] != 0x80 || vm_advise((void*)(p + 7), 3 * page, 1) != 0 ||
        vm_advise((void*)(p + page + 3), page, 2) != 0 || vm_advise((void*)p, 6 * page, 0) != 0 ||
        vm_advise((void*)(p + 5 * page), page, 3) != 0) return 105;
    if (vm_advise((void*)p, 4 * page, 4) != 0 || vm_mincore((void*)p, 6 * page, vec) != 0) return 106;
    for (unsigned i = 0; i < 4; ++i) if (vec[i] != 0x85) return 107;
    if (p[0] != 'A' || p[page] != 'B' || vm_sync((void*)p, page, 8) != 0 ||
        vm_advise((void*)(p + page + 7), page, 5) != 0) return 108;
    vec[2] = 0xee;
    if (vm_mincore((void*)(p + page - 1), 2, vec) != 0 || vec[0] != 0x85 || vec[1] != 0x80 || vec[2] != 0xee ||
        p[page] != 0 || p[2 * page] != 0 || p[3 * page - 1] != 0) return 109;
    p[page] = 'Q'; p[2 * page] = 'R';
    if (vm_advise((void*)(p + page), 2 * page, 7) != 0 || vm_advise((void*)(p + page), 2 * page, 8) != 0 ||
        vm_advise((void*)(p + page), 2 * page, 9) != 0 || p[page] != 0 || p[2 * page] != 0) return 110;
    p[page] = 'E'; p[2 * page] = 'R';
    if (vm_protect((void*)(p + 3 * page), page, 1) != 0 ||
        vm_advise((void*)(p + 2 * page), 3 * page, 7) != -1 ||
        vm_advise((void*)(p + 2 * page), 3 * page, 11) != -1 || p[2 * page] != 'R' || p[3 * page] != 'D') return 111;
    if (vm_advise((void*)(p + 3 * page), page, 5) != 0 || p[3 * page] != 0 ||
        vm_protect((void*)(p + 3 * page), page, 3) != 0 || vm_advise((void*)(p + 2 * page), 4 * page, 11) != 0 ||
        vm_mincore((void*)p, 6 * page, vec) != 0 || (vec[2] & 1) == 0 || (vec[4] & 1) == 0 || vec[5] != 0x80 ||
        p[2 * page] != 0 || p[5 * page - 1] != 0) return 112;
    if (vm_sync((void*)p, page, 0x16) != 0 || p[0] != 0 || vm_unmap((void*)(p + 2 * page), page) != 0 ||
        vm_advise((void*)p, 6 * page, 5) != -22 || vm_sync((void*)p, 6 * page, 4) != -12 || p[page] != 'E' ||
        vm_mincore((void*)p, 6 * page, vec) != 0 || vec[2] != 0x80) return 113;
    if (vm_map((void*)(p + 2 * page), page, 3, anonymous | 0x10, -1, 0) != address + 2 * page ||
        vm_advise((void*)p, 6 * page, 11) != 0) return 114;
    if (vm_mincore((void*)-1L, 0, (unsigned char*)-1L) != 0 || vm_advise((void*)-1L, 0, 7) != 0 ||
        vm_advise((void*)p, 0, 99) != -22 || vm_advise((void*)p, page, 6) != -45 ||
        vm_advise((void*)p, page, 10) != -45 || vm_advise((void*)1, 1, 5) != -22 ||
        vm_advise((void*)p, ~0UL, 5) != -22 || vm_mincore((void*)-2L, 1, vec) != -22 ||
        vm_mincore((void*)p, 65537UL * page, vec) != -12 || vm_mincore((void*)p, page, (unsigned char*)-1L) != -14) return 115;
    if (file_write(1, (void*)p, 6 * page) != 6 * page || vm_unmap((void*)p, 6 * page) != 0) return 116;
    return 0;
}

static int file_advice(const char* path, int writable) {
    const unsigned long length = 2 * page + 19;
    const int fd = (int)file_open(path, writable ? 2 : 0, 0);
    if (fd < 0) return 120;
    const long copied = vm_map(0, 4 * page, 3, private_file, fd, 0);
    const long external = vm_map(0, 4 * page, writable ? 3 : 1, shared_file, fd, 0);
    if (copied <= 0 || external <= 0 || file_close(fd) != 0) return 121;
    volatile unsigned char* p = (volatile unsigned char*)copied;
    volatile unsigned char* q = (volatile unsigned char*)external;
    unsigned char vec[4];
    if (vm_mincore((void*)p, 4 * page, vec) != 0 || vec[0] != 0xc1 || vec[1] != 0xc1 || vec[2] != 0xc1 || vec[3] != 0x80 ||
        vm_mincore((void*)q, 4 * page, vec) != 0 || vec[0] != 0 || vec[3] != 0) return 122;
    p[0] = 0xee;
    if (vm_advise((void*)p, 4 * page, 5) != 0 || vm_advise((void*)p, 4 * page, 7) != 0 ||
        vm_advise((void*)p, 4 * page, 11) != -45 || vm_advise((void*)q, 4 * page, 11) != -1 ||
        vm_sync((void*)p, 4 * page, 4) != 0 || p[0] != 0xee || q[0] != 3) return 123;
    if (vm_protect((void*)(p + page), page, 0) != 0 || vm_advise((void*)(p + 1), page, 1) != 0 ||
        vm_mincore((void*)p, 4 * page, vec) != 0 || (vec[1] & 0xc1) != 0xc1 ||
        vm_protect((void*)(p + page), page, 3) != 0 || vm_sync((void*)p, page, 8) != 0 ||
        vm_mincore((void*)p, page, vec) != 0 || vec[0] != 0xc5) return 124;
    if (vm_advise((void*)q, 4 * page, 5) != 0 || vm_sync((void*)q, 4 * page, 4) != 0 ||
        vm_mincore((void*)q, 4 * page, vec) != 0 || vec[0] != 0 || vec[3] != 0 ||
        file_write(1, (void*)q, length) != (long)length || vm_unmap((void*)q, 4 * page) != 0 ||
        vm_unmap((void*)p, 4 * page) != 0) return 125;
    return 0;
}

int main(int argc, char** argv) {
    if (argc != 3) return 64;
    if (equal(argv[2], "anonymous")) return anonymous_advice();
    if (equal(argv[2], "file")) return file_advice(argv[1], 0);
    if (equal(argv[2], "file-write")) return file_advice(argv[1], 1);
    return 64;
}
