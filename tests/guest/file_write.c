extern long file_open(const char*, unsigned, unsigned);
extern long file_read(int, void*, unsigned long);
extern long file_write(int, const void*, unsigned long);
extern long file_pread(int, void*, unsigned long, long);
extern long file_pwrite(int, const void*, unsigned long, long);
extern long file_seek(int, long, int);
extern long file_dup(int);
extern long file_close(int);
extern long file_fcntl(int, int, long);
extern long file_stat(int, void*);
extern long file_sync(int);

static int equal(const unsigned char* left, const unsigned char* right, unsigned long count) {
    for (unsigned long i = 0; i < count; ++i) if (left[i] != right[i]) return 0;
    return 1;
}

static long file_size(int fd) {
    unsigned char status[144];
    if (file_stat(fd, status) != 0) return -1;
    unsigned long size = 0;
    for (unsigned i = 0; i < 8; ++i) size |= (unsigned long)status[96 + i] << (i * 8);
    return (long)size;
}

int main(int argc, char** argv) {
    if (argc != 2 && argc != 3) return 64;
    if (argc == 3) {
        const int read_only = argv[2][0] == 'r';
        if (!read_only && argv[2][0] != 't') return 64;
        const long opened = file_open(argv[1], read_only ? 0x400 : 0x402, 0);
        if (opened < 0) return (int)-opened;
        const int fd = (int)opened;
        if (file_size(fd) != 0) return 120;
        if (read_only) {
            unsigned char byte;
            if (file_fcntl(fd, 3, 0) != 0 || file_write(fd, "x", 1) != -9 ||
                file_read(fd, &byte, 1) != 0) return 121;
        } else if (file_write(fd, "new", 3) != 3 || file_sync(fd) != 0) {
            return 122;
        }
        if (file_close(fd) != 0) return 123;
        return 0;
    }
    // O_RDWR | O_CREAT | O_EXCL | O_TRUNC | O_CLOEXEC. O_EXCL must protect
    // an existing file from truncation, while a new file starts empty.
    const long opened = file_open(argv[1], 0x01000e02, 0600);
    if (opened < 0) return (int)-opened;
    const int fd = (int)opened;
    unsigned char bytes[16];
    if (file_size(fd) != 0 || file_fcntl(fd, 3, 0) != 2 || file_fcntl(fd, 1, 0) != 1) return 100;
    if (file_write(fd, "abcdef", 6) != 6 || file_seek(fd, 1, 0) != 1) return 101;
    if (file_read(fd, bytes, 2) != 2 || bytes[0] != 'b' || bytes[1] != 'c') return 102;
    // A write immediately after a buffered read must use the guest's logical
    // offset, not the host stdio buffer's read-ahead position.
    if (file_write(fd, "XY", 2) != 2 || file_seek(fd, 0, 1) != 5) return 103;
    const unsigned char patch[2] = {0, 255};
    if (file_pwrite(fd, patch, 2, 2) != 2 || file_seek(fd, 0, 1) != 5) return 104;
    if (file_fcntl(fd, 4, 8) != 0) return 105; // F_SETFL O_APPEND
    const int copy = (int)file_dup(fd);
    if (copy < 0 || file_fcntl(copy, 3, 0) != 10 || file_fcntl(copy, 1, 0) != 0) return 106;
    if (file_seek(fd, 0, 0) != 0 || file_write(copy, "++", 2) != 2 || file_seek(fd, 0, 1) != 8) return 107;
    // Darwin pwrite ignores O_APPEND and never changes the shared offset.
    if (file_pwrite(copy, "Z", 1, 0) != 1 || file_seek(fd, 0, 1) != 8) return 108;
    const unsigned char expected[8] = {'Z', 'b', 0, 255, 'Y', 'f', '+', '+'};
    if (file_sync(copy) != 0 || file_close(fd) != 0 || file_pread(copy, bytes, 8, 0) != 8 ||
        !equal(bytes, expected, 8) || file_close(copy) != 0) return 109;
    const int output = (int)file_open(argv[1], 1, 0); // O_WRONLY, no truncation
    if (output < 0 || file_size(output) != 8 || file_read(output, bytes, 1) != -9 ||
        file_pwrite(output, "Q", 1, 1) != 1 || file_close(output) != 0) return 110;
    const int append = (int)file_open(argv[1], 9, 0); // O_WRONLY | O_APPEND
    if (append < 0 || file_seek(append, 0, 0) != 0 || file_write(append, "?", 1) != 1 ||
        file_close(append) != 0) return 111;
    const int input = (int)file_open(argv[1], 0, 0);
    const unsigned char final[9] = {'Z', 'Q', 0, 255, 'Y', 'f', '+', '+', '?'};
    if (input < 0 || file_size(input) != 9 || file_write(input, "x", 1) != -9 ||
        file_read(input, bytes, 9) != 9 || !equal(bytes, final, 9) || file_close(input) != 0) return 112;
    return file_write(1, bytes, 9) == 9 ? 0 : 113;
}
