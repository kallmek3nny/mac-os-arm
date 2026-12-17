extern long file_open(const char*, unsigned, unsigned);
extern long file_open_nocancel(const char*, unsigned, unsigned);
extern long file_read(int, void*, unsigned long);
extern long file_write(int, const void*, unsigned long);
extern long file_pread(int, void*, unsigned long, long);
extern long file_seek(int, long, int);
extern long file_dup(int);
extern long file_close(int);
extern long file_fcntl(int, int, long);
extern long file_stat(int, void*);

static unsigned char buffer[4096];

int main(int argc, char** argv) {
    if (argc != 2) return 64;
    const long opened = file_open(argv[1], 0x01000004, 0); // O_CLOEXEC | O_NONBLOCK
    if (opened < 0) return (int)-opened;
    const int fd = (int)opened;
    const int copy = (int)file_dup(fd);
    if (fd != 3 || copy != 4 || file_fcntl(fd, 1, 0) != 1 || file_fcntl(copy, 1, 0) != 0) return 100;
    if (file_fcntl(copy, 3, 0) != 4 || file_fcntl(fd, 4, 0) != 0 || file_fcntl(copy, 3, 0) != 0 ||
        file_fcntl(copy, 4, 4) != 0 || file_fcntl(fd, 3, 0) != 4) return 111;
    unsigned char status[144];
    if (file_stat(copy, status) != 0) return 101;
    unsigned long size = 0;
    for (unsigned i = 0; i < 8; ++i) size |= (unsigned long)status[96 + i] << (i * 8);
    if (size != 0) {
        unsigned char first, positioned;
        if (file_read(fd, &first, 1) != 1 || file_pread(copy, &positioned, 1, 0) != 1 ||
            first != positioned || file_seek(copy, 0, 1) != 1) return 102;
    }
    if (file_close(fd) != 0) return 103;
    const int reopened = (int)file_open_nocancel(argv[1], 0, 0);
    if (reopened != 3 || file_fcntl(reopened, 3, 0) != 0 || file_seek(reopened, 0, 1) != 0 ||
        file_seek(copy, 0, 1) != (size == 0 ? 0 : 1) || file_close(reopened) != 0 ||
        file_seek(copy, 0, 0) != 0) return 104;
    if (file_open(argv[1], 1, 0) != -30 || file_open(argv[1], 0x400, 0) != -30) return 105;
    if (file_write(copy, "x", 1) != -9 || file_fcntl(copy, 3, 0) != 4) return 106;
    unsigned long total = 0;
    for (;;) {
        const long count = file_read(copy, buffer, sizeof(buffer));
        if (count < 0) return 107;
        if (count == 0) break;
        unsigned long sent = 0;
        while (sent < (unsigned long)count) {
            const long written = file_write(1, buffer + sent, (unsigned long)count - sent);
            if (written <= 0) return 108;
            sent += (unsigned long)written;
        }
        total += (unsigned long)count;
    }
    if (file_close(copy) != 0 || file_read(copy, buffer, 1) != -9) return 109;
    return total == size ? 0 : 110;
}
