#include <stdint.h>

extern int open(const char* path, int oflag, ...);
extern long write(int fd, const void* buf, unsigned long nbyte);
extern int close(int fd);

#define O_WRONLY 0x0001

int main(int argc, char** argv) {
    if (argc < 2) return 10;
    int fd = open(argv[1], O_WRONLY);
    if (fd < 0) return 11;
    const char msg[] = "fifo-cross-process-payload!";
    long n = write(fd, msg, sizeof(msg) - 1U);
    int rc = close(fd);
    if (n != (long)(sizeof(msg) - 1U) || rc != 0) return 12;
    return 0;
}
