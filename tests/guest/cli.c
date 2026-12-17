// Freestanding Darwin ARM64 program. This source has no runtime/test-harness
// dependencies: Clang and a Mach-O linker produce the executable directly.
extern long darwin_read(int fd, void* bytes, unsigned long count);
extern long darwin_write(int fd, const void* bytes, unsigned long count);
extern long darwin_unknown(void);

static char buffer[4096];
static volatile unsigned long spins;

static unsigned long length(const char* text) {
    unsigned long size = 0;
    while (text[size] != '\0') {
        ++size;
    }
    return size;
}

static int equal(const char* left, const char* right) {
    while (*left != '\0' && *left == *right) {
        ++left;
        ++right;
    }
    return *left == *right;
}

static int write_all(const char* bytes, unsigned long size) {
    while (size != 0) {
        const long written = darwin_write(1, bytes, size);
        if (written <= 0 || (unsigned long)written > size) {
            return 0;
        }
        bytes += written;
        size -= (unsigned long)written;
    }
    return 1;
}

int main(int argc, char** argv, char** envp) {
    if (argc < 2 || argv[argc] != (void*)0) {
        return 64;
    }
    // Exercise linker-produced zero-fill storage before the first write.
    for (unsigned long i = 0; i < sizeof(buffer); ++i) {
        if (buffer[i] != 0) {
            return 65;
        }
    }
    if (equal(argv[1], "env")) {
        if (argc != 2 || !envp) return 64;
        for (char** item = envp; *item; ++item) {
            if (!write_all(*item, length(*item)) || !write_all("\n", 1)) return 74;
        }
        return 0;
    }
    if (equal(argv[1], "args")) {
        for (int i = 2; i < argc; ++i) {
            if (!write_all(argv[i], length(argv[i])) || !write_all("\n", 1)) {
                return 74;
            }
        }
        return argc - 2;
    }
    if (equal(argv[1], "echo")) {
        for (;;) {
            const long received = darwin_read(0, buffer, sizeof(buffer));
            if (received < 0) {
                return 74;
            }
            if (received == 0) {
                return 0;
            }
            if (!write_all(buffer, (unsigned long)received)) {
                return 74;
            }
        }
    }
    if (equal(argv[1], "enosys")) {
        return darwin_unknown() == -78 ? 78 : 66;
    }
    if (equal(argv[1], "trace")) {
        for (int i = 0; i < 1050; ++i) {
            if (darwin_unknown() != -78) {
                return 66;
            }
        }
        return 78;
    }
    if (equal(argv[1], "spin")) {
        for (;;) {
            ++spins;
        }
    }
    return 64;
}
