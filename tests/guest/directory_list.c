extern long file_open(const char*, unsigned, unsigned);
extern long file_read(int, void*, unsigned long);
extern long file_write(int, const void*, unsigned long);
extern long file_close(int);
extern long file_dup(int);
extern long file_seek(int, long, int);
extern long dir_chdir(const char*);
extern long dir_stat(const char*, void*);
extern long dir_entries(int, void*, unsigned long, long*);

static unsigned char buffer[1024];

static unsigned long word(const unsigned char* p, unsigned count) {
    unsigned long value = 0;
    for (unsigned i = 0; i < count; ++i) value |= (unsigned long)p[i] << (8 * i);
    return value;
}

static int dump_directory(int fd, int copy) {
    unsigned long cookie = 0;
    unsigned round = 0;
    int saw_eof = 0;
    for (;;) {
        for (unsigned i = 0; i < sizeof(buffer); ++i) buffer[i] = 0xa5;
        long base = -1;
        const long count = dir_entries((round++ & 1) ? copy : fd, buffer, sizeof(buffer), &base);
        if (count < 0 || count > 1020 || (unsigned long)base != cookie) return 1;
        const unsigned long flags = word(buffer + 1020, 4);
        if (flags > 1 || (saw_eof && count != 0)) return 2;
        for (unsigned long i = (unsigned long)count; i < 1020; ++i) if (buffer[i] != 0xa5) return 3;
        if (count == 0) return flags == 1 ? 0 : 4;
        unsigned long at = 0;
        while (at < (unsigned long)count) {
            if ((unsigned long)count - at < 22) return 5;
            const unsigned char* entry = buffer + at;
            const unsigned long ino = word(entry, 8);
            const unsigned long next = word(entry + 8, 8);
            const unsigned long length = word(entry + 16, 2);
            const unsigned long namesize = word(entry + 18, 2);
            if (ino == 0 || next <= cookie || length % 8 != 0 || length > (unsigned long)count - at ||
                namesize == 0 || namesize > 1023 || 22 + namesize > length || entry[21 + namesize] != 0) return 6;
            for (unsigned long i = 22 + namesize; i < length; ++i) if (entry[i] != 0) return 7;
            const char* name = (const char*)entry + 21;
            if (entry[20] == 4 || entry[20] == 8) {
                unsigned char status[144];
                if (dir_stat(name, status) != 0 || word(status + 8, 8) != ino) return 8;
            }
            if (!(name[0] == '.' && (namesize == 1 || (namesize == 2 && name[1] == '.')))) {
                if (file_write(1, name, namesize) != (long)namesize || file_write(1, "\n", 1) != 1) return 9;
            }
            cookie = next;
            at += length;
        }
        if (at != (unsigned long)count || file_seek(fd, 0, 1) != (long)cookie) return 10;
        saw_eof = flags == 1;
    }
}

int main(int argc, char** argv) {
    if (argc != 2 && argc != 3) return 64;
    const int readonly = argc == 3;
    const int fd = (int)file_open(argv[1], 0x00100000, 0);
    if (fd < 0) return -fd;
    if (dir_chdir(argv[1]) != 0) return 100;
    long position = 123;
    if (dir_entries(fd, buffer, 31, &position) != -22 || position != 123) return 101;
    if (dir_entries(fd, buffer, 1024, (void*)0) != -14) return 102;
    if (dir_entries(fd, buffer, 32, &position) != 32 || position != 0 || buffer[21] != '.' || buffer[22] != 0) return 103;
    const int copy = (int)file_dup(fd);
    if (copy < 0 || dir_entries(copy, buffer, 32, &position) != 32 || position != 1 || buffer[22] != '.') return 104;
    const int other = (int)file_open(".", 0x00100000, 0);
    if (other < 0 || dir_entries(other, buffer, 32, &position) != 32 || position != 0 || file_close(other) != 0) return 105;
    if (file_seek(fd, 1, 0) != 1 || dir_entries(copy, buffer, 32, &position) != 32 || position != 1) return 106;
    const int regular = (int)file_open("item-00", 0, 0);
    if (regular < 0 || dir_entries(regular, buffer, 1024, &position) != -22 || file_close(regular) != 0) return 107;
    if (file_seek(copy, 0, 0) != 0) return 108;
    int error = dump_directory(fd, copy);
    if (error) return 120 + error;
    if (!readonly) {
        const int created = (int)file_open("zz_created", 0xa01, 0600);
        if (created < 0 || file_write(created, "new", 3) != 3 || file_close(created) != 0) return 109;
        if (dir_entries(copy, buffer, 1024, &position) != 0 || word(buffer + 1020, 4) != 1) return 110;
        if (file_seek(fd, 0, 0) != 0 || file_write(1, "--refresh--\n", 12) != 12) return 111;
        error = dump_directory(fd, copy);
        if (error) return 140 + error;
    }
    if (file_close(fd) != 0 || dir_entries(fd, buffer, 1024, &position) != -9 || file_close(copy) != 0) return 112;
    return 0;
}
