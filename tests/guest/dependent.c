extern int guest_add(int value);
extern const char* guest_message(void);
extern long darwin_write(int fd, const void* bytes, unsigned long count);

int main(int argc, char** argv) {
    (void)argv;
    const char* message = guest_message();
    unsigned long size = 0;
    while (message[size] != '\0') {
        ++size;
    }
    if (darwin_write(1, message, size) != (long)size) {
        return 74;
    }
    return guest_add(argc);
}
