extern int guest_add(int value);
extern const char* guest_message(void);
extern long darwin_write(int fd, const void* bytes, unsigned long count);

#ifdef GUEST_EAGER_IMPORTS
static int (*volatile add_import)(int) = guest_add;
static const char* (*volatile message_import)(void) = guest_message;
#else
#define add_import guest_add
#define message_import guest_message
#endif

int main(int argc, char** argv) {
    (void)argv;
    const char* message = message_import();
    unsigned long size = 0;
    while (message[size] != '\0') {
        ++size;
    }
    if (darwin_write(1, message, size) != (long)size) {
        return 74;
    }
    return add_import(argc);
}
