static volatile int initialized;
extern long library_getpid(void);

__attribute__((constructor)) static void initialize_library(void) {
    initialized = library_getpid() > 0 ? 40 : -40;
}

int guest_add(int value) {
    return initialized + value;
}

const char* guest_message(void) {
    return "compiled dylib\n";
}
