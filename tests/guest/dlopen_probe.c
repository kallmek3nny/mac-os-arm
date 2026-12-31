// Exercises dlopen / dlsym / dlclose of an on-disk compiled ARM64 dylib through
// stock macOS 27 /usr/lib/dyld (including __attribute__((constructor)) execution).
extern void *dlopen(const char *, int);
extern void *dlsym(void *, const char *);
extern int dlclose(void *);
extern const char *dlerror(void);
extern int puts(const char *);

static int loader_error(int status) {
    const char *error = dlerror();
    if (error) puts(error);
    return status;
}

int main(void) {
    void *handle = dlopen("/libplugin.dylib", 2 /* RTLD_NOW */);
    if (!handle) return loader_error(1);
    int (*compute)(int, int) = (int (*)(int, int))dlsym(handle, "compute_answer");
    if (!compute) return loader_error(2);
    int value = compute(4, 8);
    if (value != 43) return 3;
    if (dlclose(handle) != 0) return loader_error(4);
    return puts("stock dyld dlopen") < 0 ? 5 : 43;
}
