// Exercises MAP_JIT allocation, pthread_jit_write_protect_np, sys_icache_invalidate,
// and in-place ARM64 JIT code rewriting inside stock macOS 27 libSystem.
extern void *mmap(void *, unsigned long, int, int, int, long);
extern int munmap(void *, unsigned long);
extern void pthread_jit_write_protect_np(int);
extern void sys_icache_invalidate(void *, unsigned long);
extern int puts(const char *);

int main(void) {
    // PROT_READ|PROT_WRITE|PROT_EXEC = 7; MAP_PRIVATE|MAP_ANON|MAP_JIT = 0x1802
    unsigned int *code = (unsigned int *)mmap(0, 16384, 7, 0x1802, -1, 0);
    if (code == (void *)-1 || !code) return 1;

    pthread_jit_write_protect_np(0);
    code[0] = 0x0b010000U; // add w0, w0, w1
    code[1] = 0xd65f03c0U; // ret
    pthread_jit_write_protect_np(1);
    sys_icache_invalidate(code, 8);

    int (*fn)(int, int) = (int (*)(int, int))(void *)code;
    int first = fn(20, 23);
    if (first != 43) return 2;

    // Rewrite the same JIT address with a different ARM64 instruction to verify
    // IC IVAU / code-generation cache invalidation in block-mode Dynarmic.
    pthread_jit_write_protect_np(0);
    code[0] = 0x4b010000U; // sub w0, w0, w1
    code[1] = 0xd65f03c0U; // ret
    pthread_jit_write_protect_np(1);
    sys_icache_invalidate(code, 8);

    int second = fn(50, 7);
    if (second != 43) return 3;

    if (munmap(code, 16384) != 0) return 4;
    return puts("stock MAP_JIT codegen") < 0 ? 5 : 43;
}
