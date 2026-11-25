typedef unsigned long u64;
typedef unsigned int u32;
extern u64 absolute_time_kernel(void);
extern u64 continuous_time_kernel(void);
extern long file_write(int, const void*, u64);

#define CLOCK_BYTE(offset) (*(volatile unsigned char*)(0xfffffc000UL + (offset)))
#define CLOCK_WORD(offset) (*(volatile u64*)(0xfffffc000UL + (offset)))

// Source-derived software paths from XNU libsyscall's time wrappers. The guest
// still executes each load, barrier, counter read and retry through Dynarmic.
static u64 absolute_time(void) {
    if (!CLOCK_BYTE(0x90)) return absolute_time_kernel();
    u64 first, second, counter;
    do {
        first = CLOCK_WORD(0x88);
        __asm__ volatile("isb\n\tmrs %0, CNTVCT_EL0" : "=r"(counter) : : "memory");
        second = CLOCK_WORD(0x88);
    } while (first != second);
    return counter + first;
}

static u64 continuous_time(u32* retries) {
    u64 first, second, absolute;
    do {
        first = CLOCK_WORD(0x98);
        absolute = absolute_time();
        second = CLOCK_WORD(0x98);
        if (first != second) ++*retries;
    } while (first != second);
    return absolute + first;
}

static u64 approximate_time(void) {
    return CLOCK_BYTE(0xc8) ? CLOCK_WORD(0xc0) : absolute_time();
}

static u64 continuous_approximate_time(void) {
    const u64 base = CLOCK_WORD(0x98);
    return base + approximate_time();
}

struct report {
    u64 absolute_before, absolute_after, continuous_before, continuous_after;
    u64 user_continuous, approximate, continuous_approximate, timebase;
    u32 retries, flags;
};
_Static_assert(sizeof(struct report) == 72, "continuous clock report");

static int emit_report(void) {
    struct report r = {0};
    r.flags = CLOCK_BYTE(0x90) | ((u32)CLOCK_BYTE(0x91) << 8) | ((u32)CLOCK_BYTE(0xc8) << 16);
    if (r.flags != 0x10001) return 100;
    r.absolute_before = absolute_time();
    r.continuous_before = continuous_time_kernel();
    r.user_continuous = continuous_time(&r.retries);
    r.approximate = approximate_time();
    r.continuous_approximate = continuous_approximate_time();
    r.timebase = CLOCK_WORD(0x98);
    r.continuous_after = continuous_time_kernel();
    r.absolute_after = absolute_time();
    if (r.absolute_before > r.approximate || r.approximate > r.absolute_after ||
        r.continuous_before > r.continuous_after || r.absolute_before > r.user_continuous ||
        r.user_continuous > r.continuous_after || r.continuous_approximate > r.continuous_after ||
        r.continuous_approximate < r.approximate || r.timebase > r.continuous_after - r.absolute_before) return 101;
    if (file_write(1, &r, sizeof(r)) != sizeof(r)) return 102;
    // Exercise kernel-style copyin after the SVC returns from the CPU backend.
    return file_write(1, (const void*)0xfffffc0c0UL, 8) == 8 ? 0 : 103;
}

#if defined(CLOCK_STARTUP)
static volatile int initialized;
__attribute__((constructor)) static void initialize(void) { initialized = emit_report() == 0; }
#endif

int main(void) {
#if defined(CLOCK_STARTUP)
    if (!initialized) return 104;
#endif
    return emit_report();
}
