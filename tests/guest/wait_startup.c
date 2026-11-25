extern unsigned long absolute_time_kernel(void);
extern unsigned raw_wait_until(unsigned long);
extern unsigned raw_clock_sleep(unsigned long, unsigned long, unsigned long, unsigned long, void*);
extern long file_write(int, const void*, unsigned long);

static volatile int initialized;

__attribute__((constructor)) static void initialize(void) {
    unsigned long counter;
    __asm__ volatile("mrs %0, CNTVCT_EL0" : "=r"(counter));
    const unsigned long start = absolute_time_kernel();
    if (counter > start || raw_wait_until(start + 100000000UL)) return;
    if (file_write(1, "init\n", 5) != 5) return;
    initialized = 1;
}

int main(void) {
    if (!initialized || file_write(1, "main\n", 5) != 5) return 100;
    unsigned long wake = 0;
    if (raw_clock_sleep(0, 1, 0, 100000000UL, &wake)) return 101;
    return file_write(1, "done\n", 5) == 5 ? 0 : 102;
}
