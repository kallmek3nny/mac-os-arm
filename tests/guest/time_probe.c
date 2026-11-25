typedef unsigned long u64;
typedef unsigned int u32;
struct timeval64 { long seconds; int microseconds; u32 padding; };
struct timebase { u32 numerator, denominator; };
extern unsigned timebase_info(struct timebase*);
extern u64 absolute_time_kernel(void);
extern long raw_gettimeofday(struct timeval64*, void*, u64*);
extern long raw_sysctl(const int*, u64, void*, u64*, const void*, u64);
extern long raw_sysctlbyname(const char*, u64, void*, u64*, const void*, u64);
extern long file_write(int, const void*, u64);
extern long vm_map(void*, u64, unsigned, unsigned, int, long);
extern long vm_protect(void*, u64, unsigned);
extern long vm_unmap(void*, u64);
_Static_assert(sizeof(struct timeval64) == 16 && sizeof(struct timebase) == 8, "Darwin time layouts");

static u64 physical(void) { u64 value; __asm__ volatile("mrs %0, CNTPCT_EL0" : "=r"(value)); return value; }
static u64 virtual_counter(void) { u64 value; __asm__ volatile("isb\n\tmrs %0, CNTVCT_EL0" : "=r"(value) : : "memory"); return value; }
static u64 frequency(void) { u64 value; __asm__ volatile("mrs %0, CNTFRQ_EL0" : "=r"(value)); return value; }

// Source-grounded arm64 libsyscall selection: zero means use the -3 trap.
// Direct reads above independently exercise the virtualized MRS path too.
static u64 absolute_time(void) {
    volatile unsigned char* enabled = (volatile unsigned char*)0xfffffc090UL;
    volatile u64* offset = (volatile u64*)0xfffffc088UL;
    if (!*enabled) return absolute_time_kernel();
    u64 before, after, counter;
    do { before = *offset; counter = virtual_counter(); after = *offset; } while (before != after);
    return counter + before;
}
struct report { u64 first, last, paired, calendar_us; u32 frequency, numerator, denominator, reserved; };
_Static_assert(sizeof(struct report) == 48, "counter probe report");

int main(void) {
    const u64 marker = 0xa5a5a5a5a5a5a5a5UL;
    struct report report = {0};
    struct timebase scale = {0, 0};
    if (timebase_info(&scale) || scale.numerator != 1 || scale.denominator != 1) return 100;
    report.numerator = scale.numerator; report.denominator = scale.denominator;
    report.frequency = (u32)frequency();
    if (report.frequency != 1000000000U) return 101;
    u64 named_frequency = 0, size = 8;
    if (raw_sysctlbyname("hw.tbfrequency", 14, &named_frequency, &size, 0, 0) || size != 8 || named_frequency != report.frequency) return 102;
    const int oid[2] = {6, 23}; size = 8; named_frequency = marker;
    if (raw_sysctl(oid, 2, &named_frequency, &size, 0, 0) || size != 4 || (u32)named_frequency != report.frequency ||
        (named_frequency >> 32) != 0xa5a5a5a5U) return 103;
    report.first = absolute_time();
    u64 previous = report.first;
    for (unsigned i = 0; i < 32; ++i) {
        const u64 p = physical(), v = virtual_counter(), k = absolute_time_kernel();
        if (previous > p || p > v || v > k) return 104;
        previous = k;
    }
    if (previous <= report.first) return 105;
    struct timeval64 wall = {0};
    const u64 lower = virtual_counter();
    if (raw_gettimeofday(&wall, 0, &report.paired)) return 106;
    const u64 upper = physical();
    if (lower > report.paired || report.paired > upper || wall.seconds <= 0 || wall.microseconds < 0 ||
        wall.microseconds >= 1000000 || wall.padding != 0) return 107;
    report.calendar_us = (u64)wall.seconds * 1000000 + (u32)wall.microseconds;
    u64 zone = marker, tick = marker;
    if (raw_gettimeofday(&wall, &zone, &tick) || zone || tick < report.paired) return 108;
    tick = marker;
    if (raw_gettimeofday(&wall, (void*)1, &tick) != -14 || tick != marker) return 109;
    zone = marker;
    if (raw_gettimeofday(&wall, &zone, (void*)1) != -14 || zone) return 110;
    if (raw_gettimeofday(0, 0, &tick) || tick < report.paired || raw_gettimeofday(0, 0, 0)) return 111;
    if (timebase_info((void*)1) != 0) return 112;

    const long mapping = vm_map(0, 32768, 3, 0x41002, -1, 0);
    if (mapping <= 0) return 113;
    unsigned char* target = (unsigned char*)mapping + 16380;
    for (unsigned i = 0; i < 8; ++i) target[i] = 0xa5;
    if (vm_protect((void*)(mapping + 16384), 16384, 1)) return 114;
    if (timebase_info((void*)target) || raw_gettimeofday(0, 0, (void*)target) != -14) return 115;
    for (unsigned i = 0; i < 8; ++i) if (target[i] != 0xa5) return 116;
    if (vm_protect((void*)(mapping + 16384), 16384, 3) || timebase_info((void*)target)) return 117;
    if (target[0] != 1 || target[4] != 1 || target[1] || target[7] || vm_unmap((void*)mapping, 32768)) return 118;
    report.last = absolute_time();
    if (report.last <= report.first || report.last < report.paired) return 119;
    return file_write(1, &report, sizeof(report)) == sizeof(report) ? 0 : 120;
}
