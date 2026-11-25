#include "semaphore_client.h"

struct timespec64 { long seconds, nanoseconds; };
struct timeval64 { long seconds; int microseconds; u32 padding; };
_Static_assert(sizeof(struct timespec64) == 16 && sizeof(struct timeval64) == 16, "Darwin LP64 time layouts");
extern long raw_gettimeofday(struct timeval64*, void*, u64*);
static u32 clock_port, clock_semaphore;
static int guest_errno;

static int initialize_sleep(void) {
    return clock_semaphore != 0 || (!client_clock_service(&clock_port) && !client_create(0, 0, &clock_semaphore));
}

// Independent libc-style caller following Apple's UNIX03 nanosleep sequence:
// acquire a clock and zero-count semaphore; interpret ETIMEDOUT as successful
// sleep; compute a remainder only on EINTR. Cancellation is not modeled here.
static int nanosleep_style(const struct timespec64* requested, struct timespec64* remaining, int nocancel) {
    if (!requested || requested->seconds < 0 || requested->nanoseconds >= 1000000000L) { guest_errno = 22; return -1; }
    if (!initialize_sleep()) { guest_errno = 22; return -1; }
    struct mach_time completion = {0};
    if (remaining && client_clock_time(clock_port, &completion)) { guest_errno = 22; return -1; }
    const long status = nocancel ? semwait_signal_nocancel(clock_semaphore, 0, 1, 1, requested->seconds, (u64)requested->nanoseconds)
                                : semwait_signal(clock_semaphore, 0, 1, 1, requested->seconds, (u64)requested->nanoseconds);
    if (status == -60) return 0;
    guest_errno = status == -4 ? 4 : 22;
    if (status == -4 && remaining) {
        struct mach_time current = {0};
        if (client_clock_time(clock_port, &current)) return -1;
        completion.seconds += (u32)requested->seconds;
        completion.nanoseconds += (int)requested->nanoseconds;
        if (completion.nanoseconds >= 1000000000) { ++completion.seconds; completion.nanoseconds -= 1000000000; }
        if (completion.seconds > current.seconds ||
            (completion.seconds == current.seconds && completion.nanoseconds > current.nanoseconds)) {
            completion.seconds -= current.seconds;
            completion.nanoseconds -= current.nanoseconds;
            if (completion.nanoseconds < 0) { --completion.seconds; completion.nanoseconds += 1000000000; }
            remaining->seconds = completion.seconds; remaining->nanoseconds = completion.nanoseconds;
        } else { remaining->seconds = 0; remaining->nanoseconds = 0; }
    }
    return -1;
}

#if defined(SEMWAIT_STARTUP)
static volatile int initialized;
__attribute__((constructor)) static void initialize(void) {
    const struct timespec64 request = {0, 20000000};
    if (nanosleep_style(&request, 0, 0)) return;
    if (file_write(1, "init\n", 5) != 5) return;
    initialized = 1;
}
#endif

int main(int argc, const char** argv) {
#if defined(SEMWAIT_STARTUP)
    if (!initialized || file_write(1, "main\n", 5) != 5) return 100;
#endif
    if (!initialize_sleep()) return 101;
    if (argc > 1 && argv[1][0] == 'b') {
        const struct timespec64 long_sleep = {1, 0};
        (void)nanosleep_style(&long_sleep, 0, 0);
        return 199;
    }
    struct semaphore_report report = {0};
    report.api = 2; report.duration = 40000000;
    const struct timespec64 short_sleep = {0, 20000000};
    struct timespec64 remaining = {123, 456};
    report.before = absolute_time_kernel();
    if (nanosleep_style(&short_sleep, &remaining, 0) || nanosleep_style(&short_sleep, 0, 1)) return 102;
    report.after = absolute_time_kernel();
    if (report.after - report.before < report.duration || remaining.seconds != 123 || remaining.nanoseconds != 456) return 103;
    const struct timespec64 invalid = {0, 1000000000};
    if (nanosleep_style(&invalid, 0, 0) != -1 || guest_errno != 22) return 104;
    // XNU deliberately reports EINTR after immediately acquiring a truncated
    // >32-bit timeout. This exercises the caller's interruption/remainder path.
    const struct timespec64 oversized = {1L << 32, 0};
    if (semaphore_signal(clock_semaphore) || nanosleep_style(&oversized, &remaining, 0) != -1 || guest_errno != 4 ||
        remaining.seconds || remaining.nanoseconds) return 105;
    if (semwait_signal(clock_semaphore, 0, 1, 1, 0, 0) != -60) return 106;
    if (semaphore_signal(clock_semaphore) || semwait_signal_nocancel(clock_semaphore, 0, 1, 1, 0xffffffffL, 0)) return 107;
    if (semaphore_signal(clock_semaphore) || semwait_signal(clock_semaphore, 0, 0, 0, -1, 0xffffffffU)) return 108;
    if (semwait_signal(0, 0, 1, 1, 0, 0xffffffffU) != -22 || semwait_signal(mach_task_self(), 0, 1, 1, 0, 0) != -22) return 109;
    u32 mutex = 0;
    if (client_create(0, 0, &mutex) || semwait_signal(clock_semaphore, mutex, 1, 1, 0, 0) != -60 || semaphore_wait(mutex)) return 110;
    struct timeval64 wall = {0};
    if (raw_gettimeofday(&wall, 0, 0) || semwait_signal(clock_semaphore, 0, 1, 0, wall.seconds - 1, 0xffffffffU) != -60) return 111;
    // Convert a nearby absolute realtime deadline into the native wait domain.
    const u64 target_us = (u64)wall.seconds * 1000000 + (u32)wall.microseconds + 10000;
    if (semwait_signal_nocancel(clock_semaphore, 0, 1, 0, (long)(target_us / 1000000), (target_us % 1000000) * 1000) != -60) return 112;
    if (raw_gettimeofday(&wall, 0, 0) || (u64)wall.seconds * 1000000 + (u32)wall.microseconds < target_us) return 113;
    if (client_destroy(mutex) || client_destroy(clock_semaphore) || mach_port_deallocate(mach_task_self(), clock_port)) return 114;
    return file_write(1, &report, sizeof(report)) == sizeof(report) ? 0 : 115;
}
