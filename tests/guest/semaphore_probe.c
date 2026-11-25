#include "semaphore_client.h"

int main(int argc, const char** argv) {
    u32 a = 0, b = 0;
    if (client_create(2, 0, &a) || client_create(0, 0, &b) || a == b) return 100;
    if (argc > 1 && argv[1][0] == 'b') { (void)semaphore_timedwait(b, 1, 0); return 199; }
    if (semaphore_wait(a) || semaphore_timedwait(a, 0, 0) || semaphore_timedwait(a, 0, 0) != 49) return 101;
    if (semaphore_signal_all(a) || semaphore_timedwait(a, 0, 0) != 49 || semaphore_signal(a) || semaphore_wait(a)) return 102;
    if (semaphore_timedwait_signal(a, b, 0, 0) != 49 || semaphore_wait(b)) return 103;
    if (semaphore_timedwait_signal(a, a, 0, 0) != 49 || semaphore_wait(a)) return 104;
    if (semaphore_wait_signal(a, a) || semaphore_timedwait(a, 0, 0) != 49 || semaphore_timedwait_signal(a, a, 0, 1)) return 105;
    if (semaphore_timedwait(0, 0, 0xffffffffU) != 18 || semaphore_wait(0) != 15 || semaphore_wait(mach_task_self()) != 20) return 106;
    u32 unused = 0;
    if (client_create(-1, 0, &unused) != 4 || client_create(0, 1, &unused) != 4) return 107;
    for (unsigned i = 0; i < 3; ++i) {
        const int policy = i == 0 ? 2 : i == 1 ? 4 : 6;
        if (client_create(0, policy, &unused) || client_destroy(unused)) return 108;
    }
    const u64 high = 1UL << 40;
    if (semaphore_signal(high | a) || semaphore_timedwait(high | a, high, high)) return 109;
    struct semaphore_report report = {0};
    report.api = 1; report.duration = 20000000;
    report.before = absolute_time_kernel();
    if (semaphore_timedwait(a, 0, report.duration) != 49) return 110;
    report.after = absolute_time_kernel();
    if (report.after - report.before < report.duration) return 111;
    const u32 old = a;
    if (client_destroy(a) || semaphore_signal(a) != 15 || client_create(1, 0, &a) || a == old) return 112;
    if (mach_port_deallocate(mach_task_self(), a) || semaphore_wait(a) != 15 || client_destroy(b)) return 113;
    // Creation/destruction repeatedly reclaims capacity while retiring names.
    u32 previous = a;
    for (unsigned i = 0; i < 80; ++i) {
        if (client_create(1, 0, &a) || a == previous || semaphore_wait(a) || client_destroy(a)) return 114;
        previous = a;
    }
    return file_write(1, &report, sizeof(report)) == sizeof(report) ? 0 : 115;
}
