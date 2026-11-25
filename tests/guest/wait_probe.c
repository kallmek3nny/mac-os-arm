typedef unsigned long u64;
typedef unsigned int u32;
struct mach_time { u32 seconds; int nanoseconds; };
struct header { u32 bits, size, remote, local, voucher; int id; };
struct clock_request { struct header head; unsigned char ndr[8]; int clock; };
struct port_descriptor { u32 name, padding; unsigned short reserved; unsigned char disposition, type; };
struct clock_reply { struct header head; u32 count; struct port_descriptor port; };
union message { struct clock_request request; struct clock_reply reply; unsigned char bytes[64]; };
_Static_assert(sizeof(struct mach_time) == 8 && sizeof(struct clock_request) == 36 && sizeof(struct clock_reply) == 40,
               "Mach sleep and clock-service ABI");
extern u64 absolute_time_kernel(void);
extern u32 raw_wait_until(u64);
extern u32 raw_clock_sleep(u64, u64, u64, u64, struct mach_time*);
extern u32 mach_host_self(void);
extern u32 mach_task_self(void);
extern u32 mach_reply_port(void);
extern u32 mach_port_deallocate(u32, u32);
extern u32 mach_message(void*, u32, u32, u32, u32, u32, u32);
extern long file_write(int, const void*, u64);
extern long vm_map(void*, u64, unsigned, unsigned, int, long);
extern long vm_protect(void*, u64, unsigned);
extern long vm_unmap(void*, u64);

static int equal(const char* a, const char* b) {
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}
static u64 ticks(struct mach_time time) { return (u64)time.seconds * 1000000000 + (u32)time.nanoseconds; }
static int service(u32 host, u32 reply, int id, u32* port) {
    union message msg = {0};
    msg.request.head = (struct header){19U | (21U << 8), 36, host, reply, 0, 206};
    msg.request.ndr[4] = 1; msg.request.clock = id;
    if (mach_message(&msg, 3, 36, sizeof(msg), reply, 0, 0) || msg.reply.head.size != 40 ||
        msg.reply.head.id != 306 || msg.reply.head.bits != (0x80000000U | (18U << 8)) ||
        msg.reply.count != 1 || msg.reply.port.type || msg.reply.port.disposition != 17) return 0;
    *port = msg.reply.port.name;
    return *port != 0;
}
static u32 pause_for(int use_sleep, u32 nanoseconds) {
    struct mach_time wake = {0};
    return use_sleep ? raw_clock_sleep(0, 1, 0, nanoseconds, &wake)
                     : raw_wait_until(absolute_time_kernel() + nanoseconds);
}
struct report { u64 start, deadline, wakeup, end; u32 duration, operation; };
_Static_assert(sizeof(struct report) == 40, "native wait report");

int main(int argc, const char** argv) {
    if (argc < 2) return 100;
    const int use_sleep = equal(argv[1], "sleep");
    if (argc > 2) {
        const char* scenario = argv[2];
        if (equal(scenario, "huge")) {
            struct mach_time wake = {0};
            if (use_sleep) (void)raw_clock_sleep(0, 1, 0x7fffffffU, 0, &wake);
            else (void)raw_wait_until(~0UL);
            return 198;
        }
        if (equal(scenario, "zero")) { (void)raw_wait_until(0); return 198; }
        if (equal(scenario, "cumulative")) {
            if (pause_for(use_sleep, 100000000)) return 101;
            if (file_write(1, "one\n", 4) != 4) return 102;
            if (pause_for(use_sleep, 100000000)) return 103;
            return file_write(1, "two\n", 4) == 4 ? 0 : 104;
        }
        if (equal(scenario, "past")) {
            struct mach_time wake = {0};
            if (raw_wait_until(1)) return 105;
            if (raw_clock_sleep(0, 0, 0, 0, &wake) || !ticks(wake) || raw_clock_sleep(0, 1, 0, 0, &wake)) return 106;
            return 0;
        }
        return 107;
    }

    struct report report = {0};
    report.duration = 20000000;
    report.operation = use_sleep ? 2 : 1;
    report.start = absolute_time_kernel();
    report.deadline = report.start + report.duration;
    if (use_sleep) {
        struct mach_time wake = {0};
        if (raw_clock_sleep(0, 1, 0, report.duration, &wake)) return 108;
        if (wake.nanoseconds < 0 || wake.nanoseconds >= 1000000000) return 109;
        report.wakeup = ticks(wake);
    } else {
        if (raw_wait_until(report.deadline)) return 110;
        report.wakeup = absolute_time_kernel();
    }
    report.end = absolute_time_kernel();
    if (report.wakeup < report.deadline || report.end < report.wakeup) return 111;
    if (raw_wait_until(report.start)) return 112;
    if (!use_sleep) return file_write(1, &report, sizeof(report)) == sizeof(report) ? 0 : 113;

    const u32 host = mach_host_self(), task = mach_task_self(), reply = mach_reply_port();
    u32 system = 0, calendar = 0;
    if (!host || !task || !reply || !service(host, reply, 0, &system) || !service(host, reply, 1, &calendar)) return 114;
    struct mach_time wake = {0x12345678U, 0x12345678};
    if (raw_clock_sleep(calendar, 99, 1, 1000000000, &wake) != 5 || wake.seconds != 0x12345678U || wake.nanoseconds != 0x12345678) return 115;
    if (raw_clock_sleep((1UL << 40) | system, (1UL << 40) | 1, (1UL << 40), (1UL << 40), &wake) || ticks(wake) > absolute_time_kernel()) return 116;
    if (raw_clock_sleep(0, 1, 7, 1000000000, &wake) != 18 || wake.seconds != 7 || wake.nanoseconds != 1000000000) return 117;
    if (raw_clock_sleep(0, 1, 3, 0xffffffffU, &wake) != 18 || wake.seconds != 3 || wake.nanoseconds != -1) return 118;
    if (raw_clock_sleep(0, 0x100, 9, 11, &wake) != 18 || wake.seconds != 9 || wake.nanoseconds != 11) return 119;
    if (raw_clock_sleep(0, 1, 0xffffffffU, 0, &wake) || ticks(wake) > absolute_time_kernel()) return 120;
    if (raw_clock_sleep(0, 1, 0, 1000000, (void*)1)) return 121;
    if (raw_clock_sleep(0, 2, 0, 0, (void*)1) != 18) return 122;

    const long mapping = vm_map(0, 32768, 3, 0x41002, -1, 0);
    if (mapping <= 0) return 123;
    unsigned char* target = (unsigned char*)mapping + 16380;
    for (unsigned i = 0; i < 8; ++i) target[i] = 0xa5;
    if (vm_protect((void*)(mapping + 16384), 16384, 1) || raw_clock_sleep(0, 1, 0, 1000000, (void*)target)) return 124;
    for (unsigned i = 0; i < 8; ++i) if (target[i] != 0xa5) return 125;
    if (vm_unmap((void*)mapping, 32768)) return 126;
    if (mach_port_deallocate(task, system) || raw_clock_sleep(system, 1, 0, 0, &wake) != 4 ||
        mach_port_deallocate(task, calendar) || mach_port_deallocate(task, host)) return 127;
    return file_write(1, &report, sizeof(report)) == sizeof(report) ? 0 : 128;
}
