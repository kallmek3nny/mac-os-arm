typedef unsigned long u64;
typedef unsigned int u32;
struct header { u32 bits, size, remote, local, voucher; int id; };
struct service_request { struct header head; unsigned char ndr[8]; int clock; };
struct port_descriptor { u32 name, padding; unsigned short reserved; unsigned char disposition, type; };
struct service_reply { struct header head; u32 descriptors; struct port_descriptor clock; };
struct time_reply { struct header head; unsigned char ndr[8]; int result; u32 seconds; int nanoseconds; };
struct timeval64 { long seconds; int microseconds; u32 padding; };
union message { struct service_request request; struct service_reply service; struct time_reply time; unsigned char bytes[128]; };
_Static_assert(sizeof(struct service_request) == 36 && sizeof(struct service_reply) == 40 && sizeof(struct time_reply) == 44,
               "MIG clock message sizes");
_Static_assert(sizeof(struct port_descriptor) == 12 && __builtin_offsetof(struct service_reply, clock) == 28,
               "received port descriptor layout");
extern u32 mach_host_self(void);
extern u32 mach_task_self(void);
extern u32 mach_reply_port(void);
extern u32 mach_port_deallocate(u32, u32);
extern u32 mach_message(void*, u32, u32, u32, u32, u32, u32);
extern u64 absolute_time_kernel(void);
extern long raw_gettimeofday(struct timeval64*, void*, u64*);
extern long file_write(int, const void*, u64);
extern long vm_map(void*, u64, unsigned, unsigned, int, long);
extern long vm_protect(void*, u64, unsigned);
extern long vm_unmap(void*, u64);
static u32 host, reply_port;
static union message message;

static void prepare(u32 port, int id, u32 size) {
    for (unsigned i = 0; i < sizeof(message); ++i) message.bytes[i] = 0;
    message.request.head = (struct header){19U | (21U << 8), size, port, reply_port, 0, id};
    message.request.ndr[4] = 1;
}
static int error_reply(int id, int error) {
    return message.time.head.id == id + 100 && message.time.head.size == 36 && message.time.head.bits == (18U << 8) &&
        message.time.ndr[4] == 1 && message.time.result == error;
}
static int port_reply(u32* port) {
    if (message.service.head.bits != (0x80000000U | (18U << 8)) || message.service.head.size != 40 || message.service.head.id != 306 ||
        message.service.head.local != reply_port || message.service.head.remote || message.service.head.voucher ||
        message.service.descriptors != 1 || message.service.clock.type || message.service.clock.disposition != 17 ||
        message.service.clock.padding || message.service.clock.reserved || !message.service.clock.name) return 0;
    *port = message.service.clock.name;
    return 1;
}
static int clock_service(int id, u32* port) {
    prepare(host, 206, 36); message.request.clock = id;
    return !mach_message(&message, 3, 36, sizeof(message), reply_port, 0, 0) && port_reply(port);
}
static u32 clock_read(u32 port, u64* result) {
    prepare(port, 1000, 24);
    const u32 status = mach_message(&message, 3, 24, sizeof(message), reply_port, 0, 0);
    if (status) return status;
    if (message.time.head.size != 44 || message.time.head.id != 1100 || message.time.result || message.time.nanoseconds < 0 ||
        message.time.nanoseconds >= 1000000000 || message.time.ndr[4] != 1) return 0xffffffffU;
    *result = (u64)message.time.seconds * 1000000000 + (u32)message.time.nanoseconds;
    return 0;
}
struct report { u64 first, last, calendar_us; u32 descriptor_size, reserved; };
_Static_assert(sizeof(struct report) == 32, "clock service probe report");

int main(void) {
    struct report report = {0};
    host = mach_host_self(); reply_port = mach_reply_port();
    const u32 task = mach_task_self();
    u32 system = 0, calendar = 0, duplicate = 0;
    if (!host || !reply_port || !task || !clock_service(0, &system) || !clock_service(1, &calendar) || system == calendar) return 100;
    report.first = absolute_time_kernel();
    u64 ticks = 0;
    if (clock_read(system, &ticks) || ticks < report.first || ticks > absolute_time_kernel()) return 101;
    struct timeval64 before = {0}, after = {0};
    if (raw_gettimeofday(&before, 0, 0) || clock_read(calendar, &ticks) || raw_gettimeofday(&after, 0, 0)) return 102;
    report.calendar_us = ticks / 1000;
    if (ticks % 1000 || report.calendar_us < (u64)before.seconds * 1000000 + (u32)before.microseconds ||
        report.calendar_us > (u64)after.seconds * 1000000 + (u32)after.microseconds) return 103;
    if (!clock_service(1, &duplicate) || duplicate != calendar || mach_port_deallocate(task, calendar) || clock_read(calendar, &ticks) ||
        mach_port_deallocate(task, duplicate) || clock_read(calendar, &ticks) != 0x10000003U || !clock_service(1, &calendar)) return 104;
    if (mach_port_deallocate(task, system)) return 105;
    prepare(host, 206, 36); message.request.clock = 0;
    if (mach_message(&message, 1, 36, 0, 0, 0, 0) || mach_port_deallocate(task, host) ||
        clock_read(system, &ticks) != 0x10000003U || mach_message(&message, 2, 0, 39, reply_port, 0, 0) != 0x10004004U) return 106;
    const long mapping = vm_map(0, 32768, 3, 0x41002, -1, 0);
    if (mapping <= 0) return 107;
    unsigned char* target = (unsigned char*)mapping + 16380;
    for (unsigned i = 0; i < 40; ++i) target[i] = 0xa5;
    if (vm_protect((void*)(mapping + 16384), 16384, 1) || mach_message(target, 2, 0, 40, reply_port, 0, 0) != 0x10004008U ||
        clock_read(system, &ticks) != 0x10000003U) return 108;
    for (unsigned i = 0; i < 40; ++i) if (target[i] != 0xa5) return 109;
    if (vm_protect((void*)(mapping + 16384), 16384, 3) || mach_message(&message, 2, 0, 40, reply_port, 0, 0) ||
        !port_reply(&duplicate) || duplicate != system || clock_read(system, &ticks) || vm_unmap((void*)mapping, 32768)) return 110;
    host = mach_host_self();
    prepare(host, 206, 36); message.request.clock = -1;
    if (mach_message(&message, 3, 36, sizeof(message), reply_port, 0, 0) || !error_reply(206, 4)) return 111;
    prepare(host, 206, 36); message.request.ndr[4] = 0;
    if (mach_message(&message, 3, 36, sizeof(message), reply_port, 0, 0) || !error_reply(206, -304)) return 112;
    prepare(calendar, 1001, 24);
    if (mach_message(&message, 3, 24, sizeof(message), reply_port, 0, 0) || !error_reply(1001, -304)) return 113;
    prepare(calendar, 1002, 24);
    if (mach_message(&message, 3, 24, sizeof(message), reply_port, 0, 0) || !error_reply(1002, -303)) return 113;
    prepare(system, 1000, 28);
    if (mach_message(&message, 3, 28, sizeof(message), reply_port, 0, 0) || !error_reply(1000, -304)) return 114;
    prepare(system, 1000, 24);
    if (mach_message(&message, 3, 24, 40, reply_port, 0, 0) != 0x10004004U ||
        mach_message(&message, 2, 0, 44, reply_port, 0, 0) || message.time.head.id != 1100 || message.time.result) return 115;
    report.last = absolute_time_kernel(); report.descriptor_size = sizeof(struct port_descriptor);
    if (report.last <= report.first || mach_port_deallocate(task, system) || mach_port_deallocate(task, calendar) || mach_port_deallocate(task, host)) return 116;
    return file_write(1, &report, sizeof(report)) == sizeof(report) ? 0 : 117;
}
