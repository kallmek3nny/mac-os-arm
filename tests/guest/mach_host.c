extern unsigned mach_host_self(void);
extern unsigned mach_task_self(void);
extern unsigned mach_reply_port(void);
extern unsigned mach_port_deallocate(unsigned, unsigned);
extern unsigned mach_message(void*, unsigned, unsigned, unsigned, unsigned, unsigned, unsigned);
extern long raw_sysctlbyname(const char*, unsigned long, void*, unsigned long*, const void*, unsigned long);
extern long file_write(int, const void*, unsigned long);
extern long vm_map(void*, unsigned long, unsigned, unsigned, int, long);
extern long vm_protect(void*, unsigned long, unsigned);
extern long vm_unmap(void*, unsigned long);

typedef unsigned int u32;
typedef unsigned long u64;
struct header { u32 bits, size, remote, local, voucher; int id; };
struct request { struct header head; unsigned char ndr[8]; int flavor; u32 capacity; };
#pragma pack(push, 4)
struct info_reply { struct header head; unsigned char ndr[8]; int result; u32 count; int data[68]; };
struct page_reply { struct header head; unsigned char ndr[8]; int result; u64 page_size; };
struct basic_info {
    int max_cpus, available;
    u32 legacy_memory;
    int cpu_type, cpu_subtype, thread_type, physical, physical_max, logical, logical_max;
    u64 max_memory;
};
#pragma pack(pop)
_Static_assert(sizeof(struct header) == 24 && sizeof(struct request) == 40, "MIG request layout");
_Static_assert(sizeof(struct info_reply) == 312 && __builtin_offsetof(struct info_reply, data) == 40, "variable host_info reply layout");
_Static_assert(sizeof(struct page_reply) == 44 && __builtin_offsetof(struct page_reply, page_size) == 36, "LP64 page-size reply uses four-byte packing");
_Static_assert(sizeof(struct basic_info) == 48 && __builtin_offsetof(struct basic_info, max_memory) == 40, "HOST_BASIC_INFO layout");

union message { struct request request; struct info_reply info; struct page_reply page; unsigned char bytes[312]; };
static union message message;
static u32 host, reply_port;

static u64 word(const unsigned char* bytes, unsigned size) {
    u64 value = 0;
    for (unsigned i = 0; i < size; ++i) value |= (u64)bytes[i] << (i * 8);
    return value;
}
static void prepare(int id, int flavor, u32 capacity) {
    for (unsigned i = 0; i < sizeof(message); ++i) message.bytes[i] = 0xa5;
    message.request.head = (struct header){19U | (21U << 8), id == 202 ? 24U : 40U, host, reply_port, 0, id};
    for (unsigned i = 0; i < 8; ++i) message.request.ndr[i] = i == 4;
    message.request.flavor = flavor;
    message.request.capacity = capacity;
}
static int is_reply(int id, int code, u32 size) {
    if (message.info.head.bits != (18U << 8) || message.info.head.size != size || message.info.head.remote != 0 ||
        message.info.head.local != reply_port || message.info.head.voucher != 0 || message.info.head.id != id + 100 ||
        message.info.result != code) return 0;
    for (unsigned i = 0; i < 8; ++i) if (message.info.ndr[i] != (i == 4)) return 0;
    return 1;
}
static unsigned rpc(void) {
    return mach_message(&message, 3, message.request.head.size, sizeof(message), reply_port, 0, 0);
}
// A small CountInOut client following the published MIG ABI: errors never
// modify the caller's array or count, and old basic-info results are complete.
static long host_info(int flavor, int* output, u32* count) {
    const u32 capacity = *count;
    prepare(200, flavor, capacity);
    const unsigned transport = rpc();
    if (transport) return transport;
    if (message.info.result) return is_reply(200, message.info.result, 36) ? message.info.result : -301;
    if (message.info.count > capacity || message.info.count > 68 ||
        !is_reply(200, 0, 40 + message.info.count * 4)) return -301;
    for (unsigned i = 0; i < message.info.count; ++i) output[i] = message.info.data[i];
    *count = message.info.count;
    return 0;
}
static long page_size(u64* size) {
    prepare(202, 0, 0);
    const unsigned transport = rpc();
    if (transport) return transport;
    if (!is_reply(202, 0, 44)) return -301;
    *size = message.page.page_size;
    return 0;
}
struct report { u64 memory, page; u32 cpus, cpu_type, legacy_memory, reserved; };
_Static_assert(sizeof(struct report) == 32, "native checker report");

int main(void) {
    struct report report = {0, 0, 0, 0, 0, 0};
    host = mach_host_self();
    const u32 another_host = mach_host_self(), task = mach_task_self();
    reply_port = mach_reply_port();
    if (!host || host != another_host || !reply_port || !task) return 100;
    if (page_size(&report.page) || report.page != 16384 || mach_port_deallocate(task, host) ||
        page_size(&report.page) || mach_port_deallocate(task, another_host) || page_size(&report.page) != 0x10000003) return 101;
    host = mach_host_self();
    int data[68]; u32 count = 68;
    if (host_info(1, data, &count) || count != 12 || !is_reply(200, 0, 88) || message.bytes[88] != 0xa5) return 102;
    report.memory = (u32)data[10] | ((u64)(u32)data[11] << 32);
    report.cpus = (u32)data[0]; report.cpu_type = (u32)data[3]; report.legacy_memory = (u32)data[2];
    if (report.cpus != 1 || data[1] != 1 || report.cpu_type != 0x0100000c || data[4] || data[5] ||
        data[6] != 1 || data[7] != 1 || data[8] != 1 || data[9] != 1 || report.memory == 0 ||
        report.legacy_memory != (report.memory < 0x80000000UL ? report.memory : 0x80000000UL)) return 103;
    u64 memory = 0, guest_page = 0, size = 8; u32 cpus = 0, cpu_type = 0;
    if (raw_sysctlbyname("hw.memsize", 10, &memory, &size, 0, 0) || size != 8 || memory != report.memory) return 104;
    size = 8;
    if (raw_sysctlbyname("hw.pagesize", 11, &guest_page, &size, 0, 0) || size != 8 || guest_page != report.page) return 105;
    size = 4;
    if (raw_sysctlbyname("hw.ncpu", 7, &cpus, &size, 0, 0) || size != 4 || cpus != report.cpus) return 106;
    size = 4;
    if (raw_sysctlbyname("hw.cputype", 10, &cpu_type, &size, 0, 0) || size != 4 || cpu_type != report.cpu_type) return 107;
    for (unsigned capacity = 5; capacity < 12; ++capacity) {
        for (unsigned i = 0; i < 68; ++i) data[i] = 0x12345678;
        count = capacity;
        if (host_info(1, data, &count) || count != 5 || !is_reply(200, 0, 60) || data[0] != 1 || data[3] != 0x0100000c ||
            data[5] != 0x12345678 || (u32)data[2] != report.legacy_memory) return 108;
    }
    for (unsigned capacity = 0; capacity < 5; ++capacity) {
        count = capacity; data[0] = 0x12345678;
        if (host_info(1, data, &count) != 5 || count != capacity || data[0] != 0x12345678 || !is_reply(200, 5, 36)) return 109;
    }
    count = ~0U;
    if (host_info(1, data, &count) || count != 12) return 110;
    count = 2;
    if (host_info(12, data, &count) || count != 2 || (u32)data[0] != report.cpu_type || data[1] != 0 || !is_reply(200, 0, 48)) return 111;
    count = 1; data[0] = 0x12345678;
    if (host_info(12, data, &count) != 5 || count != 1 || data[0] != 0x12345678) return 112;
    count = 8;
    if (host_info(5, data, &count) || count != 8 || !is_reply(200, 0, 72)) return 113;
    const int priorities[8] = {80, 80, 64, 31, 0, 0, 0, 79};
    for (unsigned i = 0; i < 8; ++i) if (data[i] != priorities[i]) return 114;
    count = 7;
    if (host_info(5, data, &count) != 5 || count != 7) return 115;
    count = 68;
    if (host_info(999, data, &count) != 4 || count != 68 || !is_reply(200, 4, 36)) return 116;
    prepare(999, 0, 0);
    if (rpc() || !is_reply(999, -303, 36)) return 117;
    prepare(200, 1, 12); message.request.ndr[4] = 0;
    if (rpc() || !is_reply(200, -304, 36)) return 118;
    prepare(200, 1, 12); message.request.head.size = 36;
    if (rpc() || !is_reply(200, -304, 36)) return 119;
    prepare(202, 0, 0); message.request.head.size = 32;
    if (rpc() || !is_reply(202, -304, 36)) return 120;
    prepare(202, 0, 0); message.request.head.local = 0;
    if (rpc() != 0x10000009U) return 121;
    prepare(202, 0, 0); message.request.head.voucher = 1;
    if (rpc() != 0x10000005U) return 122;
    prepare(202, 0, 0); message.request.head.bits = 19U | (19U << 8);
    if (rpc() != 0x10000010U) return 123;

    prepare(200, 1, 12);
    if (mach_message(&message, 3, 40, 60, reply_port, 0, 0) != 0x10004004U || message.request.head.id != 200 ||
        mach_message(&message, 2, 0, sizeof(message), reply_port, 0, 0) || !is_reply(200, 0, 88) ||
        word(message.bytes + 80, 8) != report.memory) return 124;
    prepare(200, 1, 12);
    if (mach_message(&message, 1, 40, 0, 0, 0, 0)) return 125;
    const long mapping = vm_map(0, 2 * report.page, 3, 0x41002, -1, 0);
    if (mapping <= 0) return 126;
    unsigned char* target = (unsigned char*)mapping + report.page - 4;
    for (unsigned i = 0; i < 88; ++i) target[i] = 0xa5;
    if (vm_protect((void*)(mapping + report.page), report.page, 1) ||
        mach_message(target, 2, 0, 88, reply_port, 0, 0) != 0x10004008U || word(target, 4) != 0xa5a5a5a5U ||
        vm_protect((void*)(mapping + report.page), report.page, 3) ||
        mach_message(target, 2, 0, 88, reply_port, 0, 0) || word(target + 80, 8) != report.memory ||
        vm_unmap((void*)mapping, 2 * report.page)) return 127;
    if (mach_port_deallocate(task, host)) return 128;
    return file_write(1, &report, sizeof(report)) == sizeof(report) ? 0 : 129;
}
