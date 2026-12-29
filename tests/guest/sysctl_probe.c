extern long raw_sysctl(const int*, unsigned long, void*, unsigned long*, const void*, unsigned long);
extern long raw_sysctlbyname(const char*, unsigned long, void*, unsigned long*, const void*, unsigned long);
extern long file_write(int, const void*, unsigned long);
extern long vm_map(void*, unsigned long, unsigned, unsigned, int, long);
extern long vm_protect(void*, unsigned long, unsigned);
extern long vm_unmap(void*, unsigned long);

typedef unsigned long u64;
typedef unsigned int u32;
_Static_assert(sizeof(u64) == 8 && sizeof(int) == 4, "Darwin LP64 sysctl widths");
static unsigned long length(const char* p) { unsigned long n = 0; while (p[n]) ++n; return n; }
static int equal(const char* a, const char* b) {
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}
static u64 word(const unsigned char* bytes, unsigned count) {
    u64 value = 0;
    for (unsigned i = 0; i < count; ++i) value |= (u64)bytes[i] << (8 * i);
    return value;
}
static long named(const char* name, void* output, u64* size) {
    return raw_sysctlbyname(name, length(name), output, size, 0, 0);
}
static int oid_for(const char* name, int* oid, unsigned* count) {
    const int resolver[2] = {0, 3};
    u64 size = 48;
    if (raw_sysctl(resolver, 2, oid, &size, name, length(name)) != 0 || size % 4 || size > 48) return 0;
    *count = (unsigned)(size / 4);
    return 1;
}
static long metadata(int selector, const int* oid, unsigned count, void* out, u64* size) {
    int query[12];
    if (count > 10) return -22;
    query[0] = 0; query[1] = selector;
    for (unsigned i = 0; i < count; ++i) query[i + 2] = oid[i];
    return raw_sysctl(query, count + 2, out, size, 0, 0);
}
static int less(const int* a, unsigned na, const int* b, unsigned nb) {
    unsigned i = 0;
    for (; i < na && i < nb; ++i) if (a[i] != b[i]) return a[i] < b[i];
    return na < nb;
}

struct report { u64 memory, page; u32 cpus, cpu_type, discovered, reserved; };
_Static_assert(sizeof(struct report) == 32, "binary probe report");

static int walk_catalog(unsigned* discovered) {
    int previous[12], next[12], roundtrip[12];
    unsigned previous_count = 0, values = 0, seen = 0, iterations = 0;
    for (; iterations < 256; ++iterations) {
        u64 size = sizeof(next);
        const long result = metadata(2, previous, previous_count, next, &size);
        if (result == -2) { if (size != sizeof(next)) return 140; break; }
        if (result != 0 || size % 4 || size == 0 || size > 40) return 141;
        const unsigned count = (unsigned)(size / 4);
        if (!less(previous, previous_count, next, count)) return 142;
        unsigned char format[32], data[256], byname[256];
        char name[256];
        size = sizeof(format);
        if (metadata(4, next, count, format, &size) != 0 || size != 6 || format[5] != 0) return 143;
        const u32 kind = (u32)word(format, 4), type = kind & 15;
        size = sizeof(name);
        if (metadata(1, next, count, name, &size) != 0 || size == 0 || size > sizeof(name) || name[size - 1] != 0) return 144;
        unsigned roundtrip_count = 0;
        if (!oid_for(name, roundtrip, &roundtrip_count) || roundtrip_count != count) return 145;
        for (unsigned i = 0; i < count; ++i) if (roundtrip[i] != next[i]) return 146;
        if (type == 2 || type == 3 || type == 4) {
            if (!(kind & 0x80000000U) || (kind & 0x40000000U)) return 147;
            u64 needed = 0;
            if (named(name, 0, &needed) != 0 || needed > sizeof(data) || needed == 0 ||
                (type == 2 && needed != 4) || (type == 4 && needed != 8)) return 148;
            size = sizeof(data);
            if (raw_sysctl(next, count, data, &size, 0, 0) != 0 || size != needed) return 149;
            size = sizeof(byname);
            if (named(name, byname, &size) != 0 || size != needed) return 150;
            for (u64 i = 0; i < needed; ++i) if (data[i] != byname[i]) return 151;
            if (type == 3 && data[needed - 1] != 0) return 152;
            if (equal(name, "hw.pagesize")) { if (type != 4 || word(data, 8) != 16384) return 153; seen |= 1; }
            if (equal(name, "hw.memsize")) { if (type != 4 || word(data, 8) == 0) return 154; seen |= 2; }
            if (equal(name, "hw.optional.arm64")) { if (type != 2 || word(data, 4) != 1) return 155; seen |= 4; }
            if (equal(name, "hw.ncpu")) { if (type != 2 || word(data, 4) != 1) return 156; seen |= 8; }
            ++values;
        }
        previous_count = count;
        for (unsigned i = 0; i < count; ++i) previous[i] = next[i];
    }
    if (iterations == 256 || seen != 15 || values < 12) return 157;
    *discovered = values;
    return 0;
}

int main(void) {
    const int legacy[2] = {6, 7};
    const u64 marker = 0xa5a5a5a5a5a5a5a5UL;
    struct report report = {0, 0, 0, 0, 0, 0};
    u64 size = 0, value = marker;
    if (raw_sysctl(legacy, (1UL << 40) | 2, 0, &size, 0, 0) != 0 || size != 4 ||
        named("hw.pagesize", 0, &size) != 0 || size != 8) return 100;
    size = 8;
    if (raw_sysctl(legacy, 2, &value, &size, 0, 0) != 0 || size != 4 || value != 0xa5a5a5a500004000UL) return 101;
    size = 8;
    if (named("hw.pagesize", &report.page, &size) != 0 || size != 8 || report.page != 16384) return 102;
    value = marker; size = 4;
    if (named("hw.pagesize", &value, &size) != 0 || size != 4 || value != 0xa5a5a5a500004000UL) return 103;
    value = marker; size = 7;
    if (named("hw.pagesize", &value, &size) != -12 || size != 0 || value != marker) return 104;
    size = 8;
    if (named("hw.memsize", &report.memory, &size) != 0 || size != 8 || report.memory == 0) return 105;
    value = marker; size = 4;
    const long narrowed = named("hw.memsize", &value, &size);
    if (size != 4 || (report.memory > 0x7fffffffUL ? narrowed != -34 || value != marker :
        narrowed != 0 || (u32)value != report.memory)) return 106;
    size = 4;
    if (named("hw.ncpu", &report.cpus, &size) != 0 || size != 4 || report.cpus != 1) return 107;
    size = 4;
    if (named("hw.cputype", &report.cpu_type, &size) != 0 || size != 4 || report.cpu_type != 0x0100000c) return 108;
    const char* ones[] = {"hw.activecpu", "hw.physicalcpu", "hw.physicalcpu_max", "hw.logicalcpu", "hw.logicalcpu_max",
                          "hw.cpu64bit_capable", "hw.optional.arm64", "hw.optional.floatingpoint"};
    for (unsigned i = 0; i < sizeof(ones) / sizeof(ones[0]); ++i) {
        u32 n = 0; size = 4;
        if (named(ones[i], &n, &size) != 0 || n != 1 || size != 4) return 109;
    }
    u32 number = 0; size = 4;
    if (named("hw.byteorder", &number, &size) != 0 || number != 1234) return 110;
    number = 0; size = 4;
    if (named("kern.maxfilesperproc", &number, &size) != 0 || number != 0x7fffffffU) return 111;
    char buffer[128]; size = sizeof(buffer);
    if (named("hw.machine", buffer, &size) != 0 || size != 6 || !equal(buffer, "arm64")) return 112;
    size = sizeof(buffer);
    if (named("kern.ostype", buffer, &size) != 0 || size != 7 || !equal(buffer, "Darwin")) return 113;
    size = sizeof(buffer);
    if (named("hw.model", buffer, &size) != 0 || !equal(buffer, "macosarm")) return 114;
    size = sizeof(buffer);
    if (named("kern.osrelease", buffer, &size) != 0 || size != 7 || !equal(buffer, "26.0.0")) return 115;
    size = sizeof(buffer);
    if (named("kern.unknown", buffer, &size) != -2 || size != sizeof(buffer)) return 115;
    value = marker; size = 8;
    if (raw_sysctlbyname("hw.memsize", 10, &value, &size, (void*)1, 1) != -1 || size != 8 || value != marker ||
        raw_sysctlbyname("hw.memsize", 10, &value, &size, (void*)1, 0) != 0 || value != report.memory ||
        raw_sysctlbyname("hw.memsize", 10, &value, &size, 0, ~0UL) != 0) return 116;

    int oid[12]; unsigned count = 0;
    if (!oid_for("hw.pagesize", oid, &count) || count != 2 || oid[0] != 6 || oid[1] == 7 || oid[1] < 100) return 117;
    size = sizeof(buffer);
    if (metadata(1, oid, count, buffer, &size) != 0 || size != 12 || !equal(buffer, "hw.pagesize")) return 118;
    for (unsigned i = 0; i < sizeof(buffer); ++i) buffer[i] = (char)0xa5;
    size = 3;
    if (metadata(1, oid, count, buffer, &size) != -12 || size != 3 || buffer[0] != 'h' || buffer[1] != 'w' ||
        buffer[2] != '.' || (unsigned char)buffer[3] != 0xa5) return 119;
    size = 4;
    if (metadata(4, oid, count, buffer, &size) != -12 || size != 4 || (word((unsigned char*)buffer, 4) & 15) != 4) return 120;
    size = sizeof(buffer);
    if (metadata(4, oid, count, buffer, &size) != 0 || size != 6 || buffer[4] != 'Q' || buffer[5] != 0) return 121;
    size = sizeof(buffer);
    if (metadata(5, oid, count, buffer, &size) != 0 || size < 2 || buffer[size - 1] != 0) return 122;
    if (!oid_for("hw.pagesize_compat", oid, &count) || count != 2 || oid[1] != 7) return 123;
    size = 8;
    if (named("hw.pagesize.", &value, &size) != 0 || value != report.page ||
        raw_sysctlbyname("hw.pagesize\0ignored", 19, &value, &size, 0, 0) != 0 || value != report.page ||
        named("hw.pagesize..", &value, &size) != -2) return 124;
    if (raw_sysctl((void*)1, 13, &value, &size, 0, 0) != -22 ||
        raw_sysctlbyname((void*)1, 1024, &value, &size, 0, 0) != -63 ||
        raw_sysctlbyname((void*)1, 0, &value, &size, 0, 0) != -2 ||
        raw_sysctlbyname("hw.pagesize", (1UL << 40) | 11, &value, &size, 0, 0) != -63) return 125;
    value = marker;
    if (raw_sysctlbyname("hw.pagesize", 11, &value, (void*)1, 0, 0) != -14 || value != report.page ||
        raw_sysctlbyname("not.a.node", 10, &value, (void*)1, (void*)1, 1) != -2) return 126;
    size = 8;
    if (named("hw.pagesize", (void*)1, &size) != -14 || size != 8) return 127;
    size = 8;
    if (named("hw.pagesize", &size, &size) != 0 || size != 8 ||
        raw_sysctlbyname("hw.pagesize", 11, &value, 0, 0, 0) != -12 || named("hw.pagesize", 0, 0) != 0) return 128;
    const int extra[3] = {6, 7, 1}; size = 8;
    if (raw_sysctl(extra, 3, &value, &size, 0, 0) != -21 || named("hw.pagesize_compat.extra", &value, &size) != -2) return 129;

    const long mapping = vm_map(0, 2 * report.page, 3, 0x41002, -1, 0);
    if (mapping <= 0) return 130;
    unsigned char* target = (unsigned char*)mapping + report.page - 4;
    for (unsigned i = 0; i < 8; ++i) target[i] = 0xa5;
    size = 8;
    if (vm_protect((void*)(mapping + report.page), report.page, 1) != 0 || named("hw.pagesize", target, &size) != -14 ||
        size != 8 || word(target, 4) != 0xa5a5a5a5U || vm_protect((void*)(mapping + report.page), report.page, 3) != 0 ||
        named("hw.pagesize", target, &size) != 0 || word(target, 8) != report.page || vm_unmap((void*)mapping, 2 * report.page) != 0) return 131;
    const int walked = walk_catalog(&report.discovered);
    if (walked != 0) return walked;
    return file_write(1, &report, sizeof(report)) == sizeof(report) ? 0 : 132;
}
