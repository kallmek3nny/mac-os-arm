#include "macosarm/darwin_syscall.hpp"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <string>
#include <vector>

namespace {
constexpr std::uint64_t base = 0x100000000ULL, high = 1ULL << 40;
constexpr auto page = macosarm::GuestAddressSpace::kPageSize;
constexpr auto mib_address = base + 128, output = base + 512, length = base + 768, text = base + page - 3, end = base + 2 * page;
int failures = 0;
void expect(bool value, const char* label) {
    if (!value) { std::cerr << "FAIL: " << label << '\n'; ++failures; }
}
struct Host final : macosarm::DarwinHostServices {
    std::uint64_t bytes = (1ULL << 35) + 12345;
    std::uint32_t error{};
    unsigned queries{};
    macosarm::HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0, 9}; }
    macosarm::HostPhysicalMemoryResult physical_memory() override { ++queries; return {bytes, error}; }
};
}

int main() {
    using namespace macosarm;
    GuestAddressSpace memory;
    Host host;
    CpuState state;
    expect(static_cast<bool>(memory.map(base, 2 * page, Protection::read | Protection::write)), "sysctl guest pages map");
    const auto store_word = [&](std::uint64_t address, std::uint64_t value) {
        std::array<std::byte, 8> bytes{};
        for (std::size_t i = 0; i < bytes.size(); ++i) bytes[i] = std::byte((value >> (8 * i)) & 255);
        return static_cast<bool>(memory.write(address, bytes));
    };
    const auto word = [&](std::uint64_t address, std::size_t size = 8) {
        std::array<std::byte, 8> bytes{};
        expect(static_cast<bool>(memory.read(address, std::span{bytes}.first(size))), "sysctl output is readable");
        std::uint64_t value = 0;
        for (std::size_t i = 0; i < size; ++i) value |= std::to_integer<std::uint64_t>(bytes[i]) << (8 * i);
        return value;
    };
    const auto store_name = [&](std::string_view name) {
        return static_cast<bool>(memory.write(text, std::as_bytes(std::span{name.data(), name.size()})));
    };
    const auto store_mib = [&](std::span<const std::int32_t> mib) {
        std::vector<std::byte> bytes(mib.size() * 4);
        for (std::size_t i = 0; i < mib.size(); ++i)
            for (unsigned b = 0; b < 4; ++b) bytes[i * 4 + b] = std::byte((static_cast<std::uint32_t>(mib[i]) >> (8 * b)) & 255);
        return static_cast<bool>(memory.write(mib_address, bytes));
    };
    const auto invoke = [&](std::uint64_t number, std::uint64_t name, std::uint64_t count,
                            std::uint64_t old = output, std::uint64_t sizep = length, std::uint64_t newer = 0, std::uint64_t newsize = 0) {
        state = {}; state.x[16] = number;
        state.x[0] = name; state.x[1] = count; state.x[2] = old; state.x[3] = sizep; state.x[4] = newer; state.x[5] = newsize;
        return dispatch_darwin_syscall(state, memory, {StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none}, host);
    };
    const auto named = [&](std::string_view name, std::uint64_t capacity, std::uint64_t old = output) {
        expect(store_name(name) && store_word(length, capacity), "counted name and size load");
        return invoke(kDarwinSysSysctlbyname, text, name.size(), old);
    };
    const auto numeric = [&](std::initializer_list<std::int32_t> mib, std::uint64_t capacity, std::uint64_t old = output) {
        expect(store_mib(std::span{mib.begin(), mib.size()}) && store_word(length, capacity), "numeric name and size load");
        return invoke(kDarwinSysSysctl, mib_address, mib.size(), old);
    };
    const auto ok = [&]() { return state.x[0] == 0 && (state.pstate & kA64PstateCarry) == 0; };
    const auto error = [&](std::uint32_t code) { return state.x[0] == code && (state.pstate & kA64PstateCarry) != 0; };
    constexpr std::uint64_t marker = 0xa5a5a5a5a5a5a5a5ULL;
    expect(numeric({6, 7}, 0, 0) && ok() && word(length) == 4 && named("hw.pagesize", 0, 0) && ok() && word(length) == 8,
           "legacy numeric pagesize and named pagesize retain different wire widths");
    expect(store_word(output, marker) && numeric({6, 7}, 8) && ok() && word(length) == 4 && word(output, 4) == page &&
               word(output + 4, 4) == 0xa5a5a5a5U, "32-bit values leave excess caller bytes untouched");
    expect(named("hw.pagesize", 8) && ok() && word(output) == page && word(length) == 8 &&
               named("hw.pagesize", 4) && ok() && word(output, 4) == page && word(length) == 4,
           "quad-valued page size supports XNU's exact four-byte compatibility buffer");
    for (const auto size : {0U, 3U, 7U}) {
        expect(store_word(output, marker) && named("hw.pagesize", size) && error(kDarwinErrnoEnomem) &&
                   word(length) == 0 && word(output) == marker, "a short single SYSCTL_OUT chunk writes no prefix and reports zero bytes");
    }
    expect(named("hw.memsize", 8) && ok() && word(output) == host.bytes && word(length) == 8,
           "physical memory comes from a full-width host observation");
    expect(store_word(output, marker) && named("hw.memsize", 4) && error(kDarwinErrnoErange) && word(length) == 4 && word(output) == marker,
           "quad narrowing that cannot fit returns ERANGE without changing the size pointer");
    const auto real_bytes = host.bytes;
    host.bytes = 123456;
    expect(named("hw.memsize", 4) && ok() && word(length) == 4 && word(output, 4) == 123456,
           "a representable quad may narrow to four bytes");
    host.bytes = real_bytes;
    const auto queried = host.queries;
    expect(store_name("hw.memsize") && store_word(length, 8) &&
               invoke(kDarwinSysSysctlbyname, text, 10, output, length, end, 1) && error(kDarwinErrnoEperm) &&
               host.queries == queried && word(length) == 8, "read-only rejection precedes input dereference and native observation");
    expect(invoke(kDarwinSysSysctlbyname, text, 10, output, length, end, 0) && ok() &&
               invoke(kDarwinSysSysctlbyname, text, 10, output, length, 0, std::numeric_limits<std::uint64_t>::max()) && ok(),
           "zero new length or null new pointer makes a read request");
    host.error = kDarwinErrnoEio;
    expect(named("hw.memsize", 99) && error(kDarwinErrnoEio) && word(length) == 99, "host observation errors do not rewrite caller lengths");
    host.error = kDarwinErrnoEnomem;
    expect(store_word(output, marker) && named("hw.memsize", 99) && error(kDarwinErrnoEnomem) && word(length) == 0 && word(output) == marker,
           "host ENOMEM participates in the same completed-output length reporting as a short buffer");
    host.error = 0;
    for (const auto bad : {std::uint64_t{0}, std::numeric_limits<std::uint64_t>::max()}) {
        host.bytes = bad;
        expect(named("hw.memsize", 8).error == SyscallDispatchError::host_contract_violation && word(length) == 8,
               "invalid physical capacity snapshots are host contract violations");
    }
    host.bytes = real_bytes;
    expect(named("hw.machine", 0, 0) && ok() && word(length) == 6 && store_word(output, marker) &&
               named("hw.machine", 5) && error(kDarwinErrnoEnomem) && word(length) == 0 && word(output) == marker,
           "string sizing includes NUL and short buffers do not truncate data values");
    expect(named("hw.machine", 6) && ok() && word(output, 6) == 0x0034366d7261ULL, "guest architecture is arm64, not the host ISA");
    const auto string_result = [&](std::string_view expected) {
        std::array<char, 128> bytes{};
        return ok() && word(length) == expected.size() + 1 && word(length) <= bytes.size() &&
               memory.read(output, std::as_writable_bytes(std::span{bytes}).first(expected.size() + 1)) &&
               std::string_view(bytes.data(), expected.size()) == expected && bytes[expected.size()] == '\0';
    };
    expect(numeric({1, 10}, 128) && string_result("macosarm") && named("kern.hostname", 128) && string_result("macosarm"),
           "gethostname and named queries expose the same virtual host");
    expect(numeric({1, 18}, 4) && ok() && word(length) == 4 && word(output, 4) == 16 &&
               named("kern.ngroups", 8) && ok() && word(length) == 4 && word(output, 4) == 16,
           "sysconf(_SC_NGROUPS_MAX) and kern.ngroups agree on Darwin's group list capacity");
    expect(numeric({1, 2}, 128) && string_result("26.0.0") &&
               numeric({1, 65}, 128) && string_result("26A428") &&
               named("kern.osversion", 128) && string_result("26A428") &&
               named("kern.osproductversion", 128) && string_result("27.0") &&
               named("kern.hv_vmm_present", 8) && ok() && word(length) == 4 && word(output, 4) == 0,
           "Darwin release, OS build version, macOS product version, and hv_vmm_present return expected guest metadata");
    expect(numeric({1, 4}, 128) && string_result("Darwin Kernel Version 26.0.0: macosarm/ARM64"),
           "uname can retrieve a NUL-terminated guest kernel description");
    expect(named("hw", 8) && error(kDarwinErrnoEnoent) && numeric({6, 7, 99}, 8) && error(kDarwinErrnoEisdir) &&
               named("hw.pagesize_compat.extra", 8) && error(kDarwinErrnoEnoent), "branch and extra-component lookups preserve XNU error distinctions");
    expect(named("hw.pagesize.", 8) && ok() && named(std::string_view{"hw.pagesize\0ignored", 19}, 8) && ok(),
           "counted names accept an embedded terminator and one trailing dot");
    expect(named("hw.pagesize..", 8) && error(kDarwinErrnoEnoent) && named("HW.pagesize", 8) && error(kDarwinErrnoEnoent),
           "name matching remains case-sensitive and rejects extra empty components");
    expect(invoke(kDarwinSysSysctl, end, 13) && error(kDarwinErrnoEinval) &&
               invoke(kDarwinSysSysctl, end, 1) && error(kDarwinErrnoEinval) &&
               invoke(kDarwinSysSysctlbyname, end, 1024) && error(kDarwinErrnoEnametoolong) &&
               invoke(kDarwinSysSysctlbyname, end, 0) && error(kDarwinErrnoEnoent), "name bounds are validated before pointed-to bytes");
    expect(store_mib(std::array<std::int32_t, 2>{6, 7}) && store_word(length, 8) &&
               invoke(kDarwinSysSysctl, mib_address, high | 2) && ok() && word(length) == 4 &&
               invoke(kDarwinSysSysctlbyname, text, high | 11) && error(kDarwinErrnoEnametoolong),
           "numeric counts use a low word while byname lengths retain all 64 bits");

    expect(store_name("hw.pagesize") && store_mib(std::array<std::int32_t, 2>{0, 3}) && store_word(length, 48) &&
               invoke(kDarwinSysSysctl, mib_address, 2, output, length, text, 11) && ok() && word(length) == 8 &&
               word(output, 4) == 6 && word(output + 4, 4) >= 100 && word(output + 4, 4) != 7,
           "NAME2OID discovers a dynamic page-size OID distinct from the legacy ID");
    const auto page_oid = static_cast<std::int32_t>(word(output + 4, 4));
    expect(numeric({6, page_oid}, 8) && ok() && word(length) == 8 && word(output) == page,
           "discovered numeric OIDs round-trip to the same named value");
    expect(store_name("hw.optional.arm64") && store_mib(std::array<std::int32_t, 2>{0, 3}) && store_word(length, 8) && store_word(output, marker) &&
               invoke(kDarwinSysSysctl, mib_address, 2, output, length, text, 17) && error(kDarwinErrnoEnomem) &&
               word(length) == 0 && word(output) == marker, "short NAME2OID arrays never return a partial identifier");
    expect(store_word(length, 48) && invoke(kDarwinSysSysctl, mib_address, 2, output, length, text, 0) && error(kDarwinErrnoEnoent) &&
               invoke(kDarwinSysSysctl, mib_address, 2, output, length, end, 1024) && error(kDarwinErrnoEnametoolong) &&
               invoke(kDarwinSysSysctl, mib_address, 2, output, length, end, 1) && error(kDarwinErrnoEfault),
           "NAME2OID validates counted input independently of output capacity");
    expect(store_name("hw") && store_word(length, 48) &&
               invoke(kDarwinSysSysctlbyname, text, 2, output, length) && error(kDarwinErrnoEnoent) &&
               store_name("sysctl.name2oid") &&
               invoke(kDarwinSysSysctlbyname, text, 15, output, length, base + 1, 0) && error(kDarwinErrnoEnoent),
           "branch reads and a named NAME2OID request without input remain lookup errors");
    expect(store_name("hw") && store_mib(std::array<std::int32_t, 2>{0, 3}) && store_word(length, 48) &&
               invoke(kDarwinSysSysctl, mib_address, 2, output, length, text, 2) && ok() &&
               word(length) == 4 && word(output, 4) == 6,
           "NAME2OID can describe a branch even though the numeric syscall requires at least two input components");
    expect(store_word(end - 8, 0) && store_word(length, 48) &&
               invoke(kDarwinSysSysctl, mib_address, 2, output, length, end - 8, 16) && error(kDarwinErrnoEfault) && word(length) == 48 &&
               invoke(kDarwinSysSysctlbyname, end - 8, 16) && error(kDarwinErrnoEfault),
           "counted name copyin cannot stop at an embedded NUL before validating the complete input range");
    expect(numeric({0, 4, 6, page_oid}, 32) && ok() && word(length) == 6 && (word(output, 4) & 15) == 4 &&
               (word(output, 4) & 0x80000000U) != 0 && word(output + 4, 2) == 'Q', "OIDFMT returns the type/read flags followed by a NUL-terminated format");
    expect(store_word(output, marker) && numeric({0, 4, 6, page_oid}, 4) && error(kDarwinErrnoEnomem) &&
               word(length) == 4 && (word(output, 4) & 15) == 4 && word(output + 4, 4) == 0xa5a5a5a5U,
           "multi-chunk metadata retains completed chunks and their byte count on ENOMEM");
    expect(numeric({0, 1, 6, page_oid}, 0, 0) && ok() && word(length) == 12 &&
               numeric({0, 1, 6, page_oid}, 3) && error(kDarwinErrnoEnomem) && word(length) == 3 && word(output, 3) == 0x2e7768,
           "OID-to-name output preserves component/dot chunk boundaries");
    expect(numeric({0, 1, 6, 999, -1}, 32) && ok() && word(length) == 10,
           "advisory OID names render unknown components numerically");
    const auto before_metadata = host.queries;
    host.error = kDarwinErrnoEio;
    expect(numeric({0, 5, 6, 24}, 128) && ok() && word(length) > 1 && numeric({0, 4, 6}, 16) && ok() &&
               (word(output, 4) & 15) == 1 && host.queries == before_metadata, "registry descriptions and branch formats require no physical-memory observation");
    host.error = 0;
    std::vector<std::int32_t> previous;
    unsigned enumerated = 0;
    for (; enumerated < 256; ++enumerated) {
        std::vector<std::int32_t> query{0, 2}; query.insert(query.end(), previous.begin(), previous.end());
        expect(store_mib(query) && store_word(length, 48) && invoke(kDarwinSysSysctl, mib_address, query.size()), "NEXT query dispatches");
        if (error(kDarwinErrnoEnoent)) break;
        expect(ok() && word(length) >= 8 && word(length) <= 16 && word(length) % 4 == 0, "NEXT returns a bounded callable OID");
        std::vector<std::int32_t> next;
        for (std::size_t i = 0; i < word(length) / 4; ++i) next.push_back(static_cast<std::int32_t>(word(output + 4 * i, 4)));
        expect(std::lexicographical_compare(previous.begin(), previous.end(), next.begin(), next.end()), "NEXT progresses monotonically");
        previous = std::move(next);
    }
    expect(enumerated >= 20 && enumerated < 256, "NEXT reaches a finite end of the exposed tree");
    expect(numeric({0, 2, 6}, 48) && ok() && word(length) == 8 && word(output, 4) == 6 && word(output + 4, 4) == 1 &&
               numeric({0, 2, 6, 1008}, 48) && ok() && word(length) == 12 && word(output + 8, 4) == 1 &&
               numeric({0, 2, std::numeric_limits<std::int32_t>::max()}, 48) && error(kDarwinErrnoEnoent),
           "NEXT descends branch prefixes and terminates cleanly for a cursor past the tree");
    expect(store_word(output, marker) && numeric({0, 1}, 8) && ok() && word(length) == 1 &&
               word(output, 4) == 0xa5a5a500U && numeric({0, 4}, 8) && error(kDarwinErrnoEnoent),
           "empty NAME tails produce a NUL while format requests require a resolvable target");

    expect(store_name("hw.pagesize") && store_word(output, marker) &&
               invoke(kDarwinSysSysctlbyname, text, 11, output, end) && error(kDarwinErrnoEfault) && word(output) == page,
           "an unreadable oldlen pointer becomes fuulong's all-ones size; final length-copy failure follows data copyout");
    expect(store_word(length, 8) && invoke(kDarwinSysSysctlbyname, text, 11, end, length) && error(kDarwinErrnoEfault) && word(length) == 8 &&
               store_word(length, 3) && invoke(kDarwinSysSysctlbyname, text, 11, end, length) && error(kDarwinErrnoEnomem) && word(length) == 0,
           "output faults preserve oldlen, while short capacity wins before an invalid data pointer");
    expect(store_word(length, 8) && invoke(kDarwinSysSysctlbyname, text, 11, length, length) && ok() && word(length) == 8,
           "overlapping data and length outputs follow data-then-length copyout order");
    expect(invoke(kDarwinSysSysctlbyname, text, 11, output, 0) && error(kDarwinErrnoEnomem) &&
               invoke(kDarwinSysSysctlbyname, text, 11, 0, 0) && ok(), "omitted length pointers supply zero output capacity but permit no-output reads");
    expect(store_name("not.a.node") && invoke(kDarwinSysSysctlbyname, text, 10, output, end, end, 1) && error(kDarwinErrnoEnoent),
           "unknown names precede readonly authorization and final output faults");
    expect(store_name("hw.pagesize") && store_word(length, 8) && memory.protect_range(base, page, Protection::read) &&
               invoke(kDarwinSysSysctlbyname, text, 11, base + page + 64, length) && error(kDarwinErrnoEfault) &&
               word(base + page + 64) == page && word(length) == 8 && memory.protect_range(base, page, Protection::read | Protection::write),
           "a nonwritable length destination does not retroactively cancel a successful data copy");
    expect(store_mib(std::array<std::int32_t, 2>{6, page_oid}) && store_word(length, 8) && store_word(base + page - 4, marker) &&
               memory.protect_range(base + page, page, Protection::read) &&
               invoke(kDarwinSysSysctl, mib_address, 2, base + page - 4, length) && error(kDarwinErrnoEfault) &&
               word(base + page - 4) == marker && word(length) == 8 &&
               memory.protect_range(base + page, page, Protection::read | Protection::write),
           "a protected later fragment prevents a prefix write within one output chunk");

    // CTL_NET (4) / PF_ROUTE (17) / 0 / af / NET_RT_IFLIST (3) & NET_RT_IFLIST2 (6) / ifindex
    expect(numeric({4, 17, 0, 0, 3, 0}, 0, 0) && ok() && word(length) == (132U + 52U + 76U + 132U + 68U + 76U),
           "NET_RT_IFLIST size probe reports lo0 + en0 RTM_IFINFO + IPv4 + IPv6 records");
    expect(numeric({4, 17, 0, 0, 6, 0}, 1024) && ok() && word(length) == (180U + 52U + 76U + 180U + 68U + 76U) &&
               word(output, 2) == 180U && word(output + 2, 1) == 5U && word(output + 3, 1) == 0x12U &&
               word(output + 12, 2) == 1U && word(output + 160 + 1, 1) == 18U &&
               word(output + 160 + 5, 1) == 3U && word(output + 160 + 8, 1) == 'l' &&
               word(output + 160 + 9, 1) == 'o' && word(output + 160 + 10, 1) == '0',
           "NET_RT_IFLIST2 emits packed XNU if_msghdr2 + sockaddr_dl(lo0/en0) followed by IPv4/IPv6 addresses");
    expect(numeric({4, 17, 0, 2, 3, 1}, 256) && ok() && word(length) == (132U + 52U) &&
               word(output + 132 + 37, 1) == 2U && word(output + 132 + 40, 1) == 127U &&
               word(output + 132 + 43, 1) == 1U,
           "NET_RT_IFLIST filters by address family (AF_INET -> 127.0.0.1) and interface index");
    expect(numeric({4, 17, 0, 2, 3, 2}, 256) && ok() && word(length) == (132U + 68U) &&
               word(output + 112 + 8, 1) == 'e' && word(output + 112 + 9, 1) == 'n' && word(output + 112 + 10, 1) == '0' &&
               word(output + 132 + 40, 1) == 10U && word(output + 132 + 43, 1) == 15U,
           "NET_RT_IFLIST returns en0 (index 2, 10.0.2.15/24)");
    expect(numeric({4, 17, 0, 0, 6, 9}, 256) && ok() && word(length) == 0U,
           "NET_RT_IFLIST2 returns empty list for non-existent interface index");

    // kern.boottime ({1, 21}, stable 16B timeval), kern.bootargs, and CTL_KERN / KERN_PROC ({1, 14, ...}, 648B kinfo_proc)
    expect(named("kern.boottime", 16) && ok() && word(length) == 16U && word(output) > 0U,
           "kern.boottime returns a 16-byte struct timeval");
    const auto boot1 = word(output);
    expect(numeric({1, 21}, 16) && ok() && word(length) == 16U && word(output) == boot1 && word(output + 8, 4) == 0U,
           "kern.boottime stays constant across consecutive reads");
    expect(named("kern.bootargs", 32) && ok() && word(length) == 1U && word(output, 1) == 0U,
           "kern.bootargs returns an empty NUL-terminated string");
    expect(numeric({1, 14, 0}, 0, 0) && ok() && word(length) == 6 * 648U &&
               named("kern.proc.all", 0, 0) && ok() && word(length) == 6 * 648U,
           "KERN_PROC_ALL size probes reserve five extra LP64 records");
    expect(named("kern.proc.all", 648) && ok() && word(length) == 648 &&
               named("kern.proc.pid", 648) && error(kDarwinErrnoEinval) &&
               numeric({1, 14, 0, 0, 0}, 648) && error(kDarwinErrnoEinval) &&
               numeric({1, 14, 7, 1}, 648) && error(kDarwinErrnoEnotsup),
           "process handlers validate their trailing arguments and reject unsupported login contexts");
    expect(store_name("kern.proc.pid") && store_mib(std::array<std::int32_t, 2>{0, 3}) && store_word(length, 48) &&
               invoke(kDarwinSysSysctl, mib_address, 2, output, length, text, 13) && ok() && word(length) == 12 &&
               word(output, 4) == 1 && word(output + 4, 4) == 14 && word(output + 8, 4) == 1,
           "kern.proc.pid is discoverable through NAME2OID");
    expect(numeric({1, 14, 0}, 1024) && ok() && word(length) == 648U &&
               word(output + 32, 4) == 4U && word(output + 36, 1) == 2U &&
               word(output + 40, 4) >= 0x10000U &&
               word(output + 392, 4) == kDarwinSyntheticUserId &&
               word(output + 420, 4) == kDarwinSyntheticUserId &&
               word(output + 560, 4) == kDarwinSyntheticParentProcessId &&
               word(output + 616, 1) == 'm' && word(output + 623, 1) == 'm',
           "KERN_PROC_ALL emits valid LP64 struct kinfo_proc fields");
    expect(numeric({1, 14, 1, 999999}, 1024) && ok() && word(length) == 0U &&
               numeric({1, 14, 5, static_cast<std::int32_t>(kDarwinSyntheticUserId)}, 1024) && ok() && word(length) == 648U &&
               numeric({1, 14, 99, 0}, 1024) && error(kDarwinErrnoEnoent),
           "KERN_PROC_UID/non-matching PID/invalid subtype match XNU behavior");
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
