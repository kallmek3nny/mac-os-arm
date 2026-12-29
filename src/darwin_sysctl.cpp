#include "darwin_sysctl.hpp"
#include "darwin_machine.hpp"
#include "macosarm/mach_trap.hpp"

#include <algorithm>
#include <array>
#include <limits>
#include <new>
#include <string>

namespace macosarm {
namespace {

enum class Action { branch, name, next, name2oid, format, description, integer, quad, string, physical_memory, boottime };
constexpr std::uint32_t readable = 0x80000000U, writable = 0x40000000U, anybody = 0x10000000U, masked = 0x04000000U;

struct Node {
    std::array<std::int32_t, 4> path;
    std::size_t depth;
    std::string_view name;
    Action action;
    std::int64_t value;
    std::string_view text, description;
    bool hidden{};

    [[nodiscard]] std::span<const std::int32_t> oid() const { return {path.data(), depth}; }
    [[nodiscard]] bool has_tail() const {
        return action == Action::name || action == Action::next || action == Action::format || action == Action::description;
    }
    [[nodiscard]] std::uint32_t kind() const {
        const auto type = action == Action::integer ? 2U : action == Action::string ? 3U :
                          action == Action::quad || action == Action::physical_memory ? 4U :
                          action == Action::boottime ? 5U :
                          action == Action::name2oid ? 0U : 1U;
        return readable | type | (hidden ? masked : 0U) | (action == Action::name2oid ? writable | anybody : 0U);
    }
    [[nodiscard]] std::string_view format() const {
        if (action == Action::boottime) return "S";
        const auto type = kind() & 15U;
        return type == 2 || action == Action::name2oid ? "I" : type == 3 ? "A" : type == 4 ? "Q" : "N";
    }
};

// Public numeric IDs follow XNU's headers. OID_AUTO entries have stable local
// IDs above OID_AUTO_START; callers discover them through sysctl.name2oid.
// The one-CPU topology describes the serialized guest execution model.
constexpr Node nodes[] = {
    {{0}, 1, "sysctl", Action::branch, 0, "", "Runtime sysctl discovery"},
    {{0, 1}, 2, "sysctl.name", Action::name, 0, "", "Convert an OID to its dotted name"},
    {{0, 2}, 2, "sysctl.next", Action::next, 0, "", "Find the next callable OID"},
    {{0, 3}, 2, "sysctl.name2oid", Action::name2oid, 0, "", "Convert a dotted name to an OID"},
    {{0, 4}, 2, "sysctl.oidfmt", Action::format, 0, "", "Read an OID's kind and format"},
    {{0, 5}, 2, "sysctl.oiddescr", Action::description, 0, "", "Read an OID's description"},
    {{1}, 1, "kern", Action::branch, 0, "", "Modeled Darwin kernel interface"},
    {{1, 1}, 2, "kern.ostype", Action::string, 0, "Darwin", "Guest operating-system interface"},
    // The macOS 27 guest sees a Darwin 26 kernel and a virtual node name.
    {{1, 2}, 2, "kern.osrelease", Action::string, 0, "26.0.0", "Guest kernel release"},
    {{1, 4}, 2, "kern.version", Action::string, 0, "Darwin Kernel Version 26.0.0: macosarm/ARM64", "Guest kernel version"},
    {{1, 8}, 2, "kern.argmax", Action::integer, 1048576, "", "Maximum bytes of arguments to exec"},
    {{1, 10}, 2, "kern.hostname", Action::string, 0, "macosarm", "Guest host name"},
    {{1, 18}, 2, "kern.ngroups", Action::integer, 16, "", "Maximum supplementary group IDs"},
    {{1, 21}, 2, "kern.boottime", Action::boottime, 0, "", "System boot time"},
    {{1, 29}, 2, "kern.maxfilesperproc", Action::integer, std::numeric_limits<std::int32_t>::max(), "", "Guest descriptor-table integer ceiling"},
    {{1, 46}, 2, "kern.aiomax", Action::integer, kDarwinAioMax, "", "System-wide POSIX AIO request ceiling"},
    {{1, 47}, 2, "kern.aioprocmax", Action::integer, kDarwinAioProcessMax, "", "Per-process POSIX AIO request ceiling"},
    {{1, 48}, 2, "kern.aiothreads", Action::integer, kDarwinAioThreads, "", "POSIX AIO worker thread ceiling"},
    {{1, 65}, 2, "kern.osversion", Action::string, 0, "26A428", "Guest OS build version"},
    {{1, 1000}, 2, "kern.osproductversion", Action::string, 0, "27.0", "Guest macOS product version"},
    {{1, 1001}, 2, "kern.hv_vmm_present", Action::integer, 0, "", "Guest hypervisor presence flag"},
    {{1, 1002}, 2, "kern.bootargs", Action::string, 0, "", "Kernel boot arguments"},
    {{6}, 1, "hw", Action::branch, 0, "", "Guest machine and backing capacity"},
    {{6, 1}, 2, "hw.machine", Action::string, 0, "arm64", "Guest machine architecture", true},
    {{6, 2}, 2, "hw.model", Action::string, 0, "macosarm", "Virtual machine model", true},
    {{6, 3}, 2, "hw.ncpu", Action::integer, darwin_machine::cpu_count, "", "Configured virtual CPUs"},
    {{6, 4}, 2, "hw.byteorder", Action::integer, 1234, "", "Little-endian guest byte order"},
    {{6, 7}, 2, "hw.pagesize_compat", Action::integer, GuestAddressSpace::kPageSize, "", "Legacy 32-bit guest page size", true},
    {{6, 12}, 2, "hw.cachelinesize_compat", Action::integer, 128, "", "Legacy 32-bit guest cache line size", true},
    {{6, 23}, 2, "hw.tbfrequency_compat", Action::integer, kGuestCounterFrequency, "", "Legacy 32-bit guest timebase frequency", true},
    {{6, 24}, 2, "hw.memsize", Action::physical_memory, 0, "", "Physical memory bytes reported by the host"},
    {{6, 25}, 2, "hw.activecpu", Action::integer, darwin_machine::cpu_count, "", "Active virtual CPUs"},
    {{6, 1000}, 2, "hw.cputype", Action::integer, darwin_machine::cpu_type, "", "Guest Mach CPU type"},
    {{6, 1001}, 2, "hw.cpusubtype", Action::integer, darwin_machine::cpu_subtype, "", "Base ARM64 guest subtype"},
    {{6, 1002}, 2, "hw.cpu64bit_capable", Action::integer, 1, "", "Guest supports the 64-bit ABI"},
    {{6, 1003}, 2, "hw.physicalcpu", Action::integer, darwin_machine::cpu_count, "", "Active virtual physical CPUs"},
    {{6, 1004}, 2, "hw.physicalcpu_max", Action::integer, darwin_machine::cpu_count, "", "Maximum virtual physical CPUs"},
    {{6, 1005}, 2, "hw.logicalcpu", Action::integer, darwin_machine::cpu_count, "", "Active virtual logical CPUs"},
    {{6, 1006}, 2, "hw.logicalcpu_max", Action::integer, darwin_machine::cpu_count, "", "Maximum virtual logical CPUs"},
    {{6, 1007}, 2, "hw.pagesize", Action::quad, GuestAddressSpace::kPageSize, "", "64-bit guest page size"},
    {{6, 1008}, 2, "hw.optional", Action::branch, 0, "", "Guest instruction-set capabilities"},
    {{6, 1008, 1}, 3, "hw.optional.arm64", Action::integer, 1, "", "ARM64 guest execution"},
    {{6, 1008, 2}, 3, "hw.optional.floatingpoint", Action::integer, 1, "", "Guest floating-point execution"},
    {{6, 1008, 3}, 3, "hw.optional.neon", Action::integer, 1, "", "Guest NEON SIMD execution"},
    {{6, 1008, 4}, 3, "hw.optional.AdvSIMD", Action::integer, 1, "", "Guest Advanced SIMD execution"},
    {{6, 1008, 5}, 3, "hw.optional.armv8_1_atomics", Action::integer, 1, "", "Guest ARMv8.1 LSE atomics"},
    {{6, 1008, 6}, 3, "hw.optional.armv8_crc32", Action::integer, 1, "", "Guest ARMv8 CRC32 instructions"},
    {{6, 1008, 7}, 3, "hw.optional.arm", Action::branch, 0, "", "Guest ARM architecture extensions"},
    {{6, 1008, 7, 1}, 4, "hw.optional.arm.FEAT_FP16", Action::integer, 1, "", "Guest ARMv8.2 half-precision FP"},
    {{6, 1008, 7, 2}, 4, "hw.optional.arm.FEAT_LSE", Action::integer, 1, "", "Guest ARMv8.1 LSE atomics"},
    {{6, 1008, 7, 3}, 4, "hw.optional.arm.FEAT_AES", Action::integer, 1, "", "Guest ARMv8 AES crypto"},
    {{6, 1008, 7, 4}, 4, "hw.optional.arm.FEAT_PMULL", Action::integer, 1, "", "Guest ARMv8 PMULL crypto"},
    {{6, 1008, 7, 5}, 4, "hw.optional.arm.FEAT_SHA1", Action::integer, 1, "", "Guest ARMv8 SHA1 crypto"},
    {{6, 1008, 7, 6}, 4, "hw.optional.arm.FEAT_SHA256", Action::integer, 1, "", "Guest ARMv8 SHA256 crypto"},
    {{6, 1008, 7, 7}, 4, "hw.optional.arm.FEAT_CRC32", Action::integer, 1, "", "Guest ARMv8 CRC32"},
    {{6, 1008, 7, 8}, 4, "hw.optional.arm.FEAT_DotProd", Action::integer, 1, "", "Guest ARMv8.2 DotProd"},
    {{6, 1008, 7, 9}, 4, "hw.optional.arm.FEAT_JSCVT", Action::integer, 1, "", "Guest ARMv8.3 JS conversion"},
    {{6, 1008, 7, 10}, 4, "hw.optional.arm.FEAT_FCMA", Action::integer, 1, "", "Guest ARMv8.3 complex numbers"},
    {{6, 1008, 7, 11}, 4, "hw.optional.arm.FEAT_LRCPC", Action::integer, 1, "", "Guest ARMv8.3 release-consistent load"},
    {{6, 1009}, 2, "hw.tbfrequency", Action::quad, kGuestCounterFrequency, "", "Guest timebase ticks per second"},
    {{6, 1010}, 2, "hw.cpufamily", Action::integer, 0x1b588bb3, "", "Guest Apple Silicon CPU family"},
    {{6, 1011}, 2, "hw.cpusubfamily", Action::integer, 2, "", "Guest Apple Silicon CPU subfamily"},
    {{6, 1012}, 2, "hw.cachelinesize", Action::quad, 128, "", "Guest cache line size in bytes"},
    {{6, 1013}, 2, "hw.l1icachesize", Action::quad, 131072, "", "Guest L1 instruction cache size"},
    {{6, 1014}, 2, "hw.l1dcachesize", Action::quad, 65536, "", "Guest L1 data cache size"},
    {{6, 1015}, 2, "hw.l2cachesize", Action::quad, 4194304, "", "Guest L2 cache size"},
    {{6, 1016}, 2, "hw.nperflevels", Action::integer, 1, "", "Number of performance levels"},
    {{7}, 1, "machdep", Action::branch, 0, "", "Machine-dependent guest attributes"},
    {{7, 1}, 2, "machdep.cpu", Action::branch, 0, "", "Guest CPU attributes"},
    {{7, 1, 1}, 3, "machdep.cpu.brand_string", Action::string, 0, "Apple M1 (macosarm)", "Guest CPU brand string"},
    {{7, 1, 2}, 3, "machdep.cpu.core_count", Action::integer, darwin_machine::cpu_count, "", "Guest CPU core count"},
    {{7, 1, 3}, 3, "machdep.cpu.thread_count", Action::integer, darwin_machine::cpu_count, "", "Guest CPU thread count"},
};

consteval bool valid_registry() {
    for (std::size_t i = 0; i < std::size(nodes); ++i) {
        const auto& node = nodes[i];
        if (node.depth == 0 || node.depth > node.path.size() || node.depth + 2 > kDarwinMaxSysctlComponents ||
            node.name.empty() || node.name.size() >= kDarwinMaxSysctlNameLength ||
            node.text.size() >= kDarwinMaxSysctlNameLength || node.description.size() >= kDarwinMaxSysctlNameLength) return false;
        const auto oid = std::span{node.path}.first(node.depth);
        if (i != 0) {
            const auto& prior = nodes[i - 1];
            const auto previous = std::span{prior.path}.first(prior.depth);
            if (!std::lexicographical_compare(previous.begin(), previous.end(), oid.begin(), oid.end())) return false;
        }
        bool parent_found = node.depth == 1;
        for (std::size_t j = 0; j < i; ++j) {
            const auto& parent = nodes[j];
            if (parent.name == node.name) return false;
            if (parent.depth + 1 != node.depth || parent.action != Action::branch ||
                !std::equal(oid.begin(), oid.end() - 1, parent.path.begin())) continue;
            const auto dot = node.name.find_last_of('.');
            if (dot == std::string_view::npos || node.name.substr(0, dot) != parent.name) return false;
            parent_found = true;
        }
        if (!parent_found) return false;
    }
    return true;
}

static_assert(valid_registry(), "sysctl registry must have bounded, unique, sorted OIDs and consistent parent names");

[[nodiscard]] const Node* named_node(std::string_view name) {
    for (const auto& node : nodes) if (node.name == name) return &node;
    return nullptr;
}

[[nodiscard]] const Node* exact_node(std::span<const std::int32_t> oid) {
    for (const auto& node : nodes) if (std::ranges::equal(node.oid(), oid)) return &node;
    return nullptr;
}

struct Lookup { const Node* node{}; std::uint32_t error{}; };
[[nodiscard]] Lookup lookup(std::span<const std::int32_t> oid) {
    for (const auto& node : nodes) {
        if (node.depth > oid.size() || !std::equal(node.oid().begin(), node.oid().end(), oid.begin())) continue;
        if (node.depth == oid.size() || node.has_tail()) return {&node, 0};
        if (node.action != Action::branch) return {nullptr, kDarwinErrnoEisdir};
    }
    return {nullptr, kDarwinErrnoEnoent};
}

std::uint64_t load_word(std::span<const std::byte> bytes) {
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < bytes.size(); ++i) value |= std::to_integer<std::uint64_t>(bytes[i]) << (8 * i);
    return value;
}

std::array<std::byte, 8> word_bytes(std::uint64_t value) {
    std::array<std::byte, 8> bytes{};
    for (std::size_t i = 0; i < bytes.size(); ++i) bytes[i] = static_cast<std::byte>((value >> (8 * i)) & 255);
    return bytes;
}

struct NameResult { std::string name; std::uint32_t error{}; };
[[nodiscard]] NameResult read_name(GuestAddressSpace& memory, std::uint64_t address, std::uint64_t length) {
    if (length >= kDarwinMaxSysctlNameLength) return {{}, kDarwinErrnoEnametoolong};
    std::string name(static_cast<std::size_t>(length), '\0');
    if (!memory.read(address, std::as_writable_bytes(std::span{name.data(), name.size()}))) return {{}, kDarwinErrnoEfault};
    // copyin consumes the complete counted input; name2oid then uses the first
    // NUL and tolerates exactly one trailing dot.
    const auto terminator = name.find('\0');
    if (terminator != std::string::npos) name.resize(terminator);
    if (name.ends_with('.')) name.pop_back();
    return {std::move(name), 0};
}

struct Output {
    GuestAddressSpace& memory;
    std::uint64_t address, capacity, used{};

    std::uint32_t write(std::span<const std::byte> bytes) {
        if (address != 0) {
            // sysctl_old_user does not advance oldidx or copy a partial chunk
            // if this SYSCTL_OUT call cannot fit. Earlier chunks remain visible.
            if (used > capacity || bytes.size() > capacity - used) return kDarwinErrnoEnomem;
            if (used > std::numeric_limits<std::uint64_t>::max() - address || !memory.write(address + used, bytes)) return kDarwinErrnoEfault;
        }
        used += bytes.size();
        return 0;
    }
    std::uint32_t number(std::int64_t value, std::size_t width) {
        if (width == 8 && address != 0 && capacity == 4) {
            if (value < std::numeric_limits<std::int32_t>::min() || value > std::numeric_limits<std::int32_t>::max()) return kDarwinErrnoErange;
            width = 4;
        }
        const auto bytes = word_bytes(static_cast<std::uint64_t>(value));
        return write(std::span{bytes}.first(width));
    }
    std::uint32_t string(std::string_view text, bool terminate) {
        std::array<std::byte, kDarwinMaxSysctlNameLength> bytes{};
        if (text.size() + (terminate ? 1U : 0U) > bytes.size()) return kDarwinErrnoEnametoolong;
        for (std::size_t i = 0; i < text.size(); ++i) bytes[i] = static_cast<std::byte>(static_cast<unsigned char>(text[i]));
        return write(std::span{bytes}.first(text.size() + (terminate ? 1U : 0U)));
    }
    std::uint32_t oid(std::span<const std::int32_t> path) {
        std::array<std::byte, kDarwinMaxSysctlComponents * 4> bytes{};
        for (std::size_t i = 0; i < path.size(); ++i) {
            const auto word = word_bytes(static_cast<std::uint32_t>(path[i]));
            std::copy_n(word.begin(), 4, bytes.begin() + static_cast<std::ptrdiff_t>(i * 4));
        }
        return write(std::span{bytes}.first(path.size() * 4));
    }
};

std::uint32_t write_oid_name(Output& output, std::span<const std::int32_t> oid) {
    for (std::size_t i = 0; i < oid.size(); ++i) {
        if (i != 0) {
            if (const auto error = output.string(".", false); error != 0) return error;
        }
        const auto* node = exact_node(oid.first(i + 1));
        std::string unknown;
        std::string_view component;
        if (node) component = node->name.substr(node->name.find_last_of('.') + 1);
        else { unknown = std::to_string(oid[i]); component = unknown; }
        if (const auto error = output.string(component, false); error != 0) return error;
    }
    return output.string("", true);
}

[[nodiscard]] std::vector<std::byte> build_darwin_loopback_iflist(
    std::int32_t af_filter,
    bool iflist2,
    std::int32_t if_filter) {
    // Authentic XNU CTL_NET / PF_ROUTE / NET_RT_IFLIST[2] record stream for lo0 (index 1) and en0 (index 2).
    // Uses #pragma pack(4) sizes verified from XNU bsd/net/if.h & bsd/net/if_var.h:
    //   if_msghdr = 112B, if_msghdr2 = 160B, ifa_msghdr = 20B, sockaddr_dl = 20B.
    if (if_filter != 0 && if_filter != 1 && if_filter != 2) return {};

    std::vector<std::byte> out;
    const auto put16 = [](std::vector<std::byte>& b, std::size_t off, std::uint16_t v) {
        b[off + 0U] = static_cast<std::byte>(v & 0xffU);
        b[off + 1U] = static_cast<std::byte>((v >> 8U) & 0xffU);
    };
    const auto put32 = [](std::vector<std::byte>& b, std::size_t off, std::uint32_t v) {
        for (std::size_t i = 0U; i < 4U; ++i) b[off + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
    };
    const std::size_t ifm_hdr = iflist2 ? 160U : 112U;
    const std::size_t ifm_total = ifm_hdr + 20U;
    const std::size_t data_off = iflist2 ? 32U : 16U;

    // --- Interface 1: lo0 (127.0.0.1/8, ::1/128) ---
    if (if_filter == 0 || if_filter == 1) {
        std::vector<std::byte> ifm(ifm_total, std::byte{0});
        put16(ifm, 0U, static_cast<std::uint16_t>(ifm_total));
        ifm[2U] = std::byte{5};                            // RTM_VERSION
        ifm[3U] = static_cast<std::byte>(iflist2 ? 0x12U : 0x0eU); // RTM_IFINFO2 / RTM_IFINFO
        put32(ifm, 4U, 0x10U);                             // RTA_IFP
        put32(ifm, 8U, 0x8049U);                           // IFF_UP|IFF_LOOPBACK|IFF_RUNNING|IFF_MULTICAST
        put16(ifm, 12U, 1U);                               // ifm_index = 1
        ifm[data_off + 0U] = std::byte{0x18};              // IFT_LOOP
        put32(ifm, data_off + 8U, 16384U);                 // ifi_mtu = 16384
        ifm[ifm_hdr + 0U] = std::byte{20};                 // sdl_len
        ifm[ifm_hdr + 1U] = std::byte{18};                 // AF_LINK
        put16(ifm, ifm_hdr + 2U, 1U);                      // sdl_index = 1
        ifm[ifm_hdr + 4U] = std::byte{0x18};               // IFT_LOOP
        ifm[ifm_hdr + 5U] = std::byte{3};                  // sdl_nlen = 3 ("lo0")
        ifm[ifm_hdr + 8U] = std::byte{'l'};
        ifm[ifm_hdr + 9U] = std::byte{'o'};
        ifm[ifm_hdr + 10U] = std::byte{'0'};
        out.insert(out.end(), ifm.begin(), ifm.end());

        if (af_filter == 0 || af_filter == 2) {
            std::vector<std::byte> a4(20U + 16U + 16U, std::byte{0});
            put16(a4, 0U, static_cast<std::uint16_t>(a4.size()));
            a4[2U] = std::byte{5};       // RTM_VERSION
            a4[3U] = std::byte{0x0c};    // RTM_NEWADDR
            put32(a4, 4U, 0x24U);        // RTA_NETMASK | RTA_IFA
            put32(a4, 8U, 0x8049U);
            put16(a4, 12U, 1U);          // ifam_index = 1
            a4[20U] = std::byte{16}; a4[21U] = std::byte{2}; a4[24U] = std::byte{255};
            a4[36U] = std::byte{16}; a4[37U] = std::byte{2}; a4[40U] = std::byte{127}; a4[43U] = std::byte{1};
            out.insert(out.end(), a4.begin(), a4.end());
        }
        if (af_filter == 0 || af_filter == 30) {
            std::vector<std::byte> a6(20U + 28U + 28U, std::byte{0});
            put16(a6, 0U, static_cast<std::uint16_t>(a6.size()));
            a6[2U] = std::byte{5};       // RTM_VERSION
            a6[3U] = std::byte{0x0c};    // RTM_NEWADDR
            put32(a6, 4U, 0x24U);        // RTA_NETMASK | RTA_IFA
            put32(a6, 8U, 0x8049U);
            put16(a6, 12U, 1U);          // ifam_index = 1
            a6[20U] = std::byte{28}; a6[21U] = std::byte{30};
            for (std::size_t i = 0U; i < 16U; ++i) a6[28U + i] = std::byte{0xff};
            a6[48U] = std::byte{28}; a6[49U] = std::byte{30}; a6[48U + 23U] = std::byte{1};
            out.insert(out.end(), a6.begin(), a6.end());
        }
    }

    // --- Interface 2: en0 (Ethernet, 10.0.2.15/24, fe80::200:5eff:fe00:5301/64) ---
    if (if_filter == 0 || if_filter == 2) {
        constexpr std::uint32_t kEn0Flags = 0x8863U; // IFF_UP|IFF_BROADCAST|IFF_RUNNING|IFF_SIMPLEX|IFF_MULTICAST
        std::vector<std::byte> ifm(ifm_total, std::byte{0});
        put16(ifm, 0U, static_cast<std::uint16_t>(ifm_total));
        ifm[2U] = std::byte{5};                            // RTM_VERSION
        ifm[3U] = static_cast<std::byte>(iflist2 ? 0x12U : 0x0eU);
        put32(ifm, 4U, 0x10U);                             // RTA_IFP
        put32(ifm, 8U, kEn0Flags);
        put16(ifm, 12U, 2U);                               // ifm_index = 2
        ifm[data_off + 0U] = std::byte{0x06};              // IFT_ETHER
        ifm[data_off + 2U] = std::byte{6};                 // ifi_addrlen = 6
        ifm[data_off + 3U] = std::byte{14};                // ifi_hdrlen = 14
        put32(ifm, data_off + 8U, 1500U);                  // ifi_mtu = 1500
        ifm[ifm_hdr + 0U] = std::byte{20};                 // sdl_len (8 + 3 + 6 = 17 -> 20)
        ifm[ifm_hdr + 1U] = std::byte{18};                 // AF_LINK
        put16(ifm, ifm_hdr + 2U, 2U);                      // sdl_index = 2
        ifm[ifm_hdr + 4U] = std::byte{0x06};               // IFT_ETHER
        ifm[ifm_hdr + 5U] = std::byte{3};                  // sdl_nlen = 3 ("en0")
        ifm[ifm_hdr + 6U] = std::byte{6};                  // sdl_alen = 6 (MAC)
        ifm[ifm_hdr + 8U] = std::byte{'e'};
        ifm[ifm_hdr + 9U] = std::byte{'n'};
        ifm[ifm_hdr + 10U] = std::byte{'0'};
        ifm[ifm_hdr + 11U] = std::byte{0x02};
        ifm[ifm_hdr + 12U] = std::byte{0x00};
        ifm[ifm_hdr + 13U] = std::byte{0x5e};
        ifm[ifm_hdr + 14U] = std::byte{0x00};
        ifm[ifm_hdr + 15U] = std::byte{0x53};
        ifm[ifm_hdr + 16U] = std::byte{0x01};
        out.insert(out.end(), ifm.begin(), ifm.end());

        if (af_filter == 0 || af_filter == 2) {
            // RTA_NETMASK (0x04) | RTA_IFA (0x20) | RTA_BRD (0x40) = 0x64
            std::vector<std::byte> a4(20U + 16U + 16U + 16U, std::byte{0});
            put16(a4, 0U, static_cast<std::uint16_t>(a4.size()));
            a4[2U] = std::byte{5};
            a4[3U] = std::byte{0x0c};
            put32(a4, 4U, 0x64U);
            put32(a4, 8U, kEn0Flags);
            put16(a4, 12U, 2U);
            // Netmask: 255.255.255.0
            a4[20U] = std::byte{16}; a4[21U] = std::byte{2};
            a4[24U] = std::byte{255}; a4[25U] = std::byte{255}; a4[26U] = std::byte{255};
            // Address: 10.0.2.15
            a4[36U] = std::byte{16}; a4[37U] = std::byte{2};
            a4[40U] = std::byte{10}; a4[41U] = std::byte{0}; a4[42U] = std::byte{2}; a4[43U] = std::byte{15};
            // Broadcast: 10.0.2.255
            a4[52U] = std::byte{16}; a4[53U] = std::byte{2};
            a4[56U] = std::byte{10}; a4[57U] = std::byte{0}; a4[58U] = std::byte{2}; a4[59U] = std::byte{255};
            out.insert(out.end(), a4.begin(), a4.end());
        }
        if (af_filter == 0 || af_filter == 30) {
            std::vector<std::byte> a6(20U + 28U + 28U, std::byte{0});
            put16(a6, 0U, static_cast<std::uint16_t>(a6.size()));
            a6[2U] = std::byte{5};
            a6[3U] = std::byte{0x0c};
            put32(a6, 4U, 0x24U);
            put32(a6, 8U, kEn0Flags);
            put16(a6, 12U, 2U);
            // Netmask /64
            a6[20U] = std::byte{28}; a6[21U] = std::byte{30};
            for (std::size_t i = 0U; i < 8U; ++i) a6[28U + i] = std::byte{0xff};
            // Link-local fe80:0002::200:5eff:fe00:5301
            a6[48U] = std::byte{28}; a6[49U] = std::byte{30};
            a6[56U + 0U] = std::byte{0xfe}; a6[56U + 1U] = std::byte{0x80};
            a6[56U + 3U] = std::byte{0x02}; // embedded KAME scope id 2
            a6[56U + 8U] = std::byte{0x02}; a6[56U + 10U] = std::byte{0x5e};
            a6[56U + 11U] = std::byte{0xff}; a6[56U + 12U] = std::byte{0xfe};
            a6[56U + 14U] = std::byte{0x53}; a6[56U + 15U] = std::byte{0x01};
            out.insert(out.end(), a6.begin(), a6.end());
        }
    }
    return out;
}

[[nodiscard]] std::vector<std::byte> build_darwin_kinfo_proc(
    std::int32_t subtype,
    std::int32_t arg,
    const MachContext* context,
    DarwinHostServices& host) {
    const std::uint32_t pid = context ? context->process_id() : 0x10000U;
    const std::uint32_t ppid = context ? context->parent_process_id() : kDarwinSyntheticParentProcessId;
    const std::uint32_t pgid = context ? context->process_group_id() : pid;
    const std::uint32_t sid = context ? context->session_id() : pid;

    bool match = false;
    switch (subtype) {
    case 0: /* KERN_PROC_ALL */ match = true; break;
    case 1: /* KERN_PROC_PID */ match = (static_cast<std::uint32_t>(arg) == pid); break;
    case 2: /* KERN_PROC_PGRP */ match = (static_cast<std::uint32_t>(arg) == pgid); break;
    case 3: /* KERN_PROC_SESSION */ match = (static_cast<std::uint32_t>(arg) == sid); break;
    case 5: /* KERN_PROC_UID */
    case 6: /* KERN_PROC_RUID */
        match = (static_cast<std::uint32_t>(arg) == kDarwinSyntheticUserId);
        break;
    default:
        return {};
    }
    if (!match) return {};

    // LP64 arm64 struct kinfo_proc = 648 bytes (extern_proc 296B + eproc 352B).
    std::vector<std::byte> kp(648U, std::byte{0});
    const auto put16 = [&](std::size_t off, std::uint16_t v) {
        kp[off] = static_cast<std::byte>(v & 0xffU);
        kp[off + 1U] = static_cast<std::byte>((v >> 8U) & 0xffU);
    };
    const auto put32 = [&](std::size_t off, std::uint32_t v) {
        for (std::size_t i = 0; i < 4U; ++i) kp[off + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
    };
    const auto put64 = [&](std::size_t off, std::uint64_t v) {
        for (std::size_t i = 0; i < 8U; ++i) kp[off + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
    };

    if (const auto wall = host.wall_clock(); wall) {
        put64(0U, static_cast<std::uint64_t>(wall.seconds));
        put32(8U, wall.microseconds);
    }
    put32(32U, 0x00000004U); // kp_proc.p_flag = P_LP64
    kp[36U] = std::byte{2};  // kp_proc.p_stat = SRUN
    put32(40U, pid);         // kp_proc.p_pid
    put32(44U, ppid);        // kp_proc.p_oppid
    if (context) {
        const auto full = context->executable_path();
        const auto slash = full.rfind('/');
        const auto base = slash == std::string_view::npos ? full : full.substr(slash + 1);
        const std::size_t n = std::min<std::size_t>(base.size(), 16U);
        for (std::size_t i = 0; i < n; ++i) kp[243U + i] = static_cast<std::byte>(static_cast<unsigned char>(base[i]));
    }
    put32(392U, kDarwinSyntheticUserId);  // kp_eproc.e_pcred.p_ruid
    put32(396U, kDarwinSyntheticUserId);  // kp_eproc.e_pcred.p_svuid
    put32(400U, kDarwinSyntheticGroupId); // kp_eproc.e_pcred.p_rgid
    put32(404U, kDarwinSyntheticGroupId); // kp_eproc.e_pcred.p_svgid
    put32(408U, 1U);                      // kp_eproc.e_pcred.p_refcnt
    put32(416U, 1U);                      // kp_eproc.e_ucred.cr_ref
    put32(420U, kDarwinSyntheticUserId);  // kp_eproc.e_ucred.cr_uid
    put16(424U, 1U);                      // kp_eproc.e_ucred.cr_ngroups
    put32(428U, kDarwinSyntheticGroupId); // kp_eproc.e_ucred.cr_groups[0]
    put32(560U, ppid);                    // kp_eproc.e_ppid
    put32(564U, pgid);                    // kp_eproc.e_pgid
    put32(572U, 0xffffffffU);             // kp_eproc.e_tdev = NODEV
    constexpr std::string_view kLogin = "macosarm";
    for (std::size_t i = 0; i < kLogin.size(); ++i) kp[616U + i] = static_cast<std::byte>(static_cast<unsigned char>(kLogin[i]));
    return kp;
}

[[nodiscard]] std::vector<std::byte> build_darwin_procargs(const MachContext* context, bool include_argc) {
    // XNU bsd/kern/kern_sysctl.c sysctl_procargsx:
    //   [int32_t argc (KERN_PROCARGS2 only)]
    //   exec_path\0 [zero-padding to 8-byte boundary, at least 1 NUL]
    //   argv[0]\0 ... argv[argc-1]\0
    //   envp[0]\0 ... envp[k-1]\0 \0
    const std::string exec_path = (context && !context->executable_path().empty())
        ? std::string(context->executable_path())
        : std::string("/guest");
    std::vector<std::string> args;
    if (context && !context->executable_arguments().empty()) {
        args = context->executable_arguments();
    } else {
        args.push_back(exec_path);
    }
    std::vector<std::byte> out;
    const auto push_str = [&](std::string_view s) {
        for (char c : s) out.push_back(static_cast<std::byte>(static_cast<unsigned char>(c)));
        out.push_back(std::byte{0});
    };
    if (include_argc) {
        const auto argc = static_cast<std::uint32_t>(args.size());
        for (std::size_t i = 0; i < 4U; ++i) out.push_back(static_cast<std::byte>((argc >> (i * 8U)) & 0xffU));
    }
    push_str(exec_path);
    // Align past exec_path\0 with at least one extra NUL padding byte (matching XNU).
    out.push_back(std::byte{0});
    while ((out.size() & 7U) != 0U) out.push_back(std::byte{0});
    for (const auto& a : args) push_str(a);
    if (context) {
        for (const auto& e : context->executable_environment()) push_str(e);
    }
    out.push_back(std::byte{0});
    return out;
}

} // namespace

SyscallDispatchResult dispatch_darwin_sysctl(
    CpuState& state,
    GuestAddressSpace& memory,
    DarwinHostServices& host,
    std::uint64_t number,
    const MachContext* context) {
    const auto finish = [&](std::uint32_t error) {
        state.x[0] = error;
        if (error != 0) state.pstate |= kA64PstateCarry;
        else state.pstate &= ~kA64PstateCarry;
        return SyscallDispatchResult{SyscallDispatchError::none, SyscallAction::resume, number, 0};
    };
    const auto old_address = state.x[2], length_address = state.x[3], new_address = state.x[4], new_length = state.x[5];
    try {
        const bool by_name = number == kDarwinSysSysctlbyname;
        std::array<std::int32_t, kDarwinMaxSysctlComponents> components{};
        std::size_t count{};
        NameResult name;
        if (by_name) {
            name = read_name(memory, state.x[0], state.x[1]);
            if (name.error != 0) return finish(name.error);
        } else {
            count = static_cast<std::uint32_t>(state.x[1]);
            if (count < 2 || count > components.size()) return finish(kDarwinErrnoEinval);
            std::array<std::byte, kDarwinMaxSysctlComponents * 4> bytes{};
            if (!memory.read(state.x[0], std::span{bytes}.first(count * 4))) return finish(kDarwinErrnoEfault);
            for (std::size_t i = 0; i < count; ++i) components[i] = static_cast<std::int32_t>(load_word(std::span{bytes}.subspan(i * 4, 4)));
        }
        std::uint64_t capacity = 0;
        if (length_address != 0) {
            std::array<std::byte, 8> bytes{};
            // XNU's fuulong failure becomes ULONG_MAX here; only the final
            // suulong reports the bad length pointer after a successful query.
            capacity = memory.read(length_address, bytes) ? load_word(bytes) : std::numeric_limits<std::uint64_t>::max();
        }
        const Node* node;
        if (by_name) {
            node = named_node(name.name);
            if (!node) return finish(kDarwinErrnoEnoent);
            count = node->depth;
            std::copy(node->oid().begin(), node->oid().end(), components.begin());
        } else {
            // CTL_KERN (1) / KERN_PROCARGS (38) | KERN_PROCARGS2 (49) / pid
            if (count == 3U && components[0] == 1 && (components[1] == 38 || components[1] == 49)) {
                if (new_address != 0 && new_length != 0) return finish(kDarwinErrnoEperm);
                const std::uint32_t self_pid = context ? context->process_id() : 0x10000U;
                if (static_cast<std::uint32_t>(components[2]) != self_pid) return finish(kDarwinErrnoEinval);
                const auto blob = build_darwin_procargs(context, components[1] == 49);
                Output output{memory, old_address, capacity, 0};
                const auto err = output.write(blob);
                if (err != 0 && err != kDarwinErrnoEnomem) return finish(err);
                if (length_address != 0) {
                    const auto bytes = word_bytes(output.used);
                    if (!memory.write(length_address, bytes)) return finish(kDarwinErrnoEfault);
                }
                return finish(err);
            }
            // CTL_KERN (1) / KERN_PROC (14) / subtype / [arg] -> LP64 struct kinfo_proc (648B)
            if (count >= 3U && count <= 4U && components[0] == 1 && components[1] == 14) {
                if (new_address != 0 && new_length != 0) return finish(kDarwinErrnoEperm);
                const std::int32_t subtype = components[2];
                if (subtype < 0 || subtype > 7) return finish(kDarwinErrnoEinval);
                if (subtype != 0 && count < 4U) return finish(kDarwinErrnoEinval);
                const std::int32_t arg = count >= 4U ? components[3] : 0;
                const auto blob = build_darwin_kinfo_proc(subtype, arg, context, host);
                Output output{memory, old_address, capacity, 0};
                const auto err = output.write(blob);
                if (err != 0 && err != kDarwinErrnoEnomem) return finish(err);
                if (length_address != 0) {
                    const auto bytes = word_bytes(output.used);
                    if (!memory.write(length_address, bytes)) return finish(kDarwinErrnoEfault);
                }
                return finish(err);
            }
            // CTL_NET (4) / PF_ROUTE (17) / 0 / af / NET_RT_IFLIST (3) | NET_RT_IFLIST2 (6) / ifindex
            if (count == 6U && components[0] == 4 && components[1] == 17 &&
                (components[4] == 3 || components[4] == 6)) {
                if (new_address != 0 && new_length != 0) return finish(kDarwinErrnoEperm);
                const auto blob = build_darwin_loopback_iflist(
                    components[3], components[4] == 6, components[5]);
                Output output{memory, old_address, capacity, 0};
                const auto err = output.write(blob);
                if (err != 0 && err != kDarwinErrnoEnomem) return finish(err);
                if (length_address != 0) {
                    const auto bytes = word_bytes(output.used);
                    if (!memory.write(length_address, bytes)) return finish(kDarwinErrnoEfault);
                }
                return finish(err);
            }
            const auto found = lookup(std::span{components}.first(count));
            if (found.error != 0) return finish(found.error);
            node = found.node;
        }
        if (node->action == Action::branch) return finish(kDarwinErrnoEnoent);
        // sysctl_create_user_req ignores newp when newlen is zero. A null newp
        // is also a read request even if a nonzero newlen was supplied.
        if (new_address != 0 && new_length != 0 && node->action != Action::name2oid) return finish(kDarwinErrnoEperm);
        Output output{memory, old_address, capacity, 0};
        const auto tail = std::span<const std::int32_t>{components}.subspan(node->depth, count - node->depth);
        std::uint32_t error = 0;
        switch (node->action) {
        case Action::integer: error = output.number(node->value, 4); break;
        case Action::quad: error = output.number(node->value, 8); break;
        case Action::string: error = output.string(node->text, true); break;
        case Action::physical_memory: {
            const auto result = host.physical_memory();
            if (!result) { error = result.error; break; }
            if (!darwin_machine::valid_physical_memory(result.bytes)) {
                return {SyscallDispatchError::host_contract_violation, SyscallAction::resume, number, 0};
            }
            error = output.number(static_cast<std::int64_t>(result.bytes), 8);
            break;
        }
        case Action::boottime: {
            // XNU kern.boottime must remain stable across consecutive reads
            // (libsystem_c loops reading boottime before/after gettimeofday
            // until both reads match exactly).
            static const std::int64_t kBootSeconds = [&]() {
                if (const auto wall = host.wall_clock(); wall) {
                    std::int64_t sec = wall.seconds;
                    if (const auto mono = host.monotonic_time(); mono) {
                        const auto up_sec = static_cast<std::int64_t>(mono.nanoseconds / 1000000000ULL);
                        if (sec > up_sec) sec -= up_sec;
                    }
                    return sec;
                }
                return std::int64_t{1700000000LL};
            }();
            std::array<std::byte, 16> tv{};
            const auto sb = word_bytes(static_cast<std::uint64_t>(kBootSeconds));
            std::copy_n(sb.begin(), 8U, tv.begin());
            error = output.write(tv);
            break;
        }
        case Action::name: error = write_oid_name(output, tail); break;
        case Action::next: {
            const Node* next = nullptr;
            for (const auto& candidate : nodes) {
                if (candidate.action != Action::branch && std::lexicographical_compare(tail.begin(), tail.end(), candidate.oid().begin(), candidate.oid().end())) {
                    next = &candidate;
                    break;
                }
            }
            if (!next) return finish(kDarwinErrnoEnoent);
            error = output.oid(next->oid());
            break;
        }
        case Action::name2oid: {
            if (new_length == 0) return finish(kDarwinErrnoEnoent);
            const auto requested = read_name(memory, new_address, new_length);
            if (requested.error != 0) return finish(requested.error);
            const auto* found = named_node(requested.name);
            if (!found) return finish(kDarwinErrnoEnoent);
            error = output.oid(found->oid());
            break;
        }
        case Action::format:
        case Action::description: {
            const auto found = lookup(tail);
            if (found.error != 0) return finish(found.error);
            if (node->action == Action::description) error = output.string(found.node->description, true);
            else {
                error = output.number(found.node->kind(), 4);
                if (error == 0) error = output.string(found.node->format(), true);
            }
            break;
        }
        case Action::branch: return finish(kDarwinErrnoEnoent);
        }
        if (error != 0 && error != kDarwinErrnoEnomem) return finish(error);
        if (length_address != 0) {
            const auto bytes = word_bytes(output.used);
            if (!memory.write(length_address, bytes)) return finish(kDarwinErrnoEfault);
        }
        return finish(error);
    } catch (const std::bad_alloc&) {
        return finish(kDarwinErrnoEnomem);
    }
}

} // namespace macosarm
