#include "darwin_sysctl.hpp"
#include "darwin_machine.hpp"
#include "macosarm/mach_trap.hpp"

#include <algorithm>
#include <array>
#include <limits>
#include <new>
#include <optional>
#include <string>

namespace macosarm {
namespace {

enum class Action { branch, name, next, name2oid, format, description, integer, quad, string, physical_memory,
                    boottime, clockrate, loadavg, swapusage, processes, procargs };
constexpr std::size_t kArgMax = 1024 * 1024; // XNU_TARGET_OS_OSX, bsd/sys/syslimits.h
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
        return action == Action::name || action == Action::next || action == Action::format ||
               action == Action::description || action == Action::processes || action == Action::procargs;
    }
    [[nodiscard]] std::uint32_t kind() const {
        const auto type = action == Action::integer ? 2U : action == Action::string ? 3U :
                          action == Action::quad || action == Action::physical_memory ? 4U :
                          (action == Action::boottime || action == Action::clockrate ||
                           action == Action::loadavg || action == Action::swapusage) ? 5U :
                          action == Action::name2oid ? 0U : 1U;
        return readable | type | (hidden ? masked : 0U) | (action == Action::name2oid ? writable | anybody : 0U);
    }
    [[nodiscard]] std::string_view format() const {
        if (action == Action::boottime || action == Action::clockrate ||
            action == Action::loadavg || action == Action::swapusage) return "S";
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
    {{0, 1000}, 2, "sysctl.proc_translated", Action::integer, 0, "", "Native ARM64 execution (not Rosetta 2)"},
    {{1}, 1, "kern", Action::branch, 0, "", "Modeled Darwin kernel interface"},
    {{1, 1}, 2, "kern.ostype", Action::string, 0, "Darwin", "Guest operating-system interface"},
    // The macOS 27 guest sees a Darwin 26 kernel and a virtual node name.
    {{1, 2}, 2, "kern.osrelease", Action::string, 0, "26.0.0", "Guest kernel release"},
    {{1, 3}, 2, "kern.osrevision", Action::integer, 199506, "", "Guest BSD kernel revision"},
    {{1, 4}, 2, "kern.version", Action::string, 0, "Darwin Kernel Version 26.0.0: macosarm/ARM64", "Guest kernel version"},
    {{1, 5}, 2, "kern.maxvnodes", Action::integer, 263168, "", "Maximum cached vnodes"},
    {{1, 6}, 2, "kern.maxproc", Action::integer, 4096, "", "Maximum simultaneous processes"},
    {{1, 7}, 2, "kern.maxfiles", Action::integer, 122880, "", "Maximum open files system-wide"},
    {{1, 8}, 2, "kern.argmax", Action::integer, kArgMax, "", "Maximum bytes of arguments to exec"},
    {{1, 10}, 2, "kern.hostname", Action::string, 0, "macosarm", "Guest host name"},
    {{1, 12}, 2, "kern.clockrate", Action::clockrate, 0, "", "Kernel clock rates"},
    {{1, 14}, 2, "kern.proc", Action::branch, 0, "", "Guest processes"},
    {{1, 14, 0}, 3, "kern.proc.all", Action::processes, 0, "", "All guest processes"},
    {{1, 14, 1}, 3, "kern.proc.pid", Action::processes, 0, "", "Process ID"},
    {{1, 14, 2}, 3, "kern.proc.pgrp", Action::processes, 0, "", "Process group ID"},
    // Retain the runtime's existing session filter. XNU defines the subtype
    // in sysctl.h but does not register it in kern_sysctl.c.
    {{1, 14, 3}, 3, "kern.proc.session", Action::processes, 0, "", "Guest session ID", true},
    {{1, 14, 4}, 3, "kern.proc.tty", Action::processes, 0, "", "Controlling terminal"},
    {{1, 14, 5}, 3, "kern.proc.uid", Action::processes, 0, "", "Effective user ID"},
    {{1, 14, 6}, 3, "kern.proc.ruid", Action::processes, 0, "", "Real user ID"},
    {{1, 14, 7}, 3, "kern.proc.lcid", Action::processes, 0, "", "Login context ID"},
    {{1, 17}, 2, "kern.posix1version", Action::integer, 200112, "", "POSIX.1 version"},
    {{1, 18}, 2, "kern.ngroups", Action::integer, 16, "", "Maximum supplementary group IDs"},
    {{1, 19}, 2, "kern.job_control", Action::integer, 1, "", "POSIX job control supported"},
    {{1, 20}, 2, "kern.saved_ids", Action::integer, 1, "", "POSIX saved set-IDs supported"},
    {{1, 21}, 2, "kern.boottime", Action::boottime, 0, "", "System boot time"},
    {{1, 29}, 2, "kern.maxfilesperproc", Action::integer, std::numeric_limits<std::int32_t>::max(), "", "Guest descriptor-table integer ceiling"},
    {{1, 38}, 2, "kern.procargs", Action::procargs, 0, "", "Legacy process arguments"},
    {{1, 46}, 2, "kern.aiomax", Action::integer, kDarwinAioMax, "", "System-wide POSIX AIO request ceiling"},
    {{1, 47}, 2, "kern.aioprocmax", Action::integer, kDarwinAioProcessMax, "", "Per-process POSIX AIO request ceiling"},
    {{1, 48}, 2, "kern.aiothreads", Action::integer, kDarwinAioThreads, "", "POSIX AIO worker thread ceiling"},
    {{1, 49}, 2, "kern.procargs2", Action::procargs, 0, "", "Process arguments including argc"},
    {{1, 59}, 2, "kern.usrstack64", Action::quad, 0x0000000700800000LL, "", "Guest 64-bit main stack top"},
    {{1, 65}, 2, "kern.osversion", Action::string, 0, "26A428", "Guest OS build version"},
    {{1, 1000}, 2, "kern.osproductversion", Action::string, 0, "27.0", "Guest macOS product version"},
    {{1, 1001}, 2, "kern.hv_vmm_present", Action::integer, 0, "", "Guest hypervisor presence flag"},
    {{1, 1002}, 2, "kern.bootargs", Action::string, 0, "", "Kernel boot arguments"},
    {{1, 1003}, 2, "kern.ipc", Action::branch, 0, "", "Kernel IPC limits"},
    {{1, 1003, 1}, 3, "kern.ipc.maxsockbuf", Action::integer, 8388608, "", "Maximum socket buffer size"},
    {{1, 1003, 2}, 3, "kern.ipc.somaxconn", Action::integer, 128, "", "Maximum listen backlog"},
    {{1, 1003, 3}, 3, "kern.ipc.nmbclusters", Action::integer, 65536, "", "Maximum mbuf clusters"},
    {{1, 1004}, 2, "kern.maxprocperuid", Action::integer, 2666, "", "Maximum processes per UID"},
    {{1, 1005}, 2, "kern.bootsessionuuid", Action::string, 0, "00000000-0000-4000-8000-000000000027", "Synthetic boot session UUID"},
    {{1, 1006}, 2, "kern.uuid", Action::string, 0, "11111111-2222-4333-8444-555555555527", "Synthetic kernel UUID"},
    {{1, 1007}, 2, "kern.osbuildconfig", Action::string, 0, "release", "Guest kernel build configuration"},
    {{1, 1008}, 2, "kern.secure_kernel", Action::integer, 1, "", "Secure kernel flag"},
    {{1, 1009}, 2, "kern.development", Action::integer, 0, "", "Development kernel flag"},
    {{1, 1010}, 2, "kern.willshutdown", Action::integer, 0, "", "Pending shutdown flag"},
    {{1, 1011}, 2, "kern.safeboot", Action::integer, 0, "", "Safe boot flag"},
    {{1, 1012}, 2, "kern.singleuser", Action::integer, 0, "", "Single-user boot flag"},
    {{1, 1013}, 2, "kern.wq_max_threads", Action::integer, 512, "", "Workqueue thread ceiling"},
    {{1, 1014}, 2, "kern.wq_max_constrained_threads", Action::integer, 64, "", "Constrained workqueue thread ceiling"},
    {{1, 1015}, 2, "kern.num_tasks", Action::integer, 1, "", "Active guest tasks"},
    {{1, 1016}, 2, "kern.num_threads", Action::integer, 1, "", "Active guest threads"},
    {{2}, 1, "vm", Action::branch, 0, "", "Virtual memory subsystem"},
    {{2, 2}, 2, "vm.loadavg", Action::loadavg, 0, "", "System load average"},
    {{2, 5}, 2, "vm.swapusage", Action::swapusage, 0, "", "Swap space usage"},
    {{2, 1000}, 2, "vm.pagesize", Action::integer, GuestAddressSpace::kPageSize, "", "Virtual memory page size"},
    {{2, 1001}, 2, "vm.compressor_mode", Action::integer, 4, "", "VM compressor mode"},
    {{2, 1002}, 2, "vm.memory_pressure", Action::integer, 0, "", "Memory pressure state"},
    {{2, 1003}, 2, "vm.page_free_count", Action::integer, 65536, "", "Free VM pages"},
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
    {{6, 1008, 7, 12}, 4, "hw.optional.arm.FEAT_RDM", Action::integer, 1, "", "Guest ARMv8.1 rounding doubling multiply"},
    {{6, 1008, 7, 13}, 4, "hw.optional.arm.FEAT_FHM", Action::integer, 1, "", "Guest ARMv8.2 FP16 FMLAL"},
    {{6, 1008, 7, 14}, 4, "hw.optional.arm.FEAT_SHA3", Action::integer, 1, "", "Guest ARMv8.2 SHA3 crypto"},
    {{6, 1008, 7, 15}, 4, "hw.optional.arm.FEAT_SHA512", Action::integer, 1, "", "Guest ARMv8.2 SHA512 crypto"},
    {{6, 1008, 7, 16}, 4, "hw.optional.arm.FEAT_FlagM", Action::integer, 1, "", "Guest ARMv8.4 flag manipulation"},
    {{6, 1008, 7, 17}, 4, "hw.optional.arm.FEAT_FlagM2", Action::integer, 1, "", "Guest ARMv8.5 flag manipulation v2"},
    {{6, 1008, 7, 18}, 4, "hw.optional.arm.FEAT_FRINTTS", Action::integer, 1, "", "Guest ARMv8.5 FRINT32/64"},
    {{6, 1008, 7, 19}, 4, "hw.optional.arm.FEAT_SB", Action::integer, 1, "", "Guest ARMv8.5 speculation barrier"},
    {{6, 1008, 7, 20}, 4, "hw.optional.arm.FEAT_DPB", Action::integer, 1, "", "Guest ARMv8.2 DC CVAP"},
    {{6, 1008, 7, 21}, 4, "hw.optional.arm.FEAT_DPB2", Action::integer, 1, "", "Guest ARMv8.5 DC CVADP"},
    {{6, 1008, 7, 22}, 4, "hw.optional.arm.FEAT_LRCPC2", Action::integer, 1, "", "Guest ARMv8.4 LDAPR unscaled"},
    {{6, 1008, 7, 23}, 4, "hw.optional.arm.FEAT_LSE2", Action::integer, 1, "", "Guest ARMv8.4 unaligned atomics"},
    {{6, 1008, 7, 24}, 4, "hw.optional.arm.FEAT_PAuth", Action::integer, 1, "", "Guest ARMv8.3 pointer authentication"},
    {{6, 1008, 7, 25}, 4, "hw.optional.arm.FEAT_BTI", Action::integer, 0, "", "Branch target identification"},
    {{6, 1008, 7, 26}, 4, "hw.optional.arm.FEAT_BF16", Action::integer, 0, "", "BFloat16 extension"},
    {{6, 1008, 7, 27}, 4, "hw.optional.arm.FEAT_I8MM", Action::integer, 0, "", "Int8 matrix multiplication"},
    {{6, 1009}, 2, "hw.tbfrequency", Action::quad, kGuestCounterFrequency, "", "Guest timebase ticks per second"},
    {{6, 1010}, 2, "hw.cpufamily", Action::integer, 0x1b588bb3, "", "Guest Apple Silicon CPU family"},
    {{6, 1011}, 2, "hw.cpusubfamily", Action::integer, 2, "", "Guest Apple Silicon CPU subfamily"},
    {{6, 1012}, 2, "hw.cachelinesize", Action::quad, 128, "", "Guest cache line size in bytes"},
    {{6, 1013}, 2, "hw.l1icachesize", Action::quad, 131072, "", "Guest L1 instruction cache size"},
    {{6, 1014}, 2, "hw.l1dcachesize", Action::quad, 65536, "", "Guest L1 data cache size"},
    {{6, 1015}, 2, "hw.l2cachesize", Action::quad, 4194304, "", "Guest L2 cache size"},
    {{6, 1016}, 2, "hw.nperflevels", Action::integer, 1, "", "Number of performance levels"},
    {{6, 1017}, 2, "hw.perflevel0", Action::branch, 0, "", "Performance level 0 topology"},
    {{6, 1017, 1}, 3, "hw.perflevel0.name", Action::string, 0, "Performance", "Perf level 0 name"},
    {{6, 1017, 2}, 3, "hw.perflevel0.physicalcpu", Action::integer, darwin_machine::cpu_count, "", "Perf level 0 physical CPUs"},
    {{6, 1017, 3}, 3, "hw.perflevel0.physicalcpu_max", Action::integer, darwin_machine::cpu_count, "", "Perf level 0 max physical CPUs"},
    {{6, 1017, 4}, 3, "hw.perflevel0.logicalcpu", Action::integer, darwin_machine::cpu_count, "", "Perf level 0 logical CPUs"},
    {{6, 1017, 5}, 3, "hw.perflevel0.logicalcpu_max", Action::integer, darwin_machine::cpu_count, "", "Perf level 0 max logical CPUs"},
    {{6, 1017, 6}, 3, "hw.perflevel0.cpusperl2", Action::integer, darwin_machine::cpu_count, "", "Perf level 0 CPUs per L2"},
    {{6, 1017, 7}, 3, "hw.perflevel0.l1icachesize", Action::integer, 131072, "", "Perf level 0 L1I cache size"},
    {{6, 1017, 8}, 3, "hw.perflevel0.l1dcachesize", Action::integer, 65536, "", "Perf level 0 L1D cache size"},
    {{6, 1017, 9}, 3, "hw.perflevel0.l2cachesize", Action::integer, 4194304, "", "Perf level 0 L2 cache size"},
    {{6, 1018}, 2, "hw.packages", Action::integer, 1, "", "Physical CPU packages"},
    {{6, 1019}, 2, "hw.pagesize32", Action::integer, GuestAddressSpace::kPageSize, "", "32-bit guest page size"},
    {{6, 1020}, 2, "hw.memsize_usable", Action::physical_memory, 0, "", "Usable physical memory bytes"},
    {{6, 1021}, 2, "hw.targettype", Action::string, 0, "J414sAP", "Hardware target type"},
    {{6, 1022}, 2, "hw.product", Action::string, 0, "Mac14,9", "Hardware product identifier"},
    {{7}, 1, "machdep", Action::branch, 0, "", "Machine-dependent guest attributes"},
    {{7, 1}, 2, "machdep.cpu", Action::branch, 0, "", "Guest CPU attributes"},
    {{7, 1, 1}, 3, "machdep.cpu.brand_string", Action::string, 0, "Apple M1 (macosarm)", "Guest CPU brand string"},
    {{7, 1, 2}, 3, "machdep.cpu.core_count", Action::integer, darwin_machine::cpu_count, "", "Guest CPU core count"},
    {{7, 1, 3}, 3, "machdep.cpu.thread_count", Action::integer, darwin_machine::cpu_count, "", "Guest CPU thread count"},
    {{8}, 1, "user", Action::branch, 0, "", "POSIX user-level limits"},
    {{8, 1}, 2, "user.cs_path", Action::string, 0, "/usr/bin:/bin:/usr/sbin:/sbin", "Standard POSIX PATH"},
    {{8, 2}, 2, "user.bc_base_max", Action::integer, 99, "", "Maximum ibase/obase in bc"},
    {{8, 8}, 2, "user.line_max", Action::integer, 2048, "", "Maximum utility input line length"},
    {{8, 9}, 2, "user.re_dup_max", Action::integer, 255, "", "Maximum BRE interval repetitions"},
    {{8, 10}, 2, "user.posix2_version", Action::integer, 200112, "", "POSIX.2 utilities version"},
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

struct KinfoProcess {
    std::uint32_t pid, ppid, pgid, sid;
    std::int32_t nice;
    std::string_view name;
    std::optional<std::uint32_t> xstat;
};

// LP64 arm64 struct kinfo_proc: extern_proc (296 bytes) + eproc (352 bytes).
constexpr std::size_t kKinfoSize = 648;
[[nodiscard]] std::array<std::byte, kKinfoSize> build_darwin_kinfo_proc(
    const KinfoProcess& proc, const HostWallClockResult& wall) {
    std::array<std::byte, kKinfoSize> kp{};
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

    if (wall) {
        put64(0U, static_cast<std::uint64_t>(wall.seconds));
        put32(8U, wall.microseconds);
    }
    put32(32U, 0x4U | (proc.xstat ? 0x2000U : 0U)); // P_LP64 | P_WEXIT
    kp[36U] = proc.xstat ? std::byte{5} : std::byte{2}; // SZOMB or SRUN
    put32(40U, proc.pid);
    // p_oppid at 44 is reserved for ptrace reparenting. These guests are
    // untraced; the actual parent is recorded in e_ppid below.
    kp[242U] = static_cast<std::byte>(static_cast<unsigned char>(proc.nice));
    const auto comm = proc.name.substr(0, 16);
    for (std::size_t i = 0; i < comm.size(); ++i) kp[243U + i] = static_cast<std::byte>(static_cast<unsigned char>(comm[i]));
    if (proc.xstat) {
        // fill_user64_externproc saturates the full p_xstat to USHRT_MAX.
        put16(280U, static_cast<std::uint16_t>(std::min(*proc.xstat, 0xffffU)));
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
    put32(560U, proc.ppid);               // kp_eproc.e_ppid
    put32(564U, proc.pgid);               // kp_eproc.e_pgid
    put32(572U, 0xffffffffU);             // kp_eproc.e_tdev = NODEV
    if (proc.pid == proc.sid) put32(612U, 2U); // EPROC_SLEADER
    constexpr std::string_view kLogin = "macosarm";
    for (std::size_t i = 0; i < kLogin.size(); ++i) kp[616U + i] = static_cast<std::byte>(static_cast<unsigned char>(kLogin[i]));
    return kp;
}

[[nodiscard]] std::uint32_t write_processes(Output& output, std::int32_t subtype,
                                           std::span<const std::int32_t> tail,
                                           const MachContext* context, DarwinHostServices& host) {
    if (tail.size() != 1 && !(subtype == 0 && tail.empty())) return kDarwinErrnoEinval;
    if (subtype == 7) return kDarwinErrnoEnotsup; // KERN_PROC_LCID
    const auto arg = tail.empty() ? 0U : static_cast<std::uint32_t>(tail[0]);
    const auto children = host.unreaped_children();
    constexpr std::size_t slop = 5; // KERN_PROCSLOP, only for null-buffer estimates
    if (children.size() > UINT64_MAX / kKinfoSize - slop - 1) return kDarwinErrnoEoverflow;
    if (!output.address) output.used = slop * kKinfoSize;
    std::optional<HostWallClockResult> wall;
    const auto visit = [&](const KinfoProcess& proc) -> std::uint32_t {
        // proc_iterate filters PID and group before sysdoproc_callback. The
        // callback only checks credentials and tty when a record fits.
        if ((subtype == 1 && arg != proc.pid) || (subtype == 2 && arg != proc.pgid) ||
            (subtype == 3 && arg != proc.sid)) return 0;
        if (!output.address) {
            output.used += kKinfoSize;
            return 0;
        }
        if (output.capacity - output.used < kKinfoSize) {
            // sysctl_prochandle returns ENOMEM before advancing oldidx.
            // Complete earlier records remain in the caller's memory.
            output.used = 0;
            return kDarwinErrnoEnomem;
        }
        if (subtype == 4 || ((subtype == 5 || subtype == 6) && arg != kDarwinSyntheticUserId)) return 0;
        if (!wall) wall = host.wall_clock();
        return output.write(build_darwin_kinfo_proc(proc, *wall));
    };

    const auto pid = context ? context->process_id() : 0x10000U;
    auto name = context ? context->executable_path() : std::string_view{};
    if (const auto slash = name.rfind('/'); slash != std::string_view::npos) name.remove_prefix(slash + 1);
    const KinfoProcess self{pid, context ? context->parent_process_id() : kDarwinSyntheticParentProcessId,
                            context ? context->process_group_id() : pid, context ? context->session_id() : pid,
                            context ? context->process_priority() : 0, name, std::nullopt};
    if (const auto error = visit(self)) return error;
    for (const auto& child : children) {
        const auto status = child.exit_code ? *child.exit_code << 8 : static_cast<std::uint32_t>(child.wait_status);
        const KinfoProcess zombie{child.pid, pid, child.pgid, child.sid, child.nice,
                                  {child.name.data(), child.name.size()}, status};
        if (const auto error = visit(zombie)) return error;
    }
    return 0;
}

// XNU sysctl_procargsx reads the target stack. Reconstruct only the guest's
// recorded startup strings; the host's environment is never a fallback.
[[nodiscard]] std::uint32_t write_procargs(Output& output, const MachContext* context,
                                          std::span<const std::int32_t> tail, bool include_argc) {
    const auto pid = context ? context->process_id() : 0x10000U;
    if (tail.empty() || static_cast<std::uint32_t>(tail[0]) != pid) return kDarwinErrnoEinval;
    const std::size_t prefix = include_argc ? 4 : 0;
    if (output.address && (output.capacity <= prefix || output.capacity - prefix > kArgMax)) return kDarwinErrnoEinval;

    const auto path = context && !context->executable_path().empty() ? context->executable_path() : std::string_view{"/guest"};
    if (path.size() >= kDarwinMaxPathLength) return kDarwinErrnoEnametoolong;
    const auto args = context ? std::span{context->executable_arguments()} : std::span<const std::string>{};
    const auto env = context ? std::span{context->executable_environment()} : std::span<const std::string>{};
    // exec_save_path's 16-byte executable_path= key is stripped before
    // copyout. LP64 padding is relative to the string area, excluding argc.
    const auto align8 = [](std::size_t n) { return (n + 7) & ~std::size_t{7}; };
    const auto argv_offset = align8(path.size() + 1);
    std::size_t arg_bytes = args.empty() ? path.size() + 1 : 0;
    for (const auto list : {args, env}) {
        for (const auto& s : list) {
            if (s.size() >= kArgMax - arg_bytes) return kDarwinErrnoEoverflow;
            arg_bytes += s.size() + 1;
        }
    }
    const auto length = argv_offset + align8(arg_bytes + 1);
    if (!output.address) {
        output.used = length + (include_argc ? prefix : kDarwinMaxPathLength + 6 * 4);
        return 0;
    }

    std::vector<std::byte> strings(length);
    std::size_t offset = 0;
    const auto append = [&](std::string_view s) {
        const auto bytes = std::as_bytes(std::span{s.data(), s.size()});
        std::copy(bytes.begin(), bytes.end(), strings.data() + offset);
        offset += s.size() + 1;
    };
    append(path);
    offset = argv_offset;
    if (args.empty()) append(path);
    for (const auto& s : args) append(s);
    for (const auto& s : env) append(s);

    const auto capacity = static_cast<std::size_t>(output.capacity - prefix);
    auto data = std::span{strings};
    if (capacity < length) {
        // Preserve XNU's historical short read: return a suffix, zeroing
        // the last round_page(capacity) - capacity bytes of the stack copy.
        constexpr std::size_t page = GuestAddressSpace::kPageSize;
        data = data.last(capacity);
        const auto zeros = std::min(capacity, (page - capacity % page) % page);
        std::ranges::fill(data.last(zeros), std::byte{});
    }
    if (include_argc) {
        const auto argc = args.empty() ? 1 : static_cast<std::int64_t>(args.size());
        if (const auto error = output.number(argc, 4)) return error;
    }
    if (const auto error = output.write(data)) return error;
    if (include_argc) return 0;

    // Legacy KERN_PROCARGS appends three tagged words, the executable path
    // and a zero word only when the entire aligned extension fits.
    const auto pad = (0U - (output.address + output.used)) & 3U;
    const auto path_bytes = path.size() + 1;
    const auto path_pad = (0U - path_bytes) & 3U;
    const auto extra = pad + 16 + path_bytes + path_pad;
    if ((capacity & ~std::size_t{3}) < output.used + extra) return 0;
    output.used += pad;
    for (auto word : {0U, 0xbfff0000U, 0U}) {
        if (const auto error = output.number(word, 4)) return error;
    }
    if (const auto error = output.write(data.first(path_bytes))) return error;
    if (const auto error = output.number(0, 4)) return error;
    output.used += path_pad;
    return 0;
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
        case Action::processes: error = write_processes(output, node->path[2], tail, context, host); break;
        case Action::procargs: error = write_procargs(output, context, tail, node->path[1] == 49); break;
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
        case Action::clockrate: {
            // XNU struct clockinfo (20 bytes): hz, tick, tickadj, stathz, profhz
            std::array<std::byte, 20> ci{};
            const std::array<std::uint32_t, 5> vals{100U, 10000U, 0U, 100U, 100U};
            for (std::size_t i = 0U; i < vals.size(); ++i) {
                const auto wb = word_bytes(vals[i]);
                std::copy_n(wb.begin(), 4U, ci.begin() + static_cast<std::ptrdiff_t>(i * 4U));
            }
            error = output.write(ci);
            break;
        }
        case Action::loadavg: {
            // XNU LP64 struct loadavg (24 bytes): fixpt_t ldavg[3], pad(4), long fscale(2048)
            std::array<std::byte, 24> la{};
            const auto fscale = word_bytes(2048ULL);
            std::copy_n(fscale.begin(), 8U, la.begin() + 16);
            error = output.write(la);
            break;
        }
        case Action::swapusage: {
            // XNU struct xsw_usage (32 bytes): total(8), avail(8), used(8), pagesize(4), encrypted(4)
            std::array<std::byte, 32> sw{};
            const auto ps = word_bytes(GuestAddressSpace::kPageSize);
            const auto enc = word_bytes(1ULL);
            std::copy_n(ps.begin(), 4U, sw.begin() + 24);
            std::copy_n(enc.begin(), 4U, sw.begin() + 28);
            error = output.write(sw);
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
