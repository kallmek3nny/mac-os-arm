#include "darwin_sysctl.hpp"
#include "darwin_machine.hpp"

#include <algorithm>
#include <array>
#include <limits>
#include <new>
#include <string>

namespace macosarm {
namespace {

enum class Action { branch, name, next, name2oid, format, description, integer, quad, string, physical_memory };
constexpr std::uint32_t readable = 0x80000000U, writable = 0x40000000U, anybody = 0x10000000U, masked = 0x04000000U;

struct Node {
    std::array<std::int32_t, 3> path;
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
                          action == Action::name2oid ? 0U : 1U;
        return readable | type | (hidden ? masked : 0U) | (action == Action::name2oid ? writable | anybody : 0U);
    }
    [[nodiscard]] std::string_view format() const {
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
    {{1, 10}, 2, "kern.hostname", Action::string, 0, "macosarm", "Guest host name"},
    {{1, 18}, 2, "kern.ngroups", Action::integer, 16, "", "Maximum supplementary group IDs"},
    {{1, 29}, 2, "kern.maxfilesperproc", Action::integer, std::numeric_limits<std::int32_t>::max(), "", "Guest descriptor-table integer ceiling"},
    {{1, 1000}, 2, "kern.osproductversion", Action::string, 0, "27.0", "Guest macOS product version"},
    {{6}, 1, "hw", Action::branch, 0, "", "Guest machine and backing capacity"},
    {{6, 1}, 2, "hw.machine", Action::string, 0, "arm64", "Guest machine architecture", true},
    {{6, 2}, 2, "hw.model", Action::string, 0, "macosarm", "Virtual machine model", true},
    {{6, 3}, 2, "hw.ncpu", Action::integer, darwin_machine::cpu_count, "", "Configured virtual CPUs"},
    {{6, 4}, 2, "hw.byteorder", Action::integer, 1234, "", "Little-endian guest byte order"},
    {{6, 7}, 2, "hw.pagesize_compat", Action::integer, GuestAddressSpace::kPageSize, "", "Legacy 32-bit guest page size", true},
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
    {{6, 1009}, 2, "hw.tbfrequency", Action::quad, kGuestCounterFrequency, "", "Guest timebase ticks per second"},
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

} // namespace

SyscallDispatchResult dispatch_darwin_sysctl(
    CpuState& state, GuestAddressSpace& memory, DarwinHostServices& host, std::uint64_t number) {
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
