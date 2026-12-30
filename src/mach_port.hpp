#pragma once

#include "macosarm/mach_trap.hpp"

#include <array>

namespace macosarm {

constexpr std::uint64_t kMach64MessageVector = 1ULL << 32;

[[nodiscard]] constexpr bool is_message_trap(std::int64_t number) noexcept {
    return number == kMachTrapMessage || number == kMachTrapMessageOverwrite || number == kMachTrapMessage2;
}

struct MachMessageReceive {
    std::uint64_t address;
    std::uint64_t capacity;
    std::uint64_t name;
    std::uint32_t options;
    std::uint32_t timeout;
};

[[nodiscard]] constexpr MachMessageReceive mach_message_receive(std::int64_t number,
    std::span<const std::uint64_t> args) noexcept {
    const auto options = static_cast<std::uint32_t>(args[1]);
    if (number == kMachTrapMessage2) {
        return {args[0], static_cast<std::uint32_t>(args[6]), args[5] >> 32, options, static_cast<std::uint32_t>(args[7])};
    }
    const auto address = number == kMachTrapMessageOverwrite && args[7] ? args[7] : args[0];
    return {address, args[3], args[4], options, static_cast<std::uint32_t>(args[5])};
}

[[nodiscard]] std::array<std::uint32_t, 8> mach_audit_token(std::uint32_t pid) noexcept;

// Sizes of the format-zero LP64 trailer variants supported by scalar receives.
[[nodiscard]] std::uint32_t mach_trailer_size(std::uint32_t options) noexcept;
void write_mach_trailer(std::span<std::byte> trailer, std::uint32_t reported_size, std::uint32_t sequence,
    std::optional<std::uint32_t> sender_pid, std::uint64_t port_context = 0) noexcept;

struct MachPortConstruction {
    std::uint32_t flags{};
    std::uint32_t limit{kMachPortDefaultQueueLimit};
    std::uint32_t service{};
};

[[nodiscard]] std::uint32_t decode_port_options(const MachContext& context,
    std::span<const std::byte, kMachPortOptionsSize> options, MachPortConstruction& result) noexcept;

[[nodiscard]] MachTrapDispatchResult dispatch_mach_port(
    CpuState& state, GuestAddressSpace& memory, MachContext& context, std::int64_t number);
[[nodiscard]] MachTrapDispatchResult dispatch_mach_receive(CpuState& state, GuestAddressSpace& memory,
    MachContext& context, std::int64_t trap, DarwinHostServices* host, const MachThreadIdentity* wait_thread,
    const std::optional<MachMessageReceiveBuffers>& vector_receive);

} // namespace macosarm
