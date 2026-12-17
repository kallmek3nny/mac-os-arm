#include "macosarm/mach_trap.hpp"

#include "macosarm/darwin_syscall.hpp"

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace {

int failures = 0;

struct FailedCopyout final : macosarm::MemoryBacking {
    macosarm::VmResult probe(std::uint64_t, std::uint64_t, bool) const noexcept override { return {}; }
    macosarm::VmResult read(std::uint64_t, std::span<std::byte>) const noexcept override {
        return {macosarm::VmError::backing_unavailable};
    }
    macosarm::VmResult write(std::uint64_t, std::span<const std::byte>) noexcept override {
        return {macosarm::VmError::backing_unavailable};
    }
    macosarm::VmResult sync(std::uint64_t, std::uint64_t, bool, bool) noexcept override { return {}; }
};

void expect(bool condition, const std::string& label) {
    if (!condition) {
        std::cerr << "FAIL: " << label << '\n';
        ++failures;
    }
}

void put_u32(std::span<std::byte> bytes, std::size_t offset, std::uint32_t value) {
    for (std::size_t i = 0; i < 4; ++i) {
        bytes[offset + i] = static_cast<std::byte>((value >> (i * 8)) & 0xffU);
    }
}

std::uint32_t get_u32(std::span<const std::byte> bytes, std::size_t offset) {
    std::uint32_t value = 0;
    for (std::size_t i = 0; i < 4; ++i) {
        value |= static_cast<std::uint32_t>(std::to_integer<unsigned char>(bytes[offset + i]))
            << (i * 8);
    }
    return value;
}

macosarm::ExecutionResult svc() {
    return {
        macosarm::StopReason::supervisor_call,
        1,
        macosarm::kDarwinSvcImmediate,
        macosarm::VmError::none,
    };
}

void set_mach_msg_trap(macosarm::CpuState& state) {
    state.x[16] = std::bit_cast<std::uint64_t>(macosarm::kMachTrapMessage);
}

std::array<std::byte, 32> make_message(
    std::uint32_t destination,
    std::uint32_t reply,
    std::uint32_t bits = 19U,
    std::uint32_t id = 0x1234U) {

    std::array<std::byte, 32> message{};
    put_u32(message, 0, bits);
    put_u32(message, 4, static_cast<std::uint32_t>(message.size()));
    put_u32(message, 8, destination);
    put_u32(message, 12, reply);
    put_u32(message, 16, 0);
    put_u32(message, 20, id);
    message[24] = std::byte{'p'};
    message[25] = std::byte{'i'};
    message[26] = std::byte{'n'};
    message[27] = std::byte{'g'};
    return message;
}

void configure_trap(
    macosarm::CpuState& state,
    std::uint64_t message_address,
    std::uint32_t options,
    std::uint64_t send_size,
    std::uint64_t receive_size,
    std::uint32_t receive_name) {

    state.x[0] = message_address;
    state.x[1] = options;
    state.x[2] = send_size;
    state.x[3] = receive_size;
    state.x[4] = receive_name;
    state.x[5] = 0;
    state.x[6] = 0;
    set_mach_msg_trap(state);
}

} // namespace

int main() {
    using macosarm::GuestAddressSpace;
    using macosarm::Protection;

    constexpr std::uint64_t buffer_base = 0x400000000ULL;
    GuestAddressSpace vm;
    expect(static_cast<bool>(vm.map(
               buffer_base,
               GuestAddressSpace::kPageSize,
               Protection::read | Protection::write)),
           "message buffer maps RW");

    macosarm::MachContext context;
    const auto receive_port = context.allocate_reply_port();
    expect(receive_port.has_value(), "reply port allocation succeeds");
    if (!receive_port.has_value()) {
        return EXIT_FAILURE;
    }
    expect(context.is_receive_port(*receive_port), "reply port owns a receive queue");
    expect(context.insert_port_right(*receive_port, *receive_port, macosarm::kMachMsgTypeMakeSend) == 0,
           "loopback fixture owns the send reference required by COPY_SEND");

    {
        using namespace macosarm;
        constexpr auto output = buffer_base + 128;
        constexpr auto fault = buffer_base + GuestAddressSpace::kPageSize;
        const auto message = make_message(*receive_port, 0);
        const auto call = [&](std::uint32_t options, std::uint64_t address, std::uint64_t receive_size) {
            CpuState state{};
            configure_trap(state, buffer_base, options, message.size(), receive_size, *receive_port);
            state.x[7] = address;
            state.x[16] = static_cast<std::uint32_t>(kMachTrapMessageOverwrite);
            const auto result = dispatch_mach_trap(state, vm, svc(), context);
            expect(result && result.trap_number == kMachTrapMessageOverwrite, "overwrite has its own handled trap number");
            return state.x[0];
        };
        std::array<std::byte, 32> original{}, received{};
        expect(vm.write(buffer_base, message) && call(kMachSendMsg | kMachRcvMsg, fault, 32) == kMachRcvInvalidData &&
                   context.queued_message_count(*receive_port) == 1 && vm.read(buffer_base, original) && original == message,
               "an invalid overwrite buffer preserves the source bytes and the committed send");
        expect(call(kMachRcvMsg | kMachRcvLarge | kMachRcvLargeIdentity, output, 24) == kMachRcvTooLarge &&
                   vm.read(output, received) && get_u32(received, 4) == 32 && get_u32(received, 12) == *receive_port &&
                   call(kMachRcvMsg, output, 32) == 0 && vm.read(output, received) && get_u32(received, 0) == (17U << 8) &&
                   vm.read(buffer_base, original) && original == message && context.queued_message_count(*receive_port) == 0,
               "large reporting and delivery use only the separate receive buffer");
        expect(call(kMachSendMsg | kMachRcvMsg, 0, 32) == 0 &&
                   vm.read(buffer_base, received) && get_u32(received, 0) == (17U << 8),
               "a null overwrite buffer falls back to the original message buffer");
    }

    {
        using namespace macosarm;
        constexpr auto mq = 0x400000000ULL, kobject = 0x200000000ULL, vector = 0x100000000ULL;
        const auto packed = [](std::uint32_t low, std::uint32_t high) { return (std::uint64_t{high} << 32) | low; };
        const auto call = [&](std::uint64_t options, std::uint32_t bits, std::uint32_t size,
                              std::uint32_t remote, std::uint32_t local, std::uint32_t id,
                              std::uint32_t descriptors = 0, std::uint32_t capacity = 64) {
            CpuState state{};
            state.x[0] = buffer_base;
            state.x[1] = options;
            state.x[2] = packed(bits, size);
            state.x[3] = packed(remote, local);
            state.x[4] = packed(0, id);
            state.x[5] = packed(descriptors, *receive_port);
            state.x[6] = capacity;
            state.x[16] = static_cast<std::uint32_t>(kMachTrapMessage2);
            const auto result = dispatch_mach_trap(state, vm, svc(), context);
            expect(result && result.trap_number == kMachTrapMessage2, "packed scalar IPC dispatches as trap -47");
            return state.x[0];
        };
        const auto message = make_message(0xdead, 0, 0, 0xfeed);
        std::array<std::byte, 64> received{};
        expect(vm.write(buffer_base, message) &&
                   call(kMachSendMsg, 19, 32, *receive_port, 0, 123) == kMachSendInvalidOptions &&
                   call(mq | kobject | kMachSendMsg, 19, 32, *receive_port, 0, 123) == kMachSendInvalidOptions &&
                   call(vector | mq | kMachSendMsg, 19, 32, *receive_port, 0, 123) == kMachSendInvalidData &&
                   call(kobject | kMachSendMsg | kMachRcvMsg, 19, 32, *receive_port, 0, 123) == kMachSendInvalidOptions &&
                   call(mq | kMachSendMsg, 19, 32, *receive_port, 0, 123, 1) == kMachSendTooLarge &&
                   context.queued_message_count(*receive_port) == 0,
               "packed sends reject unsupported modes, mismatched destinations and descriptors in a simple message");
        expect(call(mq | kMachSendMsg | kMachRcvMsg, 19, 32, *receive_port, 0, 123, 0, 32) == kMachRcvTooLarge &&
                   context.queued_message_count(*receive_port) == 1 && call(kMachRcvMsg, 0, 0, 0, 0, 0) == 0 &&
                   vm.read(buffer_base, received) && get_u32(received, 12) == *receive_port && get_u32(received, 20) == 123 &&
                   received[24] == std::byte{'p'} && get_u32(received, 32) == 0 && get_u32(received, 36) == 8,
               "packed header fields override memory, the payload survives, and receive includes a minimum trailer");

        // libxpc retries mach_msg2 after MACH_RCV_TOO_LARGE as receive-only while masking
        // options with 0x03b10202, which retains MACH_SEND_FILTER_NONFATAL / MACH_SEND_SYNC_OVERRIDE.
        constexpr std::uint64_t libxpc_retry_opts = mq | kMachRcvMsg | 0x00110000ULL;
        expect(vm.write(buffer_base, message) &&
                   call(mq | kMachSendMsg | kMachRcvMsg | kMachRcvLarge, 19, 32, *receive_port, 0, 456, 0, 32) == kMachRcvTooLarge &&
                   context.queued_message_count(*receive_port) == 1 &&
                   call(libxpc_retry_opts, 0, 0, 0, 0, 0, 0, 64) == 0 &&
                   vm.read(buffer_base, received) && get_u32(received, 20) == 456 &&
                   received[24] == std::byte{'p'},
               "receive-only MQ mach_msg2 retry retains MACH_SEND_* hint bits like libxpc");

        std::array<std::byte, 36> request{};
        put_u32(request, 28, 1);
        put_u32(request, 32, *receive_port);
        expect(vm.write(buffer_base, request) &&
                   call(kobject | kMachSendMsg | kMachRcvMsg, 19 | (21U << 8), 36, context.task_self_port(), *receive_port, 3201) == 0 &&
                   vm.read(buffer_base, received) && get_u32(received, 20) == 3301 && get_u32(received, 32) == 0 &&
                   get_u32(received, 36) == 0x30000 && get_u32(received, 44) == 8,
               "packed kobject call reaches the task service and returns its normal MIG reply and trailer");
    }

    {
        using namespace macosarm;
        constexpr auto vector = 1ULL << 32, mq = 1ULL << 34;
        constexpr auto input = buffer_base + 128, output = buffer_base + 256;
        constexpr auto aux_input = buffer_base + 384, aux_output = buffer_base + 512;
        std::array<std::byte, 48> descriptor{};
        const auto put_address = [&](std::size_t offset, std::uint64_t address) {
            put_u32(descriptor, offset, static_cast<std::uint32_t>(address));
            put_u32(descriptor, offset + 4, static_cast<std::uint32_t>(address >> 32));
        };
        put_address(0, input);
        put_address(8, output);
        put_u32(descriptor, 16, 32);
        put_u32(descriptor, 20, 40);
        const auto message = make_message(0, 0);
        expect(vm.write(buffer_base, descriptor) && vm.write(input, message), "packed vector and its payload map");
        const auto call = [&](std::uint64_t options, std::uint64_t send_count, std::uint32_t receive_count) {
            CpuState state{};
            state.x[0] = buffer_base;
            state.x[1] = vector | options;
            state.x[2] = (send_count << 32) | 19;
            state.x[3] = *receive_port;
            state.x[4] = std::uint64_t{0x5678} << 32;
            state.x[5] = std::uint64_t{*receive_port} << 32;
            state.x[6] = receive_count;
            state.x[16] = static_cast<std::uint32_t>(kMachTrapMessage2);
            expect(static_cast<bool>(dispatch_mach_trap(state, vm, svc(), context)), "vector IPC dispatches");
            return state.x[0];
        };
        expect(call(kMachRcvMsg, 0, 0) == kMachRcvInvalidArguments &&
                   call(kMachRcvMsg, 0, 3) == kMachRcvInvalidArguments &&
                   call(mq | kMachSendMsg | kMachRcvMsg, 1, 0) == kMachRcvInvalidArguments &&
                   context.queued_message_count(*receive_port) == 1,
               "vector counts are checked and a missing receive vector leaves the successful send queued");
        std::array<std::byte, 40> received{};
        std::array<std::byte, 32> original{};
        expect(call(kMachRcvMsg, 0, 1) == 0 && vm.read(output, received) && get_u32(received, 20) == 0x5678 &&
                   received[24] == std::byte{'p'} && get_u32(received, 36) == 8 && vm.read(input, original) && original == message,
               "a vector receive writes the distinct output address and keeps the send buffer intact");
        put_u32(descriptor, 8, 0);
        put_u32(descriptor, 12, 0);
        expect(vm.write(buffer_base, descriptor) && call(mq | kMachSendMsg | kMachRcvMsg, 1, 1) == 0 &&
                   vm.read(input, received) && get_u32(received, 20) == 0x5678 && get_u32(received, 36) == 8,
               "a null vector receive address uses the vector's data address");

        constexpr auto send = mq | kMachSendMsg;
        constexpr auto receive = kMachRcvMsg | kMachRcvLarge;
        std::array<std::byte, 12> auxiliary{};
        put_u32(auxiliary, 0, 0xffffffffU);
        put_u32(auxiliary, 4, 0xaaaaaaaaU);
        put_u32(auxiliary, 8, 0x12345678U);
        put_address(8, output);
        put_address(24, aux_input);
        put_address(32, aux_output);
        put_u32(descriptor, 40, 7);
        put_u32(descriptor, 44, 8);
        expect(vm.write(aux_input, auxiliary) && vm.write(aux_output, auxiliary) && vm.write(buffer_base, descriptor) &&
                   call(send, 2, 0) == kMachSendAuxTooSmall,
               "auxiliary sends require room for the eight-byte header");
        put_u32(descriptor, 40, kMachMsgMaxAuxSize + 1);
        expect(vm.write(buffer_base, descriptor) && call(send, 2, 0) == kMachSendAuxTooLarge &&
                   context.queued_message_count(*receive_port) == 0, "oversized auxiliary sends are rejected before enqueue");
        put_u32(descriptor, 40, auxiliary.size());
        expect(vm.write(buffer_base, descriptor) && call(send, 2, 0) == 0 &&
                   call(kMachRcvMsg, 0, 1) == kMachRcvTooLarge && call(receive, 0, 2) == kMachRcvTooLarge &&
                   vm.read(aux_output, auxiliary) && get_u32(auxiliary, 0) == 12 && get_u32(auxiliary, 4) == 0xaaaaaaaaU &&
                   vm.read(output, received) && get_u32(received, 4) == 32 && context.queued_message_count(*receive_port) == 1,
               "large reporting exposes both lengths and leaves a message queued for an auxiliary-capable receiver");
        put_u32(descriptor, 44, auxiliary.size());
        put_address(32, buffer_base + GuestAddressSpace::kPageSize);
        expect(vm.write(buffer_base, descriptor) && call(kMachRcvMsg, 0, 2) == kMachRcvInvalidData &&
                   context.queued_message_count(*receive_port) == 1, "an auxiliary copyout fault leaves the queued message available");
        put_address(32, aux_output);
        expect(vm.write(buffer_base, descriptor) && call(kMachRcvMsg, 0, 2) == 0 && vm.read(aux_output, auxiliary) &&
                   get_u32(auxiliary, 0) == 12 && get_u32(auxiliary, 4) == 0 && get_u32(auxiliary, 8) == 0x12345678U,
               "two-vector receive copies the payload with a synthesized auxiliary header");
        expect(call(send, 1, 0) == 0 && call(kMachRcvMsg, 0, 2) == 0 && vm.read(aux_output, auxiliary) &&
                   get_u32(auxiliary, 0) == 0 && get_u32(auxiliary, 4) == 0 && get_u32(auxiliary, 8) == 0x12345678U,
               "the auxiliary EOF header for a plain message leaves bytes beyond the header alone");
        expect(call(send, 2, 0) == 0 && context.receive_message(*receive_port, vm, output, 40) == 0,
               "legacy scalar receivers consume the inline message without auxiliary data");
        put_u32(descriptor, 44, 7);
        expect(vm.write(buffer_base, descriptor) &&
                   call(send | kMachRcvMsg | kMachRcvVoucher, 2, 2) == kMachRcvInvalidArguments &&
                   context.queued_message_count(*receive_port) == 1 && context.receive_message(*receive_port, vm, output, 40) == 0,
               "an invalid auxiliary receive vector is rejected after the combined send commits");
    }

    {
        auto message = make_message(*receive_port, 0);
        expect(static_cast<bool>(vm.write(buffer_base, message)), "loopback message loads");

        macosarm::CpuState state{};
        configure_trap(
            state,
            buffer_base,
            macosarm::kMachSendMsg | macosarm::kMachRcvMsg,
            message.size(),
            message.size(),
            *receive_port);

        const auto result = macosarm::dispatch_mach_trap(state, vm, svc(), context);
        expect(static_cast<bool>(result), "send+receive trap is handled");
        expect(state.x[0] == macosarm::kMachMsgSuccess, "send+receive returns MACH_MSG_SUCCESS");
        expect(context.queued_message_count(*receive_port) == 0,
               "send+receive consumes the queued message");

        std::array<std::byte, 32> received{};
        expect(static_cast<bool>(vm.read(buffer_base, received)), "loopback result is readable");
        expect(get_u32(received, 4) == received.size(), "received header carries exact message size");
        expect(get_u32(received, 8) == 0, "sender reply port becomes received remote port");
        expect(get_u32(received, 12) == *receive_port,
               "sender destination becomes received local port");
        expect((get_u32(received, 0) & macosarm::kMachMsgBitsLocalMask) == (17U << 8),
                "remote copy-send disposition becomes received PORT_SEND bits");
        expect(received[24] == std::byte{'p'} && received[27] == std::byte{'g'},
               "inline payload survives transport");
    }

    {
        auto message = make_message(*receive_port, 0, 19U, 0x2222U);
        expect(static_cast<bool>(vm.write(buffer_base, message)), "queued message loads");

        macosarm::CpuState state{};
        configure_trap(
            state,
            buffer_base,
            macosarm::kMachSendMsg,
            message.size(),
            0,
            0);
        auto result = macosarm::dispatch_mach_trap(state, vm, svc(), context);
        expect(static_cast<bool>(result) && state.x[0] == macosarm::kMachMsgSuccess,
               "send-only trap queues a message");
        expect(context.queued_message_count(*receive_port) == 1,
               "send-only leaves one queued message");

        configure_trap(
            state,
            buffer_base,
            macosarm::kMachRcvMsg,
            0,
            24,
            *receive_port);
        result = macosarm::dispatch_mach_trap(state, vm, svc(), context);
        expect(static_cast<bool>(result) && state.x[0] == macosarm::kMachRcvTooLarge,
               "too-small receive reports MACH_RCV_TOO_LARGE");
        expect(context.queued_message_count(*receive_port) == 1,
               "too-small receive does not drop the message");

        configure_trap(
            state,
            buffer_base,
            macosarm::kMachRcvMsg,
            0,
            message.size(),
            *receive_port);
        result = macosarm::dispatch_mach_trap(state, vm, svc(), context);
        expect(static_cast<bool>(result) && state.x[0] == macosarm::kMachMsgSuccess,
               "retry with enough room receives queued message");
        expect(context.queued_message_count(*receive_port) == 0,
               "successful retry drains queue");
    }

    {
        using namespace macosarm;
        const auto transferred = context.allocate_port(kMachPortRightReceive);
        expect(static_cast<bool>(transferred), "descriptor target allocates a receive right");
        expect(context.insert_port_right(transferred.value, transferred.value, kMachMsgTypeMakeSend) == 0,
               "descriptor target receives a send reference");

        const auto header = make_message(
            *receive_port,
            0,
            kMachMsgBitsComplex | kMachMsgTypeCopySend,
            0x3333U);
        std::vector<std::byte> complex(header.begin(), header.end());
        complex.resize(40);
        put_u32(complex, 4, static_cast<std::uint32_t>(complex.size()));
        put_u32(complex, 24, 1);
        put_u32(complex, 28, transferred.value);
        complex[38] = std::byte{kMachMsgTypeCopySend};
        complex[39] = std::byte{0}; // MACH_MSG_PORT_DESCRIPTOR
        expect(static_cast<bool>(vm.write(buffer_base, complex)), "complex port-descriptor message loads");

        CpuState state{};
        configure_trap(state, buffer_base, kMachSendMsg, complex.size(), 0, 0);
        const auto refs_before = context.port_refs(transferred.value, kMachPortRightSend);
        auto result = dispatch_mach_trap(state, vm, svc(), context);
        expect(result && state.x[0] == kMachMsgSuccess && context.queued_message_count(*receive_port) == 1 &&
                   context.port_refs(transferred.value, kMachPortRightSend).value == refs_before.value,
               "COPY_SEND descriptor queues without altering the sender's send reference");

        const auto fault = buffer_base + GuestAddressSpace::kPageSize;
        configure_trap(state, fault, kMachRcvMsg, 0, complex.size(), *receive_port);
        result = dispatch_mach_trap(state, vm, svc(), context);
        expect(result && state.x[0] == kMachRcvInvalidData && context.queued_message_count(*receive_port) == 1 &&
                   context.port_refs(transferred.value, kMachPortRightSend).value == refs_before.value,
               "failed descriptor copyout keeps the queued right and sender references unchanged");

        constexpr auto output = buffer_base + 128;
        configure_trap(state, output, kMachRcvMsg, 0, complex.size(), *receive_port);
        result = dispatch_mach_trap(state, vm, svc(), context);
        std::array<std::byte, 40> received{};
        expect(result && state.x[0] == kMachMsgSuccess && vm.read(output, received) &&
                   get_u32(received, 28) == transferred.value &&
                   std::to_integer<std::uint32_t>(received[38]) == kMachMsgTypeMoveSend &&
                   context.port_refs(transferred.value, kMachPortRightSend).value == refs_before.value + 1,
               "successful receive publishes a canonical port descriptor and its copied send right");

        auto moved = complex;
        moved[38] = std::byte{kMachMsgTypeMoveSend};
        expect(static_cast<bool>(vm.write(buffer_base, moved)), "move-send descriptor loads");
        configure_trap(state, buffer_base, kMachSendMsg, moved.size(), 0, 0);
        result = dispatch_mach_trap(state, vm, svc(), context);
        MachPortReceiveStatus status{};
        expect(result && state.x[0] == kMachMsgSuccess &&
                   context.port_refs(transferred.value, kMachPortRightSend).value == refs_before.value,
               "MOVE_SEND descriptor consumes the sender reference when queued");
        configure_trap(state, output, kMachRcvMsg, 0, moved.size(), *receive_port);
        result = dispatch_mach_trap(state, vm, svc(), context);
        expect(result && state.x[0] == kMachMsgSuccess && context.port_receive_status(transferred.value, status) == 0 &&
                   status.has_send_rights &&
                   context.port_refs(transferred.value, kMachPortRightSend).value == refs_before.value + 1,
               "receiving a moved descriptor publishes its send reference");
        expect(context.deallocate_port(transferred.value) == 0,
               "test leaves one reference before checking duplicate moves");

        auto duplicate_moves = complex;
        duplicate_moves.resize(52);
        put_u32(duplicate_moves, 4, static_cast<std::uint32_t>(duplicate_moves.size()));
        put_u32(duplicate_moves, 24, 2);
        put_u32(duplicate_moves, 40, transferred.value);
        duplicate_moves[38] = std::byte{kMachMsgTypeMoveSend};
        duplicate_moves[50] = std::byte{kMachMsgTypeMoveSend};
        expect(static_cast<bool>(vm.write(buffer_base, duplicate_moves)), "duplicate move descriptors load");
        const auto refs_before_failed_move = context.port_refs(transferred.value, kMachPortRightSend);
        configure_trap(state, buffer_base, kMachSendMsg, duplicate_moves.size(), 0, 0);
        result = dispatch_mach_trap(state, vm, svc(), context);
        expect(result && state.x[0] == kMachSendInvalidRight && context.queued_message_count(*receive_port) == 0 &&
                   context.port_refs(transferred.value, kMachPortRightSend).value == refs_before_failed_move.value,
               "duplicate MOVE_SEND descriptors are rejected without partially consuming rights");

        const auto send_once_target = context.allocate_port(kMachPortRightReceive);
        expect(static_cast<bool>(send_once_target), "send-once descriptor target allocates");
        auto make_once = complex;
        put_u32(make_once, 28, send_once_target.value);
        make_once[38] = std::byte{kMachMsgTypeMakeSendOnce};
        expect(static_cast<bool>(vm.write(buffer_base, make_once)), "make-send-once descriptor loads");
        configure_trap(state, buffer_base, kMachSendMsg, make_once.size(), 0, 0);
        result = dispatch_mach_trap(state, vm, svc(), context);
        expect(result && state.x[0] == kMachMsgSuccess, "MAKE_SEND_ONCE descriptor queues");
        configure_trap(state, output, kMachRcvMsg, 0, make_once.size(), *receive_port);
        result = dispatch_mach_trap(state, vm, svc(), context);
        expect(result && state.x[0] == kMachMsgSuccess && vm.read(output, received),
               "MAKE_SEND_ONCE descriptor is delivered");
        const auto send_once_name = get_u32(received, 28);
        expect(context.port_type(send_once_name).result == 0 &&
                   (context.port_type(send_once_name).value & (1U << 18)) != 0,
               "received MAKE_SEND_ONCE descriptor publishes a one-use name");
        const auto one_use = make_message(send_once_name, 0, kMachMsgTypeMoveSendOnce, 0x3334U);
        expect(static_cast<bool>(vm.write(buffer_base, one_use)), "one-use descriptor probe loads");
        configure_trap(state, buffer_base, kMachSendMsg, one_use.size(), 0, 0);
        result = dispatch_mach_trap(state, vm, svc(), context);
        expect(result && state.x[0] == kMachMsgSuccess && !context.port_type(send_once_name) &&
                   context.queued_message_count(send_once_target.value) == 1,
               "received send-once descriptor routes to its target and is consumed exactly once");

        auto malformed = complex;
        malformed[39] = std::byte{99};
        expect(static_cast<bool>(vm.write(buffer_base, malformed)), "unsupported complex descriptor loads");
        configure_trap(state, buffer_base, kMachSendMsg, malformed.size(), 0, 0);
        result = dispatch_mach_trap(state, vm, svc(), context);
        expect(result && state.x[0] == kMachSendInvalidType && context.queued_message_count(*receive_port) == 0,
               "unsupported descriptor kinds are rejected before queue mutation");

        constexpr auto source = buffer_base + 512;
        const std::array<std::byte, 12> payload{
            std::byte{'o'}, std::byte{'u'}, std::byte{'t'}, std::byte{'-'},
            std::byte{'o'}, std::byte{'f'}, std::byte{'-'}, std::byte{'l'},
            std::byte{'i'}, std::byte{'n'}, std::byte{'e'}, std::byte{'!'}};
        std::vector<std::byte> out_of_line(56, std::byte{0});
        put_u32(out_of_line, 0, kMachMsgBitsComplex | kMachMsgTypeCopySend);
        put_u32(out_of_line, 4, static_cast<std::uint32_t>(out_of_line.size()));
        put_u32(out_of_line, 8, *receive_port);
        put_u32(out_of_line, 24, 2);
        put_u32(out_of_line, 38, kMachMsgTypeCopySend);
        out_of_line[39] = std::byte{0}; // Null MACH_MSG_PORT_DESCRIPTOR precedes the OOL record.
        put_u32(out_of_line, 40, static_cast<std::uint32_t>(source));
        put_u32(out_of_line, 44, static_cast<std::uint32_t>(source >> 32U));
        out_of_line[48] = std::byte{0}; // Do not deallocate the sender's mapping.
        out_of_line[49] = std::byte{1}; // MACH_MSG_VIRTUAL_COPY.
        out_of_line[51] = std::byte{1}; // MACH_MSG_OOL_DESCRIPTOR.
        put_u32(out_of_line, 52, static_cast<std::uint32_t>(payload.size()));
        expect(vm.write(source, payload) && vm.write(buffer_base, out_of_line),
               "out-of-line fixture and payload load");
        configure_trap(state, buffer_base, kMachSendMsg, out_of_line.size(), 0, 0);
        result = dispatch_mach_trap(state, vm, svc(), context);
        expect(result && state.x[0] == kMachMsgSuccess && context.queued_message_count(*receive_port) == 1,
               "local queue snapshots a bounded out-of-line payload");
        const std::array changed_payload{
            std::byte{'c'}, std::byte{'h'}, std::byte{'a'}, std::byte{'n'},
            std::byte{'g'}, std::byte{'e'}, std::byte{'d'}, std::byte{'-'},
            std::byte{'d'}, std::byte{'a'}, std::byte{'t'}, std::byte{'a'}};
        expect(static_cast<bool>(vm.write(source, changed_payload)), "sender can change its original OOL bytes after enqueue");

        configure_trap(state, output, kMachRcvMsg, 0, out_of_line.size() - 4, *receive_port);
        result = dispatch_mach_trap(state, vm, svc(), context);
        expect(result && state.x[0] == kMachRcvTooLarge && context.queued_message_count(*receive_port) == 1,
               "short inline receive retains the out-of-line payload without mapping it");

        const auto mappings_before_failed_copyout = vm.mappings().size();
        configure_trap(state, fault, kMachRcvMsg, 0, out_of_line.size(), *receive_port);
        result = dispatch_mach_trap(state, vm, svc(), context);
        expect(result && state.x[0] == kMachRcvInvalidData && context.queued_message_count(*receive_port) == 1 &&
                   vm.mappings().size() == mappings_before_failed_copyout,
               "failed OOL header copyout rolls back its temporary mapping and keeps the message queued");

        constexpr auto received_ool = buffer_base + 1024;
        configure_trap(state, received_ool, kMachRcvMsg, 0, out_of_line.size(), *receive_port);
        result = dispatch_mach_trap(state, vm, svc(), context);
        std::array<std::byte, 56> received_ool_header{};
        const auto received_address = [&] {
            if (!vm.read(received_ool, received_ool_header)) return std::uint64_t{0};
            return std::uint64_t{get_u32(received_ool_header, 40)} |
                (std::uint64_t{get_u32(received_ool_header, 44)} << 32U);
        }();
        std::array<std::byte, 12> received_payload{};
        expect(result && state.x[0] == kMachMsgSuccess && received_address != 0 &&
                   vm.read(received_address, received_payload) && received_payload == payload &&
                   get_u32(received_ool_header, 52) == payload.size() &&
                   std::to_integer<std::uint32_t>(received_ool_header[51]) == 1,
               "successful receive maps and copies out the snapshotted OOL payload");
        const auto received_mapping_size = (payload.size() + GuestAddressSpace::kPageSize - 1) /
            GuestAddressSpace::kPageSize * GuestAddressSpace::kPageSize;
        const auto received_mapping_base = received_address & ~(GuestAddressSpace::kPageSize - 1);
        expect(static_cast<bool>(vm.unmap(received_mapping_base, received_mapping_size)),
               "receiver can release the delivered OOL mapping");

        expect(static_cast<bool>(vm.write(source, payload)), "volatile OOL source bytes restore");
        auto volatile_ool = out_of_line;
        volatile_ool[51] = std::byte{3}; // MACH_MSG_OOL_VOLATILE_DESCRIPTOR.
        expect(static_cast<bool>(vm.write(buffer_base, volatile_ool)), "volatile OOL descriptor loads");
        configure_trap(state, buffer_base, kMachSendMsg, volatile_ool.size(), 0, 0);
        result = dispatch_mach_trap(state, vm, svc(), context);
        expect(result && state.x[0] == kMachMsgSuccess, "volatile OOL descriptor is accepted for local queue send");
        configure_trap(state, received_ool, kMachRcvMsg, 0, volatile_ool.size(), *receive_port);
        result = dispatch_mach_trap(state, vm, svc(), context);
        expect(result && state.x[0] == kMachMsgSuccess && vm.read(received_ool, received_ool_header) &&
                   std::to_integer<std::uint32_t>(received_ool_header[51]) == 3 &&
                   std::to_integer<std::uint32_t>(received_ool_header[48]) == 1 &&
                   std::to_integer<std::uint32_t>(received_ool_header[49]) == 1,
               "volatile OOL descriptor type, deallocation flag and copy mode match receive ABI");
        const auto volatile_address = std::uint64_t{get_u32(received_ool_header, 40)} |
            (std::uint64_t{get_u32(received_ool_header, 44)} << 32U);
        const auto volatile_mapping_base = volatile_address & ~(GuestAddressSpace::kPageSize - 1);
        expect(volatile_address != 0 && vm.read(volatile_address, received_payload) && received_payload == payload &&
                    static_cast<bool>(vm.unmap(volatile_mapping_base, received_mapping_size)),
                "volatile OOL descriptor payload is mapped for the receiver");

        auto physical_ool = out_of_line;
        physical_ool[49] = std::byte{2}; // Kernel-only copy mode.
        expect(static_cast<bool>(vm.write(buffer_base, physical_ool)), "invalid memory copy mode fixture loads");
        configure_trap(state, buffer_base, kMachSendMsg, physical_ool.size(), 0, 0);
        result = dispatch_mach_trap(state, vm, svc(), context);
        expect(result && state.x[0] == kMachSendInvalidType && context.queued_message_count(*receive_port) == 0,
               "local memory descriptors reject kernel-only copy modes");
        physical_ool[49] = std::byte{0}; // MACH_MSG_PHYSICAL_COPY.
        expect(static_cast<bool>(vm.write(buffer_base, physical_ool)), "physical memory copy fixture loads");
        configure_trap(state, buffer_base, kMachSendMsg, physical_ool.size(), 0, 0);
        result = dispatch_mach_trap(state, vm, svc(), context);
        expect(result && state.x[0] == kMachMsgSuccess, "physical OOL memory copy queues");
        configure_trap(state, received_ool, kMachRcvMsg, 0, physical_ool.size(), *receive_port);
        result = dispatch_mach_trap(state, vm, svc(), context);
        expect(result && state.x[0] == kMachMsgSuccess && vm.read(received_ool, received_ool_header) &&
                   received_ool_header[48] == std::byte{0} && received_ool_header[49] == std::byte{0},
               "physical OOL receive preserves copy mode and clears the ABI deallocate flag");
        const auto physical_address = std::uint64_t{get_u32(received_ool_header, 40)} |
            (std::uint64_t{get_u32(received_ool_header, 44)} << 32U);
        expect(physical_address != 0 && vm.read(physical_address, received_payload) && received_payload == payload &&
                   vm.unmap(physical_address & ~(GuestAddressSpace::kPageSize - 1), received_mapping_size),
               "physical OOL copy still delivers a receiver-owned snapshot");

        auto make_send_once = make_message(*receive_port, send_once_target.value,
            kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U), 0x3335U);
        expect(static_cast<bool>(vm.write(buffer_base, make_send_once)), "send-once destination grant message loads");
        configure_trap(state, buffer_base, kMachSendMsg, make_send_once.size(), 0, 0);
        result = dispatch_mach_trap(state, vm, svc(), context);
        configure_trap(state, output, kMachRcvMsg, 0, make_send_once.size(), *receive_port);
        result = dispatch_mach_trap(state, vm, svc(), context);
        std::array<std::byte, 32> send_once_reply{};
        expect(result && state.x[0] == kMachMsgSuccess && vm.read(output, send_once_reply),
               "send-once destination grant is delivered");
        const auto send_once_destination = get_u32(send_once_reply, 8);
        expect(context.port_type(send_once_destination).result == 0 &&
                   (context.port_type(send_once_destination).value & (1U << 18)) != 0,
               "received reply header contains a live send-once destination name");

        auto send_once_ool = out_of_line;
        put_u32(send_once_ool, 0, kMachMsgBitsComplex | kMachMsgTypeMoveSendOnce);
        put_u32(send_once_ool, 8, send_once_destination);
        expect(static_cast<bool>(vm.write(buffer_base, send_once_ool)), "OOL message to send-once destination loads");
        configure_trap(state, buffer_base, kMachSendMsg, send_once_ool.size(), 0, 0);
        result = dispatch_mach_trap(state, vm, svc(), context);
        expect(result && state.x[0] == kMachMsgSuccess && !context.port_type(send_once_destination) &&
                   context.queued_message_count(send_once_target.value) == 2,
               "send-once destination accepts a complex OOL message and is consumed once");
        configure_trap(state, received_ool, kMachRcvMsg, 0, send_once_ool.size(), send_once_target.value);
        result = dispatch_mach_trap(state, vm, svc(), context);
        expect(result && state.x[0] == kMachMsgSuccess,
               "send-once destination retains the earlier queued message in FIFO order");
        configure_trap(state, received_ool, kMachRcvMsg, 0, send_once_ool.size(), send_once_target.value);
        result = dispatch_mach_trap(state, vm, svc(), context);
        expect(result && state.x[0] == kMachMsgSuccess && vm.read(received_ool, received_ool_header) &&
                   get_u32(received_ool_header, 52) == payload.size() &&
                   context.queued_message_count(send_once_target.value) == 0,
               "send-once OOL delivery maps the copied payload");

        auto bad_ool = out_of_line;
        put_u32(bad_ool, 40, static_cast<std::uint32_t>(buffer_base + GuestAddressSpace::kPageSize));
        put_u32(bad_ool, 44, static_cast<std::uint32_t>((buffer_base + GuestAddressSpace::kPageSize) >> 32U));
        expect(static_cast<bool>(vm.write(buffer_base, bad_ool)), "invalid OOL source fixture loads");
        configure_trap(state, buffer_base, kMachSendMsg, bad_ool.size(), 0, 0);
        result = dispatch_mach_trap(state, vm, svc(), context);
        expect(result && state.x[0] == kMachSendInvalidMemory && context.queued_message_count(*receive_port) == 0,
               "unmapped OOL source is rejected before queue mutation");

        constexpr auto deallocated_page = buffer_base + 2 * GuestAddressSpace::kPageSize;
        constexpr auto deallocated_source = deallocated_page + 123;
        expect(static_cast<bool>(vm.map(deallocated_page, GuestAddressSpace::kPageSize,
                   Protection::read | Protection::write)), "deallocated OOL source page maps");
        std::vector<std::byte> deallocated_ool = out_of_line;
        put_u32(deallocated_ool, 40, static_cast<std::uint32_t>(deallocated_source));
        put_u32(deallocated_ool, 44, static_cast<std::uint32_t>(deallocated_source >> 32U));
        deallocated_ool[48] = std::byte{1};
        expect(vm.write(deallocated_source, payload) && vm.write(buffer_base, deallocated_ool),
               "deallocating OOL fixture loads");
        configure_trap(state, buffer_base, kMachSendMsg, deallocated_ool.size(), 0, 0);
        result = dispatch_mach_trap(state, vm, svc(), context);
        std::array<std::byte, 1> probe{};
        expect(result && state.x[0] == kMachMsgSuccess && context.queued_message_count(*receive_port) == 1 &&
                   vm.read(deallocated_source, probe).error == VmError::unmapped,
               "successful deallocating OOL send removes the source mapping after snapshotting");
        configure_trap(state, received_ool, kMachRcvMsg, 0, deallocated_ool.size(), *receive_port);
        result = dispatch_mach_trap(state, vm, svc(), context);
        const auto deallocated_received_address = [&] {
            if (!vm.read(received_ool, received_ool_header)) return std::uint64_t{0};
            return std::uint64_t{get_u32(received_ool_header, 40)} |
                (std::uint64_t{get_u32(received_ool_header, 44)} << 32U);
        }();
        const auto deallocated_received_base = deallocated_received_address & ~(GuestAddressSpace::kPageSize - 1);
        expect(result && state.x[0] == kMachMsgSuccess && vm.read(deallocated_received_address, received_payload) &&
                   received_payload == payload && static_cast<bool>(vm.unmap(deallocated_received_base, received_mapping_size)),
               "deallocating OOL send still delivers its snapshotted payload");

        constexpr auto port_array_page = buffer_base + 2 * GuestAddressSpace::kPageSize;
        constexpr auto port_array_source = port_array_page + 64;
        expect(static_cast<bool>(vm.map(port_array_page, GuestAddressSpace::kPageSize,
                   Protection::read | Protection::write)), "OOL port-array source page maps");
        std::array<std::byte, 8> port_names{};
        put_u32(port_names, 0, transferred.value);
        put_u32(port_names, 4, 0);
        std::vector<std::byte> port_array_message(44, std::byte{0});
        put_u32(port_array_message, 0, kMachMsgBitsComplex | kMachMsgTypeCopySend);
        put_u32(port_array_message, 4, static_cast<std::uint32_t>(port_array_message.size()));
        put_u32(port_array_message, 8, *receive_port);
        put_u32(port_array_message, 24, 1);
        put_u32(port_array_message, 28, static_cast<std::uint32_t>(port_array_source));
        put_u32(port_array_message, 32, static_cast<std::uint32_t>(port_array_source >> 32U));
        port_array_message[36] = std::byte{0}; // Keep the source mapping.
        port_array_message[37] = std::byte{1}; // MACH_MSG_VIRTUAL_COPY.
        port_array_message[38] = std::byte{kMachMsgTypeCopySend};
        port_array_message[39] = std::byte{2}; // MACH_MSG_OOL_PORTS_DESCRIPTOR.
        put_u32(port_array_message, 40, 2);
        const auto array_refs_before = context.port_refs(transferred.value, kMachPortRightSend);
        expect(vm.write(port_array_source, port_names) && vm.write(buffer_base, port_array_message),
               "OOL port-array fixture loads");
        configure_trap(state, buffer_base, kMachSendMsg, port_array_message.size(), 0, 0);
        result = dispatch_mach_trap(state, vm, svc(), context);
        expect(result && state.x[0] == kMachMsgSuccess && context.queued_message_count(*receive_port) == 1,
               "local queue snapshots a bounded OOL port array");
        expect(context.peek_port_message(*receive_port, 0).size == port_array_message.size() + 8 &&
                   vm.write(port_array_source, std::array<std::byte, 8>{}),
               "kernel queue peek keeps the 16-byte OOL descriptor width and the sender can overwrite its source");
        configure_trap(state, received_ool, kMachRcvMsg, 0, port_array_message.size(), *receive_port);
        result = dispatch_mach_trap(state, vm, svc(), context);
        std::array<std::byte, 44> received_port_array{};
        const auto received_names_address = [&] {
            if (!vm.read(received_ool, received_port_array)) return std::uint64_t{0};
            return std::uint64_t{get_u32(received_port_array, 28)} |
                (std::uint64_t{get_u32(received_port_array, 32)} << 32U);
        }();
        std::array<std::byte, 8> received_port_names{};
        const auto received_names_base = received_names_address & ~(GuestAddressSpace::kPageSize - 1);
        expect(result && state.x[0] == kMachMsgSuccess && received_names_address != 0 &&
                   received_names_address == received_names_base &&
                   vm.read(received_names_address, received_port_names) &&
                   get_u32(received_port_names, 0) == transferred.value && get_u32(received_port_names, 4) == 0 &&
                   std::to_integer<std::uint32_t>(received_port_array[36]) == 1 &&
                   std::to_integer<std::uint32_t>(received_port_array[37]) == 1 &&
                   std::to_integer<std::uint32_t>(received_port_array[38]) == kMachMsgTypeMoveSend &&
                   std::to_integer<std::uint32_t>(received_port_array[39]) == 2 &&
                   context.port_refs(transferred.value, kMachPortRightSend).value == array_refs_before.value + 1 &&
                   static_cast<bool>(vm.unmap(received_names_base, GuestAddressSpace::kPageSize)),
               "OOL port-array receive maps names, preserves null entries and publishes copied rights");
        expect(static_cast<bool>(vm.unmap(port_array_page, GuestAddressSpace::kPageSize)),
               "sender can release the OOL port-array source mapping");

        expect(static_cast<bool>(vm.map(port_array_page, GuestAddressSpace::kPageSize,
                   Protection::read | Protection::write)), "send-once OOL array source page maps");
        std::array<std::byte, 4> send_once_name_array{};
        put_u32(send_once_name_array, 0, send_once_target.value);
        auto send_once_array_message = port_array_message;
        put_u32(send_once_array_message, 40, 1);
        put_u32(send_once_array_message, 0, kMachMsgBitsComplex | kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U));
        put_u32(send_once_array_message, 12, send_once_target.value);
        send_once_array_message[36] = std::byte{1};
        send_once_array_message[38] = std::byte{kMachMsgTypeMakeSendOnce};
        auto malformed_array = send_once_array_message;
        malformed_array[37] = std::byte{2};
        expect(vm.write(port_array_source, send_once_name_array) && vm.write(buffer_base, malformed_array),
               "malformed OOL array fixture loads");
        configure_trap(state, buffer_base, kMachSendMsg, malformed_array.size(), 0, 0);
        result = dispatch_mach_trap(state, vm, svc(), context);
        expect(result && state.x[0] == kMachSendInvalidType && vm.probe_mapped(port_array_page, 1) &&
                   context.queued_message_count(*receive_port) == 0,
               "invalid copy mode leaves the deallocating OOL array and queue unchanged");

        auto move_array = port_array_message;
        move_array[36] = std::byte{1};
        move_array[38] = std::byte{kMachMsgTypeMoveSend};
        const auto single_ref = context.allocate_port(kMachPortRightReceive, kMachPortDefaultQueueLimit, true);
        put_u32(port_names, 0, single_ref.value);
        put_u32(port_names, 4, single_ref.value);
        expect(single_ref && vm.write(port_array_source, port_names) && vm.write(buffer_base, move_array),
               "duplicate OOL move fixture loads with one available reference");
        configure_trap(state, buffer_base, kMachSendMsg, move_array.size(), 0, 0);
        result = dispatch_mach_trap(state, vm, svc(), context);
        expect(result && state.x[0] == kMachSendInvalidRight && vm.probe_mapped(port_array_page, 1) &&
                   context.port_refs(single_ref.value, kMachPortRightSend).value == 1 &&
                   context.queued_message_count(*receive_port) == 0 && context.destroy_port(single_ref.value) == 0,
               "duplicate OOL moves preserve the source mapping and the lone send reference");

        expect(vm.write(port_array_source, send_once_name_array) &&
                   vm.write(buffer_base, send_once_array_message), "send-once OOL array fixture loads");
        configure_trap(state, buffer_base, kMachSendMsg, send_once_array_message.size(), 0, 0);
        result = dispatch_mach_trap(state, vm, svc(), context);
        expect(result && state.x[0] == kMachMsgSuccess && !vm.probe_mapped(port_array_page, 1),
               "MAKE_SEND_ONCE OOL array queues and deallocates its source page");
        expect(vm.map_backed(fault, GuestAddressSpace::kPageSize, Protection::read | Protection::write,
                   Protection::read | Protection::write, std::make_shared<FailedCopyout>(), 0) &&
                   vm.probe_write(fault, send_once_array_message.size()), "late OOL array receive fault passes the write probe");
        const auto name_probe = context.allocate_port(kMachPortRightDeadName);
        const auto mappings_before_array_retry = vm.mappings().size();
        configure_trap(state, fault, kMachRcvMsg, 0, send_once_array_message.size(), *receive_port);
        result = dispatch_mach_trap(state, vm, svc(), context);
        expect(result && state.x[0] == kMachRcvInvalidData &&
                   context.queued_message_count(*receive_port) == 1 &&
                   vm.mappings().size() == mappings_before_array_retry,
               "failed OOL port-array receive rolls back its mapping and retains the message");
        expect(static_cast<bool>(vm.unmap(fault, GuestAddressSpace::kPageSize)), "late copyout fault fixture unmaps");
        configure_trap(state, received_ool, kMachRcvMsg, 0, send_once_array_message.size(), *receive_port);
        result = dispatch_mach_trap(state, vm, svc(), context);
        std::array<std::byte, 44> received_send_once_array{};
        expect(result && state.x[0] == kMachMsgSuccess && vm.read(received_ool, received_send_once_array),
               "retry receives the send-once OOL array");
        const auto send_once_array_address = std::uint64_t{get_u32(received_send_once_array, 28)} |
            (std::uint64_t{get_u32(received_send_once_array, 32)} << 32U);
        std::array<std::byte, 4> received_send_once_name{};
        const auto send_once_array_mapping = send_once_array_address & ~(GuestAddressSpace::kPageSize - 1);
        expect(send_once_array_address != 0 && vm.read(send_once_array_address, received_send_once_name),
               "send-once array name is readable from receiver-owned memory");
        const auto received_send_once_port = get_u32(received_send_once_name, 0);
        const auto reply_send_once_port = get_u32(received_send_once_array, 8);
        expect(name_probe && received_send_once_port == name_probe.value + 1 && reply_send_once_port == name_probe.value + 2 &&
                   context.port_type(received_send_once_port).value == (1U << 18) &&
                   context.port_type(reply_send_once_port).value == (1U << 18),
               "retry publishes both one-use names without consuming names during the failed copyout");
        expect(context.destroy_port(name_probe.value) == 0 && context.deallocate_port(reply_send_once_port) == 0,
               "temporary name and unused reply right are released");
        const auto array_send_once_message = make_message(received_send_once_port, 0,
            kMachMsgTypeMoveSendOnce, 0x3340U);
        expect(static_cast<bool>(vm.write(buffer_base, array_send_once_message)), "array send-once use fixture loads");
        const auto send_once_target_count = context.queued_message_count(send_once_target.value);
        configure_trap(state, buffer_base, kMachSendMsg, array_send_once_message.size(), 0, 0);
        result = dispatch_mach_trap(state, vm, svc(), context);
        expect(result && state.x[0] == kMachMsgSuccess &&
                   context.queued_message_count(send_once_target.value) == send_once_target_count + 1 &&
                   !context.port_type(received_send_once_port) &&
                   static_cast<bool>(vm.unmap(send_once_array_mapping, GuestAddressSpace::kPageSize)),
               "OOL send-once array routes once and the receiver can release its mapping");
        configure_trap(state, received_ool, kMachRcvMsg, 0, array_send_once_message.size(), send_once_target.value);
        result = dispatch_mach_trap(state, vm, svc(), context);
        expect(result && state.x[0] == kMachMsgSuccess &&
                   context.queued_message_count(send_once_target.value) == send_once_target_count,
               "send-once right transferred through an OOL array reaches its target queue");
    }

    {
        auto invalid_destination = make_message(0xdeadU, 0);
        expect(static_cast<bool>(vm.write(buffer_base, invalid_destination)),
               "invalid-destination message loads");

        macosarm::CpuState state{};
        configure_trap(
            state,
            buffer_base,
            macosarm::kMachSendMsg,
            invalid_destination.size(),
            0,
            0);
        const auto result = macosarm::dispatch_mach_trap(state, vm, svc(), context);
        expect(static_cast<bool>(result) && state.x[0] == macosarm::kMachSendInvalidDest,
               "unknown destination returns MACH_SEND_INVALID_DEST");
    }

    {
        macosarm::CpuState state{};
        configure_trap(state, buffer_base, macosarm::kMachSendMsg, 20, 0, 0);
        auto result = macosarm::dispatch_mach_trap(state, vm, svc(), context);
        expect(static_cast<bool>(result) && state.x[0] == macosarm::kMachSendMsgTooSmall,
               "sub-header send is rejected before guest copyin");

        configure_trap(
            state,
            buffer_base,
            macosarm::kMachSendMsg,
            macosarm::kMachMsgMaxInlineSize + 4,
            0,
            0);
        result = macosarm::dispatch_mach_trap(state, vm, svc(), context);
        expect(static_cast<bool>(result) && state.x[0] == macosarm::kMachSendTooLarge,
               "over-cap send is rejected before allocation");

        configure_trap(state, 0xdead00000000ULL, macosarm::kMachSendMsg, 24, 0, 0);
        result = macosarm::dispatch_mach_trap(state, vm, svc(), context);
        expect(static_cast<bool>(result) && state.x[0] == macosarm::kMachSendInvalidData,
               "unmapped send buffer reports invalid data");
    }

    {
        macosarm::CpuState state{};
        configure_trap(state, buffer_base, macosarm::kMachRcvMsg, 0, 32, 0xbeefU);
        auto result = macosarm::dispatch_mach_trap(state, vm, svc(), context);
        expect(static_cast<bool>(result) && state.x[0] == macosarm::kMachRcvInvalidName,
               "receive from unknown port reports invalid name");

        configure_trap(state, buffer_base, macosarm::kMachRcvMsg, 0, 32, *receive_port);
        result = macosarm::dispatch_mach_trap(state, vm, svc(), context);
        expect(static_cast<bool>(result) && state.x[0] == macosarm::kMachRcvTimedOut,
               "empty schedulerless queue returns immediately as timed out");
    }

    {
        const auto readonly_port = context.allocate_reply_port();
        expect(readonly_port.has_value(), "copyout test reply port allocates");
        if (readonly_port.has_value()) {
            auto message = make_message(*readonly_port, 0);
            std::vector<std::byte> queued(message.begin(), message.end());
            expect(context.enqueue_message(*readonly_port, std::move(queued)),
                   "copyout test queues message directly");

            constexpr std::uint64_t readonly_base = buffer_base + GuestAddressSpace::kPageSize;
            expect(static_cast<bool>(vm.map(
                       readonly_base,
                       GuestAddressSpace::kPageSize,
                       Protection::read)),
                   "read-only receive page maps");

            macosarm::CpuState state{};
            configure_trap(
                state,
                readonly_base,
                macosarm::kMachRcvMsg,
                0,
                message.size(),
                *readonly_port);
            const auto result = macosarm::dispatch_mach_trap(state, vm, svc(), context);
            expect(static_cast<bool>(result) && state.x[0] == macosarm::kMachRcvInvalidData,
                   "failed receive copyout reports invalid data");
            expect(context.queued_message_count(*readonly_port) == 1,
                   "failed receive copyout keeps message queued");
        }
    }

    {
        const auto capped_port = context.allocate_reply_port();
        expect(capped_port.has_value(), "queue-cap test reply port allocates");
        if (capped_port.has_value()) {
            for (std::size_t i = 0; i < macosarm::kMachMsgMaxQueueDepth; ++i) {
                expect(context.enqueue_message(*capped_port, std::vector<std::byte>(24)),
                       "queue accepts message below hard depth cap");
            }
            expect(!context.enqueue_message(*capped_port, std::vector<std::byte>(24)),
                   "queue rejects message beyond hard depth cap");
        }
    }

    {
        macosarm::MachContext capped_context;
        for (std::size_t i = 0; i < macosarm::MachContext::kMaxReplyPorts; ++i) {
            expect(capped_context.allocate_reply_port().has_value(),
                   "reply-port namespace accepts entry below hard cap");
        }
        expect(!capped_context.allocate_reply_port().has_value(),
               "reply-port namespace refuses allocation beyond hard cap");
    }

    {
        macosarm::CpuState state{};
        configure_trap(state, buffer_base, macosarm::kMachSendMsg | 0x20U, 32, 0, 0);
        auto result = macosarm::dispatch_mach_trap(state, vm, svc(), context);
        expect(static_cast<bool>(result) && state.x[0] == macosarm::kMachSendInvalidHeader,
                "unsupported Mach option bits fail explicitly");

        configure_trap(state, buffer_base, macosarm::kMachRcvMsg | 0x05000000U, 0, 32, *receive_port);
        result = macosarm::dispatch_mach_trap(state, vm, svc(), context);
        expect(static_cast<bool>(result) && state.x[0] == macosarm::kMachRcvInvalidData,
               "unsupported receive trailer options fail explicitly");

        configure_trap(state, buffer_base, macosarm::kMachSendMsg, 32, 0, 0);
        state.x[6] = 7;
        result = macosarm::dispatch_mach_trap(state, vm, svc(), context);
        expect(static_cast<bool>(result) && state.x[0] == macosarm::kMachSendInvalidNotify,
               "unsupported notify port fails explicitly");
    }

    if (failures != 0) {
        std::cerr << failures << " test(s) failed\n";
        return EXIT_FAILURE;
    }

    std::cout << "simple Mach message transport tests passed\n";
    return EXIT_SUCCESS;
}
