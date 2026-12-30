#include "macosarm/darwin_syscall.hpp"
#include "macosarm/mach_trap.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace {
using namespace macosarm;
using Message = std::vector<std::uint32_t>;
constexpr std::uint64_t base = 0x20000;
int failures{};

void check(bool ok, const char* label) {
    if (!ok) {
        std::cerr << "FAIL: " << label << '\n';
        ++failures;
    }
}

struct Fixture {
    GuestAddressSpace vm;
    MachContext ctx;
    std::uint32_t reply = ctx.allocate_reply_port().value();
    std::array<std::uint32_t, 160> out{};

    Fixture() {
        check(static_cast<bool>(vm.map(base, vm.kPageSize, Protection::read | Protection::write)), "map RPC page");
    }

    Message request(std::uint32_t id, std::size_t size, unsigned descriptors = 0) const {
        Message msg(size / 4);
        msg[0] = kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8);
        msg[1] = static_cast<std::uint32_t>(size);
        msg[2] = ctx.task_self_port();
        msg[3] = reply;
        msg[5] = id;
        if (descriptors) {
            msg[0] |= kMachMsgBitsComplex;
            msg[6] = descriptors;
            for (unsigned i = 0; i < descriptors; ++i) msg[9 + 3 * i] = kMachMsgTypeCopySend << 16;
        }
        const auto ndr = id == 3231 ? 11U : descriptors ? 7U + 3U * descriptors : 6U;
        if (msg.size() >= ndr + 2) msg[ndr + 1] = 1;
        return msg;
    }

    Message registration(std::uint32_t a = 0, std::uint32_t b = 0, std::uint32_t c = 0) const {
        auto msg = request(3403, 64, 3);
        msg[7] = a;
        msg[10] = b;
        msg[13] = c;
        return msg;
    }

    std::uint32_t rpc(const Message& msg, bool receive = true) {
        out.fill(0xdeadbeef);
        check(static_cast<bool>(vm.write(base, std::as_bytes(std::span{msg}))), "write request");
        CpuState state{};
        state.x[16] = static_cast<std::uint32_t>(kMachTrapMessage);
        state.x[0] = base;
        state.x[1] = kMachSendMsg | (receive ? kMachRcvMsg : 0U);
        state.x[2] = msg[1];
        state.x[3] = sizeof(out);
        state.x[4] = reply;
        check(static_cast<bool>(dispatch_mach_trap(state, vm,
              {StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none}, ctx)), "dispatch RPC");
        if (state.x[0] || !receive) return static_cast<std::uint32_t>(state.x[0]);
        check(vm.read(base, std::as_writable_bytes(std::span{out})) && out[5] == msg[5] + 100, "reply ID");
        return out[0] & kMachMsgBitsComplex ? 0 : out[8];
    }
};

void allocations() {
    Fixture f;
    auto named = f.request(3203, 40);
    named[8] = kMachPortRightReceive;
    for (const auto invalid : {0U, 0x4200U, kMachPortDead}) {
        named[9] = invalid;
        check(f.rpc(named) == kMachKernInvalidValue, "null, malformed generation and dead names rejected");
    }
    named[9] = 3;
    check(f.rpc(named) == kMachKernFailure, "zero index");
    named[9] = 0x100003;
    check(f.rpc(named) == kMachKernNoSpace, "bounded guest table");
    named[9] = 0x2103;
    check(f.rpc(named) == 0 && f.out[1] == 36 && f.ctx.is_receive_port(0x2103), "named receive");
    check(f.rpc(named) == kMachKernNameExists, "duplicate generation");
    named[9] += 4;
    check(f.rpc(named) == kMachKernFailure, "different generation of live index");
    for (unsigned i = 0; i < 256; ++i) {
        const auto port = f.ctx.allocate_port(kMachPortRightDeadName);
        check(port && (port.value >> 8) != 0x21, "automatic allocation skips reserved index");
    }
    check(f.ctx.destroy_port(0x2103) == 0 && f.rpc(named) == 0, "new generation after release");
    auto insert = f.request(3214, 52, 1);
    insert[7] = insert[12] = named[9];
    insert[9] = kMachMsgTypeMakeSend << 16;
    check(f.rpc(insert) == 0 && f.ctx.port_refs(named[9], 0).value == 1, "insert same-name make-send");
    insert[9] |= 1U << 24;
    check(f.rpc(insert) == static_cast<std::uint32_t>(-304) && f.ctx.port_refs(named[9], 0).value == 1,
          "malformed descriptor does not grant a right");

    auto qos = f.request(3219, 44);
    qos[8] = kMachPortRightReceive;
    qos[9] = 1;
    check(f.rpc(qos) == kMachKernInvalidArgument, "allocate_qos cannot take a name");
    qos[9] = 2;
    qos[10] = UINT32_MAX;
    check(f.rpc(qos) == kMachKernResourceShortage, "preallocation trailer overflow");
    qos[10] = 4096;
    check(f.rpc(qos) == 0 && f.out[1] == 48 && !f.out[9] && f.out[10] == 4096 && f.ctx.is_receive_port(f.out[11]),
          "preallocation validated and cleared");
    auto full = f.request(3220, 64, 1);
    full[12] = kMachPortRightPortSet;
    full[13] = 1;
    full[15] = MachContext::kFirstWorkerThreadPort;
    full[7] = f.ctx.task_self_port();
    check(f.rpc(full) == kMachKernInvalidValue, "non-null prototype rejected");
    full[7] = 0;
    check(f.rpc(full) == 0 && f.out[11] == full[15] && f.ctx.is_port_set(full[15]), "named port set");
    const auto worker = f.ctx.allocate_worker_thread_identity();
    check(worker && (worker->thread_self_port >> 8) != (full[15] >> 8), "worker skips explicit slot");

    auto construct = f.request(3231, 60, 1);
    construct[9] = 0x01000100; // virtual copy, MACH_MSG_OOL_DESCRIPTOR
    construct[10] = 20;
    construct[13] = 0x01234567;
    construct[14] = 0x89abcdef;
    check(f.rpc(construct) == static_cast<std::uint32_t>(-304), "construct checks OOL size");
    construct[10] = kMachPortOptionsSize;
    check(f.rpc(construct) == kMachSendInvalidMemory, "construct rejects missing options");
    construct[7] = base + 1024;
    std::array<std::uint32_t, 6> options{kMachPortOptionsContextAsGuard | kMachPortOptionsQueueLimit |
                                         kMachPortOptionsInsertSend, kMachPortMaxQueueLimit + 1};
    check(static_cast<bool>(f.vm.write(construct[7], std::as_bytes(std::span{options}))), "write OOL options");
    check(f.rpc(construct) == kMachKernInvalidValue, "construct rejects excessive queue limit");
    options[1] = 3;
    check(static_cast<bool>(f.vm.write(construct[7], std::as_bytes(std::span{options}))), "update OOL options");
    check(f.rpc(construct) == 0 && f.out[1] == 40 && f.ctx.port_queue_limit(f.out[9]).value == 3 &&
          f.ctx.port_refs(f.out[9], 0).value == 1 && f.ctx.destruct_port(f.out[9], -1, 0) == kMachKernInvalidArgument &&
          f.ctx.destruct_port(f.out[9], -1, 0x89abcdef01234567ULL) == 0, "construct preserves queue, send and 64-bit guard");
}

void registered_rights() {
    Fixture f;
    const auto lookup = f.request(3404, 24);
    check(f.rpc(lookup) == 0 && f.out[1] == 64 && (f.out[0] & kMachMsgBitsComplex) && f.out[6] == 3 &&
          !f.out[7] && !f.out[10] && !f.out[13], "lookup initially returns three null ports");
    const auto p = f.ctx.allocate_port(kMachPortRightReceive, 5, true).value;
    check(f.rpc(f.registration(p, 0, p)) == 0 && f.ctx.port_send_rights(p).value == 3 &&
          f.ctx.port_refs(p, 0).value == 1, "stashed rights are separate from urefs");
    auto invalid = f.registration(0, p, p);
    invalid[15] = kMachMsgTypeMoveSend << 16;
    check(f.rpc(invalid) == static_cast<std::uint32_t>(-304), "wrong final disposition");
    check(f.rpc(f.registration(0, p, f.reply)) == kMachSendInvalidRight, "receive without send cannot be copied");
    check(f.rpc(f.registration(0, p, f.ctx.task_self_port())) == kMachKernInvalidRight, "immovable control right");
    check(f.ctx.deallocate_port(p) == 0 && f.ctx.port_refs(p, 0).value == 0 && f.ctx.port_send_rights(p).value == 2,
          "failed replacement leaves original slots alive");
    MachPortReceiveStatus status;
    check(f.ctx.port_receive_status(p, status) == 0 && status.has_send_rights, "registered sends prevent no-senders");
    check(f.rpc(lookup, false) == 0 && f.ctx.port_send_rights(p).value == 4, "queued lookup retains its own rights");
    check(f.ctx.receive_message(f.reply, f.vm, base, 32) == kMachRcvTooLarge && f.ctx.port_refs(p, 0).value == 0,
          "short receive has no copyout side effects");
    check(f.ctx.receive_message(f.reply, f.vm, base, sizeof(f.out)) == 0 &&
          f.vm.read(base, std::as_writable_bytes(std::span{f.out})) && f.out[7] == p && !f.out[10] &&
          f.out[13] == p && f.out[15] == (kMachMsgTypeMoveSend << 16) && f.ctx.port_refs(p, 0).value == 2,
          "retry delivers both send references exactly once");
    check(f.ctx.destroy_port(p) == 0 && f.rpc(lookup) == 0 && f.out[7] == kMachPortDead && f.out[13] == kMachPortDead,
          "destroyed registered target becomes dead");
    const auto file = f.ctx.create_fileport(std::make_shared<int>(42)).value();
    check(f.ctx.acquire_host_self_send_right() && f.rpc(f.registration(file, f.ctx.host_self_port())) == 0 &&
          f.ctx.deallocate_port(file) == 0 && f.ctx.release_host_self_send_right() && f.rpc(lookup) == 0 &&
          f.ctx.port_kobject_type(f.out[7]).value == 34 && f.out[10] == f.ctx.host_self_port() &&
          f.ctx.has_host_self_send_right(), "fileport and host right survive user release");
    check(f.rpc(f.registration()) == 0 && f.rpc(lookup) == 0 && !f.out[7] && !f.out[10], "registration cleared");

    const auto held = f.ctx.allocate_port(kMachPortRightReceive, 5, true).value;
    check(f.rpc(f.registration(held)) == 0, "register before full queue");
    for (std::size_t i = 0; i < kMachMsgMaxQueueDepth; ++i) {
        check(f.ctx.enqueue_message(f.reply, std::vector<std::byte>(24)), "fill reply queue");
    }
    check(f.rpc(f.registration(), false) == kMachSendNoBuffer && f.ctx.port_send_rights(held).value == 2,
          "failed acknowledgement preserves old rights");
}

void objects() {
    Fixture f;
    auto query = f.request(3230, 36);
    query[8] = f.ctx.task_self_port();
    check(f.rpc(query) == 0 && f.out[1] == 48 && f.out[9] == 2 && !f.out[10] && !f.out[11], "task and hidden address");
    query[8] = f.ctx.thread_self_port();
    check(f.rpc(query) == 0 && f.out[9] == 1, "thread control");
    query[8] = f.ctx.create_timer();
    check(f.rpc(query) == 0 && f.out[9] == 8, "timer");
    query[8] = f.ctx.allocate_port(kMachPortRightPortSet).value;
    check(f.rpc(query) == kMachKernInvalidRight && f.out[1] == 36, "port sets have no kobject lookup");
    query[8] = 0;
    check(f.rpc(query) == kMachKernInvalidName, "invalid object name");
    query[5] = 3239;
    query[8] = f.reply;
    check(f.rpc(query) == 0 && f.out[9] == UINT32_MAX && f.out[1] == 60 && f.out[13] == 1 && !f.out[14],
          "ordinary port has empty padded description");
    query[8] = f.ctx.create_task_identity_token().value();
    const auto pid = std::to_string(f.ctx.process_id());
    const auto text = pid + "," + pid + ",1";
    check(f.rpc(query) == 0 && f.out[9] == 50 && f.out[12] == 0 && f.out[13] == text.size() + 1 &&
          std::string(reinterpret_cast<const char*>(f.out.data() + 14), text.size()) == text,
          "identity token describes the synthetic process");
}

void namespace_and_services() {
    Fixture f;
    const auto port = f.ctx.allocate_port(kMachPortRightReceive, 5, true).value;
    auto rename = f.request(3202, 40);
    rename[8] = port;
    rename[9] = 0x2b03;
    check(f.rpc(rename) == static_cast<std::uint32_t>(-303) && f.ctx.is_receive_port(port) &&
          !f.ctx.port_type(rename[9]), "obsolete rename leaves the namespace unchanged");
    for (const auto id : {3236U, 3241U}) {
        check(f.rpc(f.request(id, 24)) == static_cast<std::uint32_t>(-304), "missing name is a bad request");
        auto query = f.request(id, 36);
        query[8] = port;
        check(f.rpc(query) == kMachKernNotSupported && f.out[1] == 36, "release kernel rejects debug-only calls");
    }
    const auto service = f.ctx.register_host_service("com.example.host",
        [](MachContext&, const MachContext::HostMachRequest&) { return kMachMsgSuccess; });
    const auto named = f.ctx.allocate_port(kMachPortRightPortSet, 5, false, 0, 0, 0x7903).value;
    const auto token = f.ctx.create_task_identity_token().value();
    const auto dead = f.ctx.allocate_port(kMachPortRightDeadName).value;
    check(f.ctx.mod_port_refs(port, kMachPortRightSend, 2) == 0, "three send references");
    check(f.rpc(f.request(3223, 36)) == static_cast<std::uint32_t>(-304), "space info requires header only");
    const auto info = f.ctx.port_space_basic_info();
    check(f.rpc(f.request(3223, 24), false) == 0 && !f.ctx.pop_message(f.reply), "space snapshot requires copyout");
    check(f.ctx.destroy_port(port) == 0 && f.ctx.deallocate_port(token) == 0, "retire names after snapshot");
    check(f.ctx.receive_message(f.reply, f.vm, base, 99) == kMachRcvTooLarge &&
          f.ctx.receive_message(f.reply, f.vm, base + f.vm.kPageSize, 100) == kMachRcvInvalidData &&
          !f.vm.probe_mapped(MachContext::kVmAnywhereBase, 1), "failed receives retain the table without mapping it");
    check(f.ctx.receive_message(f.reply, f.vm, base, 100) == 0 &&
          f.vm.read(base, std::as_writable_bytes(std::span{f.out})), "retry space snapshot");
    check(f.out[1] == 100 && f.out[5] == 3323 && f.out[6] == 2 && f.out[9] == 0x01000101 &&
          f.out[10] == 28 * info.table_size && !f.out[11] && !f.out[12] && f.out[13] == 0x01000101 && !f.out[14] &&
          f.out[16] == 1 && f.out[17] == 255 && f.out[18] == info.table_size && f.out[23] == info.table_size && !f.out[24],
          "LP64 descriptors, counts and obsolete empty tree");
    using Entry = std::array<std::uint32_t, 7>;
    std::vector<Entry> entries(info.table_size);
    const auto address = f.out[7] | (std::uint64_t{f.out[8]} << 32);
    check(f.vm.read(address, std::as_writable_bytes(std::span{entries})) && entries[0][0] == 255 &&
          entries[0][2] == 0 && entries[0x79][0] == named && entries[0x79][2] == 0x80000, "named slot and reserved slot");
    std::uint32_t inuse = 0;
    bool found_port = false, found_token = false, found_service = false, found_dead = false;
    for (const auto& entry : entries) {
        if (!entry[2]) continue;
        ++inuse;
        if (entry[0] == port) found_port = entry[2] == 0x30000 && entry[3] == 3;
        if (entry[0] == token) found_token = entry[2] == 0x10000 && entry[3] == 1;
        if (entry[0] == service) found_service = entry[2] == 0x10000 && entry[3] == 1;
        if (entry[0] == dead) found_dead = entry[2] == 0x100000 && entry[3] == 1 && entry[4] == 0;
    }
    check(inuse == info.table_inuse && found_port && found_token && found_service && found_dead,
          "full table preserves colliding, retired and high names with send-time counts");
}

void attributes() {
    Fixture f;
    const auto port = f.ctx.allocate_port(kMachPortRightReceive, 5, true).value;
    auto assertion = f.request(3242, 52);
    assertion[8] = port;
    assertion[9] = 8;
    assertion[10] = 2;
    assertion[11] = 0x12345678;
    assertion[12] = 0x98765432;
    constexpr auto guard = 0x9876543212345678ULL;
    check(f.rpc(assertion) == kMachKernInvalidArgument && !f.ctx.guard_port(port, guard, false) &&
          f.rpc(assertion) == kMachKernInvalidArgument, "guard assertion requires strict guarding");
    check(!f.ctx.unguard_port(port, guard) && !f.ctx.guard_port(port, guard, true) && !f.rpc(assertion), "matching strict guard");
    assertion[12] ^= 1;
    check(f.rpc(assertion) == kMachKernInvalidArgument, "upper guard word participates");
    assertion[10] = 1;
    check(f.rpc(assertion) == static_cast<std::uint32_t>(-304), "mismatched assertion count");
    assertion.resize(12);
    assertion[1] = 48;
    check(f.rpc(assertion) == kMachKernFailure, "short guard");
    auto set = f.request(3218, 44);
    set[8] = port;
    set[9] = 8;
    check(f.rpc(set) == kMachKernInvalidArgument, "guard info is assertion-only");
    set[9] = 4;
    check(f.rpc(set) == 0, "temporary owner");
    auto get = f.request(3217, 44);
    get[8] = port;
    get[9] = 7;
    get[10] = 17;
    check(!f.rpc(get) && f.out[19] == 15, "extended status shows strict guard and donation flags");
    auto throttle = f.request(3218, 48);
    throttle[8] = port;
    throttle[9] = 9;
    throttle[10] = throttle[11] = 1;
    get[9] = 9;
    get[10] = 1;
    check(f.rpc(throttle) == kMachKernInvalidCapability && f.rpc(get) == kMachKernInvalidCapability,
          "ordinary receive ports have no service throttle");
    check(f.ctx.register_guest_bootstrap_service("test.throttle", port) && !f.rpc(get) && !f.out[10] &&
          !f.rpc(throttle) && !f.rpc(get) && f.out[10] == 1, "guest service throttle round trip");
    std::uint32_t previous{};
    check(!f.ctx.request_dead_name(port, kMachNotifyDeadName, 0, f.reply, kMachMsgTypeMakeSendOnce, previous),
          "register dead-name notification");
    get[9] = 3;
    check(!f.rpc(get) && f.out[9] == 1 && f.out[10] == 16, "DNREQUESTS_SIZE reports live allocation");
}
} // namespace

int main() {
    allocations();
    registered_rights();
    objects();
    namespace_and_services();
    attributes();
    return failures ? EXIT_FAILURE : EXIT_SUCCESS;
}
