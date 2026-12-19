#include "macosarm/host_notifyd.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace macosarm {

namespace {

constexpr std::uint32_t kNotifyMigBaseModern = 1000U;      // 0x3e8 (Libnotify-368)
constexpr std::uint32_t kNotifyMigBaseLegacy = 78945000U;  // 0x04b49ae8
constexpr std::uint32_t kNotifyMigSpan = 40U;

constexpr std::uint32_t kNotifyStatusOk = 0U;
constexpr std::uint32_t kNotifyStatusInvalidToken = 2U;
constexpr std::uint32_t kNotifyStatusFailed = 1000000U;

constexpr std::size_t kNotifyShmBytes = 16384U; // 4096 uint32_t slots (1 ARM64 page)
constexpr std::uint32_t kNotifyShmMaxSlots = static_cast<std::uint32_t>(kNotifyShmBytes / 4U);

[[nodiscard]] std::uint32_t read_u32_le(std::span<const std::byte> b, std::size_t off) noexcept {
    if (off + 4U > b.size()) return 0U;
    return static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[off + 0U])) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[off + 1U])) << 8U) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[off + 2U])) << 16U) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[off + 3U])) << 24U);
}

[[nodiscard]] std::uint64_t read_u64_le(std::span<const std::byte> b, std::size_t off) noexcept {
    return static_cast<std::uint64_t>(read_u32_le(b, off)) |
           (static_cast<std::uint64_t>(read_u32_le(b, off + 4U)) << 32U);
}

void write_u32_le(std::span<std::byte> b, std::size_t off, std::uint32_t v) noexcept {
    if (off + 4U > b.size()) return;
    for (std::size_t i = 0U; i < 4U; ++i) {
        b[off + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
    }
}

void write_u64_le(std::span<std::byte> b, std::size_t off, std::uint64_t v) noexcept {
    write_u32_le(b, off, static_cast<std::uint32_t>(v & 0xffffffffULL));
    write_u32_le(b, off + 4U, static_cast<std::uint32_t>(v >> 32U));
}

void write_ndr(std::span<std::byte> b, std::size_t off) noexcept {
    if (off + 8U > b.size()) return;
    b[off + 0U] = std::byte{0};
    b[off + 1U] = std::byte{0};
    b[off + 2U] = std::byte{0};
    b[off + 3U] = std::byte{0};
    b[off + 4U] = std::byte{1};
    b[off + 5U] = std::byte{0};
    b[off + 6U] = std::byte{0};
    b[off + 7U] = std::byte{0};
}

[[nodiscard]] std::optional<std::string> read_mig_cstring(
    std::span<const std::byte> msg,
    std::size_t count_off,
    std::size_t data_off,
    std::size_t* after_aligned = nullptr) {
    if (count_off + 4U > msg.size()) return std::nullopt;
    const std::uint32_t raw_len = read_u32_le(msg, count_off);
    if (raw_len > 0x400U || data_off > msg.size() || raw_len > msg.size() - data_off) {
        return std::nullopt;
    }
    std::size_t actual_len = raw_len;
    while (actual_len > 0U && msg[data_off + actual_len - 1U] == std::byte{0}) {
        --actual_len;
    }
    std::string out(actual_len, '\0');
    if (actual_len > 0U) {
        std::memcpy(out.data(), msg.data() + data_off, actual_len);
    }
    if (after_aligned != nullptr) {
        *after_aligned = data_off + ((static_cast<std::size_t>(raw_len) + 3U) & ~std::size_t{3U});
    }
    return out;
}

void send_notify_reply(
    MachContext& ctx,
    std::uint32_t reply_port,
    std::uint32_t req_id,
    std::uint32_t kern_ret,
    std::span<const std::byte> extra = {}) {
    if (reply_port == 0U) return;
    std::vector<std::byte> reply(36U + extra.size(), std::byte{0});
    write_u32_le(reply, 0U, static_cast<std::uint32_t>(kMachMsgTypeMoveSendOnce) << 8U);
    write_u32_le(reply, 4U, static_cast<std::uint32_t>(reply.size()));
    write_u32_le(reply, 12U, reply_port);
    write_u32_le(reply, 20U, req_id + 100U);
    write_ndr(reply, 24U);
    write_u32_le(reply, 32U, kern_ret);
    if (!extra.empty()) {
        std::copy(extra.begin(), extra.end(), reply.begin() + 36U);
    }
    (void)ctx.enqueue_host_reply(reply_port, std::move(reply));
}

struct NotifyNameEntry {
    std::string name;
    std::uint64_t name_id{};
    std::uint32_t slot{0xffffffffU};
    std::uint32_t generation{1U};
    std::uint64_t state{0ULL};
};

struct NotifyRegistration {
    std::uint32_t owner_pid{};
    std::int32_t token{};
    std::uint64_t name_id{};
    std::uint32_t last_checked_gen{0U};
    std::uint32_t mach_port{0U};
    bool suspended{false};
};

[[nodiscard]] std::uint64_t make_reg_key(std::uint32_t pid, std::int32_t token) noexcept {
    return (static_cast<std::uint64_t>(pid) << 32U) | static_cast<std::uint32_t>(token);
}

struct NotifydState {
    std::shared_ptr<PosixShmBacking> shm;
    std::mutex mutex;
    std::uint64_t next_name_id{1ULL};
    std::uint32_t next_slot{1U};
    std::unordered_map<std::uint32_t, std::uint32_t> common_ports_by_pid;
    std::unordered_map<std::string, std::uint64_t> name_to_id;
    std::unordered_map<std::uint64_t, NotifyNameEntry> names;
    std::unordered_map<std::uint64_t, NotifyRegistration> registrations;

    explicit NotifydState(std::shared_ptr<PosixShmBacking> shm_backing) : shm(std::move(shm_backing)) {
        if (shm) {
            // Slot 0 holds the server generation/instance stamp checked by libsystem_notify.
            shm->store_u32(0U, 1U);
        }
    }

    NotifyNameEntry& get_or_create_name(const std::string& name, bool need_slot) {
        if (const auto it = name_to_id.find(name); it != name_to_id.end()) {
            auto& entry = names[it->second];
            if (need_slot && entry.slot == 0xffffffffU && next_slot < kNotifyShmMaxSlots) {
                entry.slot = next_slot++;
                if (shm) shm->store_u32(static_cast<std::size_t>(entry.slot) * 4U, entry.generation);
            }
            return entry;
        }
        NotifyNameEntry entry{};
        entry.name = name;
        entry.name_id = next_name_id++;
        entry.generation = 1U;
        if (need_slot && next_slot < kNotifyShmMaxSlots) {
            entry.slot = next_slot++;
            if (shm) shm->store_u32(static_cast<std::size_t>(entry.slot) * 4U, entry.generation);
        }
        const std::uint64_t id = entry.name_id;
        name_to_id[name] = id;
        return names.emplace(id, std::move(entry)).first->second;
    }

    void post_entry(MachContext& ctx, NotifyNameEntry& entry) {
        ++entry.generation;
        if (entry.slot != 0xffffffffU && shm) {
            shm->store_u32(static_cast<std::size_t>(entry.slot) * 4U, entry.generation);
        }
        const std::uint32_t cur_pid = ctx.process_id();
        for (const auto& [reg_key, reg] : registrations) {
            (void)reg_key;
            if (reg.name_id != entry.name_id || reg.suspended || reg.mach_port == 0U) continue;
            if (reg.owner_pid != cur_pid) continue;
            if (!ctx.is_receive_port(reg.mach_port)) continue;
            // libsystem_notify delivers Mach notifications as a 24-byte header with msgh_id == token.
            std::vector<std::byte> note(24U, std::byte{0});
            write_u32_le(note, 0U, 0x13U); // MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0)
            write_u32_le(note, 4U, 24U);
            write_u32_le(note, 12U, reg.mach_port);
            write_u32_le(note, 20U, static_cast<std::uint32_t>(reg.token));
            (void)ctx.enqueue_host_reply(reg.mach_port, std::move(note));
        }
    }
};

} // namespace

struct HostNotifydBus {
    std::shared_ptr<NotifydState> state;
};

std::shared_ptr<HostNotifydBus> create_host_notifyd_bus(
    std::shared_ptr<PosixShmRegistry> shm_registry) {
    if (!shm_registry) {
        shm_registry = std::make_shared<PosixShmRegistry>();
    }
    auto shm = shm_registry->create_or_reset_host(kHostNotifydShmName, kNotifyShmBytes);
    auto bus = std::make_shared<HostNotifydBus>();
    bus->state = std::make_shared<NotifydState>(std::move(shm));
    return bus;
}

void install_host_notifyd(
    MachContext& context,
    std::shared_ptr<PosixShmRegistry> shm_registry) {
    if (context.lookup_host_service(kHostNotifydServiceName)) return;
    install_host_notifyd(context, create_host_notifyd_bus(std::move(shm_registry)));
}

void install_host_notifyd(
    MachContext& context,
    std::shared_ptr<HostNotifydBus> bus) {
    if (!bus || !bus->state) return;
    if (context.lookup_host_service(kHostNotifydServiceName)) return;
    auto state = bus->state;

    (void)context.register_host_service(
        std::string(kHostNotifydServiceName),
        [state](MachContext& ctx, const MachContext::HostMachRequest& req) -> std::uint32_t {
            const std::uint32_t id = req.message_id;
            std::uint32_t op = 0xffffffffU;
            if (id >= kNotifyMigBaseModern && id < kNotifyMigBaseModern + kNotifyMigSpan) {
                op = id - kNotifyMigBaseModern;
            } else if (id >= kNotifyMigBaseLegacy && id < kNotifyMigBaseLegacy + kNotifyMigSpan) {
                op = id - kNotifyMigBaseLegacy;
            } else {
                send_notify_reply(ctx, req.reply_port, id, 0xfffffed1U /* MIG_BAD_ID */);
                return kMachMsgSuccess;
            }

            const std::uint32_t cur_pid = ctx.process_id();
            std::lock_guard<std::mutex> lock(state->mutex);
            switch (op) {
            case 2U: { // _notify_server_check (0x3ea -> reply 0x44e, 0x2c bytes)
                const auto token = static_cast<std::int32_t>(read_u32_le(req.bytes, 0x20U));
                std::array<std::byte, 8> extra{};
                const auto rit = state->registrations.find(make_reg_key(cur_pid, token));
                if (rit == state->registrations.end()) {
                    write_u32_le(extra, 0U, 0U);
                    write_u32_le(extra, 4U, kNotifyStatusInvalidToken);
                } else {
                    const auto nit = state->names.find(rit->second.name_id);
                    const std::uint32_t cur_gen = nit != state->names.end() ? nit->second.generation : 0U;
                    const std::uint32_t changed = (cur_gen != rit->second.last_checked_gen) ? 1U : 0U;
                    rit->second.last_checked_gen = cur_gen;
                    write_u32_le(extra, 0U, changed);
                    write_u32_le(extra, 4U, kNotifyStatusOk);
                }
                send_notify_reply(ctx, req.reply_port, id, 0U, extra);
                return kMachMsgSuccess;
            }
            case 4U: // _notify_server_suspend (0x3ec)
            case 5U: { // _notify_server_resume (0x3ed)
                const auto token = static_cast<std::int32_t>(read_u32_le(req.bytes, 0x20U));
                std::uint32_t status = kNotifyStatusInvalidToken;
                if (const auto rit = state->registrations.find(make_reg_key(cur_pid, token));
                    rit != state->registrations.end()) {
                    rit->second.suspended = (op == 4U);
                    status = kNotifyStatusOk;
                }
                std::array<std::byte, 4> extra{};
                write_u32_le(extra, 0U, status);
                send_notify_reply(ctx, req.reply_port, id, 0U, extra);
                return kMachMsgSuccess;
            }
            case 8U: { // _notify_server_post (0x3f0 -> reply 0x454, 0x30 bytes: name_id + status)
                const auto name = read_mig_cstring(req.bytes, 0x24U, 0x28U);
                if (!name) {
                    send_notify_reply(ctx, req.reply_port, id, 0xfffffed0U);
                    return kMachMsgSuccess;
                }
                auto& entry = state->get_or_create_name(*name, false);
                state->post_entry(ctx, entry);
                std::array<std::byte, 12> extra{};
                write_u64_le(extra, 0U, entry.name_id);
                write_u32_le(extra, 8U, kNotifyStatusOk);
                send_notify_reply(ctx, req.reply_port, id, 0U, extra);
                return kMachMsgSuccess;
            }
            case 9U: { // _notify_server_post_2 (0x3f1, simplex by name_id)
                const std::uint64_t name_id = read_u64_le(req.bytes, 0x20U);
                if (const auto nit = state->names.find(name_id); nit != state->names.end()) {
                    state->post_entry(ctx, nit->second);
                }
                return kMachMsgSuccess;
            }
            case 10U: { // _notify_server_post_3 (0x3f2, simplex by name)
                if (const auto name = read_mig_cstring(req.bytes, 0x24U, 0x28U)) {
                    auto& entry = state->get_or_create_name(*name, false);
                    state->post_entry(ctx, entry);
                }
                return kMachMsgSuccess;
            }
            case 11U: { // _notify_server_register_plain (0x3f3, simplex)
                std::size_t tok_off = 0U;
                if (const auto name = read_mig_cstring(req.bytes, 0x24U, 0x28U, &tok_off);
                    name && tok_off + 4U <= req.bytes.size()) {
                    const auto token = static_cast<std::int32_t>(read_u32_le(req.bytes, tok_off));
                    auto& entry = state->get_or_create_name(*name, false);
                    state->registrations[make_reg_key(cur_pid, token)] =
                        NotifyRegistration{cur_pid, token, entry.name_id, 0U, 0U, false};
                }
                return kMachMsgSuccess;
            }
            case 12U: { // _notify_server_register_check (0x3f4 -> reply 0x458, 0x38 bytes)
                std::size_t tok_off = 0U;
                const auto name = read_mig_cstring(req.bytes, 0x24U, 0x28U, &tok_off);
                if (!name || tok_off + 4U > req.bytes.size()) {
                    send_notify_reply(ctx, req.reply_port, id, 0xfffffed0U);
                    return kMachMsgSuccess;
                }
                const auto token = static_cast<std::int32_t>(read_u32_le(req.bytes, tok_off));
                auto& entry = state->get_or_create_name(*name, true);
                state->registrations[make_reg_key(cur_pid, token)] =
                    NotifyRegistration{cur_pid, token, entry.name_id, 0U, 0U, false};

                std::array<std::byte, 20> extra{};
                write_u32_le(extra, 0U, static_cast<std::uint32_t>(kNotifyShmBytes)); // shm size
                write_u32_le(extra, 4U, entry.slot);                                // shm slot index
                write_u64_le(extra, 8U, entry.name_id);                             // name_id
                write_u32_le(extra, 16U, kNotifyStatusOk);                          // status
                send_notify_reply(ctx, req.reply_port, id, 0U, extra);
                return kMachMsgSuccess;
            }
            case 13U: // _notify_server_register_signal (0x3f5, simplex)
            case 14U: { // _notify_server_register_file_descriptor (0x3f6, simplex)
                return kMachMsgSuccess;
            }
            case 15U: { // _notify_server_register_mach_port (0x3f7, simplex complex 1 port descriptor)
                if (!req.complex || req.bytes.size() < 0x3cU) return kMachMsgSuccess;
                const std::uint32_t notify_port = read_u32_le(req.bytes, 0x1cU);
                std::size_t tok_off = 0U;
                if (const auto name = read_mig_cstring(req.bytes, 0x34U, 0x38U, &tok_off);
                    name && tok_off + 4U <= req.bytes.size()) {
                    const auto token = static_cast<std::int32_t>(read_u32_le(req.bytes, tok_off));
                    auto& entry = state->get_or_create_name(*name, false);
                    state->registrations[make_reg_key(cur_pid, token)] =
                        NotifyRegistration{cur_pid, token, entry.name_id, entry.generation, notify_port, false};
                }
                return kMachMsgSuccess;
            }
            case 16U: { // _notify_server_cancel_2 (0x3f8, simplex)
                const auto token = static_cast<std::int32_t>(read_u32_le(req.bytes, 0x20U));
                state->registrations.erase(make_reg_key(cur_pid, token));
                return kMachMsgSuccess;
            }
            case 17U: { // _notify_server_get_state_2 (0x3f9 -> reply 0x45d, 0x38 bytes: state + status)
                const std::uint64_t name_id = read_u64_le(req.bytes, 0x20U);
                std::array<std::byte, 12> extra{};
                if (const auto nit = state->names.find(name_id); nit != state->names.end()) {
                    write_u64_le(extra, 0U, nit->second.state);
                    write_u32_le(extra, 8U, kNotifyStatusOk);
                } else {
                    write_u64_le(extra, 0U, 0ULL);
                    write_u32_le(extra, 8U, kNotifyStatusOk);
                }
                send_notify_reply(ctx, req.reply_port, id, 0U, extra);
                return kMachMsgSuccess;
            }
            case 18U: { // _notify_server_get_state (0x3fa -> reply 0x45e, 0x38 bytes: state + name_id + status)
                const auto token = static_cast<std::int32_t>(read_u32_le(req.bytes, 0x20U));
                std::array<std::byte, 20> extra{};
                const auto rit = state->registrations.find(make_reg_key(cur_pid, token));
                if (rit == state->registrations.end()) {
                    write_u32_le(extra, 16U, kNotifyStatusInvalidToken);
                } else if (const auto nit = state->names.find(rit->second.name_id); nit != state->names.end()) {
                    write_u64_le(extra, 0U, nit->second.state);
                    write_u64_le(extra, 8U, nit->second.name_id);
                    write_u32_le(extra, 16U, kNotifyStatusOk);
                } else {
                    write_u32_le(extra, 16U, kNotifyStatusFailed);
                }
                send_notify_reply(ctx, req.reply_port, id, 0U, extra);
                return kMachMsgSuccess;
            }
            case 19U: { // _notify_server_set_state_2 (0x3fb, simplex: name_id + state + flags)
                if (req.bytes.size() >= 0x30U) {
                    const std::uint64_t name_id = read_u64_le(req.bytes, 0x20U);
                    const std::uint64_t val = read_u64_le(req.bytes, 0x28U);
                    if (const auto nit = state->names.find(name_id); nit != state->names.end()) {
                        nit->second.state = val;
                    }
                }
                return kMachMsgSuccess;
            }
            case 20U: { // _notify_server_set_state (0x3fc -> reply 0x460, 0x30 bytes: name_id + status)
                const auto token = static_cast<std::int32_t>(read_u32_le(req.bytes, 0x20U));
                const std::uint64_t val = read_u64_le(req.bytes, 0x24U);
                std::array<std::byte, 12> extra{};
                const auto rit = state->registrations.find(make_reg_key(cur_pid, token));
                if (rit == state->registrations.end()) {
                    write_u32_le(extra, 8U, kNotifyStatusInvalidToken);
                } else if (const auto nit = state->names.find(rit->second.name_id); nit != state->names.end()) {
                    nit->second.state = val;
                    write_u64_le(extra, 0U, nit->second.name_id);
                    write_u32_le(extra, 8U, kNotifyStatusOk);
                } else {
                    write_u32_le(extra, 8U, kNotifyStatusFailed);
                }
                send_notify_reply(ctx, req.reply_port, id, 0U, extra);
                return kMachMsgSuccess;
            }
            case 21U: { // _notify_server_cancel (0x3fd)
                const auto token = static_cast<std::int32_t>(read_u32_le(req.bytes, 0x20U));
                state->registrations.erase(make_reg_key(cur_pid, token));
                if (req.reply_port != 0U) {
                    std::array<std::byte, 4> extra{};
                    write_u32_le(extra, 0U, kNotifyStatusOk);
                    send_notify_reply(ctx, req.reply_port, id, 0U, extra);
                }
                return kMachMsgSuccess;
            }
            case 22U: { // _notify_server_suspend_pid (0x3fe)
                if (req.reply_port != 0U) {
                    std::array<std::byte, 4> extra{};
                    write_u32_le(extra, 0U, kNotifyStatusOk);
                    send_notify_reply(ctx, req.reply_port, id, 0U, extra);
                }
                return kMachMsgSuccess;
            }
            case 23U: { // _notify_server_checkin (0x3ff -> reply 0x463, 0x30 bytes: version, server_pid, status)
                std::array<std::byte, 12> extra{};
                write_u32_le(extra, 0U, 3U); // Libnotify protocol version >= 3
                write_u32_le(extra, 4U, 1U); // server pid / generation matching shm[0]
                write_u32_le(extra, 8U, kNotifyStatusOk);
                send_notify_reply(ctx, req.reply_port, id, 0U, extra);
                return kMachMsgSuccess;
            }
            case 25U: { // _notify_server_get_common_port (0x401 -> reply 0x465, 0x34 complex receive port)
                std::uint32_t& cport = state->common_ports_by_pid[cur_pid];
                if (cport == 0U || !ctx.is_receive_port(cport)) {
                    cport = ctx.allocate_reply_port().value_or(0U);
                }
                std::vector<std::byte> reply(0x34U, std::byte{0});
                write_u32_le(reply, 0U, kMachMsgBitsComplex | (static_cast<std::uint32_t>(kMachMsgTypeMoveSendOnce) << 8U));
                write_u32_le(reply, 4U, 0x34U);
                write_u32_le(reply, 12U, req.reply_port);
                write_u32_le(reply, 20U, id + 100U);
                write_u32_le(reply, 24U, 1U); // 1 port descriptor
                write_u32_le(reply, 0x1cU, cport);
                reply[0x26U] = std::byte{16}; // MACH_MSG_TYPE_PORT_RECEIVE
                reply[0x27U] = std::byte{0};  // MACH_MSG_PORT_DESCRIPTOR
                write_ndr(reply, 0x28U);
                write_u32_le(reply, 0x30U, cport != 0U ? kNotifyStatusOk : kNotifyStatusFailed);
                (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply));
                return kMachMsgSuccess;
            }
            case 26U: { // _notify_server_register_common_port (0x402, simplex: name + token)
                std::size_t tok_off = 0U;
                if (const auto name = read_mig_cstring(req.bytes, 0x24U, 0x28U, &tok_off);
                    name && tok_off + 4U <= req.bytes.size()) {
                    const auto token = static_cast<std::int32_t>(read_u32_le(req.bytes, tok_off));
                    auto& entry = state->get_or_create_name(*name, false);
                    const std::uint32_t cport = state->common_ports_by_pid[cur_pid];
                    state->registrations[make_reg_key(cur_pid, token)] = NotifyRegistration{
                        cur_pid, token, entry.name_id, entry.generation, cport, false};
                }
                return kMachMsgSuccess;
            }
            case 27U: { // _notify_server_register_mach_port_new (0x403 -> reply 0x467, 0x34 complex receive port)
                std::size_t tok_off = 0U;
                const auto name = read_mig_cstring(req.bytes, 0x24U, 0x28U, &tok_off);
                if (!name || tok_off + 4U > req.bytes.size()) {
                    send_notify_reply(ctx, req.reply_port, id, 0xfffffed0U);
                    return kMachMsgSuccess;
                }
                const auto token = static_cast<std::int32_t>(read_u32_le(req.bytes, tok_off));
                const std::uint32_t new_port = ctx.allocate_reply_port().value_or(0U);
                if (new_port != 0U) {
                    auto& entry = state->get_or_create_name(*name, false);
                    state->registrations[make_reg_key(cur_pid, token)] = NotifyRegistration{
                        cur_pid, token, entry.name_id, entry.generation, new_port, false};
                }
                std::vector<std::byte> reply(0x34U, std::byte{0});
                write_u32_le(reply, 0U, kMachMsgBitsComplex | (static_cast<std::uint32_t>(kMachMsgTypeMoveSendOnce) << 8U));
                write_u32_le(reply, 4U, 0x34U);
                write_u32_le(reply, 12U, req.reply_port);
                write_u32_le(reply, 20U, id + 100U);
                write_u32_le(reply, 24U, 1U); // 1 port descriptor
                write_u32_le(reply, 0x1cU, new_port);
                reply[0x26U] = std::byte{16}; // MACH_MSG_TYPE_PORT_RECEIVE
                reply[0x27U] = std::byte{0};  // MACH_MSG_PORT_DESCRIPTOR
                write_ndr(reply, 0x28U);
                write_u32_le(reply, 0x30U, new_port != 0U ? kNotifyStatusOk : kNotifyStatusFailed);
                (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply));
                return kMachMsgSuccess;
            }
            case 24U: { // _notify_server_resume_pid / misc (0x400)
                if (req.reply_port != 0U) {
                    std::array<std::byte, 4> extra{};
                    write_u32_le(extra, 0U, kNotifyStatusOk);
                    send_notify_reply(ctx, req.reply_port, id, 0U, extra);
                }
                return kMachMsgSuccess;
            }
            default: {
                if (req.reply_port != 0U) {
                    std::array<std::byte, 4> extra{};
                    write_u32_le(extra, 0U, kNotifyStatusOk);
                    send_notify_reply(ctx, req.reply_port, id, 0U, extra);
                }
                return kMachMsgSuccess;
            }
            }
        });
}

} // namespace macosarm
