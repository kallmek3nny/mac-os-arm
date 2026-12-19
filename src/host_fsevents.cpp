#include "macosarm/host_fsevents.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace macosarm {

namespace {

constexpr std::uint32_t kFseMigRegister                 = 0x101d0U; // 66000
constexpr std::uint32_t kFseMigFlush                    = 0x101d1U; // 66001
constexpr std::uint32_t kFseMigGetServerUuid            = 0x101d2U; // 66002
constexpr std::uint32_t kFseMigGetCurrentEventId        = 0x101d3U; // 66003
constexpr std::uint32_t kFseMigGetLastEventBeforeTime   = 0x101d4U; // 66004
constexpr std::uint32_t kFseMigPurgeEventsUpToId        = 0x101d5U; // 66005
constexpr std::uint32_t kFseMigUnregister               = 0x101d6U; // 66006

constexpr std::uint32_t kFseD2FCallbackMsgId            = 0x105b8U; // 67000

constexpr std::uint32_t kFseCreateFlagIgnoreSelf        = 0x00000008U;
constexpr std::uint32_t kFseCreateFlagFileEvents        = 0x00000010U;

constexpr std::uint64_t kFseEventIdSinceNow             = 0xffffffffffffffffULL;
constexpr std::size_t kMaxHistoryEvents                 = 4096U;
constexpr std::string_view kServerUuidString            = "5A1B2C3D-4E5F-46A7-8B9C-0D1E2F3A4B5C";

[[nodiscard]] std::uint32_t read_u32_le(std::span<const std::byte> b, std::size_t off) noexcept {
    if (off + 4U > b.size()) return 0U;
    return static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[off + 0U])) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[off + 1U])) << 8U) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[off + 2U])) << 16U) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[off + 3U])) << 24U);
}

[[nodiscard]] std::uint64_t read_u64_le(std::span<const std::byte> b, std::size_t off) noexcept {
    if (off + 8U > b.size()) return 0ULL;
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
    if (off + 8U > b.size()) return;
    for (std::size_t i = 0U; i < 8U; ++i) {
        b[off + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
    }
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

[[nodiscard]] std::vector<std::byte> make_simple_reply(
    std::uint32_t reply_port,
    std::uint32_t reply_id,
    std::size_t total_size,
    std::uint32_t ret_code = 0U) {
    std::vector<std::byte> reply(total_size, std::byte{0});
    write_u32_le(reply, 0U, static_cast<std::uint32_t>(kMachMsgTypeMoveSendOnce) << 8U);
    write_u32_le(reply, 4U, static_cast<std::uint32_t>(total_size));
    write_u32_le(reply, 8U, 0U);
    write_u32_le(reply, 12U, reply_port);
    write_u32_le(reply, 16U, 0U);
    write_u32_le(reply, 20U, reply_id);
    if (total_size >= 36U) {
        write_ndr(reply, 24U);
        write_u32_le(reply, 32U, ret_code);
    }
    return reply;
}

[[nodiscard]] std::vector<std::byte> make_port_reply(
    std::uint32_t reply_port,
    std::uint32_t reply_id,
    std::uint32_t granted_port) {
    // 40-byte (0x28) complex reply carrying a single MACH_MSG_PORT_DESCRIPTOR
    // with MACH_MSG_TYPE_PORT_SEND (17 = 0x11) at offset 38 (0x26).
    std::vector<std::byte> reply(40U, std::byte{0});
    write_u32_le(reply, 0U, kMachMsgBitsComplex | (static_cast<std::uint32_t>(kMachMsgTypeMoveSendOnce) << 8U));
    write_u32_le(reply, 4U, 40U);
    write_u32_le(reply, 8U, 0U);
    write_u32_le(reply, 12U, reply_port);
    write_u32_le(reply, 16U, 0U);
    write_u32_le(reply, 20U, reply_id);
    write_u32_le(reply, 24U, 1U); // msgh_descriptor_count = 1
    write_u32_le(reply, 28U, granted_port);
    reply[38U] = std::byte{0x11}; // MACH_MSG_TYPE_PORT_SEND
    reply[39U] = std::byte{0x00}; // MACH_MSG_PORT_DESCRIPTOR
    return reply;
}

[[nodiscard]] std::string normalize_posix_path(std::string_view raw) {
    if (raw.empty()) return {};
    std::string out;
    out.reserve(raw.size());
    bool prev_slash = false;
    for (const char ch : raw) {
        if (ch == '/') {
            if (!prev_slash) out.push_back('/');
            prev_slash = true;
        } else {
            out.push_back(ch);
            prev_slash = false;
        }
    }
    while (out.size() > 1U && out.back() == '/') {
        out.pop_back();
    }
    return out;
}

[[nodiscard]] bool path_matches_prefix(std::string_view event_path, std::string_view prefix) noexcept {
    if (prefix.empty() || event_path.empty()) return false;
    if (prefix == "/") return event_path.front() == '/';
    if (event_path == prefix) return true;
    return event_path.size() > prefix.size() &&
           event_path.compare(0U, prefix.size(), prefix) == 0 &&
           event_path[prefix.size()] == '/';
}

[[nodiscard]] std::string parent_directory(std::string_view path) {
    if (path.empty() || path == "/") return "/";
    const auto slash = path.find_last_of('/');
    if (slash == std::string_view::npos || slash == 0U) return "/";
    return std::string(path.substr(0U, slash));
}

[[nodiscard]] std::vector<std::string> decode_packed_paths(
    std::span<const std::byte> offsets_bytes,
    std::span<const std::byte> blob_bytes) {
    std::vector<std::string> result;
    const std::size_t count = offsets_bytes.size() / 4U;
    result.reserve(count);
    for (std::size_t i = 0U; i < count; ++i) {
        const std::uint32_t off = read_u32_le(offsets_bytes, i * 4U);
        if (off >= blob_bytes.size()) continue;
        std::size_t end = off;
        while (end < blob_bytes.size() && blob_bytes[end] != std::byte{0}) {
            ++end;
        }
        std::string s;
        s.reserve(end - off);
        for (std::size_t p = off; p < end; ++p) {
            s.push_back(static_cast<char>(std::to_integer<unsigned char>(blob_bytes[p])));
        }
        auto normalized = normalize_posix_path(s);
        if (!normalized.empty()) result.push_back(std::move(normalized));
    }
    return result;
}

struct RecordedEvent {
    std::uint64_t id{};
    std::uint64_t unix_time_sec{};
    std::string path;
    std::uint32_t wire_flags{};
    bool from_self{};
};

struct DeliveryItem {
    std::string path;
    std::uint32_t wire_flags{};
    std::uint64_t event_id{};
};

struct FSEventStreamRecord {
    std::uint32_t private_port{};
    std::uint32_t d2f_port{};
    std::int32_t dev{};
    std::uint32_t create_flags{};
    std::vector<std::string> watched_paths;
    std::vector<std::string> excluded_paths;
    std::uint64_t last_pushed_event_id{};
    bool active{true};
};

[[nodiscard]] bool matches_stream(
    const FSEventStreamRecord& stream,
    const RecordedEvent& ev,
    DeliveryItem& out_item) {
    if (!stream.active || stream.d2f_port == 0U) return false;
    if ((stream.create_flags & kFseCreateFlagIgnoreSelf) != 0U && ev.from_self) return false;

    bool watched = false;
    for (const auto& prefix : stream.watched_paths) {
        if (path_matches_prefix(ev.path, prefix)) {
            watched = true;
            break;
        }
    }
    if (!watched) return false;

    for (const auto& excl : stream.excluded_paths) {
        if (path_matches_prefix(ev.path, excl)) {
            return false;
        }
    }

    out_item.event_id = ev.id;
    if ((stream.create_flags & kFseCreateFlagFileEvents) != 0U) {
        out_item.path = ev.path;
        out_item.wire_flags = ev.wire_flags;
    } else {
        // Directory-level stream: coalesce item mutations onto the containing directory.
        std::string dir = (ev.wire_flags & kFSEventWireItemIsDir) != 0U
            ? ev.path
            : parent_directory(ev.path);
        // If the parent escaped above a watched directory (e.g. direct match), clamp to ev.path.
        bool dir_in_watch = false;
        for (const auto& prefix : stream.watched_paths) {
            if (path_matches_prefix(dir, prefix)) {
                dir_in_watch = true;
                break;
            }
        }
        out_item.path = dir_in_watch ? std::move(dir) : ev.path;
        out_item.wire_flags = 0U;
    }
    return true;
}

// Build and enqueue a 120-byte (0x78) FSEventsD2F_server callback_rpc (msgh_id = 67000)
// complex Mach message carrying 4 OOL descriptors:
//   [0] path_offsets (uint32_t[N])
//   [1] event_flags  (uint32_t[N], internal fseventsd wire flags)
//   [2] event_ids    (uint64_t[N])
//   [3] paths_blob   (packed NUL-terminated UTF-8 strings)
bool enqueue_callback_rpc(
    MachContext& ctx,
    std::uint32_t d2f_port,
    std::span<const DeliveryItem> items) {
    if (d2f_port == 0U || items.empty() || !ctx.is_receive_port(d2f_port)) return false;

    const std::uint32_t count = static_cast<std::uint32_t>(items.size());
    std::vector<std::byte> offsets_bytes(static_cast<std::size_t>(count) * 4U, std::byte{0});
    std::vector<std::byte> flags_bytes(static_cast<std::size_t>(count) * 4U, std::byte{0});
    std::vector<std::byte> ids_bytes(static_cast<std::size_t>(count) * 8U, std::byte{0});
    std::vector<std::byte> paths_blob;

    for (std::size_t i = 0U; i < items.size(); ++i) {
        const std::uint32_t off = static_cast<std::uint32_t>(paths_blob.size());
        write_u32_le(offsets_bytes, i * 4U, off);
        write_u32_le(flags_bytes, i * 4U, items[i].wire_flags);
        write_u64_le(ids_bytes, i * 8U, items[i].event_id);
        for (const char ch : items[i].path) {
            paths_blob.push_back(static_cast<std::byte>(static_cast<unsigned char>(ch)));
        }
        paths_blob.push_back(std::byte{0});
    }

    std::vector<std::byte> msg(0x78U, std::byte{0});
    write_u32_le(msg, 0U, 0x80000013U); // MACH_MSGH_BITS_COMPLEX | COPY_SEND
    write_u32_le(msg, 4U, 0x78U);
    write_u32_le(msg, 8U, 0U);
    write_u32_le(msg, 12U, d2f_port);
    write_u32_le(msg, 16U, 0U);
    write_u32_le(msg, 20U, kFseD2FCallbackMsgId);
    write_u32_le(msg, 24U, 4U); // 4 OOL descriptors

    const auto fill_ool_desc = [&](std::size_t off, std::size_t byte_len) {
        msg[off + 8U] = std::byte{1};  // deallocate
        msg[off + 9U] = std::byte{1};  // MACH_MSG_VIRTUAL_COPY
        msg[off + 10U] = std::byte{0};
        msg[off + 11U] = std::byte{1}; // MACH_MSG_OOL_DESCRIPTOR
        write_u32_le(msg, off + 12U, static_cast<std::uint32_t>(byte_len));
    };

    fill_ool_desc(0x1cU, offsets_bytes.size());
    fill_ool_desc(0x2cU, flags_bytes.size());
    fill_ool_desc(0x3cU, ids_bytes.size());
    fill_ool_desc(0x4cU, paths_blob.size());

    write_ndr(msg, 0x5cU);
    write_u32_le(msg, 0x64U, count);
    write_u32_le(msg, 0x68U, count);
    write_u32_le(msg, 0x6cU, count);
    write_u32_le(msg, 0x70U, count);
    write_u32_le(msg, 0x74U, static_cast<std::uint32_t>(paths_blob.size()));

    std::vector<MachMessageOolMemory> ool;
    ool.reserve(4U);
    ool.push_back({std::move(offsets_bytes), 0x1cU, 0ULL, 1U});
    ool.push_back({std::move(flags_bytes),   0x2cU, 0ULL, 1U});
    ool.push_back({std::move(ids_bytes),     0x3cU, 0ULL, 1U});
    ool.push_back({std::move(paths_blob),    0x4cU, 0ULL, 1U});

    return ctx.enqueue_ool_reply(d2f_port, std::move(msg), std::move(ool));
}

[[nodiscard]] std::uint64_t now_unix_seconds() noexcept {
    const auto now = std::chrono::system_clock::now();
    const auto secs = std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch()).count();
    return secs > 0 ? static_cast<std::uint64_t>(secs) : 0ULL;
}

} // namespace

struct HostFSEventsBus::State {
    MachContext* mach_context{};
    mutable std::mutex mutex;
    std::uint64_t next_event_id{1ULL};
    std::uint32_t next_stream_id{1U};
    std::deque<RecordedEvent> history;
    std::unordered_map<std::uint32_t, std::shared_ptr<FSEventStreamRecord>> streams;
};

HostFSEventsBus::HostFSEventsBus(std::shared_ptr<State> state) noexcept
    : state_(std::move(state)) {}

HostFSEventsBus::~HostFSEventsBus() = default;

std::uint64_t HostFSEventsBus::record_event(
    std::string_view guest_path,
    std::uint32_t wire_flags,
    bool from_self_process) {
    if (!state_) return 0ULL;
    const std::string normalized = normalize_posix_path(guest_path);
    if (normalized.empty()) return 0ULL;

    struct PendingPush {
        std::uint32_t d2f_port{};
        DeliveryItem item;
    };

    std::uint64_t assigned_id = 0ULL;
    MachContext* ctx = nullptr;
    std::vector<PendingPush> pushes;

    {
        std::lock_guard<std::mutex> lock(state_->mutex);
        ctx = state_->mach_context;
        assigned_id = state_->next_event_id++;

        RecordedEvent ev;
        ev.id = assigned_id;
        ev.unix_time_sec = now_unix_seconds();
        ev.path = normalized;
        ev.wire_flags = wire_flags;
        ev.from_self = from_self_process;

        state_->history.push_back(ev);
        while (state_->history.size() > kMaxHistoryEvents) {
            state_->history.pop_front();
        }

        for (auto& [port, stream] : state_->streams) {
            static_cast<void>(port);
            if (!stream || !stream->active) continue;
            DeliveryItem item;
            if (matches_stream(*stream, ev, item)) {
                stream->last_pushed_event_id = std::max(stream->last_pushed_event_id, assigned_id);
                pushes.push_back({stream->d2f_port, std::move(item)});
            }
        }
    }

    if (ctx != nullptr) {
        for (const auto& push : pushes) {
            const std::array<DeliveryItem, 1> batch{push.item};
            (void)enqueue_callback_rpc(*ctx, push.d2f_port, batch);
        }
    }
    return assigned_id;
}

std::uint64_t HostFSEventsBus::current_event_id() const noexcept {
    if (!state_) return 0ULL;
    std::lock_guard<std::mutex> lock(state_->mutex);
    return state_->next_event_id > 1ULL ? state_->next_event_id - 1ULL : 1ULL;
}

std::shared_ptr<HostFSEventsBus> install_host_fsevents(MachContext& context) {
    auto state = std::make_shared<HostFSEventsBus::State>();
    state->mach_context = &context;

    auto private_stream_handler = [state](
        std::shared_ptr<FSEventStreamRecord> stream,
        MachContext& ctx,
        const MachContext::HostMachRequest& req) -> std::uint32_t {
        if (req.reply_port == 0U) return kMachMsgSuccess;
        switch (req.message_id) {
        case kFseMigFlush: {
            std::uint64_t flush_id = 0ULL;
            {
                std::lock_guard<std::mutex> lock(state->mutex);
                if (stream && stream->active) {
                    flush_id = stream->last_pushed_event_id;
                }
            }
            auto reply = make_simple_reply(req.reply_port, kFseMigFlush + 100U, 0x2cU, 0U);
            write_u64_le(reply, 36U, flush_id);
            (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
            return kMachMsgSuccess;
        }
        case kFseMigUnregister: {
            {
                std::lock_guard<std::mutex> lock(state->mutex);
                if (stream) {
                    stream->active = false;
                    state->streams.erase(stream->private_port);
                }
            }
            auto reply = make_simple_reply(req.reply_port, kFseMigUnregister + 100U, 0x24U, 0U);
            (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
            return kMachMsgSuccess;
        }
        default: {
            auto reply = make_simple_reply(req.reply_port, req.message_id + 100U, 0x24U, kMachKernInvalidArgument);
            (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
            return kMachMsgSuccess;
        }
        }
    };

    (void)context.register_host_service(
        std::string(kHostFSEventsServiceName),
        [state, private_stream_handler](MachContext& ctx, const MachContext::HostMachRequest& req) -> std::uint32_t {
            if (req.reply_port == 0U) return kMachMsgSuccess;
            switch (req.message_id) {
            case kFseMigRegister: {
                if (req.bytes.size() < 0xa0U || req.out_of_line_memory.size() < 2U) {
                    auto reply = make_simple_reply(req.reply_port, kFseMigRegister + 100U, 0x24U, kMachKernInvalidArgument);
                    (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
                    return kMachMsgSuccess;
                }
                const std::uint32_t d2f_port = read_u32_le(req.bytes, 0x1cU);
                const std::int32_t dev = static_cast<std::int32_t>(read_u32_le(req.bytes, 0x70U));
                // _f2d_register_rpc layout: +0x8c latency (u64), +0x94 create_flags (u32), +0x98 since_when (u64).
                const std::uint32_t create_flags = read_u32_le(req.bytes, 0x94U);
                const std::uint64_t since_when = read_u64_le(req.bytes, 0x98U);

                auto stream = std::make_shared<FSEventStreamRecord>();
                stream->d2f_port = d2f_port;
                stream->dev = dev;
                stream->create_flags = create_flags;
                stream->watched_paths = decode_packed_paths(
                    req.out_of_line_memory[0].bytes, req.out_of_line_memory[1].bytes);
                if (req.out_of_line_memory.size() >= 4U) {
                    stream->excluded_paths = decode_packed_paths(
                        req.out_of_line_memory[2].bytes, req.out_of_line_memory[3].bytes);
                }

                std::uint32_t stream_id = 0U;
                {
                    std::lock_guard<std::mutex> lock(state->mutex);
                    stream_id = state->next_stream_id++;
                }
                const std::uint32_t private_port = ctx.register_host_service(
                    "com.apple.FSEvents.stream." + std::to_string(stream_id),
                    [private_stream_handler, stream](MachContext& c, const MachContext::HostMachRequest& r) {
                        return private_stream_handler(stream, c, r);
                    });
                if (private_port == 0U) {
                    auto reply = make_simple_reply(req.reply_port, kFseMigRegister + 100U, 0x24U, kMachKernFailure);
                    (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
                    return kMachMsgSuccess;
                }
                stream->private_port = private_port;

                std::vector<DeliveryItem> history_batch;
                bool send_history_done = false;
                std::uint64_t history_done_id = 0ULL;
                {
                    std::lock_guard<std::mutex> lock(state->mutex);
                    if (since_when != kFseEventIdSinceNow) {
                        for (const auto& ev : state->history) {
                            if (ev.id <= since_when) continue;
                            DeliveryItem item;
                            if (matches_stream(*stream, ev, item)) {
                                stream->last_pushed_event_id = std::max(stream->last_pushed_event_id, ev.id);
                                history_batch.push_back(std::move(item));
                            }
                        }
                        history_done_id = state->next_event_id++;
                        stream->last_pushed_event_id = std::max(stream->last_pushed_event_id, history_done_id);
                        send_history_done = true;
                    }
                    state->streams.emplace(private_port, stream);
                }

                auto reply = make_port_reply(req.reply_port, kFseMigRegister + 100U, private_port);
                (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 1U);

                if (!history_batch.empty()) {
                    (void)enqueue_callback_rpc(ctx, d2f_port, history_batch);
                }
                if (send_history_done) {
                    const std::array<DeliveryItem, 1> done{{{ "", kFSEventWireHistoryDone, history_done_id }}};
                    (void)enqueue_callback_rpc(ctx, d2f_port, done);
                }
                return kMachMsgSuccess;
            }
            case kFseMigGetServerUuid: {
                auto reply = make_simple_reply(req.reply_port, kFseMigGetServerUuid + 100U, 0x48U, 0U);
                for (std::size_t i = 0U; i < kServerUuidString.size() && (36U + i) < reply.size(); ++i) {
                    reply[36U + i] = static_cast<std::byte>(static_cast<unsigned char>(kServerUuidString[i]));
                }
                (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
                return kMachMsgSuccess;
            }
            case kFseMigGetCurrentEventId: {
                std::uint64_t cur = 1ULL;
                {
                    std::lock_guard<std::mutex> lock(state->mutex);
                    cur = state->next_event_id > 1ULL ? state->next_event_id - 1ULL : 1ULL;
                }
                auto reply = make_simple_reply(req.reply_port, kFseMigGetCurrentEventId + 100U, 0x2cU, 0U);
                write_u64_le(reply, 36U, cur);
                (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
                return kMachMsgSuccess;
            }
            case kFseMigGetLastEventBeforeTime: {
                const std::uint64_t target_time = read_u64_le(req.bytes, 36U);
                std::uint64_t found_id = 1ULL;
                {
                    std::lock_guard<std::mutex> lock(state->mutex);
                    found_id = state->next_event_id > 1ULL ? state->next_event_id - 1ULL : 1ULL;
                    for (auto it = state->history.rbegin(); it != state->history.rend(); ++it) {
                        if (it->unix_time_sec <= target_time) {
                            found_id = it->id;
                            break;
                        }
                    }
                }
                auto reply = make_simple_reply(req.reply_port, kFseMigGetLastEventBeforeTime + 100U, 0x2cU, 0U);
                write_u64_le(reply, 36U, found_id);
                (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
                return kMachMsgSuccess;
            }
            case kFseMigPurgeEventsUpToId: {
                const std::uint64_t purge_up_to = read_u64_le(req.bytes, 36U);
                {
                    std::lock_guard<std::mutex> lock(state->mutex);
                    while (!state->history.empty() && state->history.front().id <= purge_up_to) {
                        state->history.pop_front();
                    }
                }
                auto reply = make_simple_reply(req.reply_port, kFseMigPurgeEventsUpToId + 100U, 0x28U, 0U);
                write_u32_le(reply, 36U, 1U);
                (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
                return kMachMsgSuccess;
            }
            default: {
                auto reply = make_simple_reply(req.reply_port, req.message_id + 100U, 0x24U, kMachKernInvalidArgument);
                (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
                return kMachMsgSuccess;
            }
            }
        });

    return std::make_shared<HostFSEventsBus>(std::move(state));
}

} // namespace macosarm
