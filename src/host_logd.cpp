#include "macosarm/host_logd.hpp"
#include "macosarm/mach_bootstrap.hpp"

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
#include <utility>
#include <vector>

namespace macosarm {

namespace {

// libdispatch firehose MIG subsystem (base 11600 = 0x2d50).
constexpr std::uint32_t kFirehoseMsgRegister          = 0x2d50U; // 11600 (one-way, 5 ports)
constexpr std::uint32_t kFirehoseMsgPushAndWait       = 0x2d51U; // 11601 -> reply 0x2db5
constexpr std::uint32_t kFirehoseMsgPushAsync         = 0x2d52U; // 11602 -> async notify 0x2db6
constexpr std::uint32_t kFirehoseMsgGetLoggingPrefs   = 0x2d53U; // 11603 -> reply 0x2db7
constexpr std::uint32_t kFirehoseMsgShouldSendStrings = 0x2d54U; // 11604 -> reply 0x2db8

constexpr std::uint32_t kFirehoseReplyPush            = 0x2db5U; // 11701
constexpr std::uint32_t kFirehoseNotifyPushAsync      = 0x2db6U; // 11702
constexpr std::uint32_t kFirehoseReplyGetLoggingPrefs = 0x2db7U; // 11703
constexpr std::uint32_t kFirehoseReplyShouldSendStrs  = 0x2db8U; // 11704

constexpr std::uint32_t kMachMsgTypeMoveSendOnce = 18U;
constexpr std::uint32_t kMachMsgTypeCopySend     = 19U;
constexpr std::uint32_t kMachSendInvalidDest     = 0x10000003U;

constexpr std::size_t kFirehoseChunkSize      = 0x1000U;
constexpr std::size_t kFirehoseTotalChunks    = 64U;
constexpr std::size_t kFirehoseBufferBytes    = kFirehoseChunkSize * kFirehoseTotalChunks; // 256 KB
constexpr std::size_t kFirehoseIoRingOffset   = 0x000U;
constexpr std::size_t kFirehoseMemRingOffset  = 0x080U;
constexpr std::size_t kFirehoseIoTailOffset   = 0x140U;
constexpr std::size_t kFirehoseMemTailOffset  = 0x180U;
constexpr std::uint64_t kFirehoseInitialIoFlushed = 4ULL; // slots 0..3 pre-populated by _firehose_buffer_create

constexpr std::uint64_t kLogdEventsOpOversize = 3ULL;
constexpr std::uint64_t kLogdEventsOpSections = 4ULL;

constexpr std::size_t kMaxStoredTracepoints = 4096U;
constexpr std::size_t kMaxStoredOversize    = 256U;
constexpr std::size_t kMaxStoredSections    = 256U;

[[nodiscard]] std::uint16_t read_u16_le(std::span<const std::byte> b, std::size_t off) noexcept {
    if (off + 2U > b.size()) return 0U;
    return static_cast<std::uint16_t>(
        static_cast<std::uint16_t>(std::to_integer<std::uint8_t>(b[off + 0U])) |
        (static_cast<std::uint16_t>(std::to_integer<std::uint8_t>(b[off + 1U])) << 8U));
}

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

void write_u32_le(std::vector<std::byte>& b, std::size_t off, std::uint32_t v) noexcept {
    if (off + 4U > b.size()) return;
    b[off + 0U] = static_cast<std::byte>(v & 0xffU);
    b[off + 1U] = static_cast<std::byte>((v >> 8U) & 0xffU);
    b[off + 2U] = static_cast<std::byte>((v >> 16U) & 0xffU);
    b[off + 3U] = static_cast<std::byte>((v >> 24U) & 0xffU);
}

void write_u64_le(std::vector<std::byte>& b, std::size_t off, std::uint64_t v) noexcept {
    write_u32_le(b, off, static_cast<std::uint32_t>(v & 0xffffffffULL));
    write_u32_le(b, off + 4U, static_cast<std::uint32_t>(v >> 32U));
}

void write_mig_header(
    std::vector<std::byte>& msg,
    std::uint32_t remote_port,
    std::uint32_t msg_id,
    std::uint32_t remote_disp = kMachMsgTypeMoveSendOnce) noexcept {
    write_u32_le(msg, 0U, remote_disp);
    write_u32_le(msg, 4U, static_cast<std::uint32_t>(msg.size()));
    write_u32_le(msg, 8U, remote_port);
    write_u32_le(msg, 12U, 0U);
    write_u32_le(msg, 16U, 0U);
    write_u32_le(msg, 20U, msg_id);
    // Standard little-endian NDR record at offset 24..31:
    if (msg.size() >= 32U) {
        msg[24U] = std::byte{0};
        msg[25U] = std::byte{0};
        msg[26U] = std::byte{0};
        msg[27U] = std::byte{0};
        msg[28U] = std::byte{0};
        msg[29U] = std::byte{1};
        msg[30U] = std::byte{0};
        msg[31U] = std::byte{0};
    }
}

struct FirehoseClient {
    std::uint64_t mem_address{};
    std::uint64_t mem_size{};
    std::shared_ptr<MemoryBacking> mem_backing;
    std::uint32_t comm_port_sync{};
    std::uint32_t comm_port_async{};
    std::uint32_t recv_port{};
    std::uint64_t io_flushed{kFirehoseInitialIoFlushed};
    std::uint64_t mem_flushed{0ULL};
    std::mutex mutex;
};

struct LogdState {
    std::shared_ptr<HostLogdSession> session;
    HostLogdGuestMemoryReader guest_reader;
};

[[nodiscard]] bool read_client_buffer(
    const LogdState& state,
    const FirehoseClient& client,
    GuestAddressSpace* address_space,
    std::uint64_t offset,
    std::span<std::byte> out) {
    if (offset > client.mem_size || out.size() > client.mem_size - offset) {
        return false;
    }
    if (address_space != nullptr && client.mem_address != 0ULL) {
        if (address_space->read(client.mem_address + offset, out)) {
            return true;
        }
    }
    if (state.guest_reader && client.mem_address != 0ULL) {
        if (state.guest_reader(client.mem_address + offset, out)) {
            return true;
        }
    }
    if (client.mem_backing) {
        return static_cast<bool>(client.mem_backing->read(offset, out));
    }
    return false;
}

void parse_firehose_chunk(
    HostLogdSession& session,
    std::span<const std::byte> chunk) {
    if (chunk.size() < 0x10U) return;
    const std::uint16_t next_off = read_u16_le(chunk, 0U);
    const std::uint8_t stream = std::to_integer<std::uint8_t>(chunk[6U]);
    const std::uint64_t base_ts = read_u64_le(chunk, 8U);

    const std::size_t limit = std::min<std::size_t>(
        next_off, std::min<std::size_t>(chunk.size(), kFirehoseChunkSize));
    std::size_t pos = 0x10U;
    while (pos + 24U <= limit) {
        const std::uint64_t ft_id = read_u64_le(chunk, pos + 0U);
        const std::uint64_t ft_thread = read_u64_le(chunk, pos + 8U);
        const std::uint64_t ts_and_len = read_u64_le(chunk, pos + 16U);
        const std::uint64_t ts_delta = ts_and_len & 0x0000ffffffffffffULL;
        const std::uint16_t ft_len = static_cast<std::uint16_t>(ts_and_len >> 48U);
        if (ft_id == 0ULL && ft_thread == 0ULL && ts_and_len == 0ULL) {
            break;
        }
        const std::size_t payload_off = pos + 24U;
        if (payload_off + ft_len > limit) {
            break;
        }
        HostLogTracepoint tp;
        tp.stream = stream;
        tp.ft_namespace = static_cast<std::uint8_t>(ft_id & 0xffU);
        tp.ft_type = static_cast<std::uint8_t>((ft_id >> 8U) & 0xffU);
        tp.ft_flags = static_cast<std::uint16_t>((ft_id >> 16U) & 0xffffU);
        tp.ft_code = static_cast<std::uint32_t>(ft_id >> 32U);
        tp.thread_id = ft_thread;
        tp.timestamp = base_ts + ts_delta;
        tp.payload.assign(
            chunk.begin() + static_cast<std::ptrdiff_t>(payload_off),
            chunk.begin() + static_cast<std::ptrdiff_t>(payload_off + ft_len));
        session.record_tracepoint(std::move(tp));

        const std::size_t next = (payload_off + ft_len + 7U) & ~std::size_t{7U};
        if (next <= pos) break;
        pos = next;
    }
}

void drain_client_rings_locked(
    const LogdState& state,
    FirehoseClient& client,
    GuestAddressSpace* address_space) {
    if (client.mem_size < kFirehoseChunkSize) return;
    std::array<std::byte, 0x200> hdr{};
    if (!read_client_buffer(state, client, address_space, 0ULL, hdr)) {
        return;
    }

    const auto drain_ring = [&](std::size_t ring_off, std::size_t tail_off, std::uint64_t& flushed) {
        const std::uint16_t ring_tail = read_u16_le(hdr, tail_off);
        const std::uint16_t cur_lo = static_cast<std::uint16_t>(flushed & 0xffffU);
        const std::uint16_t pending = static_cast<std::uint16_t>(ring_tail - cur_lo);
        if (pending == 0U || pending > kFirehoseTotalChunks) {
            return;
        }
        std::array<std::byte, kFirehoseChunkSize> chunk_buf{};
        for (std::uint16_t i = 0U; i < pending; ++i) {
            const std::uint64_t slot_seq = flushed + i;
            const std::size_t idx = static_cast<std::size_t>(slot_seq & 0x3fULL);
            const std::uint16_t entry = read_u16_le(hdr, ring_off + idx * 2U);
            const std::uint16_t chunk_idx = entry & 0x3fU;
            if (chunk_idx >= 1U && chunk_idx < kFirehoseTotalChunks) {
                const std::uint64_t chunk_off = static_cast<std::uint64_t>(chunk_idx) * kFirehoseChunkSize;
                if (read_client_buffer(state, client, address_space, chunk_off, chunk_buf)) {
                    state.session->record_drained_chunk();
                    parse_firehose_chunk(*state.session, chunk_buf);
                }
            }
        }
        flushed += pending;
    };

    drain_ring(kFirehoseIoRingOffset, kFirehoseIoTailOffset, client.io_flushed);
    drain_ring(kFirehoseMemRingOffset, kFirehoseMemTailOffset, client.mem_flushed);
}

std::uint32_t handle_firehose_comm_message(
    const std::shared_ptr<LogdState>& state,
    const std::shared_ptr<FirehoseClient>& client,
    MachContext& ctx,
    const HostMachRequest& req) {
    if (req.message_id == kFirehoseMsgPushAndWait) {
        state->session->record_push(true);
        std::uint64_t io_tail = 0ULL;
        std::uint64_t mem_tail = 0ULL;
        {
            std::lock_guard<std::mutex> lock(client->mutex);
            drain_client_rings_locked(*state, *client, req.address_space);
            io_tail = client->io_flushed;
            mem_tail = client->mem_flushed;
        }
        if (req.reply_port == 0U) return kMachMsgSuccess;
        // Reply layout verified in _firehose_send_push_and_wait (0x38 bytes):
        //   +0x00..0x17: mach_msg_header_t (simple)
        //   +0x18..0x1f: NDR_record_t
        //   +0x20: kern_return_t RetCode (0)
        //   +0x24: uint64_t fsr_io_tail
        //   +0x2c: uint64_t fsr_mem_tail
        //   +0x34: uint32_t quarantined (0)
        std::vector<std::byte> reply(0x38U, std::byte{0});
        write_mig_header(reply, req.reply_port, kFirehoseReplyPush);
        write_u32_le(reply, 0x20U, kMachKernSuccess);
        write_u64_le(reply, 0x24U, io_tail);
        write_u64_le(reply, 0x2cU, mem_tail);
        write_u32_le(reply, 0x34U, 0U);
        return ctx.enqueue_host_reply(req.reply_port, std::move(reply), 1U)
            ? kMachMsgSuccess
            : kMachSendNoBuffer;
    }

    if (req.message_id == kFirehoseMsgPushAsync) {
        state->session->record_push(false);
        std::uint64_t io_tail = 0ULL;
        std::uint64_t mem_tail = 0ULL;
        std::uint32_t recv_port = 0U;
        {
            std::lock_guard<std::mutex> lock(client->mutex);
            drain_client_rings_locked(*state, *client, req.address_space);
            io_tail = client->io_flushed;
            mem_tail = client->mem_flushed;
            recv_port = client->recv_port;
        }
        if (recv_port != 0U) {
            // Async notify layout verified in __Xpush_notify_async (0x34 bytes):
            //   +0x00..0x17: mach_msg_header_t (simple, msgh_id = 0x2db6)
            //   +0x18..0x1f: NDR_record_t
            //   +0x20: uint64_t fsr_io_tail
            //   +0x28: uint64_t fsr_mem_tail
            //   +0x30: uint32_t quarantined (0)
            std::vector<std::byte> notify(0x34U, std::byte{0});
            write_mig_header(notify, recv_port, kFirehoseNotifyPushAsync, kMachMsgTypeCopySend);
            write_u64_le(notify, 0x20U, io_tail);
            write_u64_le(notify, 0x28U, mem_tail);
            write_u32_le(notify, 0x30U, 0U);
            (void)ctx.enqueue_host_reply(recv_port, std::move(notify), 1U);
        }
        return kMachMsgSuccess;
    }

    if (req.message_id == kFirehoseMsgGetLoggingPrefs) {
        if (req.reply_port == 0U) return kMachMsgSuccess;
        // _firehose_buffer_get_logging_prefs explicitly treats MACH_SEND_INVALID_DEST
        // as "no logging-prefs override blob" without invoking __dispatch_bug.
        std::vector<std::byte> reply(0x24U, std::byte{0});
        write_mig_header(reply, req.reply_port, kFirehoseReplyGetLoggingPrefs);
        write_u32_le(reply, 0x20U, kMachSendInvalidDest);
        return ctx.enqueue_host_reply(req.reply_port, std::move(reply), 1U)
            ? kMachMsgSuccess
            : kMachSendNoBuffer;
    }

    if (req.message_id == kFirehoseMsgShouldSendStrings) {
        if (req.reply_port == 0U) return kMachMsgSuccess;
        // Reply layout verified in _firehose_send_should_send_strings (0x28 bytes):
        //   +0x20: kern_return_t RetCode (0)
        //   +0x24: uint32_t should_send (1 = send Mach-O sections to logd.events)
        std::vector<std::byte> reply(0x28U, std::byte{0});
        write_mig_header(reply, req.reply_port, kFirehoseReplyShouldSendStrs);
        write_u32_le(reply, 0x20U, kMachKernSuccess);
        write_u32_le(reply, 0x24U, 1U);
        return ctx.enqueue_host_reply(req.reply_port, std::move(reply), 1U)
            ? kMachMsgSuccess
            : kMachSendNoBuffer;
    }

    if (req.reply_port != 0U) {
        std::vector<std::byte> reply(0x24U, std::byte{0});
        write_mig_header(reply, req.reply_port, req.message_id + 100U);
        write_u32_le(reply, 0x20U, kMachKernSuccess);
        return ctx.enqueue_host_reply(req.reply_port, std::move(reply), 1U)
            ? kMachMsgSuccess
            : kMachSendNoBuffer;
    }
    return kMachMsgSuccess;
}

std::uint32_t handle_logd_bootstrap_message(
    const std::shared_ptr<LogdState>& state,
    MachContext& ctx,
    const HostMachRequest& req) {
    if (req.message_id == kFirehoseMsgRegister) {
        // _firehose_send_register (0x70 bytes, complex, 5 Mach port descriptors):
        //   +0x18: msgh_descriptor_count = 5
        //   +0x1c: descriptor 0 = mem_port (MOVE_SEND)
        //   +0x28: descriptor 1 = comm_port[0] sync (MOVE_RECEIVE)
        //   +0x34: descriptor 2 = comm_port[1] async (MOVE_RECEIVE)
        //   +0x40: descriptor 3 = recv_port (MAKE_SEND)
        //   +0x4c: descriptor 4 = extra_info_port (MOVE_SEND)
        //   +0x58: NDR (8 bytes)
        //   +0x60: uint64_t mem_size
        //   +0x68: uint64_t extra_info_size
        if (req.complex && req.bytes.size() >= 0x68U && read_u32_le(req.bytes, 24U) >= 4U) {
            const std::uint32_t mem_port = read_u32_le(req.bytes, 28U);
            const std::uint32_t comm_sync = read_u32_le(req.bytes, 40U);
            const std::uint32_t comm_async = read_u32_le(req.bytes, 52U);
            const std::uint32_t recv_port = read_u32_le(req.bytes, 64U);
            const std::uint64_t mem_size = read_u64_le(req.bytes, 0x60U);

            auto client = std::make_shared<FirehoseClient>();
            client->comm_port_sync = comm_sync;
            client->comm_port_async = comm_async;
            client->recv_port = recv_port;
            client->mem_size = mem_size != 0ULL ? mem_size : kFirehoseBufferBytes;
            if (const auto entry = ctx.guest_memory_entry(mem_port)) {
                client->mem_address = entry->address;
                if (entry->size != 0ULL) {
                    client->mem_size = entry->size;
                }
                client->mem_backing = entry->backing;
            }
            state->session->record_register();

            auto comm_handler = [state, client](MachContext& sub_ctx, const HostMachRequest& sub_req) {
                return handle_firehose_comm_message(state, client, sub_ctx, sub_req);
            };
            if (comm_sync != 0U) {
                (void)ctx.adopt_host_service_port(comm_sync, comm_handler);
            }
            if (comm_async != 0U && comm_async != comm_sync) {
                (void)ctx.adopt_host_service_port(comm_async, std::move(comm_handler));
            }
        }
        return kMachMsgSuccess;
    }

    if (req.message_id == kFirehoseMsgGetLoggingPrefs ||
        req.message_id == kFirehoseMsgShouldSendStrings) {
        auto dummy = std::make_shared<FirehoseClient>();
        return handle_firehose_comm_message(state, dummy, ctx, req);
    }

    if (req.reply_port != 0U) {
        std::vector<std::byte> reply(0x24U, std::byte{0});
        write_mig_header(reply, req.reply_port, req.message_id + 100U);
        write_u32_le(reply, 0x20U, kMachKernSuccess);
        return ctx.enqueue_host_reply(req.reply_port, std::move(reply), 1U)
            ? kMachMsgSuccess
            : kMachSendNoBuffer;
    }
    return kMachMsgSuccess;
}

std::uint32_t handle_logd_events_message(
    const std::shared_ptr<LogdState>& state,
    MachContext& ctx,
    const HostMachRequest& req) {
    // Handle libxpc xpc_pipe_create "w00t" / "wINt" peer adoption handshake.
    if (req.message_id == kXpcMessageIdW00t || req.message_id == kXpcMessageIdW00tInline) {
        if (req.complex && req.bytes.size() >= 40U && read_u32_le(req.bytes, 24U) >= 1U) {
            const std::uint32_t peer_server_port = read_u32_le(req.bytes, 28U);
            (void)ctx.adopt_host_service_port(
                peer_server_port,
                [state](MachContext& sub_ctx, const HostMachRequest& sub_req) {
                    return handle_logd_events_message(state, sub_ctx, sub_req);
                });
        }
        if (req.message_id == kXpcMessageIdW00t) {
            return kMachMsgSuccess;
        }
    }

    const auto body_off = mach_inline_body_offset(req.bytes, req.complex);
    std::optional<XpcDictionary> dict;
    if (body_off && *body_off < req.bytes.size()) {
        dict = parse_xpc_dictionary(req.bytes.subspan(*body_off));
    }

    if (dict) {
        const auto op = dict->get_uint64("operation").value_or(0ULL);
        if (op == kLogdEventsOpOversize) {
            HostOversizeLogRecord rec;
            rec.stream_id = dict->get_uint64("stream_id").value_or(0ULL);
            rec.message_id = dict->get_uint64("message_id").value_or(0ULL);
            rec.timestamp = dict->get_uint64("ts").value_or(0ULL);
            if (const auto cmd = dict->get_data("commands")) {
                rec.commands.assign(cmd->begin(), cmd->end());
            }
            if (const auto pub = dict->get_data("pubdata")) {
                rec.pubdata.assign(pub->begin(), pub->end());
            }
            if (const auto priv = dict->get_data("privdata")) {
                rec.privdata.assign(priv->begin(), priv->end());
            }
            state->session->record_oversize(std::move(rec));
        } else if (op == kLogdEventsOpSections) {
            HostLogImageSections sec;
            if (const XpcValue* uv = dict->find("uuid");
                uv && (uv->kind == XpcValue::Kind::uuid || uv->kind == XpcValue::Kind::data)) {
                const std::size_t n = std::min<std::size_t>(sec.uuid.size(), uv->data_value.size());
                std::copy_n(uv->data_value.begin(), n, sec.uuid.begin());
            }
            sec.path = std::string(dict->get_string("path").value_or(""));
            if (const XpcValue* arr = dict->find("sections");
                arr && arr->kind == XpcValue::Kind::array) {
                sec.section_count = arr->array_value.size();
            }
            state->session->record_image_sections(std::move(sec));
        }
    }

    if (req.reply_port != 0U) {
        XpcDictionary reply;
        XpcValue ok{XpcValue::Kind::int64};
        ok.int64_value = 0;
        reply.entries.push_back({"error", ok});
        auto msg = build_xpc_mach_message(req.reply_port, kXpcMessageIdReply, reply);
        return ctx.enqueue_host_reply(req.reply_port, std::move(msg), 1U)
            ? kMachMsgSuccess
            : kMachSendNoBuffer;
    }
    return kMachMsgSuccess;
}

} // namespace

void HostLogdSession::set_callbacks(TracepointCallback on_tp, OversizeCallback on_oversize) {
    std::lock_guard<std::mutex> lock(mutex_);
    on_tracepoint_ = std::move(on_tp);
    on_oversize_ = std::move(on_oversize);
}

void HostLogdSession::record_register() {
    std::lock_guard<std::mutex> lock(mutex_);
    ++stats_.register_count;
}

void HostLogdSession::record_push(bool is_sync) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (is_sync) {
        ++stats_.push_sync_count;
    } else {
        ++stats_.push_async_count;
    }
}

void HostLogdSession::record_drained_chunk() {
    std::lock_guard<std::mutex> lock(mutex_);
    ++stats_.drained_chunk_count;
}

void HostLogdSession::record_tracepoint(HostLogTracepoint tp) {
    TracepointCallback cb;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        ++stats_.tracepoint_count;
        cb = on_tracepoint_;
        if (tracepoints_.size() < kMaxStoredTracepoints) {
            tracepoints_.push_back(tp);
        }
    }
    if (cb) {
        cb(tp);
    }
}

void HostLogdSession::record_oversize(HostOversizeLogRecord rec) {
    OversizeCallback cb;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        ++stats_.oversize_count;
        cb = on_oversize_;
        if (oversize_.size() < kMaxStoredOversize) {
            oversize_.push_back(rec);
        }
    }
    if (cb) {
        cb(rec);
    }
}

void HostLogdSession::record_image_sections(HostLogImageSections sec) {
    std::lock_guard<std::mutex> lock(mutex_);
    ++stats_.image_sections_count;
    if (sections_.size() < kMaxStoredSections) {
        sections_.push_back(std::move(sec));
    }
}

HostLogdStats HostLogdSession::stats() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return stats_;
}

std::vector<HostLogTracepoint> HostLogdSession::tracepoints() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return tracepoints_;
}

std::vector<HostOversizeLogRecord> HostLogdSession::oversize_records() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return oversize_;
}

std::vector<HostLogImageSections> HostLogdSession::image_sections() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return sections_;
}

std::shared_ptr<HostLogdSession> install_host_logd(
    MachContext& context,
    HostLogdGuestMemoryReader guest_reader,
    std::shared_ptr<HostLogdSession> existing_session) {
    auto state = std::make_shared<LogdState>();
    state->session = existing_session ? std::move(existing_session) : std::make_shared<HostLogdSession>();
    state->guest_reader = std::move(guest_reader);

    (void)context.register_host_service(
        std::string(kHostLogdServiceName),
        [state](MachContext& ctx, const HostMachRequest& req) {
            return handle_logd_bootstrap_message(state, ctx, req);
        });

    (void)context.register_host_service(
        std::string(kHostLogdEventsServiceName),
        [state](MachContext& ctx, const HostMachRequest& req) {
            return handle_logd_events_message(state, ctx, req);
        });

    return state->session;
}

} // namespace macosarm
