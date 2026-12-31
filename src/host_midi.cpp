#include "macosarm/host_midi.hpp"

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

struct HostMidiSession::Impl {
    mutable std::mutex mutex;
    std::vector<HostMidiEvent> events;
};

HostMidiSession::HostMidiSession() : impl_(std::make_unique<Impl>()) {}
HostMidiSession::~HostMidiSession() = default;

void HostMidiSession::record_event(HostMidiEvent event) {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->events.push_back(std::move(event));
}

std::vector<HostMidiEvent> HostMidiSession::captured_events() const {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    return impl_->events;
}

std::size_t HostMidiSession::event_count() const noexcept {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    return impl_->events.size();
}

namespace {

constexpr std::uint32_t kMidiMigBase = 8000U;
constexpr std::uint32_t kMidiMigCount = 52U;

constexpr std::uint32_t kMidiErrSuccess = 0U;
constexpr std::uint32_t kMidiErrParam = 0xffffffceU;            // -50 (paramErr)
constexpr std::uint32_t kMidiErrInvalidClient = 0xffffd5b2U;    // -10830
constexpr std::uint32_t kMidiErrInvalidPort = 0xffffd5b1U;      // -10831
constexpr std::uint32_t kMidiErrWrongEndpoint = 0xffffd5b0U;    // -10832
constexpr std::uint32_t kMidiErrNoConnection = 0xffffd5afU;     // -10833
constexpr std::uint32_t kMidiErrUnknownEndpoint = 0xffffd5aeU;  // -10834
constexpr std::uint32_t kMidiErrUnknownProperty = 0xffffd5adU;  // -10835
constexpr std::uint32_t kMidiErrObjectNotFound = 0xffffd5a6U;   // -10842
constexpr std::uint32_t kMidiErrIdNotUnique = 0xffffd5a5U;      // -10843
constexpr std::uint32_t kMidiErrMigBadId = 0xfffffed1U;         // -303
constexpr std::uint32_t kMidiErrMigBadArgs = 0xfffffed0U;       // -304

// CoreMIDI MIDIObjectType values (CoreMIDI/MIDIServices.h).
constexpr std::int32_t kMidiObjectTypeOther = -1;
constexpr std::int32_t kMidiObjectTypeDevice = 0;
constexpr std::int32_t kMidiObjectTypeEntity = 1;
constexpr std::int32_t kMidiObjectTypeSource = 2;
constexpr std::int32_t kMidiObjectTypeDestination = 3;

// MIDIIORingBuffer shared memory layout (macOS 27 CoreMIDI.framework).
constexpr std::size_t kMidiRingTotalSize = 0x4000U;
constexpr std::size_t kMidiRingHeaderSize = 0x20U;
constexpr std::uint32_t kMidiRingCapacity = 0x3fe0U;
constexpr std::size_t kMidiRingOffWritePos = 0x00U;
constexpr std::size_t kMidiRingOffReadPos = 0x04U;
constexpr std::size_t kMidiRingOffClientToken = 0x08U;
constexpr std::size_t kMidiRingOffPacketCount = 0x0cU;
constexpr std::size_t kMidiRingOffWakeupPending = 0x14U;
constexpr std::size_t kMidiPacketHeaderSize = 0x14U;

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

[[nodiscard]] std::uint16_t read_u16_le(std::span<const std::byte> b, std::size_t off) noexcept {
    if (off + 2U > b.size()) return 0U;
    return static_cast<std::uint16_t>(
        static_cast<std::uint16_t>(std::to_integer<std::uint8_t>(b[off + 0U])) |
        static_cast<std::uint16_t>(static_cast<std::uint16_t>(std::to_integer<std::uint8_t>(b[off + 1U])) << 8U));
}

void write_u16_le(std::span<std::byte> b, std::size_t off, std::uint16_t v) noexcept {
    if (off + 2U > b.size()) return;
    b[off + 0U] = static_cast<std::byte>(v & 0xffU);
    b[off + 1U] = static_cast<std::byte>((v >> 8U) & 0xffU);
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

[[nodiscard]] std::uint32_t bswap32(std::uint32_t v) noexcept {
    return ((v & 0x000000ffU) << 24U) |
           ((v & 0x0000ff00U) << 8U) |
           ((v & 0x00ff0000U) >> 8U) |
           ((v & 0xff000000U) >> 24U);
}

[[nodiscard]] std::string decode_ipc_cfstring(std::span<const std::byte> raw) {
    if (raw.empty()) return {};
    // CoreMIDI's IPCBufferWriter/Reader encodes CFStringRef with kCFStringEncodingUnicode (0x100)
    // and isExternalRepresentation=true (UTF-16 with BOM: FF FE for LE, FE FF for BE).
    auto append_utf8 = [](std::string& out, std::uint32_t cp) {
        if (cp < 0x80U) {
            out.push_back(static_cast<char>(cp));
        } else if (cp < 0x800U) {
            out.push_back(static_cast<char>(0xc0U | (cp >> 6U)));
            out.push_back(static_cast<char>(0x80U | (cp & 0x3fU)));
        } else if (cp < 0x10000U) {
            out.push_back(static_cast<char>(0xe0U | (cp >> 12U)));
            out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3fU)));
            out.push_back(static_cast<char>(0x80U | (cp & 0x3fU)));
        } else {
            out.push_back(static_cast<char>(0xf0U | (cp >> 18U)));
            out.push_back(static_cast<char>(0x80U | ((cp >> 12U) & 0x3fU)));
            out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3fU)));
            out.push_back(static_cast<char>(0x80U | (cp & 0x3fU)));
        }
    };
    const bool has_le_bom = raw.size() >= 2U && raw[0] == std::byte{0xff} && raw[1] == std::byte{0xfe};
    const bool has_be_bom = raw.size() >= 2U && raw[0] == std::byte{0xfe} && raw[1] == std::byte{0xff};
    bool utf16 = has_le_bom || has_be_bom;
    bool big_endian = has_be_bom;
    std::size_t start = utf16 ? 2U : 0U;
    if (!utf16 && (raw.size() & 1U) == 0U && raw.size() >= 2U) {
        for (std::size_t i = 1U; i < raw.size(); i += 2U) {
            if (raw[i] == std::byte{0}) {
                utf16 = true;
                break;
            }
        }
    }
    if (!utf16) {
        std::string out(raw.size(), '\0');
        std::memcpy(out.data(), raw.data(), raw.size());
        return out;
    }
    std::string out;
    out.reserve((raw.size() - start) / 2U);
    for (std::size_t i = start; i + 1U < raw.size(); i += 2U) {
        const std::uint8_t b0 = std::to_integer<std::uint8_t>(raw[i]);
        const std::uint8_t b1 = std::to_integer<std::uint8_t>(raw[i + 1U]);
        const std::uint16_t u = big_endian
            ? static_cast<std::uint16_t>((static_cast<std::uint16_t>(b0) << 8U) | b1)
            : static_cast<std::uint16_t>(b0 | (static_cast<std::uint16_t>(b1) << 8U));
        if (u >= 0xd800U && u <= 0xdbffU && i + 3U < raw.size()) {
            const std::uint8_t c0 = std::to_integer<std::uint8_t>(raw[i + 2U]);
            const std::uint8_t c1 = std::to_integer<std::uint8_t>(raw[i + 3U]);
            const std::uint16_t lo = big_endian
                ? static_cast<std::uint16_t>((static_cast<std::uint16_t>(c0) << 8U) | c1)
                : static_cast<std::uint16_t>(c0 | (static_cast<std::uint16_t>(c1) << 8U));
            if (lo >= 0xdc00U && lo <= 0xdfffU) {
                const std::uint32_t cp = 0x10000U + ((static_cast<std::uint32_t>(u - 0xd800U) << 10U) |
                                                     static_cast<std::uint32_t>(lo - 0xdc00U));
                append_utf8(out, cp);
                i += 2U;
                continue;
            }
        }
        append_utf8(out, u);
    }
    return out;
}

[[nodiscard]] std::vector<std::byte> encode_ipc_cfstring(std::string_view utf8) {
    // Emit UTF-16LE with BOM (FF FE), matching CFStringGetBytes(kCFStringEncodingUnicode, externalRep=true).
    std::vector<std::byte> out{std::byte{0xff}, std::byte{0xfe}};
    if (utf8.size() > (out.max_size() - out.size()) / 2) return {};
    out.reserve(out.size() + utf8.size() * 2);
    std::size_t i = 0U;
    while (i < utf8.size()) {
        std::uint32_t cp = static_cast<unsigned char>(utf8[i]);
        if ((cp & 0x80U) == 0U) {
            ++i;
        } else if ((cp & 0xe0U) == 0xc0U && i + 1U < utf8.size()) {
            cp = ((cp & 0x1fU) << 6U) | (static_cast<unsigned char>(utf8[i + 1U]) & 0x3fU);
            i += 2U;
        } else if ((cp & 0xf0U) == 0xe0U && i + 2U < utf8.size()) {
            cp = ((cp & 0x0fU) << 12U) |
                 ((static_cast<unsigned char>(utf8[i + 1U]) & 0x3fU) << 6U) |
                 (static_cast<unsigned char>(utf8[i + 2U]) & 0x3fU);
            i += 3U;
        } else if ((cp & 0xf8U) == 0xf0U && i + 3U < utf8.size()) {
            cp = ((cp & 0x07U) << 18U) |
                 ((static_cast<unsigned char>(utf8[i + 1U]) & 0x3fU) << 12U) |
                 ((static_cast<unsigned char>(utf8[i + 2U]) & 0x3fU) << 6U) |
                 (static_cast<unsigned char>(utf8[i + 3U]) & 0x3fU);
            i += 4U;
        } else {
            ++i;
        }
        if (cp <= 0xffffU) {
            out.push_back(static_cast<std::byte>(cp & 0xffU));
            out.push_back(static_cast<std::byte>((cp >> 8U) & 0xffU));
        } else {
            cp -= 0x10000U;
            const std::uint16_t hi = static_cast<std::uint16_t>(0xd800U | (cp >> 10U));
            const std::uint16_t lo = static_cast<std::uint16_t>(0xdc00U | (cp & 0x3ffU));
            out.push_back(static_cast<std::byte>(hi & 0xffU));
            out.push_back(static_cast<std::byte>((hi >> 8U) & 0xffU));
            out.push_back(static_cast<std::byte>(lo & 0xffU));
            out.push_back(static_cast<std::byte>((lo >> 8U) & 0xffU));
        }
    }
    return out;
}

[[nodiscard]] std::optional<std::string> read_inline_utf8(
    std::span<const std::byte> msg, std::size_t len_off, std::size_t data_off, std::size_t* after_aligned = nullptr) {
    if (len_off + 4U > msg.size()) return std::nullopt;
    const std::uint32_t len = read_u32_le(msg, len_off);
    if (len > 0x200U || data_off > msg.size() || len > msg.size() - data_off) {
        return std::nullopt;
    }
    std::string out = decode_ipc_cfstring(msg.subspan(data_off, len));
    if (after_aligned != nullptr) {
        *after_aligned = data_off + ((static_cast<std::size_t>(len) + 3U) & ~std::size_t{3U});
    }
    return out;
}

void send_midi_simple_reply(
    MachContext& ctx,
    std::uint32_t reply_port,
    std::uint32_t req_id,
    std::uint32_t ret_code,
    std::span<const std::byte> extra = {}) {
    if (reply_port == 0U) return;
    std::vector<std::byte> reply(36U + extra.size(), std::byte{0});
    write_u32_le(reply, 0U, static_cast<std::uint32_t>(kMachMsgTypeMoveSendOnce) << 8U);
    write_u32_le(reply, 4U, static_cast<std::uint32_t>(reply.size()));
    write_u32_le(reply, 12U, reply_port);
    write_u32_le(reply, 20U, req_id + 100U);
    write_ndr(reply, 24U);
    write_u32_le(reply, 32U, ret_code);
    if (!extra.empty()) {
        std::copy(extra.begin(), extra.end(), reply.begin() + 36U);
    }
    (void)ctx.enqueue_host_reply(reply_port, std::move(reply));
}

void send_midi_u32_reply(MachContext& ctx, std::uint32_t reply_port, std::uint32_t req_id, std::uint32_t value) {
    std::array<std::byte, 4> extra{};
    write_u32_le(extra, 0U, value);
    send_midi_simple_reply(ctx, reply_port, req_id, kMidiErrSuccess, extra);
}

void send_midi_ool_reply(
    MachContext& ctx,
    std::uint32_t reply_port,
    std::uint32_t req_id,
    std::vector<std::byte> payload) {
    if (reply_port == 0U) return;
    std::vector<std::byte> reply(56U, std::byte{0});
    write_u32_le(reply, 0U, kMachMsgBitsComplex | (static_cast<std::uint32_t>(kMachMsgTypeMoveSendOnce) << 8U));
    write_u32_le(reply, 4U, 56U);
    write_u32_le(reply, 12U, reply_port);
    write_u32_le(reply, 20U, req_id + 100U);
    write_u32_le(reply, 24U, 1U); // msgh_descriptor_count = 1
    reply[0x24U] = std::byte{1};  // deallocate = true
    reply[0x25U] = std::byte{1};  // copy = MACH_MSG_VIRTUAL_COPY
    reply[0x26U] = std::byte{0};
    reply[0x27U] = std::byte{1};  // MACH_MSG_OOL_DESCRIPTOR
    const auto byte_count = static_cast<std::uint32_t>(payload.size());
    write_u32_le(reply, 0x28U, byte_count);
    write_ndr(reply, 0x2cU);
    write_u32_le(reply, 0x34U, byte_count);
    std::vector<MachMessageOolMemory> ools;
    if (!payload.empty()) {
        ools.push_back(MachMessageOolMemory{std::move(payload), 0x1cU, 0ULL, 1U});
    }
    (void)ctx.enqueue_ool_reply(reply_port, std::move(reply), std::move(ools));
}

[[nodiscard]] std::string xml_escape(std::string_view text) {
    std::string out;
    out.reserve(text.size() + 8U);
    for (char c : text) {
        switch (c) {
        case '&': out += "&amp;"; break;
        case '<': out += "&lt;"; break;
        case '>': out += "&gt;"; break;
        case '"': out += "&quot;"; break;
        case '\'': out += "&apos;"; break;
        default: out.push_back(c); break;
        }
    }
    return out;
}

[[nodiscard]] std::string base64_encode(std::span<const std::byte> data) {
    static constexpr char kTable[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((data.size() + 2U) / 3U) * 4U);
    for (std::size_t i = 0U; i < data.size(); i += 3U) {
        const std::uint32_t b0 = std::to_integer<std::uint8_t>(data[i]);
        const std::uint32_t b1 = (i + 1U < data.size()) ? std::to_integer<std::uint8_t>(data[i + 1U]) : 0U;
        const std::uint32_t b2 = (i + 2U < data.size()) ? std::to_integer<std::uint8_t>(data[i + 2U]) : 0U;
        const std::uint32_t triple = (b0 << 16U) | (b1 << 8U) | b2;
        out.push_back(kTable[(triple >> 18U) & 0x3fU]);
        out.push_back(kTable[(triple >> 12U) & 0x3fU]);
        out.push_back(i + 1U < data.size() ? kTable[(triple >> 6U) & 0x3fU] : '=');
        out.push_back(i + 2U < data.size() ? kTable[triple & 0x3fU] : '=');
    }
    return out;
}

enum class MidiObjectKind {
    device,
    entity,
    source,
    destination,
    client,
    input_port,
    output_port,
};

struct MidiObject {
    std::uint32_t ref{};
    MidiObjectKind kind{MidiObjectKind::client};
    std::uint32_t owner_ref{};
    std::int32_t unique_id{};
    std::int32_t protocol_id{1};
    bool is_virtual{false};
    std::unordered_map<std::string, std::int32_t> int_props;
    std::unordered_map<std::string, std::string> string_props;
    std::unordered_map<std::string, std::vector<std::byte>> data_props;
    std::unordered_map<std::string, std::vector<std::byte>> dict_props;

    [[nodiscard]] std::int32_t coremidi_type() const noexcept {
        switch (kind) {
        case MidiObjectKind::device: return kMidiObjectTypeDevice;
        case MidiObjectKind::entity: return kMidiObjectTypeEntity;
        case MidiObjectKind::source: return kMidiObjectTypeSource;
        case MidiObjectKind::destination: return kMidiObjectTypeDestination;
        default: return kMidiObjectTypeOther;
        }
    }
};

struct PortConnection {
    std::uint32_t input_port_ref{};
    std::uint32_t source_ref{};
    std::uint64_t conn_ref_con{};
};

struct RegisteredProcess {
    std::uint32_t pid{};
    std::uint32_t notify_port{};
    std::uint32_t client_in_port{};
    std::shared_ptr<PosixShmBacking> in_ring;
    std::shared_ptr<PosixShmBacking> out_ring;
};

struct RingPacket {
    std::uint32_t field0{};
    std::uint32_t field1{};
    std::uint64_t timestamp{};
    std::uint16_t protocol{1U};
    std::vector<std::byte> payload{};
};

[[nodiscard]] bool ring_read_bytes(
    PosixShmBacking& ring, std::uint32_t& pos, std::span<std::byte> out) noexcept {
    if (out.empty()) return true;
    const std::uint32_t write_pos = ring.load_u32(kMidiRingOffWritePos);
    if (write_pos >= kMidiRingCapacity || pos >= kMidiRingCapacity) return false;
    std::int32_t avail = static_cast<std::int32_t>(write_pos) - static_cast<std::int32_t>(pos);
    if (avail < 0) avail += static_cast<std::int32_t>(kMidiRingCapacity);
    if (static_cast<std::size_t>(avail) < out.size()) return false;

    const std::size_t first = std::min<std::size_t>(out.size(), static_cast<std::size_t>(kMidiRingCapacity - pos));
    if (!ring.read_bytes(kMidiRingHeaderSize + pos, out.first(first))) return false;
    pos += static_cast<std::uint32_t>(first);
    if (pos == kMidiRingCapacity) pos = 0U;
    const std::size_t rem = out.size() - first;
    if (rem > 0U) {
        if (!ring.read_bytes(kMidiRingHeaderSize, out.subspan(first, rem))) return false;
        pos += static_cast<std::uint32_t>(rem);
    }
    return true;
}

[[nodiscard]] bool ring_write_bytes(
    PosixShmBacking& ring, std::span<const std::byte> in) noexcept {
    if (in.empty()) return true;
    const std::uint32_t write_pos = ring.load_u32(kMidiRingOffWritePos);
    const std::uint32_t read_pos = ring.load_u32(kMidiRingOffReadPos);
    if (write_pos >= kMidiRingCapacity || read_pos >= kMidiRingCapacity) return false;
    std::int32_t used = static_cast<std::int32_t>(write_pos) - static_cast<std::int32_t>(read_pos);
    if (used < 0) used += static_cast<std::int32_t>(kMidiRingCapacity);
    if (static_cast<std::size_t>(used) + in.size() >= kMidiRingCapacity) return false;

    std::uint32_t pos = write_pos;
    const std::size_t first = std::min<std::size_t>(in.size(), static_cast<std::size_t>(kMidiRingCapacity - pos));
    if (!ring.write_bytes(kMidiRingHeaderSize + pos, in.first(first))) return false;
    pos += static_cast<std::uint32_t>(first);
    if (pos == kMidiRingCapacity) pos = 0U;
    const std::size_t rem = in.size() - first;
    if (rem > 0U) {
        if (!ring.write_bytes(kMidiRingHeaderSize, in.subspan(first, rem))) return false;
        pos += static_cast<std::uint32_t>(rem);
    }
    ring.store_u32(kMidiRingOffWritePos, pos);
    return true;
}

[[nodiscard]] std::vector<RingPacket> drain_client_out_ring(PosixShmBacking& ring) {
    std::vector<RingPacket> packets;
    for (;;) {
        const std::uint32_t pending = ring.load_u32(kMidiRingOffPacketCount);
        if (pending == 0U) {
            if (ring.exchange_u32(kMidiRingOffWakeupPending, 0U) != 0U &&
                ring.load_u32(kMidiRingOffPacketCount) != 0U) {
                continue;
            }
            break;
        }
        std::uint32_t pos = ring.load_u32(kMidiRingOffReadPos);
        std::array<std::byte, kMidiPacketHeaderSize> hdr{};
        if (!ring_read_bytes(ring, pos, hdr)) break;

        RingPacket pkt{};
        pkt.field0 = read_u32_le(hdr, 0U);
        pkt.field1 = read_u32_le(hdr, 4U);
        pkt.timestamp = read_u64_le(hdr, 8U);
        pkt.protocol = read_u16_le(hdr, 16U);
        const std::uint16_t byte_len = read_u16_le(hdr, 18U);
        if (byte_len >= kMidiRingCapacity - kMidiPacketHeaderSize) break;
        pkt.payload.resize(byte_len);
        // Commit the cursor only after consuming a complete record. A retry
        // must still see the header if the writer has not published the body.
        if (!ring_read_bytes(ring, pos, pkt.payload)) break;
        packets.push_back(std::move(pkt));
        ring.store_u32(kMidiRingOffReadPos, pos);
        (void)ring.fetch_add_u32(kMidiRingOffPacketCount, -1);
    }
    return packets;
}

void deliver_packet_to_client_ring(
    MachContext& ctx,
    RegisteredProcess& proc,
    std::uint32_t field0,
    std::uint32_t field1,
    std::uint64_t timestamp,
    std::uint16_t protocol,
    std::span<const std::byte> payload) {
    if (!proc.in_ring || proc.client_in_port == 0U) return;
    constexpr std::size_t max_payload = 0x3e8U;
    if (payload.size() > max_payload || !ctx.is_receive_port(proc.client_in_port)) return;
    std::array<std::byte, kMidiPacketHeaderSize + max_payload> record{};
    const auto hdr = std::span{record}.first(kMidiPacketHeaderSize);
    write_u32_le(hdr, 0U, field0);
    write_u32_le(hdr, 4U, field1);
    write_u64_le(hdr, 8U, timestamp);
    write_u16_le(hdr, 16U, protocol);
    write_u16_le(hdr, 18U, static_cast<std::uint16_t>(payload.size()));
    std::copy(payload.begin(), payload.end(), record.begin() + kMidiPacketHeaderSize);
    if (!ring_write_bytes(*proc.in_ring, std::span{record}.first(kMidiPacketHeaderSize + payload.size()))) return;
    (void)proc.in_ring->fetch_add_u32(kMidiRingOffPacketCount, 1);

    // Match ClientProcess::DeliverPacketsToClient wakeup gate: only enqueue a
    // Mach wakeup message when wakeup_pending transitions 0 -> 1.
    if (proc.in_ring->exchange_u32(kMidiRingOffWakeupPending, 1U) == 0U) {
        std::vector<std::byte> wakeup(0x24U, std::byte{0});
        write_u32_le(wakeup, 0U, 0x13U); // MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0)
        write_u32_le(wakeup, 4U, 0x24U);
        write_u32_le(wakeup, 12U, proc.client_in_port);
        write_u32_le(wakeup, 0x1cU, 1U); // msg_type = 1 (packets ready in ring)
        write_u32_le(wakeup, 0x20U, 0U); // payload_size = 0
        if (!ctx.enqueue_host_reply(proc.client_in_port, std::move(wakeup))) {
            proc.in_ring->store_u32(kMidiRingOffWakeupPending, 0U);
        }
    }
}

struct MidiServerState {
    std::shared_ptr<PosixShmRegistry> shm_registry;
    HostMidiSession* session{};
    std::mutex mutex;
    std::uint32_t next_ref{0x2001U};
    std::uint32_t next_unique_id{20001};
    RegisteredProcess process{};
    std::unordered_map<std::uint32_t, MidiObject> objects;
    std::vector<std::uint32_t> device_order;
    std::vector<std::uint32_t> source_order;
    std::vector<std::uint32_t> destination_order;
    std::vector<PortConnection> connections;

    MidiServerState(std::shared_ptr<PosixShmRegistry> shm, HostMidiSession* s)
        : shm_registry(std::move(shm)), session(s) {
        install_builtin_loopback_device();
    }

    void install_builtin_loopback_device() {
        MidiObject dev{};
        dev.ref = kHostMidiLoopbackDeviceRef;
        dev.kind = MidiObjectKind::device;
        dev.unique_id = 10001;
        dev.protocol_id = 1;
        dev.string_props["name"] = "mac-os-arm Virtual MIDI";
        dev.string_props["displayName"] = "mac-os-arm Virtual MIDI";
        dev.string_props["manufacturer"] = "mac-os-arm";
        dev.string_props["model"] = "Virtual Loopback";
        dev.string_props["driverOwner"] = "com.apple.macosarm.midi";
        dev.int_props["uniqueID"] = dev.unique_id;
        dev.int_props["offline"] = 0;
        dev.int_props["private"] = 0;
        dev.int_props["protocolID"] = 1;
        objects[dev.ref] = std::move(dev);
        device_order.push_back(kHostMidiLoopbackDeviceRef);

        MidiObject ent{};
        ent.ref = kHostMidiLoopbackEntityRef;
        ent.kind = MidiObjectKind::entity;
        ent.owner_ref = kHostMidiLoopbackDeviceRef;
        ent.unique_id = 10002;
        ent.protocol_id = 1;
        ent.string_props["name"] = "Loopback Bus 1";
        ent.string_props["displayName"] = "Loopback Bus 1";
        ent.int_props["uniqueID"] = ent.unique_id;
        ent.int_props["offline"] = 0;
        ent.int_props["private"] = 0;
        ent.int_props["protocolID"] = 1;
        objects[ent.ref] = std::move(ent);

        MidiObject src{};
        src.ref = kHostMidiLoopbackSourceRef;
        src.kind = MidiObjectKind::source;
        src.owner_ref = kHostMidiLoopbackEntityRef;
        src.unique_id = 10003;
        src.protocol_id = 1;
        src.string_props["name"] = "Loopback Out 1";
        src.string_props["displayName"] = "mac-os-arm Virtual MIDI Loopback Out 1";
        src.string_props["manufacturer"] = "mac-os-arm";
        src.string_props["model"] = "Virtual Loopback";
        src.int_props["uniqueID"] = src.unique_id;
        src.int_props["offline"] = 0;
        src.int_props["private"] = 0;
        src.int_props["protocolID"] = 1;
        objects[src.ref] = std::move(src);
        source_order.push_back(kHostMidiLoopbackSourceRef);

        MidiObject dst{};
        dst.ref = kHostMidiLoopbackDestinationRef;
        dst.kind = MidiObjectKind::destination;
        dst.owner_ref = kHostMidiLoopbackEntityRef;
        dst.unique_id = 10004;
        dst.protocol_id = 1;
        dst.string_props["name"] = "Loopback In 1";
        dst.string_props["displayName"] = "mac-os-arm Virtual MIDI Loopback In 1";
        dst.string_props["manufacturer"] = "mac-os-arm";
        dst.string_props["model"] = "Virtual Loopback";
        dst.int_props["uniqueID"] = dst.unique_id;
        dst.int_props["offline"] = 0;
        dst.int_props["private"] = 0;
        dst.int_props["protocolID"] = 1;
        objects[dst.ref] = std::move(dst);
        destination_order.push_back(kHostMidiLoopbackDestinationRef);
    }

    [[nodiscard]] const MidiObject* find_unique_id(std::int32_t uid) const noexcept {
        for (const auto& entry : objects) if (entry.second.unique_id == uid) return &entry.second;
        return nullptr;
    }

    [[nodiscard]] std::uint32_t create_object(
        MidiObjectKind kind, std::uint32_t owner_ref, std::string name, std::int32_t protocol_id, bool is_virtual) {
        MidiObject obj{};
        obj.ref = next_ref++;
        obj.kind = kind;
        obj.owner_ref = owner_ref;
        do {
            obj.unique_id = static_cast<std::int32_t>(next_unique_id++);
        } while (!obj.unique_id || find_unique_id(obj.unique_id));
        obj.protocol_id = protocol_id > 0 ? protocol_id : 1;
        obj.is_virtual = is_virtual;
        obj.string_props["name"] = name;
        obj.string_props["displayName"] = name;
        obj.int_props["uniqueID"] = obj.unique_id;
        obj.int_props["offline"] = 0;
        obj.int_props["private"] = 0;
        obj.int_props["protocolID"] = obj.protocol_id;
        const std::uint32_t ref = obj.ref;
        objects[ref] = std::move(obj);
        if (kind == MidiObjectKind::source) source_order.push_back(ref);
        if (kind == MidiObjectKind::destination) destination_order.push_back(ref);
        return ref;
    }

    void remove_object(std::uint32_t ref) {
        std::erase(source_order, ref);
        std::erase(destination_order, ref);
        std::erase(device_order, ref);
        std::erase_if(connections, [ref](const PortConnection& c) {
            return c.input_port_ref == ref || c.source_ref == ref;
        });
        objects.erase(ref);
    }

    [[nodiscard]] std::vector<std::byte> serialize_object_tree(bool swap_bytes) const {
        std::vector<std::uint32_t> words;
        const auto emit = [&](std::uint32_t w) { words.push_back(w); };

        // 1. Devices + per-device children (entities -> entity sources, entity destinations)
        emit(static_cast<std::uint32_t>(device_order.size()));
        for (std::uint32_t dev_ref : device_order) emit(dev_ref);
        for (std::uint32_t dev_ref : device_order) {
            std::vector<std::uint32_t> entities;
            for (const auto& [ref, obj] : objects) {
                if (obj.kind == MidiObjectKind::entity && obj.owner_ref == dev_ref) {
                    entities.push_back(ref);
                }
            }
            std::sort(entities.begin(), entities.end());
            emit(static_cast<std::uint32_t>(entities.size()));
            for (std::uint32_t ent_ref : entities) emit(ent_ref);
            for (std::uint32_t ent_ref : entities) {
                std::vector<std::uint32_t> ent_srcs;
                std::vector<std::uint32_t> ent_dsts;
                for (std::uint32_t s : source_order) {
                    if (const auto it = objects.find(s); it != objects.end() && it->second.owner_ref == ent_ref) {
                        ent_srcs.push_back(s);
                    }
                }
                for (std::uint32_t d : destination_order) {
                    if (const auto it = objects.find(d); it != objects.end() && it->second.owner_ref == ent_ref) {
                        ent_dsts.push_back(d);
                    }
                }
                emit(static_cast<std::uint32_t>(ent_srcs.size()));
                for (std::uint32_t s : ent_srcs) emit(s);
                emit(static_cast<std::uint32_t>(ent_dsts.size()));
                for (std::uint32_t d : ent_dsts) emit(d);
            }
        }

        // 2. All sources (entity sources + virtual sources)
        emit(static_cast<std::uint32_t>(source_order.size()));
        for (std::uint32_t s : source_order) emit(s);

        // 3. All destinations (entity destinations + virtual destinations)
        emit(static_cast<std::uint32_t>(destination_order.size()));
        for (std::uint32_t d : destination_order) emit(d);

        // 4. External devices (0)
        emit(0U);

        std::vector<std::byte> out(words.size() * 4U, std::byte{0});
        for (std::size_t i = 0U; i < words.size(); ++i) {
            write_u32_le(out, i * 4U, swap_bytes ? bswap32(words[i]) : words[i]);
        }
        return out;
    }

    [[nodiscard]] std::vector<std::byte> serialize_properties_xml(const MidiObject& obj) const {
        std::string xml;
        xml += "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";
        xml += "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
               "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n";
        xml += "<plist version=\"1.0\">\n<dict>\n";
        for (const auto& [k, v] : obj.string_props) {
            xml += "  <key>" + xml_escape(k) + "</key>\n";
            xml += "  <string>" + xml_escape(v) + "</string>\n";
        }
        for (const auto& [k, v] : obj.int_props) {
            xml += "  <key>" + xml_escape(k) + "</key>\n";
            xml += "  <integer>" + std::to_string(v) + "</integer>\n";
        }
        for (const auto& [k, v] : obj.data_props) {
            xml += "  <key>" + xml_escape(k) + "</key>\n";
            xml += "  <data>" + base64_encode(v) + "</data>\n";
        }
        xml += "</dict>\n</plist>\n";
        std::vector<std::byte> bytes(xml.size());
        std::memcpy(bytes.data(), xml.data(), xml.size());
        return bytes;
    }
};

} // namespace

void install_host_midi_server(
    MachContext& context,
    std::shared_ptr<PosixShmRegistry> shm_registry,
    HostMidiSession& session) {
    if (context.lookup_host_service(kHostMidiServerServiceName)) return;
    if (!shm_registry) {
        shm_registry = std::make_shared<PosixShmRegistry>();
    }
    auto state = std::make_shared<MidiServerState>(std::move(shm_registry), &session);

    // 1. Control-plane MIG server ("com.apple.midiserver", subsystem 8000..8051).
    (void)context.register_host_service(
        std::string(kHostMidiServerServiceName),
        [state](MachContext& ctx, const MachContext::HostMachRequest& req) -> std::uint32_t {
            const std::uint32_t id = req.message_id;
            if (id < kMidiMigBase || id >= kMidiMigBase + kMidiMigCount) {
                send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrMigBadId);
                return kMachMsgSuccess;
            }
            const std::uint32_t op = id - kMidiMigBase;
            std::lock_guard<std::mutex> lock(state->mutex);

            switch (op) {
            case 0U: { // RegisterProcess (8000): 2 port descriptors: notify_port (+0x1c), client_in_port (+0x28)
                if (!req.complex || req.bytes.size() < 0x34U) {
                    send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrMigBadArgs);
                    return kMachMsgSuccess;
                }
                const std::uint32_t notify_port = read_u32_le(req.bytes, 0x1cU);
                const std::uint32_t client_in_port = read_u32_le(req.bytes, 0x28U);
                const std::uint32_t pid = ctx.process_id();
                state->process.pid = pid;
                state->process.notify_port = notify_port;
                state->process.client_in_port = client_in_port;
                const std::string in_name = "Apple MIDI in " + std::to_string(pid);
                const std::string out_name = "Apple MIDI out " + std::to_string(pid);
                state->process.in_ring = state->shm_registry->create_or_reset_host(in_name, kMidiRingTotalSize);
                state->process.out_ring = state->shm_registry->create_or_reset_host(out_name, kMidiRingTotalSize);
                state->process.in_ring->store_u32(kMidiRingOffClientToken, pid);
                state->process.out_ring->store_u32(kMidiRingOffClientToken, pid);
                send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrSuccess);
                return kMachMsgSuccess;
            }
            case 1U: // AcknowledgeNotifications (8001)
            case 24U: // FlushOutput (8024)
            case 25U: { // Restart (8025)
                send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrSuccess);
                return kMachMsgSuccess;
            }
            case 2U: { // ClientCreate (8002)
                const auto name = read_inline_utf8(req.bytes, 0x20U, 0x24U);
                if (!name) {
                    send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrMigBadArgs);
                    return kMachMsgSuccess;
                }
                const std::uint32_t ref = state->create_object(MidiObjectKind::client, 0U, *name, 1, false);
                send_midi_u32_reply(ctx, req.reply_port, id, ref);
                return kMachMsgSuccess;
            }
            case 3U: { // ClientDispose (8003)
                const std::uint32_t client_ref = read_u32_le(req.bytes, 0x20U);
                const auto client = state->objects.find(client_ref);
                if (client == state->objects.end() || client->second.kind != MidiObjectKind::client) {
                    send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrInvalidClient);
                    return kMachMsgSuccess;
                }
                std::vector<std::uint32_t> owned;
                for (const auto& [ref, obj] : state->objects) {
                    if (obj.owner_ref == client_ref) owned.push_back(ref);
                }
                for (std::uint32_t child : owned) state->remove_object(child);
                state->remove_object(client_ref);
                send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrSuccess);
                return kMachMsgSuccess;
            }
            case 4U: { // InputPortCreate (8004)
                const std::uint32_t client_ref = read_u32_le(req.bytes, 0x20U);
                std::size_t proto_off = 0U;
                const auto name = read_inline_utf8(req.bytes, 0x24U, 0x28U, &proto_off);
                if (!name || proto_off + 4U > req.bytes.size()) {
                    send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrMigBadArgs);
                    return kMachMsgSuccess;
                }
                const auto cit = state->objects.find(client_ref);
                if (cit == state->objects.end() || cit->second.kind != MidiObjectKind::client) {
                    send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrInvalidClient);
                    return kMachMsgSuccess;
                }
                const auto protocol_id = static_cast<std::int32_t>(read_u32_le(req.bytes, proto_off));
                const std::uint32_t ref = state->create_object(
                    MidiObjectKind::input_port, client_ref, *name, protocol_id, false);
                send_midi_u32_reply(ctx, req.reply_port, id, ref);
                return kMachMsgSuccess;
            }
            case 5U: { // OutputPortCreate (8005)
                const std::uint32_t client_ref = read_u32_le(req.bytes, 0x20U);
                const auto name = read_inline_utf8(req.bytes, 0x24U, 0x28U);
                if (!name) {
                    send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrMigBadArgs);
                    return kMachMsgSuccess;
                }
                const auto cit = state->objects.find(client_ref);
                if (cit == state->objects.end() || cit->second.kind != MidiObjectKind::client) {
                    send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrInvalidClient);
                    return kMachMsgSuccess;
                }
                const std::uint32_t ref = state->create_object(
                    MidiObjectKind::output_port, client_ref, *name, 1, false);
                send_midi_u32_reply(ctx, req.reply_port, id, ref);
                return kMachMsgSuccess;
            }
            case 6U: { // PortDispose (8006)
                const std::uint32_t port_ref = read_u32_le(req.bytes, 0x20U);
                const auto pit = state->objects.find(port_ref);
                if (pit == state->objects.end() ||
                    (pit->second.kind != MidiObjectKind::input_port &&
                     pit->second.kind != MidiObjectKind::output_port)) {
                    send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrInvalidPort);
                    return kMachMsgSuccess;
                }
                state->remove_object(port_ref);
                send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrSuccess);
                return kMachMsgSuccess;
            }
            case 7U: { // PortConnectSource (8007)
                if (req.bytes.size() < 0x30U) {
                    send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrMigBadArgs);
                    return kMachMsgSuccess;
                }
                const std::uint32_t port_ref = read_u32_le(req.bytes, 0x20U);
                const std::uint32_t source_ref = read_u32_le(req.bytes, 0x24U);
                const std::uint64_t conn_ref_con = read_u64_le(req.bytes, 0x28U);
                const auto pit = state->objects.find(port_ref);
                const auto sit = state->objects.find(source_ref);
                if (pit == state->objects.end() || pit->second.kind != MidiObjectKind::input_port) {
                    send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrInvalidPort);
                    return kMachMsgSuccess;
                }
                if (sit == state->objects.end() || sit->second.kind != MidiObjectKind::source) {
                    send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrWrongEndpoint);
                    return kMachMsgSuccess;
                }
                bool updated = false;
                for (auto& conn : state->connections) {
                    if (conn.input_port_ref == port_ref && conn.source_ref == source_ref) {
                        conn.conn_ref_con = conn_ref_con;
                        updated = true;
                        break;
                    }
                }
                if (!updated) {
                    state->connections.push_back(PortConnection{port_ref, source_ref, conn_ref_con});
                }
                send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrSuccess);
                return kMachMsgSuccess;
            }
            case 8U: { // PortDisconnectSource (8008)
                const std::uint32_t port_ref = read_u32_le(req.bytes, 0x20U);
                const std::uint32_t source_ref = read_u32_le(req.bytes, 0x24U);
                const auto port = state->objects.find(port_ref), source = state->objects.find(source_ref);
                std::uint32_t result = kMidiErrSuccess;
                if (port == state->objects.end() || port->second.kind != MidiObjectKind::input_port) result = kMidiErrInvalidPort;
                else if (source == state->objects.end()) result = kMidiErrUnknownEndpoint;
                else if (source->second.kind != MidiObjectKind::source) result = kMidiErrWrongEndpoint;
                else if (!std::erase_if(state->connections, [&](const PortConnection& c) {
                    return c.input_port_ref == port_ref && c.source_ref == source_ref;
                })) result = kMidiErrNoConnection;
                send_midi_simple_reply(ctx, req.reply_port, id, result);
                return kMachMsgSuccess;
            }
            case 9U: { // GetObjectTree (8009)
                const bool swap_bytes = read_u32_le(req.bytes, 0x20U) != 0U;
                send_midi_ool_reply(ctx, req.reply_port, id, state->serialize_object_tree(swap_bytes));
                return kMachMsgSuccess;
            }
            case 10U: { // DestinationCreate (8010)
                const std::uint32_t client_ref = read_u32_le(req.bytes, 0x20U);
                std::size_t proto_off = 0U;
                const auto name = read_inline_utf8(req.bytes, 0x24U, 0x28U, &proto_off);
                if (!name || proto_off + 4U > req.bytes.size()) {
                    send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrMigBadArgs);
                    return kMachMsgSuccess;
                }
                const auto cit = state->objects.find(client_ref);
                if (cit == state->objects.end() || cit->second.kind != MidiObjectKind::client) {
                    send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrInvalidClient);
                    return kMachMsgSuccess;
                }
                const auto protocol_id = static_cast<std::int32_t>(read_u32_le(req.bytes, proto_off));
                const std::uint32_t ref = state->create_object(
                    MidiObjectKind::destination, client_ref, *name, protocol_id, true);
                send_midi_u32_reply(ctx, req.reply_port, id, ref);
                return kMachMsgSuccess;
            }
            case 11U: { // SourceCreate (8011)
                const std::uint32_t client_ref = read_u32_le(req.bytes, 0x20U);
                std::size_t proto_off = 0U;
                const auto name = read_inline_utf8(req.bytes, 0x24U, 0x28U, &proto_off);
                if (!name || proto_off + 4U > req.bytes.size()) {
                    send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrMigBadArgs);
                    return kMachMsgSuccess;
                }
                const auto cit = state->objects.find(client_ref);
                if (cit == state->objects.end() || cit->second.kind != MidiObjectKind::client) {
                    send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrInvalidClient);
                    return kMachMsgSuccess;
                }
                const auto protocol_id = static_cast<std::int32_t>(read_u32_le(req.bytes, proto_off));
                const std::uint32_t ref = state->create_object(
                    MidiObjectKind::source, client_ref, *name, protocol_id, true);
                send_midi_u32_reply(ctx, req.reply_port, id, ref);
                return kMachMsgSuccess;
            }
            case 12U: { // EndpointDispose (8012)
                const std::uint32_t ep_ref = read_u32_le(req.bytes, 0x20U);
                const auto it = state->objects.find(ep_ref);
                if (it == state->objects.end() || !it->second.is_virtual) {
                    send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrObjectNotFound);
                    return kMachMsgSuccess;
                }
                state->remove_object(ep_ref);
                send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrSuccess);
                return kMachMsgSuccess;
            }
            case 13U: { // ObjectGetIntegerProperty (8013)
                const std::uint32_t obj_ref = read_u32_le(req.bytes, 0x20U);
                const auto prop = read_inline_utf8(req.bytes, 0x24U, 0x28U);
                if (!prop) {
                    send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrMigBadArgs);
                    return kMachMsgSuccess;
                }
                const auto it = state->objects.find(obj_ref);
                if (it == state->objects.end()) {
                    send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrObjectNotFound);
                    return kMachMsgSuccess;
                }
                const auto pit = it->second.int_props.find(*prop);
                if (pit == it->second.int_props.end()) {
                    send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrUnknownProperty);
                    return kMachMsgSuccess;
                }
                send_midi_u32_reply(ctx, req.reply_port, id, static_cast<std::uint32_t>(pit->second));
                return kMachMsgSuccess;
            }
            case 14U: { // ObjectSetIntegerProperty (8014)
                const std::uint32_t obj_ref = read_u32_le(req.bytes, 0x20U);
                std::size_t val_off = 0U;
                const auto prop = read_inline_utf8(req.bytes, 0x24U, 0x28U, &val_off);
                if (!prop || val_off + 4U > req.bytes.size()) {
                    send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrMigBadArgs);
                    return kMachMsgSuccess;
                }
                const auto it = state->objects.find(obj_ref);
                if (it == state->objects.end()) {
                    send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrObjectNotFound);
                    return kMachMsgSuccess;
                }
                const auto val = static_cast<std::int32_t>(read_u32_le(req.bytes, val_off));
                if (*prop == "uniqueID") {
                    const auto* existing = state->find_unique_id(val);
                    if (!val || (existing && existing->ref != obj_ref)) {
                        send_midi_simple_reply(ctx, req.reply_port, id, val ? kMidiErrIdNotUnique : kMidiErrParam);
                        return kMachMsgSuccess;
                    }
                }
                it->second.int_props[*prop] = val;
                if (*prop == "uniqueID") it->second.unique_id = val;
                if (*prop == "protocolID") it->second.protocol_id = val;
                send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrSuccess);
                return kMachMsgSuccess;
            }
            case 15U: { // ObjectGetStringProperty (8015)
                const std::uint32_t obj_ref = read_u32_le(req.bytes, 0x20U);
                const auto prop = read_inline_utf8(req.bytes, 0x24U, 0x28U);
                if (!prop) {
                    send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrMigBadArgs);
                    return kMachMsgSuccess;
                }
                const auto it = state->objects.find(obj_ref);
                if (it == state->objects.end()) {
                    send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrObjectNotFound);
                    return kMachMsgSuccess;
                }
                const auto pit = it->second.string_props.find(*prop);
                if (pit == it->second.string_props.end()) {
                    send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrUnknownProperty);
                    return kMachMsgSuccess;
                }
                send_midi_ool_reply(ctx, req.reply_port, id, encode_ipc_cfstring(pit->second));
                return kMachMsgSuccess;
            }
            case 16U: { // ObjectSetStringProperty (8016)
                if (!req.complex || req.bytes.size() < 0x3cU) {
                    send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrMigBadArgs);
                    return kMachMsgSuccess;
                }
                const std::uint32_t obj_ref = read_u32_le(req.bytes, 0x34U);
                const auto prop = read_inline_utf8(req.bytes, 0x38U, 0x3cU);
                if (!prop) {
                    send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrMigBadArgs);
                    return kMachMsgSuccess;
                }
                const auto it = state->objects.find(obj_ref);
                if (it == state->objects.end()) {
                    send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrObjectNotFound);
                    return kMachMsgSuccess;
                }
                std::string value;
                if (!req.out_of_line_memory.empty() && !req.out_of_line_memory[0].bytes.empty()) {
                    value = decode_ipc_cfstring(req.out_of_line_memory[0].bytes);
                }
                it->second.string_props[*prop] = std::move(value);
                send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrSuccess);
                return kMachMsgSuccess;
            }
            case 17U: { // ObjectGetDataProperty (8017)
                const std::uint32_t obj_ref = read_u32_le(req.bytes, 0x20U);
                const auto prop = read_inline_utf8(req.bytes, 0x24U, 0x28U);
                if (!prop) {
                    send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrMigBadArgs);
                    return kMachMsgSuccess;
                }
                const auto it = state->objects.find(obj_ref);
                if (it == state->objects.end()) {
                    send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrObjectNotFound);
                    return kMachMsgSuccess;
                }
                const auto pit = it->second.data_props.find(*prop);
                if (pit == it->second.data_props.end()) {
                    send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrUnknownProperty);
                    return kMachMsgSuccess;
                }
                send_midi_ool_reply(ctx, req.reply_port, id, pit->second);
                return kMachMsgSuccess;
            }
            case 18U: { // ObjectSetDataProperty (8018)
                if (!req.complex || req.bytes.size() < 0x3cU) {
                    send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrMigBadArgs);
                    return kMachMsgSuccess;
                }
                const std::uint32_t obj_ref = read_u32_le(req.bytes, 0x34U);
                const auto prop = read_inline_utf8(req.bytes, 0x38U, 0x3cU);
                if (!prop) {
                    send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrMigBadArgs);
                    return kMachMsgSuccess;
                }
                const auto it = state->objects.find(obj_ref);
                if (it == state->objects.end()) {
                    send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrObjectNotFound);
                    return kMachMsgSuccess;
                }
                std::vector<std::byte> value;
                if (!req.out_of_line_memory.empty()) {
                    value = req.out_of_line_memory[0].bytes;
                }
                it->second.data_props[*prop] = std::move(value);
                send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrSuccess);
                return kMachMsgSuccess;
            }
            case 19U: { // ObjectGetDictionaryProperty (8019)
                const std::uint32_t obj_ref = read_u32_le(req.bytes, 0x20U);
                const auto prop = read_inline_utf8(req.bytes, 0x24U, 0x28U);
                if (!prop) {
                    send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrMigBadArgs);
                    return kMachMsgSuccess;
                }
                const auto it = state->objects.find(obj_ref);
                if (it == state->objects.end()) {
                    send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrObjectNotFound);
                    return kMachMsgSuccess;
                }
                const auto pit = it->second.dict_props.find(*prop);
                if (pit == it->second.dict_props.end()) {
                    send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrUnknownProperty);
                    return kMachMsgSuccess;
                }
                send_midi_ool_reply(ctx, req.reply_port, id, pit->second);
                return kMachMsgSuccess;
            }
            case 20U: { // ObjectSetDictionaryProperty (8020)
                if (!req.complex || req.bytes.size() < 0x3cU) {
                    send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrMigBadArgs);
                    return kMachMsgSuccess;
                }
                const std::uint32_t obj_ref = read_u32_le(req.bytes, 0x34U);
                const auto prop = read_inline_utf8(req.bytes, 0x38U, 0x3cU);
                if (!prop) {
                    send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrMigBadArgs);
                    return kMachMsgSuccess;
                }
                const auto it = state->objects.find(obj_ref);
                if (it == state->objects.end()) {
                    send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrObjectNotFound);
                    return kMachMsgSuccess;
                }
                std::vector<std::byte> value;
                if (!req.out_of_line_memory.empty()) {
                    value = req.out_of_line_memory[0].bytes;
                }
                it->second.dict_props[*prop] = std::move(value);
                send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrSuccess);
                return kMachMsgSuccess;
            }
            case 21U: { // ObjectGetProperties (8021)
                const std::uint32_t obj_ref = read_u32_le(req.bytes, 0x20U);
                const auto it = state->objects.find(obj_ref);
                if (it == state->objects.end()) {
                    send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrObjectNotFound);
                    return kMachMsgSuccess;
                }
                send_midi_ool_reply(ctx, req.reply_port, id, state->serialize_properties_xml(it->second));
                return kMachMsgSuccess;
            }
            case 22U: { // ObjectRemoveProperty (8022)
                const std::uint32_t obj_ref = read_u32_le(req.bytes, 0x20U);
                const auto prop = read_inline_utf8(req.bytes, 0x24U, 0x28U);
                if (!prop) {
                    send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrMigBadArgs);
                    return kMachMsgSuccess;
                }
                const auto it = state->objects.find(obj_ref);
                if (it == state->objects.end()) {
                    send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrObjectNotFound);
                    return kMachMsgSuccess;
                }
                if (*prop == "uniqueID") {
                    send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrParam);
                    return kMachMsgSuccess;
                }
                const std::size_t removed = it->second.int_props.erase(*prop) +
                                            it->second.string_props.erase(*prop) +
                                            it->second.data_props.erase(*prop) +
                                            it->second.dict_props.erase(*prop);
                send_midi_simple_reply(ctx, req.reply_port, id, removed > 0U ? kMidiErrSuccess : kMidiErrUnknownProperty);
                return kMachMsgSuccess;
            }
            case 23U: { // ObjectFindByUniqueID (8023)
                const auto uid = static_cast<std::int32_t>(read_u32_le(req.bytes, 0x20U));
                if (const auto* obj = state->find_unique_id(uid)) {
                    std::array<std::byte, 8> extra{};
                    write_u32_le(extra, 0U, obj->ref);
                    write_u32_le(extra, 4U, static_cast<std::uint32_t>(obj->coremidi_type()));
                    send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrSuccess, extra);
                    return kMachMsgSuccess;
                }
                send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrObjectNotFound);
                return kMachMsgSuccess;
            }
            default: {
                send_midi_simple_reply(ctx, req.reply_port, id, kMidiErrParam);
                return kMachMsgSuccess;
            }
            }
        });

    // 2. Real-time MIDI IO ring-buffer wakeup router ("com.apple.midiserver.io").
    (void)context.register_host_service(
        std::string(kHostMidiServerIoServiceName),
        [state](MachContext& ctx, const MachContext::HostMachRequest& req) -> std::uint32_t {
            if (req.bytes.size() < 0x24U) return kMachMsgSuccess;
            const std::uint32_t msg_type = read_u32_le(req.bytes, 0x1cU);
            if (msg_type != 1U) return kMachMsgSuccess;

            std::lock_guard<std::mutex> lock(state->mutex);
            if (!state->process.out_ring) return kMachMsgSuccess;
            const auto packets = drain_client_out_ring(*state->process.out_ring);
            for (const auto& pkt : packets) {
                const auto endpoint = state->objects.find(pkt.field1);
                if (endpoint == state->objects.end()) continue;
                if (pkt.field0) {
                    const auto port = state->objects.find(pkt.field0);
                    if (port == state->objects.end() || port->second.kind != MidiObjectKind::output_port ||
                        endpoint->second.kind != MidiObjectKind::destination) continue;
                } else if (!endpoint->second.is_virtual || endpoint->second.kind != MidiObjectKind::source) continue;
                HostMidiEvent ev{};
                ev.port_ref = pkt.field0;
                ev.endpoint_ref = pkt.field1;
                ev.timestamp = pkt.timestamp;
                ev.protocol = pkt.protocol;
                const std::size_t word_count = pkt.payload.size() / 4U;
                ev.words.reserve(word_count);
                for (std::size_t i = 0U; i < word_count; ++i) {
                    ev.words.push_back(read_u32_le(pkt.payload, i * 4U));
                }
                if (state->session != nullptr) {
                    state->session->record_event(std::move(ev));
                }

                if (pkt.field0 != 0U) {
                    // MIDISend / MIDISendEventList -> destination endpoint pkt.field1.
                    const std::uint32_t dest_ref = pkt.field1;
                    const auto dit = state->objects.find(dest_ref);
                    if (dit != state->objects.end() && dit->second.kind == MidiObjectKind::destination) {
                        if (dit->second.is_virtual) {
                            // Virtual destination receiver registered as (dest_ref, dest_ref).
                            deliver_packet_to_client_ring(
                                ctx, state->process, dest_ref, dest_ref, pkt.timestamp, pkt.protocol, pkt.payload);
                        } else if (dest_ref == kHostMidiLoopbackDestinationRef) {
                            // Built-in virtual loopback: route Loopback In -> Loopback Out -> connected input ports.
                            for (const auto& conn : state->connections) {
                                if (conn.source_ref == kHostMidiLoopbackSourceRef) {
                                    deliver_packet_to_client_ring(
                                        ctx, state->process, conn.input_port_ref, kHostMidiLoopbackSourceRef,
                                        pkt.timestamp, pkt.protocol, pkt.payload);
                                }
                            }
                        }
                    }
                } else {
                    // MIDIReceived / MIDIReceivedEventList -> virtual source pkt.field1.
                    const std::uint32_t src_ref = pkt.field1;
                    for (const auto& conn : state->connections) {
                        if (conn.source_ref == src_ref) {
                            deliver_packet_to_client_ring(
                                ctx, state->process, conn.input_port_ref, src_ref,
                                pkt.timestamp, pkt.protocol, pkt.payload);
                        }
                    }
                }
            }
            return kMachMsgSuccess;
        });
}

} // namespace macosarm
