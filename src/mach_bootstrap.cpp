#include "macosarm/mach_bootstrap.hpp"
#include "macosarm/darwin_iokit.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace macosarm {
namespace {

constexpr std::uint32_t kXpcMagicV5 = 0x40585043U;        // "CPX@"
constexpr std::uint32_t kXpcMagicLegacy = 0x42133742U;    // legacy XPC
constexpr std::uint32_t kXpcVersion5 = 5U;

constexpr std::uint32_t kXpcMessageIdReply = 0x20000000U;
constexpr std::uint32_t kMigBootstrapLookUp = 402U;
constexpr std::uint32_t kMigBootstrapLookUp2 = 404U;
constexpr std::uint32_t kBootstrapUnknownService = 1102U;
constexpr std::uint32_t kXpcRoutineBootstrapLookUp = 207U; // 0xcf

constexpr std::array<std::byte, 8> kLittleEndianNdr{
    std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0},
    std::byte{1}, std::byte{0}, std::byte{0}, std::byte{0},
};

[[nodiscard]] std::uint32_t read_u32(std::span<const std::byte> data, std::size_t offset) noexcept {
    return static_cast<std::uint32_t>(std::to_integer<unsigned char>(data[offset])) |
        (static_cast<std::uint32_t>(std::to_integer<unsigned char>(data[offset + 1])) << 8U) |
        (static_cast<std::uint32_t>(std::to_integer<unsigned char>(data[offset + 2])) << 16U) |
        (static_cast<std::uint32_t>(std::to_integer<unsigned char>(data[offset + 3])) << 24U);
}

[[nodiscard]] std::uint64_t read_u64(std::span<const std::byte> data, std::size_t offset) noexcept {
    return static_cast<std::uint64_t>(read_u32(data, offset)) |
        (static_cast<std::uint64_t>(read_u32(data, offset + 4)) << 32U);
}

void append_u32(std::vector<std::byte>& out, std::uint32_t value) {
    out.push_back(static_cast<std::byte>(value & 0xffU));
    out.push_back(static_cast<std::byte>((value >> 8U) & 0xffU));
    out.push_back(static_cast<std::byte>((value >> 16U) & 0xffU));
    out.push_back(static_cast<std::byte>((value >> 24U) & 0xffU));
}

void append_u64(std::vector<std::byte>& out, std::uint64_t value) {
    append_u32(out, static_cast<std::uint32_t>(value));
    append_u32(out, static_cast<std::uint32_t>(value >> 32U));
}

void write_u32(std::vector<std::byte>& out, std::size_t offset, std::uint32_t value) noexcept {
    out[offset] = static_cast<std::byte>(value & 0xffU);
    out[offset + 1] = static_cast<std::byte>((value >> 8U) & 0xffU);
    out[offset + 2] = static_cast<std::byte>((value >> 16U) & 0xffU);
    out[offset + 3] = static_cast<std::byte>((value >> 24U) & 0xffU);
}

void pad_to_4(std::vector<std::byte>& out) {
    while ((out.size() & 3U) != 0U) out.push_back(std::byte{0});
}

[[nodiscard]] std::size_t align4(std::size_t value) noexcept {
    return (value + 3U) & ~std::size_t{3U};
}

// Skip Mach message header and any complex descriptors to locate the inline body.
[[nodiscard]] std::optional<std::size_t> mach_inline_body_offset(
    std::span<const std::byte> bytes, bool complex) noexcept {
    if (bytes.size() < kMachMsgHeaderSize) return std::nullopt;
    std::size_t offset = kMachMsgHeaderSize;
    if (!complex) return offset;
    if (bytes.size() - offset < 4U) return std::nullopt;
    const auto descriptor_count = read_u32(bytes, offset);
    offset += 4U;
    for (std::uint32_t i = 0; i < descriptor_count; ++i) {
        if (bytes.size() - offset < 12U) return std::nullopt;
        const auto type = std::to_integer<std::uint32_t>(bytes[offset + 11U]);
        const std::size_t desc_size = type == 0U ? 12U : 16U;
        if (bytes.size() - offset < desc_size) return std::nullopt;
        offset += desc_size;
    }
    return offset;
}

[[nodiscard]] bool parse_xpc_value(
    std::span<const std::byte> data, std::size_t& offset, XpcValue& out, int depth) {
    if (depth > 8 || data.size() - offset < 4U) return false;
    const auto type = read_u32(data, offset);
    offset += 4U;
    switch (type) {
    case 0x00001000U: // NULL
        out = {XpcValue::Kind::null_value};
        return true;
    case 0x00002000U: // BOOL
        if (data.size() - offset < 4U) return false;
        out = {XpcValue::Kind::boolean};
        out.bool_value = read_u32(data, offset) != 0U;
        offset += 4U;
        return true;
    case 0x00003000U: // INT64
        if (data.size() - offset < 8U) return false;
        out = {XpcValue::Kind::int64};
        out.int64_value = static_cast<std::int64_t>(read_u64(data, offset));
        offset += 8U;
        return true;
    case 0x00004000U: // UINT64
    case 0x00005000U: // DOUBLE
    case 0x00006000U: // POINTER
    case 0x00007000U: // DATE
        if (data.size() - offset < 8U) return false;
        out = {XpcValue::Kind::uint64};
        out.uint64_value = read_u64(data, offset);
        offset += 8U;
        return true;
    case 0x00008000U: { // DATA
        if (data.size() - offset < 4U) return false;
        const auto len = read_u32(data, offset);
        offset += 4U;
        const auto padded = align4(len);
        if (padded < len || data.size() - offset < padded) return false;
        out = {XpcValue::Kind::data};
        out.data_value.assign(data.begin() + static_cast<std::ptrdiff_t>(offset),
                              data.begin() + static_cast<std::ptrdiff_t>(offset + len));
        offset += padded;
        return true;
    }
    case 0x00009000U: { // STRING
        if (data.size() - offset < 4U) return false;
        const auto len = read_u32(data, offset);
        offset += 4U;
        const auto padded = align4(len);
        if (padded < len || data.size() - offset < padded) return false;
        out = {XpcValue::Kind::string};
        const std::size_t str_len = (len > 0U && data[offset + len - 1U] == std::byte{0}) ? (len - 1U) : len;
        out.string_value.resize(str_len);
        if (str_len > 0U) std::memcpy(out.string_value.data(), data.data() + offset, str_len);
        offset += padded;
        return true;
    }
    case 0x0000a000U: { // UUID
        if (data.size() - offset < 16U) return false;
        out = {XpcValue::Kind::uuid};
        out.data_value.assign(data.begin() + static_cast<std::ptrdiff_t>(offset),
                              data.begin() + static_cast<std::ptrdiff_t>(offset + 16U));
        offset += 16U;
        return true;
    }
    case 0x0000b000U: // FD (consumes port descriptor)
    case 0x0000d000U: // MACH_SEND (consumes port descriptor)
        out = {XpcValue::Kind::mach_send};
        return true;
    case 0x0000c000U: // SHMEM (8-byte size + port descriptor)
        if (data.size() - offset < 8U) return false;
        offset += 8U;
        out = {XpcValue::Kind::null_value};
        return true;
    case 0x0000e000U: // ARRAY
    case 0x0000f000U: { // DICTIONARY (nested — skip body_len)
        if (data.size() - offset < 4U) return false;
        const auto body_len = read_u32(data, offset);
        offset += 4U;
        if (data.size() - offset < body_len) return false;
        offset += body_len;
        out = {XpcValue::Kind::dictionary};
        return true;
    }
    default:
        return false;
    }
}

void append_xpc_value(
    std::vector<std::byte>& out,
    const XpcValue& value,
    std::vector<std::uint32_t>& out_ports) {
    append_u32(out, static_cast<std::uint32_t>(value.kind));
    switch (value.kind) {
    case XpcValue::Kind::null_value:
        break;
    case XpcValue::Kind::boolean:
        append_u32(out, value.bool_value ? 1U : 0U);
        break;
    case XpcValue::Kind::int64:
        append_u64(out, static_cast<std::uint64_t>(value.int64_value));
        break;
    case XpcValue::Kind::uint64:
        append_u64(out, value.uint64_value);
        break;
    case XpcValue::Kind::data:
        append_u32(out, static_cast<std::uint32_t>(value.data_value.size()));
        out.insert(out.end(), value.data_value.begin(), value.data_value.end());
        pad_to_4(out);
        break;
    case XpcValue::Kind::uuid: {
        std::array<std::byte, 16> uuid{};
        const auto n = std::min<std::size_t>(16U, value.data_value.size());
        std::copy_n(value.data_value.begin(), n, uuid.begin());
        out.insert(out.end(), uuid.begin(), uuid.end());
        break;
    }
    case XpcValue::Kind::string: {
        const auto len = static_cast<std::uint32_t>(value.string_value.size() + 1U);
        append_u32(out, len);
        for (char c : value.string_value) out.push_back(static_cast<std::byte>(c));
        out.push_back(std::byte{0});
        pad_to_4(out);
        break;
    }
    case XpcValue::Kind::mach_send:
        out_ports.push_back(value.port_value);
        break;
    case XpcValue::Kind::dictionary:
        append_u32(out, 4U); // body_len = 4 (count only)
        append_u32(out, 0U); // empty nested dict
        break;
    }
}

[[nodiscard]] std::uint32_t handle_bootstrap_request(
    MachContext& context, const HostMachRequest& req) {
    if (req.reply_port == 0U) return kMachMsgSuccess;

    // 1. Legacy MIG bootstrap_look_up / bootstrap_look_up2 (msgh_id = 402 or 404).
    if (req.message_id == kMigBootstrapLookUp || req.message_id == kMigBootstrapLookUp2) {
        std::string name;
        if (req.bytes.size() >= 36U) {
            // MIG layout: 24-byte header + 8-byte NDR + 128-byte NUL-terminated service name.
            const std::size_t start = 32U;
            const std::size_t max_len = std::min<std::size_t>(128U, req.bytes.size() - start);
            for (std::size_t i = 0; i < max_len; ++i) {
                const char c = static_cast<char>(std::to_integer<unsigned char>(req.bytes[start + i]));
                if (c == '\0') break;
                name.push_back(c);
            }
        }
        const auto found = context.lookup_host_service(name);
        if (found) {
            std::vector<std::byte> reply(40U, std::byte{0});
            write_u32(reply, 0, kMachMsgBitsComplex | (kMachMsgTypeMoveSendOnce << 8U));
            write_u32(reply, 4, static_cast<std::uint32_t>(reply.size()));
            write_u32(reply, 12, req.reply_port);
            write_u32(reply, 20, req.message_id + 100U);
            write_u32(reply, 24, 1U); // 1 port descriptor
            write_u32(reply, 28, *found);
            reply[38] = std::byte{kMachMsgTypeMoveSend};
            reply[39] = std::byte{0}; // MACH_MSG_PORT_DESCRIPTOR
            (void)context.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
        } else {
            std::vector<std::byte> reply(36U, std::byte{0});
            write_u32(reply, 0, kMachMsgTypeMoveSendOnce << 8U);
            write_u32(reply, 4, static_cast<std::uint32_t>(reply.size()));
            write_u32(reply, 12, req.reply_port);
            write_u32(reply, 20, req.message_id + 100U);
            std::copy(kLittleEndianNdr.begin(), kLittleEndianNdr.end(), reply.begin() + 24);
            write_u32(reply, 32, kBootstrapUnknownService);
            (void)context.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
        }
        return kMachMsgSuccess;
    }

    // 2. Modern libxpc launchd bootstrap routine (XPC v5 payload over mach_msg2).
    const auto body_offset = mach_inline_body_offset(req.bytes, req.complex);
    std::optional<XpcDictionary> dict;
    if (body_offset && *body_offset < req.bytes.size()) {
        dict = parse_xpc_dictionary(req.bytes.subspan(*body_offset));
    }
    const std::uint32_t routine = (req.message_id & 0x00ffffffU) != 0U
        ? (req.message_id & 0x00ffffffU)
        : static_cast<std::uint32_t>(dict ? dict->get_uint64("routine").value_or(0U) : 0U);

    XpcDictionary reply_dict{};
    if (dict && routine == kXpcRoutineBootstrapLookUp) {
        const auto name = dict->get_string("name");
        const auto found = name ? context.lookup_host_service(*name) : std::nullopt;
        if (found) {
            XpcValue err_val{XpcValue::Kind::int64};
            err_val.int64_value = 0;
            reply_dict.entries.push_back({"error", err_val});
            XpcValue req_pid{XpcValue::Kind::uint64};
            req_pid.uint64_value = context.process_id();
            reply_dict.entries.push_back({"req_pid", req_pid});
            XpcValue rec_execcnt{XpcValue::Kind::uint64};
            rec_execcnt.uint64_value = 1U;
            reply_dict.entries.push_back({"rec_execcnt", rec_execcnt});
            XpcValue port_val{XpcValue::Kind::mach_send};
            port_val.port_value = *found;
            reply_dict.entries.push_back({"port", port_val});
        } else {
            XpcValue err_val{XpcValue::Kind::int64};
            err_val.int64_value = static_cast<std::int64_t>(kBootstrapUnknownService);
            reply_dict.entries.push_back({"error", err_val});
        }
    } else {
        // Unsupported launchd routine -> return ENOTSUP (45) in XPC reply dict.
        XpcValue err_val{XpcValue::Kind::int64};
        err_val.int64_value = 45;
        reply_dict.entries.push_back({"error", err_val});
    }
    auto reply = build_xpc_mach_message(req.reply_port, kXpcMessageIdReply, reply_dict);
    // _xpc_interface_routine verifies launchd audit token: pid=1, euid=0.
    (void)context.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
    return kMachMsgSuccess;
}

[[nodiscard]] std::uint32_t handle_empty_xpc_service(
    MachContext& context, const HostMachRequest& req) {
    if (req.reply_port == 0U) return kMachMsgSuccess;
    XpcDictionary empty{};
    auto reply = build_xpc_mach_message(req.reply_port, kXpcMessageIdReply, empty);
    (void)context.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
    return kMachMsgSuccess;
}

} // namespace

const XpcValue* XpcDictionary::find(std::string_view key) const noexcept {
    for (const auto& entry : entries) {
        if (entry.key == key) return &entry.value;
    }
    return nullptr;
}

std::optional<std::string_view> XpcDictionary::get_string(std::string_view key) const noexcept {
    const auto* val = find(key);
    if (!val || val->kind != XpcValue::Kind::string) return std::nullopt;
    return val->string_value;
}

std::optional<std::int64_t> XpcDictionary::get_int64(std::string_view key) const noexcept {
    const auto* val = find(key);
    if (!val || val->kind != XpcValue::Kind::int64) return std::nullopt;
    return val->int64_value;
}

std::optional<std::uint64_t> XpcDictionary::get_uint64(std::string_view key) const noexcept {
    const auto* val = find(key);
    if (!val || val->kind != XpcValue::Kind::uint64) return std::nullopt;
    return val->uint64_value;
}

std::optional<std::span<const std::byte>> XpcDictionary::get_data(std::string_view key) const noexcept {
    const auto* val = find(key);
    if (!val || val->kind != XpcValue::Kind::data) return std::nullopt;
    return std::span<const std::byte>{val->data_value};
}

std::optional<XpcDictionary> parse_xpc_dictionary(std::span<const std::byte> bytes) {
    if (bytes.size() < 20U) return std::nullopt;
    const auto magic = read_u32(bytes, 0);
    const auto version = read_u32(bytes, 4);
    if ((magic != kXpcMagicV5 && magic != kXpcMagicLegacy) || version != kXpcVersion5) {
        return std::nullopt;
    }
    const auto root_type = read_u32(bytes, 8);
    if (root_type != static_cast<std::uint32_t>(XpcValue::Kind::dictionary)) return std::nullopt;
    const auto body_len = read_u32(bytes, 12);
    const auto count = read_u32(bytes, 16);
    if (body_len < 4U || bytes.size() - 16U < body_len || count > 256U) return std::nullopt;

    const auto end = 16U + static_cast<std::size_t>(body_len);
    std::size_t offset = 20U;
    XpcDictionary result{};
    result.entries.reserve(count);
    for (std::uint32_t i = 0; i < count; ++i) {
        const std::size_t key_start = offset;
        while (offset < end && bytes[offset] != std::byte{0}) ++offset;
        if (offset >= end) return std::nullopt;
        std::string key(offset - key_start, '\0');
        if (!key.empty()) std::memcpy(key.data(), bytes.data() + key_start, key.size());
        offset = align4(offset + 1U);
        if (offset > end) return std::nullopt;
        XpcValue val{};
        if (!parse_xpc_value(bytes.first(end), offset, val, 0)) return std::nullopt;
        result.entries.push_back({std::move(key), std::move(val)});
    }
    return result;
}

std::vector<std::byte> serialize_xpc_dictionary(
    const XpcDictionary& dict,
    std::vector<std::uint32_t>& out_ports) {
    std::vector<std::byte> out;
    append_u32(out, kXpcMagicV5);
    append_u32(out, kXpcVersion5);
    append_u32(out, static_cast<std::uint32_t>(XpcValue::Kind::dictionary));
    const std::size_t len_offset = out.size();
    append_u32(out, 0U); // placeholder for body_len
    append_u32(out, static_cast<std::uint32_t>(dict.entries.size()));
    for (const auto& entry : dict.entries) {
        for (char c : entry.key) out.push_back(static_cast<std::byte>(c));
        out.push_back(std::byte{0});
        pad_to_4(out);
        append_xpc_value(out, entry.value, out_ports);
    }
    const auto body_len = static_cast<std::uint32_t>(out.size() - (len_offset + 4U));
    write_u32(out, len_offset, body_len);
    return out;
}

std::vector<std::byte> build_xpc_mach_message(
    std::uint32_t reply_port,
    std::uint32_t message_id,
    const XpcDictionary& dict) {
    std::vector<std::uint32_t> ports;
    auto payload = serialize_xpc_dictionary(dict, ports);
    const bool complex = !ports.empty();
    const std::size_t header_and_desc = kMachMsgHeaderSize + (complex ? 4U + ports.size() * 12U : 0U);
    std::vector<std::byte> message(header_and_desc + payload.size(), std::byte{0});
    const std::uint32_t bits = (complex ? kMachMsgBitsComplex : 0U) | (kMachMsgTypeMoveSendOnce << 8U);
    write_u32(message, 0, bits);
    write_u32(message, 4, static_cast<std::uint32_t>(message.size()));
    write_u32(message, 8, 0U);
    write_u32(message, 12, reply_port);
    write_u32(message, 20, message_id);
    if (complex) {
        write_u32(message, 24, static_cast<std::uint32_t>(ports.size()));
        for (std::size_t i = 0; i < ports.size(); ++i) {
            const std::size_t off = 28U + i * 12U;
            write_u32(message, off, ports[i]);
            message[off + 10U] = std::byte{kMachMsgTypeMoveSend};
            message[off + 11U] = std::byte{0}; // MACH_MSG_PORT_DESCRIPTOR
        }
    }
    std::copy(payload.begin(), payload.end(), message.begin() + static_cast<std::ptrdiff_t>(header_and_desc));
    return message;
}

void install_host_bootstrap(MachContext& context) {
    if (context.bootstrap_port() != 0U) return;
    const auto port = context.register_host_service_at(
        MachContext::kDefaultBootstrapPort, "com.apple.system.launchd.bootstrap", handle_bootstrap_request);
    if (port != 0U) {
        context.set_bootstrap_port(port);
        (void)context.register_host_service("com.apple.cfprefsd.daemon", handle_empty_xpc_service);
        (void)context.register_host_service("com.apple.cfprefsd.agent", handle_empty_xpc_service);
        (void)install_host_iokit(context);
    }
}

std::uint32_t install_host_display_service(
    MachContext& context,
    HostFramebufferCallback on_present,
    HostEventPollCallback on_poll_event) {
    install_host_bootstrap(context);
    auto handler = [callback = std::move(on_present),
                    poll_cb = std::move(on_poll_event)](MachContext& ctx, const HostMachRequest& req) -> std::uint32_t {
        if (req.message_id == kHostDisplayPollEventMessageId) {
            std::uint32_t timeout_ms = 0U;
            const auto body_off = mach_inline_body_offset(req.bytes, req.complex);
            if (body_off && req.bytes.size() - *body_off >= 4U) {
                timeout_ms = read_u32(req.bytes, *body_off);
            }
            const HostInputEvent ev = poll_cb ? poll_cb(timeout_ms) : HostInputEvent{};
            if (req.reply_port != 0U) {
                std::vector<std::byte> reply(56U, std::byte{0});
                write_u32(reply, 0, kMachMsgTypeMoveSendOnce << 8U);
                write_u32(reply, 4, static_cast<std::uint32_t>(reply.size()));
                write_u32(reply, 12, req.reply_port);
                write_u32(reply, 20, req.message_id + 100U);
                std::copy(kLittleEndianNdr.begin(), kLittleEndianNdr.end(), reply.begin() + 24);
                write_u32(reply, 32, ev.kind);
                write_u32(reply, 36, static_cast<std::uint32_t>(ev.x));
                write_u32(reply, 40, static_cast<std::uint32_t>(ev.y));
                write_u32(reply, 44, ev.button_or_key);
                write_u32(reply, 48, ev.modifiers);
                write_u32(reply, 52, ev.char_code);
                (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
            }
            return kMachMsgSuccess;
        }

        std::uint32_t width = 0, height = 0, stride = 0;
        std::string title = "macOS 27";
        std::vector<std::uint8_t> rgba;
        bool is_xpc = false;
        std::uint32_t status = kMachKernInvalidArgument;

        const auto body_off = mach_inline_body_offset(req.bytes, req.complex);
        if (body_off && *body_off < req.bytes.size()) {
            const auto body = req.bytes.subspan(*body_off);
            if (const auto dict = parse_xpc_dictionary(body)) {
                is_xpc = true;
                width = static_cast<std::uint32_t>(dict->get_uint64("width").value_or(0U));
                height = static_cast<std::uint32_t>(dict->get_uint64("height").value_or(0U));
                stride = static_cast<std::uint32_t>(dict->get_uint64("stride").value_or(width * 4U));
                if (const auto t = dict->get_string("title")) title = std::string(*t);
                if (const auto px = dict->get_data("pixels")) {
                    rgba.resize(px->size());
                    if (!rgba.empty()) std::memcpy(rgba.data(), px->data(), rgba.size());
                } else if (!req.out_of_line_memory.empty()) {
                    const auto& ool = req.out_of_line_memory.front().bytes;
                    rgba.resize(ool.size());
                    if (!rgba.empty()) std::memcpy(rgba.data(), ool.data(), rgba.size());
                }
            } else if (req.message_id == kHostDisplayPresentMessageId && body.size() >= 16U) {
                width = read_u32(body, 0);
                height = read_u32(body, 4);
                stride = read_u32(body, 8);
                const auto title_len = read_u32(body, 12);
                if (title_len > 0U && body.size() - 16U >= title_len) {
                    const std::size_t n = std::min<std::size_t>(title_len, 256U);
                    title.assign(reinterpret_cast<const char*>(body.data() + 16U), n);
                    while (!title.empty() && title.back() == '\0') title.pop_back();
                }
                if (!req.out_of_line_memory.empty()) {
                    const auto& ool = req.out_of_line_memory.front().bytes;
                    rgba.resize(ool.size());
                    if (!rgba.empty()) std::memcpy(rgba.data(), ool.data(), rgba.size());
                }
            }
        }

        if (width > 0U && height > 0U && width <= 4096U && height <= 4096U) {
            if (stride == 0U) stride = width * 4U;
            const std::uint64_t needed = static_cast<std::uint64_t>(stride) * height;
            if (stride >= width * 4U && rgba.size() >= needed) {
                status = kMachKernSuccess;
                if (callback) {
                    callback(HostFramebuffer{width, height, stride, std::move(title), std::move(rgba)});
                }
            }
        }

        if (req.reply_port != 0U) {
            if (is_xpc) {
                XpcDictionary reply_dict{};
                XpcValue err_val{XpcValue::Kind::int64};
                err_val.int64_value = static_cast<std::int64_t>(status);
                reply_dict.entries.push_back({"error", err_val});
                auto reply = build_xpc_mach_message(req.reply_port, kXpcMessageIdReply, reply_dict);
                (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
            } else {
                std::vector<std::byte> reply(36U, std::byte{0});
                write_u32(reply, 0, kMachMsgTypeMoveSendOnce << 8U);
                write_u32(reply, 4, static_cast<std::uint32_t>(reply.size()));
                write_u32(reply, 12, req.reply_port);
                write_u32(reply, 20, req.message_id + 100U);
                std::copy(kLittleEndianNdr.begin(), kLittleEndianNdr.end(), reply.begin() + 24);
                write_u32(reply, 32, status);
                (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
            }
        }
        return kMachMsgSuccess;
    };
    return context.register_host_service(std::string(kHostDisplayServiceName), std::move(handler));
}

} // namespace macosarm
