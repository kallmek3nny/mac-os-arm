#include "macosarm/mach_bootstrap.hpp"
#include "macosarm/darwin_iokit.hpp"
#include "macosarm/host_dns.hpp"
#include "macosarm/host_keychain.hpp"
#include "macosarm/host_trustd.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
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

constexpr std::uint32_t kXpcMagicV5 = 0x40585043U;        // "CPX@"
constexpr std::uint32_t kXpcMagicLegacy = 0x42133742U;    // legacy XPC
constexpr std::uint32_t kXpcVersion5 = 5U;

constexpr std::uint32_t kMigBootstrapCheckIn = 401U;
constexpr std::uint32_t kMigBootstrapLookUp = 402U;
constexpr std::uint32_t kMigBootstrapRegister = 403U;
constexpr std::uint32_t kMigBootstrapLookUp2 = 404U;
constexpr std::uint32_t kBootstrapNameInUse = 1101U;
constexpr std::uint32_t kBootstrapUnknownService = 1102U;
constexpr std::uint32_t kXpcRoutineBootstrapRegister = 204U; // 0xcc (bootstrap_register2)
constexpr std::uint32_t kXpcRoutineBootstrapCheckIn = 206U;  // 0xce (bootstrap_check_in / 2 / 3)
constexpr std::uint32_t kXpcRoutineBootstrapLookUp = 207U;   // 0xcf (bootstrap_look_up)
constexpr std::uint32_t kXpcRoutineDomainLookUp = 804U;      // 0x324 (xpc_connection_create_mach_service client)
constexpr std::uint32_t kXpcRoutineDomainCheckIn = 805U;     // 0x325 (xpc_connection_create_mach_service listener)

struct XpcPortAttachment {
    std::uint32_t port{};
    std::uint8_t disposition{};
};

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

[[nodiscard]] bool parse_xpc_value(
    std::span<const std::byte> data,
    std::size_t& offset,
    XpcValue& out,
    std::span<const std::uint32_t> attached_ports,
    std::size_t& port_cursor,
    int depth) {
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
    case 0x00006000U: // POINTER
        if (data.size() - offset < 8U) return false;
        out = {XpcValue::Kind::uint64};
        out.uint64_value = read_u64(data, offset);
        offset += 8U;
        return true;
    case 0x00005000U: // DOUBLE
        if (data.size() - offset < 8U) return false;
        out = {XpcValue::Kind::double_value};
        out.uint64_value = read_u64(data, offset);
        offset += 8U;
        return true;
    case 0x00007000U: // DATE
        if (data.size() - offset < 8U) return false;
        out = {XpcValue::Kind::date};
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
    case 0x00014000U: // ENDPOINT (consumes port descriptor)
        out = {XpcValue::Kind::mach_send};
        if (port_cursor < attached_ports.size()) {
            out.port_value = attached_ports[port_cursor++];
        }
        return true;
    case 0x00015000U: // MACH_RECV (consumes port descriptor)
        out = {XpcValue::Kind::mach_recv};
        if (port_cursor < attached_ports.size()) {
            out.port_value = attached_ports[port_cursor++];
        }
        return true;
    case 0x0000c000U: // SHMEM (8-byte size + port descriptor)
        if (data.size() - offset < 8U) return false;
        offset += 8U;
        if (port_cursor < attached_ports.size()) ++port_cursor;
        out = {XpcValue::Kind::null_value};
        return true;
    case 0x0000e000U: { // ARRAY
        if (data.size() - offset < 4U) return false;
        const auto body_len = read_u32(data, offset);
        offset += 4U;
        if (body_len < 4U || data.size() - offset < body_len) return false;
        const std::size_t end = offset + body_len;
        const auto count = read_u32(data, offset);
        offset += 4U;
        if (count > 1024U) return false;
        out = {XpcValue::Kind::array};
        out.array_value.reserve(count);
        for (std::uint32_t i = 0; i < count; ++i) {
            XpcValue elem{};
            if (!parse_xpc_value(data.first(end), offset, elem, attached_ports, port_cursor, depth + 1)) return false;
            out.array_value.push_back(std::move(elem));
        }
        offset = end;
        return true;
    }
    case 0x0000f000U: { // DICTIONARY
        if (data.size() - offset < 4U) return false;
        const auto body_len = read_u32(data, offset);
        offset += 4U;
        if (body_len < 4U || data.size() - offset < body_len) return false;
        const std::size_t end = offset + body_len;
        const auto count = read_u32(data, offset);
        offset += 4U;
        if (count > 256U) return false;
        out = {XpcValue::Kind::dictionary};
        out.dict_value = std::make_shared<XpcDictionary>();
        out.dict_value->entries.reserve(count);
        for (std::uint32_t i = 0; i < count; ++i) {
            const std::size_t key_start = offset;
            while (offset < end && data[offset] != std::byte{0}) ++offset;
            if (offset >= end) return false;
            std::string key(offset - key_start, '\0');
            if (!key.empty()) std::memcpy(key.data(), data.data() + key_start, key.size());
            offset = align4(offset + 1U);
            if (offset > end) return false;
            XpcValue val{};
            if (!parse_xpc_value(data.first(end), offset, val, attached_ports, port_cursor, depth + 1)) return false;
            out.dict_value->entries.push_back({std::move(key), std::move(val)});
        }
        offset = end;
        return true;
    }
    default:
        return false;
    }
}

void append_xpc_value(
    std::vector<std::byte>& out,
    const XpcValue& value,
    std::vector<XpcPortAttachment>& out_ports) {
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
    case XpcValue::Kind::double_value:
    case XpcValue::Kind::date:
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
        out_ports.push_back({value.port_value, static_cast<std::uint8_t>(kMachMsgTypeMoveSend)});
        break;
    case XpcValue::Kind::mach_recv:
        out_ports.push_back({value.port_value, static_cast<std::uint8_t>(kMachMsgTypeMoveReceive)});
        break;
    case XpcValue::Kind::array: {
        const std::size_t len_offset = out.size();
        append_u32(out, 0U);
        append_u32(out, static_cast<std::uint32_t>(value.array_value.size()));
        for (const auto& elem : value.array_value) {
            append_xpc_value(out, elem, out_ports);
        }
        write_u32(out, len_offset, static_cast<std::uint32_t>(out.size() - (len_offset + 4U)));
        break;
    }
    case XpcValue::Kind::dictionary: {
        const std::size_t len_offset = out.size();
        append_u32(out, 0U);
        if (value.dict_value) {
            append_u32(out, static_cast<std::uint32_t>(value.dict_value->entries.size()));
            for (const auto& entry : value.dict_value->entries) {
                for (char c : entry.key) out.push_back(static_cast<std::byte>(c));
                out.push_back(std::byte{0});
                pad_to_4(out);
                append_xpc_value(out, entry.value, out_ports);
            }
        } else {
            append_u32(out, 0U);
        }
        write_u32(out, len_offset, static_cast<std::uint32_t>(out.size() - (len_offset + 4U)));
        break;
    }
    }
}

[[nodiscard]] std::vector<std::byte> serialize_xpc_dictionary_attached(
    const XpcDictionary& dict,
    std::vector<XpcPortAttachment>& out_ports) {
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

[[nodiscard]] std::optional<XpcDictionary> parse_xpc_dictionary_with_ports(
    std::span<const std::byte> bytes,
    std::span<const std::uint32_t> attached_ports) {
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
    std::size_t port_cursor = 0U;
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
        if (!parse_xpc_value(bytes.first(end), offset, val, attached_ports, port_cursor, 0)) return std::nullopt;
        result.entries.push_back({std::move(key), std::move(val)});
    }
    return result;
}

[[nodiscard]] std::string read_mig_service_name(std::span<const std::byte> bytes, std::size_t start) {
    std::string name;
    if (bytes.size() <= start) return name;
    const std::size_t max_len = std::min<std::size_t>(128U, bytes.size() - start);
    for (std::size_t i = 0; i < max_len; ++i) {
        const char c = static_cast<char>(std::to_integer<unsigned char>(bytes[start + i]));
        if (c == '\0') break;
        name.push_back(c);
    }
    return name;
}

[[nodiscard]] std::vector<std::byte> make_service_instance_uuid(std::uint32_t port) {
    std::vector<std::byte> uuid(16U, std::byte{0});
    uuid[0] = std::byte{'B'}; uuid[1] = std::byte{'S'};
    uuid[2] = std::byte{'V'}; uuid[3] = std::byte{'C'};
    uuid[6] = std::byte{0x40};
    uuid[8] = std::byte{0x80};
    uuid[12] = static_cast<std::byte>((port >> 24U) & 0xffU);
    uuid[13] = static_cast<std::byte>((port >> 16U) & 0xffU);
    uuid[14] = static_cast<std::byte>((port >> 8U) & 0xffU);
    uuid[15] = static_cast<std::byte>(port & 0xffU);
    return uuid;
}

[[nodiscard]] std::uint32_t handle_bootstrap_request(
    MachContext& context, const HostMachRequest& req) {
    if (req.reply_port == 0U) return kMachMsgSuccess;

    // 1a. Legacy MIG bootstrap_check_in (msgh_id = 401).
    if (req.message_id == kMigBootstrapCheckIn) {
        const std::string name = read_mig_service_name(req.bytes, 32U);
        const auto port = context.checkin_guest_bootstrap_service(name);
        if (port) {
            std::vector<std::byte> reply(40U, std::byte{0});
            write_u32(reply, 0, kMachMsgBitsComplex | (kMachMsgTypeMoveSendOnce << 8U));
            write_u32(reply, 4, static_cast<std::uint32_t>(reply.size()));
            write_u32(reply, 12, req.reply_port);
            write_u32(reply, 20, req.message_id + 100U);
            write_u32(reply, 24, 1U);
            write_u32(reply, 28, *port);
            reply[38] = std::byte{kMachMsgTypeMoveReceive};
            reply[39] = std::byte{0};
            (void)context.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
        } else {
            std::vector<std::byte> reply(36U, std::byte{0});
            write_u32(reply, 0, kMachMsgTypeMoveSendOnce << 8U);
            write_u32(reply, 4, static_cast<std::uint32_t>(reply.size()));
            write_u32(reply, 12, req.reply_port);
            write_u32(reply, 20, req.message_id + 100U);
            std::copy(kLittleEndianNdr.begin(), kLittleEndianNdr.end(), reply.begin() + 24);
            write_u32(reply, 32, kBootstrapNameInUse);
            (void)context.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
        }
        return kMachMsgSuccess;
    }

    // 1b. Legacy MIG bootstrap_register / bootstrap_register2 (msgh_id = 403).
    if (req.message_id == kMigBootstrapRegister) {
        const std::uint32_t port = (req.complex && req.bytes.size() >= 40U && read_u32(req.bytes, 24U) >= 1U)
            ? read_u32(req.bytes, 28U) : 0U;
        const std::string name = read_mig_service_name(req.bytes, 48U);
        const bool ok = port != 0U && context.register_guest_bootstrap_service(name, port);
        std::vector<std::byte> reply(36U, std::byte{0});
        write_u32(reply, 0, kMachMsgTypeMoveSendOnce << 8U);
        write_u32(reply, 4, static_cast<std::uint32_t>(reply.size()));
        write_u32(reply, 12, req.reply_port);
        write_u32(reply, 20, req.message_id + 100U);
        std::copy(kLittleEndianNdr.begin(), kLittleEndianNdr.end(), reply.begin() + 24);
        write_u32(reply, 32, ok ? 0U : kBootstrapNameInUse);
        (void)context.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
        return kMachMsgSuccess;
    }

    // 1c. Legacy MIG bootstrap_look_up / bootstrap_look_up2 (msgh_id = 402 or 404).
    if (req.message_id == kMigBootstrapLookUp || req.message_id == kMigBootstrapLookUp2) {
        const std::string name = read_mig_service_name(req.bytes, 32U);
        const auto found = context.lookup_bootstrap_service(name);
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
    const auto dict = parse_xpc_mach_message(req.bytes, req.complex);
    const std::uint32_t routine = (req.message_id & 0x00ffffffU) != 0U
        ? (req.message_id & 0x00ffffffU)
        : static_cast<std::uint32_t>(dict ? dict->get_uint64("routine").value_or(0U) : 0U);

    XpcDictionary reply_dict{};
    if (dict && (routine == kXpcRoutineBootstrapLookUp || routine == kXpcRoutineDomainLookUp)) {
        const auto name = dict->get_string("name");
        const auto found = name ? context.lookup_bootstrap_service(*name) : std::nullopt;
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
            XpcValue non_launch{XpcValue::Kind::boolean};
            non_launch.bool_value = false;
            reply_dict.entries.push_back({"non-launching", non_launch});
            XpcValue port_val{XpcValue::Kind::mach_send};
            port_val.port_value = *found;
            reply_dict.entries.push_back({"port", port_val});
        } else {
            XpcValue err_val{XpcValue::Kind::int64};
            err_val.int64_value = static_cast<std::int64_t>(kBootstrapUnknownService);
            reply_dict.entries.push_back({"error", err_val});
        }
    } else if (dict && routine == kXpcRoutineBootstrapRegister) {
        const auto name = dict->get_string("name");
        const XpcValue* port_entry = dict->find("port");
        const std::uint32_t port = (port_entry && port_entry->kind == XpcValue::Kind::mach_send)
            ? port_entry->port_value : 0U;
        const bool ok = name && port != 0U &&
            context.register_guest_bootstrap_service(std::string(*name), port);
        XpcValue err_val{XpcValue::Kind::int64};
        err_val.int64_value = ok ? 0 : static_cast<std::int64_t>(kBootstrapNameInUse);
        reply_dict.entries.push_back({"error", err_val});
    } else if (dict && (routine == kXpcRoutineBootstrapCheckIn || routine == kXpcRoutineDomainCheckIn)) {
        const auto name = dict->get_string("name");
        const auto checked_in = name
            ? context.checkin_guest_bootstrap_service(std::string(*name))
            : std::nullopt;
        if (checked_in) {
            XpcValue err_val{XpcValue::Kind::int64};
            err_val.int64_value = 0;
            reply_dict.entries.push_back({"error", err_val});
            XpcValue non_launch{XpcValue::Kind::boolean};
            non_launch.bool_value = false;
            reply_dict.entries.push_back({"non-launching", non_launch});
            XpcValue inst{XpcValue::Kind::uuid};
            inst.data_value = make_service_instance_uuid(*checked_in);
            reply_dict.entries.push_back({"instance", std::move(inst)});
            XpcValue port_val{XpcValue::Kind::mach_recv};
            port_val.port_value = *checked_in;
            reply_dict.entries.push_back({"port", port_val});
        } else {
            XpcValue err_val{XpcValue::Kind::int64};
            err_val.int64_value = static_cast<std::int64_t>(kBootstrapNameInUse);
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

} // namespace

// Shared multi-process in-memory host pasteboard daemon ("com.apple.pasteboard.1").
// Implements the CoreFoundation CFPasteboard / AppKit NSPasteboard XPC protocol:
// create, begin-generation, register-entries, get-counts, refresh-cache,
// request-data, has-entries, and barrier/flush/release acknowledgements.
struct HostPasteboardStore {
    struct Entry {
        XpcValue value;
        bool mirrored{}; // Internal provenance only; never part of the guest XPC dictionary.
    };
    struct Board {
        std::string name;
        std::vector<std::byte> uuid;
        std::uint64_t generation{1U};
        std::uint64_t change{0U};
        std::uint32_t owner_pid{0U};
        std::vector<Entry> entries;
    };
    std::mutex mutex;
    std::unordered_map<std::string, Board> boards;
    std::uint32_t next_board_id{1U};
    struct Client {
        std::uint32_t notify_port{};
        std::unordered_map<std::string, std::uint64_t> seen_changes;
    };

    Board& get_or_create(std::string_view name, const XpcValue* req_uuid = nullptr) {
        if (req_uuid && req_uuid->kind == XpcValue::Kind::uuid && !req_uuid->data_value.empty()) {
            for (auto& [_, existing] : boards) {
                if (existing.uuid == req_uuid->data_value) {
                    return existing;
                }
            }
        }
        const std::string key = name.empty() ? std::string("Apple CFPasteboard general") : std::string(name);
        auto it = boards.find(key);
        if (it != boards.end()) return it->second;
        Board b{};
        b.name = key;
        const std::uint32_t id = next_board_id++;
        b.uuid.resize(16U, std::byte{0});
        b.uuid[0] = std::byte{'P'}; b.uuid[1] = std::byte{'B'};
        b.uuid[2] = std::byte{'R'}; b.uuid[3] = std::byte{'D'};
        b.uuid[6] = std::byte{0x40}; // RFC 4122 version 4 marker
        b.uuid[8] = std::byte{0x80}; // variant
        b.uuid[12] = static_cast<std::byte>((id >> 24) & 0xffU);
        b.uuid[13] = static_cast<std::byte>((id >> 16) & 0xffU);
        b.uuid[14] = static_cast<std::byte>((id >> 8) & 0xffU);
        b.uuid[15] = static_cast<std::byte>(id & 0xffU);
        return boards.emplace(key, std::move(b)).first->second;
    }

    static XpcValue make_bool(bool v) {
        XpcValue x{XpcValue::Kind::boolean};
        x.bool_value = v;
        return x;
    }
    static XpcValue make_i64(std::int64_t v) {
        XpcValue x{XpcValue::Kind::int64};
        x.int64_value = v;
        return x;
    }
    static XpcValue make_u64(std::uint64_t v) {
        XpcValue x{XpcValue::Kind::uint64};
        x.uint64_value = v;
        return x;
    }
    static XpcValue make_uuid(const std::vector<std::byte>& bytes) {
        XpcValue x{XpcValue::Kind::uuid};
        x.data_value = bytes;
        return x;
    }

    // The XPC integer type can differ between registration and a later read.
    // Compare numeric values without converting negative identifiers to unsigned.
    static bool same_item(const XpcValue* a, const XpcValue* b) noexcept {
        if (!a || !b) return false;
        if (a->kind == b->kind) {
            if (a->kind == XpcValue::Kind::int64) return a->int64_value == b->int64_value;
            if (a->kind == XpcValue::Kind::uint64) return a->uint64_value == b->uint64_value;
            return false;
        }
        if (a->kind == XpcValue::Kind::uint64) std::swap(a, b);
        return a->kind == XpcValue::Kind::int64 && b->kind == XpcValue::Kind::uint64 &&
               std::cmp_equal(a->int64_value, b->uint64_value);
    }

    static bool same_entry(const XpcDictionary& a, const XpcDictionary& b) noexcept {
        if (const auto* ua = a.find("uuid"), *ub = b.find("uuid");
            ua && ub && ua->kind == XpcValue::Kind::uuid && ub->kind == XpcValue::Kind::uuid &&
            ua->data_value == ub->data_value && !ua->data_value.empty()) {
            return true;
        }
        const auto fa = a.get_string("flavorName");
        const auto fb = b.get_string("flavorName");
        return fa && fb && *fa == *fb && same_item(a.find("identifier"), b.find("identifier"));
    }

    static bool invalidate(MachContext& context, std::uint32_t port, const Board& board) {
        if (!port || !context.is_receive_port(port)) return false;
        XpcDictionary inv{};
        XpcValue msg{XpcValue::Kind::string};
        msg.string_value = "com.apple.pboard.invalidate-cache";
        inv.entries.push_back({"com.apple.pboard.message", std::move(msg)});
        XpcValue name{XpcValue::Kind::string};
        name.string_value = board.name;
        inv.entries.push_back({"com.apple.pboard.pboardName", std::move(name)});
        inv.entries.push_back({"com.apple.pboard.uuid", make_uuid(board.uuid)});
        inv.entries.push_back({"com.apple.pboard.generation", make_u64(board.generation)});
        return context.enqueue_host_reply(port, build_xpc_mach_message(port, kXpcMessageIdRequest, inv), 1U);
    }

    void synchronize(MachContext& context, Client& client) {
        std::lock_guard<std::mutex> lock(mutex);
        if (!client.notify_port) return;
        for (auto& [name, seen] : client.seen_changes) {
            const auto& board = boards.at(name);
            if (seen != board.change && invalidate(context, client.notify_port, board)) seen = board.change;
        }
    }

    std::uint32_t handle(MachContext& context, const HostMachRequest& req,
                         const std::shared_ptr<HostPasteboardStore>& self, const std::shared_ptr<Client>& client) {
        std::lock_guard<std::mutex> lock(mutex);
        const std::uint32_t caller_pid = context.process_id();
        // Handle libxpc xpc_connection_create_mach_service "w00t" / "wINt" handshake:
        // Descriptor 0 carries MOVE_RECEIVE for the per-connection server port that
        // the client will send all subsequent XPC requests to.
        if (req.message_id == kXpcMessageIdW00t || req.message_id == kXpcMessageIdW00tInline) {
            if (req.complex && req.bytes.size() >= 40U && read_u32(req.bytes, 24) >= 1U) {
                const std::uint32_t peer_server_port = read_u32(req.bytes, 28);
                if (req.bytes.size() >= 52U && read_u32(req.bytes, 24) >= 2U) {
                    client->notify_port = read_u32(req.bytes, 40);
                }
                (void)context.adopt_host_service_port(
                    peer_server_port,
                    [pboard = self, client](MachContext& ctx, const HostMachRequest& sub_req) {
                        return pboard->handle(ctx, sub_req, pboard, client);
                    });
            }
            if (req.message_id == kXpcMessageIdW00t) return kMachMsgSuccess;
        }
        const auto body_off = mach_inline_body_offset(req.bytes, req.complex);
        std::optional<XpcDictionary> dict;
        if (body_off && *body_off < req.bytes.size()) {
            dict = parse_xpc_dictionary(req.bytes.subspan(*body_off));
        }
        if (!dict) {
            if (req.reply_port != 0U) {
                XpcDictionary empty{};
                auto reply = build_xpc_mach_message(req.reply_port, kXpcMessageIdReply, empty);
                (void)context.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
            }
            return kMachMsgSuccess;
        }

        const std::string_view msg = dict->get_string("com.apple.pboard.message").value_or("");
        const std::string_view pboard_name = dict->get_string("com.apple.pboard.pboardName").value_or("");
        const XpcValue* pboard_uuid = dict->find("com.apple.pboard.uuid");
        if (!pboard_uuid) pboard_uuid = dict->find("com.apple.pboard.pboard");
        Board& board = get_or_create(pboard_name, pboard_uuid);

        XpcDictionary reply_dict{};
        if (msg == "com.apple.pboard.create") {
            if (board.owner_pid == 0U) board.owner_pid = caller_pid;
            const bool is_owner = (board.owner_pid == caller_pid);
            reply_dict.entries.push_back({"com.apple.pboard.uuid", make_uuid(board.uuid)});
            reply_dict.entries.push_back({"com.apple.pboard.generation", make_i64(static_cast<std::int64_t>(board.generation))});
            reply_dict.entries.push_back({"com.apple.pboard.change", make_i64(static_cast<std::int64_t>(board.change))});
            reply_dict.entries.push_back({"com.apple.pboard.isOwner", make_bool(is_owner)});
            reply_dict.entries.push_back({"com.apple.pboard.error", make_i64(0)});
        } else if (msg == "com.apple.pboard.begin-generation") {
            ++board.generation;
            ++board.change;
            board.owner_pid = caller_pid;
            board.entries.clear();
            reply_dict.entries.push_back({"com.apple.pboard.generation", make_u64(board.generation)});
            reply_dict.entries.push_back({"com.apple.pboard.change", make_u64(board.change)});
            reply_dict.entries.push_back({"com.apple.pboard.error", make_i64(0)});
        } else if (msg == "com.apple.pboard.register-entries") {
            if (board.owner_pid == 0U) board.owner_pid = caller_pid;
            bool aliases_changed = false;
            bool imported_dynamic_text = false;
            constexpr std::string_view dynamic_text = "dyn.ah62d4rv4gu8y6y4xsv3gw5xhnbvg82pwqvnhw6df";
            const auto upsert_entry = [&](XpcValue item, bool mirrored) {
                for (auto& existing : board.entries) {
                    if (!same_entry(*existing.value.dict_value, *item.dict_value)) continue;
                    // Re-registration updates our generated copy, but the owner
                    // can supply independent data for each flavor of an item.
                    if (mirrored && !existing.mirrored) return false;
                    existing = {std::move(item), mirrored};
                    return true;
                }
                board.entries.push_back({std::move(item), mirrored});
                return true;
            };
            if (const auto* arr = dict->find("com.apple.pboard.entry-array");
                arr != nullptr && arr->kind == XpcValue::Kind::array) {
                for (const auto& item : arr->array_value) {
                    if (item.kind != XpcValue::Kind::dictionary || !item.dict_value) continue;
                    upsert_entry(item, false);
                    // On minimal sysroots without a LaunchServices UTI database, AppKit maps
                    // NSStringPboardType to its dynamic UTI instead of public.utf8-plain-text.
                    // Mirror string pasteboard flavors between NSStringPboardType and
                    // public.utf8-plain-text (matching macOS pboard UTI translation) so
                    // unmodified Cmd+C / Cmd+V works across AppKit controls.
                    const auto flavor = item.dict_value->get_string("flavorName");
                    std::string_view alias;
                    if (flavor == "NSStringPboardType" || flavor == dynamic_text) {
                        alias = "public.utf8-plain-text";
                    } else if (flavor == "public.utf8-plain-text") {
                        alias = "NSStringPboardType";
                    }
                    if (!alias.empty()) {
                        auto cloned = std::make_shared<XpcDictionary>(*item.dict_value);
                        for (auto& kv : cloned->entries) {
                            if (kv.key == "flavorName" && kv.value.kind == XpcValue::Kind::string) {
                                kv.value.string_value = std::string(alias);
                            } else if (kv.key == "uuid" && kv.value.kind == XpcValue::Kind::uuid &&
                                       !kv.value.data_value.empty()) {
                                kv.value.data_value.back() = static_cast<std::byte>(
                                    std::to_integer<unsigned char>(kv.value.data_value.back()) ^ 0xa5U);
                            }
                        }
                        XpcValue alias_val{XpcValue::Kind::dictionary};
                        alias_val.dict_value = std::move(cloned);
                        if (upsert_entry(std::move(alias_val), true)) {
                            aliases_changed = true;
                            if (flavor == dynamic_text) imported_dynamic_text = true;
                        }
                    }
                }
            }
            // HIServices keeps the same generation while adding items. Only
            // the minimal-sysroot dynamic UTI conversion publishes a new one:
            // AppKit needs to reload the public type missing from its cache.
            if (imported_dynamic_text) ++board.generation;
            ++board.change;
            if (aliases_changed) invalidate(context, client->notify_port, board);
            reply_dict.entries.push_back({"com.apple.pboard.generation", make_u64(board.generation)});
            reply_dict.entries.push_back({"com.apple.pboard.change", make_u64(board.change)});
            reply_dict.entries.push_back({"com.apple.pboard.error", make_i64(0)});
        } else if (msg == "com.apple.pboard.refresh-cache") {
            XpcValue arr{XpcValue::Kind::array};
            arr.array_value.reserve(board.entries.size());
            for (const auto& entry : board.entries) arr.array_value.push_back(entry.value);
            reply_dict.entries.push_back({"com.apple.pboard.generation", make_u64(board.generation)});
            reply_dict.entries.push_back({"com.apple.pboard.change", make_u64(board.change)});
            reply_dict.entries.push_back({"com.apple.pboard.entry-array", std::move(arr)});
            reply_dict.entries.push_back({"com.apple.pboard.error", make_i64(0)});
        } else if (msg == "com.apple.pboard.request-data") {
            const XpcValue* req_uuid = dict->find("com.apple.pboard.entry-uuid");
            const auto req_flavor = dict->get_string("flavorName");
            const auto* req_item_id = dict->find("com.apple.pboard.itemIdentifier");
            const XpcDictionary* matched = nullptr;
            for (const auto& existing : board.entries) {
                const auto& entry = *existing.value.dict_value;
                // When both forms are supplied, a matching entry UUID takes
                // precedence over an earlier item with the same flavor.
                if (req_uuid && req_uuid->kind == XpcValue::Kind::uuid) {
                    const auto* eu = entry.find("uuid");
                    if (eu && eu->kind == XpcValue::Kind::uuid && eu->data_value == req_uuid->data_value) {
                        matched = &entry;
                        break;
                    }
                }
                if (!matched && req_flavor && entry.get_string("flavorName") == req_flavor &&
                    (!req_item_id || same_item(req_item_id, entry.find("identifier")))) {
                    matched = &entry;
                    if (!req_uuid) break;
                }
            }
            if (matched) {
                if (const auto* d = matched->find("data")) {
                    reply_dict.entries.push_back({"data", *d});
                }
                if (const auto* df = matched->find("dataflags")) {
                    reply_dict.entries.push_back({"dataflags", *df});
                }
                reply_dict.entries.push_back({"com.apple.pboard.error", make_i64(0)});
            } else {
                reply_dict.entries.push_back({"com.apple.pboard.error", make_i64(-1)});
            }
        } else if (msg == "com.apple.pboard.has-entries") {
            reply_dict.entries.push_back({"com.apple.pboard.has-entries", make_bool(!board.entries.empty())});
            reply_dict.entries.push_back({"com.apple.pboard.generation", make_u64(board.generation)});
            reply_dict.entries.push_back({"com.apple.pboard.change", make_u64(board.change)});
            reply_dict.entries.push_back({"com.apple.pboard.error", make_i64(0)});
        } else {
            reply_dict.entries.push_back({"com.apple.pboard.generation", make_u64(board.generation)});
            reply_dict.entries.push_back({"com.apple.pboard.change", make_u64(board.change)});
            reply_dict.entries.push_back({"com.apple.pboard.error", make_i64(0)});
        }

        client->seen_changes[board.name] = board.change;
        if (req.reply_port != 0U) {
            auto reply = build_xpc_mach_message(req.reply_port, kXpcMessageIdReply, reply_dict);
            (void)context.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
        }
        return kMachMsgSuccess;
    }
};

std::shared_ptr<HostPasteboardStore> create_host_pasteboard_store() {
    return std::make_shared<HostPasteboardStore>();
}

HostPasteboardSync install_host_pasteboard(
    MachContext& context,
    std::shared_ptr<HostPasteboardStore> shared_store) {
    auto pboard_state = shared_store ? std::move(shared_store) : create_host_pasteboard_store();
    auto client = std::make_shared<HostPasteboardStore::Client>();
    (void)context.register_host_service(
        "com.apple.pasteboard.1",
        [pboard_state, client](MachContext& ctx, const HostMachRequest& req) {
            return pboard_state->handle(ctx, req, pboard_state, client);
        });
    return [pboard_state, client, pid = context.process_id()](MachContext& ctx) {
        if (ctx.process_id() == pid) pboard_state->synchronize(ctx, *client);
    };
}

const XpcValue* XpcDictionary::find(std::string_view key) const noexcept {
    for (const auto& entry : entries) {
        if (entry.key == key) return &entry.value;
    }
    return nullptr;
}

std::optional<bool> XpcDictionary::get_bool(std::string_view key) const noexcept {
    const auto* val = find(key);
    if (!val || val->kind != XpcValue::Kind::boolean) return std::nullopt;
    return val->bool_value;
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

std::optional<double> XpcDictionary::get_double(std::string_view key) const noexcept {
    const auto* val = find(key);
    if (!val || val->kind != XpcValue::Kind::double_value) return std::nullopt;
    return std::bit_cast<double>(val->uint64_value);
}

std::optional<std::span<const std::byte>> XpcDictionary::get_data(std::string_view key) const noexcept {
    const auto* val = find(key);
    if (!val || val->kind != XpcValue::Kind::data) return std::nullopt;
    return std::span<const std::byte>{val->data_value};
}

std::optional<std::size_t> mach_inline_body_offset(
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

std::optional<XpcDictionary> parse_xpc_dictionary(std::span<const std::byte> bytes) {
    return parse_xpc_dictionary_with_ports(bytes, {});
}

std::optional<XpcDictionary> parse_xpc_mach_message(std::span<const std::byte> bytes, bool complex) {
    if (bytes.size() < kMachMsgHeaderSize) return std::nullopt;
    std::vector<std::uint32_t> ports;
    std::size_t offset = kMachMsgHeaderSize;
    if (complex) {
        if (bytes.size() - offset < 4U) return std::nullopt;
        const auto descriptor_count = read_u32(bytes, offset);
        offset += 4U;
        for (std::uint32_t i = 0; i < descriptor_count; ++i) {
            if (bytes.size() - offset < 12U) return std::nullopt;
            const auto type = std::to_integer<std::uint32_t>(bytes[offset + 11U]);
            const std::size_t desc_size = type == 0U ? 12U : 16U;
            if (bytes.size() - offset < desc_size) return std::nullopt;
            if (type == 0U) {
                ports.push_back(read_u32(bytes, offset));
            }
            offset += desc_size;
        }
    }
    if (offset >= bytes.size()) return std::nullopt;
    return parse_xpc_dictionary_with_ports(bytes.subspan(offset), ports);
}

std::vector<std::byte> serialize_xpc_dictionary(
    const XpcDictionary& dict,
    std::vector<std::uint32_t>& out_ports) {
    std::vector<XpcPortAttachment> attached;
    auto out = serialize_xpc_dictionary_attached(dict, attached);
    out_ports.reserve(out_ports.size() + attached.size());
    for (const auto& a : attached) out_ports.push_back(a.port);
    return out;
}

std::vector<std::byte> build_xpc_mach_message(
    std::uint32_t reply_port,
    std::uint32_t message_id,
    const XpcDictionary& dict) {
    std::vector<XpcPortAttachment> ports;
    auto payload = serialize_xpc_dictionary_attached(dict, ports);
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
            write_u32(message, off, ports[i].port);
            message[off + 10U] = std::byte{ports[i].disposition};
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
        install_host_pasteboard(context);
        install_host_trustd(context);
        install_host_keychain(context);
        install_host_dnssd(context);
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
