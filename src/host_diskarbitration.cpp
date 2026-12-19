#include "macosarm/host_diskarbitration.hpp"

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
#include <variant>
#include <vector>

namespace macosarm {

namespace {

// DiskArbitration MIG message IDs (0..21; replies are id + 100).
constexpr std::uint32_t kDaMigDiskCopyDescription          = 0U;
constexpr std::uint32_t kDaMigCopyAllDiskDescriptions      = 1U;
constexpr std::uint32_t kDaMigDiskGetOptions               = 2U;
constexpr std::uint32_t kDaMigDiskGetUserUid               = 3U;
constexpr std::uint32_t kDaMigDiskIsClaimed                = 4U;
constexpr std::uint32_t kDaMigDiskSetAdoption              = 5U;
constexpr std::uint32_t kDaMigDiskSetOptions               = 6U;
constexpr std::uint32_t kDaMigSessionCopyCallbackQueue     = 8U;
constexpr std::uint32_t kDaMigSessionCreate                = 9U;
constexpr std::uint32_t kDaMigSessionRegisterCallback      = 13U;
constexpr std::uint32_t kDaMigSessionRelease               = 14U;
constexpr std::uint32_t kDaMigSessionSetAuthorization      = 15U;
constexpr std::uint32_t kDaMigSessionSetKeepAlive          = 19U;
constexpr std::uint32_t kDaMigSessionSetClientPort         = 20U;
constexpr std::uint32_t kDaMigSessionUnregisterCallback    = 21U;

constexpr std::uint32_t kDaCallbackKindDiskAppeared        = 0U;
constexpr std::uint32_t kDaReturnNotFound                  = 0xf8da0002U;
constexpr std::uint32_t kDaSyntheticUserUid                = 501U;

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

[[nodiscard]] std::uint64_t read_u_be(std::span<const std::byte> b, std::size_t off, std::size_t n) noexcept {
    if (n == 0U || n > 8U || off > b.size() || n > b.size() - off) return 0ULL;
    std::uint64_t v = 0ULL;
    for (std::size_t i = 0U; i < n; ++i) {
        v = (v << 8U) | static_cast<std::uint64_t>(std::to_integer<std::uint8_t>(b[off + i]));
    }
    return v;
}

void write_u32_le(std::span<std::byte> b, std::size_t off, std::uint32_t v) noexcept {
    if (off + 4U > b.size()) return;
    for (std::size_t i = 0U; i < 4U; ++i) {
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

[[nodiscard]] std::string read_mig_inline_string(std::span<const std::byte> bytes) {
    // Inline MIG c_string_t layout in DiskArbitration requests:
    //   [0x18..0x1f] NDR
    //   [0x20..0x23] offset (0)
    //   [0x24..0x27] count (including trailing NUL)
    //   [0x28..]     chars
    if (bytes.size() < 0x28U) return {};
    const std::uint32_t count = read_u32_le(bytes, 0x24U);
    const std::size_t avail = bytes.size() - 0x28U;
    const std::size_t n = std::min<std::size_t>(count, avail);
    std::string out;
    out.reserve(n);
    for (std::size_t i = 0U; i < n; ++i) {
        const char ch = static_cast<char>(std::to_integer<unsigned char>(bytes[0x28U + i]));
        if (ch == '\0') break;
        out.push_back(ch);
    }
    return out;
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
    // with disposition = 0x11 (MACH_MSG_TYPE_PORT_SEND) at offset 38 (0x26).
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

bool enqueue_ool_data_reply(
    MachContext& ctx,
    std::uint32_t reply_port,
    std::uint32_t reply_id,
    std::vector<std::byte> payload) {
    // 56-byte (0x38) complex OOL reply matching __DAServerDiskCopyDescription,
    // __DAServerCopyAllDiskDescriptions, and __DAServerSessionCopyCallbackQueue.
    const std::uint32_t size = static_cast<std::uint32_t>(payload.size());
    std::vector<std::byte> msg(0x38U, std::byte{0});
    write_u32_le(msg, 0U, kMachMsgBitsComplex | (static_cast<std::uint32_t>(kMachMsgTypeMoveSendOnce) << 8U));
    write_u32_le(msg, 4U, 0x38U);
    write_u32_le(msg, 8U, 0U);
    write_u32_le(msg, 12U, reply_port);
    write_u32_le(msg, 16U, 0U);
    write_u32_le(msg, 20U, reply_id);
    write_u32_le(msg, 24U, 1U); // msgh_descriptor_count = 1
    // OOL descriptor at [0x1c..0x2b]
    msg[0x24U] = std::byte{1}; // deallocate
    msg[0x25U] = std::byte{1}; // MACH_MSG_VIRTUAL_COPY
    msg[0x26U] = std::byte{0};
    msg[0x27U] = std::byte{1}; // MACH_MSG_OOL_DESCRIPTOR
    write_u32_le(msg, 0x28U, size);
    write_ndr(msg, 0x2cU);
    write_u32_le(msg, 0x34U, size);

    std::vector<MachMessageOolMemory> ool;
    if (!payload.empty()) {
        ool.push_back({std::move(payload), 0x1cU, 0ULL, 1U});
    }
    return ctx.enqueue_ool_reply(reply_port, std::move(msg), std::move(ool));
}

[[nodiscard]] std::string xml_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (const char ch : s) {
        switch (ch) {
        case '&': out += "&amp;"; break;
        case '<': out += "&lt;"; break;
        case '>': out += "&gt;"; break;
        default: out.push_back(ch); break;
        }
    }
    return out;
}

[[nodiscard]] std::string base64_encode(std::span<const std::byte> data) {
    static constexpr char kAlphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((data.size() + 2U) / 3U) * 4U);
    std::size_t i = 0U;
    while (i + 3U <= data.size()) {
        const std::uint32_t v =
            (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(data[i + 0U])) << 16U) |
            (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(data[i + 1U])) << 8U) |
            static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(data[i + 2U]));
        out.push_back(kAlphabet[(v >> 18U) & 0x3fU]);
        out.push_back(kAlphabet[(v >> 12U) & 0x3fU]);
        out.push_back(kAlphabet[(v >> 6U) & 0x3fU]);
        out.push_back(kAlphabet[v & 0x3fU]);
        i += 3U;
    }
    const std::size_t rem = data.size() - i;
    if (rem == 1U) {
        const std::uint32_t v =
            static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(data[i])) << 16U;
        out.push_back(kAlphabet[(v >> 18U) & 0x3fU]);
        out.push_back(kAlphabet[(v >> 12U) & 0x3fU]);
        out.push_back('=');
        out.push_back('=');
    } else if (rem == 2U) {
        const std::uint32_t v =
            (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(data[i + 0U])) << 16U) |
            (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(data[i + 1U])) << 8U);
        out.push_back(kAlphabet[(v >> 18U) & 0x3fU]);
        out.push_back(kAlphabet[(v >> 12U) & 0x3fU]);
        out.push_back(kAlphabet[(v >> 6U) & 0x3fU]);
        out.push_back('=');
    }
    return out;
}

[[nodiscard]] std::vector<std::byte> string_to_bytes(std::string_view s) {
    std::vector<std::byte> out(s.size());
    for (std::size_t i = 0U; i < s.size(); ++i) {
        out[i] = static_cast<std::byte>(static_cast<unsigned char>(s[i]));
    }
    return out;
}

[[nodiscard]] std::vector<std::byte> cstring_to_bytes_with_nul(std::string_view s) {
    std::vector<std::byte> out(s.size() + 1U, std::byte{0});
    for (std::size_t i = 0U; i < s.size(); ++i) {
        out[i] = static_cast<std::byte>(static_cast<unsigned char>(s[i]));
    }
    return out;
}

// Compact clean-room bplist00 dictionary parser for DiskArbitration match dictionaries.
using FlatValue = std::variant<bool, std::int64_t, std::string>;
using FlatDict = std::unordered_map<std::string, FlatValue>;

[[nodiscard]] std::optional<FlatDict> parse_bplist00_flat_dict(std::span<const std::byte> data) {
    if (data.size() < 40U) return std::nullopt;
    static constexpr std::string_view kMagic = "bplist00";
    for (std::size_t i = 0U; i < kMagic.size(); ++i) {
        if (static_cast<char>(std::to_integer<unsigned char>(data[i])) != kMagic[i]) {
            return std::nullopt;
        }
    }
    const std::size_t trailer = data.size() - 32U;
    const std::size_t off_size = std::to_integer<std::uint8_t>(data[trailer + 6U]);
    const std::size_t ref_size = std::to_integer<std::uint8_t>(data[trailer + 7U]);
    const std::uint64_t num_objects = read_u_be(data, trailer + 8U, 8U);
    const std::uint64_t top_object = read_u_be(data, trailer + 16U, 8U);
    const std::uint64_t offset_table = read_u_be(data, trailer + 24U, 8U);
    if (off_size == 0U || off_size > 8U || ref_size == 0U || ref_size > 8U ||
        num_objects == 0U || num_objects > 4096U || top_object >= num_objects ||
        offset_table >= trailer || (trailer - offset_table) / off_size < num_objects) {
        return std::nullopt;
    }

    const auto obj_offset = [&](std::uint64_t idx) -> std::optional<std::size_t> {
        if (idx >= num_objects) return std::nullopt;
        const std::uint64_t off = read_u_be(data, static_cast<std::size_t>(offset_table + idx * off_size), off_size);
        if (off >= offset_table) return std::nullopt;
        return static_cast<std::size_t>(off);
    };

    const auto read_length = [&](std::size_t& pos, std::uint8_t low) -> std::optional<std::size_t> {
        if (low != 0x0fU) return static_cast<std::size_t>(low);
        if (pos >= offset_table) return std::nullopt;
        const std::uint8_t hdr = std::to_integer<std::uint8_t>(data[pos++]);
        if ((hdr & 0xf0U) != 0x10U) return std::nullopt;
        const std::size_t bytes = std::size_t{1U} << (hdr & 0x0fU);
        if (bytes > 8U || pos + bytes > offset_table) return std::nullopt;
        const std::uint64_t v = read_u_be(data, pos, bytes);
        pos += bytes;
        return static_cast<std::size_t>(v);
    };

    const auto decode_scalar = [&](std::uint64_t idx) -> std::optional<FlatValue> {
        const auto off_opt = obj_offset(idx);
        if (!off_opt) return std::nullopt;
        std::size_t pos = *off_opt;
        const std::uint8_t marker = std::to_integer<std::uint8_t>(data[pos++]);
        const std::uint8_t hi = marker >> 4U;
        const std::uint8_t lo = marker & 0x0fU;
        if (hi == 0x0U) {
            if (lo == 0x8U) return FlatValue{false};
            if (lo == 0x9U) return FlatValue{true};
            return std::nullopt;
        }
        if (hi == 0x1U) {
            const std::size_t n = std::size_t{1U} << lo;
            if (n > 8U || pos + n > offset_table) return std::nullopt;
            return FlatValue{static_cast<std::int64_t>(read_u_be(data, pos, n))};
        }
        if (hi == 0x5U) { // ASCII string
            const auto len = read_length(pos, lo);
            if (!len || pos + *len > offset_table) return std::nullopt;
            std::string s;
            s.reserve(*len);
            for (std::size_t i = 0U; i < *len; ++i) {
                s.push_back(static_cast<char>(std::to_integer<unsigned char>(data[pos + i])));
            }
            return FlatValue{std::move(s)};
        }
        if (hi == 0x6U) { // UTF-16BE string
            const auto chars = read_length(pos, lo);
            if (!chars || *chars > (offset_table - pos) / 2U) return std::nullopt;
            std::string s;
            s.reserve(*chars);
            for (std::size_t i = 0U; i < *chars; ++i) {
                const std::uint16_t ch = static_cast<std::uint16_t>(read_u_be(data, pos + i * 2U, 2U));
                if (ch < 0x80U) s.push_back(static_cast<char>(ch));
                else s.push_back('?');
            }
            return FlatValue{std::move(s)};
        }
        return std::nullopt;
    };

    const auto root_off = obj_offset(top_object);
    if (!root_off) return std::nullopt;
    std::size_t pos = *root_off;
    const std::uint8_t marker = std::to_integer<std::uint8_t>(data[pos++]);
    if ((marker >> 4U) != 0xdU) return std::nullopt; // must be dictionary
    const auto count = read_length(pos, marker & 0x0fU);
    if (!count || *count > 256U || pos + (*count * 2U * ref_size) > offset_table) {
        return std::nullopt;
    }

    FlatDict dict;
    const std::size_t vals_base = pos + (*count * ref_size);
    for (std::size_t i = 0U; i < *count; ++i) {
        const std::uint64_t kref = read_u_be(data, pos + i * ref_size, ref_size);
        const std::uint64_t vref = read_u_be(data, vals_base + i * ref_size, ref_size);
        const auto kval = decode_scalar(kref);
        const auto vval = decode_scalar(vref);
        if (kval && vval && std::holds_alternative<std::string>(*kval)) {
            dict.emplace(std::get<std::string>(*kval), *vval);
        }
    }
    return dict;
}

struct VirtualDisk {
    std::string disk_id;         // e.g. "/dev/disk3s1s1"
    std::string bsd_name;        // e.g. "disk3s1s1"
    std::int64_t bsd_major{1};
    std::int64_t bsd_minor{5};
    std::int64_t bsd_unit{3};
    std::string media_content;
    std::string media_name;
    std::string media_uuid;
    std::uint64_t media_size{};
    std::uint32_t block_size{4096U};
    bool whole{};
    bool leaf{};
    bool writable{true};
    bool mountable{};
    std::string volume_path;
    std::string volume_name;
    std::string volume_kind;
    std::string volume_type;
    std::string volume_uuid;

    [[nodiscard]] FlatDict match_fields() const {
        FlatDict m;
        m.emplace("DAMediaBSDName", bsd_name);
        m.emplace("DAMediaBSDMajor", bsd_major);
        m.emplace("DAMediaBSDMinor", bsd_minor);
        m.emplace("DAMediaBSDUnit", bsd_unit);
        m.emplace("DAMediaContent", media_content);
        m.emplace("DAMediaKind", std::string("IOMedia"));
        m.emplace("DAMediaName", media_name);
        m.emplace("DAMediaUUID", media_uuid);
        m.emplace("DAMediaSize", static_cast<std::int64_t>(media_size));
        m.emplace("DAMediaBlockSize", static_cast<std::int64_t>(block_size));
        m.emplace("DAMediaWhole", whole);
        m.emplace("DAMediaLeaf", leaf);
        m.emplace("DAMediaWritable", writable);
        m.emplace("DAMediaEjectable", false);
        m.emplace("DAMediaRemovable", false);
        m.emplace("DAMediaEncrypted", false);
        m.emplace("DADeviceInternal", true);
        m.emplace("DADeviceProtocol", std::string("Apple Fabric"));
        m.emplace("DADeviceModel", std::string("APPLE SSD AP0512Z"));
        m.emplace("DADeviceVendor", std::string("Apple"));
        m.emplace("DABusName", std::string("AppleAPFS"));
        m.emplace("DAVolumeMountable", mountable);
        m.emplace("DAVolumeNetwork", false);
        if (!volume_path.empty()) m.emplace("DAVolumePath", volume_path);
        if (!volume_name.empty()) m.emplace("DAVolumeName", volume_name);
        if (!volume_kind.empty()) m.emplace("DAVolumeKind", volume_kind);
        if (!volume_type.empty()) m.emplace("DAVolumeType", volume_type);
        if (!volume_uuid.empty()) m.emplace("DAVolumeUUID", volume_uuid);
        return m;
    }

    [[nodiscard]] std::vector<std::byte> serialize_description_xml() const {
        std::string xml;
        xml.reserve(1536U);
        xml += "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
               "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
               "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
               "<plist version=\"1.0\">\n<dict>\n";

        const auto add_str = [&](std::string_view k, std::string_view v) {
            xml += "<key>";
            xml += xml_escape(k);
            xml += "</key><string>";
            xml += xml_escape(v);
            xml += "</string>\n";
        };
        const auto add_int = [&](std::string_view k, std::int64_t v) {
            xml += "<key>";
            xml += xml_escape(k);
            xml += "</key><integer>";
            xml += std::to_string(v);
            xml += "</integer>\n";
        };
        const auto add_bool = [&](std::string_view k, bool v) {
            xml += "<key>";
            xml += xml_escape(k);
            xml += v ? "</key><true/>\n" : "</key><false/>\n";
        };
        const auto add_data = [&](std::string_view k, std::span<const std::byte> bytes) {
            xml += "<key>";
            xml += xml_escape(k);
            xml += "</key><data>";
            xml += base64_encode(bytes);
            xml += "</data>\n";
        };

        // DADiskID must be CFData containing the NUL-terminated disk ID C string
        // (read by __DADiskCreateFromSerialization via CFDataGetBytePtr).
        add_data("DADiskID", cstring_to_bytes_with_nul(disk_id));
        add_str("DABusName", "AppleAPFS");
        add_bool("DADeviceInternal", true);
        add_str("DADeviceModel", "APPLE SSD AP0512Z");
        add_str("DADeviceProtocol", "Apple Fabric");
        add_str("DADeviceVendor", "Apple");
        add_int("DAMediaBSDMajor", bsd_major);
        add_int("DAMediaBSDMinor", bsd_minor);
        add_str("DAMediaBSDName", bsd_name);
        add_int("DAMediaBSDUnit", bsd_unit);
        add_int("DAMediaBlockSize", static_cast<std::int64_t>(block_size));
        add_str("DAMediaContent", media_content);
        add_bool("DAMediaEjectable", false);
        add_bool("DAMediaEncrypted", false);
        add_str("DAMediaKind", "IOMedia");
        add_bool("DAMediaLeaf", leaf);
        add_str("DAMediaName", media_name);
        add_bool("DAMediaRemovable", false);
        add_int("DAMediaSize", static_cast<std::int64_t>(media_size));
        add_str("DAMediaUUID", media_uuid);
        add_bool("DAMediaWhole", whole);
        add_bool("DAMediaWritable", writable);
        add_bool("DAVolumeMountable", mountable);
        add_bool("DAVolumeNetwork", false);
        if (!volume_kind.empty()) add_str("DAVolumeKind", volume_kind);
        if (!volume_name.empty()) add_str("DAVolumeName", volume_name);
        if (!volume_path.empty()) add_str("DAVolumePath", volume_path);
        if (!volume_type.empty()) add_str("DAVolumeType", volume_type);
        if (!volume_uuid.empty()) add_str("DAVolumeUUID", volume_uuid);

        xml += "</dict>\n</plist>\n";
        return string_to_bytes(xml);
    }
};

[[nodiscard]] bool disk_matches_filter(const VirtualDisk& disk, const std::optional<FlatDict>& filter) {
    if (!filter || filter->empty()) return true;
    const auto fields = disk.match_fields();
    for (const auto& [key, expected] : *filter) {
        const auto it = fields.find(key);
        if (it == fields.end() || it->second != expected) return false;
    }
    return true;
}

struct QueuedDaCallback {
    std::uint64_t address{};
    std::uint64_t context{};
    std::uint32_t kind{};
    std::vector<std::byte> arg0_serialized_disk;
};

struct RegisteredDaCallback {
    std::uint64_t address{};
    std::uint64_t context{};
    std::uint32_t kind{};
    std::int32_t order{};
    std::optional<FlatDict> match;
};

struct DaSession {
    std::uint32_t session_port{};
    std::uint32_t client_port{};
    std::string name;
    bool keep_alive{};
    std::vector<RegisteredDaCallback> callbacks;
    std::vector<QueuedDaCallback> queue;
};

struct DiskArbitrationState {
    std::mutex mutex;
    std::uint32_t next_session_id{1U};
    HostDiskCapacityProvider capacity_provider;
    std::unordered_map<std::uint32_t, std::shared_ptr<DaSession>> sessions;
    std::unordered_map<std::string, std::uint32_t> disk_options;

    [[nodiscard]] std::vector<VirtualDisk> build_disks() const {
        HostDiskCapacity cap{};
        if (capacity_provider) {
            cap = capacity_provider();
        }
        if (cap.block_size_bytes == 0U) cap.block_size_bytes = 4096U;
        if (cap.media_size_bytes == 0U) cap.media_size_bytes = 512ULL * 1024ULL * 1024ULL * 1024ULL;
        if (cap.volume_name.empty()) cap.volume_name = "Macintosh HD";

        VirtualDisk whole;
        whole.disk_id = "/dev/disk3";
        whole.bsd_name = "disk3";
        whole.bsd_major = 1;
        whole.bsd_minor = 0;
        whole.bsd_unit = 3;
        whole.media_content = "EF57347C-0000-11AA-AA11-00306543ECAC";
        whole.media_name = "AppleAPFSMedia";
        whole.media_uuid = "11223344-5566-4778-899A-AABBCCDDEEFF";
        whole.media_size = cap.media_size_bytes;
        whole.block_size = cap.block_size_bytes;
        whole.whole = true;
        whole.leaf = false;
        whole.writable = cap.writable;
        whole.mountable = false;

        VirtualDisk root;
        root.disk_id = "/dev/disk3s1s1";
        root.bsd_name = "disk3s1s1";
        root.bsd_major = 1;
        root.bsd_minor = 5;
        root.bsd_unit = 3;
        root.media_content = "41504653-0000-11AA-AA11-00306543ECAC";
        root.media_name = cap.volume_name;
        root.media_uuid = "A1B2C3D4-E5F6-47A8-9B0C-1D2E3F4A5B6C";
        root.media_size = cap.media_size_bytes;
        root.block_size = cap.block_size_bytes;
        root.whole = false;
        root.leaf = true;
        root.writable = cap.writable;
        root.mountable = true;
        root.volume_path = "/";
        root.volume_name = cap.volume_name;
        root.volume_kind = "apfs";
        root.volume_type = "APFS";
        root.volume_uuid = "F1E2D3C4-B5A6-4789-8012-3456789ABCDE";

        return {std::move(whole), std::move(root)};
    }

    [[nodiscard]] std::optional<VirtualDisk> find_disk(std::string_view raw_id) const {
        auto disks = build_disks();
        // Normalize aliases:
        // - "/?owner=501" (produced by _DAVolumeCopyID for non-/dev/ statfs mounts)
        // - "/"
        // - "/dev/disk3s1s1", "disk3s1s1", "/dev/disk3s1", "/dev/disk0s1", "disk0s1"
        // - "/dev/disk3", "disk3", "/dev/disk0", "disk0"
        if (raw_id == "/" || raw_id.rfind("/?owner=", 0U) == 0U ||
            raw_id == "/dev/disk3s1s1" || raw_id == "disk3s1s1" ||
            raw_id == "/dev/disk3s1" || raw_id == "disk3s1" ||
            raw_id == "/dev/disk0s1" || raw_id == "disk0s1") {
            return disks[1];
        }
        if (raw_id == "/dev/disk3" || raw_id == "disk3" ||
            raw_id == "/dev/disk0" || raw_id == "disk0") {
            return disks[0];
        }
        return std::nullopt;
    }
};

void send_client_wakeup(MachContext& ctx, std::uint32_t client_port) {
    if (client_port == 0U || !ctx.is_receive_port(client_port)) return;
    std::vector<std::byte> wake(24U, std::byte{0});
    write_u32_le(wake, 0U, 0x00000013U); // MACH_MSG_TYPE_COPY_SEND
    write_u32_le(wake, 4U, 24U);
    write_u32_le(wake, 8U, 0U);
    write_u32_le(wake, 12U, client_port);
    write_u32_le(wake, 16U, 0U);
    write_u32_le(wake, 20U, 0U); // msgh_id != 0x46 -> triggers __DASessionCallback
    (void)ctx.enqueue_host_reply(client_port, std::move(wake), 1U);
}

[[nodiscard]] std::vector<std::byte> serialize_callback_queue_xml(
    std::span<const QueuedDaCallback> queue) {
    std::string xml;
    xml.reserve(256U + queue.size() * 1024U);
    xml += "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
           "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
           "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
           "<plist version=\"1.0\">\n<array>\n";
    for (const auto& cb : queue) {
        xml += "<dict>\n";
        xml += "<key>DACallbackAddress</key><integer>" +
               std::to_string(static_cast<std::int64_t>(cb.address)) + "</integer>\n";
        xml += "<key>DACallbackContext</key><integer>" +
               std::to_string(static_cast<std::int64_t>(cb.context)) + "</integer>\n";
        xml += "<key>DACallbackKind</key><integer>" +
               std::to_string(cb.kind) + "</integer>\n";
        if (!cb.arg0_serialized_disk.empty()) {
            xml += "<key>DACallbackArgument0</key><data>" +
                   base64_encode(cb.arg0_serialized_disk) + "</data>\n";
        }
        xml += "</dict>\n";
    }
    xml += "</array>\n</plist>\n";
    return string_to_bytes(xml);
}

[[nodiscard]] std::vector<std::byte> serialize_all_disks_xml(
    std::span<const VirtualDisk> disks) {
    // _DACopyAllDiskDescriptions expects an XML/binary plist <array> where each element
    // is a <data> blob passed to __DAUnserializeDiskDescription.
    std::string xml;
    xml.reserve(512U + disks.size() * 1536U);
    xml += "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
           "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
           "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
           "<plist version=\"1.0\">\n<array>\n";
    for (const auto& disk : disks) {
        const auto desc = disk.serialize_description_xml();
        xml += "<data>" + base64_encode(desc) + "</data>\n";
    }
    xml += "</array>\n</plist>\n";
    return string_to_bytes(xml);
}

} // namespace

void install_host_diskarbitration(
    MachContext& context,
    HostDiskCapacityProvider capacity_provider) {
    if (context.lookup_host_service(kHostDiskArbitrationServiceName)) return;
    auto state = std::make_shared<DiskArbitrationState>();
    state->capacity_provider = std::move(capacity_provider);

    auto handle_session_msg = [state](
        std::shared_ptr<DaSession> session,
        MachContext& ctx,
        const MachContext::HostMachRequest& req) -> std::uint32_t {
        switch (req.message_id) {
        case kDaMigDiskCopyDescription: {
            if (req.reply_port == 0U) return kMachMsgSuccess;
            const std::string disk_id = read_mig_inline_string(req.bytes);
            std::optional<VirtualDisk> found;
            {
                std::lock_guard<std::mutex> lock(state->mutex);
                found = state->find_disk(disk_id);
            }
            if (!found) {
                auto reply = make_simple_reply(
                    req.reply_port, kDaMigDiskCopyDescription + 100U, 0x24U, kDaReturnNotFound);
                (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
                return kMachMsgSuccess;
            }
            (void)enqueue_ool_data_reply(
                ctx, req.reply_port, kDaMigDiskCopyDescription + 100U, found->serialize_description_xml());
            return kMachMsgSuccess;
        }
        case kDaMigCopyAllDiskDescriptions: {
            if (req.reply_port == 0U) return kMachMsgSuccess;
            std::vector<VirtualDisk> disks;
            {
                std::lock_guard<std::mutex> lock(state->mutex);
                disks = state->build_disks();
            }
            (void)enqueue_ool_data_reply(
                ctx, req.reply_port, kDaMigCopyAllDiskDescriptions + 100U, serialize_all_disks_xml(disks));
            return kMachMsgSuccess;
        }
        case kDaMigDiskGetOptions: {
            if (req.reply_port == 0U) return kMachMsgSuccess;
            const std::string disk_id = read_mig_inline_string(req.bytes);
            std::uint32_t opts = 0U;
            {
                std::lock_guard<std::mutex> lock(state->mutex);
                if (const auto it = state->disk_options.find(disk_id); it != state->disk_options.end()) {
                    opts = it->second;
                }
            }
            auto reply = make_simple_reply(req.reply_port, kDaMigDiskGetOptions + 100U, 0x28U, 0U);
            write_u32_le(reply, 36U, opts);
            (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
            return kMachMsgSuccess;
        }
        case kDaMigDiskGetUserUid: {
            if (req.reply_port == 0U) return kMachMsgSuccess;
            auto reply = make_simple_reply(req.reply_port, kDaMigDiskGetUserUid + 100U, 0x28U, 0U);
            write_u32_le(reply, 36U, kDaSyntheticUserUid);
            (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
            return kMachMsgSuccess;
        }
        case kDaMigDiskIsClaimed: {
            if (req.reply_port == 0U) return kMachMsgSuccess;
            auto reply = make_simple_reply(req.reply_port, kDaMigDiskIsClaimed + 100U, 0x28U, 0U);
            write_u32_le(reply, 36U, 0U); // not claimed
            (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
            return kMachMsgSuccess;
        }
        case kDaMigDiskSetAdoption:
        case kDaMigDiskSetOptions: {
            if (req.reply_port != 0U) {
                auto reply = make_simple_reply(req.reply_port, req.message_id + 100U, 0x24U, 0U);
                (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
            }
            return kMachMsgSuccess;
        }
        case kDaMigSessionCopyCallbackQueue: {
            if (req.reply_port == 0U) return kMachMsgSuccess;
            std::vector<QueuedDaCallback> drained;
            {
                std::lock_guard<std::mutex> lock(state->mutex);
                if (session) {
                    drained.swap(session->queue);
                }
            }
            (void)enqueue_ool_data_reply(
                ctx, req.reply_port, kDaMigSessionCopyCallbackQueue + 100U,
                serialize_callback_queue_xml(drained));
            return kMachMsgSuccess;
        }
        case kDaMigSessionRegisterCallback: {
            // Layout verified from __DAServerSessionRegisterCallback (size 0x64):
            //   [0x18] descriptor_count = 2
            //   [0x1c..0x2b] OOL[0] match plist
            //   [0x2c..0x3b] OOL[1] watch plist
            //   [0x3c..0x43] NDR
            //   [0x44..0x4b] uint64_t address
            //   [0x4c..0x53] uint64_t context
            //   [0x54..0x57] uint32_t kind
            //   [0x58..0x5b] int32_t  order
            std::uint32_t wakeup_port = 0U;
            if (session && req.bytes.size() >= 0x5cU) {
                RegisteredDaCallback reg;
                reg.address = read_u64_le(req.bytes, 0x44U);
                reg.context = read_u64_le(req.bytes, 0x4cU);
                reg.kind = read_u32_le(req.bytes, 0x54U);
                reg.order = static_cast<std::int32_t>(read_u32_le(req.bytes, 0x58U));
                if (!req.out_of_line_memory.empty() && !req.out_of_line_memory[0].bytes.empty()) {
                    reg.match = parse_bplist00_flat_dict(req.out_of_line_memory[0].bytes);
                }

                std::lock_guard<std::mutex> lock(state->mutex);
                if (reg.kind == kDaCallbackKindDiskAppeared) {
                    const auto disks = state->build_disks();
                    for (const auto& disk : disks) {
                        if (disk_matches_filter(disk, reg.match)) {
                            session->queue.push_back({
                                reg.address,
                                reg.context,
                                reg.kind,
                                disk.serialize_description_xml(),
                            });
                        }
                    }
                    if (!session->queue.empty() && session->client_port != 0U) {
                        wakeup_port = session->client_port;
                    }
                }
                session->callbacks.push_back(std::move(reg));
            }
            if (req.reply_port != 0U) {
                auto reply = make_simple_reply(req.reply_port, kDaMigSessionRegisterCallback + 100U, 0x24U, 0U);
                (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
            }
            if (wakeup_port != 0U) {
                send_client_wakeup(ctx, wakeup_port);
            }
            return kMachMsgSuccess;
        }
        case kDaMigSessionSetClientPort: {
            // One-way message (size 0x28): port descriptor at [0x1c].
            std::uint32_t wakeup_port = 0U;
            if (session && req.bytes.size() >= 0x20U) {
                const std::uint32_t client_port = read_u32_le(req.bytes, 0x1cU);
                std::lock_guard<std::mutex> lock(state->mutex);
                session->client_port = client_port;
                if (client_port != 0U && !session->queue.empty()) {
                    wakeup_port = client_port;
                }
            }
            if (wakeup_port != 0U) {
                send_client_wakeup(ctx, wakeup_port);
            }
            return kMachMsgSuccess;
        }
        case kDaMigSessionUnregisterCallback: {
            // One-way message (size 0x30): [0x20] address, [0x28] context.
            if (session && req.bytes.size() >= 0x30U) {
                const std::uint64_t addr = read_u64_le(req.bytes, 0x20U);
                const std::uint64_t ctx_val = read_u64_le(req.bytes, 0x28U);
                std::lock_guard<std::mutex> lock(state->mutex);
                session->callbacks.erase(
                    std::remove_if(session->callbacks.begin(), session->callbacks.end(),
                        [addr, ctx_val](const RegisteredDaCallback& c) {
                            return c.address == addr && c.context == ctx_val;
                        }),
                    session->callbacks.end());
            }
            return kMachMsgSuccess;
        }
        case kDaMigSessionSetKeepAlive: {
            {
                std::lock_guard<std::mutex> lock(state->mutex);
                if (session) session->keep_alive = true;
            }
            if (req.reply_port != 0U) {
                auto reply = make_simple_reply(req.reply_port, kDaMigSessionSetKeepAlive + 100U, 0x24U, 0U);
                (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
            }
            return kMachMsgSuccess;
        }
        case kDaMigSessionRelease: {
            std::lock_guard<std::mutex> lock(state->mutex);
            if (session) {
                state->sessions.erase(session->session_port);
            }
            return kMachMsgSuccess;
        }
        case kDaMigSessionSetAuthorization:
            return kMachMsgSuccess;
        default: {
            if (req.reply_port != 0U) {
                auto reply = make_simple_reply(req.reply_port, req.message_id + 100U, 0x24U, kMachKernInvalidArgument);
                (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
            }
            return kMachMsgSuccess;
        }
        }
    };

    (void)context.register_host_service(
        std::string(kHostDiskArbitrationServiceName),
        [state, handle_session_msg](MachContext& ctx, const MachContext::HostMachRequest& req) -> std::uint32_t {
            if (req.message_id == kDaMigSessionCreate) {
                if (req.reply_port == 0U) return kMachMsgSuccess;
                auto session = std::make_shared<DaSession>();
                session->name = read_mig_inline_string(req.bytes);
                std::uint32_t sid = 0U;
                {
                    std::lock_guard<std::mutex> lock(state->mutex);
                    sid = state->next_session_id++;
                }
                const std::uint32_t session_port = ctx.register_host_service(
                    "com.apple.DiskArbitration.session." + std::to_string(sid),
                    [handle_session_msg, session](MachContext& c, const MachContext::HostMachRequest& r) {
                        return handle_session_msg(session, c, r);
                    });
                if (session_port == 0U) {
                    auto reply = make_simple_reply(
                        req.reply_port, kDaMigSessionCreate + 100U, 0x24U, kMachKernFailure);
                    (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
                    return kMachMsgSuccess;
                }
                session->session_port = session_port;
                {
                    std::lock_guard<std::mutex> lock(state->mutex);
                    state->sessions.emplace(session_port, session);
                }
                auto reply = make_port_reply(req.reply_port, kDaMigSessionCreate + 100U, session_port);
                (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
                return kMachMsgSuccess;
            }
            // Fallback for direct calls on bootstrap port (if any).
            return handle_session_msg(nullptr, ctx, req);
        });
}

} // namespace macosarm
