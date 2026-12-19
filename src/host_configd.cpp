#include "macosarm/host_configd.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <optional>
#include <regex>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <variant>
#include <vector>

namespace macosarm {

namespace {

constexpr std::uint32_t kScStatusOk = 0U;
constexpr std::uint32_t kScStatusNoKey = 1004U;
constexpr std::uint32_t kScStatusKeyExists = 1005U;
constexpr std::uint32_t kScStatusInvalidArgument = 1002U;

constexpr std::uint32_t kConfigMigOpen = 20000U;         // 0x4e20
constexpr std::uint32_t kConfigMigList = 20008U;         // 0x4e28
constexpr std::uint32_t kConfigMigAdd = 20009U;          // 0x4e29
constexpr std::uint32_t kConfigMigGet = 20010U;          // 0x4e2a
constexpr std::uint32_t kConfigMigSet = 20011U;          // 0x4e2b
constexpr std::uint32_t kConfigMigRemove = 20012U;       // 0x4e2c
constexpr std::uint32_t kConfigMigAddSession = 20014U;   // 0x4e2e
constexpr std::uint32_t kConfigMigNotify = 20015U;       // 0x4e2f
constexpr std::uint32_t kConfigMigGetMultiple = 20016U;  // 0x4e30
constexpr std::uint32_t kConfigMigSetMultiple = 20017U;  // 0x4e31
constexpr std::uint32_t kConfigMigNotifyAdd = 20018U;    // 0x4e32
constexpr std::uint32_t kConfigMigNotifyRemove = 20019U; // 0x4e33
constexpr std::uint32_t kConfigMigNotifyChanges = 20020U;// 0x4e34
constexpr std::uint32_t kConfigMigNotifyPort = 20021U;   // 0x4e35
constexpr std::uint32_t kConfigMigNotifyCancel = 20024U; // 0x4e38
constexpr std::uint32_t kConfigMigNotifySet = 20025U;    // 0x4e39

[[nodiscard]] std::uint32_t read_u32_le(std::span<const std::byte> b, std::size_t off) noexcept {
    if (off + 4U > b.size()) return 0U;
    return static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[off + 0U])) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[off + 1U])) << 8U) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[off + 2U])) << 16U) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[off + 3U])) << 24U);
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

[[nodiscard]] std::string bytes_to_string(std::span<const std::byte> s) {
    std::size_t len = s.size();
    while (len > 0U && s[len - 1U] == std::byte{0}) --len;
    std::string out(len, '\0');
    if (len > 0U) std::memcpy(out.data(), s.data(), len);
    return out;
}

[[nodiscard]] std::vector<std::byte> string_to_bytes(std::string_view s) {
    std::vector<std::byte> out(s.size());
    if (!s.empty()) std::memcpy(out.data(), s.data(), s.size());
    return out;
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

// Clean-room Property List value representation supporting bplist00 decoding
// and XML 1.0 plist serialization.
struct PlistValue {
    using Array = std::vector<PlistValue>;
    using Dict = std::vector<std::pair<std::string, PlistValue>>;
    std::variant<std::monostate, bool, std::int64_t, double, std::string, std::vector<std::byte>, Array, Dict> value;

    [[nodiscard]] static PlistValue make_bool(bool v) { return {v}; }
    [[nodiscard]] static PlistValue make_int(std::int64_t v) { return {v}; }
    [[nodiscard]] static PlistValue make_string(std::string v) { return {std::move(v)}; }
    [[nodiscard]] static PlistValue make_array(Array v) { return {std::move(v)}; }
    [[nodiscard]] static PlistValue make_dict(Dict v) { return {std::move(v)}; }
};

void append_plist_xml_node(std::string& out, const PlistValue& v) {
    if (const auto* b = std::get_if<bool>(&v.value)) {
        out += *b ? "<true/>" : "<false/>";
    } else if (const auto* iv = std::get_if<std::int64_t>(&v.value)) {
        out += "<integer>" + std::to_string(*iv) + "</integer>";
    } else if (const auto* dv = std::get_if<double>(&v.value)) {
        out += "<real>" + std::to_string(*dv) + "</real>";
    } else if (const auto* sv = std::get_if<std::string>(&v.value)) {
        out += "<string>" + xml_escape(*sv) + "</string>";
    } else if (const auto* bv = std::get_if<std::vector<std::byte>>(&v.value)) {
        out += "<data>" + base64_encode(*bv) + "</data>";
    } else if (const auto* av = std::get_if<PlistValue::Array>(&v.value)) {
        out += "<array>";
        for (const auto& item : *av) append_plist_xml_node(out, item);
        out += "</array>";
    } else if (const auto* mv = std::get_if<PlistValue::Dict>(&v.value)) {
        out += "<dict>";
        for (const auto& [k, val] : *mv) {
            out += "<key>" + xml_escape(k) + "</key>";
            append_plist_xml_node(out, val);
        }
        out += "</dict>";
    } else {
        out += "<string></string>";
    }
}

[[nodiscard]] std::vector<std::byte> serialize_plist_xml(const PlistValue& root) {
    std::string xml =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
        "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
        "<plist version=\"1.0\">\n";
    append_plist_xml_node(xml, root);
    xml += "\n</plist>\n";
    return string_to_bytes(xml);
}

[[nodiscard]] std::optional<PlistValue> parse_bplist00(std::span<const std::byte> data) {
    if (data.size() < 40U) return std::nullopt;
    if (std::memcmp(data.data(), "bplist00", 8U) != 0) return std::nullopt;
    const std::size_t trailer = data.size() - 32U;
    const std::size_t offset_int_size = std::to_integer<std::uint8_t>(data[trailer + 6U]);
    const std::size_t object_ref_size = std::to_integer<std::uint8_t>(data[trailer + 7U]);
    const std::uint64_t num_objects = read_u_be(data, trailer + 8U, 8U);
    const std::uint64_t top_object = read_u_be(data, trailer + 16U, 8U);
    const std::uint64_t offset_table_off = read_u_be(data, trailer + 24U, 8U);
    if (offset_int_size == 0U || offset_int_size > 8U || object_ref_size == 0U || object_ref_size > 8U ||
        num_objects == 0U || num_objects > 65536U || top_object >= num_objects ||
        offset_table_off > trailer || num_objects * offset_int_size > trailer - offset_table_off) {
        return std::nullopt;
    }

    auto read_obj_offset = [&](std::uint64_t idx) -> std::optional<std::size_t> {
        if (idx >= num_objects) return std::nullopt;
        const std::uint64_t off = read_u_be(data, static_cast<std::size_t>(offset_table_off + idx * offset_int_size), offset_int_size);
        if (off >= offset_table_off) return std::nullopt;
        return static_cast<std::size_t>(off);
    };

    auto decode = [&](auto&& self, std::uint64_t idx, int depth) -> std::optional<PlistValue> {
        if (depth > 32) return std::nullopt;
        const auto off_opt = read_obj_offset(idx);
        if (!off_opt) return std::nullopt;
        std::size_t pos = *off_opt;
        if (pos >= offset_table_off) return std::nullopt;
        const std::uint8_t marker = std::to_integer<std::uint8_t>(data[pos++]);
        const std::uint8_t hi = marker >> 4U;
        const std::uint8_t lo = marker & 0x0fU;

        auto read_count = [&](std::uint8_t info) -> std::optional<std::size_t> {
            if (info != 0x0fU) return static_cast<std::size_t>(info);
            if (pos >= offset_table_off) return std::nullopt;
            const std::uint8_t int_marker = std::to_integer<std::uint8_t>(data[pos++]);
            if ((int_marker >> 4U) != 0x1U) return std::nullopt;
            const std::size_t nbytes = std::size_t{1U} << (int_marker & 0x0fU);
            if (nbytes > 8U || pos > offset_table_off || nbytes > offset_table_off - pos) return std::nullopt;
            const std::uint64_t c = read_u_be(data, pos, nbytes);
            pos += nbytes;
            if (c > 1048576ULL) return std::nullopt;
            return static_cast<std::size_t>(c);
        };

        switch (hi) {
        case 0x0U: {
            if (lo == 0x08U) return PlistValue::make_bool(false);
            if (lo == 0x09U) return PlistValue::make_bool(true);
            return PlistValue{};
        }
        case 0x1U: { // Integer
            const std::size_t nbytes = std::size_t{1U} << lo;
            if (nbytes > 16U || pos > offset_table_off || nbytes > offset_table_off - pos) return std::nullopt;
            const std::size_t take = std::min<std::size_t>(nbytes, 8U);
            const std::uint64_t raw = read_u_be(data, pos + (nbytes - take), take);
            std::int64_t signed_val = static_cast<std::int64_t>(raw);
            if (nbytes == 8U || nbytes == 16U) signed_val = static_cast<std::int64_t>(raw);
            return PlistValue::make_int(signed_val);
        }
        case 0x2U: { // Real
            const std::size_t nbytes = std::size_t{1U} << lo;
            if (nbytes == 4U && pos + 4U <= offset_table_off) {
                const auto bits = static_cast<std::uint32_t>(read_u_be(data, pos, 4U));
                return PlistValue{static_cast<double>(std::bit_cast<float>(bits))};
            }
            if (nbytes == 8U && pos + 8U <= offset_table_off) {
                const std::uint64_t bits = read_u_be(data, pos, 8U);
                return PlistValue{std::bit_cast<double>(bits)};
            }
            return std::nullopt;
        }
        case 0x4U: { // Data
            const auto count = read_count(lo);
            if (!count || pos > offset_table_off || *count > offset_table_off - pos) return std::nullopt;
            std::vector<std::byte> raw(*count);
            if (*count > 0U) std::memcpy(raw.data(), data.data() + pos, *count);
            return PlistValue{std::move(raw)};
        }
        case 0x5U: { // ASCII string
            const auto count = read_count(lo);
            if (!count || pos > offset_table_off || *count > offset_table_off - pos) return std::nullopt;
            std::string s(*count, '\0');
            if (*count > 0U) std::memcpy(s.data(), data.data() + pos, *count);
            return PlistValue::make_string(std::move(s));
        }
        case 0x6U: { // UTF-16BE string
            const auto count = read_count(lo);
            if (!count || pos > offset_table_off || *count * 2U > offset_table_off - pos) return std::nullopt;
            std::string s;
            s.reserve(*count);
            for (std::size_t i = 0U; i < *count; ++i) {
                const auto u = static_cast<std::uint16_t>(read_u_be(data, pos + i * 2U, 2U));
                if (u < 0x80U) {
                    s.push_back(static_cast<char>(u));
                } else if (u < 0x800U) {
                    s.push_back(static_cast<char>(0xc0U | (u >> 6U)));
                    s.push_back(static_cast<char>(0x80U | (u & 0x3fU)));
                } else {
                    s.push_back(static_cast<char>(0xe0U | (u >> 12U)));
                    s.push_back(static_cast<char>(0x80U | ((u >> 6U) & 0x3fU)));
                    s.push_back(static_cast<char>(0x80U | (u & 0x3fU)));
                }
            }
            return PlistValue::make_string(std::move(s));
        }
        case 0xaU: { // Array
            const auto count = read_count(lo);
            if (!count || pos > offset_table_off || *count * object_ref_size > offset_table_off - pos) return std::nullopt;
            PlistValue::Array arr;
            arr.reserve(*count);
            for (std::size_t i = 0U; i < *count; ++i) {
                const std::uint64_t ref = read_u_be(data, pos + i * object_ref_size, object_ref_size);
                auto elem = self(self, ref, depth + 1);
                if (!elem) return std::nullopt;
                arr.push_back(std::move(*elem));
            }
            return PlistValue::make_array(std::move(arr));
        }
        case 0xdU: { // Dict
            const auto count = read_count(lo);
            if (!count || pos > offset_table_off || *count * 2U * object_ref_size > offset_table_off - pos) return std::nullopt;
            PlistValue::Dict dict;
            dict.reserve(*count);
            for (std::size_t i = 0U; i < *count; ++i) {
                const std::uint64_t kref = read_u_be(data, pos + i * object_ref_size, object_ref_size);
                const std::uint64_t vref = read_u_be(data, pos + (*count + i) * object_ref_size, object_ref_size);
                auto kval = self(self, kref, depth + 1);
                auto vval = self(self, vref, depth + 1);
                if (!kval || !vval) return std::nullopt;
                const auto* ks = std::get_if<std::string>(&kval->value);
                if (ks == nullptr) continue;
                dict.emplace_back(*ks, std::move(*vval));
            }
            return PlistValue::make_dict(std::move(dict));
        }
        default:
            return PlistValue{};
        }
    };

    return decode(decode, top_object, 0);
}

[[nodiscard]] std::vector<std::string> extract_string_array(std::span<const std::byte> data) {
    std::vector<std::string> out;
    if (data.empty()) return out;
    if (const auto parsed = parse_bplist00(data)) {
        if (const auto* arr = std::get_if<PlistValue::Array>(&parsed->value)) {
            for (const auto& item : *arr) {
                if (const auto* s = std::get_if<std::string>(&item.value)) {
                    out.push_back(*s);
                }
            }
            return out;
        }
    }
    // Fallback minimal XML <string>...</string> extractor.
    const std::string text = bytes_to_string(data);
    std::size_t pos = 0U;
    while ((pos = text.find("<string>", pos)) != std::string::npos) {
        pos += 8U;
        const std::size_t end = text.find("</string>", pos);
        if (end == std::string::npos) break;
        out.push_back(text.substr(pos, end - pos));
        pos = end + 9U;
    }
    return out;
}

[[nodiscard]] bool regex_matches_key(std::string_view pattern, std::string_view key) {
    try {
        const std::regex re(pattern.begin(), pattern.end(), std::regex::ECMAScript);
        return std::regex_search(key.begin(), key.end(), re);
    } catch (const std::regex_error&) {
        return key == pattern;
    }
}

void send_config_simple_reply(
    MachContext& ctx,
    std::uint32_t reply_port,
    std::uint32_t req_id,
    std::span<const std::byte> extra) {
    if (reply_port == 0U) return;
    std::vector<std::byte> reply(36U + extra.size(), std::byte{0});
    write_u32_le(reply, 0U, static_cast<std::uint32_t>(kMachMsgTypeMoveSendOnce) << 8U);
    write_u32_le(reply, 4U, static_cast<std::uint32_t>(reply.size()));
    write_u32_le(reply, 12U, reply_port);
    write_u32_le(reply, 20U, req_id + 100U);
    write_ndr(reply, 24U);
    write_u32_le(reply, 32U, 0U); // kern_return_t == KERN_SUCCESS
    if (!extra.empty()) {
        std::copy(extra.begin(), extra.end(), reply.begin() + 36U);
    }
    (void)ctx.enqueue_host_reply(reply_port, std::move(reply));
}

void send_config_status_reply(MachContext& ctx, std::uint32_t reply_port, std::uint32_t req_id, std::uint32_t sc_status) {
    std::array<std::byte, 4> extra{};
    write_u32_le(extra, 0U, sc_status);
    send_config_simple_reply(ctx, reply_port, req_id, extra);
}

void send_config_instance_status_reply(
    MachContext& ctx,
    std::uint32_t reply_port,
    std::uint32_t req_id,
    std::uint32_t instance,
    std::uint32_t sc_status) {
    std::array<std::byte, 8> extra{};
    write_u32_le(extra, 0U, instance);
    write_u32_le(extra, 4U, sc_status);
    send_config_simple_reply(ctx, reply_port, req_id, extra);
}

void send_config_ool_reply(
    MachContext& ctx,
    std::uint32_t reply_port,
    std::uint32_t req_id,
    std::vector<std::byte> payload,
    std::span<const std::byte> trailing) {
    if (reply_port == 0U) return;
    std::vector<std::byte> reply(56U + trailing.size(), std::byte{0});
    write_u32_le(reply, 0U, kMachMsgBitsComplex | (static_cast<std::uint32_t>(kMachMsgTypeMoveSendOnce) << 8U));
    write_u32_le(reply, 4U, static_cast<std::uint32_t>(reply.size()));
    write_u32_le(reply, 12U, reply_port);
    write_u32_le(reply, 20U, req_id + 100U);
    write_u32_le(reply, 24U, 1U); // 1 OOL descriptor
    reply[0x24U] = std::byte{1};  // deallocate = true
    reply[0x25U] = std::byte{1};  // copy = virtual
    reply[0x26U] = std::byte{0};
    reply[0x27U] = std::byte{1};  // MACH_MSG_OOL_DESCRIPTOR
    const auto sz = static_cast<std::uint32_t>(payload.size());
    write_u32_le(reply, 0x28U, sz);
    write_ndr(reply, 0x2cU);
    write_u32_le(reply, 0x34U, sz);
    if (!trailing.empty()) {
        std::copy(trailing.begin(), trailing.end(), reply.begin() + 56U);
    }
    std::vector<MachMessageOolMemory> ools;
    if (!payload.empty()) {
        ools.push_back(MachMessageOolMemory{std::move(payload), 0x1cU, 0ULL, 1U});
    }
    (void)ctx.enqueue_ool_reply(reply_port, std::move(reply), std::move(ools));
}

struct StoreEntry {
    std::vector<std::byte> raw_plist;
    std::optional<PlistValue> parsed;
    std::uint32_t instance{1U};
};

struct ConfigSession {
    std::uint32_t session_id{};
    std::uint32_t notify_port{0U};
    std::uint32_t notify_msgid{0U};
    bool notify_pending{false};
    std::unordered_set<std::string> watched_keys;
    std::vector<std::string> watched_patterns;
    std::vector<std::string> changed_keys;
};

struct ConfigdState {
    std::mutex mutex;
    std::uint32_t next_session_id{1U};
    std::uint32_t next_instance{1U};
    std::unordered_map<std::string, StoreEntry> store;
    std::unordered_map<std::uint32_t, std::shared_ptr<ConfigSession>> sessions;

    ConfigdState() {
        install_defaults();
    }

    void put_default(std::string key, PlistValue val) {
        StoreEntry entry{};
        entry.raw_plist = serialize_plist_xml(val);
        entry.parsed = std::move(val);
        entry.instance = next_instance++;
        store[std::move(key)] = std::move(entry);
    }

    void install_defaults() {
        // Setup:/System -> SCDynamicStoreCopyComputerName
        put_default("Setup:/System", PlistValue::make_dict({
            {"ComputerName", PlistValue::make_string("mac-os-arm")},
            {"ComputerNameEncoding", PlistValue::make_int(0x08000100)},
            {"HostName", PlistValue::make_string("mac-os-arm.local")},
        }));
        put_default("Setup:/Network/HostNames", PlistValue::make_dict({
            {"LocalHostName", PlistValue::make_string("mac-os-arm")},
        }));

        // State:/Users/ConsoleUser -> SCDynamicStoreCopyConsoleUser
        put_default("State:/Users/ConsoleUser", PlistValue::make_dict({
            {"Name", PlistValue::make_string("macosarm")},
            {"UID", PlistValue::make_int(501)},
            {"GID", PlistValue::make_int(20)},
        }));

        // State:/Network/Global/Proxies -> SCDynamicStoreCopyProxies
        put_default("State:/Network/Global/Proxies", PlistValue::make_dict({
            {"HTTPEnable", PlistValue::make_int(0)},
            {"HTTPSEnable", PlistValue::make_int(0)},
            {"FTPPassive", PlistValue::make_int(1)},
            {"ExceptionsList", PlistValue::make_array({
                PlistValue::make_string("*.local"),
                PlistValue::make_string("169.254/16"),
            })},
        }));

        // Network global IPv4 / DNS / en0 / lo0
        put_default("State:/Network/Global/IPv4", PlistValue::make_dict({
            {"PrimaryInterface", PlistValue::make_string("en0")},
            {"PrimaryService", PlistValue::make_string("macosarm-en0")},
            {"Router", PlistValue::make_string("127.0.0.1")},
        }));
        put_default("State:/Network/Global/DNS", PlistValue::make_dict({
            {"ServerAddresses", PlistValue::make_array({
                PlistValue::make_string("127.0.0.1"),
            })},
        }));
        put_default("State:/Network/Interface/en0/IPv4", PlistValue::make_dict({
            {"Addresses", PlistValue::make_array({PlistValue::make_string("127.0.0.1")})},
            {"SubnetMasks", PlistValue::make_array({PlistValue::make_string("255.0.0.0")})},
        }));
        put_default("State:/Network/Interface/lo0/IPv4", PlistValue::make_dict({
            {"Addresses", PlistValue::make_array({PlistValue::make_string("127.0.0.1")})},
            {"SubnetMasks", PlistValue::make_array({PlistValue::make_string("255.0.0.0")})},
        }));
    }

    void record_change(MachContext& ctx, const std::string& key) {
        for (auto& [sid, sess] : sessions) {
            if (!sess) continue;
            bool matched = sess->watched_keys.contains(key);
            if (!matched) {
                for (const auto& pat : sess->watched_patterns) {
                    if (regex_matches_key(pat, key)) {
                        matched = true;
                        break;
                    }
                }
            }
            if (!matched) continue;
            if (std::find(sess->changed_keys.begin(), sess->changed_keys.end(), key) == sess->changed_keys.end()) {
                sess->changed_keys.push_back(key);
            }
            if (!sess->notify_pending && sess->notify_port != 0U && ctx.is_receive_port(sess->notify_port)) {
                sess->notify_pending = true;
                std::vector<std::byte> note(24U, std::byte{0});
                write_u32_le(note, 0U, 0x13U); // MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0)
                write_u32_le(note, 4U, 24U);
                write_u32_le(note, 12U, sess->notify_port);
                write_u32_le(note, 20U, sess->notify_msgid);
                (void)ctx.enqueue_host_reply(sess->notify_port, std::move(note));
            }
        }
    }
};

std::uint32_t handle_config_session_request(
    const std::shared_ptr<ConfigdState>& state,
    const std::shared_ptr<ConfigSession>& session,
    MachContext& ctx,
    const MachContext::HostMachRequest& req) {
    const std::uint32_t id = req.message_id;
    std::lock_guard<std::mutex> lock(state->mutex);

    switch (id) {
    case kConfigMigList: { // 20008: OOL pattern, +0x38 isRegex -> 60B OOL XML array + sc_status
        std::string pattern;
        if (!req.out_of_line_memory.empty()) {
            pattern = bytes_to_string(req.out_of_line_memory[0].bytes);
        }
        const bool is_regex = req.bytes.size() >= 0x3cU ? (read_u32_le(req.bytes, 0x38U) != 0U) : true;
        PlistValue::Array keys;
        for (const auto& [k, entry] : state->store) {
            static_cast<void>(entry);
            if (pattern.empty() || (is_regex ? regex_matches_key(pattern, k) : (k == pattern))) {
                keys.push_back(PlistValue::make_string(k));
            }
        }
        std::sort(keys.begin(), keys.end(), [](const PlistValue& a, const PlistValue& b) {
            return std::get<std::string>(a.value) < std::get<std::string>(b.value);
        });
        std::array<std::byte, 4> trailing{};
        write_u32_le(trailing, 0U, kScStatusOk);
        send_config_ool_reply(ctx, req.reply_port, id, serialize_plist_xml(PlistValue::make_array(std::move(keys))), trailing);
        return kMachMsgSuccess;
    }
    case kConfigMigAdd:
    case kConfigMigAddSession: { // 20009 / 20014: OOL[0]=key, OOL[1]=data -> 44B (instance, status)
        if (req.out_of_line_memory.size() < 2U) {
            send_config_instance_status_reply(ctx, req.reply_port, id, 0U, kScStatusInvalidArgument);
            return kMachMsgSuccess;
        }
        const std::string key = bytes_to_string(req.out_of_line_memory[0].bytes);
        if (state->store.contains(key)) {
            send_config_instance_status_reply(ctx, req.reply_port, id, 0U, kScStatusKeyExists);
            return kMachMsgSuccess;
        }
        StoreEntry entry{};
        entry.raw_plist = req.out_of_line_memory[1].bytes;
        entry.parsed = parse_bplist00(entry.raw_plist);
        entry.instance = state->next_instance++;
        const std::uint32_t inst = entry.instance;
        state->store[key] = std::move(entry);
        state->record_change(ctx, key);
        send_config_instance_status_reply(ctx, req.reply_port, id, inst, kScStatusOk);
        return kMachMsgSuccess;
    }
    case kConfigMigGet: { // 20010: OOL[0]=key -> 64B OOL data + instance + sc_status
        if (req.out_of_line_memory.empty()) {
            std::array<std::byte, 8> trailing{};
            write_u32_le(trailing, 0U, 0U);
            write_u32_le(trailing, 4U, kScStatusInvalidArgument);
            send_config_ool_reply(ctx, req.reply_port, id, {}, trailing);
            return kMachMsgSuccess;
        }
        const std::string key = bytes_to_string(req.out_of_line_memory[0].bytes);
        const auto it = state->store.find(key);
        std::array<std::byte, 8> trailing{};
        if (it == state->store.end()) {
            write_u32_le(trailing, 0U, 0U);
            write_u32_le(trailing, 4U, kScStatusNoKey);
            send_config_ool_reply(ctx, req.reply_port, id, {}, trailing);
            return kMachMsgSuccess;
        }
        write_u32_le(trailing, 0U, it->second.instance);
        write_u32_le(trailing, 4U, kScStatusOk);
        send_config_ool_reply(ctx, req.reply_port, id, it->second.raw_plist, trailing);
        return kMachMsgSuccess;
    }
    case kConfigMigSet: { // 20011: OOL[0]=key, OOL[1]=data -> 44B (instance, status)
        if (req.out_of_line_memory.size() < 2U) {
            send_config_instance_status_reply(ctx, req.reply_port, id, 0U, kScStatusInvalidArgument);
            return kMachMsgSuccess;
        }
        const std::string key = bytes_to_string(req.out_of_line_memory[0].bytes);
        StoreEntry entry{};
        entry.raw_plist = req.out_of_line_memory[1].bytes;
        entry.parsed = parse_bplist00(entry.raw_plist);
        entry.instance = state->next_instance++;
        const std::uint32_t inst = entry.instance;
        state->store[key] = std::move(entry);
        state->record_change(ctx, key);
        send_config_instance_status_reply(ctx, req.reply_port, id, inst, kScStatusOk);
        return kMachMsgSuccess;
    }
    case kConfigMigRemove: { // 20012: OOL[0]=key -> 40B (status)
        if (req.out_of_line_memory.empty()) {
            send_config_status_reply(ctx, req.reply_port, id, kScStatusInvalidArgument);
            return kMachMsgSuccess;
        }
        const std::string key = bytes_to_string(req.out_of_line_memory[0].bytes);
        const std::size_t removed = state->store.erase(key);
        if (removed > 0U) {
            state->record_change(ctx, key);
            send_config_status_reply(ctx, req.reply_port, id, kScStatusOk);
        } else {
            send_config_status_reply(ctx, req.reply_port, id, kScStatusNoKey);
        }
        return kMachMsgSuccess;
    }
    case kConfigMigNotify: { // 20015: OOL[0]=key -> trigger change notifications
        if (!req.out_of_line_memory.empty()) {
            state->record_change(ctx, bytes_to_string(req.out_of_line_memory[0].bytes));
        }
        send_config_status_reply(ctx, req.reply_port, id, kScStatusOk);
        return kMachMsgSuccess;
    }
    case kConfigMigGetMultiple: { // 20016: OOL[0]=keys array, OOL[1]=patterns array -> 60B OOL dict + status
        std::vector<std::string> req_keys;
        std::vector<std::string> req_patterns;
        if (req.out_of_line_memory.size() >= 1U) req_keys = extract_string_array(req.out_of_line_memory[0].bytes);
        if (req.out_of_line_memory.size() >= 2U) req_patterns = extract_string_array(req.out_of_line_memory[1].bytes);

        std::unordered_set<std::string> matched;
        for (const auto& k : req_keys) {
            if (state->store.contains(k)) matched.insert(k);
        }
        for (const auto& pat : req_patterns) {
            for (const auto& [k, entry] : state->store) {
                static_cast<void>(entry);
                if (regex_matches_key(pat, k)) matched.insert(k);
            }
        }
        PlistValue::Dict result_dict;
        for (const auto& k : matched) {
            const auto& entry = state->store[k];
            // _SCUnserializeMultiple expects each dict value to be CFData holding the serialized inner plist.
            result_dict.emplace_back(k, PlistValue{entry.raw_plist});
        }
        std::array<std::byte, 4> trailing{};
        write_u32_le(trailing, 0U, kScStatusOk);
        send_config_ool_reply(ctx, req.reply_port, id, serialize_plist_xml(PlistValue::make_dict(std::move(result_dict))), trailing);
        return kMachMsgSuccess;
    }
    case kConfigMigSetMultiple: { // 20017: OOL[0]=set dict (key -> CFData plist), OOL[1]=remove keys, OOL[2]=notify keys
        if (req.out_of_line_memory.size() >= 1U && !req.out_of_line_memory[0].bytes.empty()) {
            if (const auto parsed = parse_bplist00(req.out_of_line_memory[0].bytes)) {
                if (const auto* dict = std::get_if<PlistValue::Dict>(&parsed->value)) {
                    for (const auto& [k, v] : *dict) {
                        StoreEntry entry{};
                        if (const auto* raw_data = std::get_if<std::vector<std::byte>>(&v.value)) {
                            entry.raw_plist = *raw_data;
                            entry.parsed = parse_bplist00(entry.raw_plist);
                        } else {
                            entry.raw_plist = serialize_plist_xml(v);
                            entry.parsed = v;
                        }
                        entry.instance = state->next_instance++;
                        state->store[k] = std::move(entry);
                        state->record_change(ctx, k);
                    }
                }
            }
        }
        if (req.out_of_line_memory.size() >= 2U && !req.out_of_line_memory[1].bytes.empty()) {
            for (const auto& k : extract_string_array(req.out_of_line_memory[1].bytes)) {
                if (state->store.erase(k) > 0U) {
                    state->record_change(ctx, k);
                }
            }
        }
        if (req.out_of_line_memory.size() >= 3U && !req.out_of_line_memory[2].bytes.empty()) {
            for (const auto& k : extract_string_array(req.out_of_line_memory[2].bytes)) {
                state->record_change(ctx, k);
            }
        }
        send_config_status_reply(ctx, req.reply_port, id, kScStatusOk);
        return kMachMsgSuccess;
    }
    case kConfigMigNotifyAdd: { // 20018: OOL[0]=key, +0x38 isRegex
        if (!req.out_of_line_memory.empty()) {
            const std::string key = bytes_to_string(req.out_of_line_memory[0].bytes);
            const bool is_regex = req.bytes.size() >= 0x3cU && read_u32_le(req.bytes, 0x38U) != 0U;
            if (is_regex) {
                session->watched_patterns.push_back(key);
            } else {
                session->watched_keys.insert(key);
            }
        }
        send_config_status_reply(ctx, req.reply_port, id, kScStatusOk);
        return kMachMsgSuccess;
    }
    case kConfigMigNotifyRemove: { // 20019: OOL[0]=key, +0x38 isRegex
        if (!req.out_of_line_memory.empty()) {
            const std::string key = bytes_to_string(req.out_of_line_memory[0].bytes);
            const bool is_regex = req.bytes.size() >= 0x3cU && read_u32_le(req.bytes, 0x38U) != 0U;
            if (is_regex) {
                std::erase(session->watched_patterns, key);
            } else {
                session->watched_keys.erase(key);
            }
        }
        send_config_status_reply(ctx, req.reply_port, id, kScStatusOk);
        return kMachMsgSuccess;
    }
    case kConfigMigNotifySet: { // 20025: OOL[0]=keys array, OOL[1]=patterns array
        session->watched_keys.clear();
        session->watched_patterns.clear();
        if (req.out_of_line_memory.size() >= 1U) {
            for (const auto& k : extract_string_array(req.out_of_line_memory[0].bytes)) {
                session->watched_keys.insert(k);
            }
        }
        if (req.out_of_line_memory.size() >= 2U) {
            session->watched_patterns = extract_string_array(req.out_of_line_memory[1].bytes);
        }
        send_config_status_reply(ctx, req.reply_port, id, kScStatusOk);
        return kMachMsgSuccess;
    }
    case kConfigMigNotifyChanges: { // 20020: -> 60B OOL XML array of changed keys + sc_status
        PlistValue::Array changed;
        for (const auto& k : session->changed_keys) {
            changed.push_back(PlistValue::make_string(k));
        }
        session->changed_keys.clear();
        session->notify_pending = false;
        std::array<std::byte, 4> trailing{};
        write_u32_le(trailing, 0U, kScStatusOk);
        send_config_ool_reply(ctx, req.reply_port, id, serialize_plist_xml(PlistValue::make_array(std::move(changed))), trailing);
        return kMachMsgSuccess;
    }
    case kConfigMigNotifyPort: { // 20021: complex 1 port descriptor at +0x1c, +0x30 msgid
        if (req.complex && req.bytes.size() >= 0x34U) {
            session->notify_port = read_u32_le(req.bytes, 0x1cU);
            session->notify_msgid = read_u32_le(req.bytes, 0x30U);
            session->notify_pending = false;
        }
        send_config_status_reply(ctx, req.reply_port, id, kScStatusOk);
        return kMachMsgSuccess;
    }
    case kConfigMigNotifyCancel: { // 20024
        session->notify_port = 0U;
        session->notify_pending = false;
        send_config_status_reply(ctx, req.reply_port, id, kScStatusOk);
        return kMachMsgSuccess;
    }
    default: {
        send_config_status_reply(ctx, req.reply_port, id, kScStatusOk);
        return kMachMsgSuccess;
    }
    }
}

} // namespace

void install_host_configd(MachContext& context) {
    if (context.lookup_host_service(kHostConfigdServiceName)) return;
    auto state = std::make_shared<ConfigdState>();

    (void)context.register_host_service(
        std::string(kHostConfigdServiceName),
        [state](MachContext& ctx, const MachContext::HostMachRequest& req) -> std::uint32_t {
            if (req.message_id != kConfigMigOpen) {
                send_config_status_reply(ctx, req.reply_port, req.message_id, kScStatusInvalidArgument);
                return kMachMsgSuccess;
            }
            auto session = std::make_shared<ConfigSession>();
            std::uint32_t sid = 0U;
            {
                std::lock_guard<std::mutex> lock(state->mutex);
                sid = state->next_session_id++;
                session->session_id = sid;
                state->sessions[sid] = session;
            }
            const std::uint32_t sess_port = ctx.register_host_service(
                "com.apple.SystemConfiguration.configd.session." + std::to_string(sid),
                [state, session](MachContext& sctx, const MachContext::HostMachRequest& sreq) -> std::uint32_t {
                    return handle_config_session_request(state, session, sctx, sreq);
                });

            // 52-byte (0x34) complex reply: 1 port descriptor (sess_port) + NDR + sc_status(0).
            std::vector<std::byte> reply(0x34U, std::byte{0});
            write_u32_le(reply, 0U, kMachMsgBitsComplex | (static_cast<std::uint32_t>(kMachMsgTypeMoveSendOnce) << 8U));
            write_u32_le(reply, 4U, 0x34U);
            write_u32_le(reply, 12U, req.reply_port);
            write_u32_le(reply, 20U, req.message_id + 100U);
            write_u32_le(reply, 24U, 1U); // 1 port descriptor
            write_u32_le(reply, 0x1cU, sess_port);
            reply[0x26U] = std::byte{17}; // MACH_MSG_TYPE_PORT_SEND
            reply[0x27U] = std::byte{0};  // MACH_MSG_PORT_DESCRIPTOR
            write_ndr(reply, 0x28U);
            write_u32_le(reply, 0x30U, kScStatusOk);
            (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply));
            return kMachMsgSuccess;
        });
}

} // namespace macosarm
