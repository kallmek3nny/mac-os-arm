#include "macosarm/host_cfprefsd.hpp"
#include "macosarm/mach_bootstrap.hpp"

#include <algorithm>
#include <bit>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iomanip>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace macosarm {

namespace {

constexpr std::size_t kCfprefsShmBytes = 0x4000U; // 16 KB = 4096 uint32_t slots
constexpr std::int64_t kCfprefsMaxSlots = 4095;

constexpr std::int64_t kOpSource        = 1;
constexpr std::int64_t kOpAgentCheckIn  = 2;
constexpr std::int64_t kOpFlushManaged  = 3;
constexpr std::int64_t kOpFlushDomain   = 4;
constexpr std::int64_t kOpMulti         = 5;
constexpr std::int64_t kOpUserDeleted   = 6;
constexpr std::int64_t kOpObserve       = 7;
constexpr std::int64_t kOpUnobserve     = 8;
constexpr std::int64_t kOpCopyObservers = 9;
constexpr std::int64_t kOpSyncAll       = 999;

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

// Decode a bplist00 binary property list blob (emitted by _CFPrefsEncodeValueIntoMessage
// for CFNumber, CFData, CFDate, CFArray, and CFDictionary) into an XpcValue tree.
[[nodiscard]] std::optional<XpcValue> decode_bplist00_value(std::span<const std::byte> data) {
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
        num_objects == 0U || num_objects > 8192U || top_object >= num_objects ||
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
        const std::size_t n = std::size_t{1U} << (hdr & 0x0fU);
        if (n > 8U || pos + n > offset_table) return std::nullopt;
        const std::uint64_t v = read_u_be(data, pos, n);
        pos += n;
        return static_cast<std::size_t>(v);
    };

    const auto decode_node = [&](auto&& self, std::uint64_t idx, int depth) -> std::optional<XpcValue> {
        if (depth > 32) return std::nullopt;
        const auto off_opt = obj_offset(idx);
        if (!off_opt) return std::nullopt;
        std::size_t pos = *off_opt;
        const std::uint8_t marker = std::to_integer<std::uint8_t>(data[pos++]);
        const std::uint8_t hi = marker >> 4U;
        const std::uint8_t lo = marker & 0x0fU;
        switch (hi) {
        case 0x0U: {
            if (lo == 0x8U) {
                XpcValue v{XpcValue::Kind::boolean};
                v.bool_value = false;
                return v;
            }
            if (lo == 0x9U) {
                XpcValue v{XpcValue::Kind::boolean};
                v.bool_value = true;
                return v;
            }
            return XpcValue{XpcValue::Kind::null_value};
        }
        case 0x1U: { // Integer (signed big-endian if 8 bytes; unsigned otherwise)
            const std::size_t n = std::size_t{1U} << lo;
            if (n > 8U || pos + n > offset_table) return std::nullopt;
            const std::uint64_t raw = read_u_be(data, pos, n);
            XpcValue v{XpcValue::Kind::int64};
            v.int64_value = static_cast<std::int64_t>(raw);
            return v;
        }
        case 0x2U: { // Real (4-byte float or 8-byte double)
            const std::size_t n = std::size_t{1U} << lo;
            if ((n != 4U && n != 8U) || pos + n > offset_table) return std::nullopt;
            double d = 0.0;
            if (n == 4U) {
                const auto bits = static_cast<std::uint32_t>(read_u_be(data, pos, 4U));
                d = static_cast<double>(std::bit_cast<float>(bits));
            } else {
                const auto bits = read_u_be(data, pos, 8U);
                d = std::bit_cast<double>(bits);
            }
            XpcValue v{XpcValue::Kind::double_value};
            v.uint64_value = std::bit_cast<std::uint64_t>(d);
            return v;
        }
        case 0x3U: { // Date (8-byte double seconds since 2001-01-01 -> XPC date ns since 1970-01-01)
            if (pos + 8U > offset_table) return std::nullopt;
            const double cf_sec = std::bit_cast<double>(read_u_be(data, pos, 8U));
            const double unix_sec = cf_sec + 978307200.0;
            XpcValue v{XpcValue::Kind::date};
            v.uint64_value = static_cast<std::uint64_t>(static_cast<std::int64_t>(unix_sec * 1000000000.0));
            return v;
        }
        case 0x4U: { // Raw data
            const auto len = read_length(pos, lo);
            if (!len || pos + *len > offset_table) return std::nullopt;
            XpcValue v{XpcValue::Kind::data};
            v.data_value.assign(
                data.begin() + static_cast<std::ptrdiff_t>(pos),
                data.begin() + static_cast<std::ptrdiff_t>(pos + *len));
            return v;
        }
        case 0x5U: { // ASCII string
            const auto len = read_length(pos, lo);
            if (!len || pos + *len > offset_table) return std::nullopt;
            XpcValue v{XpcValue::Kind::string};
            v.string_value.reserve(*len);
            for (std::size_t i = 0U; i < *len; ++i) {
                v.string_value.push_back(static_cast<char>(std::to_integer<unsigned char>(data[pos + i])));
            }
            return v;
        }
        case 0x6U: { // UTF-16BE string -> UTF-8
            const auto chars = read_length(pos, lo);
            if (!chars || *chars > (offset_table - pos) / 2U) return std::nullopt;
            XpcValue v{XpcValue::Kind::string};
            for (std::size_t i = 0U; i < *chars; ++i) {
                const std::uint16_t u = static_cast<std::uint16_t>(read_u_be(data, pos + i * 2U, 2U));
                if (u < 0x80U) {
                    v.string_value.push_back(static_cast<char>(u));
                } else if (u < 0x800U) {
                    v.string_value.push_back(static_cast<char>(0xc0U | (u >> 6U)));
                    v.string_value.push_back(static_cast<char>(0x80U | (u & 0x3fU)));
                } else {
                    v.string_value.push_back(static_cast<char>(0xe0U | (u >> 12U)));
                    v.string_value.push_back(static_cast<char>(0x80U | ((u >> 6U) & 0x3fU)));
                    v.string_value.push_back(static_cast<char>(0x80U | (u & 0x3fU)));
                }
            }
            return v;
        }
        case 0xaU: { // Array
            const auto count = read_length(pos, lo);
            if (!count || *count > 2048U || pos + (*count * ref_size) > offset_table) return std::nullopt;
            XpcValue v{XpcValue::Kind::array};
            v.array_value.reserve(*count);
            for (std::size_t i = 0U; i < *count; ++i) {
                const std::uint64_t ref = read_u_be(data, pos + i * ref_size, ref_size);
                auto elem = self(self, ref, depth + 1);
                if (!elem) return std::nullopt;
                v.array_value.push_back(std::move(*elem));
            }
            return v;
        }
        case 0xdU: { // Dictionary
            const auto count = read_length(pos, lo);
            if (!count || *count > 2048U || pos + (*count * 2U * ref_size) > offset_table) return std::nullopt;
            XpcValue v{XpcValue::Kind::dictionary};
            v.dict_value = std::make_shared<XpcDictionary>();
            const std::size_t vals_base = pos + (*count * ref_size);
            for (std::size_t i = 0U; i < *count; ++i) {
                const std::uint64_t kref = read_u_be(data, pos + i * ref_size, ref_size);
                const std::uint64_t vref = read_u_be(data, vals_base + i * ref_size, ref_size);
                auto kv = self(self, kref, depth + 1);
                auto vv = self(self, vref, depth + 1);
                if (kv && vv && kv->kind == XpcValue::Kind::string) {
                    v.dict_value->entries.push_back({std::move(kv->string_value), std::move(*vv)});
                }
            }
            return v;
        }
        default:
            return std::nullopt;
        }
    };

    return decode_node(decode_node, top_object, 0);
}

[[nodiscard]] XpcValue normalize_incoming_pref_value(const XpcValue& raw) {
    if (raw.kind == XpcValue::Kind::data) {
        if (auto decoded = decode_bplist00_value(raw.data_value)) {
            return std::move(*decoded);
        }
    }
    return raw;
}

[[nodiscard]] XpcValue make_xpc_string(std::string value) {
    XpcValue v{XpcValue::Kind::string};
    v.string_value = std::move(value);
    return v;
}

[[nodiscard]] XpcValue make_xpc_int64(std::int64_t value) {
    XpcValue v{XpcValue::Kind::int64};
    v.int64_value = value;
    return v;
}

[[nodiscard]] XpcValue make_xpc_uint64(std::uint64_t value) {
    XpcValue v{XpcValue::Kind::uint64};
    v.uint64_value = value;
    return v;
}

[[nodiscard]] XpcValue make_xpc_bool(bool value) {
    XpcValue v{XpcValue::Kind::boolean};
    v.bool_value = value;
    return v;
}

[[nodiscard]] XpcValue make_xpc_data(std::vector<std::byte> bytes) {
    XpcValue v{XpcValue::Kind::data};
    v.data_value = std::move(bytes);
    return v;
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

[[nodiscard]] std::string format_iso8601_utc(std::int64_t unix_seconds) {
    // Portable Howard Hinnant civil-from-days algorithm (zero timezone/CRT dependency).
    std::int64_t days = unix_seconds / 86400;
    std::int64_t rem = unix_seconds % 86400;
    if (rem < 0) {
        rem += 86400;
        days -= 1;
    }
    const std::int64_t hour = rem / 3600;
    const std::int64_t minute = (rem % 3600) / 60;
    const std::int64_t second = rem % 60;

    const std::int64_t z = days + 719468;
    const std::int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    const std::uint64_t doe = static_cast<std::uint64_t>(z - era * 146097);
    const std::uint64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    const std::int64_t y = static_cast<std::int64_t>(yoe) + era * 400;
    const std::uint64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const std::uint64_t mp = (5 * doy + 2) / 153;
    const std::uint64_t d = doy - (153 * mp + 2) / 5 + 1;
    const std::uint64_t m = mp + (mp < 10 ? 3 : -9);
    const std::int64_t year = y + (m <= 2 ? 1 : 0);

    char buf[64];
    std::snprintf(buf, sizeof(buf), "%04lld-%02u-%02uT%02lld:%02lld:%02lldZ",
                  static_cast<long long>(year),
                  static_cast<unsigned>(m),
                  static_cast<unsigned>(d),
                  static_cast<long long>(hour),
                  static_cast<long long>(minute),
                  static_cast<long long>(second));
    return std::string(buf);
}

void serialize_xpc_value_as_plist_xml(std::string& xml, const XpcValue& value, int depth = 0) {
    if (depth > 32) {
        xml += "<string></string>\n";
        return;
    }
    switch (value.kind) {
    case XpcValue::Kind::boolean:
        xml += value.bool_value ? "<true/>\n" : "<false/>\n";
        break;
    case XpcValue::Kind::int64:
        xml += "<integer>" + std::to_string(value.int64_value) + "</integer>\n";
        break;
    case XpcValue::Kind::uint64:
        xml += "<integer>" + std::to_string(value.uint64_value) + "</integer>\n";
        break;
    case XpcValue::Kind::double_value: {
        const double d = std::bit_cast<double>(value.uint64_value);
        if (std::isfinite(d)) {
            std::ostringstream oss;
            oss << std::setprecision(17) << d;
            xml += "<real>" + oss.str() + "</real>\n";
        } else {
            xml += "<real>0.0</real>\n";
        }
        break;
    }
    case XpcValue::Kind::date: {
        const std::int64_t ns = static_cast<std::int64_t>(value.uint64_value);
        xml += "<date>" + format_iso8601_utc(ns / 1000000000LL) + "</date>\n";
        break;
    }
    case XpcValue::Kind::data:
    case XpcValue::Kind::uuid:
        xml += "<data>" + base64_encode(value.data_value) + "</data>\n";
        break;
    case XpcValue::Kind::string:
        xml += "<string>" + xml_escape(value.string_value) + "</string>\n";
        break;
    case XpcValue::Kind::array:
        xml += "<array>\n";
        for (const auto& elem : value.array_value) {
            serialize_xpc_value_as_plist_xml(xml, elem, depth + 1);
        }
        xml += "</array>\n";
        break;
    case XpcValue::Kind::dictionary:
        xml += "<dict>\n";
        if (value.dict_value) {
            for (const auto& entry : value.dict_value->entries) {
                if (entry.value.kind == XpcValue::Kind::null_value) continue;
                xml += "<key>" + xml_escape(entry.key) + "</key>";
                serialize_xpc_value_as_plist_xml(xml, entry.value, depth + 1);
            }
        }
        xml += "</dict>\n";
        break;
    case XpcValue::Kind::null_value:
    case XpcValue::Kind::mach_send:
    case XpcValue::Kind::mach_recv:
        xml += "<string></string>\n";
        break;
    }
}

[[nodiscard]] std::vector<std::byte> serialize_domain_plist_xml(
    const std::map<std::string, XpcValue>& entries) {
    std::string xml;
    xml.reserve(256U + entries.size() * 64U);
    xml += "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
           "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
           "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
           "<plist version=\"1.0\">\n<dict>\n";
    for (const auto& [k, v] : entries) {
        if (v.kind == XpcValue::Kind::null_value) continue;
        xml += "<key>" + xml_escape(k) + "</key>";
        serialize_xpc_value_as_plist_xml(xml, v, 0);
    }
    xml += "</dict>\n</plist>\n";

    std::vector<std::byte> out(xml.size());
    for (std::size_t i = 0U; i < xml.size(); ++i) {
        out[i] = static_cast<std::byte>(static_cast<unsigned char>(xml[i]));
    }
    return out;
}

[[nodiscard]] std::string canonicalize_domain(std::string_view raw_domain) {
    if (raw_domain.empty() || raw_domain == "kCFPreferencesAnyApplication" ||
        raw_domain == "NSGlobalDomain" || raw_domain == ".GlobalPreferences") {
        return ".GlobalPreferences";
    }
    return std::string(raw_domain);
}

struct DomainStore {
    std::int64_t shmem_index{1};
    std::uint32_t generation{1U};
    std::map<std::string, XpcValue> values;
};

struct CfprefsdRoleState {
    std::string shm_name;
    std::shared_ptr<PosixShmBacking> shm_backing;
    std::mutex mutex;
    std::int64_t next_shmem_index{1};
    std::unordered_map<std::string, DomainStore> domains;

    void write_shm_slot(std::int64_t index, std::uint32_t value) {
        if (!shm_backing || index < 0 || index > kCfprefsMaxSlots) return;
        shm_backing->store_u32(static_cast<std::size_t>(index) * 4U, value);
    }

    DomainStore& get_or_create_domain(const std::string& key) {
        auto it = domains.find(key);
        if (it != domains.end()) return it->second;
        DomainStore store;
        store.shmem_index = next_shmem_index <= kCfprefsMaxSlots ? next_shmem_index++ : 1;
        store.generation = 1U;
        write_shm_slot(store.shmem_index, store.generation);
        auto [inserted, ok] = domains.emplace(key, std::move(store));
        static_cast<void>(ok);
        return inserted->second;
    }

    void seed_global_defaults() {
        auto& global = get_or_create_domain(".GlobalPreferences|0|0|");
        XpcValue langs{XpcValue::Kind::array};
        langs.array_value.push_back(make_xpc_string("en-US"));
        global.values.insert_or_assign("AppleLanguages", std::move(langs));
        global.values.insert_or_assign("AppleLocale", make_xpc_string("en_US"));
        global.values.insert_or_assign("AppleMetricUnits", make_xpc_bool(true));
        global.values.insert_or_assign("AppleMeasurementUnits", make_xpc_string("Centimeters"));
        global.values.insert_or_assign("AppleTemperatureUnit", make_xpc_string("Celsius"));
        global.generation += 1U;
        write_shm_slot(global.shmem_index, global.generation);
    }

    [[nodiscard]] std::string make_domain_key(const XpcDictionary& req) const {
        const std::string domain = canonicalize_domain(req.get_string("CFPreferencesDomain").value_or(""));
        const bool by_host = req.get_bool("CFPreferencesIsByHost").value_or(false);
        const bool managed = req.get_bool("CFPreferencesIsManaged").value_or(false);
        const std::string_view container = req.get_string("CFPreferencesContainer").value_or("");
        std::string key = domain;
        key.push_back('|');
        key.push_back(by_host ? '1' : '0');
        key.push_back('|');
        key.push_back(managed ? '1' : '0');
        key.push_back('|');
        key.append(container);
        return key;
    }

    [[nodiscard]] XpcDictionary process_message_locked(const XpcDictionary& req) {
        const std::int64_t op = req.get_int64("CFPreferencesOperation").value_or(kOpSource);

        if (op == kOpMulti) {
            XpcDictionary reply{};
            XpcValue replies{XpcValue::Kind::array};
            if (const XpcValue* msgs = req.find("CFPreferencesMessages");
                msgs && msgs->kind == XpcValue::Kind::array) {
                replies.array_value.reserve(msgs->array_value.size());
                for (const auto& elem : msgs->array_value) {
                    XpcValue sub_reply{XpcValue::Kind::dictionary};
                    if (elem.kind == XpcValue::Kind::dictionary && elem.dict_value) {
                        sub_reply.dict_value = std::make_shared<XpcDictionary>(
                            process_message_locked(*elem.dict_value));
                    } else {
                        sub_reply.dict_value = std::make_shared<XpcDictionary>();
                    }
                    replies.array_value.push_back(std::move(sub_reply));
                }
            }
            reply.entries.push_back({"CFPreferencesMessages", std::move(replies)});
            return reply;
        }

        if (op == kOpAgentCheckIn || op == kOpFlushManaged || op == kOpFlushDomain ||
            op == kOpUserDeleted || op == kOpSyncAll) {
            return XpcDictionary{};
        }

        if (op == kOpSource || op == kOpObserve || op == kOpUnobserve || op == kOpCopyObservers) {
            const std::string dkey = make_domain_key(req);
            DomainStore& store = get_or_create_domain(dkey);

            bool mutated = false;
            if (op == kOpSource) {
                if (req.get_bool("MultiKeySet").value_or(false)) {
                    if (const XpcValue* val = req.find("Value");
                        val && val->kind == XpcValue::Kind::dictionary && val->dict_value) {
                        for (const auto& entry : val->dict_value->entries) {
                            if (entry.value.kind == XpcValue::Kind::null_value) {
                                store.values.erase(entry.key);
                            } else {
                                store.values.insert_or_assign(
                                    entry.key, normalize_incoming_pref_value(entry.value));
                            }
                            mutated = true;
                        }
                    }
                } else if (const auto key = req.get_string("Key")) {
                    if (const XpcValue* val = req.find("Value")) {
                        if (val->kind == XpcValue::Kind::null_value) {
                            store.values.erase(std::string(*key));
                        } else {
                            store.values.insert_or_assign(
                                std::string(*key), normalize_incoming_pref_value(*val));
                        }
                        mutated = true;
                    }
                }
            }

            if (mutated) {
                store.generation += 1U;
                if (store.generation == 0U) store.generation = 1U;
                write_shm_slot(store.shmem_index, store.generation);
            }

            XpcDictionary reply{};
            reply.entries.push_back({"CFPreferencesShmemName", make_xpc_string(shm_name)});
            reply.entries.push_back({"CFPreferencesShmemIndex", make_xpc_int64(store.shmem_index)});
            reply.entries.push_back({"CFPreferencesShmemState", make_xpc_uint64(store.generation)});
            if (!mutated) {
                reply.entries.push_back({
                    "CFPreferencesPropertyList",
                    make_xpc_data(serialize_domain_plist_xml(store.values)),
                });
            }
            return reply;
        }

        return XpcDictionary{};
    }
};

std::uint32_t handle_cfprefsd_request(
    const std::shared_ptr<CfprefsdRoleState>& state,
    MachContext& ctx,
    const HostMachRequest& req) {
    if (req.message_id == kXpcMessageIdW00t || req.message_id == kXpcMessageIdW00tInline) {
        if (req.complex && req.bytes.size() >= 40U && read_u32_le(req.bytes, 24U) >= 1U) {
            const std::uint32_t peer_server_port = read_u32_le(req.bytes, 28U);
            (void)ctx.adopt_host_service_port(
                peer_server_port,
                [state](MachContext& sub_ctx, const HostMachRequest& sub_req) {
                    return handle_cfprefsd_request(state, sub_ctx, sub_req);
                });
        }
        if (req.message_id == kXpcMessageIdW00t) return kMachMsgSuccess;
    }

    const auto body_off = mach_inline_body_offset(req.bytes, req.complex);
    std::optional<XpcDictionary> dict;
    if (body_off && *body_off < req.bytes.size()) {
        dict = parse_xpc_dictionary(req.bytes.subspan(*body_off));
    }

    XpcDictionary reply_dict{};
    if (dict) {
        std::lock_guard<std::mutex> lock(state->mutex);
        reply_dict = state->process_message_locked(*dict);
    }

    if (req.reply_port != 0U) {
        auto reply = build_xpc_mach_message(req.reply_port, kXpcMessageIdReply, reply_dict);
        (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
    }
    return kMachMsgSuccess;
}

} // namespace

struct HostCfprefsdStore {
    std::shared_ptr<CfprefsdRoleState> agent;
    std::shared_ptr<CfprefsdRoleState> daemon;
};

std::shared_ptr<HostCfprefsdStore> create_host_cfprefsd_store(
    std::shared_ptr<PosixShmRegistry> shm_registry) {
    const auto make_role = [&](std::string_view shm_name) {
        auto state = std::make_shared<CfprefsdRoleState>();
        state->shm_name = std::string(shm_name);
        if (shm_registry) {
            state->shm_backing = shm_registry->create_or_reset_host(shm_name, kCfprefsShmBytes);
            state->write_shm_slot(0, 1U);
        }
        state->seed_global_defaults();
        return state;
    };
    auto store = std::make_shared<HostCfprefsdStore>();
    store->agent = make_role(kHostCfprefsdAgentShmName);
    store->daemon = make_role(kHostCfprefsdDaemonShmName);
    return store;
}

void install_host_cfprefsd(
    MachContext& context,
    std::shared_ptr<PosixShmRegistry> shm_registry) {
    install_host_cfprefsd(context, create_host_cfprefsd_store(std::move(shm_registry)));
}

void install_host_cfprefsd(
    MachContext& context,
    std::shared_ptr<HostCfprefsdStore> store) {
    if (!store) return;
    const auto attach_role = [&](std::string_view service_name, std::shared_ptr<CfprefsdRoleState> state) {
        if (!state || context.lookup_host_service(service_name)) return;
        (void)context.register_host_service(
            std::string(service_name),
            [state](MachContext& ctx, const HostMachRequest& req) -> std::uint32_t {
                return handle_cfprefsd_request(state, ctx, req);
            });
    };

    attach_role(kHostCfprefsdAgentServiceName, store->agent);
    attach_role(kHostCfprefsdDaemonServiceName, store->daemon);
}

} // namespace macosarm
