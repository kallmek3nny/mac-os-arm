#include "macosarm/host_powerd.hpp"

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

// IOKit powermanagement MIG message IDs (0x11d28..0x11d4b = 73000..73035; replies = id + 100).
constexpr std::uint32_t kPmMigGetValueInt               = 0x11d28U; // 73000
constexpr std::uint32_t kPmMigSetValueInt               = 0x11d29U; // 73001
constexpr std::uint32_t kPmMigLastWakeTime              = 0x11d2eU; // 73006
constexpr std::uint32_t kPmMigAssertionCreate           = 0x11d2fU; // 73007
constexpr std::uint32_t kPmMigAssertionSetProperties    = 0x11d30U; // 73008
constexpr std::uint32_t kPmMigAssertionRetainRelease    = 0x11d31U; // 73009
constexpr std::uint32_t kPmMigAssertionCopyDetails      = 0x11d32U; // 73010
constexpr std::uint32_t kPmMigDeclareSystemActive       = 0x11d33U; // 73011
constexpr std::uint32_t kPmMigDeclareUserActive         = 0x11d34U; // 73012
constexpr std::uint32_t kPmMigGetUuid                   = 0x11d36U; // 73014
constexpr std::uint32_t kPmMigConnectionCreate          = 0x11d37U; // 73015
constexpr std::uint32_t kPmMigConnectionScheduleNotify  = 0x11d38U; // 73016
constexpr std::uint32_t kPmMigConnectionRelease         = 0x11d39U; // 73017
constexpr std::uint32_t kPmMigConnectionAckEvent        = 0x11d3aU; // 73018
constexpr std::uint32_t kPmMigCopyPowerSourcesInfo      = 0x11d3eU; // 73022
constexpr std::uint32_t kPmMigHidReportActivity         = 0x11d42U; // 73026
constexpr std::uint32_t kPmMigGetCapabilityBits         = 0x11d46U; // 73030
constexpr std::uint32_t kPmMigAssertionNotify           = 0x11d47U; // 73031

constexpr std::uint32_t kIoReturnSuccess                = 0U;
constexpr std::uint32_t kIoReturnNotFound               = 0xe00002f0U;
constexpr std::uint32_t kIoReturnBadArgument            = 0xe00002c2U;

// IOPMSystemCapabilityBits: CPU | Graphics | Audio | Network | Disk.
constexpr std::uint32_t kDefaultSystemCapabilities      = 0x0000001fU;
constexpr std::string_view kPowerdSessionUuid           = "6B7C8D9E-0F1A-4B2C-8D3E-4F5A6B7C8D9E";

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

bool enqueue_ool_reply_with_rc(
    MachContext& ctx,
    std::uint32_t reply_port,
    std::uint32_t reply_id,
    std::vector<std::byte> payload,
    std::uint32_t io_return) {
    // 60-byte (0x3c) complex OOL reply matching _io_ps_copy_powersources_info and
    // _io_pm_assertion_copy_details:
    //   [0x00..0x17] header
    //   [0x18]       descriptor_count = 1
    //   [0x1c..0x2b] OOL descriptor (size at +0x28)
    //   [0x2c..0x33] NDR
    //   [0x34]       count (matches OOL size)
    //   [0x38]       return_code (IOReturn)
    const std::uint32_t size = static_cast<std::uint32_t>(payload.size());
    std::vector<std::byte> msg(0x3cU, std::byte{0});
    write_u32_le(msg, 0U, kMachMsgBitsComplex | (static_cast<std::uint32_t>(kMachMsgTypeMoveSendOnce) << 8U));
    write_u32_le(msg, 4U, 0x3cU);
    write_u32_le(msg, 8U, 0U);
    write_u32_le(msg, 12U, reply_port);
    write_u32_le(msg, 16U, 0U);
    write_u32_le(msg, 20U, reply_id);
    write_u32_le(msg, 24U, 1U);
    msg[0x24U] = std::byte{1};
    msg[0x25U] = std::byte{1};
    msg[0x26U] = std::byte{0};
    msg[0x27U] = std::byte{1};
    write_u32_le(msg, 0x28U, size);
    write_ndr(msg, 0x2cU);
    write_u32_le(msg, 0x34U, size);
    write_u32_le(msg, 0x38U, io_return);

    std::vector<MachMessageOolMemory> ools;
    if (!payload.empty()) {
        ools.push_back({std::move(payload), 0x1cU, 0ULL, 1U});
    }
    return ctx.enqueue_ool_reply(reply_port, std::move(msg), std::move(ools));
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

[[nodiscard]] std::vector<std::byte> string_to_bytes(std::string_view s) {
    std::vector<std::byte> out(s.size());
    for (std::size_t i = 0U; i < s.size(); ++i) {
        out[i] = static_cast<std::byte>(static_cast<unsigned char>(s[i]));
    }
    return out;
}

using PropValue = std::variant<bool, std::int64_t, std::string>;
using PropDict = std::unordered_map<std::string, PropValue>;

// Compact clean-room bplist00 parser for IOPMAssertion property dictionaries.
[[nodiscard]] std::optional<PropDict> parse_bplist00_dict(std::span<const std::byte> data) {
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

    const auto decode_scalar = [&](std::uint64_t idx) -> std::optional<PropValue> {
        const auto off_opt = obj_offset(idx);
        if (!off_opt) return std::nullopt;
        std::size_t pos = *off_opt;
        const std::uint8_t marker = std::to_integer<std::uint8_t>(data[pos++]);
        const std::uint8_t hi = marker >> 4U;
        const std::uint8_t lo = marker & 0x0fU;
        if (hi == 0x0U) {
            if (lo == 0x8U) return PropValue{false};
            if (lo == 0x9U) return PropValue{true};
            return std::nullopt;
        }
        if (hi == 0x1U) {
            const std::size_t n = std::size_t{1U} << lo;
            if (n > 8U || pos + n > offset_table) return std::nullopt;
            return PropValue{static_cast<std::int64_t>(read_u_be(data, pos, n))};
        }
        if (hi == 0x5U) {
            const auto len = read_length(pos, lo);
            if (!len || pos + *len > offset_table) return std::nullopt;
            std::string s;
            s.reserve(*len);
            for (std::size_t i = 0U; i < *len; ++i) {
                s.push_back(static_cast<char>(std::to_integer<unsigned char>(data[pos + i])));
            }
            return PropValue{std::move(s)};
        }
        if (hi == 0x6U) {
            const auto chars = read_length(pos, lo);
            if (!chars || *chars > (offset_table - pos) / 2U) return std::nullopt;
            std::string s;
            s.reserve(*chars);
            for (std::size_t i = 0U; i < *chars; ++i) {
                const std::uint16_t ch = static_cast<std::uint16_t>(read_u_be(data, pos + i * 2U, 2U));
                s.push_back(ch < 0x80U ? static_cast<char>(ch) : '?');
            }
            return PropValue{std::move(s)};
        }
        return std::nullopt;
    };

    const auto root_off = obj_offset(top_object);
    if (!root_off) return std::nullopt;
    std::size_t pos = *root_off;
    const std::uint8_t marker = std::to_integer<std::uint8_t>(data[pos++]);
    if ((marker >> 4U) != 0xdU) return std::nullopt;
    const auto count = read_length(pos, marker & 0x0fU);
    if (!count || *count > 256U || pos + (*count * 2U * ref_size) > offset_table) {
        return std::nullopt;
    }

    PropDict dict;
    const std::size_t vals_base = pos + (*count * ref_size);
    for (std::size_t i = 0U; i < *count; ++i) {
        const std::uint64_t kref = read_u_be(data, pos + i * ref_size, ref_size);
        const std::uint64_t vref = read_u_be(data, vals_base + i * ref_size, ref_size);
        const auto kval = decode_scalar(kref);
        const auto vval = decode_scalar(vref);
        if (kval && vval && std::holds_alternative<std::string>(*kval)) {
            dict.insert_or_assign(std::get<std::string>(*kval), *vval);
        }
    }
    return dict;
}

void append_prop_dict_xml(std::string& xml, const PropDict& dict) {
    xml += "<dict>\n";
    for (const auto& [key, val] : dict) {
        xml += "<key>" + xml_escape(key) + "</key>";
        if (std::holds_alternative<bool>(val)) {
            xml += std::get<bool>(val) ? "<true/>\n" : "<false/>\n";
        } else if (std::holds_alternative<std::int64_t>(val)) {
            xml += "<integer>" + std::to_string(std::get<std::int64_t>(val)) + "</integer>\n";
        } else {
            xml += "<string>" + xml_escape(std::get<std::string>(val)) + "</string>\n";
        }
    }
    xml += "</dict>\n";
}

[[nodiscard]] std::vector<std::byte> wrap_plist_xml(std::string_view body) {
    std::string xml;
    xml.reserve(body.size() + 256U);
    xml += "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
           "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
           "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
           "<plist version=\"1.0\">\n";
    xml += body;
    xml += "</plist>\n";
    return string_to_bytes(xml);
}

[[nodiscard]] std::vector<std::byte> build_power_sources_xml() {
    std::string body = "<array>\n";
    PropDict battery;
    battery.emplace("Power Source ID", std::int64_t{1});
    battery.emplace("Power Source State", std::string("AC Power"));
    battery.emplace("Name", std::string("InternalBattery-0"));
    battery.emplace("Type", std::string("InternalBattery"));
    battery.emplace("Transport Type", std::string("Internal"));
    battery.emplace("Current Capacity", std::int64_t{100});
    battery.emplace("Max Capacity", std::int64_t{100});
    battery.emplace("Is Present", true);
    battery.emplace("Is Charging", false);
    battery.emplace("Is Charged", true);
    battery.emplace("Time to Empty", std::int64_t{-1});
    battery.emplace("Time to Full Charge", std::int64_t{0});
    battery.emplace("Hardware Serial Number", std::string("MACOSARM0001"));
    append_prop_dict_xml(body, battery);
    body += "</array>\n";
    return wrap_plist_xml(body);
}

struct AssertionRecord {
    std::uint32_t id{};
    std::uint32_t retain_count{1U};
    std::uint32_t pid{};
    PropDict properties;
};

struct PowerdState {
    std::mutex mutex;
    // Synchronous assertions must have IDs < 0x10000 so _IOPMAssertionRelease
    // routes through _io_pm_assertion_retain_release instead of _releaseAsyncAssertion.
    std::uint32_t next_assertion_id{100U};
    std::uint32_t next_connection_id{1U};
    std::unordered_map<std::uint32_t, AssertionRecord> assertions;
    std::unordered_map<std::uint32_t, std::uint32_t> int_values;
};

} // namespace

void install_host_powerd(MachContext& context) {
    if (context.lookup_host_service(kHostPowerdServiceName)) return;
    auto state = std::make_shared<PowerdState>();

    (void)context.register_host_service(
        std::string(kHostPowerdServiceName),
        [state](MachContext& ctx, const MachContext::HostMachRequest& req) -> std::uint32_t {
            if (req.reply_port == 0U) return kMachMsgSuccess;
            const std::uint32_t id = req.message_id;

            switch (id) {
            case kPmMigAssertionCreate: {
                AssertionRecord rec;
                if (!req.out_of_line_memory.empty()) {
                    if (auto parsed = parse_bplist00_dict(req.out_of_line_memory[0].bytes)) {
                        rec.properties = std::move(*parsed);
                    }
                }
                rec.pid = ctx.process_id();
                rec.properties.insert_or_assign("AssertPID", static_cast<std::int64_t>(rec.pid));
                if (!rec.properties.contains("AssertLevel")) {
                    rec.properties.emplace("AssertLevel", std::int64_t{255});
                }
                std::uint32_t assigned = 0U;
                {
                    std::lock_guard<std::mutex> lock(state->mutex);
                    assigned = state->next_assertion_id++;
                    if (assigned >= 0xf000U) {
                        state->next_assertion_id = 100U;
                        assigned = state->next_assertion_id++;
                    }
                    rec.id = assigned;
                    rec.properties.insert_or_assign("AssertionID", static_cast<std::int64_t>(assigned));
                    state->assertions.insert_or_assign(assigned, std::move(rec));
                }
                auto reply = make_simple_reply(req.reply_port, id + 100U, 0x34U, 0U);
                write_u32_le(reply, 0x24U, assigned);         // assertion_id
                write_u32_le(reply, 0x28U, 0U);               // disableAppSleep
                write_u32_le(reply, 0x2cU, 0U);               // enabler
                write_u32_le(reply, 0x30U, kIoReturnSuccess); // return_code
                (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
                return kMachMsgSuccess;
            }
            case kPmMigAssertionSetProperties: {
                const std::uint32_t aid = read_u32_le(req.bytes, 0x34U);
                std::optional<PropDict> updates;
                if (!req.out_of_line_memory.empty()) {
                    updates = parse_bplist00_dict(req.out_of_line_memory[0].bytes);
                }
                std::uint32_t rc = kIoReturnNotFound;
                {
                    std::lock_guard<std::mutex> lock(state->mutex);
                    if (const auto it = state->assertions.find(aid); it != state->assertions.end()) {
                        if (updates) {
                            for (auto& [k, v] : *updates) {
                                it->second.properties.insert_or_assign(k, std::move(v));
                            }
                        }
                        rc = kIoReturnSuccess;
                    }
                }
                auto reply = make_simple_reply(req.reply_port, id + 100U, 0x34U, 0U);
                write_u32_le(reply, 0x24U, 0U);
                write_u32_le(reply, 0x28U, 0U);
                write_u32_le(reply, 0x2cU, 0U);
                write_u32_le(reply, 0x30U, rc);
                (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
                return kMachMsgSuccess;
            }
            case kPmMigAssertionRetainRelease: {
                const std::uint32_t aid = read_u32_le(req.bytes, 0x20U);
                const std::int32_t action = static_cast<std::int32_t>(read_u32_le(req.bytes, 0x24U));
                std::uint32_t retain_cnt = 0U;
                std::uint32_t rc = kIoReturnNotFound;
                {
                    std::lock_guard<std::mutex> lock(state->mutex);
                    if (const auto it = state->assertions.find(aid); it != state->assertions.end()) {
                        if (action > 0) {
                            it->second.retain_count += 1U;
                            retain_cnt = it->second.retain_count;
                        } else if (action < 0) {
                            if (it->second.retain_count > 1U) {
                                it->second.retain_count -= 1U;
                                retain_cnt = it->second.retain_count;
                            } else {
                                retain_cnt = 0U;
                                state->assertions.erase(it);
                            }
                        } else {
                            retain_cnt = it->second.retain_count;
                        }
                        rc = kIoReturnSuccess;
                    }
                }
                auto reply = make_simple_reply(req.reply_port, id + 100U, 0x34U, 0U);
                write_u32_le(reply, 0x24U, retain_cnt);
                write_u32_le(reply, 0x28U, 0U);
                write_u32_le(reply, 0x2cU, 0U);
                write_u32_le(reply, 0x30U, rc);
                (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
                return kMachMsgSuccess;
            }
            case kPmMigAssertionCopyDetails: {
                // Request layout (complex 1 OOL): [0x34] assertion_id, [0x38] whichData.
                const std::uint32_t aid = read_u32_le(req.bytes, 0x34U);
                const std::uint32_t which = read_u32_le(req.bytes, 0x38U);
                std::vector<std::byte> payload;
                std::uint32_t rc = kIoReturnSuccess;
                {
                    std::lock_guard<std::mutex> lock(state->mutex);
                    if (which == 1U) { // IOPMAssertionCopyProperties(aid)
                        const auto it = state->assertions.find(aid);
                        if (it == state->assertions.end()) {
                            rc = kIoReturnNotFound;
                        } else {
                            std::string body;
                            append_prop_dict_xml(body, it->second.properties);
                            payload = wrap_plist_xml(body);
                        }
                    } else if (which == 2U) { // IOPMCopyAssertionsByProcess
                        // _copyAssertionsByProcess expects an array of per-process dicts:
                        // [ { "AssertPID": <pid>, "PerTaskAssertions": [ {...}, ... ] }, ... ]
                        std::unordered_map<std::uint32_t, std::vector<const AssertionRecord*>> by_pid;
                        for (const auto& [k, rec] : state->assertions) {
                            static_cast<void>(k);
                            by_pid[rec.pid].push_back(&rec);
                        }
                        std::string body = "<array>\n";
                        for (const auto& [pid, recs] : by_pid) {
                            body += "<dict>\n<key>AssertPID</key><integer>" + std::to_string(pid) +
                                    "</integer>\n<key>PerTaskAssertions</key>\n<array>\n";
                            for (const auto* r : recs) {
                                append_prop_dict_xml(body, r->properties);
                            }
                            body += "</array>\n</dict>\n";
                        }
                        body += "</array>\n";
                        payload = wrap_plist_xml(body);
                    } else if (which == 3U) { // IOPMCopyAssertionsStatus
                        PropDict counts;
                        for (const auto& [k, rec] : state->assertions) {
                            static_cast<void>(k);
                            std::string type_name = "PreventUserIdleSystemSleep";
                            if (const auto it = rec.properties.find("AssertType");
                                it != rec.properties.end() && std::holds_alternative<std::string>(it->second)) {
                                type_name = std::get<std::string>(it->second);
                            }
                            auto& entry = counts[type_name];
                            if (!std::holds_alternative<std::int64_t>(entry)) entry = std::int64_t{0};
                            entry = std::get<std::int64_t>(entry) + 1;
                        }
                        std::string body;
                        append_prop_dict_xml(body, counts);
                        payload = wrap_plist_xml(body);
                    } else { // which == 6 (IOPMCopyAssertionsByType) or generic list
                        std::string body = "<array>\n";
                        for (const auto& [k, rec] : state->assertions) {
                            static_cast<void>(k);
                            append_prop_dict_xml(body, rec.properties);
                        }
                        body += "</array>\n";
                        payload = wrap_plist_xml(body);
                    }
                }
                (void)enqueue_ool_reply_with_rc(ctx, req.reply_port, id + 100U, std::move(payload), rc);
                return kMachMsgSuccess;
            }
            case kPmMigDeclareSystemActive:
            case kPmMigDeclareUserActive: {
                AssertionRecord rec;
                if (!req.out_of_line_memory.empty()) {
                    if (auto parsed = parse_bplist00_dict(req.out_of_line_memory[0].bytes)) {
                        rec.properties = std::move(*parsed);
                    }
                }
                rec.pid = ctx.process_id();
                rec.properties.insert_or_assign("AssertPID", static_cast<std::int64_t>(rec.pid));
                std::uint32_t assigned = 0U;
                {
                    std::lock_guard<std::mutex> lock(state->mutex);
                    assigned = state->next_assertion_id++;
                    rec.id = assigned;
                    rec.properties.insert_or_assign("AssertionID", static_cast<std::int64_t>(assigned));
                    state->assertions.insert_or_assign(assigned, std::move(rec));
                }
                auto reply = make_simple_reply(req.reply_port, id + 100U, 0x30U, 0U);
                write_u32_le(reply, 0x24U, assigned);
                write_u32_le(reply, 0x28U, 0U);
                write_u32_le(reply, 0x2cU, kIoReturnSuccess);
                (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
                return kMachMsgSuccess;
            }
            case kPmMigCopyPowerSourcesInfo: {
                (void)enqueue_ool_reply_with_rc(
                    ctx, req.reply_port, id + 100U, build_power_sources_xml(), kIoReturnSuccess);
                return kMachMsgSuccess;
            }
            case kPmMigGetCapabilityBits: {
                auto reply = make_simple_reply(req.reply_port, id + 100U, 0x2cU, 0U);
                write_u32_le(reply, 0x24U, kDefaultSystemCapabilities);
                write_u32_le(reply, 0x28U, kIoReturnSuccess);
                (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
                return kMachMsgSuccess;
            }
            case kPmMigGetUuid: {
                // Inline MIG string reply verified against _io_pm_get_uuid (0x184d7aae8):
                //   [0x24]=offset(0), [0x28]=count(37), [0x2c..]=chars padded to 4B (40B),
                //   [0x2c + aligned]=return_code(0). Total = 0x30 + aligned = 88 bytes.
                const std::uint32_t str_len = static_cast<std::uint32_t>(kPowerdSessionUuid.size() + 1U);
                const std::uint32_t aligned = (str_len + 3U) & ~3U;
                auto reply = make_simple_reply(req.reply_port, id + 100U, 0x30U + aligned, 0U);
                write_u32_le(reply, 0x24U, 0U);
                write_u32_le(reply, 0x28U, str_len);
                for (std::size_t i = 0U; i < kPowerdSessionUuid.size(); ++i) {
                    reply[0x2cU + i] = static_cast<std::byte>(static_cast<unsigned char>(kPowerdSessionUuid[i]));
                }
                write_u32_le(reply, 0x2cU + aligned, kIoReturnSuccess);
                (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
                return kMachMsgSuccess;
            }
            case kPmMigConnectionCreate: {
                std::uint32_t conn_id = 0U;
                {
                    std::lock_guard<std::mutex> lock(state->mutex);
                    conn_id = state->next_connection_id++;
                }
                auto reply = make_simple_reply(req.reply_port, id + 100U, 0x2cU, 0U);
                write_u32_le(reply, 0x24U, conn_id);
                write_u32_le(reply, 0x28U, kIoReturnSuccess);
                (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
                return kMachMsgSuccess;
            }
            case kPmMigConnectionRelease:
            case kPmMigConnectionScheduleNotify:
            case kPmMigConnectionAckEvent:
            case kPmMigSetValueInt:
            case kPmMigHidReportActivity:
            case kPmMigAssertionNotify: {
                auto reply = make_simple_reply(req.reply_port, id + 100U, 0x28U, 0U);
                write_u32_le(reply, 0x24U, kIoReturnSuccess);
                (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
                return kMachMsgSuccess;
            }
            case kPmMigGetValueInt: {
                const std::uint32_t selector = read_u32_le(req.bytes, 0x20U);
                std::uint32_t value = 0U;
                {
                    std::lock_guard<std::mutex> lock(state->mutex);
                    if (const auto it = state->int_values.find(selector); it != state->int_values.end()) {
                        value = it->second;
                    }
                }
                auto reply = make_simple_reply(req.reply_port, id + 100U, 0x28U, 0U);
                write_u32_le(reply, 0x24U, value);
                (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
                return kMachMsgSuccess;
            }
            case kPmMigLastWakeTime: {
                // 0x50-byte complex reply with 2 empty OOL descriptors + NDR + sizes + rc.
                std::vector<std::byte> reply(0x50U, std::byte{0});
                write_u32_le(reply, 0U, kMachMsgBitsComplex | (static_cast<std::uint32_t>(kMachMsgTypeMoveSendOnce) << 8U));
                write_u32_le(reply, 4U, 0x50U);
                write_u32_le(reply, 12U, req.reply_port);
                write_u32_le(reply, 20U, id + 100U);
                write_u32_le(reply, 24U, 2U);
                reply[0x24U] = std::byte{1};
                reply[0x25U] = std::byte{1};
                reply[0x27U] = std::byte{1};
                reply[0x34U] = std::byte{1};
                reply[0x35U] = std::byte{1};
                reply[0x37U] = std::byte{1};
                write_ndr(reply, 0x3cU);
                write_u32_le(reply, 0x4cU, kIoReturnSuccess);
                (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
                return kMachMsgSuccess;
            }
            default: {
                auto reply = make_simple_reply(req.reply_port, id + 100U, 0x28U, 0U);
                write_u32_le(reply, 0x24U, kIoReturnBadArgument);
                (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
                return kMachMsgSuccess;
            }
            }
        });
}

} // namespace macosarm
