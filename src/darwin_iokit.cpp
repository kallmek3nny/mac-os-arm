#include "macosarm/darwin_iokit.hpp"
#include "macosarm/host_gpu.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <memory>
#include <unordered_map>
#include <utility>

namespace macosarm {
namespace {

constexpr std::uint32_t kMachMsgBitsComplex = 0x80000000U;
constexpr std::uint8_t kMachMsgTypeMoveSend = 17U;
constexpr std::uint8_t kMachMsgTypeMoveSendOnce = 18U;
constexpr std::array<std::byte, 8> kLittleEndianNdr{
    std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0},
    std::byte{1}, std::byte{0}, std::byte{0}, std::byte{0},
};

constexpr std::uint32_t kMigBadId = 0xfffffed1U;
constexpr std::uint32_t kMigBadArguments = 0xfffffed0U;
constexpr std::uint32_t kIoReturnSuccess = 0U;
constexpr std::uint32_t kIoReturnBadArgument = 0xe00002c2U;
constexpr std::uint32_t kIoReturnUnsupported = 0xe00002c7U;
constexpr std::uint32_t kIoReturnNoMemory = 0xe00002bdU;
constexpr std::uint32_t kIoReturnNotFound = 0xe00002f0U;

// OSSerializeBinary tags (XNU libkern/libkern/OSSerializeBinary.h).
constexpr std::uint32_t kOsSerializeSignature = 0x000000d3U;
constexpr std::uint32_t kOsSerializeDictionary = 0x01000000U;
constexpr std::uint32_t kOsSerializeArray = 0x02000000U;
constexpr std::uint32_t kOsSerializeSet = 0x03000000U;
constexpr std::uint32_t kOsSerializeNumber = 0x04000000U;
constexpr std::uint32_t kOsSerializeSymbol = 0x08000000U;
constexpr std::uint32_t kOsSerializeString = 0x09000000U;
constexpr std::uint32_t kOsSerializeData = 0x0a000000U;
constexpr std::uint32_t kOsSerializeBoolean = 0x0b000000U;
constexpr std::uint32_t kOsSerializeObject = 0x0c000000U;
constexpr std::uint32_t kOsSerializeTypeMask = 0x7f000000U;
constexpr std::uint32_t kOsSerializeDataMask = 0x00ffffffU;
constexpr std::uint32_t kOsSerializeEndCollection = 0x80000000U;

// IOKit MIG routine IDs (XNU osfmk/device/device.defs LP64, subsystem iokit 2800).
constexpr std::uint32_t kIoObjectGetClass = 2800U;
constexpr std::uint32_t kIoObjectConformsTo = 2801U;
constexpr std::uint32_t kIoIteratorNext = 2802U;
constexpr std::uint32_t kIoIteratorReset = 2803U;
constexpr std::uint32_t kIoServiceGetMatchingServices = 2804U;
constexpr std::uint32_t kIoRegistryEntryGetName = 2810U;
constexpr std::uint32_t kIoServiceClose = 2816U;
constexpr std::uint32_t kIoIteratorIsValid = 2834U;
constexpr std::uint32_t kIoServiceOpenExtended = 2862U;
constexpr std::uint32_t kIoConnectMapMemoryIntoTask = 2863U;
constexpr std::uint32_t kIoConnectMethod = 2865U;
constexpr std::uint32_t kIoConnectAsyncMethod = 2866U;
constexpr std::uint32_t kIoServiceAddNotification = 2868U;
constexpr std::uint32_t kIoServiceAddInterestNotification = 2869U;
constexpr std::uint32_t kIoServiceAddNotificationOol = 2870U;
constexpr std::uint32_t kIoRegistryEntryGetRegistryEntryId = 2871U;
constexpr std::uint32_t kIoServiceGetMatchingService = 2873U;
constexpr std::uint32_t kIoServerVersion = 2877U;
constexpr std::uint32_t kIoRegistryEntryGetPropertiesBin = 2878U;
constexpr std::uint32_t kIoRegistryEntryGetPropertyBin = 2879U;
constexpr std::uint32_t kIoServiceGetMatchingServiceBin = 2880U;
constexpr std::uint32_t kIoServiceGetMatchingServicesBin = 2881U;
constexpr std::uint32_t kIoServiceAddNotificationBin = 2884U;
constexpr std::uint32_t kIoRegistryEntryGetPropertiesBinBuf = 2888U;
constexpr std::uint32_t kIoRegistryEntryGetPropertyBinBuf = 2889U;

// IOSurfaceRootUserClient external method selectors.
constexpr std::uint32_t kIoSurfaceMethodCreate = 0U;
constexpr std::uint32_t kIoSurfaceMethodRelease = 1U;
constexpr std::uint32_t kIoSurfaceMethodLock = 2U;
constexpr std::uint32_t kIoSurfaceMethodUnlock = 3U;
constexpr std::uint32_t kIoSurfaceMethodLookup = 4U;
constexpr std::uint32_t kIoSurfaceMethodCreateMachPortLegacy = 5U;
constexpr std::uint32_t kIoSurfaceMethodLookupFromMachPortLegacy = 6U;
constexpr std::uint32_t kIoSurfaceMethodSetValue = 9U;
constexpr std::uint32_t kIoSurfaceMethodGetValue = 10U;
constexpr std::uint32_t kIoSurfaceMethodRemoveValue = 11U;
constexpr std::uint32_t kIoSurfaceMethodSetPurgeable = 12U;
constexpr std::uint32_t kIoSurfaceMethodGetLimits = 13U;
constexpr std::uint32_t kIoSurfaceMethodIncrementUseCount = 15U;
constexpr std::uint32_t kIoSurfaceMethodDecrementUseCount = 16U;
constexpr std::uint32_t kIoSurfaceMethodSetBulkAttachments = 27U;
constexpr std::uint32_t kIoSurfaceMethodLookupFromMachPort = 34U;
constexpr std::uint32_t kIoSurfaceMethodCreateMachPort = 35U;
constexpr std::uint32_t kIoSurfaceMethodSetClientPrefs = 43U;
constexpr std::uint32_t kIoSurfaceMethodSetCoreVideoBridgedKeys = 57U;
constexpr std::uint32_t kIoSurfaceLockReadOnly = 0x1U;

// macOS 27 IOSurfaceLockResult size for a 0-plane (single-buffer) surface.
constexpr std::size_t kIoSurfaceLockResultSinglePlaneSize = 0x120U;

[[nodiscard]] std::uint32_t read_u32(std::span<const std::byte> bytes, std::size_t off) noexcept {
    if (off + 4U > bytes.size()) return 0U;
    return static_cast<std::uint32_t>(std::to_integer<unsigned char>(bytes[off])) |
        (static_cast<std::uint32_t>(std::to_integer<unsigned char>(bytes[off + 1U])) << 8U) |
        (static_cast<std::uint32_t>(std::to_integer<unsigned char>(bytes[off + 2U])) << 16U) |
        (static_cast<std::uint32_t>(std::to_integer<unsigned char>(bytes[off + 3U])) << 24U);
}

[[nodiscard]] std::uint64_t read_u64(std::span<const std::byte> bytes, std::size_t off) noexcept {
    return static_cast<std::uint64_t>(read_u32(bytes, off)) |
        (static_cast<std::uint64_t>(read_u32(bytes, off + 4U)) << 32U);
}

void write_u16(std::span<std::byte> bytes, std::size_t off, std::uint16_t value) noexcept {
    if (off + 2U > bytes.size()) return;
    bytes[off] = static_cast<std::byte>(value & 0xffU);
    bytes[off + 1U] = static_cast<std::byte>((value >> 8U) & 0xffU);
}

void write_u32(std::span<std::byte> bytes, std::size_t off, std::uint32_t value) noexcept {
    if (off + 4U > bytes.size()) return;
    bytes[off] = static_cast<std::byte>(value & 0xffU);
    bytes[off + 1U] = static_cast<std::byte>((value >> 8U) & 0xffU);
    bytes[off + 2U] = static_cast<std::byte>((value >> 16U) & 0xffU);
    bytes[off + 3U] = static_cast<std::byte>((value >> 24U) & 0xffU);
}

void write_u64(std::span<std::byte> bytes, std::size_t off, std::uint64_t value) noexcept {
    write_u32(bytes, off, static_cast<std::uint32_t>(value));
    write_u32(bytes, off + 4U, static_cast<std::uint32_t>(value >> 32U));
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

void pad_to_4(std::vector<std::byte>& out) {
    while ((out.size() & 3U) != 0U) out.push_back(std::byte{0});
}

[[nodiscard]] constexpr std::size_t align4(std::size_t v) noexcept {
    return (v + 3U) & ~std::size_t{3U};
}

[[nodiscard]] std::uint64_t round_up_page(std::uint64_t size) noexcept {
    const std::uint64_t mask = GuestAddressSpace::kPageSize - 1U;
    return (size + mask) & ~mask;
}

void write_mig_reply_header(
    std::vector<std::byte>& reply, std::uint32_t reply_port, std::uint32_t request_id, bool complex) noexcept {
    const std::uint32_t bits =
        (complex ? kMachMsgBitsComplex : 0U) |
        (static_cast<std::uint32_t>(kMachMsgTypeMoveSendOnce) << 8U);
    write_u32(reply, 0U, bits);
    write_u32(reply, 4U, static_cast<std::uint32_t>(reply.size()));
    write_u32(reply, 8U, 0U);
    write_u32(reply, 12U, reply_port);
    write_u32(reply, 16U, 0U);
    write_u32(reply, 20U, request_id + 100U);
}

void send_simple_ret(MachContext& ctx, std::uint32_t reply_port, std::uint32_t req_id, std::uint32_t ret) {
    if (reply_port == 0U) return;
    std::vector<std::byte> reply(36U, std::byte{0});
    write_mig_reply_header(reply, reply_port, req_id, false);
    std::copy(kLittleEndianNdr.begin(), kLittleEndianNdr.end(), reply.begin() + 24);
    write_u32(reply, 32U, ret);
    (void)ctx.enqueue_host_reply(reply_port, std::move(reply), 0U);
}

void send_port_only_reply(MachContext& ctx, std::uint32_t reply_port, std::uint32_t req_id, std::uint32_t port) {
    if (reply_port == 0U) return;
    std::vector<std::byte> reply(40U, std::byte{0});
    write_mig_reply_header(reply, reply_port, req_id, true);
    write_u32(reply, 24U, 1U);
    write_u32(reply, 28U, port);
    reply[38U] = std::byte{kMachMsgTypeMoveSend};
    reply[39U] = std::byte{0}; // MACH_MSG_PORT_DESCRIPTOR
    (void)ctx.enqueue_host_reply(reply_port, std::move(reply), 0U);
}

// Parse one OSSerializeBinary element recursively.
[[nodiscard]] bool parse_os_element(
    std::span<const std::byte> bytes,
    std::size_t& off,
    std::vector<IoPropertyValue>& objects,
    IoPropertyValue& out,
    bool& end_collection,
    int depth) {
    if (depth > 16 || off + 4U > bytes.size()) return false;
    const std::uint32_t word = read_u32(bytes, off);
    off += 4U;
    end_collection = (word & kOsSerializeEndCollection) != 0U;
    const std::uint32_t type = word & kOsSerializeTypeMask;
    const std::uint32_t len = word & kOsSerializeDataMask;

    switch (type) {
    case kOsSerializeDictionary: {
        out = IoPropertyValue{IoPropertyValue::Kind::dictionary};
        const std::size_t obj_idx = objects.size();
        objects.push_back(out);
        if (len == 0U) {
            // Empty dictionary still consumes no children if capacity == 0?
            // In OSSerializeBinary, capacity may be 0 even with entries unless
            // we are at the end or the next element has end_collection.
        }
        bool done = false;
        while (!done && off < bytes.size()) {
            IoPropertyValue key_val{};
            bool key_end = false;
            if (!parse_os_element(bytes, off, objects, key_val, key_end, depth + 1)) return false;
            if (key_val.kind != IoPropertyValue::Kind::symbol &&
                key_val.kind != IoPropertyValue::Kind::string) {
                return false;
            }
            IoPropertyValue val{};
            bool val_end = false;
            if (!parse_os_element(bytes, off, objects, val, val_end, depth + 1)) return false;
            out.dict_value[key_val.string_value] = std::move(val);
            done = val_end;
        }
        objects[obj_idx] = out;
        return true;
    }
    case kOsSerializeArray:
    case kOsSerializeSet: {
        out = IoPropertyValue{IoPropertyValue::Kind::null_value};
        objects.push_back(out);
        bool done = (len == 0U);
        while (!done && off < bytes.size()) {
            IoPropertyValue elem{};
            bool elem_end = false;
            if (!parse_os_element(bytes, off, objects, elem, elem_end, depth + 1)) return false;
            done = elem_end;
        }
        return true;
    }
    case kOsSerializeNumber: {
        if (off + 8U > bytes.size()) return false;
        out = IoPropertyValue{IoPropertyValue::Kind::number};
        out.number_bits = len ? len : 64U;
        out.number_value = read_u64(bytes, off);
        off += 8U;
        objects.push_back(out);
        return true;
    }
    case kOsSerializeBoolean: {
        out = IoPropertyValue{IoPropertyValue::Kind::boolean};
        out.bool_value = (len != 0U);
        objects.push_back(out);
        return true;
    }
    case kOsSerializeSymbol:
    case kOsSerializeString: {
        const std::size_t padded = align4(len);
        if (off + padded > bytes.size()) return false;
        out = IoPropertyValue{type == kOsSerializeSymbol ? IoPropertyValue::Kind::symbol : IoPropertyValue::Kind::string};
        std::size_t slen = len;
        if (type == kOsSerializeSymbol && slen > 0U && bytes[off + slen - 1U] == std::byte{0}) {
            --slen;
        }
        out.string_value.resize(slen);
        if (slen > 0U) std::memcpy(out.string_value.data(), bytes.data() + off, slen);
        off += padded;
        objects.push_back(out);
        return true;
    }
    case kOsSerializeData: {
        const std::size_t padded = align4(len);
        if (off + padded > bytes.size()) return false;
        out = IoPropertyValue{IoPropertyValue::Kind::data};
        out.data_value.assign(bytes.begin() + static_cast<std::ptrdiff_t>(off),
                              bytes.begin() + static_cast<std::ptrdiff_t>(off + len));
        off += padded;
        objects.push_back(out);
        return true;
    }
    case kOsSerializeObject: {
        if (len >= objects.size()) return false;
        out = objects[len];
        return true;
    }
    default:
        return false;
    }
}

void append_os_value(std::vector<std::byte>& out, const IoPropertyValue& value, bool end_flag) {
    const std::uint32_t end_bit = end_flag ? kOsSerializeEndCollection : 0U;
    switch (value.kind) {
    case IoPropertyValue::Kind::boolean:
        append_u32(out, end_bit | kOsSerializeBoolean | (value.bool_value ? 1U : 0U));
        break;
    case IoPropertyValue::Kind::number:
        append_u32(out, end_bit | kOsSerializeNumber | (value.number_bits ? value.number_bits : 64U));
        append_u64(out, value.number_value);
        break;
    case IoPropertyValue::Kind::symbol: {
        const auto len = static_cast<std::uint32_t>(value.string_value.size() + 1U);
        append_u32(out, end_bit | kOsSerializeSymbol | (len & kOsSerializeDataMask));
        for (char c : value.string_value) out.push_back(static_cast<std::byte>(c));
        out.push_back(std::byte{0});
        pad_to_4(out);
        break;
    }
    case IoPropertyValue::Kind::string: {
        const auto len = static_cast<std::uint32_t>(value.string_value.size());
        append_u32(out, end_bit | kOsSerializeString | (len & kOsSerializeDataMask));
        for (char c : value.string_value) out.push_back(static_cast<std::byte>(c));
        pad_to_4(out);
        break;
    }
    case IoPropertyValue::Kind::data: {
        const auto len = static_cast<std::uint32_t>(value.data_value.size());
        append_u32(out, end_bit | kOsSerializeData | (len & kOsSerializeDataMask));
        out.insert(out.end(), value.data_value.begin(), value.data_value.end());
        pad_to_4(out);
        break;
    }
    case IoPropertyValue::Kind::dictionary: {
        const auto count = static_cast<std::uint32_t>(value.dict_value.size());
        append_u32(out, end_bit | kOsSerializeDictionary | (count & kOsSerializeDataMask));
        std::size_t idx = 0U;
        for (const auto& [k, v] : value.dict_value) {
            ++idx;
            IoPropertyValue sym{IoPropertyValue::Kind::symbol};
            sym.string_value = k;
            append_os_value(out, sym, false);
            append_os_value(out, v, idx == value.dict_value.size());
        }
        break;
    }
    case IoPropertyValue::Kind::null_value:
        append_u32(out, end_bit | kOsSerializeBoolean);
        break;
    }
}

// Lightweight fallback parser for XML matching dictionaries such as:
// <dict><key>IOProviderClass</key><string>IOSurfaceRoot</string></dict>
[[nodiscard]] std::optional<IoPropertyMap> parse_xml_matching(std::string_view xml) {
    IoPropertyMap map;
    std::size_t pos = 0U;
    while (true) {
        const auto ks = xml.find("<key>", pos);
        if (ks == std::string_view::npos) break;
        const auto ke = xml.find("</key>", ks + 5U);
        if (ke == std::string_view::npos) break;
        std::string key(xml.substr(ks + 5U, ke - (ks + 5U)));
        pos = ke + 6U;
        while (pos < xml.size() && (xml[pos] == ' ' || xml[pos] == '\t' || xml[pos] == '\n' || xml[pos] == '\r')) {
            ++pos;
        }
        if (xml.substr(pos).starts_with("<string>")) {
            const auto ve = xml.find("</string>", pos + 8U);
            if (ve == std::string_view::npos) break;
            IoPropertyValue v{IoPropertyValue::Kind::string};
            v.string_value = std::string(xml.substr(pos + 8U, ve - (pos + 8U)));
            map[std::move(key)] = std::move(v);
            pos = ve + 9U;
        } else if (xml.substr(pos).starts_with("<integer")) {
            const auto gt = xml.find('>', pos + 8U);
            const auto ve = xml.find("</integer>", pos + 8U);
            if (gt == std::string_view::npos || ve == std::string_view::npos || gt >= ve) break;
            IoPropertyValue v{IoPropertyValue::Kind::number};
            const std::string num_str(xml.substr(gt + 1U, ve - (gt + 1U)));
            try {
                v.number_value = std::stoull(num_str, nullptr, 0);
            } catch (...) {
                v.number_value = 0U;
            }
            map[std::move(key)] = std::move(v);
            pos = ve + 10U;
        } else if (xml.substr(pos).starts_with("<true/>")) {
            IoPropertyValue v{IoPropertyValue::Kind::boolean};
            v.bool_value = true;
            map[std::move(key)] = std::move(v);
            pos += 7U;
        } else if (xml.substr(pos).starts_with("<false/>")) {
            IoPropertyValue v{IoPropertyValue::Kind::boolean};
            v.bool_value = false;
            map[std::move(key)] = std::move(v);
            pos += 8U;
        }
    }
    return map;
}

[[nodiscard]] std::uint64_t prop_u64(const IoPropertyMap& map, std::string_view key, std::uint64_t def = 0U) {
    const auto it = map.find(std::string(key));
    if (it == map.end()) return def;
    if (it->second.kind == IoPropertyValue::Kind::number) return it->second.number_value;
    if (it->second.kind == IoPropertyValue::Kind::boolean) return it->second.bool_value ? 1U : 0U;
    return def;
}

[[nodiscard]] std::string prop_str(const IoPropertyMap& map, std::string_view key) {
    const auto it = map.find(std::string(key));
    if (it == map.end()) return {};
    if (it->second.kind == IoPropertyValue::Kind::string || it->second.kind == IoPropertyValue::Kind::symbol) {
        return it->second.string_value;
    }
    return {};
}

struct VirtualSurface {
    std::uint32_t surface_id{};
    std::uint64_t guest_address{};
    std::uint64_t shared_rw_address{};
    std::uint64_t alloc_size{};
    std::uint64_t width{};
    std::uint64_t height{};
    std::uint64_t bytes_per_row{};
    std::uint64_t offset{};
    std::uint32_t pixel_format{};
    std::uint16_t bytes_per_element{4U};
    std::uint16_t element_width{1U};
    std::uint16_t element_height{1U};
    std::uint32_t seed{1U};
    std::uint32_t ref_count{1U};
    std::uint32_t use_count{0U};
    std::uint32_t purgeable_state{0U};
    std::unordered_map<std::string, std::vector<std::byte>> values{};
};

struct VirtualIoService {
    std::string class_name;
    std::string name;
    std::vector<std::string> superclasses;
    std::uint64_t entry_id{};
    IoPropertyMap properties{};
};

struct VirtualIoIterator {
    std::vector<std::size_t> service_indices;
    std::size_t cursor{0U};
};

struct VirtualIoConnect {
    std::size_t service_index{};
    std::uint32_t connect_type{};
};

struct IoKitKernelState {
    std::vector<VirtualIoService> services;
    std::unordered_map<std::uint32_t, std::size_t> service_ports;
    std::unordered_map<std::uint32_t, VirtualIoIterator> iterator_ports;
    std::unordered_map<std::uint32_t, VirtualIoConnect> connect_ports;
    std::unordered_map<std::uint32_t, VirtualSurface> surfaces;
    std::unordered_map<std::uint32_t, std::uint32_t> surface_mach_ports;
    std::uint32_t next_surface_id{1U};
    std::unique_ptr<HostGpuDevice> gpu;

    IoKitKernelState() {
        VirtualIoService iosurface{};
        iosurface.class_name = "IOSurfaceRoot";
        iosurface.name = "IOSurfaceRoot";
        iosurface.superclasses = {"IOService", "IORegistryEntry", "OSObject"};
        iosurface.entry_id = 0x100000001ULL;
        {
            IoPropertyValue v{IoPropertyValue::Kind::string};
            v.string_value = "IOSurfaceRoot";
            iosurface.properties["IOClass"] = v;
        }
        services.push_back(std::move(iosurface));

        VirtualIoService iores{};
        iores.class_name = "IOResources";
        iores.name = "IOResources";
        iores.superclasses = {"IOService", "IORegistryEntry", "OSObject"};
        iores.entry_id = 0x100000002ULL;
        services.push_back(std::move(iores));
    }

    [[nodiscard]] bool service_matches(std::size_t idx, const IoPropertyMap& match) const {
        const auto& svc = services[idx];
        const auto provider = prop_str(match, "IOProviderClass");
        if (!provider.empty()) {
            if (svc.class_name == provider) return true;
            for (const auto& sup : svc.superclasses) {
                if (sup == provider) return true;
            }
            return false;
        }
        const auto name_match = prop_str(match, "IONameMatch");
        if (!name_match.empty()) {
            return svc.name == name_match || svc.class_name == name_match;
        }
        return false;
    }

    [[nodiscard]] std::vector<std::byte> build_surface_lock_result(const VirtualSurface& s) const {
        std::vector<std::byte> out(kIoSurfaceLockResultSinglePlaneSize, std::byte{0});
        write_u64(out, 0x00U, s.guest_address);
        write_u64(out, 0x08U, s.shared_rw_address);
        write_u64(out, 0x10U, s.shared_rw_address + 0x800U); // shared_ro_address (IOSurfaceClient+0x80)
        write_u32(out, 0x18U, s.surface_id);
        write_u64(out, 0x20U, s.alloc_size);
        write_u64(out, 0x28U, s.width);
        write_u64(out, 0x30U, s.height);
        write_u64(out, 0x38U, s.bytes_per_row);
        write_u64(out, 0x40U, s.offset);
        write_u32(out, 0x48U, s.pixel_format);
        write_u32(out, 0x58U, 0U); // plane_count = 0 (single-buffer surface)
        write_u16(out, 0x60U, s.bytes_per_element);
        write_u16(out, 0x62U, s.element_width);
        write_u16(out, 0x64U, s.element_height);
        write_u32(out, 0x68U, s.seed);
        return out;
    }
};

std::uint32_t dispatch_iokit_message(
    const std::shared_ptr<IoKitKernelState>& state,
    MachContext& ctx,
    const MachContext::HostMachRequest& req);

[[nodiscard]] std::uint32_t allocate_service_port(
    const std::shared_ptr<IoKitKernelState>& state, MachContext& ctx, std::size_t service_idx) {
    const std::uint32_t port = ctx.register_host_service(
        {}, [state](MachContext& c, const MachContext::HostMachRequest& r) {
            return dispatch_iokit_message(state, c, r);
        });
    if (port != 0U) state->service_ports[port] = service_idx;
    return port;
}

[[nodiscard]] std::uint32_t allocate_iterator_port(
    const std::shared_ptr<IoKitKernelState>& state, MachContext& ctx, std::vector<std::size_t> indices) {
    const std::uint32_t port = ctx.register_host_service(
        {}, [state](MachContext& c, const MachContext::HostMachRequest& r) {
            return dispatch_iokit_message(state, c, r);
        });
    if (port != 0U) state->iterator_ports[port] = VirtualIoIterator{std::move(indices), 0U};
    return port;
}

[[nodiscard]] std::uint32_t allocate_connect_port(
    const std::shared_ptr<IoKitKernelState>& state, MachContext& ctx,
    std::size_t service_idx, std::uint32_t connect_type) {
    const std::uint32_t port = ctx.register_host_service(
        {}, [state](MachContext& c, const MachContext::HostMachRequest& r) {
            return dispatch_iokit_message(state, c, r);
        });
    if (port != 0U) state->connect_ports[port] = VirtualIoConnect{service_idx, connect_type};
    return port;
}

void send_connect_method_reply(
    MachContext& ctx,
    std::uint32_t reply_port,
    std::uint32_t ret,
    std::span<const std::byte> inband_out,
    std::span<const std::uint64_t> scalar_out,
    std::uint64_t ool_out_size) {
    if (reply_port == 0U) return;
    if (ret != kIoReturnSuccess) {
        send_simple_ret(ctx, reply_port, kIoConnectMethod, ret);
        return;
    }
    if (inband_out.size() > 4096U || scalar_out.size() > 16U) {
        send_simple_ret(ctx, reply_port, kIoConnectMethod, kIoReturnBadArgument);
        return;
    }
    const std::size_t inband_padded = align4(inband_out.size());
    const std::size_t total = 36U + 4U + inband_padded + 4U + scalar_out.size() * 8U + 8U;
    std::vector<std::byte> reply(total, std::byte{0});
    write_mig_reply_header(reply, reply_port, kIoConnectMethod, false);
    reply[28U] = std::byte{1}; // little-endian NDR
    write_u32(reply, 32U, kIoReturnSuccess);
    std::size_t off = 36U;
    write_u32(reply, off, static_cast<std::uint32_t>(inband_out.size()));
    off += 4U;
    if (!inband_out.empty()) {
        std::copy(inband_out.begin(), inband_out.end(), reply.begin() + static_cast<std::ptrdiff_t>(off));
    }
    off += inband_padded;
    write_u32(reply, off, static_cast<std::uint32_t>(scalar_out.size()));
    off += 4U;
    for (std::uint64_t val : scalar_out) {
        write_u64(reply, off, val);
        off += 8U;
    }
    write_u64(reply, off, ool_out_size);
    (void)ctx.enqueue_host_reply(reply_port, std::move(reply), 0U);
}

void handle_iosurface_connect_method(
    const std::shared_ptr<IoKitKernelState>& state,
    MachContext& ctx,
    const MachContext::HostMachRequest& req,
    std::uint32_t selector,
    std::span<const std::uint64_t> scalar_in,
    std::span<const std::byte> struct_in,
    std::uint32_t inband_out_cap,
    std::uint32_t scalar_out_cap,
    std::uint64_t ool_out_addr,
    std::uint64_t ool_out_cap) {
    switch (selector) {
    case kIoSurfaceMethodCreate: {
        if (req.address_space == nullptr) {
            send_simple_ret(ctx, req.reply_port, kIoConnectMethod, kIoReturnNoMemory);
            return;
        }
        const auto props = parse_iokit_properties(struct_in);
        if (!props) {
            send_simple_ret(ctx, req.reply_port, kIoConnectMethod, kIoReturnBadArgument);
            return;
        }
        VirtualSurface s{};
        s.surface_id = state->next_surface_id++;
        s.width = prop_u64(*props, "IOSurfaceWidth", 0U);
        s.height = prop_u64(*props, "IOSurfaceHeight", 0U);
        s.bytes_per_element = static_cast<std::uint16_t>(
            std::clamp<std::uint64_t>(prop_u64(*props, "IOSurfaceBytesPerElement", 4U), 1U, 64U));
        s.element_width = static_cast<std::uint16_t>(
            std::clamp<std::uint64_t>(prop_u64(*props, "IOSurfaceElementWidth", 1U), 1U, 64U));
        s.element_height = static_cast<std::uint16_t>(
            std::clamp<std::uint64_t>(prop_u64(*props, "IOSurfaceElementHeight", 1U), 1U, 64U));
        s.pixel_format = static_cast<std::uint32_t>(prop_u64(*props, "IOSurfacePixelFormat", 0U));
        s.offset = prop_u64(*props, "IOSurfaceOffset", 0U);

        std::uint64_t bpr = prop_u64(*props, "IOSurfaceBytesPerRow", 0U);
        if (bpr == 0U && s.width > 0U) {
            const std::uint64_t raw_bpr =
                ((s.width + s.element_width - 1U) / s.element_width) * s.bytes_per_element;
            bpr = (raw_bpr + 15U) & ~std::uint64_t{15U};
        }
        s.bytes_per_row = bpr;

        std::uint64_t alloc_size = prop_u64(*props, "IOSurfaceAllocSize", 0U);
        if (alloc_size == 0U) {
            const std::uint64_t rows = s.height > 0U
                ? ((s.height + s.element_height - 1U) / s.element_height) : 1U;
            alloc_size = s.offset + s.bytes_per_row * rows;
        }
        if (alloc_size == 0U) alloc_size = GuestAddressSpace::kPageSize;
        if (alloc_size > 256ULL * 1024ULL * 1024ULL) {
            send_simple_ret(ctx, req.reply_port, kIoConnectMethod, kIoReturnNoMemory);
            return;
        }
        s.alloc_size = round_up_page(alloc_size);

        const std::uint64_t total_map_size = s.alloc_size + GuestAddressSpace::kPageSize;
        const auto base = req.address_space->find_free_range(MachContext::kVmAnywhereBase, total_map_size);
        if (!base) {
            send_simple_ret(ctx, req.reply_port, kIoConnectMethod, kIoReturnNoMemory);
            return;
        }
        const auto mapped = req.address_space->map(
            *base, total_map_size,
            Protection::read | Protection::write,
            Protection::read | Protection::write);
        if (!mapped) {
            send_simple_ret(ctx, req.reply_port, kIoConnectMethod, kIoReturnNoMemory);
            return;
        }
        s.guest_address = *base;
        s.shared_rw_address = *base + s.alloc_size;
        s.seed = 1U;
        s.ref_count = 1U;

        const auto lock_res = state->build_surface_lock_result(s);
        ctx.register_guest_iosurface({
            s.surface_id, s.guest_address,
            static_cast<std::uint32_t>(s.width),
            static_cast<std::uint32_t>(s.height),
            static_cast<std::uint32_t>(s.bytes_per_row),
            s.pixel_format});
        state->surfaces[s.surface_id] = std::move(s);

        if (inband_out_cap >= lock_res.size()) {
            send_connect_method_reply(ctx, req.reply_port, kIoReturnSuccess, lock_res, {}, 0U);
        } else if (ool_out_addr != 0U && ool_out_cap >= lock_res.size()) {
            (void)req.address_space->write(ool_out_addr, lock_res);
            send_connect_method_reply(ctx, req.reply_port, kIoReturnSuccess, {}, {}, lock_res.size());
        } else {
            send_simple_ret(ctx, req.reply_port, kIoConnectMethod, kIoReturnBadArgument);
        }
        return;
    }
    case kIoSurfaceMethodRelease: {
        if (!scalar_in.empty()) {
            const auto sid = static_cast<std::uint32_t>(scalar_in[0]);
            if (const auto it = state->surfaces.find(sid); it != state->surfaces.end()) {
                if (it->second.ref_count > 1U) {
                    --it->second.ref_count;
                } else {
                    if (req.address_space != nullptr && it->second.guest_address != 0U) {
                        (void)req.address_space->unmap(
                            it->second.guest_address, it->second.alloc_size + GuestAddressSpace::kPageSize);
                    }
                    state->surfaces.erase(it);
                }
            }
        }
        send_connect_method_reply(ctx, req.reply_port, kIoReturnSuccess, {}, {}, 0U);
        return;
    }
    case kIoSurfaceMethodLock:
    case kIoSurfaceMethodUnlock: {
        if (scalar_in.empty()) {
            send_simple_ret(ctx, req.reply_port, kIoConnectMethod, kIoReturnBadArgument);
            return;
        }
        const auto sid = static_cast<std::uint32_t>(scalar_in[0]);
        const auto options = scalar_in.size() >= 2U ? static_cast<std::uint32_t>(scalar_in[1]) : 0U;
        const auto it = state->surfaces.find(sid);
        if (it == state->surfaces.end()) {
            send_simple_ret(ctx, req.reply_port, kIoConnectMethod, kIoReturnNotFound);
            return;
        }
        if (selector == kIoSurfaceMethodUnlock && (options & kIoSurfaceLockReadOnly) == 0U) {
            ++it->second.seed;
        }
        std::array<std::uint64_t, 1> out_scalar{it->second.seed};
        const auto out_span = scalar_out_cap >= 1U ? std::span<const std::uint64_t>{out_scalar}
                                                   : std::span<const std::uint64_t>{};
        send_connect_method_reply(ctx, req.reply_port, kIoReturnSuccess, {}, out_span, 0U);
        return;
    }
    case kIoSurfaceMethodLookup:
    case kIoSurfaceMethodLookupFromMachPortLegacy:
    case kIoSurfaceMethodLookupFromMachPort: {
        if (scalar_in.empty()) {
            send_simple_ret(ctx, req.reply_port, kIoConnectMethod, kIoReturnBadArgument);
            return;
        }
        std::uint32_t sid = static_cast<std::uint32_t>(scalar_in[0]);
        if (selector == kIoSurfaceMethodLookupFromMachPort ||
            selector == kIoSurfaceMethodLookupFromMachPortLegacy) {
            const auto pit = state->surface_mach_ports.find(sid);
            if (pit == state->surface_mach_ports.end()) {
                send_simple_ret(ctx, req.reply_port, kIoConnectMethod, kIoReturnNotFound);
                return;
            }
            sid = pit->second;
        }
        const auto it = state->surfaces.find(sid);
        if (it == state->surfaces.end()) {
            send_simple_ret(ctx, req.reply_port, kIoConnectMethod, kIoReturnNotFound);
            return;
        }
        ++it->second.ref_count;
        const auto lock_res = state->build_surface_lock_result(it->second);
        if (inband_out_cap >= lock_res.size()) {
            send_connect_method_reply(ctx, req.reply_port, kIoReturnSuccess, lock_res, {}, 0U);
        } else if (req.address_space != nullptr && ool_out_addr != 0U && ool_out_cap >= lock_res.size()) {
            (void)req.address_space->write(ool_out_addr, lock_res);
            send_connect_method_reply(ctx, req.reply_port, kIoReturnSuccess, {}, {}, lock_res.size());
        } else {
            send_simple_ret(ctx, req.reply_port, kIoConnectMethod, kIoReturnBadArgument);
        }
        return;
    }
    case kIoSurfaceMethodCreateMachPortLegacy:
    case kIoSurfaceMethodCreateMachPort: {
        if (scalar_in.empty()) {
            send_simple_ret(ctx, req.reply_port, kIoConnectMethod, kIoReturnBadArgument);
            return;
        }
        const auto sid = static_cast<std::uint32_t>(scalar_in[0]);
        const auto it = state->surfaces.find(sid);
        if (it == state->surfaces.end()) {
            send_simple_ret(ctx, req.reply_port, kIoConnectMethod, kIoReturnNotFound);
            return;
        }
        const auto port = ctx.register_host_service(
            {}, [](MachContext&, const MachContext::HostMachRequest&) { return kMachMsgSuccess; });
        if (port == 0U) {
            send_simple_ret(ctx, req.reply_port, kIoConnectMethod, kIoReturnNoMemory);
            return;
        }
        state->surface_mach_ports[port] = sid;
        ctx.register_guest_iosurface_port(port, sid);
        std::array<std::uint64_t, 1> out_scalar{port};
        const auto out_span = scalar_out_cap >= 1U ? std::span<const std::uint64_t>{out_scalar}
                                                   : std::span<const std::uint64_t>{};
        send_connect_method_reply(ctx, req.reply_port, kIoReturnSuccess, {}, out_span, 0U);
        return;
    }
    case kIoSurfaceMethodSetValue: {
        // struct_in: uint64 surface_id followed by serialized key/value payload.
        if (struct_in.size() >= 8U) {
            const auto sid = static_cast<std::uint32_t>(read_u64(struct_in, 0U));
            if (const auto it = state->surfaces.find(sid); it != state->surfaces.end()) {
                // Store raw blob keyed by first key string if parseable.
                const auto payload = struct_in.subspan(8U);
                if (const auto dict = parse_iokit_properties(payload)) {
                    for (const auto& [k, v] : *dict) {
                        it->second.values[k] = serialize_iokit_value(v);
                    }
                }
            }
        }
        send_connect_method_reply(ctx, req.reply_port, kIoReturnSuccess, {}, {}, 0U);
        return;
    }
    case kIoSurfaceMethodGetValue:
    case kIoSurfaceMethodRemoveValue:
    case kIoSurfaceMethodSetPurgeable: {
        std::array<std::uint64_t, 1> out_scalar{0U};
        if (selector == kIoSurfaceMethodSetPurgeable && !scalar_in.empty()) {
            const auto sid = static_cast<std::uint32_t>(scalar_in[0]);
            if (const auto it = state->surfaces.find(sid); it != state->surfaces.end()) {
                out_scalar[0] = it->second.purgeable_state;
                if (scalar_in.size() >= 2U && scalar_in[1] != 3U) {
                    it->second.purgeable_state = static_cast<std::uint32_t>(scalar_in[1]);
                }
            }
        }
        const auto out_span = scalar_out_cap >= 1U ? std::span<const std::uint64_t>{out_scalar}
                                                   : std::span<const std::uint64_t>{};
        send_connect_method_reply(ctx, req.reply_port, kIoReturnSuccess, {}, out_span, 0U);
        return;
    }
    case kIoSurfaceMethodGetLimits: {
        std::array<std::byte, 40> limits{};
        write_u64(limits, 0x00U, 256ULL * 1024ULL * 1024ULL); // max buffer size
        write_u64(limits, 0x08U, 1024ULL * 1024ULL);          // max bytes per row
        write_u64(limits, 0x10U, 16384ULL);                   // max width
        write_u64(limits, 0x18U, 16384ULL);                   // max height
        write_u16(limits, 0x20U, 16U);                        // alignment
        write_u16(limits, 0x22U, 1U);                         // limits struct version
        const std::size_t out_len = std::min<std::size_t>(inband_out_cap, limits.size());
        send_connect_method_reply(
            ctx, req.reply_port, kIoReturnSuccess, std::span<const std::byte>{limits}.first(out_len), {}, 0U);
        return;
    }
    case kIoSurfaceMethodSetBulkAttachments: {
        // struct_in (0xa0 bytes): [0x00..0x84) bulk attachment values, [0x88] size, [0x90] dirty_mask, [0x98] surface_id.
        if (struct_in.size() >= 0x9cU && req.address_space != nullptr) {
            const auto sid = read_u32(struct_in, 0x98U);
            const auto sz = std::min<std::size_t>(static_cast<std::size_t>(read_u64(struct_in, 0x88U)), 0x84U);
            if (const auto it = state->surfaces.find(sid); it != state->surfaces.end() && it->second.shared_rw_address != 0U) {
                (void)req.address_space->write(it->second.shared_rw_address + 0x34U, struct_in.first(sz));
            }
        }
        send_connect_method_reply(ctx, req.reply_port, kIoReturnSuccess, {}, {}, 0U);
        return;
    }
    case kIoSurfaceMethodSetClientPrefs:
    case kIoSurfaceMethodSetCoreVideoBridgedKeys:
        send_connect_method_reply(ctx, req.reply_port, kIoReturnSuccess, {}, {}, 0U);
        return;
    case kIoSurfaceMethodIncrementUseCount:
    case kIoSurfaceMethodDecrementUseCount: {
        if (!scalar_in.empty()) {
            const auto sid = static_cast<std::uint32_t>(scalar_in[0]);
            if (const auto it = state->surfaces.find(sid); it != state->surfaces.end()) {
                if (selector == kIoSurfaceMethodIncrementUseCount) ++it->second.use_count;
                else if (it->second.use_count > 0U) --it->second.use_count;
            }
        }
        send_connect_method_reply(ctx, req.reply_port, kIoReturnSuccess, {}, {}, 0U);
        return;
    }
    default:
        send_simple_ret(ctx, req.reply_port, kIoConnectMethod, kIoReturnUnsupported);
        return;
    }
}

std::uint32_t dispatch_iokit_message(
    const std::shared_ptr<IoKitKernelState>& state,
    MachContext& ctx,
    const MachContext::HostMachRequest& req) {
    const auto id = req.message_id;
    const auto bytes = req.bytes;

    if (id == kIoServerVersion) {
        if (req.reply_port != 0U) {
            std::vector<std::byte> reply(44U, std::byte{0});
            write_mig_reply_header(reply, req.reply_port, id, false);
            std::copy(kLittleEndianNdr.begin(), kLittleEndianNdr.end(), reply.begin() + 24);
            write_u32(reply, 32U, kMachKernSuccess);
            write_u64(reply, 36U, 20260101ULL); // > 20140420 to enable OSSerializeBinary in IOKitLib
            (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 0U);
        }
        return kMachMsgSuccess;
    }

    if (id == kIoServiceGetMatchingServiceBin || id == kIoServiceGetMatchingServicesBin ||
        id == kIoServiceGetMatchingService || id == kIoServiceGetMatchingServices) {
        const bool is_bin = (id == kIoServiceGetMatchingServiceBin || id == kIoServiceGetMatchingServicesBin);
        const bool is_plural = (id == kIoServiceGetMatchingServicesBin || id == kIoServiceGetMatchingServices);
        std::optional<IoPropertyMap> match;
        if (is_bin) {
            if (bytes.size() < 36U) {
                send_simple_ret(ctx, req.reply_port, id, kMigBadArguments);
                return kMachMsgSuccess;
            }
            const auto cnt = read_u32(bytes, 32U);
            if (bytes.size() < 36U + cnt) {
                send_simple_ret(ctx, req.reply_port, id, kMigBadArguments);
                return kMachMsgSuccess;
            }
            match = parse_iokit_properties(bytes.subspan(36U, cnt));
        } else {
            // io_string_t: [32]=offset(0), [36]=cnt, [40..]=c_string
            if (bytes.size() < 40U) {
                send_simple_ret(ctx, req.reply_port, id, kMigBadArguments);
                return kMachMsgSuccess;
            }
            const auto cnt = read_u32(bytes, 36U);
            if (bytes.size() < 40U + cnt) {
                send_simple_ret(ctx, req.reply_port, id, kMigBadArguments);
                return kMachMsgSuccess;
            }
            match = parse_iokit_properties(bytes.subspan(40U, cnt));
        }

        std::vector<std::size_t> matched;
        if (match) {
            for (std::size_t i = 0U; i < state->services.size(); ++i) {
                if (state->service_matches(i, *match)) matched.push_back(i);
            }
        }
        if (is_plural) {
            const auto iter_port = allocate_iterator_port(state, ctx, std::move(matched));
            if (iter_port == 0U) {
                send_simple_ret(ctx, req.reply_port, id, kMachKernResourceShortage);
            } else {
                send_port_only_reply(ctx, req.reply_port, id, iter_port);
            }
        } else {
            if (matched.empty()) {
                send_port_only_reply(ctx, req.reply_port, id, 0U);
            } else {
                const auto svc_port = allocate_service_port(state, ctx, matched[0]);
                if (svc_port == 0U) {
                    send_simple_ret(ctx, req.reply_port, id, kMachKernResourceShortage);
                } else {
                    send_port_only_reply(ctx, req.reply_port, id, svc_port);
                }
            }
        }
        return kMachMsgSuccess;
    }

    if (id == kIoServiceAddNotification || id == kIoServiceAddNotificationBin ||
        id == kIoServiceAddNotificationOol || id == kIoServiceAddInterestNotification) {
        std::optional<IoPropertyMap> match;
        if (id == kIoServiceAddNotificationBin && req.complex && bytes.size() >= 60U) {
            const auto ntype_cnt = read_u32(bytes, 52U);
            const std::size_t match_off = 56U + align4(ntype_cnt);
            if (match_off + 4U <= bytes.size()) {
                const auto mcnt = read_u32(bytes, match_off);
                if (match_off + 4U + mcnt <= bytes.size()) {
                    match = parse_iokit_properties(bytes.subspan(match_off + 4U, mcnt));
                }
            }
        } else if (id == kIoServiceAddNotification && req.complex && bytes.size() >= 64U) {
            const auto ntype_cnt = read_u32(bytes, 52U);
            const std::size_t match_off = 56U + align4(ntype_cnt);
            if (match_off + 8U <= bytes.size()) {
                const auto mcnt = read_u32(bytes, match_off + 4U);
                if (match_off + 8U + mcnt <= bytes.size()) {
                    match = parse_iokit_properties(bytes.subspan(match_off + 8U, mcnt));
                }
            }
        } else if (id == kIoServiceAddNotificationOol && !req.out_of_line_memory.empty()) {
            match = parse_iokit_properties(req.out_of_line_memory[0].bytes);
        }
        std::vector<std::size_t> matched;
        if (match) {
            for (std::size_t i = 0U; i < state->services.size(); ++i) {
                if (state->service_matches(i, *match)) matched.push_back(i);
            }
        }
        const auto iter_port = allocate_iterator_port(state, ctx, std::move(matched));
        if (iter_port == 0U) {
            send_simple_ret(ctx, req.reply_port, id, kMachKernResourceShortage);
        } else if (id == kIoServiceAddNotificationOol) {
            if (req.reply_port != 0U) {
                std::vector<std::byte> reply(52U, std::byte{0});
                write_mig_reply_header(reply, req.reply_port, id, true);
                write_u32(reply, 24U, 1U);
                write_u32(reply, 28U, iter_port);
                reply[38U] = std::byte{kMachMsgTypeMoveSend};
                reply[39U] = std::byte{0};
                std::copy(kLittleEndianNdr.begin(), kLittleEndianNdr.end(), reply.begin() + 40);
                write_u32(reply, 48U, kIoReturnSuccess);
                (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 0U);
            }
        } else {
            send_port_only_reply(ctx, req.reply_port, id, iter_port);
        }
        return kMachMsgSuccess;
    }

    if (id == kIoIteratorNext) {
        const auto it = state->iterator_ports.find(req.destination_port);
        if (it == state->iterator_ports.end()) {
            send_simple_ret(ctx, req.reply_port, id, kIoReturnBadArgument);
            return kMachMsgSuccess;
        }
        if (it->second.cursor >= it->second.service_indices.size()) {
            send_port_only_reply(ctx, req.reply_port, id, 0U);
        } else {
            const auto svc_idx = it->second.service_indices[it->second.cursor++];
            const auto svc_port = allocate_service_port(state, ctx, svc_idx);
            send_port_only_reply(ctx, req.reply_port, id, svc_port);
        }
        return kMachMsgSuccess;
    }

    if (id == kIoIteratorReset) {
        if (const auto it = state->iterator_ports.find(req.destination_port); it != state->iterator_ports.end()) {
            it->second.cursor = 0U;
        }
        send_simple_ret(ctx, req.reply_port, id, kMachKernSuccess);
        return kMachMsgSuccess;
    }

    if (id == kIoIteratorIsValid) {
        const bool valid = state->iterator_ports.find(req.destination_port) != state->iterator_ports.end();
        if (req.reply_port != 0U) {
            std::vector<std::byte> reply(40U, std::byte{0});
            write_mig_reply_header(reply, req.reply_port, id, false);
            std::copy(kLittleEndianNdr.begin(), kLittleEndianNdr.end(), reply.begin() + 24);
            write_u32(reply, 32U, kMachKernSuccess);
            write_u32(reply, 36U, valid ? 1U : 0U);
            (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 0U);
        }
        return kMachMsgSuccess;
    }

    if (id == kIoObjectGetClass || id == kIoRegistryEntryGetName) {
        const auto it = state->service_ports.find(req.destination_port);
        if (it == state->service_ports.end()) {
            send_simple_ret(ctx, req.reply_port, id, kIoReturnBadArgument);
            return kMachMsgSuccess;
        }
        const auto& svc = state->services[it->second];
        const std::string& str = (id == kIoObjectGetClass) ? svc.class_name : svc.name;
        const std::size_t slen = std::min<std::size_t>(str.size() + 1U, 128U);
        const std::size_t padded = align4(slen);
        if (req.reply_port != 0U) {
            // MIG c_string[*:128] reply: header(24) + NDR(8) + RetCode(4) + offset(4) + cnt(4) + bytes
            std::vector<std::byte> reply(44U + padded, std::byte{0});
            write_mig_reply_header(reply, req.reply_port, id, false);
            std::copy(kLittleEndianNdr.begin(), kLittleEndianNdr.end(), reply.begin() + 24);
            write_u32(reply, 32U, kMachKernSuccess);
            write_u32(reply, 36U, 0U);
            write_u32(reply, 40U, static_cast<std::uint32_t>(slen));
            if (slen > 1U) std::memcpy(reply.data() + 44U, str.data(), slen - 1U);
            (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 0U);
        }
        return kMachMsgSuccess;
    }

    if (id == kIoObjectConformsTo) {
        const auto it = state->service_ports.find(req.destination_port);
        if (it == state->service_ports.end() || bytes.size() < 40U) {
            send_simple_ret(ctx, req.reply_port, id, kIoReturnBadArgument);
            return kMachMsgSuccess;
        }
        const auto cnt = read_u32(bytes, 36U);
        std::string query;
        if (cnt > 0U && 40U + cnt <= bytes.size()) {
            std::size_t n = cnt;
            while (n > 0U && bytes[40U + n - 1U] == std::byte{0}) --n;
            query.resize(n);
            if (n > 0U) std::memcpy(query.data(), bytes.data() + 40U, n);
        }
        const auto& svc = state->services[it->second];
        bool conforms = (svc.class_name == query);
        for (const auto& sup : svc.superclasses) {
            if (sup == query) conforms = true;
        }
        if (req.reply_port != 0U) {
            std::vector<std::byte> reply(40U, std::byte{0});
            write_mig_reply_header(reply, req.reply_port, id, false);
            std::copy(kLittleEndianNdr.begin(), kLittleEndianNdr.end(), reply.begin() + 24);
            write_u32(reply, 32U, kMachKernSuccess);
            write_u32(reply, 36U, conforms ? 1U : 0U);
            (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 0U);
        }
        return kMachMsgSuccess;
    }

    if (id == kIoRegistryEntryGetRegistryEntryId) {
        const auto it = state->service_ports.find(req.destination_port);
        if (it == state->service_ports.end()) {
            send_simple_ret(ctx, req.reply_port, id, kIoReturnBadArgument);
            return kMachMsgSuccess;
        }
        if (req.reply_port != 0U) {
            std::vector<std::byte> reply(44U, std::byte{0});
            write_mig_reply_header(reply, req.reply_port, id, false);
            std::copy(kLittleEndianNdr.begin(), kLittleEndianNdr.end(), reply.begin() + 24);
            write_u32(reply, 32U, kMachKernSuccess);
            write_u64(reply, 36U, state->services[it->second].entry_id);
            (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 0U);
        }
        return kMachMsgSuccess;
    }

    if (id == kIoRegistryEntryGetPropertiesBin || id == kIoRegistryEntryGetPropertiesBinBuf) {
        const auto it = state->service_ports.find(req.destination_port);
        if (it == state->service_ports.end()) {
            send_simple_ret(ctx, req.reply_port, id, kIoReturnBadArgument);
            return kMachMsgSuccess;
        }
        const auto bin = serialize_iokit_dictionary(state->services[it->second].properties);
        if (req.reply_port != 0U) {
            if (id == kIoRegistryEntryGetPropertiesBinBuf && bytes.size() >= 48U && req.address_space != nullptr) {
                const auto buf_addr = read_u64(bytes, 32U);
                const auto buf_size = read_u64(bytes, 40U);
                if (buf_addr != 0U && buf_size >= bin.size() && req.address_space->write(buf_addr, bin)) {
                    // Reply with empty OOL descriptor and updated bufsize = bin.size().
                    std::vector<std::byte> reply(64U, std::byte{0});
                    write_mig_reply_header(reply, req.reply_port, id, true);
                    write_u32(reply, 24U, 1U);
                    reply[39U] = std::byte{1}; // MACH_MSG_OOL_DESCRIPTOR, size=0
                    std::copy(kLittleEndianNdr.begin(), kLittleEndianNdr.end(), reply.begin() + 44);
                    write_u64(reply, 52U, bin.size());
                    write_u32(reply, 60U, 0U);
                    (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 0U);
                    return kMachMsgSuccess;
                }
            }
            // Fallback OOL reply (kIoRegistryEntryGetPropertiesBin):
            // header(24) + desc_cnt(4) + ool_desc(16) + NDR(8) + propertiesCnt(4) [+ bufsize(8)]
            const bool has_bufsize = (id == kIoRegistryEntryGetPropertiesBinBuf);
            std::vector<std::byte> reply(has_bufsize ? 64U : 56U, std::byte{0});
            write_mig_reply_header(reply, req.reply_port, id, true);
            write_u32(reply, 24U, 1U);
            reply[36U] = std::byte{1}; // deallocate = 1
            reply[37U] = std::byte{0}; // copy = PHYSICAL
            reply[39U] = std::byte{1}; // MACH_MSG_OOL_DESCRIPTOR
            write_u32(reply, 40U, static_cast<std::uint32_t>(bin.size()));
            std::copy(kLittleEndianNdr.begin(), kLittleEndianNdr.end(), reply.begin() + 44);
            if (has_bufsize) {
                write_u64(reply, 52U, 0U);
                write_u32(reply, 60U, static_cast<std::uint32_t>(bin.size()));
            } else {
                write_u32(reply, 52U, static_cast<std::uint32_t>(bin.size()));
            }
            std::vector<MachMessageOolMemory> ools;
            ools.push_back({bin, 28U, 0U, 1U});
            (void)ctx.enqueue_ool_reply(req.reply_port, std::move(reply), std::move(ools));
        }
        return kMachMsgSuccess;
    }

    if (id == kIoRegistryEntryGetPropertyBin || id == kIoRegistryEntryGetPropertyBinBuf) {
        const auto it = state->service_ports.find(req.destination_port);
        if (it == state->service_ports.end() || bytes.size() < 48U) {
            send_simple_ret(ctx, req.reply_port, id, kIoReturnBadArgument);
            return kMachMsgSuccess;
        }
        // Request: header(24) + NDR(8) + planeOffset(4) + planeCnt(4) + plane[align4] +
        //          propNameOffset(4) + propNameCnt(4) + propName[align4] + options(4) [+ buf(8) + bufsize(8)]
        const auto plane_cnt = read_u32(bytes, 36U);
        const std::size_t prop_hdr_off = 40U + align4(plane_cnt);
        if (prop_hdr_off + 8U > bytes.size()) {
            send_simple_ret(ctx, req.reply_port, id, kMigBadArguments);
            return kMachMsgSuccess;
        }
        const auto prop_cnt = read_u32(bytes, prop_hdr_off + 4U);
        const std::size_t prop_data_off = prop_hdr_off + 8U;
        if (prop_data_off + align4(prop_cnt) + 4U > bytes.size()) {
            send_simple_ret(ctx, req.reply_port, id, kMigBadArguments);
            return kMachMsgSuccess;
        }
        std::size_t name_len = prop_cnt;
        while (name_len > 0U && bytes[prop_data_off + name_len - 1U] == std::byte{0}) --name_len;
        std::string prop_name(name_len, '\0');
        if (name_len > 0U) std::memcpy(prop_name.data(), bytes.data() + prop_data_off, name_len);

        const auto& props = state->services[it->second].properties;
        const auto pit = props.find(prop_name);
        if (pit == props.end()) {
            send_simple_ret(ctx, req.reply_port, id, kIoReturnNotFound);
            return kMachMsgSuccess;
        }
        const auto bin = serialize_iokit_value(pit->second);
        const std::size_t tail_off = prop_data_off + align4(prop_cnt) + 4U;
        if (req.reply_port != 0U) {
            if (id == kIoRegistryEntryGetPropertyBinBuf && tail_off + 16U <= bytes.size() && req.address_space != nullptr) {
                const auto buf_addr = read_u64(bytes, tail_off);
                const auto buf_size = read_u64(bytes, tail_off + 8U);
                if (buf_addr != 0U && buf_size >= bin.size() && req.address_space->write(buf_addr, bin)) {
                    std::vector<std::byte> reply(64U, std::byte{0});
                    write_mig_reply_header(reply, req.reply_port, id, true);
                    write_u32(reply, 24U, 1U);
                    reply[39U] = std::byte{1}; // MACH_MSG_OOL_DESCRIPTOR, size=0
                    std::copy(kLittleEndianNdr.begin(), kLittleEndianNdr.end(), reply.begin() + 44);
                    write_u64(reply, 52U, bin.size());
                    write_u32(reply, 60U, 0U);
                    (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 0U);
                    return kMachMsgSuccess;
                }
            }
            const bool has_bufsize = (id == kIoRegistryEntryGetPropertyBinBuf);
            std::vector<std::byte> reply(has_bufsize ? 64U : 56U, std::byte{0});
            write_mig_reply_header(reply, req.reply_port, id, true);
            write_u32(reply, 24U, 1U);
            reply[36U] = std::byte{1};
            reply[37U] = std::byte{0};
            reply[39U] = std::byte{1};
            write_u32(reply, 40U, static_cast<std::uint32_t>(bin.size()));
            std::copy(kLittleEndianNdr.begin(), kLittleEndianNdr.end(), reply.begin() + 44);
            if (has_bufsize) {
                write_u64(reply, 52U, 0U);
                write_u32(reply, 60U, static_cast<std::uint32_t>(bin.size()));
            } else {
                write_u32(reply, 52U, static_cast<std::uint32_t>(bin.size()));
            }
            std::vector<MachMessageOolMemory> ools;
            ools.push_back({bin, 28U, 0U, 1U});
            (void)ctx.enqueue_ool_reply(req.reply_port, std::move(reply), std::move(ools));
        }
        return kMachMsgSuccess;
    }

    if (id == kIoServiceOpenExtended) {
        const auto it = state->service_ports.find(req.destination_port);
        if (it == state->service_ports.end() || !req.complex || bytes.size() < 80U) {
            send_simple_ret(ctx, req.reply_port, id, kIoReturnBadArgument);
            return kMachMsgSuccess;
        }
        // Header(24) + desc_cnt(4) + port_desc(12) + ool_desc(16) + NDR(8) + connect_type(4)
        const auto connect_type = read_u32(bytes, 64U);
        const auto conn_port = allocate_connect_port(state, ctx, it->second, connect_type);
        if (conn_port == 0U) {
            send_simple_ret(ctx, req.reply_port, id, kMachKernResourceShortage);
            return kMachMsgSuccess;
        }
        if (req.reply_port != 0U) {
            // Complex reply: header(24) + desc_cnt(4) + connection_port_desc(12) + NDR(8) + result(4) = 52 bytes
            std::vector<std::byte> reply(52U, std::byte{0});
            write_mig_reply_header(reply, req.reply_port, id, true);
            write_u32(reply, 24U, 1U);
            write_u32(reply, 28U, conn_port);
            reply[38U] = std::byte{kMachMsgTypeMoveSend};
            reply[39U] = std::byte{0};
            std::copy(kLittleEndianNdr.begin(), kLittleEndianNdr.end(), reply.begin() + 40);
            write_u32(reply, 48U, kIoReturnSuccess);
            (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 0U);
        }
        return kMachMsgSuccess;
    }

    if (id == kIoServiceClose) {
        if (const auto it = state->connect_ports.find(req.destination_port); it != state->connect_ports.end()) {
            state->connect_ports.erase(it);
            ctx.unregister_host_service(req.destination_port);
        }
        send_simple_ret(ctx, req.reply_port, id, kMachKernSuccess);
        return kMachMsgSuccess;
    }

    if (id == kIoConnectMapMemoryIntoTask) {
        send_simple_ret(ctx, req.reply_port, id, kIoReturnUnsupported);
        return kMachMsgSuccess;
    }

    if (id == kIoConnectAsyncMethod) {
        if (!state->connect_ports.contains(req.destination_port)) {
            send_simple_ret(ctx, req.reply_port, id, kIoReturnBadArgument);
            return kMachMsgSuccess;
        }
        // Standard MIG reply for io_connect_async_method (reply ID 2966):
        // [header 24][NDR 8][RetCode 4][inband_cnt 4][scalar_cnt 4][ool_out_size 8] = 52 bytes.
        std::vector<std::byte> reply(52U, std::byte{0});
        write_mig_reply_header(reply, req.reply_port, id, false);
        write_u32(reply, 32U, kIoReturnSuccess);
        write_u32(reply, 36U, 0U);
        write_u32(reply, 40U, 0U);
        write_u64(reply, 44U, 0U);
        (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply));
        return kMachMsgSuccess;
    }

    if (id == kIoConnectMethod) {
        const auto it = state->connect_ports.find(req.destination_port);
        if (it == state->connect_ports.end() || bytes.size() < 44U) {
            send_simple_ret(ctx, req.reply_port, id, kIoReturnBadArgument);
            return kMachMsgSuccess;
        }
        const auto selector = read_u32(bytes, 32U);
        const auto scalar_in_cnt = read_u32(bytes, 36U);
        if (scalar_in_cnt > 16U || 40U + static_cast<std::size_t>(scalar_in_cnt) * 8U + 4U > bytes.size()) {
            send_simple_ret(ctx, req.reply_port, id, kMigBadArguments);
            return kMachMsgSuccess;
        }
        std::size_t off = 40U;
        std::vector<std::uint64_t> scalar_in(scalar_in_cnt);
        for (std::uint32_t i = 0U; i < scalar_in_cnt; ++i) {
            scalar_in[i] = read_u64(bytes, off);
            off += 8U;
        }
        const auto inband_in_cnt = read_u32(bytes, off);
        off += 4U;
        const std::size_t inband_padded = align4(inband_in_cnt);
        if (inband_in_cnt > 4096U || off + inband_padded + 40U > bytes.size()) {
            send_simple_ret(ctx, req.reply_port, id, kMigBadArguments);
            return kMachMsgSuccess;
        }
        const auto inband_in = bytes.subspan(off, inband_in_cnt);
        off += inband_padded;
        const auto ool_in_addr = read_u64(bytes, off);
        const auto ool_in_size = read_u64(bytes, off + 8U);
        const auto inband_out_cap = read_u32(bytes, off + 16U);
        const auto scalar_out_cap = read_u32(bytes, off + 20U);
        const auto ool_out_addr = read_u64(bytes, off + 24U);
        const auto ool_out_cap = read_u64(bytes, off + 32U);

        std::vector<std::byte> ool_in_buf;
        std::span<const std::byte> struct_in = inband_in;
        if (ool_in_size > 0U && ool_in_addr != 0U && ool_in_size <= 1024U * 1024U && req.address_space != nullptr) {
            ool_in_buf.resize(static_cast<std::size_t>(ool_in_size));
            if (req.address_space->read(ool_in_addr, ool_in_buf)) {
                struct_in = ool_in_buf;
            }
        }

        const auto& svc = state->services[it->second.service_index];
        if (svc.class_name == "IOSurfaceRoot") {
            handle_iosurface_connect_method(
                state, ctx, req, selector, scalar_in, struct_in,
                inband_out_cap, scalar_out_cap, ool_out_addr, ool_out_cap);
            return kMachMsgSuccess;
        }
        if (svc.class_name == "MacOSArmGPUAccelerator" && state->gpu && req.address_space != nullptr) {
            auto& gpu = *state->gpu;
            switch (selector) {
            case kGpuMethodGetCaps: {
                std::array<std::uint64_t, 4> caps{
                    svc.entry_id,
                    gpu.recommended_working_set_size(),
                    1024ULL,
                    1ULL, // unified memory
                };
                const auto cnt = std::min<std::size_t>(scalar_out_cap, caps.size());
                const std::string name = gpu.device_name();
                std::vector<std::byte> name_bytes;
                if (inband_out_cap > 0U) {
                    const std::size_t n = std::min<std::size_t>(name.size() + 1U, inband_out_cap);
                    name_bytes.resize(n, std::byte{0});
                    if (n > 1U) std::memcpy(name_bytes.data(), name.data(), n - 1U);
                }
                send_connect_method_reply(ctx, req.reply_port, kIoReturnSuccess, name_bytes,
                                          std::span<const std::uint64_t>{caps}.first(cnt), 0U);
                return kMachMsgSuccess;
            }
            case kGpuMethodCreateBuffer: {
                if (scalar_in.empty()) {
                    send_simple_ret(ctx, req.reply_port, id, kIoReturnBadArgument);
                    return kMachMsgSuccess;
                }
                std::uint64_t guest_va = 0U;
                const auto bid = gpu.create_buffer(*req.address_space, scalar_in[0], guest_va);
                if (bid == 0U || guest_va == 0U) {
                    send_simple_ret(ctx, req.reply_port, id, kIoReturnNoMemory);
                    return kMachMsgSuccess;
                }
                std::array<std::uint64_t, 2> out{bid, guest_va};
                const auto cnt = std::min<std::size_t>(scalar_out_cap, out.size());
                send_connect_method_reply(ctx, req.reply_port, kIoReturnSuccess, {},
                                          std::span<const std::uint64_t>{out}.first(cnt), 0U);
                return kMachMsgSuccess;
            }
            case kGpuMethodDestroyBuffer: {
                const auto ret = scalar_in.empty()
                    ? kIoReturnBadArgument
                    : gpu.destroy_buffer(*req.address_space, static_cast<std::uint32_t>(scalar_in[0]));
                send_connect_method_reply(ctx, req.reply_port, ret, {}, {}, 0U);
                return kMachMsgSuccess;
            }
            case kGpuMethodCreateTexture: {
                if (scalar_in.size() < 3U) {
                    send_simple_ret(ctx, req.reply_port, id, kIoReturnBadArgument);
                    return kMachMsgSuccess;
                }
                const auto w = static_cast<std::uint32_t>(scalar_in[0]);
                const auto h = static_cast<std::uint32_t>(scalar_in[1]);
                const auto fmt = static_cast<GpuPixelFormat>(scalar_in[2]);
                const auto surf_id = scalar_in.size() >= 4U ? static_cast<std::uint32_t>(scalar_in[3]) : 0U;
                std::uint64_t existing_va = 0U, existing_alloc = 0U;
                std::uint32_t existing_bpr = 0U;
                if (surf_id != 0U) {
                    const auto sit = state->surfaces.find(surf_id);
                    if (sit == state->surfaces.end()) {
                        send_simple_ret(ctx, req.reply_port, id, kIoReturnNotFound);
                        return kMachMsgSuccess;
                    }
                    existing_va = sit->second.guest_address;
                    existing_bpr = static_cast<std::uint32_t>(sit->second.bytes_per_row);
                    existing_alloc = sit->second.alloc_size;
                }
                std::uint64_t out_va = 0U;
                std::uint32_t out_bpr = 0U;
                const auto tid = gpu.create_texture(
                    *req.address_space, w, h, fmt, surf_id, existing_va, existing_bpr, existing_alloc, out_va, out_bpr);
                if (tid == 0U) {
                    send_simple_ret(ctx, req.reply_port, id, kIoReturnNoMemory);
                    return kMachMsgSuccess;
                }
                std::array<std::uint64_t, 3> out{tid, out_va, out_bpr};
                const auto cnt = std::min<std::size_t>(scalar_out_cap, out.size());
                send_connect_method_reply(ctx, req.reply_port, kIoReturnSuccess, {},
                                          std::span<const std::uint64_t>{out}.first(cnt), 0U);
                return kMachMsgSuccess;
            }
            case kGpuMethodDestroyTexture: {
                const auto ret = scalar_in.empty()
                    ? kIoReturnBadArgument
                    : gpu.destroy_texture(*req.address_space, static_cast<std::uint32_t>(scalar_in[0]));
                send_connect_method_reply(ctx, req.reply_port, ret, {}, {}, 0U);
                return kMachMsgSuccess;
            }
            case kGpuMethodCreateKernel: {
                if (struct_in.empty() || (struct_in.size() % 8U) != 0U) {
                    send_simple_ret(ctx, req.reply_port, id, kIoReturnBadArgument);
                    return kMachMsgSuccess;
                }
                std::vector<GpuIrInstruction> insns;
                insns.reserve(struct_in.size() / 8U);
                for (std::size_t i = 0U; i < struct_in.size(); i += 8U) {
                    GpuIrInstruction ins{};
                    ins.op = static_cast<GpuIrOp>(std::to_integer<std::uint8_t>(struct_in[i + 0U]));
                    ins.dst = std::to_integer<std::uint8_t>(struct_in[i + 1U]);
                    ins.src1 = std::to_integer<std::uint8_t>(struct_in[i + 2U]);
                    ins.src2 = std::to_integer<std::uint8_t>(struct_in[i + 3U]);
                    ins.imm = read_u32(struct_in, i + 4U);
                    insns.push_back(ins);
                }
                const auto kid = gpu.create_compute_kernel(insns);
                if (kid == 0U) {
                    send_simple_ret(ctx, req.reply_port, id, kIoReturnBadArgument);
                    return kMachMsgSuccess;
                }
                std::array<std::uint64_t, 1> out{kid};
                const auto cnt = std::min<std::size_t>(scalar_out_cap, out.size());
                send_connect_method_reply(ctx, req.reply_port, kIoReturnSuccess, {},
                                          std::span<const std::uint64_t>{out}.first(cnt), 0U);
                return kMachMsgSuccess;
            }
            case kGpuMethodSubmitCommandBuffer: {
                gpu.set_on_present_drawable(
                    [&ctx, vm = req.address_space](std::uint32_t sid) {
                        if (vm != nullptr) ctx.record_presented_iosurface(*vm, sid);
                    });
                const auto status = gpu.submit_command_stream(*req.address_space, struct_in);
                gpu.set_on_present_drawable({});
                std::array<std::uint64_t, 1> out{gpu.submitted_command_buffers()};
                const auto cnt = std::min<std::size_t>(scalar_out_cap, out.size());
                send_connect_method_reply(ctx, req.reply_port, status, {},
                                          status == kIoReturnSuccess
                                              ? std::span<const std::uint64_t>{out}.first(cnt)
                                              : std::span<const std::uint64_t>{},
                                          0U);
                return kMachMsgSuccess;
            }
            case kGpuMethodCompileShader: {
                // struct_in: u32 stage + u32 name_len + name[name_len] + msl_source[...]
                if (struct_in.size() < 8U) {
                    send_simple_ret(ctx, req.reply_port, id, kIoReturnBadArgument);
                    return kMachMsgSuccess;
                }
                const auto stage = read_u32(struct_in, 0U);
                const auto name_len = read_u32(struct_in, 4U);
                if (name_len == 0U || 8U + name_len > struct_in.size()) {
                    send_simple_ret(ctx, req.reply_port, id, kIoReturnBadArgument);
                    return kMachMsgSuccess;
                }
                const std::string_view entry(
                    reinterpret_cast<const char*>(struct_in.data() + 8U), name_len);
                const std::string_view msl(
                    reinterpret_cast<const char*>(struct_in.data() + 8U + name_len),
                    struct_in.size() - (8U + name_len));
                const auto kid = gpu.compile_msl_shader(msl, entry, stage);
                if (kid == 0U) {
                    send_simple_ret(ctx, req.reply_port, id, kIoReturnBadArgument);
                    return kMachMsgSuccess;
                }
                std::array<std::uint64_t, 1> out{kid};
                const auto cnt = std::min<std::size_t>(scalar_out_cap, out.size());
                send_connect_method_reply(ctx, req.reply_port, kIoReturnSuccess, {},
                                          std::span<const std::uint64_t>{out}.first(cnt), 0U);
                return kMachMsgSuccess;
            }
            case kGpuMethodCompileMetallib: {
                // struct_in: u32 name_len + name[name_len] + metallib_or_bitcode_bytes[...]
                if (struct_in.size() < 8U) {
                    send_simple_ret(ctx, req.reply_port, id, kIoReturnBadArgument);
                    return kMachMsgSuccess;
                }
                const auto name_len = read_u32(struct_in, 0U);
                if (name_len == 0U || 4U + name_len >= struct_in.size()) {
                    send_simple_ret(ctx, req.reply_port, id, kIoReturnBadArgument);
                    return kMachMsgSuccess;
                }
                const std::string_view entry(
                    reinterpret_cast<const char*>(struct_in.data() + 4U), name_len);
                const auto bin = struct_in.subspan(4U + name_len);
                const auto kid = gpu.compile_metallib_shader(bin, entry);
                if (kid == 0U) {
                    send_simple_ret(ctx, req.reply_port, id, kIoReturnBadArgument);
                    return kMachMsgSuccess;
                }
                std::array<std::uint64_t, 1> out{kid};
                const auto cnt = std::min<std::size_t>(scalar_out_cap, out.size());
                send_connect_method_reply(ctx, req.reply_port, kIoReturnSuccess, {},
                                          std::span<const std::uint64_t>{out}.first(cnt), 0U);
                return kMachMsgSuccess;
            }
            case kGpuMethodCreateRenderPipeline: {
                if (scalar_in.size() < 3U) {
                    send_simple_ret(ctx, req.reply_port, id, kIoReturnBadArgument);
                    return kMachMsgSuccess;
                }
                const auto pid = gpu.create_render_pipeline(
                    static_cast<std::uint32_t>(scalar_in[0]),
                    static_cast<std::uint32_t>(scalar_in[1]),
                    static_cast<std::uint32_t>(scalar_in[2]));
                if (pid == 0U) {
                    send_simple_ret(ctx, req.reply_port, id, kIoReturnBadArgument);
                    return kMachMsgSuccess;
                }
                std::array<std::uint64_t, 1> out{pid};
                const auto cnt = std::min<std::size_t>(scalar_out_cap, out.size());
                send_connect_method_reply(ctx, req.reply_port, kIoReturnSuccess, {},
                                          std::span<const std::uint64_t>{out}.first(cnt), 0U);
                return kMachMsgSuccess;
            }
            default:
                send_simple_ret(ctx, req.reply_port, id, kIoReturnUnsupported);
                return kMachMsgSuccess;
            }
        }
        send_simple_ret(ctx, req.reply_port, id, kIoReturnUnsupported);
        return kMachMsgSuccess;
    }

    send_simple_ret(ctx, req.reply_port, id, kMigBadId);
    return kMachMsgSuccess;
}

} // namespace

std::optional<IoPropertyMap> parse_iokit_properties(std::span<const std::byte> bytes) {
    if (bytes.size() >= 4U && read_u32(bytes, 0U) == kOsSerializeSignature) {
        std::size_t off = 4U;
        std::vector<IoPropertyValue> objects;
        IoPropertyValue root{};
        bool end = false;
        if (!parse_os_element(bytes, off, objects, root, end, 0)) return std::nullopt;
        if (root.kind != IoPropertyValue::Kind::dictionary) return std::nullopt;
        return root.dict_value;
    }
    if (!bytes.empty()) {
        std::size_t len = bytes.size();
        while (len > 0U && bytes[len - 1U] == std::byte{0}) --len;
        const std::string_view xml(reinterpret_cast<const char*>(bytes.data()), len);
        if (xml.find("<dict>") != std::string_view::npos) {
            return parse_xml_matching(xml);
        }
    }
    return std::nullopt;
}

std::vector<std::byte> serialize_iokit_dictionary(const IoPropertyMap& dict) {
    IoPropertyValue root{IoPropertyValue::Kind::dictionary};
    root.dict_value = dict;
    return serialize_iokit_value(root);
}

std::vector<std::byte> serialize_iokit_value(const IoPropertyValue& value) {
    std::vector<std::byte> out;
    append_u32(out, kOsSerializeSignature);
    append_os_value(out, value, true);
    return out;
}

std::uint32_t install_host_iokit(MachContext& context) {
    if (context.io_main_port() != 0U) return context.io_main_port();
    auto state = std::make_shared<IoKitKernelState>();
    const auto io_main = context.register_host_service(
        "com.apple.iokit.main",
        [state](MachContext& ctx, const MachContext::HostMachRequest& req) {
            return dispatch_iokit_message(state, ctx, req);
        });
    if (io_main == 0U) return 0U;
    context.set_io_main_port(io_main);
    context.set_iokit_state(state);
    context.set_iokit_trap_handler(
        [state](MachContext&, GuestAddressSpace& memory, std::uint32_t port, std::uint32_t index,
                std::span<const std::uint64_t, 6> args) -> std::uint32_t {
            const auto cit = state->connect_ports.find(port);
            if (cit == state->connect_ports.end()) return kIoReturnBadArgument;
            const auto& svc = state->services[cit->second.service_index];
            if (svc.class_name != "IOSurfaceRoot") return kIoReturnUnsupported;
            if (index == 0U || index == 1U) {
                // IOSurfaceRootUserClient traps 0/1: Increment/DecrementUseCountForCategory(sid, category).
                const auto sid = static_cast<std::uint32_t>(args[0]);
                const auto sit = state->surfaces.find(sid);
                if (sit == state->surfaces.end()) return kIoReturnNotFound;
                if (index == 0U) ++sit->second.use_count;
                else if (sit->second.use_count > 0U) --sit->second.use_count;
                return kIoReturnSuccess;
            }
            if (index == kIoSurfaceMethodLock || index == kIoSurfaceMethodUnlock) {
                const auto sid = static_cast<std::uint32_t>(args[0]);
                const auto options = static_cast<std::uint32_t>(args[1]);
                const auto seed_ptr = args[2];
                const auto sit = state->surfaces.find(sid);
                if (sit == state->surfaces.end()) return kIoReturnNotFound;
                if (index == kIoSurfaceMethodUnlock && (options & kIoSurfaceLockReadOnly) == 0U) {
                    ++sit->second.seed;
                }
                if (seed_ptr != 0U) {
                    std::array<std::byte, 4> sbytes{};
                    write_u32(sbytes, 0U, sit->second.seed);
                    if (!memory.write(seed_ptr, sbytes)) return kMachKernInvalidAddress;
                }
                return kIoReturnSuccess;
            }
            if (index == 9U) {
                // IOSurfaceClientRemoveBulkAttachments trap: accept cleanly.
                return kIoReturnSuccess;
            }
            return kIoReturnUnsupported;
        });
    return io_main;
}

std::uint32_t install_host_gpu(MachContext& context, HostFramebufferCallback on_present) {
    const auto io_main = install_host_iokit(context);
    if (io_main == 0U) return 0U;
    auto state = std::static_pointer_cast<IoKitKernelState>(context.iokit_state());
    if (!state) return 0U;

    // Allow libsystem_sandbox _gpu_bundle_find_trusted to load our virtual Metal plugin bundle.
    context.set_csr_active_config(context.csr_active_config() | 0x2U); // CSR_ALLOW_UNRESTRICTED_FS

    state->gpu = std::make_unique<HostGpuDevice>(std::move(on_present));
    for (const auto& svc : state->services) {
        if (svc.class_name == "MacOSArmGPUAccelerator") return io_main;
    }
    VirtualIoService gpu_svc{};
    gpu_svc.class_name = "MacOSArmGPUAccelerator";
    gpu_svc.name = "MacOSArmGPUAccelerator";
    gpu_svc.superclasses = {"IOAccelerator", "IOAcceleratorES", "IOGraphicsAccelerator2", "IOService", "IORegistryEntry", "OSObject"};
    gpu_svc.entry_id = 0x100000100ULL;
    auto make_str = [](std::string s) {
        IoPropertyValue v{IoPropertyValue::Kind::string};
        v.string_value = std::move(s);
        return v;
    };
    gpu_svc.properties["IOClass"] = make_str("MacOSArmGPUAccelerator");
    gpu_svc.properties["MetalPluginName"] = make_str("MacOSArmMetal");
    gpu_svc.properties["MetalPluginClassName"] = make_str("MacOSArmMTLDevice");
    gpu_svc.properties["model"] = make_str("mac-os-arm Virtual GPU");
    state->services.push_back(std::move(gpu_svc));
    return io_main;
}

} // namespace macosarm
