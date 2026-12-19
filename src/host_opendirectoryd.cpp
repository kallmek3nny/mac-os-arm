#include "macosarm/host_opendirectoryd.hpp"
#include "macosarm/mach_bootstrap.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace macosarm {

namespace {

// Darwin <membership.h> / libsystem_info ID_TYPE_* constants.
constexpr std::int64_t kIdTypeUid        = 0;
constexpr std::int64_t kIdTypeGid        = 1;
constexpr std::int64_t kIdTypeUsername   = 4;
constexpr std::int64_t kIdTypeGroupname  = 5;
constexpr std::int64_t kIdTypeUuid       = 6;
constexpr std::int64_t kIdTypeUidOrGid   = 30;
constexpr std::int64_t kIdTypeName       = 31;

// Darwin libsystem_info rectype values (verified in _mbr_uuid_to_id).
constexpr std::int64_t kRecTypeUser  = 1;
constexpr std::int64_t kRecTypeGroup = 2;

constexpr std::int64_t kErrNoEnt = 2;
constexpr std::int64_t kErrInval = 22;

using UuidBytes = std::array<std::byte, 16>;

struct DirectoryUser {
    std::string name;
    std::string passwd;
    std::uint32_t uid;
    std::uint32_t gid;
    std::string gecos;
    std::string dir;
    std::string shell;
    UuidBytes uuid;
};

struct DirectoryGroup {
    std::string name;
    std::string passwd;
    std::uint32_t gid;
    std::vector<std::string> members;
    UuidBytes uuid;
};

struct DirectoryService {
    std::string name;
    std::vector<std::string> aliases;
    std::uint16_t port; // host byte order (libsystem_info calls htons)
    std::string proto;
};

[[nodiscard]] constexpr UuidBytes make_uuid_bytes(
    std::uint8_t b0, std::uint8_t b1, std::uint8_t b2, std::uint8_t b3,
    std::uint8_t b4, std::uint8_t b5, std::uint8_t b6, std::uint8_t b7,
    std::uint8_t b8, std::uint8_t b9, std::uint8_t b10, std::uint8_t b11,
    std::uint8_t b12, std::uint8_t b13, std::uint8_t b14, std::uint8_t b15) noexcept {
    return {
        std::byte{b0},  std::byte{b1},  std::byte{b2},  std::byte{b3},
        std::byte{b4},  std::byte{b5},  std::byte{b6},  std::byte{b7},
        std::byte{b8},  std::byte{b9},  std::byte{b10}, std::byte{b11},
        std::byte{b12}, std::byte{b13}, std::byte{b14}, std::byte{b15},
    };
}

constexpr std::array<std::byte, 12> kUserCompatPrefix = {
    std::byte{0xff}, std::byte{0xff}, std::byte{0xee}, std::byte{0xee},
    std::byte{0xdd}, std::byte{0xdd}, std::byte{0xcc}, std::byte{0xcc},
    std::byte{0xbb}, std::byte{0xbb}, std::byte{0xaa}, std::byte{0xaa},
};

constexpr std::array<std::byte, 12> kGroupCompatPrefix = {
    std::byte{0xab}, std::byte{0xcd}, std::byte{0xef}, std::byte{0xab},
    std::byte{0xcd}, std::byte{0xef}, std::byte{0xab}, std::byte{0xcd},
    std::byte{0xef}, std::byte{0xab}, std::byte{0xcd}, std::byte{0xef},
};

[[nodiscard]] std::uint32_t read_u32_le(std::span<const std::byte> b) noexcept {
    if (b.size() < 4U) return 0U;
    return static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[0])) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[1])) << 8U) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[2])) << 16U) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[3])) << 24U);
}

[[nodiscard]] std::uint32_t read_u32_be(std::span<const std::byte> b) noexcept {
    if (b.size() < 4U) return 0U;
    return (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[0])) << 24U) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[1])) << 16U) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[2])) << 8U) |
           static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[3]));
}

[[nodiscard]] std::vector<std::byte> encode_u32_le(std::uint32_t v) {
    return {
        static_cast<std::byte>(v & 0xffU),
        static_cast<std::byte>((v >> 8U) & 0xffU),
        static_cast<std::byte>((v >> 16U) & 0xffU),
        static_cast<std::byte>((v >> 24U) & 0xffU),
    };
}

[[nodiscard]] std::string bytes_to_trimmed_string(std::span<const std::byte> b) {
    std::size_t n = b.size();
    while (n > 0U && b[n - 1U] == std::byte{0}) {
        --n;
    }
    std::string s;
    s.reserve(n);
    for (std::size_t i = 0U; i < n; ++i) {
        s.push_back(static_cast<char>(std::to_integer<unsigned char>(b[i])));
    }
    return s;
}

[[nodiscard]] std::vector<std::byte> string_to_nul_bytes(std::string_view s) {
    std::vector<std::byte> out;
    out.reserve(s.size() + 1U);
    for (char c : s) {
        out.push_back(static_cast<std::byte>(static_cast<unsigned char>(c)));
    }
    out.push_back(std::byte{0});
    return out;
}

[[nodiscard]] bool iequals_ascii(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0U; i < a.size(); ++i) {
        const auto ca = static_cast<unsigned char>(a[i]);
        const auto cb = static_cast<unsigned char>(b[i]);
        if (std::tolower(ca) != std::tolower(cb)) return false;
    }
    return true;
}

[[nodiscard]] XpcValue make_i64(std::int64_t v) {
    XpcValue out{XpcValue::Kind::int64};
    out.int64_value = v;
    return out;
}

[[nodiscard]] XpcValue make_bool(bool v) {
    XpcValue out{XpcValue::Kind::boolean};
    out.bool_value = v;
    return out;
}

[[nodiscard]] XpcValue make_string(std::string s) {
    XpcValue out{XpcValue::Kind::string};
    out.string_value = std::move(s);
    return out;
}

[[nodiscard]] XpcValue make_data(std::vector<std::byte> d) {
    XpcValue out{XpcValue::Kind::data};
    out.data_value = std::move(d);
    return out;
}

[[nodiscard]] XpcValue make_string_array(const std::vector<std::string>& items) {
    XpcValue arr{XpcValue::Kind::array};
    arr.array_value.reserve(items.size());
    for (const auto& s : items) {
        arr.array_value.push_back(make_string(s));
    }
    return arr;
}

struct DirectoryDb {
    std::vector<DirectoryUser> users;
    std::vector<DirectoryGroup> groups;
    std::vector<DirectoryService> services;

    DirectoryDb() {
        users = {
            {"root", "*", 0U, 0U, "System Administrator", "/var/root", "/bin/sh",
             make_uuid_bytes(0xff,0xff,0xee,0xee, 0xdd,0xdd, 0xcc,0xcc,
                             0xbb,0xbb, 0xaa,0xaa, 0x00,0x00,0x00,0x00)},
            {"daemon", "*", 1U, 1U, "System Services", "/var/root", "/usr/bin/false",
             make_uuid_bytes(0xff,0xff,0xee,0xee, 0xdd,0xdd, 0xcc,0xcc,
                             0xbb,0xbb, 0xaa,0xaa, 0x00,0x00,0x00,0x01)},
            {"macosarm", "*", 501U, 20U, "mac-os-arm User", "/Users/macosarm", "/bin/zsh",
             make_uuid_bytes(0xa1,0xb2,0xc3,0xd4, 0xe5,0xf6, 0x40,0x50,
                             0x80,0x51, 0x00,0x00, 0x00,0x00,0x05,0x01)},
            {"nobody", "*", 0xfffffffeU, 0xfffffffeU, "Unprivileged User", "/var/empty", "/usr/bin/false",
             make_uuid_bytes(0xff,0xff,0xee,0xee, 0xdd,0xdd, 0xcc,0xcc,
                             0xbb,0xbb, 0xaa,0xaa, 0xff,0xff,0xff,0xfe)},
        };
        groups = {
            {"wheel", "*", 0U, {"root"},
             make_uuid_bytes(0xab,0xcd,0xef,0xab, 0xcd,0xef, 0xab,0xcd,
                             0xef,0xab, 0xcd,0xef, 0x00,0x00,0x00,0x00)},
            {"daemon", "*", 1U, {"root", "daemon"},
             make_uuid_bytes(0xab,0xcd,0xef,0xab, 0xcd,0xef, 0xab,0xcd,
                             0xef,0xab, 0xcd,0xef, 0x00,0x00,0x00,0x01)},
            {"everyone", "*", 12U, {"root", "daemon", "macosarm", "nobody"},
             make_uuid_bytes(0xab,0xcd,0xef,0xab, 0xcd,0xef, 0xab,0xcd,
                             0xef,0xab, 0xcd,0xef, 0x00,0x00,0x00,0x0c)},
            {"staff", "*", 20U, {"root", "macosarm"},
             make_uuid_bytes(0xab,0xcd,0xef,0xab, 0xcd,0xef, 0xab,0xcd,
                             0xef,0xab, 0xcd,0xef, 0x00,0x00,0x00,0x14)},
            {"admin", "*", 80U, {"root", "macosarm"},
             make_uuid_bytes(0xab,0xcd,0xef,0xab, 0xcd,0xef, 0xab,0xcd,
                             0xef,0xab, 0xcd,0xef, 0x00,0x00,0x00,0x50)},
            {"nogroup", "*", 0xffffffffU, {},
             make_uuid_bytes(0xab,0xcd,0xef,0xab, 0xcd,0xef, 0xab,0xcd,
                             0xef,0xab, 0xcd,0xef, 0xff,0xff,0xff,0xff)},
        };
        services = {
            {"ftp",    {},          21U,   "tcp"},
            {"ssh",    {},          22U,   "tcp"},
            {"ssh",    {},          22U,   "udp"},
            {"smtp",   {"mail"},    25U,   "tcp"},
            {"domain", {},          53U,   "tcp"},
            {"domain", {},          53U,   "udp"},
            {"http",   {"www"},     80U,   "tcp"},
            {"http",   {"www"},     80U,   "udp"},
            {"ntp",    {},          123U,  "udp"},
            {"imap",   {},          143U,  "tcp"},
            {"https",  {},          443U,  "tcp"},
            {"https",  {},          443U,  "udp"},
            {"imaps",  {},          993U,  "tcp"},
            {"mdns",   {},          5353U, "udp"},
        };
    }

    [[nodiscard]] const DirectoryUser* find_user_by_uid(std::uint32_t uid) const noexcept {
        for (const auto& u : users) {
            if (u.uid == uid) return &u;
        }
        return nullptr;
    }

    [[nodiscard]] const DirectoryUser* find_user_by_name(std::string_view name) const noexcept {
        for (const auto& u : users) {
            if (u.name == name) return &u;
        }
        return nullptr;
    }

    [[nodiscard]] const DirectoryUser* find_user_by_uuid(std::span<const std::byte> uuid) const noexcept {
        if (uuid.size() != 16U) return nullptr;
        for (const auto& u : users) {
            if (std::equal(u.uuid.begin(), u.uuid.end(), uuid.begin())) return &u;
        }
        if (std::equal(kUserCompatPrefix.begin(), kUserCompatPrefix.end(), uuid.begin())) {
            return find_user_by_uid(read_u32_be(uuid.subspan(12U, 4U)));
        }
        return nullptr;
    }

    [[nodiscard]] const DirectoryGroup* find_group_by_gid(std::uint32_t gid) const noexcept {
        for (const auto& g : groups) {
            if (g.gid == gid) return &g;
        }
        return nullptr;
    }

    [[nodiscard]] const DirectoryGroup* find_group_by_name(std::string_view name) const noexcept {
        for (const auto& g : groups) {
            if (g.name == name) return &g;
        }
        return nullptr;
    }

    [[nodiscard]] const DirectoryGroup* find_group_by_uuid(std::span<const std::byte> uuid) const noexcept {
        if (uuid.size() != 16U) return nullptr;
        for (const auto& g : groups) {
            if (std::equal(g.uuid.begin(), g.uuid.end(), uuid.begin())) return &g;
        }
        if (std::equal(kGroupCompatPrefix.begin(), kGroupCompatPrefix.end(), uuid.begin())) {
            return find_group_by_gid(read_u32_be(uuid.subspan(12U, 4U)));
        }
        return nullptr;
    }

    [[nodiscard]] const DirectoryUser* resolve_user(
        std::int64_t id_type, std::span<const std::byte> id_bytes) const {
        if (id_type == kIdTypeUid && id_bytes.size() >= 4U) {
            return find_user_by_uid(read_u32_le(id_bytes));
        }
        if (id_type == kIdTypeUsername && !id_bytes.empty()) {
            return find_user_by_name(bytes_to_trimmed_string(id_bytes));
        }
        if (id_type == kIdTypeUuid && id_bytes.size() == 16U) {
            return find_user_by_uuid(id_bytes);
        }
        return nullptr;
    }

    [[nodiscard]] const DirectoryGroup* resolve_group(
        std::int64_t id_type, std::span<const std::byte> id_bytes) const {
        if (id_type == kIdTypeGid && id_bytes.size() >= 4U) {
            return find_group_by_gid(read_u32_le(id_bytes));
        }
        if (id_type == kIdTypeGroupname && !id_bytes.empty()) {
            return find_group_by_name(bytes_to_trimmed_string(id_bytes));
        }
        if (id_type == kIdTypeUuid && id_bytes.size() == 16U) {
            return find_group_by_uuid(id_bytes);
        }
        return nullptr;
    }

    [[nodiscard]] bool is_user_in_group(const DirectoryUser& u, const DirectoryGroup& g) const noexcept {
        if (u.gid == g.gid) return true;
        for (const auto& member : g.members) {
            if (member == u.name) return true;
        }
        return false;
    }

    [[nodiscard]] const DirectoryService* find_service_by_name(
        std::string_view name, std::string_view proto) const noexcept {
        for (const auto& svc : services) {
            if (!proto.empty() && !iequals_ascii(svc.proto, proto)) continue;
            if (iequals_ascii(svc.name, name)) return &svc;
            for (const auto& alias : svc.aliases) {
                if (iequals_ascii(alias, name)) return &svc;
            }
        }
        return nullptr;
    }

    [[nodiscard]] const DirectoryService* find_service_by_port(
        std::uint16_t port, std::string_view proto) const noexcept {
        for (const auto& svc : services) {
            if (svc.port != port) continue;
            if (!proto.empty() && !iequals_ascii(svc.proto, proto)) continue;
            return &svc;
        }
        return nullptr;
    }
};

[[nodiscard]] XpcDictionary make_user_dict(const DirectoryUser& u) {
    XpcDictionary d;
    d.entries.push_back({"error",     make_i64(0)});
    d.entries.push_back({"pw_name",   make_string(u.name)});
    d.entries.push_back({"pw_passwd", make_string(u.passwd)});
    d.entries.push_back({"pw_uid",    make_i64(static_cast<std::int64_t>(u.uid))});
    d.entries.push_back({"pw_gid",    make_i64(static_cast<std::int64_t>(u.gid))});
    d.entries.push_back({"pw_change", make_i64(0)});
    d.entries.push_back({"pw_expire", make_i64(0)});
    d.entries.push_back({"pw_class",  make_string("")});
    d.entries.push_back({"pw_gecos",  make_string(u.gecos)});
    d.entries.push_back({"pw_dir",    make_string(u.dir)});
    d.entries.push_back({"pw_shell",  make_string(u.shell)});
    return d;
}

[[nodiscard]] XpcDictionary make_group_dict(const DirectoryGroup& g) {
    XpcDictionary d;
    d.entries.push_back({"error",     make_i64(0)});
    d.entries.push_back({"gr_name",   make_string(g.name)});
    d.entries.push_back({"gr_passwd", make_string(g.passwd)});
    d.entries.push_back({"gr_gid",    make_i64(static_cast<std::int64_t>(g.gid))});
    d.entries.push_back({"gr_mem",    make_string_array(g.members)});
    return d;
}

[[nodiscard]] XpcDictionary make_service_dict(const DirectoryService& s) {
    XpcDictionary d;
    d.entries.push_back({"error",     make_i64(0)});
    d.entries.push_back({"s_name",    make_string(s.name)});
    d.entries.push_back({"s_aliases", make_string_array(s.aliases)});
    d.entries.push_back({"s_port",    make_i64(static_cast<std::int64_t>(s.port))});
    d.entries.push_back({"s_proto",   make_string(s.proto)});
    return d;
}

[[nodiscard]] XpcDictionary handle_membership_rpc(
    const DirectoryDb& db,
    const XpcDictionary& req) {
    const std::string_view rpc = req.get_string("rpc_name").value_or("");
    XpcDictionary reply;

    if (rpc == "mbr_identifier_translate") {
        const auto requesting = req.get_int64("requesting").value_or(-1);
        const auto id_type = req.get_int64("type").value_or(-1);
        const auto id_data = req.get_data("identifier");
        if (!id_data || id_data->empty()) {
            reply.entries.push_back({"error", make_i64(kErrInval)});
            return reply;
        }

        const DirectoryUser* user = db.resolve_user(id_type, *id_data);
        const DirectoryGroup* group = user ? nullptr : db.resolve_group(id_type, *id_data);
        if (!user && !group) {
            reply.entries.push_back({"error", make_i64(kErrNoEnt)});
            return reply;
        }

        const std::int64_t rectype = user ? kRecTypeUser : kRecTypeGroup;
        std::vector<std::byte> out_id;
        if (requesting == kIdTypeUuid) {
            const UuidBytes& u = user ? user->uuid : group->uuid;
            out_id.assign(u.begin(), u.end());
        } else if (requesting == kIdTypeUid) {
            if (!user) {
                reply.entries.push_back({"error", make_i64(kErrNoEnt)});
                return reply;
            }
            out_id = encode_u32_le(user->uid);
        } else if (requesting == kIdTypeGid) {
            if (!group) {
                reply.entries.push_back({"error", make_i64(kErrNoEnt)});
                return reply;
            }
            out_id = encode_u32_le(group->gid);
        } else if (requesting == kIdTypeUidOrGid) {
            out_id = encode_u32_le(user ? user->uid : group->gid);
        } else if (requesting == kIdTypeUsername) {
            if (!user) {
                reply.entries.push_back({"error", make_i64(kErrNoEnt)});
                return reply;
            }
            out_id = string_to_nul_bytes(user->name);
        } else if (requesting == kIdTypeGroupname) {
            if (!group) {
                reply.entries.push_back({"error", make_i64(kErrNoEnt)});
                return reply;
            }
            out_id = string_to_nul_bytes(group->name);
        } else if (requesting == kIdTypeName) {
            out_id = string_to_nul_bytes(user ? user->name : group->name);
        } else {
            reply.entries.push_back({"error", make_i64(kErrInval)});
            return reply;
        }

        reply.entries.push_back({"error",      make_i64(0)});
        reply.entries.push_back({"identifier", make_data(std::move(out_id))});
        reply.entries.push_back({"rectype",    make_i64(rectype)});
        return reply;
    }

    if (rpc == "mbr_check_membership") {
        const auto user_type = req.get_int64("user_idtype").value_or(-1);
        const auto user_data = req.get_data("user_id");
        const auto group_type = req.get_int64("group_idtype").value_or(-1);
        const auto group_data = req.get_data("group_id");
        if (!user_data || !group_data) {
            reply.entries.push_back({"error", make_i64(kErrInval)});
            reply.entries.push_back({"ismember", make_bool(false)});
            return reply;
        }
        const DirectoryUser* user = db.resolve_user(user_type, *user_data);
        const DirectoryGroup* group = db.resolve_group(group_type, *group_data);
        if (!user || !group) {
            reply.entries.push_back({"error", make_i64(kErrNoEnt)});
            reply.entries.push_back({"ismember", make_bool(false)});
            return reply;
        }
        reply.entries.push_back({"error", make_i64(0)});
        reply.entries.push_back({"ismember", make_bool(db.is_user_in_group(*user, *group))});
        return reply;
    }

    if (rpc == "mbr_check_service_membership") {
        const auto user_type = req.get_int64("user_idtype").value_or(-1);
        const auto user_data = req.get_data("user_id");
        const auto service = req.get_string("service");
        if (!user_data || !service || service->empty()) {
            reply.entries.push_back({"error", make_i64(kErrInval)});
            reply.entries.push_back({"ismember", make_bool(false)});
            return reply;
        }
        const DirectoryUser* user = db.resolve_user(user_type, *user_data);
        if (!user) {
            reply.entries.push_back({"error", make_i64(kErrNoEnt)});
            reply.entries.push_back({"ismember", make_bool(false)});
            return reply;
        }
        // Grant service access to root and interactive local admin user (macosarm).
        const bool allowed = (user->uid == 0U || user->uid == 501U);
        reply.entries.push_back({"error", make_i64(0)});
        reply.entries.push_back({"ismember", make_bool(allowed)});
        return reply;
    }

    reply.entries.push_back({"error", make_i64(kErrNoEnt)});
    return reply;
}

[[nodiscard]] XpcDictionary handle_libinfo_rpc(
    const DirectoryDb& db,
    const XpcDictionary& req) {
    const std::string_view rpc = req.get_string("rpc_name").value_or("");
    XpcDictionary reply;

    if (rpc == "getpwuid") {
        const auto uid = req.get_int64("uid");
        if (uid) {
            if (const auto* u = db.find_user_by_uid(static_cast<std::uint32_t>(*uid))) {
                return make_user_dict(*u);
            }
        }
        reply.entries.push_back({"error", make_i64(kErrNoEnt)});
        return reply;
    }

    if (rpc == "getpwnam") {
        const auto name = req.get_string("name");
        if (name) {
            if (const auto* u = db.find_user_by_name(*name)) {
                return make_user_dict(*u);
            }
        }
        reply.entries.push_back({"error", make_i64(kErrNoEnt)});
        return reply;
    }

    if (rpc == "getpwuuid") {
        if (const XpcValue* uv = req.find("uuid");
            uv && (uv->kind == XpcValue::Kind::uuid || uv->kind == XpcValue::Kind::data)) {
            if (const auto* u = db.find_user_by_uuid(uv->data_value)) {
                return make_user_dict(*u);
            }
        }
        reply.entries.push_back({"error", make_i64(kErrNoEnt)});
        return reply;
    }

    if (rpc == "getpwent") {
        XpcValue arr{XpcValue::Kind::array};
        arr.array_value.reserve(db.users.size());
        for (const auto& u : db.users) {
            XpcValue elem{XpcValue::Kind::dictionary};
            elem.dict_value = std::make_shared<XpcDictionary>(make_user_dict(u));
            arr.array_value.push_back(std::move(elem));
        }
        reply.entries.push_back({"error", make_i64(0)});
        reply.entries.push_back({"result", std::move(arr)});
        return reply;
    }

    if (rpc == "getgrgid") {
        const auto gid = req.get_int64("gid");
        if (gid) {
            if (const auto* g = db.find_group_by_gid(static_cast<std::uint32_t>(*gid))) {
                return make_group_dict(*g);
            }
        }
        reply.entries.push_back({"error", make_i64(kErrNoEnt)});
        return reply;
    }

    if (rpc == "getgrnam") {
        const auto name = req.get_string("name");
        if (name) {
            if (const auto* g = db.find_group_by_name(*name)) {
                return make_group_dict(*g);
            }
        }
        reply.entries.push_back({"error", make_i64(kErrNoEnt)});
        return reply;
    }

    if (rpc == "getgruuid") {
        if (const XpcValue* uv = req.find("uuid");
            uv && (uv->kind == XpcValue::Kind::uuid || uv->kind == XpcValue::Kind::data)) {
            if (const auto* g = db.find_group_by_uuid(uv->data_value)) {
                return make_group_dict(*g);
            }
        }
        reply.entries.push_back({"error", make_i64(kErrNoEnt)});
        return reply;
    }

    if (rpc == "getgrent") {
        XpcValue arr{XpcValue::Kind::array};
        arr.array_value.reserve(db.groups.size());
        for (const auto& g : db.groups) {
            XpcValue elem{XpcValue::Kind::dictionary};
            elem.dict_value = std::make_shared<XpcDictionary>(make_group_dict(g));
            arr.array_value.push_back(std::move(elem));
        }
        reply.entries.push_back({"error", make_i64(0)});
        reply.entries.push_back({"result", std::move(arr)});
        return reply;
    }

    if (rpc == "getgrouplist") {
        const auto name = req.get_string("name");
        const auto max_groups = req.get_int64("ngroups").value_or(64);
        if (!name) {
            reply.entries.push_back({"error", make_i64(kErrNoEnt)});
            return reply;
        }
        const auto* u = db.find_user_by_name(*name);
        if (!u) {
            reply.entries.push_back({"error", make_i64(kErrNoEnt)});
            return reply;
        }
        std::vector<std::uint32_t> gids;
        gids.push_back(u->gid);
        for (const auto& g : db.groups) {
            if (g.gid == u->gid) continue;
            if (db.is_user_in_group(*u, g)) {
                gids.push_back(g.gid);
            }
        }
        if (max_groups > 0 && gids.size() > static_cast<std::size_t>(max_groups)) {
            gids.resize(static_cast<std::size_t>(max_groups));
        }
        std::vector<std::byte> raw;
        raw.reserve(gids.size() * 4U);
        for (std::uint32_t g : gids) {
            auto w = encode_u32_le(g);
            raw.insert(raw.end(), w.begin(), w.end());
        }
        reply.entries.push_back({"error", make_i64(0)});
        reply.entries.push_back({"groups", make_data(std::move(raw))});
        reply.entries.push_back({"count", make_i64(static_cast<std::int64_t>(gids.size()))});
        return reply;
    }

    if (rpc == "getservbyname") {
        const auto name = req.get_string("name").value_or("");
        const auto proto = req.get_string("proto").value_or("");
        if (!name.empty()) {
            if (const auto* svc = db.find_service_by_name(name, proto)) {
                return make_service_dict(*svc);
            }
        }
        reply.entries.push_back({"error", make_i64(kErrNoEnt)});
        return reply;
    }

    if (rpc == "getservbyport") {
        const auto port = req.get_int64("port");
        const auto proto = req.get_string("proto").value_or("");
        if (port && *port >= 0 && *port <= 65535) {
            if (const auto* svc = db.find_service_by_port(static_cast<std::uint16_t>(*port), proto)) {
                return make_service_dict(*svc);
            }
        }
        reply.entries.push_back({"error", make_i64(kErrNoEnt)});
        return reply;
    }

    reply.entries.push_back({"error", make_i64(kErrNoEnt)});
    return reply;
}

std::uint32_t handle_opendirectoryd_message(
    const std::shared_ptr<DirectoryDb>& db,
    bool is_membership,
    MachContext& ctx,
    const HostMachRequest& req) {
    // Handle libxpc xpc_pipe_create(__xpc_connection_check_in) "w00t" / "wINt"
    // handshake adopting the per-connection peer server port (descriptor 0 at +28).
    if (req.message_id == kXpcMessageIdW00t || req.message_id == kXpcMessageIdW00tInline) {
        if (req.complex && req.bytes.size() >= 40U && read_u32_le(req.bytes.subspan(24U, 4U)) >= 1U) {
            const std::uint32_t peer_server_port = read_u32_le(req.bytes.subspan(28U, 4U));
            (void)ctx.adopt_host_service_port(
                peer_server_port,
                [db, is_membership](MachContext& sub_ctx, const HostMachRequest& sub_req) {
                    return handle_opendirectoryd_message(db, is_membership, sub_ctx, sub_req);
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
    if (req.reply_port == 0U) {
        return kMachMsgSuccess;
    }
    XpcDictionary reply_dict;
    if (dict) {
        reply_dict = is_membership
            ? handle_membership_rpc(*db, *dict)
            : handle_libinfo_rpc(*db, *dict);
    } else {
        reply_dict.entries.push_back({"error", make_i64(kErrInval)});
    }
    auto reply_msg = build_xpc_mach_message(
        req.reply_port, kXpcMessageIdReply, reply_dict);
    // Stamp root audit token (pid=1, euid=0) verified by __od_rpc_call.
    return ctx.enqueue_host_reply(req.reply_port, std::move(reply_msg), 1U)
        ? kMachMsgSuccess
        : kMachSendNoBuffer;
}

} // namespace

void install_host_opendirectoryd(MachContext& context) {
    auto db = std::make_shared<DirectoryDb>();

    auto install_pipe = [&](std::string_view service_name, bool is_membership) {
        (void)context.register_host_service(
            std::string(service_name),
            [db, is_membership](MachContext& ctx, const HostMachRequest& req) -> std::uint32_t {
                return handle_opendirectoryd_message(db, is_membership, ctx, req);
            });
    };

    install_pipe(kHostOpendirectorydMembershipServiceName, true);
    install_pipe(kHostOpendirectorydLibinfoServiceName, false);
}

} // namespace macosarm
