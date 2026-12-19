#pragma once

#include "macosarm/mach_trap.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace macosarm {

// Apple Security.framework SecXPCOperation IDs for Data Protection Keychain (secd).
inline constexpr std::uint64_t kSecXpcOpItemAdd = 0ULL;
inline constexpr std::uint64_t kSecXpcOpItemCopyMatching = 1ULL;
inline constexpr std::uint64_t kSecXpcOpItemUpdate = 2ULL;
inline constexpr std::uint64_t kSecXpcOpItemDelete = 3ULL;

// Apple Security.framework Keychain OSStatus error codes.
inline constexpr std::int64_t kErrSecParam = -50;
inline constexpr std::int64_t kErrSecDuplicateItem = -25299;
inline constexpr std::int64_t kErrSecItemNotFound = -25300;

struct DerPlistDict;

// Bounded model of Apple's ASN.1 DER Property List format (der_encode_plist / der_decode_plist)
// used by Security.framework for Keychain XPC queries and results.
struct DerPlistValue {
    enum class Kind : std::uint8_t {
        null_val,
        boolean,
        integer,
        data,
        string,
        date,
        array,
        dictionary,
    };

    Kind kind{Kind::null_val};
    bool bool_val{};
    std::int64_t int_val{};
    std::vector<std::byte> data_val{};
    std::string str_val{};
    std::vector<DerPlistValue> array_val{};
    std::shared_ptr<DerPlistDict> dict_val{};

    [[nodiscard]] const DerPlistValue* find(std::string_view key) const noexcept;
    [[nodiscard]] bool equals(const DerPlistValue& other) const noexcept;
};

struct DerPlistDict {
    std::vector<std::pair<std::string, DerPlistValue>> entries;
};

[[nodiscard]] std::optional<DerPlistValue> parse_der_plist(std::span<const std::byte> bytes);
[[nodiscard]] std::vector<std::byte> encode_der_plist(const DerPlistValue& value);

// Shared multi-process Data Protection Keychain store attachable to parent and child MachContexts.
struct HostKeychainStore;

[[nodiscard]] std::shared_ptr<HostKeychainStore> create_host_keychain_store();

// Register host "com.apple.securityd.xpc" and "com.apple.securityd.systemkeychain"
// XPC Mach services on the given MachContext.
void install_host_keychain(MachContext& context);
void install_host_keychain(MachContext& context, std::shared_ptr<HostKeychainStore> store);

} // namespace macosarm
