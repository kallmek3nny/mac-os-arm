#pragma once

#include "macosarm/darwin_io.hpp"
#include "macosarm/mach_trap.hpp"

#include <array>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace macosarm {

// One logical hostname entry parsed from /etc/hosts or supplied statically.
struct HostDnsEntry {
    std::string hostname; // lowercased, without trailing dot
    std::vector<std::array<std::uint8_t, 4>> ipv4;
    std::vector<std::array<std::uint8_t, 16>> ipv6;
};

// Configuration shared by both host DNS transports:
//   1. /var/run/mDNSResponder (AF_UNIX SOCK_STREAM IPC for libsystem_info / libsystem_dnssd)
//   2. com.apple.dnssd.service (Mach XPC service for libdns_services / Network.framework / NSURLSession)
struct HostDnsConfig {
    bool allow_external_network{false};
    // Optional callback to read the guest's /etc/hosts text (e.g., from --sysroot).
    std::function<std::string()> read_etc_hosts;
    // Optional static entries checked before host OS resolution.
    std::vector<HostDnsEntry> static_entries;
};

struct HostDnsResolution {
    std::string canonical_name; // with trailing dot (e.g. "localhost.")
    std::vector<std::array<std::uint8_t, 4>> ipv4;
    std::vector<std::array<std::uint8_t, 16>> ipv6;
};

// Parse standard POSIX /etc/hosts text into structured entries.
[[nodiscard]] std::vector<HostDnsEntry> parse_etc_hosts(std::string_view text);

// Resolve a hostname to IPv4 (A) and/or IPv6 (AAAA) addresses using:
//   1. Literal IPv4/IPv6 parsing
//   2. Configured static entries, dynamic /etc/hosts entries, and built-in localhost
//   3. Host OS getaddrinfo() when config.allow_external_network is true
[[nodiscard]] HostDnsResolution resolve_host_dns(
    std::string_view hostname,
    bool want_v4,
    bool want_v6,
    const HostDnsConfig& config);

// Reverse-resolve a .in-addr.arpa / .ip6.arpa PTR name using static/etc/hosts/localhost entries.
[[nodiscard]] std::string resolve_host_dns_ptr(
    std::string_view ptr_name,
    const HostDnsConfig& config);

// Clean-room default contents for /etc/hosts, /etc/services, and /etc/protocols when absent from sysroot.
[[nodiscard]] std::string_view default_virtual_etc_hosts() noexcept;
[[nodiscard]] std::string_view default_virtual_etc_services() noexcept;
[[nodiscard]] std::string_view default_virtual_etc_protocols() noexcept;

// Register the host /var/run/mDNSResponder virtual AF_UNIX SOCK_STREAM daemon on GuestIoEngine.
void install_host_mdns_unix_service(
    GuestIoEngine& engine,
    std::shared_ptr<HostDnsConfig> config);

// Register the host com.apple.dnssd.service Mach XPC daemon on MachContext.
void install_host_dnssd(
    MachContext& context,
    std::shared_ptr<HostDnsConfig> config = {});

} // namespace macosarm
