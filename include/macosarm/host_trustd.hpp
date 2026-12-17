#pragma once

#include "macosarm/mach_trap.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace macosarm {

// Apple Security.framework SecTrustResultType values.
inline constexpr std::int64_t kSecTrustResultInvalid = 0;
inline constexpr std::int64_t kSecTrustResultProceed = 1;
inline constexpr std::int64_t kSecTrustResultDeny = 3;
inline constexpr std::int64_t kSecTrustResultUnspecified = 4;
inline constexpr std::int64_t kSecTrustResultRecoverableTrustFailure = 5;
inline constexpr std::int64_t kSecTrustResultFatalTrustFailure = 6;
inline constexpr std::int64_t kSecTrustResultOtherError = 7;

// Apple Security.framework XPC operation ID for SecTrustEvaluate / FastAsync.
inline constexpr std::uint64_t kSecXpcOpTrustEvaluate = 8ULL;

struct TrustEvaluationRequest {
    std::vector<std::vector<std::byte>> certificates; // leaf at index 0, intermediates follow
    std::vector<std::vector<std::byte>> anchors;      // explicit caller-supplied anchors
    bool anchors_only{false};
    bool keychains_allowed{true};
    bool check_temporal_validity{true};
    std::optional<double> verify_unix_time;           // seconds since 1970-01-01 UTC
    std::optional<std::string> expected_hostname;     // from SSLHostname / SecPolicyName
    bool use_host_system_roots{true};                 // allow host OS root store when !anchors_only
};

struct TrustEvaluationResult {
    std::int64_t trust_result{kSecTrustResultFatalTrustFailure};
    std::vector<std::vector<std::byte>> verified_chain; // DER certificates leaf -> root
    std::string failure_reason;
};

// Pure-C++20 FIPS 180-4 hash helpers (also unit-tested directly).
[[nodiscard]] std::array<std::uint8_t, 32> sha256_bytes(std::span<const std::byte> data) noexcept;
[[nodiscard]] std::array<std::uint8_t, 48> sha384_bytes(std::span<const std::byte> data) noexcept;
[[nodiscard]] std::array<std::uint8_t, 64> sha512_bytes(std::span<const std::byte> data) noexcept;

// Cryptographically verify that issuer_der's SubjectPublicKeyInfo signed child_der's TBSCertificate.
// Supports ECDSA (NIST P-256 / P-384 with SHA-256/384/512) and RSA PKCS#1 v1.5 (SHA-256/384/512).
[[nodiscard]] bool verify_x509_certificate_signature(
    std::span<const std::byte> child_der,
    std::span<const std::byte> issuer_der);

// Perform X.509v3 certificate chain building, cryptographic signature verification,
// temporal validity checks, BasicConstraints CA/pathLen checks, and RFC 6125 SAN/CN
// hostname matching.
[[nodiscard]] TrustEvaluationResult evaluate_x509_trust(const TrustEvaluationRequest& request);

// Register host "com.apple.trustd" and "com.apple.trustd.agent" XPC Mach services
// on the given MachContext.
void install_host_trustd(MachContext& context);

} // namespace macosarm
