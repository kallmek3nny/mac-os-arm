#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>

namespace macosarm {

enum class PointerAuthKey : std::uint8_t {
    instruction_a = 0,
    instruction_b = 1,
    data_a = 2,
    data_b = 3,
};

// A plain ARM64 executable runs with user pointer authentication disabled
// across all four keys (matching XNU IMGPF_NOJOP / NO_PTRAUTH) so unsigned
// ARM64 frames unwind cleanly through ARM64e shared-cache libunwind.
enum class PointerAuthAbi { arm64e, arm64 };

struct PointerAuthKeyMaterial {
    std::uint64_t low{};
    std::uint64_t high{};

    [[nodiscard]] friend constexpr bool operator==(
        const PointerAuthKeyMaterial&,
        const PointerAuthKeyMaterial&) = default;
};

struct PointerAuthKeySet {
    std::array<PointerAuthKeyMaterial, 4> values{};
    PointerAuthKeyMaterial generic{};

    [[nodiscard]] friend constexpr bool operator==(
        const PointerAuthKeySet&,
        const PointerAuthKeySet&) = default;
};

enum class PointerAuthError {
    none,
    invalid_key,
    pointer_out_of_range,
    invalid_signature,
};

struct PointerAuthResult {
    std::uint64_t pointer{};
    PointerAuthError error{PointerAuthError::none};

    [[nodiscard]] explicit operator bool() const noexcept {
        return error == PointerAuthError::none;
    }
};

// Functional software model of ARM pointer-authentication semantics for the
// translated guest. The signature algorithm itself is emulator-defined because
// ARM/Apple do not make the hardware PAC hash part of the arm64e ABI. We keep
// the ABI-visible pieces exact: four pointer keys, a generic key, a 64-bit discriminator, arm64e's
// 16-bit blend operation, explicit authentication, and stripping.
//
// The guest models 48-bit addresses. Instruction PAC occupies bits 63:48.
// Data pointers keep their top-byte tag. Bit 55 selects the VA range and
// supplies the extension bits when stripping a data PAC from bits 54:48.
class PointerAuthenticator {
public:
    static constexpr unsigned kAddressBits = 48;
    static constexpr std::uint64_t kAddressMask =
        (std::uint64_t{1} << kAddressBits) - 1;
    static constexpr std::uint64_t kPacMask = ~kAddressMask;
    static constexpr std::uint64_t kDataPacMask = 0x007f000000000000ULL;
    static constexpr std::uint64_t kDataTagMask = 0xff00000000000000ULL;

    explicit constexpr PointerAuthenticator(
        PointerAuthKeySet keys, PointerAuthAbi abi = PointerAuthAbi::arm64e) noexcept
        : keys_(keys), abi_(abi) {}

    [[nodiscard]] std::uint64_t generic_code(std::uint64_t value, std::uint64_t modifier) const noexcept;

    [[nodiscard]] PointerAuthResult sign(
        std::uint64_t pointer,
        PointerAuthKey key,
        std::uint64_t discriminator) const noexcept;

    [[nodiscard]] PointerAuthResult authenticate(
        std::uint64_t signed_pointer,
        PointerAuthKey key,
        std::uint64_t discriminator) const noexcept;

    [[nodiscard]] static constexpr std::uint64_t strip(
        std::uint64_t signed_pointer) noexcept {
        return signed_pointer & kAddressMask;
    }

    [[nodiscard]] static constexpr std::uint64_t strip_data(
        std::uint64_t signed_pointer) noexcept {
        return (signed_pointer & (1ULL << 55)) ? signed_pointer | kDataPacMask
                                               : signed_pointer & ~kDataPacMask;
    }

    // arm64e ptrauth_blend_discriminator replaces the high 16 bits of the
    // address discriminator with the 16-bit constant discriminator.
    [[nodiscard]] static constexpr std::uint64_t blend_discriminator(
        std::uint64_t address,
        std::uint16_t diversity) noexcept {
        return (address & kAddressMask) |
               (static_cast<std::uint64_t>(diversity) << kAddressBits);
    }

private:
    [[nodiscard]] const PointerAuthKeyMaterial* key_material(
        PointerAuthKey key) const noexcept;

    [[nodiscard]] static std::uint64_t signature(
        std::uint64_t pointer,
        std::uint64_t discriminator,
        const PointerAuthKeyMaterial& key) noexcept;

    PointerAuthKeySet keys_;
    PointerAuthAbi abi_;
};

[[nodiscard]] std::string_view pointer_auth_error_name(
    PointerAuthError error) noexcept;

} // namespace macosarm
