#include "macosarm/pointer_auth.hpp"

#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string>

namespace {

int failures = 0;

void expect(bool condition, const std::string& label) {
    if (!condition) {
        std::cerr << "FAIL: " << label << '\n';
        ++failures;
    }
}

macosarm::PointerAuthKeySet test_keys() {
    macosarm::PointerAuthKeySet keys;
    keys.values[0] = {0x0123456789abcdefULL, 0xfedcba9876543210ULL};
    keys.values[1] = {0x1111222233334444ULL, 0x5555666677778888ULL};
    keys.values[2] = {0x1020304050607080ULL, 0x90a0b0c0d0e0f000ULL};
    keys.values[3] = {0x0f1e2d3c4b5a6978ULL, 0x8796a5b4c3d2e1f0ULL};
    return keys;
}

} // namespace

int main() {
    using macosarm::PointerAuthError;
    using macosarm::PointerAuthKey;
    using macosarm::PointerAuthenticator;

    const PointerAuthenticator auth(test_keys());
    constexpr std::uint64_t pointer = 0x0000000100001234ULL;
    constexpr std::uint64_t discriminator = 0x0000000700000555ULL;

    auto keys = test_keys();
    keys.generic = {0x76543210fedcba98ULL, 0x0123456789abcdefULL};
    const PointerAuthenticator generic(keys);
    constexpr auto value = 0xf123456789abcdefULL;
    const auto code = generic.generic_code(value, discriminator);
    expect(code != 0 && (code & 0xffffffffU) == 0 &&
               code != generic.generic_code(value ^ (1ULL << 63), discriminator) &&
               code != generic.generic_code(value, discriminator ^ 1) &&
               code != auth.generic_code(value, discriminator),
           "PACGA uses the generic key and both full-width inputs and returns only the high word");

    const auto signed_ia = auth.sign(pointer, PointerAuthKey::instruction_a, discriminator);
    expect(static_cast<bool>(signed_ia), "IA signing succeeds");
    expect(
        signed_ia.pointer == 0x2d08000100001234ULL,
        "software PAC has stable deterministic test vector");
    expect(
        PointerAuthenticator::strip(signed_ia.pointer) == pointer,
        "strip removes software PAC bits");

    const auto authenticated = auth.authenticate(
        signed_ia.pointer,
        PointerAuthKey::instruction_a,
        discriminator);
    expect(static_cast<bool>(authenticated), "matching IA authentication succeeds");
    expect(authenticated.pointer == pointer, "authentication restores raw pointer");

    const auto wrong_key = auth.authenticate(
        signed_ia.pointer,
        PointerAuthKey::instruction_b,
        discriminator);
    expect(
        wrong_key.error == PointerAuthError::invalid_signature,
        "different key rejects signed pointer");

    const auto wrong_discriminator = auth.authenticate(
        signed_ia.pointer,
        PointerAuthKey::instruction_a,
        discriminator + 1);
    expect(
        wrong_discriminator.error == PointerAuthError::invalid_signature,
        "different discriminator rejects signed pointer");

    const auto tampered = auth.authenticate(
        signed_ia.pointer ^ 0x20U,
        PointerAuthKey::instruction_a,
        discriminator);
    expect(
        tampered.error == PointerAuthError::invalid_signature,
        "tampered pointer bits fail authentication");

    const auto signed_da = auth.sign(pointer, PointerAuthKey::data_a, discriminator);
    expect(static_cast<bool>(signed_da), "DA signing succeeds");
    expect(
        signed_da.pointer != signed_ia.pointer,
        "independent key material produces independent PAC");

    constexpr auto tagged = pointer | 0x8100000000000000ULL;
    const PointerAuthenticator plain(keys, macosarm::PointerAuthAbi::arm64);
    const auto shared_code = plain.sign(pointer, PointerAuthKey::instruction_a, discriminator);
    const auto shared_data = plain.sign(tagged, PointerAuthKey::data_a, discriminator);
    expect(shared_code && shared_code.pointer == pointer && shared_data && shared_data.pointer == tagged &&
               plain.authenticate(pointer, PointerAuthKey::instruction_a, 0) &&
               plain.authenticate(tagged, PointerAuthKey::data_a, 0),
           "ARM64 clients and ARM64e libraries exchange raw A-key pointers with intact tags");
    expect(!plain.authenticate(signed_ia.pointer, PointerAuthKey::instruction_a, discriminator) &&
               !auth.authenticate(pointer, PointerAuthKey::instruction_a, discriminator),
           "incompatible pointer representations do not cross process ABIs");
    for (const auto key : {PointerAuthKey::instruction_b, PointerAuthKey::data_b}) {
        const auto plain_pointer = plain.sign(pointer, key, discriminator);
        const auto arm64e_pointer = auth.sign(pointer, key, discriminator);
        expect(plain_pointer && plain_pointer.pointer == pointer &&
                   plain.authenticate(pointer, key, discriminator) &&
                   arm64e_pointer && arm64e_pointer.pointer != pointer &&
                   !plain.authenticate(arm64e_pointer.pointer, key, discriminator) &&
                   auth.authenticate(arm64e_pointer.pointer, key, discriminator) &&
                   !auth.authenticate(arm64e_pointer.pointer, key, discriminator + 1),
               "ARM64 processes leave B-key pointers unsigned while ARM64e enforces them");
    }
    for (const auto key : {PointerAuthKey::data_a, PointerAuthKey::data_b}) {
        constexpr auto marker = UINT64_MAX - 1;
        const auto signed_marker = auth.sign(marker, key, discriminator);
        const auto restored_marker = auth.authenticate(signed_marker.pointer, key, discriminator);
        expect(signed_marker && restored_marker && restored_marker.pointer == marker &&
                   PointerAuthenticator::strip_data(signed_marker.pointer) == marker &&
                   !auth.sign(marker ^ (1ULL << 49), key, discriminator),
               "data PAC restores upper-range markers and rejects inconsistent sign extension");
        const auto signed_data = auth.sign(tagged, key, discriminator);
        expect(signed_data && PointerAuthenticator::strip_data(signed_data.pointer) == tagged,
               "data PAC keeps the top byte and address intact");
        const auto restored = auth.authenticate(signed_data.pointer, key, discriminator);
        expect(restored && restored.pointer == tagged, "authentication restores the tagged value");
        expect(auth.authenticate(signed_data.pointer ^ (1ULL << 63), key, discriminator).error ==
                   PointerAuthError::invalid_signature, "changing a tag bit invalidates the data signature");
        expect(auth.sign(tagged | (1ULL << 48), key, discriminator).error ==
                   PointerAuthError::pointer_out_of_range, "data signing rejects occupied PAC bits");
        expect((signed_data.pointer & (1ULL << 55)) == 0 &&
                   auth.authenticate(signed_data.pointer | (1ULL << 55), key, discriminator).error ==
                       PointerAuthError::invalid_signature, "bit 55 remains the lower address range selector");
    }
    expect(auth.sign(tagged, PointerAuthKey::instruction_a, discriminator).error ==
               PointerAuthError::pointer_out_of_range, "instruction pointers cannot carry a data tag");

    constexpr std::uint64_t storage_address = 0x0000000101234568ULL;
    constexpr std::uint16_t diversity = 0xbeefU;
    expect(
        PointerAuthenticator::blend_discriminator(storage_address, diversity) ==
            0xbeef000101234568ULL,
        "arm64e discriminator blend replaces the high 16 bits");

    const auto blended_signed = auth.sign(
        pointer,
        PointerAuthKey::data_b,
        PointerAuthenticator::blend_discriminator(storage_address, diversity));
    expect(static_cast<bool>(blended_signed), "address-diverse signing succeeds");
    expect(
        static_cast<bool>(auth.authenticate(
            blended_signed.pointer,
            PointerAuthKey::data_b,
            PointerAuthenticator::blend_discriminator(storage_address, diversity))),
        "matching address-diverse authentication succeeds");
    expect(
        auth.authenticate(
                blended_signed.pointer,
                PointerAuthKey::data_b,
                PointerAuthenticator::blend_discriminator(storage_address + 8, diversity))
                .error == PointerAuthError::invalid_signature,
        "moving an address-diverse pointer invalidates its PAC");

    const auto out_of_range = auth.sign(
        0x0001000000000000ULL,
        PointerAuthKey::instruction_a,
        0);
    expect(
        out_of_range.error == PointerAuthError::pointer_out_of_range,
        "signing rejects pointers outside the phase-22 48-bit guest policy");

    const auto invalid_key = auth.sign(
        pointer,
        static_cast<PointerAuthKey>(9),
        discriminator);
    expect(
        invalid_key.error == PointerAuthError::invalid_key,
        "invalid abstract key rejected");

    expect(
        macosarm::pointer_auth_error_name(PointerAuthError::invalid_signature) ==
            "invalid_signature",
        "pointer-auth errors have stable names");

    if (failures != 0) {
        std::cerr << failures << " pointer-auth test(s) failed\n";
        return EXIT_FAILURE;
    }

    std::cout << "software pointer-auth tests passed\n";
    return EXIT_SUCCESS;
}
