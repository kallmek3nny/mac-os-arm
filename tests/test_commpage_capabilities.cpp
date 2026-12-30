#include "macosarm/address_space.hpp"
#include "macosarm/darwin_commpage.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <span>

namespace {

using namespace macosarm;

int fail(const char* msg) {
    std::cerr << "test_commpage_capabilities failed: " << msg << '\n';
    return 1;
}

std::uint16_t read_u16(GuestAddressSpace& vm, std::uint64_t addr, bool& ok) {
    std::array<std::byte, 2> b{};
    ok = static_cast<bool>(vm.read(addr, b));
    return static_cast<std::uint16_t>(std::to_integer<unsigned char>(b[0]) |
                                      (std::to_integer<unsigned char>(b[1]) << 8U));
}

std::uint32_t read_u32(GuestAddressSpace& vm, std::uint64_t addr, bool& ok) {
    std::array<std::byte, 4> b{};
    ok = static_cast<bool>(vm.read(addr, b));
    std::uint32_t v = 0U;
    for (std::size_t i = 0; i < 4U; ++i) v |= static_cast<std::uint32_t>(std::to_integer<unsigned char>(b[i])) << (i * 8U);
    return v;
}

std::uint64_t read_u64(GuestAddressSpace& vm, std::uint64_t addr, bool& ok) {
    std::array<std::byte, 8> b{};
    ok = static_cast<bool>(vm.read(addr, b));
    std::uint64_t v = 0U;
    for (std::size_t i = 0; i < 8U; ++i) v |= static_cast<std::uint64_t>(std::to_integer<unsigned char>(b[i])) << (i * 8U);
    return v;
}

} // namespace

int main() {
    GuestAddressSpace vm;
    if (!materialize_darwin_commpage(vm)) return fail("materialize_darwin_commpage");

    bool ok = false;
    const std::uint64_t base = kDarwinCommpageDataAddress;

    // _COMM_PAGE_CPU_CAPABILITIES64 (0x010) and _COMM_PAGE_CPU_CAPABILITIES (0x020)
    const std::uint64_t caps64 = read_u64(vm, base + 0x010U, ok);
    if (!ok) return fail("read caps64");
    const std::uint32_t caps32 = read_u32(vm, base + 0x020U, ok);
    if (!ok || static_cast<std::uint32_t>(caps64) != caps32) return fail("caps32/64 mismatch");

    // Verify AdvSIMD/NEON, FP16, FHM, VFP, FMA, Cache128, LSE, Crypto, CRC32, FlagM/FlagM2, DotProd, FRINTTS, FCMA, LRCPC/LRCPC2, JSCVT, PAuth
    constexpr std::uint32_t kNeed32 = 0x00000008U | 0x00000040U | 0x00000100U | 0x00000200U |
                                      0x00000400U | 0x00002000U | 0x00004000U | 0x01000000U | 0x02000000U | 0x04000000U;
    if ((caps32 & kNeed32) != kNeed32) return fail("missing required caps32 bits");
    constexpr std::uint64_t kNeed64 = 0x0000000200000000ULL | 0x0000010000000000ULL | 0x0000020000000000ULL |
                                      0x0000040000000000ULL | 0x0000400000000000ULL | 0x0001000000000000ULL |
                                      0x0002000000000000ULL | 0x0004000000000000ULL | 0x0008000000000000ULL;
    if ((caps64 & kNeed64) != kNeed64) return fail("missing required caps64 bits");

    // Do not advertise unemulated SME/SME2 bits
    if ((caps64 & 0x1800000000000000ULL) != 0ULL) return fail("unexpected SME bits");

    // _COMM_PAGE_VERSION (0x01e == 3), _COMM_PAGE_CACHE_LINESIZE (0x026 == 128)
    if (read_u16(vm, base + 0x01eU, ok) != 3U || !ok) return fail("commpage version");
    if (read_u16(vm, base + 0x026U, ok) != 128U || !ok) return fail("commpage cache_linesize");

    // _COMM_PAGE_MEMORY_SIZE (0x038), _COMM_PAGE_CPUFAMILY (0x080)
    if (read_u64(vm, base + 0x038U, ok) == 0ULL || !ok) return fail("commpage memory_size");
    if (read_u32(vm, base + 0x080U, ok) != 0x1b588bb3U || !ok) return fail("commpage cpufamily");

    // _COMM_PAGE_USER_PAGE_SHIFT_32 (0x024 == 14)
    std::array<std::byte, 1> ps32{};
    if (!vm.read(base + 0x024U, ps32) || std::to_integer<unsigned>(ps32[0]) != kDarwinCommpagePageShift) {
        return fail("commpage page_shift_32");
    }

    return 0;
}
