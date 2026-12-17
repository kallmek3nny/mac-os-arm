#include "macosarm/host_trustd.hpp"
#include "macosarm/mach_bootstrap.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cctype>
#include <chrono>
#include <cstring>
#include <fstream>
#include <limits>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

namespace macosarm {
namespace {

// ============================================================================
// Pure-C++20 FIPS 180-4 SHA-256, SHA-384, and SHA-512
// ============================================================================

[[nodiscard]] constexpr std::uint32_t rotr32(std::uint32_t x, unsigned n) noexcept {
    return (x >> n) | (x << (32U - n));
}

[[nodiscard]] constexpr std::uint64_t rotr64(std::uint64_t x, unsigned n) noexcept {
    return (x >> n) | (x << (64U - n));
}

[[nodiscard]] std::uint32_t read_be32(const std::uint8_t* p) noexcept {
    return (static_cast<std::uint32_t>(p[0]) << 24U) |
           (static_cast<std::uint32_t>(p[1]) << 16U) |
           (static_cast<std::uint32_t>(p[2]) << 8U) |
           static_cast<std::uint32_t>(p[3]);
}

[[nodiscard]] std::uint64_t read_be64(const std::uint8_t* p) noexcept {
    return (static_cast<std::uint64_t>(read_be32(p)) << 32U) |
           static_cast<std::uint64_t>(read_be32(p + 4));
}

void write_be32(std::uint8_t* p, std::uint32_t v) noexcept {
    p[0] = static_cast<std::uint8_t>((v >> 24U) & 0xffU);
    p[1] = static_cast<std::uint8_t>((v >> 16U) & 0xffU);
    p[2] = static_cast<std::uint8_t>((v >> 8U) & 0xffU);
    p[3] = static_cast<std::uint8_t>(v & 0xffU);
}

void write_be64(std::uint8_t* p, std::uint64_t v) noexcept {
    write_be32(p, static_cast<std::uint32_t>(v >> 32U));
    write_be32(p + 4, static_cast<std::uint32_t>(v & 0xffffffffU));
}

void sha512_core(std::span<const std::byte> data, std::array<std::uint64_t, 8>& h) noexcept {
    static constexpr std::array<std::uint64_t, 80> kK = {
        0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
        0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
        0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
        0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
        0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
        0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
        0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
        0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
        0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
        0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
        0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
        0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
        0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
        0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
        0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
        0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
        0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
        0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
        0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
        0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL,
    };

    const auto compress = [&](const std::uint8_t* blk) noexcept {
        std::array<std::uint64_t, 80> w{};
        for (std::size_t i = 0; i < 16U; ++i) w[i] = read_be64(blk + i * 8U);
        for (std::size_t i = 16U; i < 80U; ++i) {
            const std::uint64_t s0 = rotr64(w[i - 15U], 1) ^ rotr64(w[i - 15U], 8) ^ (w[i - 15U] >> 7U);
            const std::uint64_t s1 = rotr64(w[i - 2U], 19) ^ rotr64(w[i - 2U], 61) ^ (w[i - 2U] >> 6U);
            w[i] = w[i - 16U] + s0 + w[i - 7U] + s1;
        }
        std::uint64_t a = h[0], b = h[1], c = h[2], d = h[3];
        std::uint64_t e = h[4], f = h[5], g = h[6], hh = h[7];
        for (std::size_t i = 0; i < 80U; ++i) {
            const std::uint64_t S1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
            const std::uint64_t ch = (e & f) ^ ((~e) & g);
            const std::uint64_t t1 = hh + S1 + ch + kK[i] + w[i];
            const std::uint64_t S0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
            const std::uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
            const std::uint64_t t2 = S0 + maj;
            hh = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    };

    const auto* raw = reinterpret_cast<const std::uint8_t*>(data.data());
    std::size_t off = 0;
    while (data.size() - off >= 128U) {
        compress(raw + off);
        off += 128U;
    }
    std::array<std::uint8_t, 256> tail{};
    const std::size_t rem = data.size() - off;
    if (rem > 0U) std::memcpy(tail.data(), raw + off, rem);
    tail[rem] = 0x80U;
    const std::size_t total_blocks = (rem + 1U + 16U <= 128U) ? 1U : 2U;
    const std::uint64_t bit_len_lo = static_cast<std::uint64_t>(data.size()) << 3U;
    const std::uint64_t bit_len_hi = static_cast<std::uint64_t>(data.size()) >> 61U;
    write_be64(tail.data() + total_blocks * 128U - 16U, bit_len_hi);
    write_be64(tail.data() + total_blocks * 128U - 8U, bit_len_lo);
    compress(tail.data());
    if (total_blocks == 2U) compress(tail.data() + 128U);
}

// ============================================================================
// Portable 32-bit-limb Montgomery Arithmetic for ECDSA (P-256 / P-384) & RSA
// ============================================================================

[[nodiscard]] std::uint32_t compute_mont_inv32(std::uint32_t m0) noexcept {
    // Returns -m0^(-1) mod 2^32 for odd m0.
    std::uint32_t inv = 1U;
    for (int i = 0; i < 5; ++i) {
        inv = static_cast<std::uint32_t>(inv * (2U - m0 * inv));
    }
    return static_cast<std::uint32_t>(0U - inv);
}

template <std::size_t N>
struct FixedUint {
    std::array<std::uint32_t, N> limbs{}; // little-endian 32-bit limbs

    [[nodiscard]] bool is_zero() const noexcept {
        for (std::uint32_t w : limbs) {
            if (w != 0U) return false;
        }
        return true;
    }

    [[nodiscard]] static int cmp(const FixedUint& a, const FixedUint& b) noexcept {
        for (std::size_t i = N; i > 0U; --i) {
            if (a.limbs[i - 1U] < b.limbs[i - 1U]) return -1;
            if (a.limbs[i - 1U] > b.limbs[i - 1U]) return 1;
        }
        return 0;
    }

    [[nodiscard]] static FixedUint from_be_bytes(std::span<const std::uint8_t> bytes) noexcept {
        FixedUint out{};
        const std::size_t total_bytes = N * 4U;
        const std::size_t copy_len = std::min(bytes.size(), total_bytes);
        const std::size_t src_off = bytes.size() - copy_len;
        for (std::size_t i = 0; i < copy_len; ++i) {
            const std::uint8_t b = bytes[src_off + copy_len - 1U - i];
            out.limbs[i / 4U] |= static_cast<std::uint32_t>(b) << ((i % 4U) * 8U);
        }
        return out;
    }

    [[nodiscard]] static FixedUint from_u32(std::uint32_t v) noexcept {
        FixedUint out{};
        out.limbs[0] = v;
        return out;
    }

    [[nodiscard]] bool test_bit(std::size_t bit) const noexcept {
        if (bit >= N * 32U) return false;
        return ((limbs[bit / 32U] >> (bit % 32U)) & 1U) != 0U;
    }
};

template <std::size_t N>
struct MontField {
    FixedUint<N> mod{};
    FixedUint<N> r2{};   // 2^(64*N) mod mod
    FixedUint<N> one{};  // 2^(32*N) mod mod (Montgomery representation of 1)
    std::uint32_t m0_inv{};

    explicit MontField(const FixedUint<N>& m) noexcept : mod(m), m0_inv(compute_mont_inv32(m.limbs[0])) {
        // Compute R = 2^(32*N) mod m and R^2 = 2^(64*N) mod m via modular doubling.
        FixedUint<N> cur = FixedUint<N>::from_u32(1U);
        for (std::size_t i = 0; i < N * 32U; ++i) cur = add(cur, cur);
        one = cur;
        for (std::size_t i = 0; i < N * 32U; ++i) cur = add(cur, cur);
        r2 = cur;
    }

    [[nodiscard]] FixedUint<N> add(const FixedUint<N>& a, const FixedUint<N>& b) const noexcept {
        FixedUint<N> out{};
        std::uint64_t carry = 0U;
        for (std::size_t i = 0; i < N; ++i) {
            const std::uint64_t s = static_cast<std::uint64_t>(a.limbs[i]) + b.limbs[i] + carry;
            out.limbs[i] = static_cast<std::uint32_t>(s);
            carry = s >> 32U;
        }
        if (carry != 0U || FixedUint<N>::cmp(out, mod) >= 0) {
            std::uint64_t borrow = 0U;
            for (std::size_t i = 0; i < N; ++i) {
                const std::uint64_t sub = static_cast<std::uint64_t>(mod.limbs[i]) + borrow;
                if (out.limbs[i] >= sub) {
                    out.limbs[i] = static_cast<std::uint32_t>(out.limbs[i] - sub);
                    borrow = 0U;
                } else {
                    out.limbs[i] = static_cast<std::uint32_t>((1ULL << 32U) + out.limbs[i] - sub);
                    borrow = 1U;
                }
            }
        }
        return out;
    }

    [[nodiscard]] FixedUint<N> sub(const FixedUint<N>& a, const FixedUint<N>& b) const noexcept {
        FixedUint<N> out{};
        std::uint64_t borrow = 0U;
        for (std::size_t i = 0; i < N; ++i) {
            const std::uint64_t rhs = static_cast<std::uint64_t>(b.limbs[i]) + borrow;
            if (a.limbs[i] >= rhs) {
                out.limbs[i] = static_cast<std::uint32_t>(a.limbs[i] - rhs);
                borrow = 0U;
            } else {
                out.limbs[i] = static_cast<std::uint32_t>((1ULL << 32U) + a.limbs[i] - rhs);
                borrow = 1U;
            }
        }
        if (borrow != 0U) {
            std::uint64_t carry = 0U;
            for (std::size_t i = 0; i < N; ++i) {
                const std::uint64_t s = static_cast<std::uint64_t>(out.limbs[i]) + mod.limbs[i] + carry;
                out.limbs[i] = static_cast<std::uint32_t>(s);
                carry = s >> 32U;
            }
        }
        return out;
    }

    [[nodiscard]] FixedUint<N> mul(const FixedUint<N>& a, const FixedUint<N>& b) const noexcept {
        // CIOS Montgomery multiplication: a * b * R^(-1) mod mod.
        std::array<std::uint32_t, N + 2U> t{};
        for (std::size_t i = 0; i < N; ++i) {
            std::uint64_t carry = 0U;
            const std::uint64_t ai = a.limbs[i];
            for (std::size_t j = 0; j < N; ++j) {
                const std::uint64_t p = static_cast<std::uint64_t>(t[j]) + ai * b.limbs[j] + carry;
                t[j] = static_cast<std::uint32_t>(p);
                carry = p >> 32U;
            }
            const std::uint64_t sum = static_cast<std::uint64_t>(t[N]) + carry;
            t[N] = static_cast<std::uint32_t>(sum);
            t[N + 1U] = static_cast<std::uint32_t>(sum >> 32U);

            const std::uint32_t m = static_cast<std::uint32_t>(t[0] * m0_inv);
            const std::uint64_t p0 = static_cast<std::uint64_t>(t[0]) + static_cast<std::uint64_t>(m) * mod.limbs[0];
            carry = p0 >> 32U;
            for (std::size_t j = 1U; j < N; ++j) {
                const std::uint64_t p = static_cast<std::uint64_t>(t[j]) + static_cast<std::uint64_t>(m) * mod.limbs[j] + carry;
                t[j - 1U] = static_cast<std::uint32_t>(p);
                carry = p >> 32U;
            }
            const std::uint64_t s1 = static_cast<std::uint64_t>(t[N]) + carry;
            t[N - 1U] = static_cast<std::uint32_t>(s1);
            t[N] = static_cast<std::uint32_t>(static_cast<std::uint64_t>(t[N + 1U]) + (s1 >> 32U));
            t[N + 1U] = 0U;
        }
        FixedUint<N> out{};
        for (std::size_t i = 0; i < N; ++i) out.limbs[i] = t[i];
        if (t[N] != 0U || FixedUint<N>::cmp(out, mod) >= 0) {
            std::uint64_t borrow = 0U;
            for (std::size_t i = 0; i < N; ++i) {
                const std::uint64_t rhs = static_cast<std::uint64_t>(mod.limbs[i]) + borrow;
                if (out.limbs[i] >= rhs) {
                    out.limbs[i] = static_cast<std::uint32_t>(out.limbs[i] - rhs);
                    borrow = 0U;
                } else {
                    out.limbs[i] = static_cast<std::uint32_t>((1ULL << 32U) + out.limbs[i] - rhs);
                    borrow = 1U;
                }
            }
        }
        return out;
    }

    [[nodiscard]] FixedUint<N> sqr(const FixedUint<N>& a) const noexcept { return mul(a, a); }
    [[nodiscard]] FixedUint<N> to_mont(const FixedUint<N>& x) const noexcept { return mul(x, r2); }
    [[nodiscard]] FixedUint<N> from_mont(const FixedUint<N>& x) const noexcept { return mul(x, FixedUint<N>::from_u32(1U)); }

    [[nodiscard]] FixedUint<N> pow(const FixedUint<N>& base_mont, const FixedUint<N>& exp) const noexcept {
        FixedUint<N> acc = one;
        FixedUint<N> b = base_mont;
        for (std::size_t bit = 0; bit < N * 32U; ++bit) {
            if (exp.test_bit(bit)) acc = mul(acc, b);
            b = sqr(b);
        }
        return acc;
    }

    [[nodiscard]] FixedUint<N> inv(const FixedUint<N>& a_mont) const noexcept {
        // Prime modulus Fermat inverse: a^(mod - 2) mod mod.
        FixedUint<N> exp = mod;
        std::uint64_t borrow = 2U;
        for (std::size_t i = 0; i < N && borrow != 0U; ++i) {
            if (exp.limbs[i] >= borrow) {
                exp.limbs[i] = static_cast<std::uint32_t>(exp.limbs[i] - borrow);
                borrow = 0U;
            } else {
                exp.limbs[i] = static_cast<std::uint32_t>((1ULL << 32U) + exp.limbs[i] - borrow);
                borrow = 1U;
            }
        }
        return pow(a_mont, exp);
    }
};

template <std::size_t N>
struct EcPointJac {
    FixedUint<N> X{};
    FixedUint<N> Y{};
    FixedUint<N> Z{};
    bool infinity{true};
};

template <std::size_t N>
struct NistCurveParams {
    FixedUint<N> p;
    FixedUint<N> n;
    FixedUint<N> b;
    FixedUint<N> gx;
    FixedUint<N> gy;
};

template <std::size_t N>
[[nodiscard]] EcPointJac<N> ec_double(const MontField<N>& F, const EcPointJac<N>& P) noexcept {
    // dbl-2001-b for short Weierstrass curve y^2 = x^3 - 3x + b.
    if (P.infinity || P.Y.is_zero()) return EcPointJac<N>{};
    const auto delta = F.sqr(P.Z);
    const auto gamma = F.sqr(P.Y);
    const auto beta = F.mul(P.X, gamma);
    const auto t1 = F.sub(P.X, delta);
    const auto t2 = F.add(P.X, delta);
    const auto t3 = F.mul(t1, t2);
    const auto alpha = F.add(F.add(t3, t3), t3); // 3 * (X - Z^2) * (X + Z^2)
    const auto beta2 = F.add(beta, beta);
    const auto beta4 = F.add(beta2, beta2);
    const auto beta8 = F.add(beta4, beta4);
    EcPointJac<N> R{};
    R.infinity = false;
    R.X = F.sub(F.sqr(alpha), beta8);
    const auto ypz = F.add(P.Y, P.Z);
    R.Z = F.sub(F.sub(F.sqr(ypz), gamma), delta);
    const auto gamma_sq = F.sqr(gamma);
    const auto g2 = F.add(gamma_sq, gamma_sq);
    const auto g4 = F.add(g2, g2);
    const auto g8 = F.add(g4, g4);
    R.Y = F.sub(F.mul(alpha, F.sub(beta4, R.X)), g8);
    return R;
}

template <std::size_t N>
[[nodiscard]] EcPointJac<N> ec_add(const MontField<N>& F, const EcPointJac<N>& P, const EcPointJac<N>& Q) noexcept {
    // add-2007-bl general Jacobian addition.
    if (P.infinity) return Q;
    if (Q.infinity) return P;
    const auto z1z1 = F.sqr(P.Z);
    const auto z2z2 = F.sqr(Q.Z);
    const auto u1 = F.mul(P.X, z2z2);
    const auto u2 = F.mul(Q.X, z1z1);
    const auto s1 = F.mul(P.Y, F.mul(Q.Z, z2z2));
    const auto s2 = F.mul(Q.Y, F.mul(P.Z, z1z1));
    if (FixedUint<N>::cmp(u1, u2) == 0) {
        if (FixedUint<N>::cmp(s1, s2) == 0) return ec_double(F, P);
        return EcPointJac<N>{};
    }
    const auto H = F.sub(u2, u1);
    const auto h2 = F.add(H, H);
    const auto I = F.sqr(h2);
    const auto J = F.mul(H, I);
    const auto sdiff = F.sub(s2, s1);
    const auto r = F.add(sdiff, sdiff);
    const auto V = F.mul(u1, I);
    const auto v2 = F.add(V, V);
    EcPointJac<N> R{};
    R.infinity = false;
    R.X = F.sub(F.sub(F.sqr(r), J), v2);
    const auto s1j = F.mul(s1, J);
    R.Y = F.sub(F.mul(r, F.sub(V, R.X)), F.add(s1j, s1j));
    const auto zp = F.add(P.Z, Q.Z);
    R.Z = F.mul(F.sub(F.sub(F.sqr(zp), z1z1), z2z2), H);
    return R;
}

template <std::size_t N>
[[nodiscard]] EcPointJac<N> ec_mul_add(
    const MontField<N>& F,
    const FixedUint<N>& u1,
    const EcPointJac<N>& P1,
    const FixedUint<N>& u2,
    const EcPointJac<N>& P2) noexcept {
    // Shamir's trick: computes u1*P1 + u2*P2 in a single scan over N*32 bits.
    const EcPointJac<N> P12 = ec_add(F, P1, P2);
    EcPointJac<N> acc{};
    for (std::size_t i = N * 32U; i > 0U; --i) {
        const std::size_t bit = i - 1U;
        if (!acc.infinity) acc = ec_double(F, acc);
        const bool b1 = u1.test_bit(bit);
        const bool b2 = u2.test_bit(bit);
        if (b1 && b2) acc = ec_add(F, acc, P12);
        else if (b1) acc = ec_add(F, acc, P1);
        else if (b2) acc = ec_add(F, acc, P2);
    }
    return acc;
}

[[nodiscard]] NistCurveParams<8> make_p256_params() noexcept {
    NistCurveParams<8> c{};
    c.p.limbs = {0xffffffffU, 0xffffffffU, 0xffffffffU, 0x00000000U,
                 0x00000000U, 0x00000000U, 0x00000001U, 0xffffffffU};
    c.n.limbs = {0xfc632551U, 0xf3b9cac2U, 0xa7179e84U, 0xbce6faadU,
                 0xffffffffU, 0xffffffffU, 0x00000000U, 0xffffffffU};
    c.b.limbs = {0x27d2604bU, 0x3bce3c3eU, 0xcc53b0f6U, 0x651d06b0U,
                 0x769886bcU, 0xb3ebbd55U, 0xaa3a93e7U, 0x5ac635d8U};
    c.gx.limbs = {0xd898c296U, 0xf4a13945U, 0x2deb33a0U, 0x77037d81U,
                  0x63a440f2U, 0xf8bce6e5U, 0xe12c4247U, 0x6b17d1f2U};
    c.gy.limbs = {0x37bf51f5U, 0xcbb64068U, 0x6b315eceU, 0x2bce3357U,
                  0x7c0f9e16U, 0x8ee7eb4aU, 0xfe1a7f9bU, 0x4fe342e2U};
    return c;
}

[[nodiscard]] NistCurveParams<12> make_p384_params() noexcept {
    NistCurveParams<12> c{};
    c.p.limbs = {0xffffffffU, 0x00000000U, 0x00000000U, 0xffffffffU,
                 0xfffffffeU, 0xffffffffU, 0xffffffffU, 0xffffffffU,
                 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU};
    c.n.limbs = {0xccc52973U, 0xecec196aU, 0x48b0a77aU, 0x581a0db2U,
                 0xf4372ddfU, 0xc7634d81U, 0xffffffffU, 0xffffffffU,
                 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU};
    c.b.limbs = {0xd3ec2aefU, 0x2a85c8edU, 0x8a2ed19dU, 0xc656398dU,
                 0x5013875aU, 0x0314088fU, 0xfe814112U, 0x181d9c6eU,
                 0xe3f82d19U, 0x988e056bU, 0xe23ee7e4U, 0xb3312fa7U};
    c.gx.limbs = {0x72760ab7U, 0x3a545e38U, 0xbf55296cU, 0x5502f25dU,
                  0x82542a38U, 0x59f741e0U, 0x8ba79b98U, 0x6e1d3b62U,
                  0xf320ad74U, 0x8eb1c71eU, 0xbe8b0537U, 0xaa87ca22U};
    c.gy.limbs = {0x90ea0e5fU, 0x7a431d7cU, 0x1d7e819dU, 0x0a60b1ceU,
                  0xb5f0b8c0U, 0xe9da3113U, 0x289a147cU, 0xf8f41dbdU,
                  0x9292dc29U, 0x5d9e98bfU, 0x96262c6fU, 0x3617de4aU};
    return c;
}

// ============================================================================
// Bounded ASN.1 DER Reader
// ============================================================================

struct DerElem {
    std::uint8_t tag{};
    std::span<const std::uint8_t> raw{};     // full TLV
    std::span<const std::uint8_t> content{}; // value bytes only
};

[[nodiscard]] bool read_der_tlv(std::span<const std::uint8_t>& cursor, DerElem& out) noexcept {
    if (cursor.size() < 2U) return false;
    const std::uint8_t tag = cursor[0];
    // Reject high-tag-number form (unused in X.509 certificates we parse).
    if ((tag & 0x1fU) == 0x1fU) return false;
    std::size_t hdr_len = 2U;
    std::size_t content_len = 0U;
    const std::uint8_t l0 = cursor[1];
    if ((l0 & 0x80U) == 0U) {
        content_len = l0;
    } else {
        const std::size_t num_octets = static_cast<std::size_t>(l0 & 0x7fU);
        if (num_octets == 0U || num_octets > 4U || cursor.size() < 2U + num_octets) return false;
        if (cursor[2] == 0U) return false; // non-minimal DER length
        for (std::size_t i = 0; i < num_octets; ++i) {
            content_len = (content_len << 8U) | cursor[2U + i];
        }
        if (content_len < 128U) return false; // non-minimal DER length
        hdr_len = 2U + num_octets;
    }
    if (content_len > cursor.size() - hdr_len) return false;
    out.tag = tag;
    out.raw = cursor.subspan(0, hdr_len + content_len);
    out.content = cursor.subspan(hdr_len, content_len);
    cursor = cursor.subspan(hdr_len + content_len);
    return true;
}

[[nodiscard]] bool decode_der_oid(std::span<const std::uint8_t> bytes, std::string& out) {
    if (bytes.empty()) return false;
    const unsigned first = bytes[0];
    const unsigned arc0 = (first < 40U) ? 0U : (first < 80U ? 1U : 2U);
    const unsigned arc1 = first - arc0 * 40U;
    out = std::to_string(arc0) + "." + std::to_string(arc1);
    std::size_t i = 1U;
    while (i < bytes.size()) {
        std::uint64_t val = 0U;
        if (bytes[i] == 0x80U) return false; // non-minimal base-128 encoding
        bool done = false;
        for (int step = 0; step < 9 && i < bytes.size(); ++step) {
            const std::uint8_t b = bytes[i++];
            val = (val << 7U) | (b & 0x7fU);
            if ((b & 0x80U) == 0U) {
                done = true;
                break;
            }
        }
        if (!done) return false;
        out.push_back('.');
        out += std::to_string(val);
    }
    return true;
}

[[nodiscard]] bool read_der_unsigned_int(
    std::span<const std::uint8_t>& cursor,
    std::span<const std::uint8_t>& out_magnitude) noexcept {
    DerElem elem{};
    if (!read_der_tlv(cursor, elem) || elem.tag != 0x02U || elem.content.empty()) return false;
    // Negative ASN.1 INTEGER is rejected for unsigned cryptographic values.
    if ((elem.content[0] & 0x80U) != 0U) return false;
    std::span<const std::uint8_t> mag = elem.content;
    while (mag.size() > 1U && mag[0] == 0U) mag = mag.subspan(1U);
    out_magnitude = mag;
    return true;
}

template <std::size_t N>
[[nodiscard]] bool ecdsa_verify_nist(
    const NistCurveParams<N>& curve,
    std::span<const std::uint8_t> digest,
    std::span<const std::uint8_t> spki_pub_bytes,
    std::span<const std::uint8_t> der_sig) noexcept {
    constexpr std::size_t kCoordBytes = N * 4U;
    // Expect uncompressed SEC1 point: 0x04 || Qx || Qy.
    if (spki_pub_bytes.size() != 1U + 2U * kCoordBytes || spki_pub_bytes[0] != 0x04U) return false;
    const FixedUint<N> qx = FixedUint<N>::from_be_bytes(spki_pub_bytes.subspan(1U, kCoordBytes));
    const FixedUint<N> qy = FixedUint<N>::from_be_bytes(spki_pub_bytes.subspan(1U + kCoordBytes, kCoordBytes));
    if (FixedUint<N>::cmp(qx, curve.p) >= 0 || FixedUint<N>::cmp(qy, curve.p) >= 0) return false;

    const MontField<N> Fp(curve.p);
    const FixedUint<N> qx_m = Fp.to_mont(qx);
    const FixedUint<N> qy_m = Fp.to_mont(qy);
    const FixedUint<N> b_m = Fp.to_mont(curve.b);
    // Validate point Q lies on y^2 == x^3 - 3x + b (mod p).
    const FixedUint<N> lhs = Fp.sqr(qy_m);
    const FixedUint<N> x3 = Fp.mul(Fp.sqr(qx_m), qx_m);
    const FixedUint<N> three_x = Fp.add(Fp.add(qx_m, qx_m), qx_m);
    const FixedUint<N> rhs = Fp.add(Fp.sub(x3, three_x), b_m);
    if (FixedUint<N>::cmp(lhs, rhs) != 0) return false;

    // Parse DER Ecdsa-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }.
    std::span<const std::uint8_t> cur = der_sig;
    DerElem seq{};
    if (!read_der_tlv(cur, seq) || seq.tag != 0x30U || !cur.empty()) return false;
    std::span<const std::uint8_t> inner = seq.content;
    std::span<const std::uint8_t> r_bytes{}, s_bytes{};
    if (!read_der_unsigned_int(inner, r_bytes) || !read_der_unsigned_int(inner, s_bytes) || !inner.empty()) {
        return false;
    }
    if (r_bytes.size() > kCoordBytes || s_bytes.size() > kCoordBytes) return false;
    const FixedUint<N> r = FixedUint<N>::from_be_bytes(r_bytes);
    const FixedUint<N> s = FixedUint<N>::from_be_bytes(s_bytes);
    if (r.is_zero() || s.is_zero() ||
        FixedUint<N>::cmp(r, curve.n) >= 0 || FixedUint<N>::cmp(s, curve.n) >= 0) {
        return false;
    }

    // FIPS 186-4 §6.4: take leftmost min(digest_bits, n_bits) bits as z.
    const std::size_t take_bytes = std::min(digest.size(), kCoordBytes);
    FixedUint<N> z = FixedUint<N>::from_be_bytes(digest.subspan(0U, take_bytes));
    const MontField<N> Fn(curve.n);
    while (FixedUint<N>::cmp(z, curve.n) >= 0) {
        z = Fn.sub(z, curve.n);
    }

    const FixedUint<N> w_m = Fn.inv(Fn.to_mont(s));
    const FixedUint<N> u1 = Fn.from_mont(Fn.mul(Fn.to_mont(z), w_m));
    const FixedUint<N> u2 = Fn.from_mont(Fn.mul(Fn.to_mont(r), w_m));

    EcPointJac<N> G{};
    G.X = Fp.to_mont(curve.gx);
    G.Y = Fp.to_mont(curve.gy);
    G.Z = Fp.one;
    G.infinity = false;

    EcPointJac<N> Q{};
    Q.X = qx_m;
    Q.Y = qy_m;
    Q.Z = Fp.one;
    Q.infinity = false;

    const EcPointJac<N> R = ec_mul_add(Fp, u1, G, u2, Q);
    if (R.infinity || R.Z.is_zero()) return false;
    const FixedUint<N> z_inv = Fp.inv(R.Z);
    const FixedUint<N> rx_m = Fp.mul(R.X, Fp.sqr(z_inv));
    FixedUint<N> rx = Fp.from_mont(rx_m);
    while (FixedUint<N>::cmp(rx, curve.n) >= 0) {
        rx = Fn.sub(rx, curve.n);
    }
    return FixedUint<N>::cmp(rx, r) == 0;
}

// Dynamic-width Montgomery modular exponentiation for RSA PKCS#1 v1.5 (up to 8192 bits).
[[nodiscard]] bool rsa_verify_pkcs1v15(
    std::span<const std::uint8_t> spki_pub_bytes,
    std::span<const std::uint8_t> sig_bytes,
    std::span<const std::uint8_t> digest_info_prefix,
    std::span<const std::uint8_t> digest) {
    // Parse RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }.
    std::span<const std::uint8_t> cur = spki_pub_bytes;
    DerElem seq{};
    if (!read_der_tlv(cur, seq) || seq.tag != 0x30U || !cur.empty()) return false;
    std::span<const std::uint8_t> inner = seq.content;
    std::span<const std::uint8_t> mod_be{}, exp_be{};
    if (!read_der_unsigned_int(inner, mod_be) || !read_der_unsigned_int(inner, exp_be) || !inner.empty()) {
        return false;
    }
    const std::size_t mod_bytes = mod_be.size();
    if (mod_bytes < 64U || mod_bytes > 1024U) return false; // 512..8192 bits
    if ((mod_be.back() & 1U) == 0U) return false;           // modulus must be odd
    if (exp_be.empty() || exp_be.size() > 8U) return false;
    std::uint64_t exp_val = 0U;
    for (std::uint8_t b : exp_be) exp_val = (exp_val << 8U) | b;
    if (exp_val < 3U || (exp_val & 1U) == 0U) return false;

    // Signature must be <= modulus byte length and strictly < modulus.
    if (sig_bytes.size() != mod_bytes) return false;
    if (std::memcmp(sig_bytes.data(), mod_be.data(), mod_bytes) >= 0) return false;

    const std::size_t k = (mod_bytes + 3U) / 4U;
    auto be_to_limbs = [&](std::span<const std::uint8_t> be) {
        std::vector<std::uint32_t> limbs(k, 0U);
        for (std::size_t i = 0; i < be.size(); ++i) {
            const std::uint8_t b = be[be.size() - 1U - i];
            limbs[i / 4U] |= static_cast<std::uint32_t>(b) << ((i % 4U) * 8U);
        }
        return limbs;
    };

    const std::vector<std::uint32_t> M = be_to_limbs(mod_be);
    const std::vector<std::uint32_t> S = be_to_limbs(sig_bytes);
    const std::uint32_t m0_inv = compute_mont_inv32(M[0]);

    auto cmp_limbs = [&](const std::vector<std::uint32_t>& a, const std::vector<std::uint32_t>& b) noexcept -> int {
        for (std::size_t i = k; i > 0U; --i) {
            if (a[i - 1U] < b[i - 1U]) return -1;
            if (a[i - 1U] > b[i - 1U]) return 1;
        }
        return 0;
    };
    auto add_mod = [&](const std::vector<std::uint32_t>& a, const std::vector<std::uint32_t>& b) {
        std::vector<std::uint32_t> out(k, 0U);
        std::uint64_t carry = 0U;
        for (std::size_t i = 0; i < k; ++i) {
            const std::uint64_t s = static_cast<std::uint64_t>(a[i]) + b[i] + carry;
            out[i] = static_cast<std::uint32_t>(s);
            carry = s >> 32U;
        }
        if (carry != 0U || cmp_limbs(out, M) >= 0) {
            std::uint64_t borrow = 0U;
            for (std::size_t i = 0; i < k; ++i) {
                const std::uint64_t rhs = static_cast<std::uint64_t>(M[i]) + borrow;
                if (out[i] >= rhs) {
                    out[i] = static_cast<std::uint32_t>(out[i] - rhs);
                    borrow = 0U;
                } else {
                    out[i] = static_cast<std::uint32_t>((1ULL << 32U) + out[i] - rhs);
                    borrow = 1U;
                }
            }
        }
        return out;
    };
    std::vector<std::uint32_t> t(k + 2U, 0U);
    auto mont_mul = [&](const std::vector<std::uint32_t>& a, const std::vector<std::uint32_t>& b) {
        std::fill(t.begin(), t.end(), 0U);
        for (std::size_t i = 0; i < k; ++i) {
            std::uint64_t carry = 0U;
            const std::uint64_t ai = a[i];
            for (std::size_t j = 0; j < k; ++j) {
                const std::uint64_t p = static_cast<std::uint64_t>(t[j]) + ai * b[j] + carry;
                t[j] = static_cast<std::uint32_t>(p);
                carry = p >> 32U;
            }
            const std::uint64_t sum = static_cast<std::uint64_t>(t[k]) + carry;
            t[k] = static_cast<std::uint32_t>(sum);
            t[k + 1U] = static_cast<std::uint32_t>(sum >> 32U);

            const std::uint32_t m = static_cast<std::uint32_t>(t[0] * m0_inv);
            const std::uint64_t p0 = static_cast<std::uint64_t>(t[0]) + static_cast<std::uint64_t>(m) * M[0];
            carry = p0 >> 32U;
            for (std::size_t j = 1U; j < k; ++j) {
                const std::uint64_t p = static_cast<std::uint64_t>(t[j]) + static_cast<std::uint64_t>(m) * M[j] + carry;
                t[j - 1U] = static_cast<std::uint32_t>(p);
                carry = p >> 32U;
            }
            const std::uint64_t s1 = static_cast<std::uint64_t>(t[k]) + carry;
            t[k - 1U] = static_cast<std::uint32_t>(s1);
            t[k] = static_cast<std::uint32_t>(static_cast<std::uint64_t>(t[k + 1U]) + (s1 >> 32U));
            t[k + 1U] = 0U;
        }
        std::vector<std::uint32_t> out(t.begin(), t.begin() + static_cast<std::ptrdiff_t>(k));
        if (t[k] != 0U || cmp_limbs(out, M) >= 0) {
            std::uint64_t borrow = 0U;
            for (std::size_t i = 0; i < k; ++i) {
                const std::uint64_t rhs = static_cast<std::uint64_t>(M[i]) + borrow;
                if (out[i] >= rhs) {
                    out[i] = static_cast<std::uint32_t>(out[i] - rhs);
                    borrow = 0U;
                } else {
                    out[i] = static_cast<std::uint32_t>((1ULL << 32U) + out[i] - rhs);
                    borrow = 1U;
                }
            }
        }
        return out;
    };

    // Precompute R mod M and R^2 mod M.
    std::vector<std::uint32_t> cur_r(k, 0U);
    cur_r[0] = 1U;
    for (std::size_t i = 0; i < k * 32U; ++i) cur_r = add_mod(cur_r, cur_r);
    const std::vector<std::uint32_t> one_m = cur_r;
    for (std::size_t i = 0; i < k * 32U; ++i) cur_r = add_mod(cur_r, cur_r);
    const std::vector<std::uint32_t> r2_m = cur_r;

    std::vector<std::uint32_t> acc = one_m;
    std::vector<std::uint32_t> base = mont_mul(S, r2_m);
    for (std::uint64_t e = exp_val; e != 0U; e >>= 1U) {
        if ((e & 1U) != 0U) acc = mont_mul(acc, base);
        if (e > 1U) base = mont_mul(base, base);
    }
    std::vector<std::uint32_t> one_plain(k, 0U);
    one_plain[0] = 1U;
    const std::vector<std::uint32_t> em_limbs = mont_mul(acc, one_plain);

    // Serialize em_limbs into exact mod_bytes big-endian buffer.
    std::vector<std::uint8_t> em(mod_bytes, 0U);
    for (std::size_t i = 0; i < mod_bytes; ++i) {
        em[mod_bytes - 1U - i] = static_cast<std::uint8_t>((em_limbs[i / 4U] >> ((i % 4U) * 8U)) & 0xffU);
    }

    // Strict RFC 8017 §9.2 PKCS#1 v1.5 EMSA verification:
    // 0x00 || 0x01 || PS (>= 8 bytes of 0xFF) || 0x00 || DigestInfo || Hash
    const std::size_t t_len = digest_info_prefix.size() + digest.size();
    if (mod_bytes < t_len + 11U) return false;
    if (em[0] != 0x00U || em[1] != 0x01U) return false;
    const std::size_t ps_end = mod_bytes - t_len - 1U;
    for (std::size_t i = 2U; i < ps_end; ++i) {
        if (em[i] != 0xffU) return false;
    }
    if (em[ps_end] != 0x00U) return false;
    const std::size_t di_off = ps_end + 1U;
    if (std::memcmp(em.data() + di_off, digest_info_prefix.data(), digest_info_prefix.size()) != 0) {
        return false;
    }
    return std::memcmp(em.data() + di_off + digest_info_prefix.size(), digest.data(), digest.size()) == 0;
}

// ============================================================================
// X.509v3 DER Certificate Parser & Hostname / Date / Chain Validator
// ============================================================================

struct ParsedX509Cert {
    std::vector<std::byte> raw_der;
    std::span<const std::uint8_t> tbs_der;       // points into raw_der
    std::string sig_alg_oid;
    std::span<const std::uint8_t> sig_bytes;     // points into raw_der
    std::span<const std::uint8_t> issuer_der;    // points into raw_der
    std::span<const std::uint8_t> subject_der;   // points into raw_der
    std::string common_name;
    double not_before_unix{0.0};
    double not_after_unix{0.0};
    std::string spki_alg_oid;
    std::string spki_param_oid;
    std::span<const std::uint8_t> spki_pub_bytes; // points into raw_der
    bool has_basic_constraints{false};
    bool is_ca{false};
    bool has_path_len{false};
    std::uint32_t path_len{0U};
    bool has_san{false};
    std::vector<std::string> san_dns_names;
    std::vector<std::vector<std::uint8_t>> san_ip_addresses;

    [[nodiscard]] bool is_self_issued() const noexcept {
        return issuer_der.size() == subject_der.size() &&
               std::memcmp(issuer_der.data(), subject_der.data(), issuer_der.size()) == 0;
    }
};

// Exact proleptic Gregorian days since 1970-01-01 (Howard Hinnant's algorithm).
[[nodiscard]] std::int64_t days_from_civil(int y, unsigned m, unsigned d) noexcept {
    y -= (m <= 2U) ? 1 : 0;
    const int era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = static_cast<unsigned>(y - era * 400);
    const unsigned doy = (153U * (m + (m > 2U ? -3U : 9U)) + 2U) / 5U + d - 1U;
    const unsigned doe = yoe * 365U + yoe / 4U - yoe / 100U + doy;
    return static_cast<std::int64_t>(era) * 146097LL + static_cast<std::int64_t>(doe) - 719468LL;
}

[[nodiscard]] bool parse_asn1_time(const DerElem& elem, double& out_unix) noexcept {
    const auto parse_2 = [&](std::size_t off, unsigned& out) noexcept -> bool {
        if (off + 2U > elem.content.size()) return false;
        const auto c0 = elem.content[off];
        const auto c1 = elem.content[off + 1U];
        if (c0 < '0' || c0 > '9' || c1 < '0' || c1 > '9') return false;
        out = static_cast<unsigned>((c0 - '0') * 10 + (c1 - '0'));
        return true;
    };
    int year = 0;
    std::size_t pos = 0U;
    if (elem.tag == 0x17U) { // UTCTime: YYMMDDHHMMSSZ (13 bytes)
        if (elem.content.size() != 13U || elem.content[12] != 'Z') return false;
        unsigned yy = 0U;
        if (!parse_2(0U, yy)) return false;
        year = (yy >= 50U) ? static_cast<int>(1900U + yy) : static_cast<int>(2000U + yy);
        pos = 2U;
    } else if (elem.tag == 0x18U) { // GeneralizedTime: YYYYMMDDHHMMSSZ (15 bytes)
        if (elem.content.size() != 15U || elem.content[14] != 'Z') return false;
        unsigned hi = 0U, lo = 0U;
        if (!parse_2(0U, hi) || !parse_2(2U, lo)) return false;
        year = static_cast<int>(hi * 100U + lo);
        pos = 4U;
    } else {
        return false;
    }
    unsigned mon = 0U, day = 0U, hr = 0U, min = 0U, sec = 0U;
    if (!parse_2(pos, mon) || !parse_2(pos + 2U, day) || !parse_2(pos + 4U, hr) ||
        !parse_2(pos + 6U, min) || !parse_2(pos + 8U, sec)) {
        return false;
    }
    if (mon < 1U || mon > 12U || day < 1U || day > 31U || hr > 23U || min > 59U || sec > 60U) {
        return false;
    }
    const std::int64_t days = days_from_civil(year, mon, day);
    const std::int64_t total_sec = days * 86400LL + static_cast<std::int64_t>(hr) * 3600LL +
                                   static_cast<std::int64_t>(min) * 60LL + static_cast<std::int64_t>(sec);
    out_unix = static_cast<double>(total_sec);
    return true;
}

[[nodiscard]] bool parse_alg_identifier(
    std::span<const std::uint8_t> seq_content,
    std::string& out_alg_oid,
    std::string& out_param_oid) {
    DerElem alg{};
    if (!read_der_tlv(seq_content, alg) || alg.tag != 0x06U) return false;
    if (!decode_der_oid(alg.content, out_alg_oid)) return false;
    out_param_oid.clear();
    if (!seq_content.empty()) {
        DerElem param{};
        if (!read_der_tlv(seq_content, param)) return false;
        if (param.tag == 0x06U) {
            if (!decode_der_oid(param.content, out_param_oid)) return false;
        }
    }
    return true;
}

void extract_subject_cn(std::span<const std::uint8_t> name_content, std::string& out_cn) {
    while (!name_content.empty()) {
        DerElem rdn_set{};
        if (!read_der_tlv(name_content, rdn_set) || rdn_set.tag != 0x31U) return;
        std::span<const std::uint8_t> set_cur = rdn_set.content;
        while (!set_cur.empty()) {
            DerElem atv{};
            if (!read_der_tlv(set_cur, atv) || atv.tag != 0x30U) return;
            std::span<const std::uint8_t> atv_cur = atv.content;
            DerElem oid_elem{}, val_elem{};
            if (!read_der_tlv(atv_cur, oid_elem) || oid_elem.tag != 0x06U) continue;
            if (!read_der_tlv(atv_cur, val_elem)) continue;
            std::string oid;
            if (decode_der_oid(oid_elem.content, oid) && oid == "2.5.4.3") {
                out_cn.assign(reinterpret_cast<const char*>(val_elem.content.data()), val_elem.content.size());
            }
        }
    }
}

[[nodiscard]] bool parse_x509_cert(std::span<const std::byte> der, ParsedX509Cert& out) {
    if (der.empty() || der.size() > 65536U) return false;
    out = ParsedX509Cert{};
    out.raw_der.assign(der.begin(), der.end());
    std::span<const std::uint8_t> top(
        reinterpret_cast<const std::uint8_t*>(out.raw_der.data()), out.raw_der.size());

    DerElem cert_seq{};
    if (!read_der_tlv(top, cert_seq) || cert_seq.tag != 0x30U || !top.empty()) return false;
    std::span<const std::uint8_t> cert_cur = cert_seq.content;

    DerElem tbs_elem{}, sig_alg_elem{}, sig_val_elem{};
    if (!read_der_tlv(cert_cur, tbs_elem) || tbs_elem.tag != 0x30U) return false;
    if (!read_der_tlv(cert_cur, sig_alg_elem) || sig_alg_elem.tag != 0x30U) return false;
    if (!read_der_tlv(cert_cur, sig_val_elem) || sig_val_elem.tag != 0x03U) return false;
    if (!cert_cur.empty()) return false;

    out.tbs_der = tbs_elem.raw;
    std::string sig_param_unused;
    if (!parse_alg_identifier(sig_alg_elem.content, out.sig_alg_oid, sig_param_unused)) return false;
    if (sig_val_elem.content.size() < 2U || sig_val_elem.content[0] != 0U) return false;
    out.sig_bytes = sig_val_elem.content.subspan(1U);

    // Parse TBSCertificate.
    std::span<const std::uint8_t> tbs = tbs_elem.content;
    DerElem cur_elem{};
    if (!read_der_tlv(tbs, cur_elem)) return false;
    if (cur_elem.tag == 0xa0U) { // optional [0] EXPLICIT Version
        if (!read_der_tlv(tbs, cur_elem)) return false;
    }
    if (cur_elem.tag != 0x02U) return false; // serialNumber

    DerElem tbs_sig_alg{}, issuer{}, validity{}, subject{}, spki{};
    if (!read_der_tlv(tbs, tbs_sig_alg) || tbs_sig_alg.tag != 0x30U) return false;
    if (!read_der_tlv(tbs, issuer) || issuer.tag != 0x30U) return false;
    if (!read_der_tlv(tbs, validity) || validity.tag != 0x30U) return false;
    if (!read_der_tlv(tbs, subject) || subject.tag != 0x30U) return false;
    if (!read_der_tlv(tbs, spki) || spki.tag != 0x30U) return false;

    out.issuer_der = issuer.raw;
    out.subject_der = subject.raw;
    extract_subject_cn(subject.content, out.common_name);

    std::span<const std::uint8_t> val_cur = validity.content;
    DerElem nb{}, na{};
    if (!read_der_tlv(val_cur, nb) || !read_der_tlv(val_cur, na) || !val_cur.empty()) return false;
    if (!parse_asn1_time(nb, out.not_before_unix) || !parse_asn1_time(na, out.not_after_unix)) return false;

    std::span<const std::uint8_t> spki_cur = spki.content;
    DerElem spki_alg{}, spki_bits{};
    if (!read_der_tlv(spki_cur, spki_alg) || spki_alg.tag != 0x30U) return false;
    if (!read_der_tlv(spki_cur, spki_bits) || spki_bits.tag != 0x03U || !spki_cur.empty()) return false;
    if (!parse_alg_identifier(spki_alg.content, out.spki_alg_oid, out.spki_param_oid)) return false;
    if (spki_bits.content.size() < 2U || spki_bits.content[0] != 0U) return false;
    out.spki_pub_bytes = spki_bits.content.subspan(1U);

    // Optional fields: [1] issuerUniqueID, [2] subjectUniqueID, [3] Extensions.
    while (!tbs.empty()) {
        DerElem opt{};
        if (!read_der_tlv(tbs, opt)) return false;
        if (opt.tag == 0xa3U) {
            std::span<const std::uint8_t> ext_outer = opt.content;
            DerElem ext_seq{};
            if (!read_der_tlv(ext_outer, ext_seq) || ext_seq.tag != 0x30U || !ext_outer.empty()) return false;
            std::span<const std::uint8_t> exts = ext_seq.content;
            while (!exts.empty()) {
                DerElem ext{};
                if (!read_der_tlv(exts, ext) || ext.tag != 0x30U) return false;
                std::span<const std::uint8_t> ec = ext.content;
                DerElem oid_e{}, next_e{};
                if (!read_der_tlv(ec, oid_e) || oid_e.tag != 0x06U) return false;
                if (!read_der_tlv(ec, next_e)) return false;
                if (next_e.tag == 0x01U) { // optional critical BOOLEAN
                    if (!read_der_tlv(ec, next_e)) return false;
                }
                if (next_e.tag != 0x04U || !ec.empty()) return false; // extnValue OCTET STRING
                std::string ext_oid;
                if (!decode_der_oid(oid_e.content, ext_oid)) return false;

                if (ext_oid == "2.5.29.19") { // BasicConstraints
                    out.has_basic_constraints = true;
                    std::span<const std::uint8_t> bc_cur = next_e.content;
                    DerElem bc_seq{};
                    if (!read_der_tlv(bc_cur, bc_seq) || bc_seq.tag != 0x30U) return false;
                    std::span<const std::uint8_t> bc = bc_seq.content;
                    if (!bc.empty()) {
                        DerElem f{};
                        if (!read_der_tlv(bc, f)) return false;
                        if (f.tag == 0x01U) {
                            out.is_ca = !f.content.empty() && f.content[0] != 0U;
                            if (!bc.empty()) {
                                if (!read_der_tlv(bc, f)) return false;
                            } else {
                                f.tag = 0U;
                            }
                        }
                        if (f.tag == 0x02U && !f.content.empty() && (f.content[0] & 0x80U) == 0U) {
                            std::uint32_t pl = 0U;
                            for (std::uint8_t b : f.content) pl = (pl << 8U) | b;
                            out.has_path_len = true;
                            out.path_len = pl;
                        }
                    }
                } else if (ext_oid == "2.5.29.17") { // SubjectAlternativeName
                    out.has_san = true;
                    std::span<const std::uint8_t> san_cur = next_e.content;
                    DerElem san_seq{};
                    if (!read_der_tlv(san_cur, san_seq) || san_seq.tag != 0x30U) return false;
                    std::span<const std::uint8_t> gn_cur = san_seq.content;
                    while (!gn_cur.empty()) {
                        DerElem gn{};
                        if (!read_der_tlv(gn_cur, gn)) return false;
                        if (gn.tag == 0x82U) { // dNSName
                            out.san_dns_names.emplace_back(
                                reinterpret_cast<const char*>(gn.content.data()), gn.content.size());
                        } else if (gn.tag == 0x87U && (gn.content.size() == 4U || gn.content.size() == 16U)) {
                            out.san_ip_addresses.emplace_back(gn.content.begin(), gn.content.end());
                        }
                    }
                }
            }
        }
    }
    return true;
}

[[nodiscard]] bool verify_parsed_cert_signature(const ParsedX509Cert& child, const ParsedX509Cert& issuer) {
    const std::span<const std::byte> tbs_bytes(
        reinterpret_cast<const std::byte*>(child.tbs_der.data()), child.tbs_der.size());

    // RSA PKCS#1 v1.5 signature algorithms.
    static constexpr std::array<std::uint8_t, 19> kDiSha256 = {
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
        0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20};
    static constexpr std::array<std::uint8_t, 19> kDiSha384 = {
        0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
        0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30};
    static constexpr std::array<std::uint8_t, 19> kDiSha512 = {
        0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
        0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40};

    if (child.sig_alg_oid == "1.2.840.113549.1.1.11") { // sha256WithRSAEncryption
        if (issuer.spki_alg_oid != "1.2.840.113549.1.1.1") return false;
        const auto h = sha256_bytes(tbs_bytes);
        return rsa_verify_pkcs1v15(issuer.spki_pub_bytes, child.sig_bytes, kDiSha256, h);
    }
    if (child.sig_alg_oid == "1.2.840.113549.1.1.12") { // sha384WithRSAEncryption
        if (issuer.spki_alg_oid != "1.2.840.113549.1.1.1") return false;
        const auto h = sha384_bytes(tbs_bytes);
        return rsa_verify_pkcs1v15(issuer.spki_pub_bytes, child.sig_bytes, kDiSha384, h);
    }
    if (child.sig_alg_oid == "1.2.840.113549.1.1.13") { // sha512WithRSAEncryption
        if (issuer.spki_alg_oid != "1.2.840.113549.1.1.1") return false;
        const auto h = sha512_bytes(tbs_bytes);
        return rsa_verify_pkcs1v15(issuer.spki_pub_bytes, child.sig_bytes, kDiSha512, h);
    }

    // ECDSA signature algorithms (NIST P-256 and P-384).
    std::vector<std::uint8_t> ec_digest;
    if (child.sig_alg_oid == "1.2.840.10045.4.3.2") { // ecdsa-with-SHA256
        const auto h = sha256_bytes(tbs_bytes);
        ec_digest.assign(h.begin(), h.end());
    } else if (child.sig_alg_oid == "1.2.840.10045.4.3.3") { // ecdsa-with-SHA384
        const auto h = sha384_bytes(tbs_bytes);
        ec_digest.assign(h.begin(), h.end());
    } else if (child.sig_alg_oid == "1.2.840.10045.4.3.4") { // ecdsa-with-SHA512
        const auto h = sha512_bytes(tbs_bytes);
        ec_digest.assign(h.begin(), h.end());
    } else {
        return false;
    }

    if (issuer.spki_alg_oid != "1.2.840.10045.2.1") return false;
    if (issuer.spki_param_oid == "1.2.840.10045.3.1.7") { // prime256v1 / secp256r1
        static const auto kP256 = make_p256_params();
        return ecdsa_verify_nist(kP256, ec_digest, issuer.spki_pub_bytes, child.sig_bytes);
    }
    if (issuer.spki_param_oid == "1.3.132.0.34") { // secp384r1
        static const auto kP384 = make_p384_params();
        return ecdsa_verify_nist(kP384, ec_digest, issuer.spki_pub_bytes, child.sig_bytes);
    }
    return false;
}

[[nodiscard]] std::string to_lower_ascii(std::string_view s) {
    while (!s.empty() && s.back() == '.') s.remove_suffix(1U);
    std::string out(s.size(), '\0');
    for (std::size_t i = 0; i < s.size(); ++i) {
        out[i] = static_cast<char>(std::tolower(static_cast<unsigned char>(s[i])));
    }
    return out;
}

[[nodiscard]] std::optional<std::vector<std::uint8_t>> parse_ipv4_literal(std::string_view s) {
    std::vector<std::uint8_t> ip;
    ip.reserve(4U);
    std::size_t pos = 0U;
    for (int part = 0; part < 4; ++part) {
        if (pos >= s.size()) return std::nullopt;
        const std::size_t start = pos;
        unsigned val = 0U;
        while (pos < s.size() && s[pos] != '.') {
            if (s[pos] < '0' || s[pos] > '9') return std::nullopt;
            val = val * 10U + static_cast<unsigned>(s[pos] - '0');
            if (val > 255U) return std::nullopt;
            ++pos;
        }
        if (pos == start || (pos - start > 1U && s[start] == '0')) return std::nullopt;
        ip.push_back(static_cast<std::uint8_t>(val));
        if (part < 3) {
            if (pos >= s.size() || s[pos] != '.') return std::nullopt;
            ++pos;
        }
    }
    if (pos != s.size()) return std::nullopt;
    return ip;
}

[[nodiscard]] std::optional<std::vector<std::uint8_t>> parse_ipv6_literal(std::string_view s) {
    if (s.size() >= 2U && s.front() == '[' && s.back() == ']') {
        s.remove_prefix(1U);
        s.remove_suffix(1U);
    }
    if (s.find(':') == std::string_view::npos) return std::nullopt;
    std::vector<std::uint16_t> head, tail;
    bool seen_double = false;
    std::size_t pos = 0U;
    if (s.size() >= 2U && s[0] == ':' && s[1] == ':') {
        seen_double = true;
        pos = 2U;
    }
    while (pos < s.size()) {
        std::uint32_t val = 0U;
        std::size_t digits = 0U;
        while (pos < s.size() && s[pos] != ':') {
            const char c = s[pos++];
            unsigned d = 0U;
            if (c >= '0' && c <= '9') d = static_cast<unsigned>(c - '0');
            else if (c >= 'a' && c <= 'f') d = static_cast<unsigned>(10 + c - 'a');
            else if (c >= 'A' && c <= 'F') d = static_cast<unsigned>(10 + c - 'A');
            else return std::nullopt;
            val = (val << 4U) | d;
            if (++digits > 4U) return std::nullopt;
        }
        if (digits == 0U) return std::nullopt;
        (seen_double ? tail : head).push_back(static_cast<std::uint16_t>(val));
        if (pos < s.size()) {
            if (s[pos] != ':') return std::nullopt;
            ++pos;
            if (pos < s.size() && s[pos] == ':') {
                if (seen_double) return std::nullopt;
                seen_double = true;
                ++pos;
                if (pos == s.size()) break;
            } else if (pos == s.size()) {
                return std::nullopt;
            }
        }
    }
    if (seen_double) {
        if (head.size() + tail.size() >= 8U) return std::nullopt;
    } else if (head.size() != 8U) {
        return std::nullopt;
    }
    std::array<std::uint16_t, 8> words{};
    for (std::size_t i = 0; i < head.size(); ++i) words[i] = head[i];
    const std::size_t tail_start = 8U - tail.size();
    for (std::size_t i = 0; i < tail.size(); ++i) words[tail_start + i] = tail[i];
    std::vector<std::uint8_t> out(16U, 0U);
    for (std::size_t i = 0; i < 8U; ++i) {
        out[i * 2U] = static_cast<std::uint8_t>(words[i] >> 8U);
        out[i * 2U + 1U] = static_cast<std::uint8_t>(words[i] & 0xffU);
    }
    return out;
}

[[nodiscard]] bool match_dns_pattern(std::string_view pattern_raw, std::string_view host_raw) {
    const std::string pat = to_lower_ascii(pattern_raw);
    const std::string host = to_lower_ascii(host_raw);
    if (pat.empty() || host.empty()) return false;
    if (pat == host) return true;
    // RFC 6125 single-label leftmost wildcard "*.suffix" (suffix must contain a dot).
    if (pat.size() > 3U && pat[0] == '*' && pat[1] == '.') {
        const std::string_view suffix = std::string_view(pat).substr(2U);
        if (suffix.find('.') == std::string_view::npos || suffix.find('*') != std::string_view::npos) {
            return false;
        }
        const std::size_t dot = host.find('.');
        if (dot == std::string::npos || dot == 0U) return false;
        return std::string_view(host).substr(dot + 1U) == suffix;
    }
    return false;
}

[[nodiscard]] bool match_leaf_hostname(const ParsedX509Cert& leaf, std::string_view expected_host) {
    if (expected_host.empty()) return true;
    std::optional<std::vector<std::uint8_t>> ip = parse_ipv4_literal(expected_host);
    if (!ip) ip = parse_ipv6_literal(expected_host);

    if (ip) {
        for (const auto& san_ip : leaf.san_ip_addresses) {
            if (san_ip == *ip) return true;
        }
        return !leaf.has_san && to_lower_ascii(leaf.common_name) == to_lower_ascii(expected_host);
    }
    if (leaf.has_san) {
        for (const auto& dns : leaf.san_dns_names) {
            if (match_dns_pattern(dns, expected_host)) return true;
        }
        return false;
    }
    return match_dns_pattern(leaf.common_name, expected_host);
}

// ============================================================================
// Optional Host System Root CA Store Loading (Lazy, Cached)
// ============================================================================

#if !defined(_WIN32)
[[nodiscard]] constexpr int base64_char_val(unsigned char c) noexcept {
    if (c >= 'A' && c <= 'Z') return static_cast<int>(c - 'A');
    if (c >= 'a' && c <= 'z') return 26 + static_cast<int>(c - 'a');
    if (c >= '0' && c <= '9') return 52 + static_cast<int>(c - '0');
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

[[nodiscard]] std::optional<std::vector<std::byte>> decode_base64_pem_body(std::string_view b64) {
    std::vector<std::byte> out;
    out.reserve((b64.size() * 3U) / 4U);
    std::uint32_t acc = 0U;
    int bits = 0;
    for (char ch : b64) {
        if (ch == '=' || std::isspace(static_cast<unsigned char>(ch))) continue;
        const int v = base64_char_val(static_cast<unsigned char>(ch));
        if (v < 0) return std::nullopt;
        acc = (acc << 6U) | static_cast<std::uint32_t>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<std::byte>((acc >> static_cast<unsigned>(bits)) & 0xffU));
        }
    }
    return out;
}
#endif

const std::vector<std::shared_ptr<ParsedX509Cert>>& host_system_root_anchors() {
    static std::once_flag once;
    static std::vector<std::shared_ptr<ParsedX509Cert>> roots;
    std::call_once(once, []() {
#if defined(_WIN32)
        struct WinCertContext {
            std::uint32_t dwCertEncodingType;
            const std::uint8_t* pbCertEncoded;
            std::uint32_t cbCertEncoded;
            void* pCertInfo;
            void* hCertStore;
        };
        using FnCertOpenSystemStoreW = void*(WINAPI*)(std::uintptr_t, const wchar_t*);
        using FnCertEnumCertificatesInStore = const WinCertContext*(WINAPI*)(void*, const WinCertContext*);
        using FnCertCloseStore = int(WINAPI*)(void*, std::uint32_t);
        HMODULE crypt32 = LoadLibraryA("crypt32.dll");
        if (!crypt32) return;
        const auto open_store = reinterpret_cast<FnCertOpenSystemStoreW>(
            reinterpret_cast<void*>(GetProcAddress(crypt32, "CertOpenSystemStoreW")));
        const auto enum_certs = reinterpret_cast<FnCertEnumCertificatesInStore>(
            reinterpret_cast<void*>(GetProcAddress(crypt32, "CertEnumCertificatesInStore")));
        const auto close_store = reinterpret_cast<FnCertCloseStore>(
            reinterpret_cast<void*>(GetProcAddress(crypt32, "CertCloseStore")));
        if (!open_store || !enum_certs || !close_store) return;
        void* store = open_store(0U, L"ROOT");
        if (!store) return;
        const WinCertContext* ctx = nullptr;
        while ((ctx = enum_certs(store, ctx)) != nullptr && roots.size() < 512U) {
            if (!ctx->pbCertEncoded || ctx->cbCertEncoded == 0U || ctx->cbCertEncoded > 32768U) continue;
            auto parsed = std::make_shared<ParsedX509Cert>();
            const std::span<const std::byte> der(
                reinterpret_cast<const std::byte*>(ctx->pbCertEncoded), ctx->cbCertEncoded);
            if (parse_x509_cert(der, *parsed)) {
                roots.push_back(std::move(parsed));
            }
        }
        (void)close_store(store, 0U);
#else
        static constexpr std::array<const char*, 4> kPaths = {
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/ssl/cert.pem",
            "/etc/pki/tls/certs/ca-bundle.crt",
            "/etc/ssl/ca-bundle.pem",
        };
        for (const char* path : kPaths) {
            std::ifstream in(path);
            if (!in) continue;
            std::string line, body;
            bool inside = false;
            while (std::getline(in, line) && roots.size() < 512U) {
                if (line.find("-----BEGIN CERTIFICATE-----") != std::string::npos) {
                    inside = true;
                    body.clear();
                } else if (line.find("-----END CERTIFICATE-----") != std::string::npos) {
                    if (inside) {
                        if (const auto der = decode_base64_pem_body(body)) {
                            auto parsed = std::make_shared<ParsedX509Cert>();
                            if (parse_x509_cert(*der, *parsed)) {
                                roots.push_back(std::move(parsed));
                            }
                        }
                    }
                    inside = false;
                    body.clear();
                } else if (inside) {
                    body += line;
                }
            }
            if (!roots.empty()) break;
        }
#endif
    });
    return roots;
}

// ============================================================================
// Host com.apple.trustd / com.apple.trustd.agent XPC Daemon Handler
// ============================================================================

constexpr double kCfAbsoluteTimeEpochDelta = 978307200.0; // 2001-01-01 - 1970-01-01

[[nodiscard]] std::uint32_t read_le32(std::span<const std::byte> b, std::size_t off) noexcept {
    if (off + 4U > b.size()) return 0U;
    std::uint32_t v = 0U;
    for (std::size_t i = 0; i < 4U; ++i) {
        v |= static_cast<std::uint32_t>(std::to_integer<unsigned char>(b[off + i])) << (i * 8U);
    }
    return v;
}

struct HostTrustdState {
    std::uint32_t handle(
        MachContext& context,
        const HostMachRequest& req,
        const std::shared_ptr<HostTrustdState>& self) {
        if (req.message_id == kXpcMessageIdW00t || req.message_id == kXpcMessageIdW00tInline) {
            if (req.complex && req.bytes.size() >= 40U && read_le32(req.bytes, 24U) >= 1U) {
                const std::uint32_t peer_server_port = read_le32(req.bytes, 28U);
                (void)context.adopt_host_service_port(
                    peer_server_port,
                    [state = self](MachContext& ctx, const HostMachRequest& sub_req) {
                        return state->handle(ctx, sub_req, state);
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
            const auto op = dict->get_uint64("operation").value_or(0ULL);
            if (op == kSecXpcOpTrustEvaluate) {
                TrustEvaluationRequest eval_req{};
                if (const auto* certs = dict->find("certificates");
                    certs != nullptr && certs->kind == XpcValue::Kind::array) {
                    for (const auto& elem : certs->array_value) {
                        if (elem.kind == XpcValue::Kind::data && !elem.data_value.empty()) {
                            eval_req.certificates.push_back(elem.data_value);
                        }
                    }
                }
                if (const auto* anchors = dict->find("anchors");
                    anchors != nullptr && anchors->kind == XpcValue::Kind::array) {
                    for (const auto& elem : anchors->array_value) {
                        if (elem.kind == XpcValue::Kind::data && !elem.data_value.empty()) {
                            eval_req.anchors.push_back(elem.data_value);
                        }
                    }
                }
                eval_req.anchors_only = dict->get_bool("anchorsOnly").value_or(false);
                eval_req.keychains_allowed = dict->get_bool("keychainsAllowed").value_or(true);
                if (const auto cf_date = dict->get_double("verifyDate")) {
                    // Security.framework passes CFAbsoluteTime (seconds since 2001-01-01).
                    if (*cf_date != 0.0) {
                        eval_req.verify_unix_time = *cf_date + kCfAbsoluteTimeEpochDelta;
                    }
                }
                if (const auto* policies = dict->find("policies");
                    policies != nullptr && policies->kind == XpcValue::Kind::array) {
                    for (const auto& pol : policies->array_value) {
                        const XpcDictionary* opts = nullptr;
                        if (pol.kind == XpcValue::Kind::array && pol.array_value.size() >= 2U &&
                            pol.array_value[1].kind == XpcValue::Kind::dictionary &&
                            pol.array_value[1].dict_value) {
                            opts = pol.array_value[1].dict_value.get();
                        } else if (pol.kind == XpcValue::Kind::dictionary && pol.dict_value) {
                            opts = pol.dict_value.get();
                        }
                        if (!opts) continue;
                        if (const auto host = opts->get_string("SSLHostname"); host && !host->empty()) {
                            eval_req.expected_hostname = std::string(*host);
                        } else if (!eval_req.expected_hostname) {
                            if (const auto pname = opts->get_string("SecPolicyName"); pname && !pname->empty()) {
                                eval_req.expected_hostname = std::string(*pname);
                            }
                        }
                        if (const auto tv = opts->get_bool("TemporalValidity")) {
                            eval_req.check_temporal_validity = *tv;
                        }
                    }
                }

                const TrustEvaluationResult eval = evaluate_x509_trust(eval_req);
                XpcValue res_val{XpcValue::Kind::int64};
                res_val.int64_value = eval.trust_result;
                reply_dict.entries.push_back({"result", std::move(res_val)});

                if (!eval.verified_chain.empty()) {
                    XpcValue chain_val{XpcValue::Kind::array};
                    chain_val.array_value.reserve(eval.verified_chain.size());
                    for (const auto& der : eval.verified_chain) {
                        XpcValue c{XpcValue::Kind::data};
                        c.data_value = der;
                        chain_val.array_value.push_back(std::move(c));
                    }
                    reply_dict.entries.push_back({"chain", std::move(chain_val)});
                }
            }
        }

        if (req.reply_port != 0U) {
            auto reply = build_xpc_mach_message(req.reply_port, kXpcMessageIdReply, reply_dict);
            (void)context.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
        }
        return kMachMsgSuccess;
    }
};

} // namespace

std::array<std::uint8_t, 32> sha256_bytes(std::span<const std::byte> data) noexcept {
    static constexpr std::array<std::uint32_t, 64> kK = {
        0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
        0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
        0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
        0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
        0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
        0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
        0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
        0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U,
    };
    std::array<std::uint32_t, 8> h = {
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U,
    };
    const auto compress = [&](const std::uint8_t* blk) noexcept {
        std::array<std::uint32_t, 64> w{};
        for (std::size_t i = 0; i < 16U; ++i) w[i] = read_be32(blk + i * 4U);
        for (std::size_t i = 16U; i < 64U; ++i) {
            const std::uint32_t s0 = rotr32(w[i - 15U], 7) ^ rotr32(w[i - 15U], 18) ^ (w[i - 15U] >> 3U);
            const std::uint32_t s1 = rotr32(w[i - 2U], 17) ^ rotr32(w[i - 2U], 19) ^ (w[i - 2U] >> 10U);
            w[i] = w[i - 16U] + s0 + w[i - 7U] + s1;
        }
        std::uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        std::uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
        for (std::size_t i = 0; i < 64U; ++i) {
            const std::uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            const std::uint32_t ch = (e & f) ^ ((~e) & g);
            const std::uint32_t t1 = hh + S1 + ch + kK[i] + w[i];
            const std::uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            const std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const std::uint32_t t2 = S0 + maj;
            hh = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    };

    const auto* raw = reinterpret_cast<const std::uint8_t*>(data.data());
    std::size_t off = 0;
    while (data.size() - off >= 64U) {
        compress(raw + off);
        off += 64U;
    }
    std::array<std::uint8_t, 128> tail{};
    const std::size_t rem = data.size() - off;
    if (rem > 0U) std::memcpy(tail.data(), raw + off, rem);
    tail[rem] = 0x80U;
    const std::size_t total_blocks = (rem + 1U + 8U <= 64U) ? 1U : 2U;
    write_be64(tail.data() + total_blocks * 64U - 8U, static_cast<std::uint64_t>(data.size()) << 3U);
    compress(tail.data());
    if (total_blocks == 2U) compress(tail.data() + 64U);

    std::array<std::uint8_t, 32> digest{};
    for (std::size_t i = 0; i < 8U; ++i) write_be32(digest.data() + i * 4U, h[i]);
    return digest;
}

std::array<std::uint8_t, 48> sha384_bytes(std::span<const std::byte> data) noexcept {
    std::array<std::uint64_t, 8> h = {
        0xcbbb9d5dc1059ed8ULL, 0x629a292a367cd507ULL, 0x9159015a3070dd17ULL, 0x152fecd8f70e5939ULL,
        0x67332667ffc00b31ULL, 0x8eb44a8768581511ULL, 0xdb0c2e0d64f98fa7ULL, 0x47b5481dbefa4fa4ULL,
    };
    sha512_core(data, h);
    std::array<std::uint8_t, 48> digest{};
    for (std::size_t i = 0; i < 6U; ++i) write_be64(digest.data() + i * 8U, h[i]);
    return digest;
}

std::array<std::uint8_t, 64> sha512_bytes(std::span<const std::byte> data) noexcept {
    std::array<std::uint64_t, 8> h = {
        0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
        0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL,
    };
    sha512_core(data, h);
    std::array<std::uint8_t, 64> digest{};
    for (std::size_t i = 0; i < 8U; ++i) write_be64(digest.data() + i * 8U, h[i]);
    return digest;
}

bool verify_x509_certificate_signature(
    std::span<const std::byte> child_der,
    std::span<const std::byte> issuer_der) {
    ParsedX509Cert child{}, issuer{};
    if (!parse_x509_cert(child_der, child) || !parse_x509_cert(issuer_der, issuer)) {
        return false;
    }
    return verify_parsed_cert_signature(child, issuer);
}

TrustEvaluationResult evaluate_x509_trust(const TrustEvaluationRequest& request) {
    TrustEvaluationResult res{};
    if (request.certificates.empty()) {
        res.trust_result = kSecTrustResultFatalTrustFailure;
        res.failure_reason = "no certificates provided";
        return res;
    }

    auto leaf = std::make_shared<ParsedX509Cert>();
    if (!parse_x509_cert(request.certificates[0], *leaf)) {
        res.trust_result = kSecTrustResultFatalTrustFailure;
        res.failure_reason = "failed to parse leaf X.509 certificate";
        return res;
    }

    std::vector<std::shared_ptr<ParsedX509Cert>> intermediates;
    for (std::size_t i = 1U; i < request.certificates.size(); ++i) {
        auto cert = std::make_shared<ParsedX509Cert>();
        if (parse_x509_cert(request.certificates[i], *cert)) {
            intermediates.push_back(std::move(cert));
        }
    }

    std::vector<std::shared_ptr<ParsedX509Cert>> trusted_anchors;
    for (const auto& anchor_der : request.anchors) {
        auto cert = std::make_shared<ParsedX509Cert>();
        if (parse_x509_cert(anchor_der, *cert)) {
            trusted_anchors.push_back(std::move(cert));
        }
    }

    const bool can_use_system_roots =
        !request.anchors_only && request.keychains_allowed && request.use_host_system_roots;

    const auto same_der = [](const ParsedX509Cert& a, const ParsedX509Cert& b) noexcept {
        return a.raw_der.size() == b.raw_der.size() &&
               std::memcmp(a.raw_der.data(), b.raw_der.data(), a.raw_der.size()) == 0;
    };
    const auto dn_matches = [](std::span<const std::uint8_t> a, std::span<const std::uint8_t> b) noexcept {
        return a.size() == b.size() && std::memcmp(a.data(), b.data(), a.size()) == 0;
    };

    std::vector<std::shared_ptr<ParsedX509Cert>> chain;
    chain.push_back(leaf);

    bool anchored = false;
    bool fatal_sig_error = false;
    constexpr std::size_t kMaxChainLen = 10U;

    const auto check_anchor_pool = [&](const std::vector<std::shared_ptr<ParsedX509Cert>>& pool,
                                       const ParsedX509Cert& cur,
                                       std::shared_ptr<ParsedX509Cert>& matched_issuer) -> bool {
        // 1. Exact DER match against a trusted anchor (e.g. pinned leaf or reached root).
        for (const auto& anc : pool) {
            if (same_der(cur, *anc)) {
                if (cur.is_self_issued() && !verify_parsed_cert_signature(cur, cur)) {
                    fatal_sig_error = true;
                    return false;
                }
                matched_issuer = nullptr; // already in chain
                return true;
            }
        }
        // 2. Anchor issued cur (subject == cur.issuer and valid cryptographic signature).
        for (const auto& anc : pool) {
            if (!dn_matches(anc->subject_der, cur.issuer_der)) continue;
            if (anc->has_basic_constraints && !anc->is_ca) continue;
            if (verify_parsed_cert_signature(cur, *anc)) {
                matched_issuer = anc;
                return true;
            }
            fatal_sig_error = true;
        }
        return false;
    };

    for (std::size_t depth = 0; depth < kMaxChainLen; ++depth) {
        const ParsedX509Cert& cur = *chain.back();
        std::shared_ptr<ParsedX509Cert> matched_anchor;
        if (check_anchor_pool(trusted_anchors, cur, matched_anchor)) {
            if (matched_anchor) chain.push_back(std::move(matched_anchor));
            anchored = true;
            break;
        }
        if (can_use_system_roots) {
            const auto& sys_roots = host_system_root_anchors();
            if (check_anchor_pool(sys_roots, cur, matched_anchor)) {
                if (matched_anchor) chain.push_back(std::move(matched_anchor));
                anchored = true;
                break;
            }
        }

        if (cur.is_self_issued()) {
            // Self-issued cert not found in anchors: still verify its signature to detect forgery.
            if (!verify_parsed_cert_signature(cur, cur)) {
                fatal_sig_error = true;
            }
            break;
        }

        // Search untrusted intermediates.
        std::shared_ptr<ParsedX509Cert> next_inter;
        for (const auto& cand : intermediates) {
            bool already = false;
            for (const auto& existing : chain) {
                if (same_der(*existing, *cand)) { already = true; break; }
            }
            if (already) continue;
            if (!dn_matches(cand->subject_der, cur.issuer_der)) continue;
            // RFC 5280: intermediates must have BasicConstraints CA=TRUE and satisfy pathLenConstraint.
            if (!cand->has_basic_constraints || !cand->is_ca) continue;
            const std::size_t sub_ca_count = chain.size() - 1U; // non-leaf CAs below cand
            if (cand->has_path_len && sub_ca_count > cand->path_len) continue;
            if (verify_parsed_cert_signature(cur, *cand)) {
                next_inter = cand;
                break;
            }
            fatal_sig_error = true;
        }
        if (!next_inter) break;
        chain.push_back(std::move(next_inter));
    }

    res.verified_chain.reserve(chain.size());
    for (const auto& c : chain) res.verified_chain.push_back(c->raw_der);

    if (fatal_sig_error && !anchored) {
        res.trust_result = kSecTrustResultFatalTrustFailure;
        res.failure_reason = "cryptographic signature verification failed";
        return res;
    }
    if (!anchored) {
        res.trust_result = kSecTrustResultRecoverableTrustFailure;
        res.failure_reason = "certificate chain does not terminate in a trusted anchor";
        return res;
    }

    // Verify temporal validity across every certificate in the verified chain.
    if (request.check_temporal_validity) {
        double now_unix = 0.0;
        if (request.verify_unix_time) {
            now_unix = *request.verify_unix_time;
        } else {
            const auto tp = std::chrono::system_clock::now();
            now_unix = std::chrono::duration<double>(tp.time_since_epoch()).count();
        }
        for (const auto& c : chain) {
            if (now_unix < c->not_before_unix || now_unix > c->not_after_unix) {
                res.trust_result = kSecTrustResultRecoverableTrustFailure;
                res.failure_reason = "certificate expired or not yet valid";
                return res;
            }
        }
    }

    // Verify SSL hostname/IP policy if requested.
    if (request.expected_hostname && !request.expected_hostname->empty()) {
        if (!match_leaf_hostname(*leaf, *request.expected_hostname)) {
            res.trust_result = kSecTrustResultRecoverableTrustFailure;
            res.failure_reason = "certificate hostname mismatch";
            return res;
        }
    }

    res.trust_result = kSecTrustResultUnspecified;
    return res;
}

void install_host_trustd(MachContext& context) {
    auto state = std::make_shared<HostTrustdState>();
    auto make_handler = [state](MachContext& ctx, const HostMachRequest& req) {
        return state->handle(ctx, req, state);
    };
    (void)context.register_host_service("com.apple.trustd", make_handler);
    (void)context.register_host_service("com.apple.trustd.agent", make_handler);
}

} // namespace macosarm
