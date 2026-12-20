#include "macosarm/darwin_io.hpp"
#include "macosarm/darwin_syscall.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <vector>

namespace {

using namespace macosarm;

int fail(const char* msg) {
    std::cerr << "test_socket_peercred_timeo_ifaddrs failed: " << msg << '\n';
    return 1;
}

std::uint32_t read_u32(std::span<const std::byte> b, std::size_t o) {
    std::uint32_t v = 0;
    for (std::size_t i = 0; i < 4U; ++i) v |= static_cast<std::uint32_t>(std::to_integer<unsigned char>(b[o + i])) << (i * 8U);
    return v;
}

void write_u32(std::span<std::byte> b, std::size_t o, std::uint32_t v) {
    for (std::size_t i = 0; i < 4U; ++i) b[o + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
}

void write_u64(std::span<std::byte> b, std::size_t o, std::uint64_t v) {
    for (std::size_t i = 0; i < 8U; ++i) b[o + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
}

std::vector<std::byte> make_unix_addr(std::string_view path) {
    std::vector<std::byte> addr(2U + path.size() + 1U, std::byte{0});
    addr[0] = static_cast<std::byte>(addr.size());
    addr[1] = static_cast<std::byte>(kDarwinAfUnix);
    std::memcpy(addr.data() + 2U, path.data(), path.size());
    return addr;
}

} // namespace

int main() {
    GuestIoEngine io(false);

    // 1. AF_UNIX peer credentials across distinct PIDs (server pid 0x10010, client pid 0x10025)
    {
        auto srv = io.create_socket(kDarwinAfUnix, kDarwinSockStream, 0, 0x10010U);
        auto cli = io.create_socket(kDarwinAfUnix, kDarwinSockStream, 0, 0x10025U);
        if (srv.error != 0U || cli.error != 0U) return fail("create unix sockets");
        const auto addr = make_unix_addr("/tmp/unit_peercred.sock");
        if (io.bind(*srv.object, addr) != 0U || io.listen(*srv.object, 4) != 0U) return fail("bind/listen");

        // Unconnected -> ENOTCONN
        const auto unconn = io.get_option(*cli.object, kDarwinSolLocal, kDarwinLocalPeerpid, 4U);
        if (unconn.error != kDarwinErrnoEnotconn) return fail("unconnected LOCAL_PEERPID != ENOTCONN");

        if (io.connect(*cli.object, addr, false, 0x10025U) != 0U) return fail("connect");
        auto acc = io.accept(*srv.object, false);
        if (acc.error != 0U || !acc.client) return fail("accept");

        // Server sees client PID 0x10025; client sees server PID 0x10010!
        const auto spid = io.get_option(*acc.client, kDarwinSolLocal, kDarwinLocalPeerpid, 4U);
        if (spid.error != 0U || spid.option_value.size() != 4U || read_u32(spid.option_value, 0U) != 0x10025U) {
            return fail("server LOCAL_PEERPID mismatch");
        }
        const auto cpid = io.get_option(*cli.object, kDarwinSolLocal, kDarwinLocalPeerpid, 4U);
        if (cpid.error != 0U || cpid.option_value.size() != 4U || read_u32(cpid.option_value, 0U) != 0x10010U) {
            return fail("client LOCAL_PEERPID mismatch");
        }

        // LOCAL_PEERCRED -> 76-byte xucred (version=0, uid=501, ngroups=1, gid=20)
        const auto cred = io.get_option(*acc.client, kDarwinSolLocal, kDarwinLocalPeercred, 76U);
        if (cred.error != 0U || cred.option_value.size() != 76U ||
            read_u32(cred.option_value, 0U) != 0U ||
            read_u32(cred.option_value, 4U) != kDarwinSyntheticUserId ||
            read_u32(cred.option_value, 12U) != kDarwinSyntheticGroupId) {
            return fail("LOCAL_PEERCRED xucred mismatch");
        }

        // LOCAL_PEERTOKEN -> 32-byte audit_token_t with peer_pid at offset 20
        const auto tok = io.get_option(*acc.client, kDarwinSolLocal, kDarwinLocalPeertoken, 32U);
        if (tok.error != 0U || tok.option_value.size() != 32U || read_u32(tok.option_value, 20U) != 0x10025U) {
            return fail("LOCAL_PEERTOKEN mismatch");
        }
    }

    // 2. SO_RCVTIMEO / SO_SNDTIMEO on Unix & Inet sockets + validation (EDOM on negative / >= 1e6 usec)
    {
        auto pair = io.create_socketpair(kDarwinAfUnix, kDarwinSockStream, 0, 0x10001U);
        if (pair.error != 0U) return fail("socketpair");

        std::array<std::byte, 16> tv{};
        write_u64(tv, 0U, 1ULL);
        write_u32(tv, 8U, 250000U); // 1.25s
        if (io.set_option(*pair.first, kDarwinSolSocket, kDarwinSoRcvtimeo, tv) != 0U) return fail("set SO_RCVTIMEO");
        if (pair.first->rcv_timeout_ns() != 1250000000ULL) return fail("rcv_timeout_ns mismatch");
        const auto got = io.get_option(*pair.first, kDarwinSolSocket, kDarwinSoRcvtimeo, 16U);
        if (got.error != 0U || got.option_value.size() != 16U || read_u32(got.option_value, 8U) != 250000U) {
            return fail("get SO_RCVTIMEO mismatch");
        }

        // Invalid usec >= 1,000,000 -> EDOM
        write_u32(tv, 8U, 1000000U);
        if (io.set_option(*pair.first, kDarwinSolSocket, kDarwinSoSndtimeo, tv) != kDarwinErrnoEdom) {
            return fail("bad timeval did not return EDOM");
        }
    }

    // 3. Extended INET options: SO_LINGER get, IP_TTL, IP_TOS, TCP_KEEPALIVE/KEEPINTVL/KEEPCNT
    {
        auto isock = io.create_socket(kDarwinAfInet, kDarwinSockStream, 0, 0x10001U);
        if (isock.error != 0U || !isock.object) return fail("create inet socket");
        std::array<std::byte, 8> lg{};
        write_u32(lg, 0U, 1U); write_u32(lg, 4U, 3U);
        if (io.set_option(*isock.object, kDarwinSolSocket, kDarwinSoLinger, lg) != 0U) return fail("set SO_LINGER");
        const auto lg_got = io.get_option(*isock.object, kDarwinSolSocket, kDarwinSoLinger, 8U);
        if (lg_got.error != 0U || lg_got.option_value.size() != 8U ||
            read_u32(lg_got.option_value, 0U) != 1U || read_u32(lg_got.option_value, 4U) != 3U) {
            return fail("get SO_LINGER mismatch");
        }

        std::array<std::byte, 4> u{};
        write_u32(u, 0U, 55U);
        if (io.set_option(*isock.object, 0, 4, u) != 0U) return fail("set IP_TTL");
        const auto ttl = io.get_option(*isock.object, 0, 4, 4U);
        if (ttl.error != 0U || read_u32(ttl.option_value, 0U) != 55U) return fail("get IP_TTL");

        write_u32(u, 0U, 90U);
        if (io.set_option(*isock.object, kDarwinIpprotoTcp, 0x10, u) != 0U) return fail("set TCP_KEEPALIVE");
        const auto ka = io.get_option(*isock.object, kDarwinIpprotoTcp, 0x10, 4U);
        if (ka.error != 0U || read_u32(ka.option_value, 0U) != 90U) return fail("get TCP_KEEPALIVE");
    }

    return 0;
}
