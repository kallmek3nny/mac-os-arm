#include "macosarm/darwin_io.hpp"
#include "macosarm/darwin_syscall.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <span>

namespace {

using namespace macosarm;

int fail(const char* msg) {
    std::cerr << "test_socket_options_extended failed: " << msg << '\n';
    return 1;
}

std::array<std::byte, 4> u32_bytes(std::uint32_t v) {
    return {
        static_cast<std::byte>(v & 0xffU),
        static_cast<std::byte>((v >> 8U) & 0xffU),
        static_cast<std::byte>((v >> 16U) & 0xffU),
        static_cast<std::byte>((v >> 24U) & 0xffU),
    };
}

std::uint32_t read_u32(std::span<const std::byte> b, std::size_t o = 0U) {
    return static_cast<std::uint32_t>(std::to_integer<unsigned char>(b[o])) |
           (static_cast<std::uint32_t>(std::to_integer<unsigned char>(b[o + 1U])) << 8U) |
           (static_cast<std::uint32_t>(std::to_integer<unsigned char>(b[o + 2U])) << 16U) |
           (static_cast<std::uint32_t>(std::to_integer<unsigned char>(b[o + 3U])) << 24U);
}

} // namespace

int main() {
    GuestIoEngine io;
    const auto s4 = io.create_socket(kDarwinAfInet, kDarwinSockStream, kDarwinIpprotoTcp);
    if (s4.error != 0U || !s4.object) return fail("create IPv4 TCP socket");
    GuestIoObject& fd4 = *s4.object;

    const auto s6 = io.create_socket(kDarwinAfInet6, kDarwinSockDgram, 0);
    if (s6.error != 0U || !s6.object) return fail("create IPv6 UDP socket");
    GuestIoObject& fd6 = *s6.object;

    auto roundtrip_u32 = [&](GuestIoObject& sock, std::int32_t lvl, std::int32_t opt, std::uint32_t val) -> bool {
        if (io.set_option(sock, lvl, opt, u32_bytes(val)) != 0U) return false;
        const auto g = io.get_option(sock, lvl, opt, 4U);
        return g && g.option_value.size() == 4U && read_u32(g.option_value) == val;
    };

    // 1. SOL_SOCKET options
    if (!roundtrip_u32(fd4, kDarwinSolSocket, kDarwinSoReuseport, 1U)) return fail("SO_REUSEPORT");
    if (!roundtrip_u32(fd4, kDarwinSolSocket, 0x1022 /* SO_NOSIGPIPE */, 1U)) return fail("SO_NOSIGPIPE");
    if (!roundtrip_u32(fd4, kDarwinSolSocket, 0x0010 /* SO_DONTROUTE */, 1U)) return fail("SO_DONTROUTE");
    if (!roundtrip_u32(fd4, kDarwinSolSocket, 0x0100 /* SO_OOBINLINE */, 1U)) return fail("SO_OOBINLINE");
    if (!roundtrip_u32(fd4, kDarwinSolSocket, 0x0400 /* SO_TIMESTAMP */, 1U)) return fail("SO_TIMESTAMP");
    if (!roundtrip_u32(fd4, kDarwinSolSocket, 0x0800 /* SO_TIMESTAMP_MONOTONIC */, 1U)) return fail("SO_TIMESTAMP_MONOTONIC");
    if (!roundtrip_u32(fd4, kDarwinSolSocket, 0x1003 /* SO_SNDLOWAT */, 4096U)) return fail("SO_SNDLOWAT");
    if (!roundtrip_u32(fd4, kDarwinSolSocket, 0x1004 /* SO_RCVLOWAT */, 16U)) return fail("SO_RCVLOWAT");
    if (io.set_option(fd4, kDarwinSolSocket, 0x1004, u32_bytes(0U)) != kDarwinErrnoEinval) return fail("SO_RCVLOWAT 0 EINVAL");
    if (!roundtrip_u32(fd4, kDarwinSolSocket, 0x1086 /* SO_TRAFFIC_CLASS */, 700U)) return fail("SO_TRAFFIC_CLASS");
    if (!roundtrip_u32(fd4, kDarwinSolSocket, 0x1116 /* SO_NET_SERVICE_TYPE */, 6U)) return fail("SO_NET_SERVICE_TYPE");
    if (!roundtrip_u32(fd4, kDarwinSolSocket, 0x1104 /* SO_RECV_ANYIF */, 1U)) return fail("SO_RECV_ANYIF");
    if (!roundtrip_u32(fd4, kDarwinSolSocket, 0x1100 /* SO_DEFUNCTOK */, 0U)) return fail("SO_DEFUNCTOK");
    if (const auto r = io.get_option(fd4, kDarwinSolSocket, 0x1020 /* SO_NREAD */, 4U); !r || read_u32(r.option_value) != 0U) return fail("SO_NREAD");
    if (const auto r = io.get_option(fd4, kDarwinSolSocket, 0x1024 /* SO_NWRITE */, 4U); !r || read_u32(r.option_value) != 0U) return fail("SO_NWRITE");
    if (const auto r = io.get_option(fd4, kDarwinSolSocket, 0x1101 /* SO_ISDEFUNCT */, 4U); !r || read_u32(r.option_value) != 0U) return fail("SO_ISDEFUNCT");

    // 2. IPPROTO_TCP options + TCP_CONNECTION_INFO (112B)
    if (const auto r = io.get_option(fd4, kDarwinIpprotoTcp, 0x02 /* TCP_MAXSEG */, 4U); !r || read_u32(r.option_value) != 1460U) return fail("TCP_MAXSEG");
    if (!roundtrip_u32(fd4, kDarwinIpprotoTcp, 0x04 /* TCP_NOPUSH */, 1U)) return fail("TCP_NOPUSH");
    if (!roundtrip_u32(fd4, kDarwinIpprotoTcp, 0x08 /* TCP_NOOPT */, 1U)) return fail("TCP_NOOPT");
    if (!roundtrip_u32(fd4, kDarwinIpprotoTcp, 0x20 /* TCP_CONNECTIONTIMEOUT */, 30U)) return fail("TCP_CONNECTIONTIMEOUT");
    if (!roundtrip_u32(fd4, kDarwinIpprotoTcp, 0x103 /* TCP_SENDMOREACKS */, 1U)) return fail("TCP_SENDMOREACKS");
    if (!roundtrip_u32(fd4, kDarwinIpprotoTcp, 0x104 /* TCP_ENABLE_ECN */, 1U)) return fail("TCP_ENABLE_ECN");
    if (!roundtrip_u32(fd4, kDarwinIpprotoTcp, 0x105 /* TCP_FASTOPEN */, 1U)) return fail("TCP_FASTOPEN");
    if (!roundtrip_u32(fd4, kDarwinIpprotoTcp, 0x201 /* TCP_NOTSENT_LOWAT */, 8192U)) return fail("TCP_NOTSENT_LOWAT");
    if (const auto r = io.get_option(fd4, kDarwinIpprotoTcp, 0x106 /* TCP_CONNECTION_INFO */, 112U);
        !r || r.option_value.size() != 112U || read_u32(r.option_value, 16U) != 1460U || (read_u32(r.option_value, 4U) & 8U) == 0U) {
        return fail("TCP_CONNECTION_INFO");
    }

    // 3. IPPROTO_IP & IPPROTO_IPV6 options
    if (!roundtrip_u32(fd4, 0 /* IPPROTO_IP */, 20 /* IP_RECVIF */, 1U)) return fail("IP_RECVIF");
    if (!roundtrip_u32(fd4, 0, 24 /* IP_RECVTTL */, 1U)) return fail("IP_RECVTTL");
    if (!roundtrip_u32(fd4, 0, 28 /* IP_DONTFRAG */, 1U)) return fail("IP_DONTFRAG");
    if (!roundtrip_u32(fd6, kDarwinIpprotoIpv6, 35 /* IPV6_RECVTCLASS */, 1U)) return fail("IPV6_RECVTCLASS");
    if (!roundtrip_u32(fd6, kDarwinIpprotoIpv6, 36 /* IPV6_TCLASS */, 0x28U)) return fail("IPV6_TCLASS");
    if (!roundtrip_u32(fd6, kDarwinIpprotoIpv6, 37 /* IPV6_RECVHOPLIMIT */, 1U)) return fail("IPV6_RECVHOPLIMIT");
    if (!roundtrip_u32(fd6, kDarwinIpprotoIpv6, 62 /* IPV6_DONTFRAG */, 1U)) return fail("IPV6_DONTFRAG");

    return 0;
}
