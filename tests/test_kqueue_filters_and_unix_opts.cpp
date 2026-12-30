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
    std::cerr << "test_kqueue_filters_and_unix_opts failed: " << msg << '\n';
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

    // 1. kqueue filters: EVFILT_FS (-9), EVFILT_VM (-12), EVFILT_MEMORYSTATUS (-14), EVFILT_EXCEPT (-15)
    {
        auto kq = io.create_kqueue(false, 0U, 0U);
        if (kq.error != 0U || !kq.object) return fail("create_kqueue");
        GuestIoObject& kq_obj = *kq.object;
        GuestIoDescriptorBridge bridge{};
        bridge.query_readiness = [](std::span<DarwinHostServices::HostPollQuery> qs) -> std::uint32_t {
            for (auto& q : qs) {
                q.revents = (q.fd == 3) ? 0 : kDarwinPollNval;
            }
            return 0U;
        };

        std::array<DarwinHostServices::DarwinKevent, 4> changes{};
        changes[0].ident = 0U; changes[0].filter = kDarwinEvfiltFs; changes[0].flags = kDarwinEvAdd | kDarwinEvReceipt;
        changes[1].ident = 0U; changes[1].filter = kDarwinEvfiltVm; changes[1].flags = kDarwinEvAdd | kDarwinEvReceipt;
        changes[1].fflags = 0x80000000U; // NOTE_VM_PRESSURE
        changes[2].ident = 0U; changes[2].filter = kDarwinEvfiltMemorystatus; changes[2].flags = kDarwinEvAdd | kDarwinEvReceipt;
        changes[3].ident = 3U; changes[3].filter = kDarwinEvfiltExcept; changes[3].flags = kDarwinEvAdd | kDarwinEvReceipt;
        changes[3].fflags = 2U; // NOTE_OOB

        std::array<DarwinHostServices::DarwinKevent, 8> out{};
        const auto res = io.poll_kqueue(kq_obj, changes, out, 1000ULL, 0U, bridge);
        if (!res || res.event_count != 4U) return fail("add 4 new kqueue filters");
        for (std::size_t i = 0U; i < 4U; ++i) {
            if ((out[i].flags & kDarwinEvError) == 0U || out[i].data != 0) return fail("kqueue receipt nonzero error");
        }

        // EVFILT_EXCEPT on invalid FD (99) -> EBADF receipt
        DarwinHostServices::DarwinKevent bad{};
        bad.ident = 99U; bad.filter = kDarwinEvfiltExcept; bad.flags = kDarwinEvAdd | kDarwinEvReceipt;
        const auto bad_res = io.poll_kqueue(kq_obj, std::span{&bad, 1U}, out, 2000ULL, 0U, bridge);
        if (!bad_res || bad_res.event_count != 1U || out[0].data != kDarwinErrnoEbadf) {
            return fail("EVFILT_EXCEPT bad fd EBADF");
        }

        // Delete EVFILT_VM -> succeeds cleanly, second delete -> ENOENT
        DarwinHostServices::DarwinKevent del{};
        del.ident = 0U; del.filter = kDarwinEvfiltVm; del.flags = kDarwinEvDelete | kDarwinEvReceipt;
        const auto del1 = io.poll_kqueue(kq_obj, std::span{&del, 1U}, out, 3000ULL, 0U, bridge);
        if (!del1 || del1.event_count != 1U || out[0].data != 0) return fail("delete EVFILT_VM");
        const auto del2 = io.poll_kqueue(kq_obj, std::span{&del, 1U}, out, 4000ULL, 0U, bridge);
        if (!del2 || del2.event_count != 1U || out[0].data != kDarwinErrnoEnoent) return fail("second delete ENOENT");
    }

    // 2. Unix domain socket new SOL_SOCKET options + SOL_LOCAL peer identity round-trip
    {
        auto pair = io.create_socketpair(kDarwinAfUnix, kDarwinSockStream, 0);
        if (pair.error != 0U || !pair.first || !pair.second) return fail("create unix socketpair");
        GuestIoObject& a = *pair.first;

        auto rt = [&](std::int32_t opt, std::uint32_t v) -> bool {
            if (io.set_option(a, kDarwinSolSocket, opt, u32_bytes(v)) != 0U) return false;
            const auto g = io.get_option(a, kDarwinSolSocket, opt, 4U);
            return g && g.option_value.size() == 4U && read_u32(g.option_value) == v;
        };
        if (!rt(0x1003 /* SO_SNDLOWAT */, 4096U)) return fail("unix SO_SNDLOWAT");
        if (!rt(0x1004 /* SO_RCVLOWAT */, 32U)) return fail("unix SO_RCVLOWAT");
        if (io.set_option(a, kDarwinSolSocket, 0x1004, u32_bytes(0U)) != kDarwinErrnoEinval) return fail("unix SO_RCVLOWAT 0");
        if (!rt(0x0100 /* SO_OOBINLINE */, 1U)) return fail("unix SO_OOBINLINE");
        if (!rt(0x0400 /* SO_TIMESTAMP */, 1U)) return fail("unix SO_TIMESTAMP");
        if (!rt(0x1100 /* SO_DEFUNCTOK */, 0U)) return fail("unix SO_DEFUNCTOK");
        if (const auto r = io.get_option(a, kDarwinSolSocket, 0x1024 /* SO_NWRITE */, 4U); !r || read_u32(r.option_value) != 0U) return fail("unix SO_NWRITE");
        if (const auto r = io.get_option(a, kDarwinSolSocket, 0x1101 /* SO_ISDEFUNCT */, 4U); !r || read_u32(r.option_value) != 0U) return fail("unix SO_ISDEFUNCT");

        if (const auto r = io.get_option(a, kDarwinSolLocal, kDarwinLocalPeertoken, 32U); !r || r.option_value.size() != 32U || read_u32(r.option_value, 24U) != 100000U) {
            return fail("unix LOCAL_PEERTOKEN");
        }
        if (const auto r = io.get_option(a, kDarwinSolLocal, kDarwinLocalPeeruuid, 16U); !r || r.option_value.size() != 16U) {
            return fail("unix LOCAL_PEERUUID");
        }
    }

    return 0;
}
