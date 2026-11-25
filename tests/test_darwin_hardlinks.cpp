#include "macosarm/darwin_syscall.hpp"

#include <array>
#include <cstdlib>
#include <iostream>
#include <string>

namespace {
int failures = 0;
void expect(bool value, const char* label) {
    if (!value) { std::cerr << "FAIL: " << label << '\n'; ++failures; }
}
struct Host : macosarm::DarwinHostServices {
    unsigned calls{};
    std::string from, to;
    bool follow{};
    std::uint32_t error{};
    macosarm::HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0, 9}; }
    macosarm::HostPathOperationResult link_path(std::string_view a, std::string_view b, bool f) override {
        ++calls; from = a; to = b; follow = f; return {error};
    }
};
struct AtHost final : Host {
    std::int32_t fromfd{}, tofd{};
    std::uint32_t flags{};
    macosarm::HostPathOperationResult link_path_at(std::int32_t a, std::string_view p, std::int32_t b,
                                                 std::string_view q, std::uint32_t f) override {
        fromfd = a; tofd = b; flags = f;
        return link_path(p, q, (f & macosarm::kDarwinAtSymlinkFollow) != 0);
    }
};
}

int main() {
    using namespace macosarm;
    constexpr std::uint64_t base = 0x100000000ULL, high = 1ULL << 40;
    constexpr auto page = GuestAddressSpace::kPageSize;
    GuestAddressSpace vm;
    expect(static_cast<bool>(vm.map(base, page * 2, Protection::read | Protection::write)), "hard-link path pages map");
    const std::array<std::byte, 3> a{std::byte{'/'}, std::byte{'a'}, std::byte{0}};
    const std::array<std::byte, 3> b{std::byte{'/'}, std::byte{'b'}, std::byte{0}};
    const auto from = base + page - 1, to = base + 16, bad = base + page * 2;
    expect(vm.write(from, a) && vm.write(to, b), "hard-link path pair loads across a page boundary");
    AtHost host;
    CpuState state;
    const ExecutionResult svc{StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none};
    const auto call = [&](bool at, std::uint64_t source, std::uint64_t target, std::uint64_t flags = 0) {
        state = {}; state.pstate = kA64PstateCarry;
        state.x[16] = at ? kDarwinSysLinkat : kDarwinSysLink;
        if (at) {
            state.x[0] = high | 0xfffffffeU; state.x[1] = source;
            state.x[2] = high | 7; state.x[3] = target; state.x[4] = flags;
        } else { state.x[0] = source; state.x[1] = target; }
        return dispatch_darwin_syscall(state, vm, svc, host);
    };
    expect(call(false, from, to) && state.x[0] == 0 && host.from == "/a" && host.to == "/b" && host.follow &&
               (state.pstate & kA64PstateCarry) == 0, "Darwin link follows a symbolic source by default");
    expect(call(true, from, to) && !host.follow && host.fromfd == kDarwinAtFdcwd && host.tofd == 7,
           "linkat preserves signed directory arguments and defaults to no-follow");
    expect(call(true, from, to, high | kDarwinAtSymlinkFollow) && host.follow && host.flags == kDarwinAtSymlinkFollow,
           "linkat consumes only the low flags word");
    const auto before_flags = host.calls;
    expect(call(true, bad, bad, 1) && state.x[0] == kDarwinErrnoEinval && host.calls == before_flags,
           "unsupported linkat flags precede pathname access");
    for (const bool at : {false, true}) {
        for (const bool bad_source : {false, true}) {
            const auto before = host.calls;
            expect(call(at, bad_source ? bad : from, bad_source ? to : bad) && state.x[0] == kDarwinErrnoEfault &&
                       host.calls == before, "either hard-link pathname fault prevents host mutation");
        }
        for (const auto error : {17U, 18U, 31U}) {
            host.error = error;
            expect(call(at, from, to) && state.x[0] == error && (state.pstate & kA64PstateCarry) != 0,
                   "hard-link existence, device and link-limit errors retain Darwin values");
        }
        host.error = 0;
    }
    Host fallback;
    expect(fallback.link_path_at(99, "/a", -99, "/b", 0) && !fallback.follow && fallback.calls == 1,
           "absolute-path fallback ignores directory descriptors without changing follow policy");
    expect(fallback.link_path_at(99, "a", kDarwinAtFdcwd, "b", 0).error == kDarwinErrnoEnosys,
           "fallback never invents directory descriptor support");
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
