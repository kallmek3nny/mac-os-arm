#include "macosarm/darwin_syscall.hpp"

#include <array>
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

namespace {
int failures = 0;
void expect(bool condition, const char* label) {
    if (!condition) { std::cerr << "FAIL: " << label << '\n'; ++failures; }
}
struct Host : macosarm::DarwinHostServices {
    macosarm::HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0, 9}; }
};
struct MutationHost final : Host {
    unsigned creates{}, removes{}, unlinks{}, renames{};
    std::string path;
    std::string destination;
    std::uint32_t mode{};
    std::uint32_t error{};
    macosarm::HostPathOperationResult make_directory(std::string_view value, std::uint32_t permissions) override {
        ++creates; path = value; mode = permissions; return {error};
    }
    macosarm::HostPathOperationResult remove_directory(std::string_view value) override {
        ++removes; path = value; return {error};
    }
    macosarm::HostPathOperationResult remove_file(std::string_view value) override {
        ++unlinks; path = value; return {error};
    }
    macosarm::HostPathOperationResult rename_path(std::string_view from, std::string_view to) override {
        ++renames; path = from; destination = to; return {error};
    }
    unsigned calls() const { return creates + removes + unlinks + renames; }
};
}

int main() {
    using namespace macosarm;
    constexpr std::uint64_t base = 0x100000000ULL;
    constexpr auto page = GuestAddressSpace::kPageSize;
    GuestAddressSpace vm;
    expect(static_cast<bool>(vm.map(base, page * 2, Protection::read | Protection::write)), "mutation path pages map");
    const std::array<std::byte, 3> path{std::byte{'/'}, std::byte{'x'}, std::byte{0}};
    expect(static_cast<bool>(vm.write(base + page - 1, path)), "mutation path crosses a page boundary");
    MutationHost host;
    const ExecutionResult svc{StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none};
    CpuState state;
    const auto call = [&](std::uint64_t number, std::uint64_t address) {
        state = {};
        state.x[16] = number;
        state.x[0] = address;
        state.x[1] = (1ULL << 40) | 0750;
        state.pstate = kA64PstateCarry;
        return dispatch_darwin_syscall(state, vm, svc, host);
    };
    expect(call(kDarwinSysMkdir, base + page - 1) && state.x[0] == 0 && host.path == "/x" &&
               host.mode == 0750 && host.creates == 1 && (state.pstate & kA64PstateCarry) == 0,
           "mkdir copies the pathname and consumes the low mode word");
    expect(call(kDarwinSysRmdir, base + page - 1) && state.x[0] == 0 && host.path == "/x" &&
               host.removes == 1, "rmdir dispatches a copied pathname");
    expect(call(kDarwinSysUnlink, base + page - 1) && state.x[0] == 0 && host.path == "/x" &&
               host.unlinks == 1 && (state.pstate & kA64PstateCarry) == 0,
           "unlink dispatches a copied pathname");
    for (const auto number : {kDarwinSysMkdir, kDarwinSysRmdir, kDarwinSysUnlink}) {
        const auto calls = host.calls();
        expect(call(number, base + page * 2) && state.x[0] == kDarwinErrnoEfault &&
                   host.calls() == calls, "bad mutation paths cannot reach the host");
        const std::vector<std::byte> unterminated(kDarwinMaxPathLength, std::byte{'x'});
        expect(static_cast<bool>(vm.write(base, unterminated)), "unterminated mutation path loads");
        expect(call(number, base) && state.x[0] == kDarwinErrnoEnametoolong &&
                   host.calls() == calls, "mutation pathname work is bounded");
        host.error = number == kDarwinSysMkdir ? 17U : number == kDarwinSysRmdir ? 66U : kDarwinErrnoEperm;
        expect(call(number, base + page - 1) && state.x[0] == host.error &&
                   (state.pstate & kA64PstateCarry) != 0, "path mutation preserves Darwin errno");
        host.error = 0;
    }
    const std::array<std::byte, 3> destination{std::byte{'/'}, std::byte{'y'}, std::byte{0}};
    expect(static_cast<bool>(vm.write(base + page + 16, destination)), "rename destination loads");
    const auto rename = [&](std::uint64_t from, std::uint64_t to) {
        state = {};
        state.x[16] = kDarwinSysRename;
        state.x[0] = from;
        state.x[1] = to;
        state.pstate = kA64PstateCarry;
        return dispatch_darwin_syscall(state, vm, svc, host);
    };
    expect(rename(base + page - 1, base + page + 16) && state.x[0] == 0 && host.path == "/x" &&
               host.destination == "/y" && host.renames == 1 && (state.pstate & kA64PstateCarry) == 0,
           "rename copies two independent paths before mutation");
    for (const bool bad_source : {false, true}) {
        const auto calls = host.calls();
        expect(rename(bad_source ? base + page * 2 : base + page - 1,
                      bad_source ? base + page + 16 : base + page * 2) && state.x[0] == kDarwinErrnoEfault &&
                   host.calls() == calls, "either rename pathname fault prevents mutation");
        expect(rename(bad_source ? base : base + page - 1, bad_source ? base + page + 16 : base) &&
                   state.x[0] == kDarwinErrnoEnametoolong && host.calls() == calls,
               "both rename pathnames have bounded copy-in");
    }
    host.error = 18;
    expect(rename(base + page - 1, base + page + 16) && state.x[0] == 18 &&
               (state.pstate & kA64PstateCarry) != 0, "rename preserves EXDEV from the adapter");
    host.error = 0;
    Host unsupported;
    for (const auto number : {kDarwinSysMkdir, kDarwinSysRmdir, kDarwinSysUnlink}) {
        state = {};
        state.x[16] = number;
        state.x[0] = base + page - 1;
        expect(dispatch_darwin_syscall(state, vm, svc, unsupported) && state.x[0] == kDarwinErrnoEnosys,
               "a host without namespace mutation reports ENOSYS");
    }
    state = {};
    state.x[16] = kDarwinSysRename;
    state.x[0] = base + page - 1;
    state.x[1] = base + page + 16;
    expect(dispatch_darwin_syscall(state, vm, svc, unsupported) && state.x[0] == kDarwinErrnoEnosys,
           "a host without rename reports ENOSYS");
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
