#include "macosarm/darwin_syscall.hpp"

#include <array>
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

namespace {
int failures = 0;
void expect(bool condition, const char* label) {
    if (!condition) {
        std::cerr << "FAIL: " << label << '\n';
        ++failures;
    }
}

struct Host : macosarm::DarwinHostServices {
    macosarm::HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0, 9}; }
};

struct OpenHost final : Host {
    unsigned calls{};
    std::string path;
    std::uint32_t flags{};
    std::uint32_t mode{};
    macosarm::HostOpenResult result{7, 0};
    macosarm::HostOpenResult open_file(std::string_view name, std::uint32_t options, std::uint32_t permissions) override {
        ++calls;
        path = name;
        flags = options;
        mode = permissions;
        return result;
    }
};
}

int main() {
    using namespace macosarm;
    constexpr std::uint64_t base = 0x100000000ULL;
    constexpr std::uint64_t page = GuestAddressSpace::kPageSize;
    GuestAddressSpace vm;
    expect(static_cast<bool>(vm.map(base, page * 2, Protection::read | Protection::write)), "path memory maps");
    const ExecutionResult svc{StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none};
    const std::array<std::byte, 4> path{std::byte{'/'}, std::byte{'a'}, std::byte{'b'}, std::byte{0}};
    expect(static_cast<bool>(vm.write(base + page - 2, path)), "path crosses a guest page boundary");
    OpenHost host;
    for (const auto number : {kDarwinSysOpen, kDarwinSysOpenNocancel}) {
        CpuState state{};
        state.x[16] = number;
        state.x[0] = base + page - 2;
        state.x[1] = (1ULL << 40) | kDarwinOpenCloseOnExec;
        state.x[2] = (1ULL << 40) | 0644;
        state.pstate = kA64PstateCarry;
        const auto result = dispatch_darwin_syscall(state, vm, svc, host);
        expect(result && result.action == SyscallAction::resume && state.x[0] == 7 &&
                   (state.pstate & kA64PstateCarry) == 0 && host.path == "/ab" &&
                   host.flags == kDarwinOpenCloseOnExec && host.mode == 0644,
               "open aliases copy paths, narrow integer arguments and return the descriptor with carry clear");
    }

    std::vector<std::byte> long_path(kDarwinMaxPathLength, std::byte{'x'});
    long_path.back() = std::byte{0};
    expect(static_cast<bool>(vm.write(base, long_path)), "maximum terminated path loads");
    CpuState state{};
    state.x[16] = kDarwinSysOpen;
    state.x[0] = base;
    expect(dispatch_darwin_syscall(state, vm, svc, host) && host.path.size() == kDarwinMaxPathLength - 1,
           "MAXPATHLEN includes the terminating NUL");
    auto calls = host.calls;
    long_path.back() = std::byte{'x'};
    expect(static_cast<bool>(vm.write(base, long_path)), "unterminated maximum path loads");
    state.x[0] = base;
    expect(dispatch_darwin_syscall(state, vm, svc, host) && state.x[0] == kDarwinErrnoEnametoolong &&
               (state.pstate & kA64PstateCarry) != 0 && host.calls == calls,
           "long paths return ENAMETOOLONG without host access");

    const std::array<std::byte, 2> end{std::byte{'a'}, std::byte{'b'}};
    expect(static_cast<bool>(vm.write(base + 2 * page - 2, end)), "unterminated path ends at mapping edge");
    state.x[0] = base + 2 * page - 2;
    expect(dispatch_darwin_syscall(state, vm, svc, host) && state.x[0] == kDarwinErrnoEfault && host.calls == calls,
           "unmapped pathname tail returns EFAULT without host access");
    expect(static_cast<bool>(vm.map(base + 3 * page, page, Protection::none)), "unreadable pathname page maps");
    state.x[0] = base + 3 * page;
    expect(dispatch_darwin_syscall(state, vm, svc, host) && state.x[0] == kDarwinErrnoEfault && host.calls == calls,
           "pathname copy respects guest read permissions");

    expect(static_cast<bool>(vm.write(base, path)), "short path restores");
    host.result = {0, kDarwinErrnoEnoent};
    state.x[0] = base;
    expect(dispatch_darwin_syscall(state, vm, svc, host) && state.x[0] == kDarwinErrnoEnoent &&
               (state.pstate & kA64PstateCarry) != 0,
           "host Darwin errors reach the guest");
    host.result = {0, 0};
    state.x[0] = base;
    expect(dispatch_darwin_syscall(state, vm, svc, host) && state.x[0] == 0 &&
               (state.pstate & kA64PstateCarry) == 0, "descriptor zero is a valid successful open");
    host.result = {-1, 0};
    state.x[0] = base;
    expect(dispatch_darwin_syscall(state, vm, svc, host).error == SyscallDispatchError::host_contract_violation,
           "negative successful descriptors violate the host contract");
    Host unsupported;
    state.x[0] = base;
    expect(dispatch_darwin_syscall(state, vm, svc, unsupported) && state.x[0] == kDarwinErrnoEnosys,
           "hosts without a filesystem report ENOSYS");
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
