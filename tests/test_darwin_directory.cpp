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

struct DirectoryHost final : macosarm::DarwinHostServices {
    unsigned chdir_calls{}, fchdir_calls{}, path_calls{}, stat_calls{};
    std::string last_path;
    std::int32_t last_fd{};
    std::uint32_t change_error{};
    macosarm::HostDescriptorPathResult path_reply{"/cwd", 0};
    macosarm::HostStatResult stat_reply{};

    DirectoryHost() {
        stat_reply.status.mode = macosarm::kDarwinModeDirectory | 0500;
        stat_reply.status.device = 7;
        stat_reply.status.inode = 0x123456789ULL;
        stat_reply.status.size = 42;
    }
    macosarm::HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0, 9}; }
    macosarm::HostDirectoryChangeResult change_directory(std::string_view path) override {
        ++chdir_calls;
        last_path = path;
        return {change_error};
    }
    macosarm::HostDirectoryChangeResult change_directory_fd(std::int32_t fd) override {
        ++fchdir_calls;
        last_fd = fd;
        return {change_error};
    }
    macosarm::HostDescriptorFlagsResult descriptor_flags(std::int32_t fd) override {
        return {false, 0, fd == 5 ? 0U : macosarm::kDarwinErrnoEbadf};
    }
    macosarm::HostDescriptorPathResult descriptor_path(std::int32_t) override {
        ++path_calls;
        return path_reply;
    }
    macosarm::HostStatResult path_status(std::string_view path) override {
        ++stat_calls;
        last_path = path;
        return stat_reply;
    }
    macosarm::HostStatResult file_status(std::int32_t) override { return stat_reply; }
};
}

int main() {
    using namespace macosarm;
    constexpr std::uint64_t base = 0x100000000ULL;
    constexpr auto page = GuestAddressSpace::kPageSize;
    GuestAddressSpace vm;
    expect(static_cast<bool>(vm.map(base, page * 2, Protection::read | Protection::write)), "path pages map");
    DirectoryHost host;
    CpuState state{};
    const ExecutionResult svc{StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none};
    const auto call = [&](std::uint64_t number, std::uint64_t a0, std::uint64_t a1 = 0, std::uint64_t a2 = 0) {
        state = {};
        state.x[16] = number;
        state.x[0] = a0;
        state.x[1] = a1;
        state.x[2] = a2;
        state.pstate = kA64PstateCarry;
        return dispatch_darwin_syscall(state, vm, svc, host);
    };
    const std::array<std::byte, 6> path{
        std::byte{'/'}, std::byte{'w'}, std::byte{'o'}, std::byte{'r'}, std::byte{'k'}, std::byte{0}};
    const auto path_address = base + page - 3;
    expect(static_cast<bool>(vm.write(path_address, path)), "chdir path crosses page boundary");
    expect(call(kDarwinSysChdir, path_address) && state.x[0] == 0 && host.last_path == "/work" &&
               (state.pstate & kA64PstateCarry) == 0, "chdir copies a bounded pathname and clears carry on success");
    host.change_error = kDarwinErrnoEnotdir;
    expect(call(kDarwinSysChdir, path_address) && state.x[0] == kDarwinErrnoEnotdir,
           "chdir preserves host directory errors");
    const auto changes = host.chdir_calls;
    expect(call(kDarwinSysChdir, base + page * 2) && state.x[0] == kDarwinErrnoEfault &&
               host.chdir_calls == changes, "invalid chdir memory never reaches the host");
    host.change_error = 0;
    expect(call(kDarwinSysFchdir, (1ULL << 40) | 5) && state.x[0] == 0 && host.last_fd == 5,
           "fchdir consumes the signed low descriptor word");
    const auto fd_changes = host.fchdir_calls;
    expect(call(kDarwinSysFchdir, 0xffffffffU) && state.x[0] == kDarwinErrnoEbadf &&
               host.fchdir_calls == fd_changes, "negative fchdir descriptor is rejected before host access");

    const auto output = base + page * 2 - 5;
    for (const auto number : {kDarwinSysFcntl, kDarwinSysFcntlNocancel}) {
        expect(call(number, 5, kDarwinFcntlGetpath, output) && state.x[0] == 0,
               "F_GETPATH copies exactly the path and NUL at a mapping boundary");
        std::array<std::byte, 5> bytes{};
        expect(vm.read(output, bytes) && bytes == std::array<std::byte, 5>{
                   std::byte{'/'}, std::byte{'c'}, std::byte{'w'}, std::byte{'d'}, std::byte{0}},
               "F_GETPATH returns the guest path rather than a pointer");
    }
    const std::array<std::byte, 4> canary{std::byte{0xaa}, std::byte{0xaa}, std::byte{0xaa}, std::byte{0xaa}};
    expect(static_cast<bool>(vm.write(output + 1, canary)), "copyout canary loads");
    expect(call(kDarwinSysFcntl, 5, kDarwinFcntlGetpath, output + 1) && state.x[0] == kDarwinErrnoEfault,
           "F_GETPATH rejects insufficient mapped output space");
    std::array<std::byte, 4> after{};
    expect(vm.read(output + 1, after) && after == canary, "failed F_GETPATH copyout is atomic");
    const auto path_calls = host.path_calls;
    expect(call(kDarwinSysFcntl, 9, kDarwinFcntlGetpath, 0) && state.x[0] == kDarwinErrnoEbadf &&
               host.path_calls == path_calls, "bad descriptor precedes F_GETPATH output validation");
    for (const auto& invalid : std::vector<std::string>{"", "relative", std::string("/a\0b", 4),
                                                       "/" + std::string(kDarwinMaxPathLength - 1, 'a')}) {
        host.path_reply.path = invalid;
        expect(call(kDarwinSysFcntl, 5, kDarwinFcntlGetpath, base).error ==
                   SyscallDispatchError::host_contract_violation, "invalid host paths cannot reach guest memory");
    }
    host.path_reply = {{}, kDarwinErrnoEnametoolong};
    expect(call(kDarwinSysFcntl, 5, kDarwinFcntlGetpath, base) && state.x[0] == kDarwinErrnoEnametoolong,
           "F_GETPATH preserves a host path-length error");

    expect(call(kDarwinSysStat64, path_address, base) && state.x[0] == 0 && host.last_path == "/work",
           "stat64 resolves a copied pathname");
    std::array<std::byte, kDarwinStat64Size> by_path{}, by_fd{};
    expect(static_cast<bool>(vm.read(base, by_path)), "stat64 record reads");
    expect(call(kDarwinSysFstat64, 5, base + 256) && state.x[0] == 0 && vm.read(base + 256, by_fd) && by_path == by_fd,
           "stat64 and fstat64 use the same Darwin record encoding");
    host.stat_reply.error = kDarwinErrnoEnoent;
    expect(call(kDarwinSysStat64, path_address, 0) && state.x[0] == kDarwinErrnoEnoent,
           "stat64 pathname failure precedes output copyout");
    host.stat_reply.error = 0;
    expect(call(kDarwinSysStat64, path_address, 0) && state.x[0] == kDarwinErrnoEfault,
           "stat64 reports invalid output memory");
    expect(call(326, base, 1024) && state.x[0] == kDarwinErrnoEnosys,
           "Darwin's reserved syscall 326 is not a fabricated getcwd syscall");
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
