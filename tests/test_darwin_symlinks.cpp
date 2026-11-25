#include "macosarm/darwin_syscall.hpp"

#include <array>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <string>
#include <vector>

namespace {
int failures = 0;
void expect(bool condition, const char* label) {
    if (!condition) { std::cerr << "FAIL: " << label << '\n'; ++failures; }
}
struct BareHost : macosarm::DarwinHostServices {
    macosarm::HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0, 9}; }
};
struct Host final : BareHost {
    unsigned reads{}, lstats{}, stats{}, creates{};
    std::string path;
    std::string created_target, created_path;
    std::int32_t directory{};
    std::uint32_t creation_error{};
    macosarm::HostReadlinkResult link{"target", 0};
    macosarm::HostStatResult status{};
    Host() {
        status.status.mode = macosarm::kDarwinModeSymlink | 0777;
        status.status.inode = 0x123456789abcdef0ULL;
        status.status.size = 6;
    }
    macosarm::HostReadlinkResult read_link(std::string_view value) override {
        ++reads; path = value; return link;
    }
    macosarm::HostStatResult link_status(std::string_view value) override {
        ++lstats; path = value; return status;
    }
    macosarm::HostStatResult path_status(std::string_view) override { ++stats; return status; }
    macosarm::HostPathOperationResult make_symlink(std::string_view target, std::string_view name) override {
        ++creates; created_target = target; created_path = name; return {creation_error};
    }
    macosarm::HostPathOperationResult make_symlink_at(std::string_view target, std::int32_t fd, std::string_view name) override {
        directory = fd; return make_symlink(target, name);
    }
};
std::uint64_t word(std::span<const std::byte> bytes, std::size_t offset, std::size_t size) {
    std::uint64_t result = 0;
    for (std::size_t i = 0; i < size; ++i) result |= std::to_integer<std::uint64_t>(bytes[offset + i]) << (8 * i);
    return result;
}
}

int main() {
    using namespace macosarm;
    constexpr std::uint64_t base = 0x100000000ULL;
    constexpr auto page = GuestAddressSpace::kPageSize;
    constexpr auto path = base + page - 3;
    constexpr auto end = base + page * 2;
    GuestAddressSpace vm;
    expect(static_cast<bool>(vm.map(base, page * 2, Protection::read | Protection::write)), "symlink pages map");
    const std::array<std::byte, 6> name{std::byte{'/'}, std::byte{'l'}, std::byte{'i'}, std::byte{'n'}, std::byte{'k'}, std::byte{0}};
    expect(static_cast<bool>(vm.write(path, name)), "link pathname crosses a page boundary");
    Host host;
    CpuState state;
    const ExecutionResult svc{StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none};
    const auto call = [&](std::uint64_t number, std::uint64_t a0, std::uint64_t a1, std::uint64_t a2 = 0) {
        state = {};
        state.x[16] = number; state.x[0] = a0; state.x[1] = a1; state.x[2] = a2;
        state.pstate = kA64PstateCarry;
        return dispatch_darwin_syscall(state, vm, svc, host);
    };
    const std::array<std::byte, 8> canary{std::byte{0x5a}, std::byte{0x5a}, std::byte{0x5a}, std::byte{0x5a},
                                       std::byte{0x5a}, std::byte{0x5a}, std::byte{0x5a}, std::byte{0x5a}};
    expect(static_cast<bool>(vm.write(end - 8, canary)), "readlink output canary loads");
    expect(call(kDarwinSysReadlink, path, end - 8, std::numeric_limits<std::int32_t>::max()) &&
               state.x[0] == 6 && host.path == "/link" && (state.pstate & kA64PstateCarry) == 0,
           "readlink validates only the actual short copy, not the entire requested range");
    std::array<std::byte, 8> bytes{};
    expect(vm.read(end - 8, bytes) && word(bytes, 0, 6) == 0x746567726174ULL && bytes[6] == canary[6] && bytes[7] == canary[7],
           "readlink copies link bytes without appending a NUL");
    expect(static_cast<bool>(vm.write(end - 8, canary)), "truncation canary resets");
    expect(call(kDarwinSysReadlink, path, end - 8, (1ULL << 40) | 3) && state.x[0] == 3 &&
               vm.read(end - 8, bytes) && word(bytes, 0, 3) == 0x726174 && bytes[3] == canary[3],
           "readlink truncates using the low signed count word");
    const auto reads = host.reads;
    expect(call(kDarwinSysReadlink, end, 0, 0xffffffffU) && state.x[0] == kDarwinErrnoEinval && host.reads == reads,
           "negative count is rejected before pathname access");
    expect(call(kDarwinSysReadlink, path, std::numeric_limits<std::uint64_t>::max(), 0) && state.x[0] == 0 &&
               host.reads == reads + 1, "zero count still looks up the link but never touches output memory");
    expect(static_cast<bool>(vm.write(end - 8, canary)), "fault canary resets");
    expect(call(kDarwinSysReadlink, path, end - 3, 6) && state.x[0] == kDarwinErrnoEfault &&
               vm.read(end - 8, bytes) && bytes == canary, "readlink copyout faults are atomic");
    const auto before_fault = host.reads;
    expect(call(kDarwinSysReadlink, end, base, 6) && state.x[0] == kDarwinErrnoEfault && host.reads == before_fault,
           "pathname faults never reach the readlink adapter");
    const std::vector<std::byte> long_path(kDarwinMaxPathLength, std::byte{'x'});
    expect(static_cast<bool>(vm.write(base, long_path)), "unterminated path loads");
    expect(call(kDarwinSysReadlink, base, end, 6) && state.x[0] == kDarwinErrnoEnametoolong && host.reads == before_fault,
           "readlink pathname work is bounded");
    host.link = {{}, kDarwinErrnoEnoent};
    expect(call(kDarwinSysReadlink, path, 0, 6) && state.x[0] == kDarwinErrnoEnoent,
           "lookup errors precede readlink output faults");
    for (const auto& invalid : {std::string("a\0b", 3), std::string(kDarwinSymlinkReadLimit + 1, 'x')}) {
        host.link = {invalid, 0};
        expect(call(kDarwinSysReadlink, path, base, 6).error == SyscallDispatchError::host_contract_violation,
               "malformed or oversized adapter link data is rejected");
    }
    expect(call(kDarwinSysLstat64, path, base) && state.x[0] == 0 && host.lstats == 1 && host.stats == 0,
           "lstat uses the no-follow metadata adapter");
    std::array<std::byte, kDarwinStat64Size> record{};
    expect(vm.read(base, record) && word(record, 4, 2) == (kDarwinModeSymlink | 0777) &&
               word(record, 8, 8) == host.status.status.inode && word(record, 96, 8) == 6,
           "lstat preserves the Darwin symlink mode, 64-bit inode and link length");
    host.status.error = kDarwinErrnoEnoent;
    expect(call(kDarwinSysLstat64, path, 0) && state.x[0] == kDarwinErrnoEnoent,
           "lstat lookup failure precedes output validation");
    host.status.error = 0;
    expect(call(kDarwinSysLstat64, path, end - 1) && state.x[0] == kDarwinErrnoEfault,
           "lstat checks the complete output record");
    const std::array<std::byte, 5> new_name{std::byte{'/'}, std::byte{'n'}, std::byte{'e'}, std::byte{'w'}, std::byte{0}};
    expect(static_cast<bool>(vm.write(base + 256, new_name)), "symlink creation pathname loads");
    expect(call(kDarwinSysSymlink, path, base + 256) && state.x[0] == 0 && host.created_target == "/link" &&
               host.created_path == "/new" && host.creates == 1, "symlink copies target text and link pathname");
    expect(call(kDarwinSysSymlinkat, path, (1ULL << 40) | 0xfffffffeU, base + 256) && state.x[0] == 0 &&
               host.directory == kDarwinAtFdcwd && host.creates == 2,
           "symlinkat treats only its middle argument as the directory descriptor");
    for (const bool at : {false, true}) {
        const auto number = at ? kDarwinSysSymlinkat : kDarwinSysSymlink;
        const auto creates = host.creates;
        expect(call(number, end, at ? 7 : base + 256, at ? base + 256 : 0) &&
                   state.x[0] == kDarwinErrnoEfault && host.creates == creates,
               "bad symlink target memory cannot create a name");
        expect(call(number, path, at ? 7 : end, at ? end : 0) && state.x[0] == kDarwinErrnoEfault &&
                   host.creates == creates, "bad symlink destination memory cannot create a name");
        host.creation_error = 17;
        expect(call(number, path, at ? 7 : base + 256, at ? base + 256 : 0) && state.x[0] == 17 &&
                   (state.pstate & kA64PstateCarry) != 0, "symlink creation preserves EEXIST");
        host.creation_error = 0;
    }
    BareHost unsupported;
    for (const auto number : {kDarwinSysReadlink, kDarwinSysLstat64}) {
        state = {}; state.x[16] = number; state.x[0] = path; state.x[1] = base; state.x[2] = 6;
        expect(dispatch_darwin_syscall(state, vm, svc, unsupported) && state.x[0] == kDarwinErrnoEnosys,
               "unsupported symlink adapters report ENOSYS");
    }
    state = {}; state.x[16] = kDarwinSysSymlink; state.x[0] = path; state.x[1] = base + 256;
    expect(dispatch_darwin_syscall(state, vm, svc, unsupported) && state.x[0] == kDarwinErrnoEnosys,
           "unsupported symlink creation reports ENOSYS");
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
