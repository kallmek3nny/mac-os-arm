#include "macosarm/darwin_syscall.hpp"

#include <array>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <string>

namespace {
int failures = 0;
void expect(bool value, const char* label) {
    if (!value) { std::cerr << "FAIL: " << label << '\n'; ++failures; }
}
struct Host final : macosarm::DarwinHostServices {
    unsigned opens{}, stats{}, fd_stats{}, reads{}, mkdirs{}, unlinks{}, renames{};
    std::int32_t fd{}, tofd{};
    std::string path, destination;
    std::uint32_t flags{}, mode{}, error{};
    std::int32_t opened{12};
    macosarm::HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0, 9}; }
    macosarm::HostOpenResult open_file_at(std::int32_t d, std::string_view p, std::uint32_t f, std::uint32_t m) override {
        ++opens; fd = d; path = p; flags = f; mode = m; return {opened, error};
    }
    macosarm::HostStatResult status() const {
        macosarm::HostFileStatus s{};
        s.mode = macosarm::kDarwinModeRegular | 0600;
        s.inode = 0x123456789abcdef0ULL;
        s.size = 17;
        return {s, error};
    }
    macosarm::HostStatResult path_status_at(std::int32_t d, std::string_view p, std::uint32_t f) override {
        ++stats; fd = d; path = p; flags = f; return status();
    }
    macosarm::HostStatResult file_status(std::int32_t d) override { ++fd_stats; fd = d; return status(); }
    macosarm::HostReadlinkResult read_link_at(std::int32_t d, std::string_view p) override {
        ++reads; fd = d; path = p; return {"target", error};
    }
    macosarm::HostPathOperationResult make_directory_at(std::int32_t d, std::string_view p, std::uint32_t m) override {
        ++mkdirs; fd = d; path = p; mode = m; return {error};
    }
    macosarm::HostPathOperationResult remove_file_at(std::int32_t d, std::string_view p, std::uint32_t f) override {
        ++unlinks; fd = d; path = p; flags = f; return {error};
    }
    macosarm::HostPathOperationResult rename_path_at(std::int32_t a, std::string_view p, std::int32_t b, std::string_view q) override {
        ++renames; fd = a; path = p; tofd = b; destination = q; return {error};
    }
};
struct CwdHost final : macosarm::DarwinHostServices {
    unsigned calls{};
    macosarm::HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0, 9}; }
    macosarm::HostOpenResult open_file(std::string_view, std::uint32_t, std::uint32_t) override { ++calls; return {7, 0}; }
};
}

int main() {
    using namespace macosarm;
    constexpr std::uint64_t base = 0x100000000ULL, high = 1ULL << 40;
    constexpr auto page = GuestAddressSpace::kPageSize;
    constexpr auto path = base + page - 3, second = base + 128, end = base + page * 2;
    GuestAddressSpace vm;
    expect(static_cast<bool>(vm.map(base, page * 2, Protection::read | Protection::write)), "at ABI pages map");
    const std::array<std::byte, 6> name{std::byte{'t'}, std::byte{'h'}, std::byte{'i'}, std::byte{'n'}, std::byte{'g'}, std::byte{0}};
    const std::array<std::byte, 5> target{std::byte{'n'}, std::byte{'e'}, std::byte{'x'}, std::byte{'t'}, std::byte{0}};
    expect(vm.write(path, name) && vm.write(second, target), "independent at pathnames load");
    Host host;
    CpuState state;
    const ExecutionResult svc{StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none};
    const auto call = [&](std::uint64_t number, std::uint64_t a, std::uint64_t b, std::uint64_t c = 0, std::uint64_t d = 0) {
        state = {}; state.x[16] = number;
        state.x[0] = a; state.x[1] = b; state.x[2] = c; state.x[3] = d;
        state.pstate = kA64PstateCarry;
        return dispatch_darwin_syscall(state, vm, svc, host);
    };
    for (const auto number : {kDarwinSysOpenat, kDarwinSysOpenatNocancel}) {
        expect(call(number, high | 0xfffffffeU, path, high | 0x202, high | 0640) && state.x[0] == 12 &&
                   host.fd == kDarwinAtFdcwd && host.path == "thing" && host.flags == 0x202 && host.mode == 0640 &&
                   (state.pstate & kA64PstateCarry) == 0, "openat aliases consume signed fd and low flags/mode words");
        const auto calls = host.opens;
        expect(call(number, 0xffffffffU, end) && state.x[0] == kDarwinErrnoEfault && host.opens == calls,
               "openat copies the path before consulting its directory adapter");
    }
    host.opened = -1;
    expect(call(kDarwinSysOpenat, 3, path).error == SyscallDispatchError::host_contract_violation,
           "openat rejects a successful negative descriptor");
    host.opened = 12;
    host.error = kDarwinErrnoEnoent;
    expect(call(kDarwinSysOpenat, 3, path) && state.x[0] == host.error && (state.pstate & kA64PstateCarry) != 0,
           "openat preserves adapter errors");
    host.error = 0;
    expect(call(kDarwinSysMkdirat, high | 27, path, high | 0750) && state.x[0] == 0 &&
               host.mkdirs == 1 && host.fd == 27 && host.mode == 0750, "mkdirat decodes directory and permission arguments");
    expect(call(kDarwinSysUnlinkat, high | 28, path, high | kDarwinAtRemovedir) && state.x[0] == 0 &&
               host.unlinks == 1 && host.fd == 28 && host.flags == kDarwinAtRemovedir,
           "unlinkat forwards the directory-removal flag");
    const auto unlinks = host.unlinks;
    expect(call(kDarwinSysUnlinkat, 0xffffffffU, end, 1) && state.x[0] == kDarwinErrnoEinval && host.unlinks == unlinks,
           "unlinkat rejects unsupported flags before path access");
    expect(call(kDarwinSysRenameat, high | 29, path, high | 0xfffffffeU, second) && state.x[0] == 0 &&
               host.renames == 1 && host.fd == 29 && host.tofd == kDarwinAtFdcwd &&
               host.path == "thing" && host.destination == "next", "renameat decodes both directory/path pairs");
    for (const bool first : {false, true}) {
        const auto renames = host.renames;
        expect(call(kDarwinSysRenameat, 3, first ? end : path, 4, first ? second : end) &&
                   state.x[0] == kDarwinErrnoEfault && host.renames == renames,
               "either renameat path fault prevents the host mutation");
    }
    expect(call(kDarwinSysFstatat64, high | 30, path, base + 512, high | kDarwinAtSymlinkNofollow) &&
               state.x[0] == 0 && host.stats == 1 && host.fd == 30 && host.flags == kDarwinAtSymlinkNofollow,
           "fstatat64 forwards no-follow metadata lookup with a signed low fd");
    std::array<std::byte, kDarwinStat64Size> at_record{}, fd_record{};
    expect(static_cast<bool>(vm.read(base + 512, at_record)), "at stat wire record is readable");
    expect(call(kDarwinSysFstatat64, 31, end, base + 768, kDarwinAtFdonly) && state.x[0] == 0 &&
               host.fd_stats == 1 && host.fd == 31 && host.stats == 1 && vm.read(base + 768, fd_record) &&
               fd_record == at_record, "AT_FDONLY ignores the pathname and uses the shared stat64 codec");
    expect(call(kDarwinSysFstatat64, 0xfffffffeU, path, base, kDarwinAtFdonly) && state.x[0] == kDarwinErrnoEbadf,
           "AT_FDONLY requires a real nonnegative descriptor");
    const auto stats = host.stats;
    expect(call(kDarwinSysFstatat64, 0xffffffffU, end, 0, 1) && state.x[0] == kDarwinErrnoEinval && host.stats == stats,
           "fstatat64 rejects unsupported flags before pathname or output access");
    expect(call(kDarwinSysReadlinkat, high | 32, path, end - 6, 0x7fffffff) && state.x[0] == 6 && host.fd == 32,
           "readlinkat copies only the short target at the output boundary");
    const auto reads = host.reads;
    expect(call(kDarwinSysReadlinkat, 0xffffffffU, end, 0, high | 6) && state.x[0] == kDarwinErrnoEinval && host.reads == reads,
           "readlinkat validates the entire 64-bit size before path access");
    expect(call(kDarwinSysReadlinkat, 32, path, std::numeric_limits<std::uint64_t>::max(), 0) && state.x[0] == 0 &&
               host.reads == reads + 1, "readlinkat zero count performs lookup without output access");
    CwdHost cwd;
    expect(cwd.open_file_at(kDarwinAtFdcwd, "relative", 0, 0).descriptor == 7 &&
               cwd.open_file_at(-99, "/absolute", 0, 0).descriptor == 7 && cwd.calls == 2,
           "CWD-only adapters inherit valid absolute and AT_FDCWD open behavior");
    expect(cwd.open_file_at(3, "relative", 0, 0).error == kDarwinErrnoEnosys && cwd.calls == 2,
           "CWD-only fallback never fabricates directory descriptor support");
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
