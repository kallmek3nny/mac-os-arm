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
    unsigned accesses{}, lookups{}, path_updates{}, fd_updates{};
    std::uint32_t mode{}, flags{}, lookup_error{}, update_error{};
    std::int32_t fd{};
    std::string path, events;
    macosarm::HostFileTimeUpdate update;
    macosarm::HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0, 9}; }
    macosarm::HostPathOperationResult check_access(std::string_view p, std::uint32_t m, std::uint32_t f) override {
        ++accesses; path = p; mode = m; flags = f; return {update_error};
    }
    macosarm::HostPathOperationResult check_access_at(std::int32_t d, std::string_view p, std::uint32_t m, std::uint32_t f) override {
        fd = d; return check_access(p, m, f);
    }
    macosarm::HostStatResult path_status(std::string_view p) override {
        ++lookups; path = p; events += 'L';
        macosarm::HostFileStatus status{};
        status.mode = macosarm::kDarwinModeRegular | 0600;
        return {status, lookup_error};
    }
    macosarm::HostPathOperationResult set_path_times(std::string_view p, const macosarm::HostFileTimeUpdate& t) override {
        ++path_updates; path = p; update = t; events += 'P'; return {update_error};
    }
    macosarm::HostPathOperationResult set_file_times(std::int32_t d, const macosarm::HostFileTimeUpdate& t) override {
        ++fd_updates; fd = d; update = t; events += 'F'; return {d == 99 ? macosarm::kDarwinErrnoEbadf : update_error};
    }
};
struct CwdHost final : macosarm::DarwinHostServices {
    unsigned calls{};
    std::uint32_t flags{};
    macosarm::HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0, 9}; }
    macosarm::HostPathOperationResult check_access(std::string_view, std::uint32_t, std::uint32_t f) override {
        ++calls; flags = f; return {};
    }
};
}

int main() {
    using namespace macosarm;
    constexpr std::uint64_t base = 0x100000000ULL, high = 1ULL << 40;
    constexpr auto page = GuestAddressSpace::kPageSize;
    constexpr auto name = base + 64, times = base + page - 16, end = base + 2 * page;
    GuestAddressSpace vm;
    const std::array<std::byte, 5> path{std::byte{'f'}, std::byte{'i'}, std::byte{'l'}, std::byte{'e'}, std::byte{0}};
    expect(vm.map(base, 2 * page, Protection::read | Protection::write) && vm.write(name, path) &&
               vm.protect_range(base, page, Protection::read), "metadata inputs span readable mapping fragments");
    std::array<std::byte, 32> record;
    const auto stamp = [&](std::int64_t atime, std::int32_t ausec, std::int64_t mtime, std::int32_t musec) {
        record.fill(std::byte{0xfe});
        const auto put = [&](std::size_t at, std::uint64_t value, unsigned width) {
            for (unsigned i = 0; i < width; ++i) record[at + i] = std::byte((value >> (i * 8)) & 255);
        };
        put(0, static_cast<std::uint64_t>(atime), 8); put(8, static_cast<std::uint32_t>(ausec), 4);
        put(16, static_cast<std::uint64_t>(mtime), 8); put(24, static_cast<std::uint32_t>(musec), 4);
        return static_cast<bool>(vm.load_bytes(times, record));
    };
    expect(stamp(-123456789, 654321, 4294967307LL, 123456), "full-width timevals and nonzero padding load");
    Host host;
    CpuState state;
    const auto call = [&](std::uint64_t number, std::uint64_t a, std::uint64_t b,
                          std::uint64_t c = 0, std::uint64_t d = 0, std::uint32_t error = 0) {
        state = {}; state.x[16] = number; state.x[0] = a; state.x[1] = b; state.x[2] = c; state.x[3] = d;
        state.pstate = kA64PstateCarry;
        const auto result = dispatch_darwin_syscall(state, vm,
            {StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none}, host);
        return result && state.x[0] == error && ((state.pstate & kA64PstateCarry) != 0) == (error != 0);
    };
    expect(call(kDarwinSysUtimes, name, times) && host.events == "LP" && host.path == "file" &&
               !host.update.use_current_time && host.update.access_time.seconds == -123456789 &&
               host.update.access_time.nanoseconds == 654321000 && host.update.modification_time.seconds == 4294967307LL &&
               host.update.modification_time.nanoseconds == 123456000,
           "utimes resolves the path before decoding signed seconds and low microseconds, ignoring timeval padding");
    host.events.clear();
    expect(call(kDarwinSysFutimes, high | 7, times) && host.events == "F" && host.fd == 7,
           "futimes consumes the signed low descriptor word without pathname lookup");
    const auto updates = host.path_updates + host.fd_updates;
    host.lookup_error = kDarwinErrnoEnoent;
    expect(call(kDarwinSysUtimes, name, end, 0, 0, kDarwinErrnoEnoent) &&
               host.path_updates + host.fd_updates == updates, "missing pathname wins over an invalid utimes time buffer");
    host.lookup_error = 0;
    expect(call(kDarwinSysUtimes, name, end - 16, 0, 0, kDarwinErrnoEfault) &&
               call(kDarwinSysFutimes, std::numeric_limits<std::uint64_t>::max(), end, 0, 0, kDarwinErrnoEfault) &&
               call(kDarwinSysFutimes, std::numeric_limits<std::uint64_t>::max(), times, 0, 0, kDarwinErrnoEbadf) &&
               host.path_updates + host.fd_updates == updates,
           "complete timeval copyin precedes futimes fd validation and every timestamp mutation");
    const auto lookups = host.lookups;
    expect(call(kDarwinSysUtimes, end, times, 0, 0, kDarwinErrnoEfault) && host.lookups == lookups,
           "unreadable utimes path never reaches the host");
    for (const auto micros : {-1, 1000000, std::numeric_limits<std::int32_t>::max()}) {
        expect(stamp(1, 0, 2, micros) && call(kDarwinSysUtimes, name, times, 0, 0, kDarwinErrnoEinval) &&
                   call(kDarwinSysFutimes, 7, times, 0, 0, kDarwinErrnoEinval) &&
                   host.path_updates + host.fd_updates == updates, "non-normalized microseconds cannot reach native timestamp updates");
    }
    expect(stamp(std::numeric_limits<std::int64_t>::min(), 0, std::numeric_limits<std::int64_t>::max(), 999999) &&
               call(kDarwinSysFutimes, 7, times) && host.update.access_time.seconds == std::numeric_limits<std::int64_t>::min() &&
               host.update.modification_time.seconds == std::numeric_limits<std::int64_t>::max(),
           "native timestamp adapters receive the full signed seconds range to validate their own representation");
    expect(call(kDarwinSysUtimes, name, 0) && host.update.use_current_time &&
               call(kDarwinSysFutimes, 7, 0) && host.update.use_current_time,
           "null time buffers select native current-time semantics");
    host.update_error = kDarwinErrnoErofs;
    expect(call(kDarwinSysFutimes, 7, 0, 0, 0, kDarwinErrnoErofs) &&
               call(kDarwinSysUtimes, name, 0, 0, 0, kDarwinErrnoErofs), "timestamp adapter errors preserve Darwin errno and carry");
    host.update_error = 0;
    expect(call(kDarwinSysFutimes, 99, 0, 0, 0, kDarwinErrnoEbadf), "native descriptor lookup errors propagate");

    expect(call(kDarwinSysAccess, name, high | 5) && host.mode == 5 && host.flags == 0 && host.path == "file",
           "access consumes its low mode word and copies the bounded pathname");
    expect(call(kDarwinSysFaccessat, high | 0xfffffffeU, name, high | 4, high | kDarwinAtEaccess | kDarwinAtSymlinkNofollow) &&
               host.fd == kDarwinAtFdcwd && host.mode == 4 && host.flags == (kDarwinAtEaccess | kDarwinAtSymlinkNofollow),
           "faccessat decodes signed dirfd and low mode/flag words");
    expect(call(kDarwinSysFaccessat, 8, name, 0, kDarwinAtSymlinkNofollowAny) && host.flags == kDarwinAtSymlinkNofollowAny,
           "known no-follow-any policy reaches the path adapter");
    const auto accesses = host.accesses;
    expect(call(kDarwinSysFaccessat, -1ULL, end, 0, kDarwinAtSymlinkFollow, kDarwinErrnoEinval) &&
               call(kDarwinSysAccess, end, 4, 0, 0, kDarwinErrnoEfault) && host.accesses == accesses,
           "invalid access flags precede path copyin and path faults prevent host probes");
    std::array<std::byte, kDarwinMaxPathLength> long_path;
    long_path.fill(std::byte{'x'});
    expect(vm.load_bytes(base + 512, long_path) &&
               call(kDarwinSysAccess, base + 512, 0, 0, 0, kDarwinErrnoEnametoolong) && host.accesses == accesses,
           "access path copyin is bounded by Darwin MAXPATHLEN");
    host.update_error = kDarwinErrnoEacces;
    expect(call(kDarwinSysAccess, name, 2, 0, 0, kDarwinErrnoEacces), "access host authorization failures propagate");
    CwdHost cwd;
    expect(cwd.check_access_at(kDarwinAtFdcwd, "relative", 4, kDarwinAtEaccess) &&
               cwd.check_access_at(-99, "/absolute", 0, kDarwinAtSymlinkNofollow) && cwd.calls == 2 &&
               cwd.flags == kDarwinAtSymlinkNofollow && cwd.check_access_at(3, "relative", 0, 0).error == kDarwinErrnoEnosys,
           "CWD-only access adapters inherit absolute-path exceptions without fabricating directory support");
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
