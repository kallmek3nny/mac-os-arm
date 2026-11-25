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
struct BareHost : macosarm::DarwinHostServices {
    macosarm::HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0, 9}; }
};
struct Host final : BareHost {
    unsigned paths{}, files{};
    std::string path;
    std::int32_t fd{};
    std::int64_t length{};
    std::uint32_t error{};
    macosarm::HostPathOperationResult resize_path(std::string_view p, std::int64_t n) override {
        ++paths; path = p; length = n; return {error};
    }
    macosarm::HostPathOperationResult resize_file(std::int32_t f, std::int64_t n) override {
        ++files; fd = f; length = n; return {error};
    }
};
}

int main() {
    using namespace macosarm;
    constexpr std::uint64_t base = 0x100000000ULL;
    constexpr auto page = GuestAddressSpace::kPageSize;
    constexpr auto path = base + page - 2, end = base + 2 * page;
    GuestAddressSpace vm;
    expect(static_cast<bool>(vm.map(base, 2 * page, Protection::read | Protection::write)), "resize path pages map");
    const std::array<std::byte, 3> name{std::byte{'/'}, std::byte{'f'}, std::byte{0}};
    expect(static_cast<bool>(vm.write(path, name)), "truncate path crosses mapping boundary");
    Host host;
    CpuState state;
    const ExecutionResult svc{StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none};
    const auto call = [&](std::uint64_t number, std::uint64_t value, std::uint64_t length) {
        state = {}; state.x[16] = number; state.x[0] = value; state.x[1] = length; state.pstate = kA64PstateCarry;
        return dispatch_darwin_syscall(state, vm, svc, host);
    };
    constexpr std::uint64_t large = (1ULL << 40) + 17;
    expect(call(kDarwinSysTruncate, path, large) && state.x[0] == 0 && host.path == "/f" &&
               host.length == static_cast<std::int64_t>(large) && (state.pstate & kA64PstateCarry) == 0,
           "truncate copies its pathname and preserves the full off_t");
    expect(call(kDarwinSysFtruncate, (1ULL << 40) | 7, large) && state.x[0] == 0 && host.fd == 7 &&
               host.length == static_cast<std::int64_t>(large), "ftruncate consumes a low fd word and full off_t");
    const auto paths = host.paths, files = host.files;
    for (const auto number : {kDarwinSysTruncate, kDarwinSysFtruncate}) {
        expect(call(number, std::numeric_limits<std::uint64_t>::max(), std::numeric_limits<std::uint64_t>::max()) &&
                   state.x[0] == kDarwinErrnoEinval && host.paths == paths && host.files == files,
               "negative lengths precede bad path/descriptor validation");
    }
    expect(call(kDarwinSysTruncate, end, 0) && state.x[0] == kDarwinErrnoEfault && host.paths == paths,
           "bad truncate pathname never reaches the host");
    expect(call(kDarwinSysFtruncate, 0xffffffffU, 0) && state.x[0] == kDarwinErrnoEbadf && host.files == files,
           "negative resize descriptor never reaches the host");
    expect(call(kDarwinSysFtruncate, 7, 0) && state.x[0] == 0 && host.length == 0,
           "zero-length truncation is a real host operation");
    for (const auto error : {13U, 27U, 28U}) {
        host.error = error;
        expect(call(kDarwinSysTruncate, path, 42) && state.x[0] == error && (state.pstate & kA64PstateCarry) != 0,
               "truncate preserves access, file-size and storage errors");
    }
    BareHost unsupported;
    for (const auto number : {kDarwinSysTruncate, kDarwinSysFtruncate}) {
        state = {}; state.x[16] = number; state.x[0] = number == kDarwinSysTruncate ? path : 7;
        expect(dispatch_darwin_syscall(state, vm, svc, unsupported) &&
                   state.x[0] == (number == kDarwinSysTruncate ? kDarwinErrnoEnosys : kDarwinErrnoEbadf),
               "default resize services fail explicitly");
    }
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
