#include "macosarm/darwin_syscall.hpp"

#include <algorithm>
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
std::uint64_t word(std::span<const std::byte> bytes, std::size_t at, std::size_t count) {
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < count; ++i) value |= std::to_integer<std::uint64_t>(bytes[at + i]) << (8 * i);
    return value;
}
struct Host final : macosarm::DarwinHostServices {
    unsigned calls{};
    std::size_t capacity{};
    macosarm::HostDirectoryReadResult result{{{0x123456789ULL, 11, 8, "alpha"}, {9, 12, 4, "sub"}}, 10, true, 0};
    macosarm::HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0, 9}; }
    macosarm::HostDescriptorFlagsResult descriptor_flags(std::int32_t fd) override {
        return {false, fd == 7 ? macosarm::kDarwinOpenWriteOnly : 0U, fd >= 5 && fd <= 7 ? 0U : 9U};
    }
    macosarm::HostStatResult file_status(std::int32_t fd) override {
        macosarm::HostFileStatus status;
        status.mode = fd == 6 ? macosarm::kDarwinModeRegular : macosarm::kDarwinModeDirectory;
        return {status, 0};
    }
    macosarm::HostDirectoryReadResult directory_entries(std::int32_t, std::size_t limit) override {
        ++calls;
        capacity = limit;
        return result;
    }
    std::int64_t cursor{};
    macosarm::HostDirectoryReadResult peek_directory_entries(std::int32_t, std::size_t) override {
        auto batch = result;
        batch.base_offset = cursor;
        std::erase_if(batch.entries, [&](const auto& entry) { return entry.seek_offset <= static_cast<std::uint64_t>(cursor); });
        return batch;
    }
    macosarm::HostSetOffsetResult set_offset(std::int32_t, std::int64_t offset) override {
        cursor = offset;
        return {};
    }
    macosarm::HostStatResult path_status_at(std::int32_t fd, std::string_view name, std::uint32_t flags) override {
        using namespace macosarm;
        expect(fd == 5 && flags == kDarwinAtSymlinkNofollow, "bulk metadata lookup is directory relative and never follows the leaf");
        HostFileStatus status{};
        status.mode = name == "sub" ? kDarwinModeDirectory : kDarwinModeRegular;
        status.inode = name == "sub" ? 9 : 0x123456789ULL;
        status.link_count = 3;
        status.size = 0x100000073LL;
        return {status, name == "gone" ? kDarwinErrnoEnoent : 0U};
    }
};
}

int main() {
    using namespace macosarm;
    constexpr std::uint64_t base = 0x100000000ULL;
    constexpr std::size_t mapped_size = kDarwinDirectoryReadLimit + GuestAddressSpace::kPageSize;
    constexpr std::uint64_t position = base + mapped_size - 8;
    GuestAddressSpace vm;
    expect(static_cast<bool>(vm.map(base, mapped_size, Protection::read | Protection::write)), "directory output maps");
    std::vector<std::byte> poison(mapped_size, std::byte{0xa5});
    const auto reset = [&]() { expect(static_cast<bool>(vm.write(base, poison)), "directory canary loads"); };
    Host host;
    CpuState state;
    const ExecutionResult svc{StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none};
    const auto call = [&](std::uint64_t fd, std::uint64_t address, std::uint64_t size, std::uint64_t pos) {
        state = {};
        state.x[16] = kDarwinSysGetdirentries64;
        state.x[0] = fd; state.x[1] = address; state.x[2] = size; state.x[3] = pos;
        return dispatch_darwin_syscall(state, vm, svc, host);
    };
    reset();
    expect(call((1ULL << 40) | 5, base, 1024, position) && state.x[0] == 64 && host.capacity == 1020 &&
               (state.pstate & kA64PstateCarry) == 0, "getdirentries64 reserves the extended footer and returns record bytes");
    std::array<std::byte, 1024> output{};
    expect(static_cast<bool>(vm.read(base, output)), "directory records read");
    expect(word(output, 0, 8) == 0x123456789ULL && word(output, 8, 8) == 11 && word(output, 16, 2) == 32 &&
               word(output, 18, 2) == 5 && word(output, 20, 1) == 8 && output[21] == std::byte{'a'} &&
               output[25] == std::byte{'a'} && word(output, 26, 6) == 0,
           "Darwin direntry fields, NUL and alignment padding are encoded explicitly");
    expect(word(output, 32, 8) == 9 && word(output, 52, 1) == 4 && word(output, 1020, 4) == 1,
           "second entry and EOF footer are present");
    expect(std::all_of(output.begin() + 64, output.begin() + 1020, [](auto byte) { return byte == std::byte{0xa5}; }),
           "unused directory buffer bytes are untouched");
    std::array<std::byte, 8> offset{};
    expect(vm.read(position, offset) && word(offset, 0, 8) == 10, "basep receives the starting directory cookie");

    reset();
    host.result.end_of_directory = false;
    expect(call(5, base, 512, position) && state.x[0] == 64 && host.capacity == 512,
           "small buffers carry records without an extended footer");
    expect(vm.read(base, output) && output[508] == std::byte{0xa5}, "legacy-size buffer tail remains untouched");
    reset();
    const std::size_t large_size = kDarwinDirectoryReadLimit + 4096;
    expect(call(5, base, large_size, position) && state.x[0] == 64 && host.capacity == kDarwinDirectoryReadLimit,
           "directory reads use bounded staging for large requests");
    std::array<std::byte, 4> footer{};
    expect(vm.read(base + large_size - 4, footer) && word(footer, 0, 4) == 0,
           "extended footer stays at the caller's original buffer end after clamping");
    const auto calls = host.calls;
    expect(call(5, base, 1024, 0) && state.x[0] == kDarwinErrnoEfault && host.calls == calls,
           "bad basep cannot consume directory entries");
    expect(call(5, 0, 1024, position) && state.x[0] == kDarwinErrnoEfault && host.calls == calls,
           "bad record buffer cannot consume directory entries");
    expect(call(5, base, std::numeric_limits<std::uint64_t>::max(), position) &&
               state.x[0] == kDarwinErrnoEfault && host.calls == calls, "footer address arithmetic cannot wrap");
    expect(call(99, 0, 1024, 0) && state.x[0] == kDarwinErrnoEbadf && host.calls == calls,
           "invalid descriptor is reported before output faults");
    expect(call(6, 0, 1024, 0) && state.x[0] == kDarwinErrnoEinval && host.calls == calls,
           "non-directory vnode reports XNU EINVAL");
    expect(call(7, base, 1024, position) && state.x[0] == kDarwinErrnoEbadf && host.calls == calls,
           "descriptor must be open for reading");

    const auto valid = host.result;
    for (unsigned invalid = 0; invalid < 7; ++invalid) {
        reset();
        host.result = valid;
        if (invalid == 0) host.result.entries[0].name = "bad/name";
        if (invalid == 1) host.result.entries[0].name = std::string("a\0b", 3);
        if (invalid == 2) host.result.entries[0].name.assign(1024, 'x');
        if (invalid == 3) host.result.entries[0].type = 255;
        if (invalid == 4) host.result.base_offset = -1;
        if (invalid == 5) host.result.entries.clear(); // Empty non-EOF success is invalid.
        const auto size = invalid == 6 ? 32U : 1024U;
        expect(call(5, base, size, position).error == SyscallDispatchError::host_contract_violation,
               "malformed adapter records are rejected before copyout");
        std::array<std::byte, 1> first{};
        expect(vm.read(base, first) && first[0] == std::byte{0xa5}, "contract failure preserves output memory");
    }
    reset();
    host.result = {{}, 19, true, 0};
    expect(call(5, base, 1024, position) && state.x[0] == 0 && vm.read(base + 1020, footer) && word(footer, 0, 4) == 1 &&
               vm.read(position, offset) && word(offset, 0, 8) == 19, "EOF returns zero with a cookie and EOF hint");
    host.result = {{{1, 1, 4, "."}, {1, 2, 4, ".."}, {0x123456789ULL, 3, 8, "alpha"},
                    {9, 4, 4, "sub"}, {10, 5, 8, "gone"}}, 0, true, 0};
    constexpr auto common = kDarwinAttrCmnReturned | kDarwinAttrCmnName | kDarwinAttrCmnError |
                            kDarwinAttrCmnObjtype | kDarwinAttrCmnFileid;
    constexpr auto file = kDarwinAttrFileLinkcount | kDarwinAttrFileDatalength;
    const auto bulk = [&](std::uint64_t fd, std::uint64_t target, std::uint64_t size, std::uint32_t fields) {
        std::array<std::byte, 24> request{};
        request[0] = std::byte{5};
        for (unsigned i = 0; i < 4; ++i) {
            request[4 + i] = std::byte(fields >> (8 * i));
            request[16 + i] = std::byte(file >> (8 * i));
        }
        expect(static_cast<bool>(vm.write(base + 4096, request)), "bulk attribute request loads");
        state = {};
        state.x[16] = 461; state.x[0] = fd; state.x[1] = base + 4096;
        state.x[2] = target; state.x[3] = size; state.x[4] = kDarwinFsoptPackInvalid;
        return dispatch_darwin_syscall(state, vm, svc, host);
    };
    reset();
    expect(bulk(6, 0, 512, common) && state.x[0] == kDarwinErrnoEnotdir &&
               bulk(5, base, 512, common & ~kDarwinAttrCmnName) && state.x[0] == kDarwinErrnoEinval &&
               bulk(5, base, 67, common) && state.x[0] == kDarwinErrnoErange && (state.pstate & kA64PstateCarry) &&
               bulk(5, position, 512, common) && state.x[0] == kDarwinErrnoEfault && !host.cursor &&
               vm.read(base, output) && output[0] == std::byte{0xa5}, "bulk errors preserve cursor and output");
    expect(bulk(5, base, 72, common) && state.x[0] == 1 && !(state.pstate & kA64PstateCarry) && host.cursor == 3 &&
               vm.read(base, output) && word(output, 0, 4) == 72 && word(output, 4, 4) == common &&
               word(output, 16, 4) == file && word(output, 28, 4) == 32 && word(output, 32, 4) == 6 &&
               word(output, 36, 4) == 1 && word(output, 40, 8) == 0x123456789ULL && word(output, 48, 4) == 3 &&
               word(output, 52, 8) == 0x100000073ULL && output[60] == std::byte{'a'} && word(output, 65, 7) == 0 &&
               output[72] == std::byte{0xa5}, "bulk file attributes preserve 64-bit values, relative name and padding");
    expect(bulk(5, base, 512, common) && state.x[0] == 2 && host.cursor == 5 && vm.read(base, output) &&
               word(output, 0, 4) == 56 && !word(output, 16, 4) && word(output, 36, 4) == 2 &&
               output[48] == std::byte{'s'} && word(output, 56 + 24, 4) == kDarwinErrnoEnoent &&
               word(output, 56 + 4, 4) == (kDarwinAttrCmnReturned | kDarwinAttrCmnName | kDarwinAttrCmnError) &&
               bulk(5, base, 512, common) && state.x[0] == 0, "bulk listing resumes at the directory, reports a disappeared leaf and reaches EOF");
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
