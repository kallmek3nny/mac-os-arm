#include "macosarm/darwin_syscall.hpp"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <memory>

namespace {
int failures = 0;
void expect(bool value, const char* label) {
    if (!value) { std::cerr << "FAIL: " << label << '\n'; ++failures; }
}
struct Host final : macosarm::DarwinHostServices {
    macosarm::HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0, 9}; }
};
struct Backing final : macosarm::MemoryBacking {
    mutable unsigned reads{};
    unsigned writes{}, syncs{};
    macosarm::VmResult probe(std::uint64_t, std::uint64_t, bool) const noexcept override { return {}; }
    macosarm::VmResult read(std::uint64_t offset, std::span<std::byte> out) const noexcept override {
        ++reads;
        std::fill(out.begin(), out.end(), std::byte(offset / macosarm::GuestAddressSpace::kPageSize));
        return {};
    }
    macosarm::VmResult write(std::uint64_t, std::span<const std::byte>) noexcept override { ++writes; return {}; }
    macosarm::VmResult sync(std::uint64_t, std::uint64_t, bool, bool) noexcept override { ++syncs; return {}; }
};
}

int main() {
    using namespace macosarm;
    constexpr auto page = GuestAddressSpace::kPageSize;
    constexpr auto rw = Protection::read | Protection::write;
    constexpr std::uint64_t base = 0x600000000ULL, output = 0x800000000ULL, files = 0x900000000ULL;
    GuestAddressSpace vm;
    Host host;
    CpuState state;
    const auto call = [&](std::uint64_t number, std::uint64_t address, std::uint64_t size, std::uint64_t arg,
                          std::uint32_t error = 0) {
        state = {}; state.x[16] = number; state.x[0] = address; state.x[1] = size; state.x[2] = arg;
        const auto result = dispatch_darwin_syscall(state, vm,
            {StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none}, host);
        return result && state.x[0] == error && ((state.pstate & kA64PstateCarry) != 0) == (error != 0);
    };
    const auto advise = [&](std::uint64_t address, std::uint64_t size, std::uint64_t advice, std::uint32_t error = 0) {
        return call(kDarwinSysMadvise, address, size, advice, error);
    };
    const std::array<std::byte, 1> marker{std::byte{0xa7}};
    std::array<std::byte, 1> byte{};
    std::array<std::byte, 6> vector{};
    expect(vm.map(base, 6 * page, rw) && vm.map(output, page, rw) &&
               vm.load_bytes(base, marker) && vm.load_bytes(base + page, marker) &&
               vm.load_bytes(base + 2 * page, marker) && vm.load_bytes(base + 4 * page, marker),
           "advice fixture has clean resident pages and sparse zero pages");
    const auto owner = vm.allocation_id_at(base);
    expect(call(kDarwinSysMincore, base, 6 * page, output) && vm.read(output, vector) &&
               vector == std::array<std::byte, 6>{std::byte{0x81}, std::byte{0x81}, std::byte{0x81},
                                                std::byte{0x80}, std::byte{0x81}, std::byte{0x80}} &&
               !vm.page_status(base).referenced && !vm.page_status(base).modified,
           "mincore reports resident local pages without faulting or referencing the queried pages");
    vector.fill(std::byte{0xff});
    expect(vm.read(base, byte) && vm.write(base + page, marker) && vm.write(output, vector) &&
               call(kDarwinSysMincore, base + page - 1, 2, output) && vm.read(output, vector) &&
               vector[0] == std::byte{0x83} && vector[1] == std::byte{0x87} && vector[2] == std::byte{0xff},
           "unaligned queries cover both pages and distinguish references from guest writes");
    const auto generation = vm.code_generation();
    expect(advise(base + page + 1, page, (1ULL << 40) | kDarwinMadvRandom) && vm.mappings().size() == 4 &&
               vm.mappings()[1].base == base + page && vm.mappings()[1].size == 2 * page &&
               vm.mappings()[1].access_pattern == AccessPattern::random && vm.allocation_id_at(base + 2 * page) == owner &&
               vm.code_generation() == generation, "advice uses the low int word, rounds both ends and retains allocation ownership");
    expect(advise(base + page + 1, page, kDarwinMadvFree) && !vm.page_status(base + page).resident &&
               !vm.page_status(base + 2 * page).resident && vm.read(base + page, byte) && byte[0] == std::byte{0} &&
               vm.page_status(base).resident && vm.page_status(base + 4 * page).resident &&
               vm.allocation_id_at(base + 2 * page) == owner,
           "MADV_FREE discards full rounded pages while retaining neighbors and virtual ownership");
    expect(advise(base, page, kDarwinMadvDontNeed) && !vm.page_status(base).referenced &&
               vm.read(base, byte) && byte == marker, "MADV_DONTNEED makes pages cold without discarding their contents");
    expect(vm.write(base + 4 * page, marker) && call(kDarwinSysMsync, base + 4 * page, page, kDarwinMsDeactivate) &&
               vm.page_status(base + 4 * page).resident && !vm.page_status(base + 4 * page).referenced &&
               vm.page_status(base + 4 * page).modified, "MS_DEACTIVATE retains dirty pages and clears the modeled reference state");
    expect(advise(base, page, kDarwinMadvFreeReusable) && !vm.page_status(base).resident &&
               advise(base, page, kDarwinMadvFreeReuse) && advise(base, page, kDarwinMadvCanReuse) && vm.write(base, marker),
           "allocator reusable/reuse/can-reuse sequence permits rematerializing reclaimed pages");
    expect(vm.load_bytes(base + 3 * page, marker) && vm.protect_range(base + 4 * page, page, Protection::read) &&
               advise(base + 3 * page, 2 * page, kDarwinMadvFreeReusable, kDarwinErrnoEperm) &&
               vm.page_status(base + 3 * page).resident && vm.page_status(base + 4 * page).resident,
           "reusable advice rejects a later nonwritable fragment before reclaiming a prefix");
    expect(advise(base + 3 * page, 3 * page, kDarwinMadvZero, kDarwinErrnoEperm) &&
               vm.read(base + 3 * page, byte) && byte == marker && vm.protect_range(base + 4 * page, page, rw),
           "zero advice preflights write permission across the complete range");
    const auto resident = vm.resident_page_count();
    expect(advise(base + 3 * page, 3 * page, kDarwinMadvZero) && vm.resident_page_count() == resident &&
               vm.read(base + 3 * page, byte) && byte[0] == std::byte{0} && !vm.page_status(base + 5 * page).resident,
           "MADV_ZERO clears resident bytes without allocating missing pages");
    expect(vm.protect_range(base + 4 * page, page, Protection::none) &&
               advise(base + 4 * page, page, kDarwinMadvFree) && !vm.page_status(base + 4 * page).resident &&
               call(kDarwinSysMincore, base + 4 * page, page, output), "free and residency queries do not require guest read permission");
    expect(vm.unmap_range(base + 2 * page, page) && advise(base, 6 * page, kDarwinMadvFree, kDarwinErrnoEinval) &&
               call(kDarwinSysMsync, base, 6 * page, kDarwinMsKillPages, kDarwinErrnoEnomem) && vm.page_status(base).resident,
           "advice and msync report their different hole errors without discarding valid prefixes");
    expect(call(kDarwinSysMincore, base + 2 * page, page, output) && vm.read(output, byte) && byte[0] == std::byte{0x80},
           "current XNU mincore encodes an unmapped page as an empty anonymous disposition");
    expect(call(kDarwinSysMsync, base, page, kDarwinMsKillPages | kDarwinMsInvalidate | kDarwinMsSync) &&
               !vm.page_status(base).resident, "MS_KILLPAGES takes precedence over writeback and invalidate flags");

    auto backing = std::make_shared<Backing>();
    expect(vm.map(files, page, rw) && vm.load_bytes(files, marker) &&
               vm.map(files + page, page, rw, rw, true, MappingSource::file_snapshot) &&
               vm.load_bytes(files + page, marker) &&
               vm.map_backed(files + 2 * page, 3 * page, rw, rw, backing, page), "file advice fixture maps snapshots and live offsets");
    expect(advise(files, 2 * page, kDarwinMadvZero, kDarwinErrnoEnotsup) && vm.read(files, byte) && byte == marker &&
               advise(files + 2 * page, page, kDarwinMadvZero, kDarwinErrnoEperm),
           "zeroing refuses copy-backed snapshots and external files without touching an anonymous prefix");
    expect(advise(files, 5 * page, kDarwinMadvFree) && !vm.page_status(files).resident &&
               vm.page_status(files + page).resident && vm.page_status(files + page).copied &&
               advise(files + page, 4 * page, kDarwinMadvFreeReusable),
           "reclamation preserves copied file data and external backing");
    expect(call(kDarwinSysMincore, files + page, 5 * page, output) && vm.read(output, vector) &&
               vector[0] == std::byte{0xc1} && vector[1] == std::byte{0} && vector[4] == std::byte{0x80} &&
               backing->reads == 0 && backing->writes == 0 && backing->syncs == 0,
           "snapshot/live/hole residency distinctions require no external file I/O");
    expect(advise(files + 3 * page, page, kDarwinMadvSequential) &&
               vm.read(files + 4 * page, byte) && byte[0] == std::byte{3} &&
               vm.protect_range(files + page, page, Protection::read) &&
               advise(files + page, page, kDarwinMadvFree) && vm.page_status(files + page).copied,
           "access-pattern and protection splits preserve live offsets and snapshot identity");
    for (const auto advice : {kDarwinMadvNormal, kDarwinMadvRandom, kDarwinMadvSequential, kDarwinMadvWillNeed,
                             kDarwinMadvDontNeed, kDarwinMadvFree, kDarwinMadvFreeReusable, kDarwinMadvFreeReuse,
                             kDarwinMadvCanReuse, kDarwinMadvZero}) {
        expect(advise(std::numeric_limits<std::uint64_t>::max(), 0, advice), "known empty advice bypasses address and permission checks");
    }
    expect(advise(base, 0, 0xffffffffU, kDarwinErrnoEinval) &&
               advise(base, page, kDarwinMadvPageout, kDarwinErrnoEnotsup) &&
               advise(base, page, kDarwinMadvZeroWiredPages, kDarwinErrnoEnotsup), "unknown, debug-pageout and wired-zero advice remain explicit errors");
    expect(advise(1, 1, kDarwinMadvFree, kDarwinErrnoEinval) &&
               advise(1, 1, kDarwinMadvFreeReusable, kDarwinErrnoEinval) &&
               advise(base, std::numeric_limits<std::uint64_t>::max(), kDarwinMadvFree, kDarwinErrnoEinval),
           "ARM64 page-zero reclaim and overflowing ranges are rejected");
    expect(call(kDarwinSysMincore, std::numeric_limits<std::uint64_t>::max(), 0, std::numeric_limits<std::uint64_t>::max()) &&
               call(kDarwinSysMincore, base, page, output + page, kDarwinErrnoEfault) &&
               call(kDarwinSysMincore, base, (kDarwinMincoreMaxPages + 1) * page, output, kDarwinErrnoEnomem) &&
               call(kDarwinSysMincore, std::numeric_limits<std::uint64_t>::max() - 1, 1, output, kDarwinErrnoEinval),
           "mincore handles empty queries, copyout faults, bounded work and end-rounding overflow");
    expect(vm.protect_range(output, page, Protection::read) &&
               call(kDarwinSysMincore, files, page, output, kDarwinErrnoEfault), "mincore requires writable output memory");
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
