#include "macosarm/darwin_syscall.hpp"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <memory>
#include <new>
#include <vector>

namespace {
int failures = 0;
void expect(bool value, const char* label) {
    if (!value) { std::cerr << "FAIL: " << label << '\n'; ++failures; }
}
struct Backing final : macosarm::MemoryBacking {
    std::vector<std::byte> data;
    std::uint64_t limit;
    mutable unsigned reads{};
    unsigned writes{}, syncs{};
    mutable std::uint64_t last_read{};
    std::uint64_t last_write{}, sync_offset{}, sync_size{};
    bool synchronous{}, invalidate{}, fail_sync{}, writable{true};
    explicit Backing(std::size_t size) : data(size), limit(size) {
        for (std::size_t i = 0; i < size; ++i) data[i] = std::byte(i / macosarm::GuestAddressSpace::kPageSize + 1);
    }
    macosarm::VmResult probe(std::uint64_t offset, std::uint64_t size, bool writing) const noexcept override {
        if (writing && !writable) return {macosarm::VmError::protection};
        return {offset > limit || size > limit - offset ? macosarm::VmError::backing_unavailable : macosarm::VmError::none};
    }
    macosarm::VmResult read(std::uint64_t offset, std::span<std::byte> out) const noexcept override {
        if (const auto result = probe(offset, out.size(), false); !result) return result;
        ++reads; last_read = offset;
        std::copy_n(data.data() + static_cast<std::size_t>(offset), out.size(), out.data());
        return {};
    }
    macosarm::VmResult write(std::uint64_t offset, std::span<const std::byte> bytes) noexcept override {
        if (const auto result = probe(offset, bytes.size(), true); !result) return result;
        ++writes; last_write = offset;
        std::copy(bytes.begin(), bytes.end(), data.data() + static_cast<std::size_t>(offset));
        return {};
    }
    macosarm::VmResult sync(std::uint64_t offset, std::uint64_t size, bool sync, bool discard) noexcept override {
        ++syncs; sync_offset = offset; sync_size = size; synchronous = sync; invalidate = discard;
        return {fail_sync ? macosarm::VmError::backing_unavailable : macosarm::VmError::none};
    }
};
struct Host final : macosarm::DarwinHostServices {
    std::shared_ptr<Backing> backing;
    unsigned factories{};
    std::uint32_t factory_error{};
    bool null_backing{}, throw_factory{};
    explicit Host(std::shared_ptr<Backing> value) : backing(std::move(value)) {}
    macosarm::HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0, 9}; }
    macosarm::HostDescriptorFlagsResult descriptor_flags(std::int32_t fd) override {
        return {false, fd == 7 ? macosarm::kDarwinOpenReadWrite : macosarm::kDarwinOpenReadOnly,
                fd == 7 || fd == 8 ? 0U : macosarm::kDarwinErrnoEbadf};
    }
    macosarm::HostStatResult file_status(std::int32_t) override {
        macosarm::HostFileStatus status{};
        status.mode = macosarm::kDarwinModeRegular | 0600;
        status.size = static_cast<std::int64_t>(backing->limit);
        return {status, 0};
    }
    macosarm::HostRandomAccessResult random_access_status(std::int32_t, bool) override { return {false, 0}; }
    macosarm::HostSharedMappingResult shared_file_mapping(std::int32_t) override {
        ++factories;
        if (throw_factory) throw std::bad_alloc{};
        return {null_backing ? nullptr : backing, factory_error};
    }
};
}

int main() {
    using namespace macosarm;
    constexpr auto page = GuestAddressSpace::kPageSize;
    constexpr auto rw = Protection::read | Protection::write;
    auto backing = std::make_shared<Backing>(8 * page);
    Host host(backing);
    GuestAddressSpace vm;
    CpuState state;
    const ExecutionResult svc{StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none};
    const auto call = [&](std::uint64_t number, std::uint64_t a, std::uint64_t b, std::uint64_t c = 0,
                          std::uint64_t d = 0, std::uint64_t e = 0, std::uint64_t f = 0) {
        state = {}; state.x[16] = number;
        state.x[0] = a; state.x[1] = b; state.x[2] = c; state.x[3] = d; state.x[4] = e; state.x[5] = f;
        state.pstate = kA64PstateCarry;
        return dispatch_darwin_syscall(state, vm, svc, host);
    };
    const auto map = [&](std::uint64_t length, std::uint64_t offset, std::uint64_t prot, std::uint64_t fd) {
        return call(kDarwinSysMmap, 0, length, prot, kDarwinMapShared | kDarwinMapUnix03, fd, offset);
    };
    expect(map(3 * page, page, 3, 7) && (state.pstate & kA64PstateCarry) == 0, "shared mapping retains host backing");
    const auto first = state.x[0];
    expect(map(2 * page, 2 * page, 3, 7) && (state.pstate & kA64PstateCarry) == 0, "overlapping shared view maps independently");
    const auto second = state.x[0];
    expect(backing->reads == 0 && backing->writes == 0 && vm.resident_page_count() == 0,
           "shared mmap does not fabricate an eager private copy");
    const std::array<std::byte, 1> marker{std::byte{0xee}};
    const std::array<std::byte, 2> pair{std::byte{0xa1}, std::byte{0xb2}};
    std::array<std::byte, 1> byte{};
    expect(vm.write(first + page + 7, marker) && vm.read(second + 7, byte) && byte == marker &&
               backing->last_write == 2 * page + 7 && backing->last_read == 2 * page + 7,
           "shared aliases translate to the same backing offset");
    expect(vm.protect_range(first + page, page, Protection::read) && vm.read(first + 2 * page, byte) &&
               byte[0] == std::byte{4} && backing->last_read == 3 * page,
           "protection splits retain the later fragment's backing offset");
    const auto writes = backing->writes;
    expect(vm.write(first + page, marker).error == VmError::protection && backing->writes == writes,
           "guest protection is checked before shared writes");
    expect(vm.write(first + page - 1, pair).error == VmError::protection && backing->writes == writes &&
               backing->data[2 * page - 1] == std::byte{2},
           "a cross-fragment protection failure cannot write a prefix to the shared file");
    expect(vm.unmap_range(first + page, page) && vm.read(first + 2 * page + 5, byte) &&
               backing->last_read == 3 * page + 5, "partial unmap preserves backing offset of survivors");
    expect(vm.protect_range(first + 2 * page, page, Protection::read) &&
               vm.restrict_maximum_protection_range(first + 2 * page, page, Protection::read) &&
               vm.protect(first + 2 * page, page, rw).error == VmError::protection,
           "both protection APIs honor a live backing's maximum rights");
    const auto syncs = backing->syncs;
    expect(call(kDarwinSysMsync, first, 3 * page, kDarwinMsSync) && state.x[0] == kDarwinErrnoEnomem && backing->syncs == syncs,
           "msync validates complete mapped coverage before any flush");
    expect(call(kDarwinSysMsync, second, 1, (1ULL << 40) | kDarwinMsSync) && state.x[0] == 0 &&
               backing->sync_offset == 2 * page && backing->sync_size == page && backing->synchronous,
           "msync rounds length and consumes the low flags word");
    expect(call(kDarwinSysMsyncNocancel, second, page, kDarwinMsAsync | kDarwinMsInvalidate) && state.x[0] == 0 &&
               !backing->synchronous && backing->invalidate, "msync_nocancel forwards async/invalidate semantics");
    expect(vm.protect_range(second, page, Protection::none) && call(kDarwinSysMsync, second, page, 0) &&
               state.x[0] == 0 && vm.protect_range(second, page, rw),
           "synchronization validates mapping coverage rather than guest read permission");
    for (const auto flags : {kDarwinMsAsync | kDarwinMsSync, kDarwinMsAsync | kDarwinMsSync | kDarwinMsInvalidate}) {
        const auto before = backing->syncs;
        expect(call(kDarwinSysMsync, second, page, flags) && state.x[0] == kDarwinErrnoEinval && backing->syncs == before,
               "contradictory msync flags do not reach backing services");
    }
    expect(call(kDarwinSysMsync, second, page, 0x80000020U) && state.x[0] == 0 && backing->synchronous && !backing->invalidate,
           "XNU ignores unknown msync flag bits and defaults to synchronous mode");
    for (const auto flags : {kDarwinMsKillPages, kDarwinMsDeactivate}) {
        const auto before = backing->syncs;
        expect(call(kDarwinSysMsync, second, page, flags) && state.x[0] == 0 && backing->syncs == before,
               "page-reclamation modes do not flush or overwrite external backing");
    }
    expect(call(kDarwinSysMsync, second + 1, page, 0) && state.x[0] == kDarwinErrnoEinval &&
               call(kDarwinSysMsync, second, 0, 0) && state.x[0] == kDarwinErrnoEinval,
           "msync enforces aligned addresses and nonzero lengths");
    expect(call(kDarwinSysMsync, second, std::numeric_limits<std::uint64_t>::max(), 0) && state.x[0] == kDarwinErrnoEinval &&
               call(kDarwinSysMsync, std::numeric_limits<std::uint64_t>::max() & ~(page - 1), page, 0) &&
               state.x[0] == kDarwinErrnoEinval, "msync rejects length-rounding and address-range overflow");
    backing->fail_sync = true;
    expect(call(kDarwinSysMsync, second, page, 0) && state.x[0] == kDarwinErrnoEio, "backing synchronization failure becomes EIO");
    backing->fail_sync = false;
    const auto factories = host.factories;
    expect(map(page, 0, 3, 8) && state.x[0] == kDarwinErrnoEacces && host.factories == factories,
           "writable shared mappings require a writable descriptor");
    expect(map(page, 0, 1, 8) && (state.pstate & kA64PstateCarry) == 0, "read-only shared mappings are supported");
    const auto readonly = state.x[0];
    expect(vm.protect_range(readonly, page, rw).error == VmError::protection,
           "read-only descriptor rights remain the shared mapping's maximum");
    expect(call(kDarwinSysMmap, 0, page, 3, kDarwinMapShared | kDarwinMapPrivate | kDarwinMapUnix03, 7, page) &&
               (state.pstate & kA64PstateCarry) == 0 && vm.write(state.x[0], pair) &&
               backing->data[page] == pair[0] && vm.unmap_range(state.x[0], page),
           "XNU gives MAP_SHARED precedence over MAP_PRIVATE when both are supplied");
    backing->limit = 0;
    expect(vm.read(second, byte).error == VmError::backing_unavailable &&
               call(kDarwinSysMsync, second, page, 0) && state.x[0] == 0,
           "live backing shrink invalidates access but does not make msync's range unmapped");
    backing->limit = 3 * page;
    const auto before_eof = backing->writes;
    expect(vm.write(second + page - 1, pair).error == VmError::backing_unavailable &&
               backing->writes == before_eof && backing->data[3 * page - 1] == std::byte{3},
           "an EOF fault on a later fragment prevents partial file stores");
    backing->limit = 8 * page;
    expect(static_cast<bool>(vm.read(second, byte)), "live backing growth restores access without remapping");
    const auto before = vm.mappings().size();
    host.null_backing = true;
    expect(map(page, 0, 1, 7).error == SyscallDispatchError::host_contract_violation && vm.mappings().size() == before,
           "null successful backing result cannot create a mapping");
    host.null_backing = false;
    host.factory_error = kDarwinErrnoEio;
    expect(call(kDarwinSysMmap, second, page, 3, kDarwinMapShared | kDarwinMapFixed, 7, 0) &&
               state.x[0] == kDarwinErrnoEio && vm.mappings().size() == before && vm.read(second + 7, byte) &&
               byte == marker, "failed shared-backing acquisition preserves a fixed destination");
    host.factory_error = 0;
    host.throw_factory = true;
    expect(call(kDarwinSysMmap, second, page, 3, kDarwinMapShared | kDarwinMapFixed, 7, 0) &&
               state.x[0] == kDarwinErrnoEnomem && vm.read(second + 7, byte) && byte == marker,
           "shared backing allocation failure preserves a fixed destination");
    host.throw_factory = false;
    constexpr auto large_size = 256ULL * 1024 * 1024;
    expect(map(large_size, 0, 1, 7) && (state.pstate & kA64PstateCarry) == 0 && vm.resident_page_count() == 0 &&
               vm.read(state.x[0] + large_size - 1, byte).error == VmError::backing_unavailable &&
               vm.unmap_range(state.x[0], large_size), "large shared mappings remain sparse through unbacked EOF pages");
    expect(call(kDarwinSysMmap, first, page, 3, kDarwinMapPrivate | kDarwinMapAnonymous | kDarwinMapFixed,
                std::numeric_limits<std::uint64_t>::max(), 0) && state.x[0] == first && vm.write(first, marker) &&
               backing->data[page] != marker[0], "fixed anonymous replacement detaches only the replaced shared view");
    std::weak_ptr<Backing> lifetime = backing;
    backing.reset(); host.backing.reset();
    expect(!lifetime.expired(), "mapping owns backing after the adapter drops its reference");
    expect(vm.unmap_range(first, 3 * page) && vm.unmap_range(second, 2 * page) && vm.unmap_range(readonly, page) &&
               lifetime.expired(), "last unmap releases shared backing ownership");
    {
        GuestAddressSpace mapped, prepared;
        auto data = std::make_shared<Backing>(8 * page);
        constexpr std::uint64_t base = 0x100000;
        expect(mapped.map_backed(base, 4 * page, rw, rw, data, page) &&
                   prepared.map_backed(base + page, page, rw, rw, data, 6 * page),
               "shared fixed-replacement fixture maps different offsets of one backing");
        const auto old_id = mapped.allocation_id_at(base);
        expect(mapped.install_range(base + page, page, std::move(prepared), true) &&
                   mapped.read(base, byte) && byte[0] == std::byte{2} &&
                   mapped.read(base + page, byte) && byte[0] == std::byte{7} &&
                   mapped.read(base + 2 * page, byte) && byte[0] == std::byte{4} &&
                   mapped.allocation_id_at(base + page) != old_id && mapped.allocation_id_at(base + 2 * page) == old_id,
               "fixed shared replacement preserves outside offsets and renews allocation ownership");
        expect(old_id && mapped.unmap_allocation(base, 4 * page, *old_id).error == VmError::not_exact_mapping &&
                   mapped.protect_range(base + 2 * page, page, Protection::read) &&
                   mapped.restrict_maximum_protection_range(base + 2 * page, page, Protection::read) &&
                   mapped.read(base + 3 * page, byte) && byte[0] == std::byte{5} &&
                   mapped.unmap_range(base + 2 * page, page) && mapped.write(base + 3 * page, marker) &&
                   data->last_write == 4 * page,
               "replacement ownership, maximum-protection splits and unmaps preserve surviving backing offsets");
        expect(mapped.map_backed(base + 8 * page, page, rw, rw, data, 1).error == VmError::unaligned &&
                   mapped.map_backed(base + 8 * page, page, rw, rw, data,
                       std::numeric_limits<std::uint64_t>::max() & ~(page - 1)).error == VmError::address_overflow &&
                   mapped.map_backed(base + 8 * page, page, Protection::read, Protection::read | Protection::execute,
                                    data, 0).error == VmError::protection &&
                   mapped.protect(base, page, Protection::execute).error == VmError::protection,
               "live backing validates offset ranges and cannot acquire execute permission");
        expect(mapped.map(base + 8 * page, page, rw) &&
                   mapped.map_backed(base + 9 * page, page, rw, rw, data, 0), "mixed population fixture maps");
        data->writable = false;
        expect(mapped.load_bytes(base + 9 * page - 1, pair).error == VmError::protection &&
                   mapped.read(base + 9 * page - 1, byte) && byte[0] == std::byte{0},
               "trusted population still preflights backing write rights before changing an anonymous prefix");
    }
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
