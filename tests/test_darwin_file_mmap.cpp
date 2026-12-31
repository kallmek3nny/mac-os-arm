#include "macosarm/darwin_syscall.hpp"
#include "macosarm/macho.hpp"
#include "macosarm/macho_signature.hpp"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <limits>
#include <new>
#include <optional>
#include <vector>

namespace {
int failures = 0;
void expect(bool value, const char* label) {
    if (!value) { std::cerr << "FAIL: " << label << '\n'; ++failures; }
}
struct Host final : macosarm::DarwinHostServices {
    std::vector<std::byte> file;
    std::vector<std::pair<std::int64_t, std::size_t>> reads;
    std::optional<std::int64_t> reported_size;
    std::optional<macosarm::macho::VerifiedDylib> image;
    std::optional<macosarm::macho::VerifiedDylib>* dylib_snapshot(std::int32_t fd) override {
        return fd == 7 ? &image : nullptr;
    }
    std::uint32_t access = macosarm::kDarwinOpenReadOnly;
    std::uint16_t type = macosarm::kDarwinModeRegular;
    std::size_t read_limit = std::numeric_limits<std::size_t>::max();
    std::size_t fail_after = std::numeric_limits<std::size_t>::max();
    bool oversized{}, early_eof{}, throw_allocation{};
    unsigned writes{}, descriptor_calls{};
    macosarm::HostWriteResult write(std::int32_t, std::span<const std::byte> bytes) override { ++writes; return {bytes.size(), 0}; }
    macosarm::HostDescriptorFlagsResult descriptor_flags(std::int32_t fd) override {
        ++descriptor_calls;
        return {false, access, fd == 7 ? 0U : macosarm::kDarwinErrnoEbadf};
    }
    macosarm::HostStatResult file_status(std::int32_t) override {
        macosarm::HostFileStatus status{};
        status.mode = type | 0400;
        status.size = reported_size.value_or(static_cast<std::int64_t>(file.size()));
        return {status, 0};
    }
    macosarm::HostRandomAccessResult random_access_status(std::int32_t, bool) override { return {false, 0}; }
    macosarm::HostReadResult read_at(std::int32_t, std::span<std::byte> bytes, std::int64_t position) override {
        reads.emplace_back(position, bytes.size());
        if (reads.size() > fail_after) {
            if (throw_allocation) throw std::bad_alloc{};
            return {0, macosarm::kDarwinErrnoEio};
        }
        if (oversized) return {bytes.size() + 1, 0};
        if (early_eof) return {0, 0};
        const auto offset = static_cast<std::size_t>(position);
        const auto count = offset >= file.size() ? 0 : std::min({bytes.size(), file.size() - offset, read_limit});
        if (count != 0) std::copy_n(file.begin() + static_cast<std::ptrdiff_t>(offset), count, bytes.begin());
        return {count, 0};
    }
};
macosarm::SyscallDispatchResult map_file(macosarm::GuestAddressSpace& vm, Host& host, macosarm::CpuState& state,
                                       std::uint64_t size, std::uint64_t position = 0, std::uint32_t prot = 3,
                                       std::uint32_t flags = macosarm::kDarwinMapPrivate | macosarm::kDarwinMapUnix03,
                                       std::uint64_t fd = 7, std::uint64_t hint = 0) {
    state = {}; state.x[0] = hint; state.x[1] = size; state.x[2] = prot;
    state.x[3] = flags; state.x[4] = fd; state.x[5] = position;
    state.x[16] = macosarm::kDarwinSysMmap; state.pstate = macosarm::kA64PstateCarry;
    return macosarm::dispatch_darwin_syscall(state, vm,
        {macosarm::StopReason::supervisor_call, 1, macosarm::kDarwinSvcImmediate, macosarm::VmError::none}, host);
}

// Run on both independent Clang/LLD fixtures when compiled guests are enabled.
// Exercise the same fcntl and MAP_FIXED path used by the stock dyld loader.
void check_compiled_dylib(const char* path) {
    using namespace macosarm;
    constexpr auto page = GuestAddressSpace::kPageSize;
    constexpr std::uint64_t base = 0x5000000000ULL;
    std::ifstream input(path, std::ios::binary | std::ios::ate);
    const auto length = input.tellg();
    if (length <= 0 || length > 64 * 1024 * 1024) { expect(false, "compiled dylib available"); return; }
    Host host;
    host.file.resize(static_cast<std::size_t>(length));
    input.seekg(0);
    if (!input.read(reinterpret_cast<char*>(host.file.data()), static_cast<std::streamsize>(length))) {
        expect(false, "read compiled dylib"); return;
    }
    const auto parsed = macho::parse(host.file);
    const auto& signature = parsed.image.code_signature;
    if (!parsed || !signature.present || signature.offset < page) { expect(false, "compiled dylib has code signature"); return; }
    GuestAddressSpace vm;
    CpuState state{};
    if (!vm.map(base, 2 * page, Protection::read | Protection::write)) { expect(false, "map dylib scratch"); return; }
    const auto register_image = [&] {
        std::array<std::byte, 24> record{};
        for (unsigned i = 0; i < 8; ++i) {
            record[8 + i] = std::byte(static_cast<std::uint64_t>(signature.offset) >> (8 * i));
            record[16 + i] = std::byte(static_cast<std::uint64_t>(signature.size) >> (8 * i));
        }
        state = {};
        state.x[0] = 7;
        state.x[1] = kDarwinFcntlAddfilesigsReturn;
        state.x[2] = base;
        state.x[16] = kDarwinSysFcntl;
        return vm.write(base, record) && dispatch_darwin_syscall(state, vm,
            {StopReason::supervisor_call, 1, kDarwinSvcImmediate}, host);
    };
    host.read_limit = 997; // short reads across hash-page boundaries
    if (!register_image() || state.x[0] || (state.pstate & kA64PstateCarry) || !host.image) {
        expect(false, "register signed Clang/LLD dylib with F_ADDFILESIGS_RETURN"); return;
    }
    const auto original = host.image->contents;
    const auto marker = host.file[page - 1];
    host.file[page - 1] ^= std::byte{1};
    expect(register_image() && (state.pstate & kA64PstateCarry) && state.x[0] == kDarwinErrnoEacces &&
           host.image && host.image->contents == original, "reject changed page without replacing verified snapshot");
    std::array<std::byte, 1> fetched{};
    expect(map_file(vm, host, state, page, 0, 5, kDarwinMapPrivate | kDarwinMapFixed, 7, base + page) &&
           !(state.pstate & kA64PstateCarry) && vm.fetch_code(base + 2 * page - 1, fetched) && fetched[0] == marker &&
           !vm.probe_write(base + page, page), "only the immutable verified text is executable");
}
}

int main(int argc, char** argv) {
    using namespace macosarm;
    for (int i = 1; i < argc; ++i) check_compiled_dylib(argv[i]);
    constexpr auto page = GuestAddressSpace::kPageSize;
    constexpr auto rw = Protection::read | Protection::write;
    {
        GuestAddressSpace vm;
        Host host;
        CpuState state;
        constexpr auto base = 0x5000000000ULL;
        constexpr auto fixed = kDarwinMapPrivate | kDarwinMapFixed | kDarwinMapUnix03;
        host.file.resize(4 * page, std::byte{0x33});
        expect(vm.map(base, 2 * page, rw) && map_file(vm, host, state, page, page, 5, fixed, 7, base) &&
                   state.x[0] == kDarwinErrnoEacces && (state.pstate & kA64PstateCarry),
               "an ordinary file cannot replace a reservation with executable code");
        const auto fcntl_call = [&](std::uint32_t cmd, std::uint64_t start) {
            std::array<std::byte, 24> request{};
            for (unsigned i = 0; i < 8; ++i) request[i] = std::byte(start >> (8 * i));
            state = {};
            state.x[0] = 7; state.x[1] = cmd; state.x[2] = base; state.x[16] = kDarwinSysFcntl;
            return vm.write(base, request) && dispatch_darwin_syscall(state, vm,
                {StopReason::supervisor_call, 1, kDarwinSvcImmediate}, host);
        };
        expect(fcntl_call(kDarwinFcntlAddfilesigsReturn, page) && state.x[0] == kDarwinErrnoEacces && !host.image,
               "invalid Mach-O data cannot register a dylib snapshot");
        auto contents = std::make_shared<std::byte[]>(2 * page);
        contents[0] = std::byte{0xaa}; contents[page] = std::byte{0xbb};
        host.image = macho::VerifiedDylib{{contents, contents.get()}, page, 2 * page, page, page};
        expect(fcntl_call(kDarwinFcntlCheckLv, 0) && state.x[0] == kDarwinErrnoEacces &&
                   fcntl_call(kDarwinFcntlCheckLv, page) && state.x[0] == 0 && !(state.pstate & kA64PstateCarry),
               "library validation requires the registered universal slice offset");
        std::array<std::byte, 1> byte{};
        expect(map_file(vm, host, state, 4 * page, 0, 1) && vm.read(state.x[0], byte) && byte[0] == host.file[0],
               "dyld can still inspect the entire universal file after registration");
        host.reads.clear();
        expect(map_file(vm, host, state, 2 * page, page, 5, fixed, 7, base) && state.x[0] == kDarwinErrnoEacces &&
                   map_file(vm, host, state, page, 0, 5, fixed, 7, base) && state.x[0] == kDarwinErrnoEacces &&
                   map_file(vm, host, state, page, page, 7, fixed, 7, base) && (state.pstate & kA64PstateCarry) &&
                   vm.probe_write(base, 2 * page), "out-of-slice, mixed-segment and writable code maps preserve the reservation");
        const auto generation = vm.code_generation();
        expect(map_file(vm, host, state, page, page, 5, fixed, 7, base) && state.x[0] == base &&
                   vm.code_generation() != generation && vm.protect_range(base, page, rw).error == VmError::protection &&
                   map_file(vm, host, state, page, 2 * page, 1, fixed, 7, base + page) && state.x[0] == base + page &&
                   host.reads.empty(), "verified text and data use the original snapshot across fixed placements");
        host.image.reset();
        contents.reset();
        expect(vm.fetch_code(base, byte) && byte[0] == std::byte{0xaa} && vm.read(base + page, byte) &&
                   byte[0] == std::byte{0xbb} && vm.fetch_code(base + page, byte).error == VmError::protection,
               "retained snapshot bytes outlive the descriptor and only the text page executes");
    }
    {
        GuestAddressSpace vm;
        Host host;
        host.file.resize(static_cast<std::size_t>(5 * page + 17));
        for (std::size_t i = 0; i < host.file.size(); ++i) host.file[i] = std::byte((i * 13 + 7) & 255);
        CpuState state;
        expect(map_file(vm, host, state, 6 * page, page, 3, kDarwinMapPrivate | kDarwinMapUnix03, (1ULL << 40) | 7) &&
                   (state.pstate & kA64PstateCarry) == 0, "private file mmap accepts a read-only descriptor and low fd word");
        const auto base = state.x[0];
        expect(base % page == 0 && host.reads.size() == 2 && host.reads[0].first == static_cast<std::int64_t>(page) &&
                   host.reads[0].second == 64 * 1024 && host.reads[1].second == 17,
               "file population uses bounded positional reads from the requested offset");
        std::array<std::byte, 64> bytes{};
        expect(vm.read(base, bytes) && std::equal(bytes.begin(), bytes.end(), host.file.begin() + static_cast<std::ptrdiff_t>(page)),
               "mapping contains independently supplied file bytes");
        std::array<std::byte, 1> byte{};
        expect(vm.read(base + 4 * page + 17, byte) && byte[0] == std::byte{0}, "partial EOF page is zero filled");
        const std::array<std::byte, 1> marker{std::byte{0xee}};
        expect(vm.write(base, marker) && host.file[page] != marker[0] && host.writes == 0,
               "private stores never write through to the file adapter");
        expect(vm.read(base + 5 * page, byte).error == VmError::backing_unavailable &&
                   vm.write(base + 5 * page, marker).error == VmError::backing_unavailable &&
                   vm.load_bytes(base + 5 * page, marker).error == VmError::backing_unavailable,
               "whole pages beyond EOF have unavailable backing for every access path");
        expect(vm.protect_range(base + 5 * page, page, rw) &&
                   vm.read(base + 5 * page, byte).error == VmError::backing_unavailable,
               "mprotect cannot turn an EOF reservation into zero-fill memory");
        expect(vm.protect_range(base, page, Protection::read) && vm.write(base, marker).error == VmError::protection &&
                   vm.protect_range(base, page, Protection::execute).error == VmError::protection,
               "file mappings enforce current and maximum protection");
        expect(map_file(vm, host, state, 1, page, 1) && (state.pstate & kA64PstateCarry) == 0 &&
                   vm.read(state.x[0], byte) && byte[0] == host.file[page], "independent mappings keep independent private data");
        expect(vm.unmap_range(base, 6 * page) && vm.read(base, byte).error == VmError::unmapped,
               "munmap releases both populated and EOF-backed regions");
        expect(map_file(vm, host, state, page, 0, 3, kDarwinMapPrivate | kDarwinMapAnonymous,
                        std::numeric_limits<std::uint64_t>::max(), base) && state.x[0] == base && vm.read(base, byte) &&
                   byte[0] == std::byte{0}, "reusing a released file mapping does not expose stale bytes");
    }
    {
        GuestAddressSpace vm;
        Host host;
        CpuState state;
        expect(map_file(vm, host, state, 4 * page, 0, 1) && (state.pstate & kA64PstateCarry) == 0 && host.reads.empty(),
               "empty-file mapping reserves its range without fabricated file reads");
        const auto base = state.x[0];
        const auto id = vm.allocation_id_at(base);
        expect(vm.protect_range(base + page, page, rw) && vm.protect_range(base + page, page, Protection::read) &&
                   vm.restrict_maximum_protection_range(base + page, page, Protection::read),
               "EOF reservations participate in ordinary protection splitting");
        expect(static_cast<bool>(vm.unmap_range(base + page, page)), "partial unmap splits an EOF reservation");
        for (const auto& mapping : vm.mappings()) {
            expect(!mapping.backing_available && id && mapping.allocation_id == *id,
                   "protection and unmap fragments retain backing state and ownership");
        }
        std::array<std::byte, 1> byte{};
        expect(vm.read(base + 2 * page, byte).error == VmError::backing_unavailable && vm.resident_page_count() == 0,
               "unavailable backing never materializes resident zero pages");
    }
    {
        GuestAddressSpace vm;
        Host host;
        host.file.resize(37, std::byte{0x5c}); host.read_limit = 7;
        CpuState state;
        expect(map_file(vm, host, state, 31, 5, 0, kDarwinMapPrivate) && (state.x[0] % page) == 5 && host.reads.size() == 6,
               "legacy unaligned offsets return an adjusted pointer and retry short reads");
        const auto adjusted = state.x[0];
        std::array<std::byte, 1> byte{};
        expect(vm.read(adjusted, byte).error == VmError::protection && vm.protect_range(adjusted - 5, page, rw) &&
                   vm.read(adjusted, byte) && byte[0] == std::byte{0x5c}, "PROT_NONE file data is populated for later mprotect");
        const auto count = vm.mappings().size();
        expect(map_file(vm, host, state, 31, 5) && state.x[0] == kDarwinErrnoEinval && vm.mappings().size() == count,
                "MAP_UNIX03 rejects the same unaligned file offset");
        expect(map_file(vm, host, state, 31, 0, 3, 0) && (state.pstate & kA64PstateCarry) == 0 &&
                   vm.read(state.x[0], byte) && byte[0] == std::byte{0x5c},
               "a missing sharing flag defaults to a private file mapping in the legacy ABI");
        expect(map_file(vm, host, state, 31, 0, 3, kDarwinMapUnix03) && state.x[0] == kDarwinErrnoEinval,
               "MAP_UNIX03 requires at least one sharing flag");
    }
    {
        GuestAddressSpace vm;
        Host host;
        host.file.resize(static_cast<std::size_t>(5 * page + 17), std::byte{0x35});
        constexpr std::uint64_t base = 0x3000000000ULL;
        const std::array<std::byte, 1> marker{std::byte{0x72}};
        expect(vm.map(base, 10 * page, rw) && vm.write(base, marker) && vm.write(base + page, marker) &&
                   vm.write(base + 9 * page, marker), "fixed replacement fixture loads neighboring pages");
        const auto old_id = vm.allocation_id_at(base);
        host.fail_after = 1;
        CpuState state;
        expect(map_file(vm, host, state, 8 * page, 0, 3, kDarwinMapPrivate | kDarwinMapFixed, 7, base + page) &&
                   state.x[0] == kDarwinErrnoEio && vm.mappings().size() == 1 && vm.resident_page_count() == 3,
               "failed fixed file population preserves the complete old mapping");
        std::array<std::byte, 1> byte{};
        expect(vm.read(base + page, byte) && byte == marker && vm.allocation_id_at(base + page) == old_id,
               "failed MAP_FIXED keeps old bytes and allocation ownership");
        host.reads.clear(); host.fail_after = std::numeric_limits<std::size_t>::max();
        expect(map_file(vm, host, state, 8 * page, 0, 3, kDarwinMapPrivate | kDarwinMapFixed, 7, base + page) &&
                   state.x[0] == base + page && vm.read(base + page, byte) && byte[0] == std::byte{0x35},
               "successful MAP_FIXED installs the prepared file snapshot");
        expect(vm.read(base, byte) && byte == marker && vm.read(base + 9 * page, byte) && byte == marker &&
                   vm.allocation_id_at(base) == old_id && vm.allocation_id_at(base + 9 * page) == old_id &&
                   vm.allocation_id_at(base + page) != old_id, "replacement preserves outside fragments and assigns fresh ownership");
        expect(old_id && vm.unmap_allocation(base, 10 * page, *old_id).error == VmError::not_exact_mapping,
               "an old allocation owner cannot reclaim replacement pages");
        expect(vm.read(base + 7 * page, byte).error == VmError::backing_unavailable,
               "fixed file replacement carries EOF backing faults");
        expect(map_file(vm, host, state, page, 0, 3, kDarwinMapPrivate | kDarwinMapAnonymous | kDarwinMapFixed,
                        std::numeric_limits<std::uint64_t>::max(), base + page) && state.x[0] == base + page &&
                   vm.read(base + page, byte) && byte[0] == std::byte{0}, "fixed anonymous replacement clears old file bytes");
        expect(map_file(vm, host, state, 31, 5, 1, kDarwinMapPrivate | kDarwinMapFixed, 7, base + page + 5) &&
                   state.x[0] == base + page + 5, "legacy fixed address remainder matches its file offset");
        expect(map_file(vm, host, state, page, 0, 3, kDarwinMapPrivate | kDarwinMapFixed, 99, base + 1) &&
                   state.x[0] == kDarwinErrnoEinval, "fixed address misalignment is rejected before descriptor lookup");
    }
    {
        GuestAddressSpace vm, prepared;
        constexpr std::uint64_t base = 0x4000000000ULL;
        const auto rx = Protection::read | Protection::execute;
        const std::array<std::byte, 1> old_byte{std::byte{0x11}}, new_byte{std::byte{0x22}};
        expect(vm.map(base, 3 * page, rx) && vm.load_bytes(base, old_byte) &&
                   vm.load_bytes(base + page, old_byte) && vm.load_bytes(base + 2 * page, old_byte) &&
                   prepared.map(base + page, page, rw) && prepared.load_bytes(base + page, new_byte),
               "prepared-install fixture loads executable neighbors and replacement data");
        const auto generation = vm.code_generation();
        expect(vm.install_range(base + page, page, std::move(prepared), false).error == VmError::overlap &&
                   prepared.resident_page_count() == 1 && vm.code_generation() == generation,
               "non-overwrite installation refuses collisions without consuming prepared data");
        expect(vm.install_range(base + page, page, std::move(prepared), true) && prepared.mappings().empty() &&
                   prepared.resident_page_count() == 0 && vm.code_generation() > generation,
               "atomic replacement consumes prepared pages and invalidates overwritten code");
        std::array<std::byte, 1> byte{};
        expect(vm.fetch_code(base, byte) && byte == old_byte && vm.read(base + page, byte) && byte == new_byte &&
                   vm.fetch_code(base + page, byte).error == VmError::protection,
               "installed bytes and protections preserve unaffected executable neighbors");
    }
    {
        GuestAddressSpace vm;
        Host host;
        constexpr std::uint64_t base = 0x5000000000ULL;
        bool filled = true;
        for (std::uint64_t i = 0; i < 4096; ++i) filled = static_cast<bool>(vm.map(base + i * page, page, rw)) && filled;
        CpuState state;
        expect(filled && map_file(vm, host, state, page, 0, 3,
                                 kDarwinMapPrivate | kDarwinMapAnonymous | kDarwinMapFixed,
                                 std::numeric_limits<std::uint64_t>::max(), base) && state.x[0] == base &&
                   vm.mappings().size() == 4096, "fixed replacement respects the final mapping count at the resource limit");
        expect(map_file(vm, host, state, page, 0, 3, kDarwinMapPrivate | kDarwinMapAnonymous,
                        std::numeric_limits<std::uint64_t>::max()) && state.x[0] == kDarwinErrnoEnomem,
               "a new mapping still fails at the resource limit");
    }
    for (unsigned failure = 0; failure < 8; ++failure) {
        GuestAddressSpace vm;
        Host host;
        host.file.resize(static_cast<std::size_t>(5 * page + 17), std::byte{0x29});
        constexpr std::uint64_t sentinel = 0x100000000ULL;
        const std::array<std::byte, 1> marker{std::byte{0x71}};
        expect(vm.map(sentinel, page, rw) && vm.write(sentinel, marker), "rollback sentinel loads");
        if (failure == 0) host.access = kDarwinOpenWriteOnly;
        if (failure == 1) host.type = kDarwinModeDirectory;
        if (failure == 2) host.reported_size = -1;
        if (failure == 3 || failure == 6) host.fail_after = 1;
        if (failure == 4) host.oversized = true;
        if (failure == 5) host.early_eof = true;
        if (failure == 6) host.throw_allocation = true;
        CpuState state;
        const auto result = map_file(vm, host, state, 8 * page, 0, 3, kDarwinMapPrivate, failure == 7 ? 99 : 7);
        if (failure == 2 || failure == 4) {
            expect(result.error == SyscallDispatchError::host_contract_violation, "malformed mapping adapters are rejected");
        } else {
            const auto expected = failure == 0 ? kDarwinErrnoEacces : failure == 1 ? kDarwinErrnoEinval :
                                  failure == 6 ? kDarwinErrnoEnomem : failure == 7 ? kDarwinErrnoEbadf : kDarwinErrnoEio;
            expect(result && state.x[0] == expected && (state.pstate & kA64PstateCarry) != 0,
                   "file mmap preserves validation, I/O and allocation errors");
        }
        std::array<std::byte, 1> byte{};
        expect(vm.mappings().size() == 1 && vm.resident_page_count() == 1 && vm.read(sentinel, byte) && byte == marker,
               "failed file population removes every created mapping and resident page");
    }
    {
        // Advisory Darwin mmap flags used by Apple frameworks (e.g. libFontParser MAP_RESILIENT_MEDIA).
        GuestAddressSpace vm;
        Host host;
        host.file.resize(page, std::byte{0x42});
        CpuState state;
        constexpr auto resilient = kDarwinMapPrivate | kDarwinMapResilientMedia | kDarwinMapNocache | kDarwinMapUnix03;
        expect(map_file(vm, host, state, page, 0, 1, resilient) &&
                   (state.pstate & kA64PstateCarry) == 0 && state.x[0] != 0,
               "file mmap accepts MAP_RESILIENT_MEDIA and MAP_NOCACHE flags");
    }
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
