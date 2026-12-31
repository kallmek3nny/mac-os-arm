#include "macosarm/address_space.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <memory>
#include <span>
#include <string>
#include <utility>

namespace {

int failures = 0;

struct FailingFixups final : macosarm::PrivatePageFixups {
    bool contains(std::uint64_t) const noexcept override { return true; }
    macosarm::VmResult apply(std::uint64_t, std::span<std::byte> page) const noexcept override {
        page[0] = std::byte{0xff};
        return {macosarm::VmError::backing_unavailable};
    }
};

void expect(bool condition, const std::string& label) {
    if (!condition) {
        std::cerr << "FAIL: " << label << '\n';
        ++failures;
    }
}

} // namespace

int main() {
    using macosarm::GuestAddressSpace;
    using macosarm::Protection;
    using macosarm::VmError;

    {
        GuestAddressSpace vm;
        constexpr auto page = GuestAddressSpace::kPageSize;
        constexpr auto rw = Protection::read | Protection::write;
        auto file = std::make_shared<std::array<std::byte, page>>();
        auto fixups = std::make_shared<FailingFixups>();
        const std::shared_ptr<const std::byte> contents{file, file->data()};
        expect(vm.map_private_file(page, page, rw, rw | Protection::execute, contents, fixups).error ==
                   VmError::protection && vm.map_private_file(page, page, rw, rw, contents, fixups),
               "private data transforms cannot alias executable text");
        std::array marker{std::byte{0x5a}};
        expect(vm.probe_write(page, 1) && vm.read(page, marker).error == VmError::backing_unavailable &&
                   marker[0] == std::byte{0x5a} && vm.write(page + 1, marker).error == VmError::backing_unavailable &&
                   vm.load_bytes(page + 2, marker).error == VmError::backing_unavailable &&
                   !vm.resident_page_count() && !vm.peak_resident_bytes() && !vm.page_events().faults() &&
                   vm.page_status(page).external && (*file)[0] == std::byte{},
               "failed transforms publish neither a raw nor a partially patched page");
        std::array<std::byte, page> replacement{};
        replacement[0] = std::byte{0x42};
        expect(vm.write(page, replacement) && vm.read(page, marker) && marker[0] == std::byte{0x42} &&
                   vm.page_events().cow_faults == 1 && vm.page_status(page).modified && (*file)[0] == std::byte{},
               "full-page replacement needs no original contents or fixups");
    }

    {
        GuestAddressSpace vm;
        const auto result = vm.map(0x100000000ULL, GuestAddressSpace::kPageSize,
                                   Protection::read | Protection::execute);
        expect(static_cast<bool>(result), "aligned mapping succeeds");
        expect(vm.mappings().size() == 1, "mapping recorded");
        expect(vm.resident_page_count() == 0, "mapping does not eagerly allocate pages");
    }

    {
        GuestAddressSpace vm;
        expect(vm.map(1, GuestAddressSpace::kPageSize, Protection::read).error == VmError::unaligned,
               "unaligned base rejected");
        expect(vm.map(0, GuestAddressSpace::kPageSize - 1, Protection::read).error == VmError::unaligned,
               "unaligned size rejected");
        expect(vm.map(0, 0, Protection::read).error == VmError::zero_size,
               "zero-sized mapping rejected");
    }

    {
        GuestAddressSpace vm;
        const auto near_end = std::numeric_limits<std::uint64_t>::max() - (GuestAddressSpace::kPageSize - 1);
        expect(vm.map(near_end, GuestAddressSpace::kPageSize, Protection::read).error == VmError::address_overflow,
               "wrapping address range rejected");
    }

    {
        GuestAddressSpace vm;
        expect(static_cast<bool>(vm.map(0x4000, 0x8000, Protection::read)), "base mapping succeeds");
        expect(vm.map(0x8000, 0x4000, Protection::read).error == VmError::overlap,
               "overlapping mapping rejected");
        expect(static_cast<bool>(vm.map(0xc000, 0x4000, Protection::read)),
               "adjacent mapping succeeds");
    }

    {
        GuestAddressSpace vm;
        constexpr std::uint64_t pagezero_size = 0x100000000ULL;
        expect(static_cast<bool>(vm.map(0, pagezero_size, Protection::none)), "4 GiB PAGEZERO mapping succeeds");
        expect(vm.resident_page_count() == 0, "PAGEZERO remains sparse");
    }

    {
        GuestAddressSpace vm;
        const auto rx = Protection::read | Protection::execute;
        expect(static_cast<bool>(vm.map(0x100000000ULL, 0x8000, rx)), "RX mapping succeeds");

        const std::array<std::byte, 4> code{
            std::byte{0x20}, std::byte{0x00}, std::byte{0x80}, std::byte{0xd2}
        };
        expect(static_cast<bool>(vm.load_bytes(0x100004010ULL, code)), "loader can populate RX memory");
        expect(vm.resident_page_count() == 1, "loader allocates only touched page");

        std::array<std::byte, 8> readback{};
        expect(static_cast<bool>(vm.read(0x10000400cULL, readback)), "RX memory is readable");
        expect(readback[0] == std::byte{0} && readback[1] == std::byte{0} &&
               readback[2] == std::byte{0} && readback[3] == std::byte{0},
               "untouched bytes read as zero");
        expect(readback[4] == code[0] && readback[5] == code[1] &&
               readback[6] == code[2] && readback[7] == code[3],
               "loaded bytes read back exactly");
        expect(vm.write(0x100004010ULL, code).error == VmError::protection,
               "guest write into RX mapping rejected");
    }

    {
        GuestAddressSpace vm;
        const auto rw = Protection::read | Protection::write;
        expect(static_cast<bool>(vm.map(0x200000000ULL, 0x8000, rw)), "RW mapping succeeds");

        std::array<std::byte, 8> payload{
            std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4},
            std::byte{5}, std::byte{6}, std::byte{7}, std::byte{8}
        };
        const std::uint64_t cross_page = 0x200003ffcULL;
        expect(static_cast<bool>(vm.write(cross_page, payload)), "cross-page write succeeds");
        expect(vm.resident_page_count() == 2, "cross-page write allocates two pages");

        std::array<std::byte, 8> readback{};
        expect(static_cast<bool>(vm.read(cross_page, readback)), "cross-page read succeeds");
        expect(readback == payload, "cross-page bytes preserved");

        expect(static_cast<bool>(vm.protect(0x200000000ULL, 0x8000, Protection::read)),
               "exact mapping protection update succeeds");
        expect(vm.write(cross_page, payload).error == VmError::protection,
               "write rejected after removing write permission");

        expect(static_cast<bool>(vm.unmap(0x200000000ULL, 0x8000)), "exact unmap succeeds");
        expect(vm.resident_page_count() == 0, "unmap drops resident pages");
        expect(vm.read(cross_page, readback).error == VmError::unmapped,
               "read after unmap rejected");
    }

    {
        GuestAddressSpace vm;
        expect(static_cast<bool>(vm.map(0x300000000ULL, 0x4000, Protection::read | Protection::write)),
               "single-page mapping succeeds");
        std::array<std::byte, 8> payload{};
        expect(vm.write(0x300003ffcULL, payload).error == VmError::unmapped,
               "access crossing mapping end rejected atomically");
        expect(vm.resident_page_count() == 0, "failed crossing write allocates nothing");
    }


    {
        // BSD munmap needs split/removal of ordinary VM subranges without
        // disturbing the exact-mapping unmap contract used by the loader.
        GuestAddressSpace vm;
        constexpr std::uint64_t base = 0x500000000ULL;
        constexpr std::uint64_t page = GuestAddressSpace::kPageSize;
        const auto rw = Protection::read | Protection::write;
        expect(static_cast<bool>(vm.map(base, 4U * page, rw)),
               "partial-unmap fixture maps four pages");
        const std::array<std::byte, 1> marker{std::byte{0x5a}};
        for (std::uint64_t n = 0; n < 4U; ++n) {
            expect(static_cast<bool>(vm.write(base + n * page, marker)),
                   "partial-unmap fixture initializes each resident page");
        }
        const auto resident_before = vm.resident_page_count();
        const auto mappings_before = vm.mappings();
        expect(vm.unmap_range(base + 1U, page).error == VmError::unaligned,
               "partial-unmap rejects an unaligned start without mutation");
        expect(vm.unmap_range(base, 0).error == VmError::zero_size,
               "partial-unmap rejects zero length without mutation");
        expect(vm.unmap_range(base, page - 1U).error == VmError::unaligned,
               "partial-unmap rejects unrounded length");
        expect(vm.unmap_range(0xffffffffffffc000ULL, 2U * page).error ==
                   VmError::address_overflow,
               "partial-unmap rejects wrapping virtual ranges");
        expect(vm.resident_page_count() == resident_before &&
                   vm.mappings().size() == mappings_before.size(),
               "failed partial-unmap requests preserve mapping and page counts");

        expect(static_cast<bool>(vm.unmap_range(base + page, 2U * page)),
               "interior partial-unmap removes two pages");
        const auto split = vm.mappings();
        expect(split.size() == 2 &&
                   split[0].base == base && split[0].size == page &&
                   split[1].base == base + 3U * page && split[1].size == page &&
                   split[0].protection == rw && split[1].protection == rw,
               "interior removal retains both protected fragments");
        std::array<std::byte, 1> readback{};
        expect(vm.read(base + page, readback).error == VmError::unmapped &&
                   vm.read(base + 2U * page, readback).error == VmError::unmapped,
               "removed interior is inaccessible");
        expect(static_cast<bool>(vm.read(base, readback)) &&
                   readback == marker &&
                   static_cast<bool>(vm.read(base + 3U * page, readback)) &&
                   readback == marker &&
                   vm.resident_page_count() == 2U,
               "surviving fragments retain resident page data");
        expect(vm.unmap(base, 4U * page).error == VmError::not_exact_mapping,
               "old exact-unmap contract remains strict after splitting");
        expect(static_cast<bool>(vm.unmap_range(base + page, 2U * page)) &&
                   vm.resident_page_count() == 2U,
               "repeated unmap on an existing hole is idempotent");
        expect(static_cast<bool>(vm.map(base + page, 2U * page, rw)),
               "removed interior may be mapped again");
        expect(static_cast<bool>(vm.read(base + page, readback)) &&
                   readback[0] == std::byte{0},
               "remapped pages contain zero rather than stale resident data");
        expect(static_cast<bool>(vm.unmap_range(base, 4U * page)) &&
                   vm.mappings().empty() && vm.resident_page_count() == 0U,
               "range unmap spans split mappings and deallocates all resident pages");
    }

    {
        using Range = std::pair<std::uint64_t, std::uint64_t>;
        GuestAddressSpace vm;
        constexpr std::uint64_t page = GuestAddressSpace::kPageSize;
        constexpr std::uint64_t base = 0x600000000ULL;
        constexpr std::uint64_t data = base + 6U * page;
        const auto rx = Protection::read | Protection::execute;
        const std::array<std::byte, 1> marker{std::byte{0x5a}};
        expect(vm.map(base, 6U * page, rx) && vm.map(data, page, Protection::read) &&
                   vm.load_bytes(base + page, marker),
               "batch-unmap fixture maps code and neighboring data");
        const auto code_id = vm.allocation_id_at(base);
        const auto data_id = vm.allocation_id_at(data);
        const auto generation = vm.code_generation();

        const std::array invalid{Range{base + page, page}, Range{data + 1U, page}};
        expect(vm.unmap_ranges(invalid).error == VmError::unaligned,
               "batch unmap rejects an invalid second range");
        const auto intact = vm.mappings();
        std::array<std::byte, 1> readback{};
        expect(intact.size() == 2U &&
                   intact[0].base == base && intact[0].size == 6U * page && intact[0].protection == rx &&
                   intact[1].base == data && intact[1].size == page && intact[1].protection == Protection::read &&
                   vm.fetch_code(base + page, readback) && readback == marker &&
                   vm.code_generation() == generation,
               "rejected batch preserves both mappings, code bytes, and generation");

        // The two overlapping ranges and their adjacent range cover pages 1 through 4.
        const std::array ranges{Range{base + 4U * page, page}, Range{base + page, 2U * page},
                                Range{base + 2U * page, 2U * page}};
        expect(static_cast<bool>(vm.unmap_ranges(ranges)), "overlapping and adjacent unmaps succeed as a batch");
        const auto split = vm.mappings();
        expect(split.size() == 3U && split[0].base == base && split[0].size == page &&
                   split[1].base == base + 5U * page && split[1].size == page &&
                   split[2].base == data && split[2].size == page && vm.code_generation() > generation,
               "batch unmap removes the union and advances the code generation");
        expect(code_id && data_id && vm.allocation_id_at(base) == code_id &&
                   vm.allocation_id_at(base + 5U * page) == code_id && vm.allocation_id_at(data) == data_id,
               "batch unmap preserves allocation identity of the surviving fragments and neighbor");
    }


    {
        // Independent maximum permissions allow anonymous memory to start
        // inaccessible and later become readable/writable through mprotect.
        GuestAddressSpace vm;
        constexpr std::uint64_t base = 0x700000000ULL;
        constexpr std::uint64_t page = GuestAddressSpace::kPageSize;
        const auto rw = Protection::read | Protection::write;
        expect(static_cast<bool>(vm.map(base, 4U * page, rw)),
               "mprotect fixture maps a maximum-read-write region");
        const std::array<std::byte, 1> marker{std::byte{0x78}};
        expect(static_cast<bool>(vm.write(base, marker)) &&
                   static_cast<bool>(vm.write(base + page, marker)) &&
                   static_cast<bool>(vm.write(base + 3U * page, marker)),
               "mprotect fixture initializes guest memory");
        const auto resident_before = vm.resident_page_count();
        expect(vm.protect_range(base + 1U, page, Protection::read).error ==
                   VmError::unaligned &&
                   vm.protect_range(base, 0U, Protection::read).error == VmError::zero_size &&
                   vm.protect_range(UINT64_MAX - (page - 1U), 2U * page, rw).error ==
                       VmError::address_overflow &&
                   vm.mappings().size() == 1U &&
                   vm.resident_page_count() == resident_before,
               "invalid ranges preserve original mapping and resident pages");

        expect(static_cast<bool>(vm.protect_range(
                   base + page, 2U * page, Protection::read)),
               "mprotect splits a two-page interior region");
        const auto split = vm.mappings();
        expect(split.size() == 3U &&
                   split[0].base == base && split[0].size == page &&
                   split[0].protection == rw &&
                   split[1].base == base + page && split[1].size == 2U * page &&
                   split[1].protection == Protection::read &&
                   split[1].maximum_protection == rw &&
                   split[2].base == base + 3U * page && split[2].size == page &&
                   split[2].protection == rw,
               "middle permissions change without affecting either neighboring fragment");
        expect(vm.write(base + page, marker).error == VmError::protection &&
                   static_cast<bool>(vm.write(base, marker)) &&
                   static_cast<bool>(vm.write(base + 3U * page, marker)),
               "mprotect denies writes only in the downgraded range");
        expect(vm.protect_range(base, 3U * page, Protection::execute).error ==
                   VmError::protection &&
                   vm.mappings()[1].protection == Protection::read,
               "protection beyond original maximum fails atomically");

        expect(static_cast<bool>(vm.unmap_range(base + 2U * page, page)),
               "mprotect hole fixture removes an interior page");
        const auto before_hole = vm.mappings();
        expect(vm.protect_range(base + page, 3U * page, rw).error ==
                   VmError::unmapped &&
                   vm.mappings().size() == before_hole.size() &&
                   vm.mappings()[1].protection == Protection::read,
               "gap across a multi-entry mprotect range leaves earlier rights unchanged");
        expect(static_cast<bool>(vm.protect_range(base + page, page, rw)) &&
                   static_cast<bool>(vm.write(base + page, marker)),
               "mprotect restores rights within the saved maximum");
        GuestAddressSpace anonymous;
        expect(static_cast<bool>(anonymous.map(base, page, Protection::none, rw)),
               "anonymous mapping tracks separate current and maximum permissions");
        std::array<std::byte, 1> readback{};
        expect(anonymous.read(base, readback).error == VmError::protection,
               "PROT_NONE prevents reading");
        expect(static_cast<bool>(anonymous.protect_range(base, page, rw)) &&
                   static_cast<bool>(anonymous.write(base, marker)),
               "PROT_NONE can be promoted within the declared maximum");
        expect(anonymous.map(base + page, page, rw, Protection::read).error ==
                   VmError::protection,
               "new mappings cannot request initial protection above maximum");
    }


    {
        // An mprotect split must not break ordinary access that spans two
        // contiguous VM records. Validate every page before any copyout.
        GuestAddressSpace vm;
        constexpr std::uint64_t base = 0x800000000ULL;
        constexpr std::uint64_t page = GuestAddressSpace::kPageSize;
        constexpr std::uint64_t crossing = base + page - 3U;
        const auto rw = Protection::read | Protection::write;
        const std::array<std::byte, 6> original{
            std::byte{0x11}, std::byte{0x22}, std::byte{0x33},
            std::byte{0x44}, std::byte{0x55}, std::byte{0x66}};
        const std::array<std::byte, 6> replacement{
            std::byte{0x81}, std::byte{0x82}, std::byte{0x83},
            std::byte{0x84}, std::byte{0x85}, std::byte{0x86}};
        std::array<std::byte, 6> readback{};
        expect(static_cast<bool>(vm.map(base, 2U * page, rw)) &&
                   static_cast<bool>(vm.protect_range(
                       base + page, page, Protection::read)),
               "cross-fragment fixture creates a protected interior boundary");
        expect(static_cast<bool>(vm.load_bytes(crossing, original)) &&
                   static_cast<bool>(vm.read(crossing, readback)) &&
                   readback == original,
               "loader and reader span adjacent mapping records");
        expect(vm.probe_write(crossing, replacement.size()).error ==
                   VmError::protection &&
                   vm.write(crossing, replacement).error == VmError::protection,
               "later read-only fragment rejects the entire guest write");
        expect(static_cast<bool>(vm.read(crossing, readback)) &&
                   readback == original,
               "failed cross-fragment write preserves the earlier writable page");
        expect(static_cast<bool>(vm.protect_range(base + page, page, rw)) &&
                   static_cast<bool>(vm.probe_write(crossing, replacement.size())) &&
                   static_cast<bool>(vm.write(crossing, replacement)) &&
                   static_cast<bool>(vm.read(crossing, readback)) &&
                   readback == replacement,
               "restored rights permit atomic cross-fragment copyin and copyout");
        expect(static_cast<bool>(vm.map(base + 2U * page, page, rw)) &&
                   static_cast<bool>(vm.write(base + 2U * page - 3U, original)),
               "cross-fragment access spans separately created adjacent mappings");
        expect(static_cast<bool>(vm.unmap_range(base + page, page)) &&
                   vm.probe_write(crossing, replacement.size()).error == VmError::unmapped &&
                   vm.write(crossing, replacement).error == VmError::unmapped,
               "a true hole is still rejected even when the first page is mapped");
        std::array<std::byte, 3> surviving{};
        expect(static_cast<bool>(vm.read(base + page - 3U, surviving)) &&
                   surviving[0] == replacement[0] && surviving[1] == replacement[1] &&
                   surviving[2] == replacement[2],
               "failed write through a hole preserves the resident prefix");
        expect(vm.read(UINT64_MAX - 2U, readback).error == VmError::unmapped,
               "wrapping cross-fragment reads fail without overflow");

        GuestAddressSpace executable;
        const auto rx = Protection::read | Protection::execute;
        expect(static_cast<bool>(executable.map(base, 2U * page, rx)) &&
                   static_cast<bool>(executable.load_bytes(crossing, original)) &&
                   static_cast<bool>(executable.protect_range(
                       base + page, page, Protection::read)),
               "instruction-fetch fixture has adjacent pages with different rights");
        readback.fill(std::byte{0xfe});
        expect(executable.fetch_code(crossing, readback).error == VmError::protection &&
                   readback[0] == std::byte{0xfe},
               "cross-boundary fetch rejects a non-executable suffix without copying");
        expect(static_cast<bool>(executable.protect_range(base + page, page, rx)) &&
                   static_cast<bool>(executable.fetch_code(crossing, readback)) &&
                   readback == original,
               "instruction fetch spans adjacent executable mapping fragments");
    }

    {
        // Code-invalidation epoch consumed by translating execution backends.
        GuestAddressSpace vm;
        constexpr std::uint64_t page = GuestAddressSpace::kPageSize;
        constexpr std::uint64_t code = 0x100000000ULL;
        constexpr std::uint64_t data = 0x200000000ULL;
        constexpr std::uint64_t jit = 0x300000000ULL;
        constexpr std::uint64_t legacy = 0x400000000ULL;
        const auto rw = Protection::read | Protection::write;
        const auto rx = Protection::read | Protection::execute;
        const auto rwx = rw | Protection::execute;
        const std::array<std::byte, 4> insn{
            std::byte{0x1f}, std::byte{0x20}, std::byte{0x03}, std::byte{0xd5}};
        std::array<std::byte, 4> scratch{};

        expect(vm.code_generation() == 0U,
               "fresh address space starts at code generation zero");
        std::uint64_t generation = vm.code_generation();
        expect(static_cast<bool>(vm.map(data, 2U * page, rw)) &&
                   static_cast<bool>(vm.write(data, insn)) &&
                   static_cast<bool>(vm.load_bytes(data, insn)) &&
                   static_cast<bool>(vm.read(data, scratch)) &&
                   static_cast<bool>(vm.protect_range(data + page, page, Protection::read)) &&
                   static_cast<bool>(vm.unmap_range(data + page, page)) &&
                   vm.code_generation() == generation,
               "data-only map, store, mprotect, and munmap keep translated code warm");

        expect(static_cast<bool>(vm.map(code, 2U * page, rx)) &&
                   vm.code_generation() > generation,
               "executable map advances the code generation");
        generation = vm.code_generation();
        expect(static_cast<bool>(vm.load_bytes(code, insn)) &&
                   vm.code_generation() > generation,
               "loader store into executable bytes advances the code generation");
        generation = vm.code_generation();
        expect(static_cast<bool>(vm.fetch_code(code, scratch)) && scratch == insn &&
                   static_cast<bool>(vm.read(code, scratch)) &&
                   vm.code_generation() == generation,
               "instruction fetch and data read never advance the code generation");
        expect(vm.write(code, insn).error == VmError::protection &&
                   vm.protect_range(code, page, rwx).error == VmError::protection &&
                   vm.map(code, page, rx).error == VmError::overlap &&
                   vm.unmap(code, page).error == VmError::not_exact_mapping &&
                   vm.protect(code, page, rwx).error == VmError::not_exact_mapping &&
                   vm.code_generation() == generation,
               "failed operations leave the code generation untouched");

        expect(static_cast<bool>(vm.map(jit, page, rwx)), "RWX JIT mapping succeeds");
        generation = vm.code_generation();
        expect(static_cast<bool>(vm.write(jit, insn)) &&
                   vm.code_generation() > generation,
               "guest store into executable bytes advances the code generation");

        generation = vm.code_generation();
        expect(static_cast<bool>(vm.protect_range(code + page, page, Protection::read)) &&
                   vm.code_generation() > generation,
               "dropping execute rights from a subrange advances the code generation");
        generation = vm.code_generation();
        expect(static_cast<bool>(vm.protect_range(code + page, page, Protection::none)) &&
                   vm.code_generation() == generation,
               "re-protecting a non-executable fragment keeps the code generation");
        expect(static_cast<bool>(vm.protect_range(code + page, page, rx)) &&
                   vm.code_generation() > generation,
               "regaining execute rights advances the code generation");

        expect(static_cast<bool>(vm.map(legacy, page, rw)), "legacy exact mapping succeeds");
        generation = vm.code_generation();
        expect(static_cast<bool>(vm.protect(legacy, page, rx)) &&
                   vm.code_generation() > generation,
               "exact protect gaining execute advances the code generation");
        generation = vm.code_generation();
        expect(static_cast<bool>(vm.protect(legacy, page, rw)) &&
                   vm.code_generation() > generation,
               "exact protect losing execute advances the code generation");
        generation = vm.code_generation();
        expect(static_cast<bool>(vm.protect(legacy, page, Protection::read)) &&
                   static_cast<bool>(vm.unmap(legacy, page)) &&
                   vm.code_generation() == generation,
               "exact protect and unmap of data memory keep the code generation");
        expect(static_cast<bool>(vm.unmap(jit, page)) &&
                   vm.code_generation() > generation,
               "exact unmap of executable memory advances the code generation");

        generation = vm.code_generation();
        expect(static_cast<bool>(vm.unmap_range(code + 8U * page, page)) &&
                   static_cast<bool>(vm.restrict_maximum_protection_range(code, page, rx)) &&
                   vm.code_generation() == generation,
               "munmap of a hole and max-protection sealing keep the code generation");
        const auto code_allocation = vm.allocation_id_at(code);
        expect(code_allocation.has_value() &&
                   static_cast<bool>(vm.unmap_allocation(code, 2U * page, *code_allocation)) &&
                   vm.code_generation() > generation &&
                   vm.fetch_code(code, scratch).error == VmError::unmapped,
               "reaping an executable allocation advances the code generation");
    }

    {
        constexpr auto page = GuestAddressSpace::kPageSize;
        constexpr std::uint64_t base = 0x600000000ULL;
        constexpr auto rw = Protection::read | Protection::write;
        const std::array original{std::byte{0xaa}, std::byte{0xbb}};
        const std::array changed{std::byte{0x33}, std::byte{0x44}};
        std::array<std::byte, 2> bytes{};
        GuestAddressSpace parent;
        expect(parent.map(base, 6 * page, rw) && parent.load_bytes(base + page - 1, original) &&
                   parent.load_bytes(base + 2 * page, original) && parent.load_bytes(base + 3 * page, original) &&
                   parent.load_bytes(base + 4 * page, original), "populate five pages and leave one sparse");
        auto child = parent.clone();
        expect(parent.page_events().zero_fills == 5 && !parent.page_events().cow_faults && !child.page_events().faults(),
               "fork starts fresh event counters with inherited pages");
        expect(parent.shared_resident_page_count() == 5 && child.shared_resident_page_count() == 5 &&
                   child.resident_page_count() == 5 && child.allocation_id_at(base) == parent.allocation_id_at(base),
               "fork shares resident bytes and preserves sparse mappings and allocation IDs");
        expect(child.read(base + page - 1, bytes) && bytes == original && child.page_status(base).referenced &&
                   !parent.page_status(base).referenced && child.shared_resident_page_count() == 5,
               "reading shared bytes changes only the reader's reference state");
        expect(child.protect_range(base + page, page, Protection::read) &&
                   child.write(base + page - 1, changed).error == VmError::protection &&
                   child.shared_resident_page_count() == 5 && child.read(base + page - 1, bytes) && bytes == original,
               "fault across a protection split does not detach the first page");
        expect(child.protect_range(base + page, page, rw) && child.write(base + page - 1, changed) &&
                   child.read(base + page - 1, bytes) && bytes == changed && parent.read(base + page - 1, bytes) &&
                   bytes == original && child.shared_resident_page_count() == 3 && child.page_status(base).modified &&
                   !parent.page_status(base).modified, "cross-page writes detach exactly the touched pages");
        expect(parent.load_bytes(base + 2 * page, changed) && child.read(base + 2 * page, bytes) && bytes == original &&
                   parent.shared_resident_page_count() == 2, "loader writes detach the parent's copy");
        expect(parent.page_events().cow_faults == 1 && child.page_events().cow_faults == 2 && child.page_events().faults() == 2,
               "fault accounting counts successful detachments only");
        expect(child.advise_range(base + 3 * page, 3 * page, macosarm::MemoryAdvice::zero) &&
                   child.read(base + 3 * page, bytes) && bytes == decltype(bytes){} &&
                   parent.read(base + 3 * page, bytes) && bytes == original && child.resident_page_count() == 5 &&
                   !child.page_status(base + 5 * page).resident, "MADV_ZERO keeps parent data and sparse pages intact");
        expect(child.write(base + 3 * page, changed) && child.read(base + 4 * page, bytes) && bytes == decltype(bytes){} &&
                   parent.read(base + 4 * page, bytes) && bytes == original, "zeroed neighbors remain independent");
        auto grandchild = child.clone();
        expect(child.advise_range(base, 2 * page, macosarm::MemoryAdvice::free) &&
                   grandchild.read(base + page - 1, bytes) && bytes == changed && !child.page_status(base).resident &&
                   parent.read(base + page - 1, bytes) && bytes == original, "nested fork survives page reclamation");
        expect(child.virtual_bytes() == 6 * page && child.resident_bytes() == 3 * page &&
                   child.peak_resident_bytes() == 5 * page && child.clone().peak_resident_bytes() == 3 * page &&
                   grandchild.resident_bytes() == 5 * page, "fork starts a separate resident high-water mark");
    }

    {
        constexpr auto page = GuestAddressSpace::kPageSize;
        constexpr std::uint64_t base = 0x800000000ULL;
        constexpr auto rx = Protection::read | Protection::execute;
        auto source = std::make_shared<std::array<std::byte, page>>();
        source->fill(std::byte{0x45});
        GuestAddressSpace parent;
        const std::array marker{std::byte{0x99}};
        expect(parent.map_private_file(base, page, rx, rx, {source, source->data()}) &&
                   parent.load_bytes(base + 1, marker), "prepare private executable file page");
        parent.set_shared_cache_base(base);
        auto child = parent.clone();
        const auto epoch = parent.code_generation();
        std::array<std::byte, page> replacement{};
        replacement.fill(std::byte{0x67});
        std::array<std::byte, 2> bytes{};
        expect(child.shared_cache_base() == base && child.shared_resident_page_count() == 1 &&
                   child.load_bytes(base, replacement) && child.code_generation() > epoch && parent.code_generation() == epoch &&
                   !child.shared_resident_page_count() && parent.fetch_code(base, bytes) && bytes[0] == std::byte{0x45} &&
                   bytes[1] == marker[0] && child.fetch_code(base, bytes) && bytes[1] == std::byte{0x67} &&
                   (*source)[1] == std::byte{0x45}, "whole-page replacement invalidates only the writer's translations");
        expect(child.unmap(base, page) && !child.shared_cache_base() && parent.shared_cache_base() == base,
               "child unmap preserves parent cache identity");
        expect(parent.page_events().cow_faults == 1 && !parent.page_events().zero_fills && child.page_events().cow_faults == 1,
               "private file shadow and child whole-page replacement each count once");
    }

    {
        constexpr auto page = GuestAddressSpace::kPageSize;
        constexpr auto rw = Protection::read | Protection::write;
        GuestAddressSpace vm, staged;
        const std::array marker{std::byte{1}};
        expect(vm.map(page, page, rw) && staged.map(page, page, rw) && staged.write(page, marker) &&
               vm.install_range(page, page, std::move(staged), false).error == VmError::overlap &&
               !vm.page_events().faults() && staged.page_events().zero_fills == 1, "failed install leaves counters unpublished");
        expect(vm.install_range(page, page, std::move(staged), true) && vm.page_events().zero_fills == 1 &&
               !staged.page_events().faults() && vm.unmap(page, page) && vm.page_events().zero_fills == 1 &&
               !vm.page_events().purges, "successful install accounts once and unmap is not a purge");
    }

    if (failures != 0) {
        std::cerr << failures << " test(s) failed\n";
        return EXIT_FAILURE;
    }
    std::cout << "all guest address-space tests passed\n";
    return EXIT_SUCCESS;
}
