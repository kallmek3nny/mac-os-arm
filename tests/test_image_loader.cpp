#include "macosarm/image_loader.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <string>
#include <vector>

namespace {

int failures = 0;

void expect(bool condition, const std::string& label) {
    if (!condition) {
        std::cerr << "FAIL: " << label << '\n';
        ++failures;
    }
}

struct Fixture {
    macosarm::macho::Image image;
    std::vector<std::byte> file;
};

Fixture valid_fixture() {
    Fixture fixture;
    fixture.file.assign(0x5000, std::byte{0});
    fixture.file[0x200] = std::byte{0x20};
    fixture.file[0x201] = std::byte{0x00};
    fixture.file[0x202] = std::byte{0x80};
    fixture.file[0x203] = std::byte{0xd2};
    fixture.file[0x4000] = std::byte{0xaa};
    fixture.file[0x4001] = std::byte{0xbb};

    fixture.image.cpu_type = macosarm::macho::kCpuTypeArm64;
    fixture.image.cpu_subtype = macosarm::macho::kCpuSubtypeArm64All;
    fixture.image.file_type = macosarm::macho::kMhExecute;
    fixture.image.has_entry_point = true;
    fixture.image.entry_file_offset = 0x200;
    fixture.image.segments = {
        macosarm::macho::Segment{"__PAGEZERO", 0, 0x100000000ULL, 0, 0, 0, 0},
        macosarm::macho::Segment{"__TEXT", 0x100000000ULL, 0x4000, 0, 0x4000, 5, 5},
        macosarm::macho::Segment{"__DATA", 0x100004000ULL, 0x4000, 0x4000, 2, 3, 3},
    };
    return fixture;
}

Fixture shared_fixture() {
    Fixture fixture = valid_fixture();
    fixture.image.file_type = macosarm::macho::kMhDylib;
    fixture.image.has_entry_point = false;
    fixture.image.entry_file_offset = 0;
    fixture.image.has_dylib_identity = true;
    fixture.image.dylib_identity.install_name = "@rpath/libPhase13.dylib";
    return fixture;
}

} // namespace

int main() {
    using macosarm::GuestAddressSpace;
    using macosarm::LoadError;
    using macosarm::Protection;
    using macosarm::VmError;

    {
        auto fixture = valid_fixture();
        GuestAddressSpace vm;
        const auto result = macosarm::load_executable(fixture.image, fixture.file, vm);
        expect(static_cast<bool>(result), "valid executable loads");
        expect(result.image.preferred_load_address == 0x100000000ULL, "preferred load address computed");
        expect(result.image.entry_address == 0x100000200ULL, "entry address computed from LC_MAIN");
        expect(result.image.mapped_segments == 3, "all non-empty segments mapped");
        expect(vm.mappings().size() == 3, "address space contains three mappings");
        expect(vm.resident_page_count() == 2, "PAGEZERO stays sparse while file-backed pages materialize");

        std::array<std::byte, 4> code{};
        expect(static_cast<bool>(vm.read(0x100000200ULL, code)), "entry bytes readable");
        expect(code[0] == std::byte{0x20} && code[1] == std::byte{0x00} &&
               code[2] == std::byte{0x80} && code[3] == std::byte{0xd2},
               "entry bytes match file image");

        std::array<std::byte, 4> data{};
        expect(static_cast<bool>(vm.read(0x100004000ULL, data)), "data segment readable");
        expect(data[0] == std::byte{0xaa} && data[1] == std::byte{0xbb} &&
               data[2] == std::byte{0} && data[3] == std::byte{0},
               "file bytes copied and BSS tail zero-filled");

        const std::array<std::byte, 1> patch{std::byte{0xcc}};
        expect(vm.write(0x100000200ULL, patch).error == VmError::protection,
               "loaded __TEXT remains non-writable");
        expect(static_cast<bool>(vm.write(0x100004010ULL, patch)),
               "loaded __DATA remains writable");
    }

    for (const std::uint64_t size : {2ULL, 0x3fffULL, 0x4000ULL, 0x4001ULL}) {
        auto fixture = valid_fixture();
        fixture.image.segments[2].name = "__LINKEDIT";
        fixture.image.segments[2].vm_size = size;
        fixture.image.segments[2].initial_protection = 1;
        fixture.image.segments[2].max_protection = 1;
        GuestAddressSpace vm;
        const auto result = macosarm::load_executable(fixture.image, fixture.file, vm);
        expect(static_cast<bool>(result), "partial-page LINKEDIT loads without modifying its metadata");
        const auto maps = vm.mappings();
        const std::uint64_t expected_size = size <= 0x4000 ? 0x4000 : 0x8000;
        expect(maps.size() == 3 && maps.back().size == expected_size,
               "segment mapping covers exactly the rounded page range");
        std::array<std::byte, 1> tail{std::byte{0xff}};
        expect(vm.read(0x100004000ULL + expected_size - 1, tail) && tail[0] == std::byte{0},
               "final page padding is zero-filled");
        expect(vm.read(0x100004000ULL + expected_size, tail).error == VmError::unmapped,
               "page rounding does not map the following page");
        expect(vm.write(0x100004000ULL, tail).error == VmError::protection &&
                   vm.fetch_code(0x100004000ULL, tail).error == VmError::protection,
               "partial-page LINKEDIT stays read-only and non-executable");
    }

    {
        auto fixture = valid_fixture();
        fixture.image.segments[2].vm_size = 1;
        GuestAddressSpace vm;
        const auto result = macosarm::load_executable(fixture.image, fixture.file, vm);
        expect(result.error == LoadError::malformed_segment && vm.mappings().empty(),
               "page padding cannot justify file bytes beyond declared vmsize");
    }

    {
        auto fixture = valid_fixture();
        fixture.image.segments[1].vm_size = 0x201;
        fixture.image.segments[1].file_size = 0x201;
        fixture.image.entry_file_offset = 0x204;
        GuestAddressSpace vm;
        const auto result = macosarm::load_executable(fixture.image, fixture.file, vm);
        expect(result.error == LoadError::bad_entry_point && vm.mappings().empty(),
               "entry point in rounded padding is rejected");
    }

    for (const bool overflow_size : {false, true}) {
        auto fixture = valid_fixture();
        auto& segment = fixture.image.segments[2];
        segment.vm_size = overflow_size ? std::numeric_limits<std::uint64_t>::max() : 2;
        if (!overflow_size) {
            segment.vm_address = 0xffffffffffffc000ULL;
        }
        GuestAddressSpace vm;
        const auto result = macosarm::load_executable(fixture.image, fixture.file, vm);
        expect(result.error == LoadError::malformed_segment && vm.mappings().empty(),
               "overflow in rounded size or mapping end is rejected atomically");
    }

    {
        auto fixture = valid_fixture();
        fixture.image.segments[2].vm_size = 0x4001;
        GuestAddressSpace vm;
        expect(static_cast<bool>(vm.map(0x100008000ULL, 0x4000, Protection::read)),
               "rounding collision test installs an existing mapping");
        const auto result = macosarm::load_executable(fixture.image, fixture.file, vm);
        const auto maps = vm.mappings();
        expect(result.error == LoadError::vm_failure && result.vm_error == VmError::overlap &&
                   maps.size() == 1 && maps[0].base == 0x100008000ULL,
               "rounded mapping collision rolls back all image mappings");
    }

    {
        auto fixture = valid_fixture();
        fixture.image.segments[2].vm_size = 2;
        fixture.image.segments.push_back({"__LINKEDIT", 0x100008000ULL, 8, 0, 0, 1, 1});
        GuestAddressSpace vm;
        expect(static_cast<bool>(vm.map(0x100008000ULL, 0x4000, Protection::read)),
               "late collision test installs an existing mapping");
        const auto result = macosarm::load_executable(fixture.image, fixture.file, vm);
        const auto maps = vm.mappings();
        expect(result.error == LoadError::vm_failure && maps.size() == 1 &&
                   maps[0].base == 0x100008000ULL && vm.resident_page_count() == 0,
               "late failure rolls back partial-page mappings using their rounded sizes");
    }

    {
        auto fixture = shared_fixture();
        GuestAddressSpace vm;
        const auto result = macosarm::load_shared_image(fixture.image, fixture.file, vm);
        expect(static_cast<bool>(result), "MH_DYLIB shared image loads without LC_MAIN");
        expect(result.image.preferred_load_address == 0x100000000ULL,
               "shared image preferred load address computed");
        expect(result.image.entry_address == 0, "shared image has no synthetic entrypoint");
        expect(result.image.mapped_segments == 3, "shared image maps every non-empty segment");
        expect(vm.mappings().size() == 3, "shared image mappings installed");

        std::array<std::byte, 2> data{};
        expect(static_cast<bool>(vm.read(0x100004000ULL, data)), "shared data bytes readable");
        expect(data[0] == std::byte{0xaa} && data[1] == std::byte{0xbb},
               "shared image file bytes copied");
    }

    {
        auto fixture = shared_fixture();
        GuestAddressSpace vm;
        const auto result = macosarm::load_image(fixture.image, fixture.file, vm);
        expect(static_cast<bool>(result), "generic image mapper accepts shared image");
        expect(result.image.entry_address == 0, "generic mapper preserves absent entrypoint");
    }

    {
        auto fixture = shared_fixture();
        GuestAddressSpace vm;
        const auto result = macosarm::load_executable(fixture.image, fixture.file, vm);
        expect(result.error == LoadError::wrong_file_type, "executable loader rejects MH_DYLIB");
        expect(vm.mappings().empty(), "wrong executable type leaves VM untouched");
    }

    {
        auto fixture = valid_fixture();
        GuestAddressSpace vm;
        const auto result = macosarm::load_shared_image(fixture.image, fixture.file, vm);
        expect(result.error == LoadError::wrong_file_type, "shared loader rejects MH_EXECUTE");
        expect(vm.mappings().empty(), "wrong shared type leaves VM untouched");
    }

    {
        auto fixture = shared_fixture();
        fixture.image.file_type = macosarm::macho::kMhDylinker;
        GuestAddressSpace vm;
        const auto result = macosarm::load_shared_image(fixture.image, fixture.file, vm);
        expect(static_cast<bool>(result), "MH_DYLINKER shared image loads without LC_MAIN");
        expect(result.image.entry_address == 0, "dylinker load does not invent entrypoint");
    }

    {
        auto fixture = valid_fixture();
        fixture.image.has_entry_point = false;
        GuestAddressSpace vm;
        const auto result = macosarm::load_executable(fixture.image, fixture.file, vm);
        expect(result.error == LoadError::missing_entry_point, "missing LC_MAIN rejected");
        expect(vm.mappings().empty(), "missing entry failure is atomic");
    }

    {
        auto fixture = valid_fixture();
        fixture.image.segments.erase(fixture.image.segments.begin() + 1);
        GuestAddressSpace vm;
        const auto result = macosarm::load_executable(fixture.image, fixture.file, vm);
        expect(result.error == LoadError::missing_text_segment, "missing __TEXT rejected");
        expect(vm.mappings().empty(), "missing text failure is atomic");
    }

    {
        auto fixture = valid_fixture();
        fixture.image.segments[1].file_size = 0x8000;
        GuestAddressSpace vm;
        const auto result = macosarm::load_executable(fixture.image, fixture.file, vm);
        expect(result.error == LoadError::malformed_segment, "filesize larger than vmsize rejected");
        expect(vm.mappings().empty(), "oversized file segment leaves no mappings");
    }

    {
        auto fixture = valid_fixture();
        fixture.image.segments[2].file_offset = 0x5000;
        fixture.image.segments[2].file_size = 2;
        GuestAddressSpace vm;
        const auto result = macosarm::load_executable(fixture.image, fixture.file, vm);
        expect(result.error == LoadError::malformed_segment, "file range past EOF rejected");
        expect(vm.mappings().empty(), "OOB file range leaves no mappings");
    }

    {
        auto fixture = valid_fixture();
        fixture.image.segments[2].vm_address += 1;
        GuestAddressSpace vm;
        const auto result = macosarm::load_executable(fixture.image, fixture.file, vm);
        expect(result.error == LoadError::unaligned_segment, "unaligned guest segment rejected");
        expect(vm.mappings().empty(), "unaligned failure leaves no mappings");
    }

    {
        auto fixture = valid_fixture();
        fixture.image.entry_file_offset = 0x4000;
        GuestAddressSpace vm;
        const auto result = macosarm::load_executable(fixture.image, fixture.file, vm);
        expect(result.error == LoadError::bad_entry_point, "entry into non-executable data rejected");
        expect(vm.mappings().empty(), "bad entry failure leaves no mappings");
    }

    {
        auto fixture = valid_fixture();
        GuestAddressSpace vm;
        expect(static_cast<bool>(vm.map(0x100000000ULL, 0x4000, Protection::read)),
               "preexisting host mapping installed");
        const auto result = macosarm::load_executable(fixture.image, fixture.file, vm);
        expect(result.error == LoadError::vm_failure, "preexisting overlap reported as VM failure");
        expect(result.vm_error == VmError::overlap, "overlap VM error preserved");
        const auto maps = vm.mappings();
        expect(maps.size() == 1 && maps[0].base == 0x100000000ULL,
               "rollback preserves preexisting mapping and removes PAGEZERO");
    }

    {
        auto fixture = shared_fixture();
        GuestAddressSpace vm;
        expect(static_cast<bool>(vm.map(0x100000000ULL, 0x4000, Protection::read)),
               "preexisting shared-image collision installed");
        const auto result = macosarm::load_shared_image(fixture.image, fixture.file, vm);
        expect(result.error == LoadError::vm_failure, "shared image overlap reported as VM failure");
        expect(result.vm_error == VmError::overlap, "shared overlap VM error preserved");
        const auto maps = vm.mappings();
        expect(maps.size() == 1 && maps[0].base == 0x100000000ULL,
               "shared rollback preserves preexisting mapping");
    }

    expect(macosarm::load_error_name(LoadError::wrong_file_type) == "wrong_file_type",
           "new loader error has stable name");

    if (failures != 0) {
        std::cerr << failures << " test(s) failed\n";
        return EXIT_FAILURE;
    }
    std::cout << "all image-loader tests passed\n";
    return EXIT_SUCCESS;
}
