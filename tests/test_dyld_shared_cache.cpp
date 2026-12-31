#include "macosarm/dyld_exports.hpp"
#include "macosarm/dyld_graph.hpp"
#include "macosarm/dyld_shared_cache.hpp"
#include "macosarm/macho.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <span>
#include <string_view>
#include <vector>

namespace {

constexpr std::uint64_t kCacheBase = 0x180000000ULL;
constexpr std::size_t kMappingOffset = 0x200;
constexpr std::size_t kImageTable = 0x260;
constexpr std::size_t kImagePath = 0x300;
constexpr std::size_t kHeaderOffset = 0x1000;
constexpr std::string_view kInstallName = "/usr/lib/libcache-fixture.dylib";
constexpr std::string_view kDependency = "/usr/lib/libsupport.dylib";
constexpr std::size_t kDependencyCommandSize = (24 + kDependency.size() + 1 + 7) & ~std::size_t{7};
constexpr std::size_t kHeaderAndCommandsSize = 32 + 72 + kDependencyCommandSize;

int failures = 0;

void expect(bool condition, std::string_view label) {
    if (!condition) {
        std::cerr << "FAIL: " << label << '\n';
        ++failures;
    }
}

void put(std::vector<std::byte>& bytes, std::size_t offset, std::uint64_t value, std::size_t width = 4) {
    for (std::size_t index = 0; index < width; ++index) {
        bytes.at(offset + index) = static_cast<std::byte>((value >> (index * 8U)) & 0xffU);
    }
}

void put_string(std::vector<std::byte>& bytes, std::size_t offset, std::string_view value) {
    for (std::size_t index = 0; index < value.size(); ++index) {
        bytes.at(offset + index) = static_cast<std::byte>(value[index]);
    }
}

std::vector<std::byte> make_cache(bool modern) {
    std::vector<std::byte> bytes(0x8000);
    put_string(bytes, 0, modern ? "dyld_v1  arm64e" : "dyld_v1   arm64");
    const auto mapping_offset = modern ? kMappingOffset : 0x100;
    put(bytes, 0x10, mapping_offset);
    put(bytes, 0x14, 2);
    put(bytes, modern ? 0x1c0 : 0x18, kImageTable);
    put(bytes, modern ? 0x1c4 : 0x1c, 1);
    put(bytes, 0xe0, kCacheBase, 8); // sharedRegionStart
    put(bytes, 0xe8, 0x10000, 8); // sharedRegionSize

    put(bytes, mapping_offset, kCacheBase, 8);
    put(bytes, mapping_offset + 8, 0x4000, 8);
    put(bytes, mapping_offset + 24, 5);
    put(bytes, mapping_offset + 28, 5);
    put(bytes, mapping_offset + 32, kCacheBase + 0x8000, 8);
    put(bytes, mapping_offset + 40, 0x4000, 8);
    put(bytes, mapping_offset + 48, 0x4000, 8);
    put(bytes, mapping_offset + 56, 1);
    put(bytes, mapping_offset + 60, 1);

    put(bytes, kImageTable, kCacheBase + kHeaderOffset, 8);
    put(bytes, kImageTable + 24, kImagePath);
    put_string(bytes, kImagePath, kInstallName);
    put(bytes, kHeaderOffset, 0xfeedfacf); // MH_MAGIC_64
    put(bytes, kHeaderOffset + 4, 0x0100000c); // CPU_TYPE_ARM64
    put(bytes, kHeaderOffset + 8, modern ? 2 : 0);
    put(bytes, kHeaderOffset + 12, macosarm::macho::kMhDylib);
    put(bytes, kHeaderOffset + 16, 2);
    put(bytes, kHeaderOffset + 20, kHeaderAndCommandsSize - 32);
    put(bytes, kHeaderOffset + 24, 0x80000000U); // MH_DYLIB_IN_CACHE
    const auto text = kHeaderOffset + 32;
    put(bytes, text, macosarm::macho::kLcSegment64);
    put(bytes, text + 4, 72);
    put_string(bytes, text + 8, "__TEXT");
    put(bytes, text + 24, kCacheBase + kHeaderOffset, 8);
    put(bytes, text + 32, 0x1000, 8);
    put(bytes, text + 40, kHeaderOffset, 8);
    put(bytes, text + 48, 0x1000, 8);
    put(bytes, text + 56, 5);
    put(bytes, text + 60, 5);
    const auto dependency = text + 72;
    put(bytes, dependency, macosarm::macho::kLcLoadDylib);
    put(bytes, dependency + 4, kDependencyCommandSize);
    put(bytes, dependency + 8, 24);
    put_string(bytes, dependency + 24, kDependency);
    return bytes;
}

std::uint64_t read_pointer(const macosarm::GuestAddressSpace& address_space, std::uint64_t address) {
    std::array<std::byte, 8> bytes{};
    if (!address_space.read(address, bytes)) {
        expect(false, "mapped pointer is readable");
        return 0;
    }
    std::uint64_t value = 0;
    for (std::size_t index = 0; index < bytes.size(); ++index) {
        value |= std::uint64_t{std::to_integer<unsigned>(bytes[index])} << (index * 8U);
    }
    return value;
}

void check_slide_and_mapping() {
    using namespace macosarm;
    using namespace macosarm::dyld;
    constexpr std::size_t slide_table = 0x380;
    constexpr std::size_t slide_info = 0x7000;
    constexpr std::uint64_t data_address = kCacheBase + 0x8000;
    constexpr std::uint64_t data_offset = 0x4000;
    constexpr std::uint64_t first_pointer = 0x0120ULL | (0xabULL << 34) | (1ULL << 52);
    constexpr std::uint16_t diversity = 0x4567;
    constexpr std::uint64_t second_pointer = 0x0240ULL | (std::uint64_t{diversity} << 34) |
        (1ULL << 50) | (1ULL << 51) | (1ULL << 63);
    auto bytes = make_cache(true);
    put(bytes, 0x138, slide_table);
    put(bytes, 0x13c, 2);
    put(bytes, slide_table, kCacheBase, 8);
    put(bytes, slide_table + 8, 0x4000, 8);
    put(bytes, slide_table + 48, 5);
    put(bytes, slide_table + 52, 5);
    constexpr auto data_record = slide_table + 56;
    put(bytes, data_record, data_address, 8);
    put(bytes, data_record + 8, 0x4000, 8);
    put(bytes, data_record + 16, data_offset, 8);
    put(bytes, data_record + 24, slide_info, 8);
    put(bytes, data_record + 32, 26, 8);
    put(bytes, data_record + 48, 1);
    put(bytes, data_record + 52, 1);
    put(bytes, slide_info, 5);
    put(bytes, slide_info + 4, 0x4000);
    put(bytes, slide_info + 8, 1);
    put(bytes, slide_info + 16, kCacheBase, 8);
    put(bytes, slide_info + 24, 0x20, 2);
    put(bytes, data_offset + 0x20, first_pointer, 8);
    put(bytes, data_offset + 0x28, second_pointer, 8);
    const auto parsed = parse_shared_cache_index(bytes);
    expect(parsed && parsed.index.mappings[1].slide_info_offset == slide_info,
           "mapping slide records match the owning cache mappings");
    if (!parsed) {
        return;
    }
    const auto needs_auth = decode_shared_cache_slide(bytes, parsed.index);
    expect(needs_auth.error == SharedCacheSlideError::pointer_auth_required && needs_auth.fixups.empty(),
           "authenticated chains require an explicit signer and publish no partial result");

    PointerAuthKeySet keys{};
    keys.values[2] = {0x123456789abcdef0ULL, 0x0fedcba987654321ULL};
    const PointerAuthenticator authenticator(keys);
    SharedCacheSlideConfig config;
    config.slide = 0x4000;
    config.pointer_auth = &authenticator;
    const auto slide = decode_shared_cache_slide(bytes, parsed.index, config);
    const auto tagged = (0xabULL << 56) | (kCacheBase + config.slide + 0x120);
    const auto auth_slot = data_address + config.slide + 0x28;
    const auto discriminator = PointerAuthenticator::blend_discriminator(auth_slot, diversity);
    const auto signed_pointer = authenticator.sign(kCacheBase + config.slide + 0x240, PointerAuthKey::data_a, discriminator);
    expect(slide && slide.fixups.size() == 2 && slide.fixups[0].value == tagged && signed_pointer &&
               slide.fixups[1].address == auth_slot && slide.fixups[1].value == signed_pointer.pointer,
           "v5 recreates tagged pointers and signs authenticated pointers using the slid slot");

    GuestAddressSpace address_space;
    const auto original = bytes;
    const auto mapped = map_shared_cache_member(bytes, parsed.index, address_space, config);
    expect(mapped && mapped.authenticated_slots == slide.authenticated_slots && mapped.fixup_count == 2 &&
               read_pointer(address_space, data_address + config.slide + 0x20) == tagged &&
               read_pointer(address_space, auth_slot) == signed_pointer.pointer && bytes == original &&
               address_space.probe_write(auth_slot, 8).error == VmError::protection,
           "cache mapping applies fixups to guest copies and preserves file bytes and protections");

    GuestAddressSpace preferred_vm;
    config.slide = 0;
    const auto preferred = map_shared_cache_member(bytes, parsed.index, preferred_vm, config);
    expect(preferred && read_pointer(preferred_vm, data_address + 0x20) == ((0xabULL << 56) | (kCacheBase + 0x120)),
           "cache pointers are decoded even at zero slide");
    std::array<std::byte, 4> instruction{};
    expect(preferred_vm.fetch_code(kCacheBase + kHeaderOffset, instruction) && instruction[0] == std::byte{0xcf},
           "cache text is available to the normal guest instruction fetch");

    auto input = std::make_shared<const std::vector<std::byte>>(bytes);
    {
        GuestAddressSpace native, another;
        auto deferred = config;
        deferred.slide = 0x4000;
        deferred.defer_fixup_pages = true;
        deferred.pointer_auth = nullptr;
        expect(map_shared_cache_member(*input, parsed.index, native, deferred, input->size(), input).slide_error ==
                   SharedCacheSlideError::pointer_auth_required && !native.region_count(),
               "deferral still rejects missing authentication at mapping time");
        auto other_keys = keys;
        other_keys.values[2] = {11, 22};
        const auto other_pointer = PointerAuthenticator(other_keys).sign(kCacheBase + deferred.slide + 0x240,
            PointerAuthKey::data_a, discriminator);
        {
            auto local_index = parsed.index;
            const std::array members{SharedCacheFileView{*input, &local_index, input}};
            PointerAuthenticator local_signer(keys);
            deferred.pointer_auth = &local_signer;
            const auto result = map_shared_cache_set(members, native, deferred, input->size(), false);
            expect(result && result.mapping.fixup_count == 2 && result.mapping.fixup_page_count == 1 &&
                       result.mapping.authenticated_slots.empty() && !native.resident_page_count() &&
                       !native.page_events().faults() && native.page_status(auth_slot).external,
                   "native validation charges both pointers while leaving the data page cold");
            local_signer = PointerAuthenticator(other_keys);
            const auto other = map_shared_cache_set(members, another, deferred, input->size(), true);
            expect(other && other.mapping.authenticated_slots == slide.authenticated_slots && !another.resident_bytes(),
                   "slot metadata can be retained without allocating a page");
        }
        expect(read_pointer(native, auth_slot) == signed_pointer.pointer && read_pointer(native, auth_slot - 8) == tagged &&
                   read_pointer(another, auth_slot) == other_pointer.pointer && native.resident_page_count() == 1 &&
                   native.page_status(auth_slot).referenced && !native.page_status(auth_slot).modified &&
                   native.page_events().cow_faults == 1 && native.peak_resident_bytes() == GuestAddressSpace::kPageSize &&
                   *input == original, "faults retain the process signer, region and slide after the caller releases them");
    }
    {
        const std::array members{SharedCacheFileView{*input, &parsed.index, input}};
        GuestAddressSpace native;
        const auto result = map_shared_cache_set(members, native, config, input->size(), false);
        expect(result && result.mapping.authenticated_slots.empty() && result.mapping.fixup_count == 2 &&
                   result.mapping.fixup_page_count == 1 && read_pointer(native, data_address + 0x28) ==
                       read_pointer(preferred_vm, data_address + 0x28),
               "native mapping signs slots while discarding unused slot metadata");
        GuestAddressSpace graph;
        const auto retained = map_shared_cache_set(members, graph, config, input->size(), true);
        expect(retained && retained.mapping.authenticated_slots == preferred.authenticated_slots &&
                   retained.mapping.authenticated_slots.size() == 1, "graph mapping retains initializer metadata");
    }
    std::weak_ptr<const std::vector<std::byte>> retained = input;
    GuestAddressSpace private_vm;
    const auto private_mapping = map_shared_cache_member(*input, parsed.index, private_vm, config,
                                                         input->size(), input);
    expect(private_mapping && private_mapping.fixup_page_count == 1 && private_vm.resident_page_count() == 1 &&
               private_vm.page_status(kCacheBase).external && private_vm.page_status(data_address).copied &&
               read_pointer(private_vm, data_address + 0x20) == ((0xabULL << 56) | (kCacheBase + 0x120)) &&
               *input == original,
           "private cache mappings copy only fixup pages and preserve the backing bytes");
    input.reset();
    expect(!retained.expired() && private_vm.fetch_code(kCacheBase + kHeaderOffset, instruction),
           "the guest retains cache text after the caller releases its view");
    expect(private_vm.unmap(kCacheBase, 0x4000) && private_vm.unmap(data_address, 0x4000) && retained.expired(),
           "unmapping the last cache range releases the retained file");

    GuestAddressSpace collision_vm;
    expect(static_cast<bool>(collision_vm.map(data_address, 0x4000, Protection::read)),
           "caller occupies the second cache mapping");
    const auto collision = map_shared_cache_member(bytes, parsed.index, collision_vm, config);
    expect(collision.vm_error == VmError::overlap && collision_vm.mappings().size() == 1 &&
               !collision_vm.probe_mapped(kCacheBase, 1),
           "a later mapping collision rolls back earlier cache mappings and preserves the caller mapping");
    expect(map_shared_cache_member(bytes, parsed.index, collision_vm, config, 0x4000).vm_error ==
               VmError::resource_exhausted,
           "cache copy size is bounded before new mappings are made");

    put(bytes, data_offset + 0x28, second_pointer | (0x7ffULL << 52), 8);
    const auto malformed = decode_shared_cache_slide(bytes, parsed.index, config);
    expect(malformed.error == SharedCacheSlideError::malformed_chain && malformed.fixups.empty(),
           "a chain leaving its page invalidates the whole decoded list");
    put(bytes, data_offset + 0x28, second_pointer, 8);
    config.max_fixups = 1;
    expect(decode_shared_cache_slide(bytes, parsed.index, config).error == SharedCacheSlideError::fixup_limit,
           "cache fixups share a caller-specified work limit");
    config.max_fixup_pages = 0;
    expect(decode_shared_cache_slide(bytes, parsed.index, config).error == SharedCacheSlideError::fixup_page_limit,
           "the loader bounds private page allocation before mapping cache ranges");
    put(bytes, data_record + 8, 0x2000, 8);
    expect(parse_shared_cache_index(bytes).error == SharedCacheError::invalid_slide_table,
           "a slide table must mirror the mapping it describes");
}

void check_older_slide_formats() {
    using namespace macosarm;
    using namespace macosarm::dyld;
    constexpr std::size_t info = 0x7000;
    constexpr std::size_t data_file = 0x4000;
    constexpr std::uint64_t data_vm = kCacheBase + 0x8000;
    constexpr std::uint64_t tag = 0xcdULL << 56;
    auto bytes = make_cache(false);
    put(bytes, 56, info, 8);
    put(bytes, 64, 46, 8);
    put(bytes, info, 2);
    put(bytes, info + 4, 0x4000);
    put(bytes, info + 8, 40);
    put(bytes, info + 12, 1);
    put(bytes, info + 16, 42);
    put(bytes, info + 20, 2);
    put(bytes, info + 24, 0x00ffff0000000000ULL, 8);
    put(bytes, info + 40, 0x8000, 2); // extra index 0
    put(bytes, info + 42, 1, 2); // first chain starts at byte 4
    put(bytes, info + 44, 0x8008, 2); // last chain starts at byte 32
    put(bytes, data_file + 4, tag | (kCacheBase + 0x100) | (2ULL << 40), 8);
    put(bytes, data_file + 12, 0, 8); // chain link with no target
    put(bytes, data_file + 32, kCacheBase + 0x200, 8);

    const auto parsed = parse_shared_cache_index(bytes);
    expect(parsed && parsed.index.mappings[1].slide_info_size == 46, "legacy cache locates v2 data slide info");
    if (!parsed) return;
    SharedCacheSlideConfig config;
    config.slide = 0x4000;
    const auto v2 = decode_shared_cache_slide(bytes, parsed.index, config);
    expect(v2 && v2.fixups.size() == 3 && v2.fixup_page_count == 1 &&
               v2.fixups[0].address == data_vm + config.slide + 4 &&
               v2.fixups[0].value == (tag | (kCacheBase + config.slide + 0x100)) &&
               v2.fixups[1].value == 0 && v2.fixups[2].value == kCacheBase + config.slide + 0x200,
            "v2 supports four-byte strides, multiple chains, tags and null targets");
    GuestAddressSpace vm;
    const auto mapped = map_shared_cache_member(bytes, parsed.index, vm, config);
    expect(mapped && mapped.fixup_count == 3 && mapped.fixup_page_count == 1 &&
               read_pointer(vm, data_vm + config.slide + 4) == (tag | (kCacheBase + config.slide + 0x100)) &&
               read_pointer(vm, data_vm + config.slide + 32) == kCacheBase + config.slide + 0x200,
           "v2 extra chains share the same output page");
    {
        auto file = std::make_shared<const std::vector<std::byte>>(bytes);
        GuestAddressSpace lazy;
        config.defer_fixup_pages = true;
        expect(map_shared_cache_member(*file, parsed.index, lazy, config, file->size(), file) && !lazy.resident_bytes() &&
                   read_pointer(lazy, data_vm + config.slide + 4) == (tag | (kCacheBase + config.slide + 0x100)) &&
                   read_pointer(lazy, data_vm + config.slide + 12) == 0 &&
                   read_pointer(lazy, data_vm + config.slide + 32) == kCacheBase + config.slide + 0x200,
               "a deferred v2 page includes unaligned slots, nulls and extra chains");
    }
    put(bytes, info + 44, 0x8002, 2);
    const auto overlap = decode_shared_cache_slide(bytes, parsed.index, config);
    expect(overlap.error == SharedCacheSlideError::malformed_chain && overlap.fixups.empty(),
           "overlapping v2 slots invalidate the full patch list");

    put(bytes, info, 3);
    put(bytes, info + 8, 1);
    put(bytes, info + 16, kCacheBase, 8);
    put(bytes, info + 24, 0x20, 2);
    put(bytes, data_file + 0x20, (0xcdULL << 43) | (kCacheBase + 0x100) | (1ULL << 51), 8);
    constexpr std::uint16_t diversity = 0x1234;
    put(bytes, data_file + 0x28, 0x200ULL | (std::uint64_t{diversity} << 32) |
        (1ULL << 48) | (3ULL << 49) | (1ULL << 63), 8);
    PointerAuthKeySet keys{};
    keys.values[3] = {0x12345678abcdef00ULL, 0xfedcba9876543210ULL};
    const PointerAuthenticator signer(keys);
    config.pointer_auth = &signer;
    const auto v3 = decode_shared_cache_slide(bytes, parsed.index, config);
    const auto slot = data_vm + config.slide + 0x28;
    const auto expected = signer.sign(kCacheBase + config.slide + 0x200, PointerAuthKey::data_b,
                                     PointerAuthenticator::blend_discriminator(slot, diversity));
    expect(v3 && v3.fixups.size() == 2 && v3.fixups[0].value == (tag | (kCacheBase + config.slide + 0x100)) &&
               expected && v3.fixups[1].value == expected.pointer &&
               v3.authenticated_slots == std::vector<AuthenticatedFixupSlot>{{slot, PointerAuthKey::data_b, diversity, true}},
            "v3 decodes tagged addresses and authenticates using all encoded key bits");
    auto file = std::make_shared<const std::vector<std::byte>>(bytes);
    GuestAddressSpace lazy;
    expect(map_shared_cache_member(*file, parsed.index, lazy, config, file->size(), file) && !lazy.resident_bytes() &&
               read_pointer(lazy, slot) == expected.pointer && read_pointer(lazy, slot - 8) == (tag | (kCacheBase + config.slide + 0x100)),
           "deferred v3 pointers preserve tags and the selected signing key");
}

void check_streamed_pages() {
    using namespace macosarm;
    using namespace macosarm::dyld;
    constexpr std::size_t page = GuestAddressSpace::kPageSize;
    constexpr auto info = 3 * page;
    auto bytes = std::make_shared<std::vector<std::byte>>(info + 48, std::byte{0x5a});
    put(*bytes, info, 5);
    put(*bytes, info + 4, 4096);
    put(*bytes, info + 8, 12);
    put(*bytes, info + 16, kCacheBase, 8);
    for (std::size_t i = 0; i < 12; ++i) put(*bytes, info + 24 + 2 * i, 0xffff, 2);
    // Two 4 KiB slide pages in one guest page, then an untouched guest page
    // and a dense chain that reaches the last valid word in the mapping.
    put(*bytes, info + 24, 0, 2);
    put(*bytes, info + 30, 4088, 2);
    put(*bytes, 0, 0x88, 8);
    put(*bytes, page - 8, 0x100, 8);
    for (std::size_t i = 8; i < 12; ++i) {
        put(*bytes, info + 24 + 2 * i, 0, 2);
        for (std::size_t offset = 0; offset < 4096; offset += 8) {
            const auto pos = i * 4096 + offset;
            put(*bytes, pos, pos | (offset == 4088 ? 0ULL : 1ULL << 52), 8);
        }
    }
    SharedCacheIndex index;
    index.mappings.push_back({kCacheBase, info, 0, 3, 1, info, 48});
    SharedCacheSlideConfig config;
    config.slide = page;
    config.max_fixups = 2050;
    config.max_fixup_pages = 2;
    const auto base = kCacheBase + config.slide;
    {
        const auto decoded = decode_shared_cache_slide(*bytes, index, config);
        GuestAddressSpace vm;
        const auto mapped = map_shared_cache_member(*bytes, index, vm, config, info, bytes);
        expect(decoded && mapped && mapped.fixup_count == 2050 && mapped.fixup_page_count == 2 &&
                   vm.resident_page_count() == 2 && vm.page_status(base + page).external,
               "streaming counts 16 KiB guest pages and leaves skipped pages file-backed");
        for (const auto& fixup : decoded.fixups) {
            expect(read_pointer(vm, fixup.address) == fixup.value, "streamed value matches independent decode output");
        }
        expect(read_pointer(vm, base + 8) == 0x5a5a5a5a5a5a5a5aULL && (*bytes)[0] == std::byte{0x88} &&
                   !vm.page_status(base).modified, "staged pages preserve surrounding bytes, source and guest dirty state");
    }
    GuestAddressSpace vm;
    const auto epoch = vm.code_generation();
    const auto fails = [&](SharedCacheSlideError error) {
        const auto result = map_shared_cache_member(*bytes, index, vm, config, info, bytes);
        return result.slide_error == error && result.fixup_count == 0 && result.authenticated_slots.empty() &&
               vm.mappings().empty() && !vm.resident_page_count() && vm.code_generation() == epoch;
    };
    --config.max_fixups;
    expect(fails(SharedCacheSlideError::fixup_limit), "last fixup over budget publishes no pages");
    ++config.max_fixups;
    --config.max_fixup_pages;
    expect(fails(SharedCacheSlideError::fixup_page_limit), "second guest page over budget publishes no pages");
    ++config.max_fixup_pages;
    put(*bytes, info - 8, 1ULL << 52, 8);
    expect(fails(SharedCacheSlideError::malformed_chain), "late malformed link discards already staged pages");
    config.defer_fixup_pages = true;
    expect(fails(SharedCacheSlideError::malformed_chain), "cold pages are validated even if never accessed");
    put(*bytes, info - 8, 0, 8);

    {
        GuestAddressSpace lazy;
        auto retained = std::make_shared<const std::vector<std::byte>>(*bytes);
        const std::weak_ptr<const std::vector<std::byte>> lifetime = retained;
        const auto mapped = map_shared_cache_member(*retained, index, lazy, config, info, retained);
        retained.reset();
        constexpr auto rw = Protection::read | Protection::write;
        expect(mapped && !lifetime.expired() && mapped.fixup_page_count == 2 && !lazy.resident_page_count() &&
                   lazy.protect_range(base + 2 * page, page, rw, true) && lazy.probe_write(base + 2 * page, 8) &&
                   read_pointer(lazy, base + page) == 0x5a5a5a5a5a5a5a5aULL && !lazy.resident_bytes(),
               "protection splits, probes and reads of untouched file pages do not fault in chains");
        auto forked = lazy.clone();
        const std::array marker{std::byte{0xb3}};
        expect(forked.write(base + 2 * page, marker) && read_pointer(forked, base + 2 * page) == base + 2 * page + 0xb3 &&
                   read_pointer(forked, base + info - 16) == base + info - 16 && forked.resident_page_count() == 1 &&
                   forked.page_status(base + 2 * page).modified && !lazy.resident_page_count(),
               "partial first write faults in all four chains privately after fork");
        expect(lazy.load_bytes(base + 8, marker) && read_pointer(lazy, base) == base + 0x88 &&
                   read_pointer(lazy, base + page - 8) == base + 0x100 && !lazy.page_status(base).modified &&
                   read_pointer(lazy, base + 2 * page) == base + 2 * page && lazy.resident_page_count() == 2 &&
                   lazy.page_events().cow_faults == 2 && !lazy.page_events().zero_fills,
               "partial loader population preserves neighboring fixups and clean state");
        auto child = lazy.clone();
        expect(child.shared_resident_page_count() == 2 && child.write(base + 2 * page, marker) &&
                   child.shared_resident_page_count() == 1 && read_pointer(lazy, base + 2 * page) == base + 2 * page &&
                   child.page_events().cow_faults == 1, "fork detaches an already relocated page exactly once");
        expect(lazy.unmap_range(base, info) && forked.unmap_range(base, info) && child.unmap_range(base, info) &&
                   lifetime.expired(), "last unmap releases file and deferred chain data across forks");
    }

    SharedCacheIndex second = index;
    second.mappings[0].address += 4 * page;
    second.uuid[0] = std::byte{1};
    index.subcaches.push_back({".01", second.mappings[0].address, second.uuid});
    const std::array members{SharedCacheFileView{*bytes, &index, bytes}, SharedCacheFileView{*bytes, &second, bytes}};
    config.max_fixups *= 2;
    config.max_fixup_pages = 3;
    const auto limited = map_shared_cache_set(members, vm, config, 2 * info, false);
    expect(limited.mapping.slide_error == SharedCacheSlideError::fixup_page_limit && !limited.mapping.fixup_count &&
               vm.mappings().empty() && !vm.resident_page_count(), "cross-member budget failure rolls back the first member");
    config.max_fixup_pages = 4;
    config.defer_fixup_pages = false;
    const auto combined = map_shared_cache_set(members, vm, config, 2 * info, false);
    expect(combined && combined.mapping.fixup_count == 4100 && combined.mapping.fixup_page_count == 4 &&
               vm.resident_page_count() == 4, "set returns cumulative fixup counts");
}

} // namespace

int main() {
    using macosarm::dyld::parse_shared_cache_index;

    check_slide_and_mapping();
    check_older_slide_formats();
    check_streamed_pages();

    for (const bool modern : {false, true}) {
        const auto bytes = make_cache(modern);
        const auto parsed = parse_shared_cache_index(bytes);
        expect(parsed && parsed.index.mappings.size() == 2 && parsed.index.images.size() == 1,
               "legacy and modern ARM64 cache tables parse");
        if (parsed && parsed.index.images.size() == 1) {
            const auto& image = parsed.index.images.front();
            expect(image.path == kInstallName && image.header_address == kCacheBase + kHeaderOffset &&
                       image.header_file_offset == kHeaderOffset && image.header_size == kHeaderAndCommandsSize,
                   "cache image path identifies the exact header VM address, file offset and command span");
        }
    }

    const auto cache = make_cache(true);
    const auto embedded = std::span(cache).subspan(kHeaderOffset, kHeaderAndCommandsSize);
    const auto metadata = macosarm::macho::parse_load_command_metadata(embedded);
    expect(metadata && metadata.image.dependencies.size() == 1 &&
               metadata.image.dependencies.front().path == kDependency &&
               metadata.image.segments.size() == 1 && metadata.image.segments.front().file_offset == kHeaderOffset,
           "embedded Mach-O command metadata preserves imports and cache-relative segment offsets");
    expect(!macosarm::macho::parse(embedded) &&
               !macosarm::macho::parse_load_command_metadata(embedded.first(embedded.size() - 1)),
           "standalone bounds and embedded command truncation remain enforced");

    auto broken = make_cache(true);
    put(broken, kMappingOffset + 32, kCacheBase, 8);
    expect(!parse_shared_cache_index(broken), "overlapping VM ranges are rejected");

    broken = make_cache(true);
    put(broken, kMappingOffset + 48, 0, 8);
    expect(!parse_shared_cache_index(broken), "overlapping file ranges are rejected");

    broken = make_cache(true);
    put(broken, kImageTable + 24, broken.size() - 1);
    broken.back() = std::byte{'/'};
    expect(!parse_shared_cache_index(broken), "unterminated install names are rejected");

    broken = make_cache(true);
    put(broken, kImageTable, kCacheBase + 0x4000 - 8, 8);
    expect(!parse_shared_cache_index(broken), "a truncated embedded Mach-O header is rejected");

    broken = make_cache(true);
    put(broken, kHeaderOffset + 20, 0x4000);
    expect(!parse_shared_cache_index(broken), "embedded commands cannot extend past the owning mapping");

    broken = make_cache(true);
    put(broken, 0x1c4, 0xffffffffU);
    expect(!parse_shared_cache_index(broken), "image counts cannot exceed the table or parser limit");

    auto split = make_cache(true);
    constexpr std::size_t subcache_table = 0x340;
    put(split, 0x188, subcache_table);
    put(split, 0x18c, 1);
    put(split, subcache_table, 1);
    put(split, subcache_table + 16, 0xc000, 8);
    put_string(split, subcache_table + 24, ".01");
    const auto member_address = kCacheBase + 0xc000 + kHeaderOffset;
    put(split, kImageTable, member_address, 8);
    const auto split_index = parse_shared_cache_index(split);
    expect(split_index && split_index.index.images.size() == 1 &&
               split_index.index.subcaches.size() == 1 &&
               split_index.index.subcaches.front().uuid.front() == std::byte{1} &&
               split_index.index.subcaches.front().address == kCacheBase + 0xc000 &&
               !split_index.index.images.front().header_file_offset &&
               split_index.index.images.front().required_subcache == ".01",
           "a declared split cache can index an image whose header is in another member");

    auto member = make_cache(true);
    put(member, 0x58, 1);
    put(member, 0x1c0, 0);
    put(member, 0x1c4, 0);
    put(member, kMappingOffset, kCacheBase + 0xc000, 8);
    put(member, kMappingOffset + 32, kCacheBase + 0x10000, 8);
    put(member, kHeaderOffset + 32 + 24, member_address, 8);
    auto member_index = parse_shared_cache_index(member);
    expect(member_index && member_index.index.uuid.front() == std::byte{1} && member_index.index.images.empty(),
           "a subcache can have mappings and a UUID while the main file owns the image table");
    if (!member_index) {
        return EXIT_FAILURE;
    }
    auto member_header = macosarm::dyld::shared_cache_image_header(member, member_index.index, member_address);
    expect(member_header.data() == member.data() + kHeaderOffset && member_header.size() == kHeaderAndCommandsSize,
           "the indexed VM address resolves to the subcache Mach-O command span");
    expect(macosarm::dyld::shared_cache_image_header(member, member_index.index, kCacheBase).empty(),
           "a header lookup refuses addresses outside the selected member");

    constexpr std::array trie{
        std::byte{0}, std::byte{1}, std::byte{'_'}, std::byte{'f'}, std::byte{0}, std::byte{6},
        std::byte{2}, std::byte{0}, std::byte{0x40}, std::byte{0}};
    const auto& linkedit = member_index.index.mappings.back();
    for (std::size_t index = 0; index < trie.size(); ++index) {
        member.at(linkedit.file_offset + index) = trie[index];
    }
    macosarm::macho::Image embedded_image = metadata.image;
    constexpr std::uint32_t linkedit_offset = 0x14000;
    embedded_image.segments.push_back({"__LINKEDIT", linkedit.address, 0x4000, linkedit_offset, 0x4000, 1, 1});
    embedded_image.dyld_info.export_trie = {linkedit_offset, static_cast<std::uint32_t>(trie.size()), true};
    const auto& range = macosarm::dyld::image_export_range(embedded_image);
    const auto export_address = macosarm::dyld::shared_cache_linkedit_address(embedded_image, range);
    expect(export_address == linkedit.address, "LINKEDIT translation uses the segment VM address and file offset");
    if (export_address) {
        const auto payload = macosarm::dyld::shared_cache_bytes(member, member_index.index, *export_address, range.size);
        const auto exports = macosarm::dyld::parse_exports_trie(payload);
        expect(exports && exports.symbols.size() == 1 && exports.symbols.front().name == "_f" &&
                   exports.symbols.front().value == 0x40,
               "export tries can be read through a cache member's mappings when recorded and actual offsets differ");
    }
    expect(!macosarm::dyld::shared_cache_linkedit_address(embedded_image, {linkedit_offset + 0x3ffc, 8, true}) &&
               macosarm::dyld::shared_cache_bytes(member, member_index.index, linkedit.address + 0x3ffc, 8).empty(),
           "LINKEDIT payloads must fit in both the segment and the backing mapping");

    if (split_index) {
        using namespace macosarm;
        using namespace macosarm::dyld;
        const std::array members{SharedCacheFileView{split, &split_index.index},
                                 SharedCacheFileView{member, &member_index.index}};
        DependencyGraphConfig config;
        config.shared_cache = members;
        macho::Image root;
        root.dependencies.push_back({std::string(kInstallName), macho::DylibLoadKind::normal});
        GuestAddressSpace vm;
        constexpr auto caller_address = kCacheBase - 0x4000;
        expect(static_cast<bool>(vm.map(caller_address, 0x4000, Protection::read)), "caller mapping is available");
        const auto caller_allocation = vm.allocation_id_at(caller_address);
        const auto missing = load_dependency_graph(root, {}, {}, "/bin/fixture", "/bin/fixture", vm, {}, config);
        expect(missing.error == DependencyGraphError::dependency_not_found && missing.graph.images.empty() &&
                   vm.mappings().size() == 1 && vm.allocation_id_at(caller_address) == caller_allocation,
               "a missing transitive cache dependency rolls back every cache member and preserves the caller");
        put(member, kHeaderOffset + 32 + 72, macho::kLcLoadWeakDylib);
        const auto retry = load_dependency_graph(root, {}, {}, "/bin/fixture", "/bin/fixture", vm, {}, config);
        expect(retry && retry.graph.images.size() == 2 && vm.mappings().size() == 5 &&
                   retry.graph.images[1].dependencies.front().state == GraphDependencyState::missing_weak &&
                   vm.allocation_id_at(caller_address) == caller_allocation,
               "a corrected transitive dependency permits the same cache set to be mapped on retry");
    }

    put(split, 0x188, 0);
    put(split, 0x18c, 0);
    expect(!parse_shared_cache_index(split), "a single cache member must contain the indexed header");

    if (failures == 0) {
        std::cout << "dyld shared-cache metadata passed\n";
    }
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
