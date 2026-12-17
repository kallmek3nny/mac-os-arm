#include "macosarm/dyld_graph.hpp"

#include <algorithm>
#include <unordered_map>
#include <utility>

namespace macosarm::dyld {
namespace {

[[nodiscard]] LoadError place_dependency(
    macho::Image& image,
    macho::InitializerMetadata& initializers,
    const GuestAddressSpace& address_space,
    const DependencyGraphConfig& config,
    std::uint64_t& slide) {
    constexpr std::uint64_t mask = GuestAddressSpace::kPageSize - 1;
    constexpr std::uint64_t maximum = std::numeric_limits<std::uint64_t>::max();
    const auto text = std::find_if(image.segments.begin(), image.segments.end(), [](const auto& segment) {
        return segment.name == "__TEXT";
    });
    if (text == image.segments.end()) {
        return LoadError::missing_text_segment;
    }
    if (text->vm_address < text->file_offset) {
        return LoadError::malformed_segment;
    }
    const std::uint64_t origin = text->vm_address - text->file_offset;
    if ((origin & mask) != 0) {
        return LoadError::unaligned_segment;
    }
    std::uint64_t extent = 0;
    for (const auto& segment : image.segments) {
        if (segment.vm_size == 0) {
            continue;
        }
        if (segment.vm_address < origin || segment.vm_size > maximum - mask) {
            return LoadError::malformed_segment;
        }
        const std::uint64_t size = (segment.vm_size + mask) & ~mask;
        if (size > maximum - segment.vm_address) {
            return LoadError::malformed_segment;
        }
        extent = std::max(extent, segment.vm_address - origin + size);
    }
    const auto mappings = address_space.mappings();
    const bool collides = std::any_of(mappings.begin(), mappings.end(), [&](const auto& mapping) {
        return origin < mapping.base + mapping.size && mapping.base < origin + extent;
    });
    if (!collides) {
        return LoadError::none;
    }
    if ((config.relocation_base & mask) != 0 || (config.relocation_limit & mask) != 0 ||
        config.relocation_base >= config.relocation_limit) {
        return LoadError::address_space_exhausted;
    }
    std::uint64_t candidate = std::max(origin, config.relocation_base);
    for (const auto& mapping : mappings) {
        if (candidate > config.relocation_limit || extent > config.relocation_limit - candidate) {
            return LoadError::address_space_exhausted;
        }
        if (mapping.base + mapping.size <= candidate) {
            continue;
        }
        if (mapping.base >= candidate + extent) {
            break;
        }
        candidate = mapping.base + mapping.size;
    }
    if (candidate > config.relocation_limit || extent > config.relocation_limit - candidate) {
        return LoadError::address_space_exhausted;
    }
    const std::uint64_t displacement = candidate - origin;
    for (const auto& section : initializers.pointer_sections) {
        if (section.address > maximum - displacement) {
            return LoadError::malformed_segment;
        }
    }
    if (initializers.routines.present && initializers.routines.address > maximum - displacement) {
        return LoadError::malformed_segment;
    }
    for (auto& segment : image.segments) {
        if (segment.vm_size != 0) {
            segment.vm_address += displacement;
        }
    }
    for (auto& section : initializers.pointer_sections) {
        section.address += displacement;
    }
    if (initializers.routines.present && initializers.routines.address != 0) {
        initializers.routines.address += displacement;
    }
    slide = displacement;
    return LoadError::none;
}

[[nodiscard]] bool has_unsupported_relocations(const macho::Image& image) noexcept {
    return image.dyld_info.weak_bind.size != 0 || image.dyld_info.lazy_bind.size != 0 ||
        image.dynamic_symbol_table.local_relocation_count != 0 ||
        image.dynamic_symbol_table.external_relocation_count != 0;
}

class GraphLoader {
public:
    GraphLoader(
        const macho::Image& root_image,
        std::span<const std::byte> root_file_bytes,
        const LoadedImage& root_mapping,
        std::string_view root_path,
        std::string_view executable_path,
        GuestAddressSpace& address_space,
        const ImageLookup& lookup,
        const DependencyGraphConfig& config)
        : root_image_(root_image),
          root_file_bytes_(root_file_bytes),
          root_mapping_(root_mapping),
          root_path_(root_path),
          executable_path_(executable_path),
          address_space_(address_space),
          lookup_(lookup),
          config_(config) {}

    [[nodiscard]] DependencyGraphResult run() {
        if (config_.max_images == 0) {
            result_.error = DependencyGraphError::image_limit;
            result_.failed_image_index = 0;
            return std::move(result_);
        }
        if (has_unsupported_relocations(root_image_)) {
            result_.load_error = LoadError::unsupported_relocations;
            (void)fail(DependencyGraphError::load_failure, 0);
            return std::move(result_);
        }

        macho::InitializerMetadata root_initializer_metadata;
        if (!root_file_bytes_.empty()) {
            macho::InitializerMetadataResult root_initializers =
                macho::parse_initializer_metadata(root_file_bytes_);
            if (!root_initializers) {
                result_.error = DependencyGraphError::initializer_metadata_failure;
                result_.failed_image_index = 0;
                result_.initializer_error = root_initializers.error;
                return std::move(result_);
            }
            root_initializer_metadata = std::move(root_initializers.metadata);
        }

        ChainedFixupPayloadResult root_fixups = copy_image_chained_fixup_payload(
            root_image_,
            root_file_bytes_,
            config_.max_chained_fixup_payload_bytes);
        if (!root_fixups) {
            result_.error = DependencyGraphError::fixups_payload_failure;
            result_.failed_image_index = 0;
            result_.fixups_payload_error = root_fixups.error;
            return std::move(result_);
        }
        auto root_rebases = fixup_payload_detail::copy_range(root_image_.dyld_info.rebase,
            root_file_bytes_, config_.max_chained_fixup_payload_bytes);
        if (!root_rebases) {
            result_.error = DependencyGraphError::fixups_payload_failure;
            result_.failed_image_index = 0;
            result_.fixups_payload_error = root_rebases.error;
            return std::move(result_);
        }
        auto root_binds = fixup_payload_detail::copy_range(root_image_.dyld_info.bind,
            root_file_bytes_, config_.max_chained_fixup_payload_bytes);
        if (!root_binds) {
            result_.fixups_payload_error = root_binds.error;
            (void)fail(DependencyGraphError::fixups_payload_failure, 0);
            return std::move(result_);
        }

        ExportTrieResult root_exports = parse_image_exports(root_image_, root_file_bytes_);
        if (!root_exports) {
            result_.error = DependencyGraphError::exports_failure;
            result_.failed_image_index = 0;
            result_.exports_error = root_exports.error;
            return std::move(result_);
        }

        GraphImage root;
        root.path = std::string(root_path_);
        root.image = root_image_;
        root.initializers = std::move(root_initializer_metadata);
        root.mapping = root_mapping_;
        root.exports = std::move(root_exports.symbols);
        root.chained_fixups_payload = std::move(root_fixups.payload);
        root.rebase_opcodes = std::move(root_rebases.payload);
        root.bind_opcodes = std::move(root_binds.payload);
        root.owns_mapping = false;
        result_.graph.images.push_back(std::move(root));
        path_to_index_.emplace(result_.graph.images.front().path, 0);

        const std::vector<RunPathEntry> no_inherited_runpaths;
        try {
            if (!load_dependencies(0, no_inherited_runpaths, 0)) {
                rollback();
            } else {
                retain_initializer_authentication();
            }
        } catch (...) {
            rollback();
            throw;
        }
        return std::move(result_);
    }

private:
    [[nodiscard]] bool fail(
        DependencyGraphError error,
        std::size_t image_index,
        std::size_t dependency_index = DependencyGraphResult::kNoDependency) {
        result_.error = error;
        result_.failed_image_index = image_index;
        result_.failed_dependency_index = dependency_index;
        return false;
    }

    void rollback() noexcept {
        for (std::size_t image_cursor = result_.graph.images.size(); image_cursor > 1; --image_cursor) {
            const GraphImage& graph_image = result_.graph.images[image_cursor - 1];
            if (!graph_image.owns_mapping) {
                continue;
            }
            for (auto segment = graph_image.image.segments.rbegin();
                 segment != graph_image.image.segments.rend(); ++segment) {
                if (segment->vm_size != 0) {
                    // load_shared_image already validated the rounded range;
                    // exact unmap must use that same size for partial pages.
                    constexpr std::uint64_t mask = GuestAddressSpace::kPageSize - 1;
                    const std::uint64_t size = (segment->vm_size + mask) & ~mask;
                    (void)address_space_.unmap(segment->vm_address, size);
                }
            }
        }
        if (cache_mapped_) {
            unmap_shared_cache_set(config_.shared_cache, address_space_, config_.shared_cache_fixups.slide);
        }
        result_.graph.images.clear();
        result_.graph.cache_authenticated_slots.clear();
        path_to_index_.clear();
    }

    [[nodiscard]] bool map_cache() {
        if (cache_mapped_) {
            return true;
        }
        auto mapped = map_shared_cache_set(config_.shared_cache, address_space_, config_.shared_cache_fixups,
                                           config_.max_shared_cache_bytes, true);
        if (!mapped) {
            result_.vm_error = mapped.mapping.vm_error;
            result_.cache_slide_error = mapped.mapping.slide_error;
            result_.cache_error_detail = std::move(mapped.detail);
            return false;
        }
        cache_mapped_ = true;
        pending_cache_slots_ = std::move(mapped.mapping.authenticated_slots);
        std::sort(pending_cache_slots_.begin(), pending_cache_slots_.end(), [](const auto& left, const auto& right) {
            return left.storage_address < right.storage_address;
        });
        return true;
    }

    void retain_initializer_authentication() {
        if (pending_cache_slots_.empty()) return;
        auto& slots = result_.graph.cache_authenticated_slots;
        for (const auto& image : result_.graph.images) {
            if (image.owns_mapping) continue;
            for (const auto& section : image.initializers.pointer_sections) {
                if (section.image_offsets || section.size == 0) continue;
                auto slot = std::lower_bound(pending_cache_slots_.begin(), pending_cache_slots_.end(), section.address,
                    [](const auto& entry, std::uint64_t address) { return entry.storage_address < address; });
                while (slot != pending_cache_slots_.end() && slot->storage_address - section.address < section.size) {
                    slots.push_back(*slot++);
                }
            }
        }
        std::sort(slots.begin(), slots.end(), [](const auto& left, const auto& right) {
            return left.storage_address < right.storage_address;
        });
        slots.erase(std::unique(slots.begin(), slots.end()), slots.end());
    }

    [[nodiscard]] bool load_cache_image(const SharedCacheImage& cached, GraphImage& child) {
        const auto members = config_.shared_cache;
        const auto& main = *members.front().index;
        const SharedCacheFileView* header_member = &members.front();
        if (cached.required_subcache) {
            const auto member = std::find_if(main.subcaches.begin(), main.subcaches.end(),
                [&](const auto& entry) { return entry.suffix == *cached.required_subcache; });
            if (member == main.subcaches.end()) {
                return false;
            }
            header_member = &members[1 + static_cast<std::size_t>(member - main.subcaches.begin())];
        }
        const auto header = shared_cache_image_header(header_member->bytes, *header_member->index, cached.header_address);
        auto parsed = macho::parse_load_command_metadata(header);
        if (!parsed || parsed.image.file_type != macho::kMhDylib) {
            result_.parse_error = parsed.error;
            result_.cache_error_detail = parsed ? "embedded image is not a dylib" : std::move(parsed.message);
            return false;
        }
        auto& image = parsed.image;
        const auto text = std::find_if(image.segments.begin(), image.segments.end(),
            [](const auto& segment) { return segment.name == "__TEXT"; });
        if (text == image.segments.end() || text->vm_address != cached.header_address ||
            header.size() > text->file_size || header.size() > text->vm_size) {
            result_.load_error = LoadError::malformed_segment;
            return false;
        }
        if (has_unsupported_relocations(image) || image.chained_fixups.size != 0 ||
            image.dyld_info.rebase.size != 0 || image.dyld_info.bind.size != 0) {
            result_.load_error = LoadError::unsupported_relocations;
            return false;
        }
        auto initializers = macho::parse_embedded_initializer_metadata(header);
        if (!initializers) {
            result_.initializer_error = initializers.error;
            result_.cache_error_detail = std::move(initializers.message);
            return false;
        }
        const auto& range = image_export_range(image);
        if (range.present && range.size != 0) {
            const auto address = shared_cache_linkedit_address(image, range);
            std::span<const std::byte> trie;
            if (address && range.size <= config_.max_chained_fixup_payload_bytes) {
                for (const auto& member : members) {
                    trie = shared_cache_bytes(member.bytes, *member.index, *address, range.size);
                    if (!trie.empty()) {
                        break;
                    }
                }
            }
            if (trie.empty()) {
                result_.exports_error = ExportTrieError::range_out_of_bounds;
                return false;
            }
            auto exports = parse_exports_trie(trie);
            if (!exports) {
                result_.exports_error = exports.error;
                return false;
            }
            child.exports = std::move(exports.symbols);
        }

        const auto slide = config_.shared_cache_fixups.slide;
        // Account for cache-owned coverage even if a caller mapping happens
        // to occupy an unrelated address within the shared region.
        for (auto& segment : image.segments) {
            if (segment.vm_size == 0) {
                continue;
            }
            const auto has_segment = [&](const SharedCacheFileView& member) {
                return std::any_of(member.index->mappings.begin(), member.index->mappings.end(), [&](const auto& mapping) {
                    if (segment.vm_address < mapping.address) {
                        return false;
                    }
                    const auto delta = segment.vm_address - mapping.address;
                    // Cache DATA_CONST is initially read-only even when the
                    // embedded header advertises write permission.
                    constexpr std::uint32_t write = static_cast<std::uint32_t>(Protection::write);
                    return delta <= mapping.size && segment.vm_size <= mapping.size - delta &&
                        (segment.initial_protection & ~mapping.max_protection) == 0 &&
                        (segment.initial_protection & ~write & ~mapping.initial_protection) == 0;
                });
            };
            if (!std::any_of(members.begin(), members.end(), has_segment)) {
                result_.load_error = LoadError::malformed_segment;
                return false;
            }
            // The enclosing cache mappings already passed overflow checks.
            segment.vm_address += slide;
            ++child.mapping.mapped_segments;
        }
        for (auto& section : initializers.metadata.pointer_sections) {
            section.address += slide;
        }
        auto& routines = initializers.metadata.routines;
        if (routines.present && routines.address != 0) {
            if (routines.address > std::numeric_limits<std::uint64_t>::max() - slide) {
                result_.load_error = LoadError::malformed_segment;
                return false;
            }
            routines.address += slide;
        }
        child.mapping.preferred_load_address = cached.header_address + slide;
        child.mapping.slide = slide;
        child.image = std::move(image);
        child.initializers = std::move(initializers.metadata);
        return true;
    }

    [[nodiscard]] bool load_dependencies(
        std::size_t image_index,
        const std::vector<RunPathEntry>& inherited_runpaths,
        std::size_t depth) {

        DependencyPlanContext context;
        context.executable_path = std::string(executable_path_);
        context.image_path = result_.graph.images[image_index].path;
        context.inherited_run_path_stack = inherited_runpaths;

        DependencyPlanResult plan = plan_dependencies(result_.graph.images[image_index].image, context);
        if (!plan) {
            result_.plan_error = plan.error;
            result_.path_error = plan.path_error;
            result_.failed_dependency_index = plan.failed_dependency_index;
            return fail(
                DependencyGraphError::dependency_plan_failure,
                image_index,
                plan.failed_dependency_index);
        }

        result_.graph.images[image_index].dependencies.reserve(plan.dependencies.size());
        for (std::size_t dependency_index = 0;
             dependency_index < plan.dependencies.size(); ++dependency_index) {
            const PlannedDependency& planned = plan.dependencies[dependency_index];

            GraphDependency edge;
            edge.dependency = planned.dependency;

            if (planned.dependency.kind == macho::DylibLoadKind::lazy) {
                edge.state = GraphDependencyState::deferred_lazy;
                result_.graph.images[image_index].dependencies.push_back(std::move(edge));
                continue;
            }

            bool located = false;
            bool already_loaded = false;
            std::size_t target_index = GraphDependency::kNoImage;
            std::string resolved_path;
            std::vector<std::byte> candidate_bytes;
            const SharedCacheImage* cached = nullptr;

            for (const std::string& candidate : planned.candidates) {
                const auto existing = path_to_index_.find(candidate);
                if (existing != path_to_index_.end()) {
                    located = true;
                    already_loaded = true;
                    target_index = existing->second;
                    resolved_path = candidate;
                    break;
                }

                if (!lookup_ && config_.shared_cache.empty()) {
                    return fail(DependencyGraphError::lookup_failure, image_index, dependency_index);
                }
                ImageLookupResult lookup_result = lookup_ ? lookup_(candidate) : ImageLookupResult{};
                switch (lookup_result.status) {
                case ImageLookupStatus::found:
                    located = true;
                    resolved_path = candidate;
                    candidate_bytes = std::move(lookup_result.bytes);
                    break;
                case ImageLookupStatus::not_found:
                    if (!config_.shared_cache.empty() && config_.shared_cache.front().index != nullptr) {
                        const auto& images = config_.shared_cache.front().index->images;
                        const auto image = std::find_if(images.begin(), images.end(),
                            [&](const auto& entry) { return entry.path == candidate; });
                        if (image != images.end()) {
                            cached = &*image;
                            located = true;
                            resolved_path = candidate;
                            const auto existing_image = cache_images_.find(cached->header_address);
                            if (existing_image != cache_images_.end()) {
                                already_loaded = true;
                                target_index = existing_image->second;
                                path_to_index_.emplace(candidate, target_index);
                            }
                        }
                    }
                    break;
                case ImageLookupStatus::failure:
                    return fail(DependencyGraphError::lookup_failure, image_index, dependency_index);
                }
                if (located) {
                    break;
                }
            }

            if (!located) {
                if (planned.dependency.kind == macho::DylibLoadKind::weak) {
                    edge.state = GraphDependencyState::missing_weak;
                    result_.graph.images[image_index].dependencies.push_back(std::move(edge));
                    continue;
                }
                return fail(DependencyGraphError::dependency_not_found, image_index, dependency_index);
            }

            if (already_loaded) {
                edge.state = GraphDependencyState::loaded;
                edge.resolved_path = std::move(resolved_path);
                edge.image_index = target_index;
                result_.graph.images[image_index].dependencies.push_back(std::move(edge));
                continue;
            }

            if (depth >= config_.max_depth) {
                return fail(DependencyGraphError::depth_limit, image_index, dependency_index);
            }
            if (result_.graph.images.size() >= config_.max_images) {
                return fail(DependencyGraphError::image_limit, image_index, dependency_index);
            }

            target_index = result_.graph.images.size();
            auto& child = result_.graph.images.emplace_back();
            child.path = resolved_path;
            if (cached != nullptr) {
                if (!map_cache() || !load_cache_image(*cached, child)) {
                    result_.cache_error_detail = resolved_path + (result_.cache_error_detail.empty()
                        ? "" : ": " + result_.cache_error_detail);
                    return fail(DependencyGraphError::shared_cache_failure, image_index, dependency_index);
                }
                cache_images_.emplace(cached->header_address, target_index);
            } else if (!load_file_image(candidate_bytes, child, image_index, dependency_index)) {
                return false;
            }

            path_to_index_.emplace(child.path, target_index);

            edge.state = GraphDependencyState::loaded;
            edge.resolved_path = resolved_path;
            edge.image_index = target_index;
            result_.graph.images[image_index].dependencies.push_back(std::move(edge));

            if (!load_dependencies(target_index, plan.run_path_stack, depth + 1)) {
                return false;
            }
        }

        return true;
    }

    [[nodiscard]] bool load_file_image(std::span<const std::byte> candidate_bytes, GraphImage& child,
                                       std::size_t image_index, std::size_t dependency_index) {
        const macho::Arm64SliceResult slice = macho::select_arm64_slice(candidate_bytes);
        if (!slice) {
            result_.slice_error = slice.error;
            return fail(DependencyGraphError::slice_failure, image_index, dependency_index);
        }
        macho::ParseResult parsed = macho::parse(slice.bytes);
        if (!parsed) {
            result_.parse_error = parsed.error;
            return fail(DependencyGraphError::parse_failure, image_index, dependency_index);
        }

        auto initializers = macho::parse_initializer_metadata(slice.bytes);
        if (!initializers) {
            result_.initializer_error = initializers.error;
            return fail(DependencyGraphError::initializer_metadata_failure, image_index, dependency_index);
        }

        auto fixups = copy_image_chained_fixup_payload(parsed.image, slice.bytes, config_.max_chained_fixup_payload_bytes);
        if (!fixups) {
            result_.fixups_payload_error = fixups.error;
            return fail(DependencyGraphError::fixups_payload_failure, image_index, dependency_index);
        }
        if (has_unsupported_relocations(parsed.image)) {
            result_.load_error = LoadError::unsupported_relocations;
            return fail(DependencyGraphError::load_failure, image_index, dependency_index);
        }
        auto rebases = fixup_payload_detail::copy_range(parsed.image.dyld_info.rebase,
            slice.bytes, config_.max_chained_fixup_payload_bytes);
        if (!rebases) {
            result_.fixups_payload_error = rebases.error;
            return fail(DependencyGraphError::fixups_payload_failure, image_index, dependency_index);
        }
        auto binds = fixup_payload_detail::copy_range(parsed.image.dyld_info.bind,
            slice.bytes, config_.max_chained_fixup_payload_bytes);
        if (!binds) {
            result_.fixups_payload_error = binds.error;
            return fail(DependencyGraphError::fixups_payload_failure, image_index, dependency_index);
        }

        auto exports = parse_image_exports(parsed.image, slice.bytes);
        if (!exports) {
            result_.exports_error = exports.error;
            return fail(DependencyGraphError::exports_failure, image_index, dependency_index);
        }

        std::uint64_t slide = 0;
        if (config_.relocate_dependencies) {
            const LoadError placement = place_dependency(
                parsed.image, initializers.metadata, address_space_, config_, slide);
            if (placement != LoadError::none) {
                result_.load_error = placement;
                return fail(DependencyGraphError::load_failure, image_index, dependency_index);
            }
        }
        auto loaded = load_shared_image(parsed.image, slice.bytes, address_space_);
        if (!loaded) {
            result_.load_error = loaded.error;
            result_.vm_error = loaded.vm_error;
            return fail(DependencyGraphError::load_failure, image_index, dependency_index);
        }
        loaded.image.slide = slide;

        child.image = std::move(parsed.image);
        child.initializers = std::move(initializers.metadata);
        child.mapping = loaded.image;
        child.exports = std::move(exports.symbols);
        child.chained_fixups_payload = std::move(fixups.payload);
        child.rebase_opcodes = std::move(rebases.payload);
        child.bind_opcodes = std::move(binds.payload);
        child.owns_mapping = true;
        return true;
    }

    const macho::Image& root_image_;
    std::span<const std::byte> root_file_bytes_;
    const LoadedImage& root_mapping_;
    std::string_view root_path_;
    std::string_view executable_path_;
    GuestAddressSpace& address_space_;
    const ImageLookup& lookup_;
    const DependencyGraphConfig& config_;
    DependencyGraphResult result_;
    std::unordered_map<std::string, std::size_t> path_to_index_;
    std::unordered_map<std::uint64_t, std::size_t> cache_images_;
    std::vector<AuthenticatedFixupSlot> pending_cache_slots_;
    bool cache_mapped_{};
};

} // namespace

DependencyGraphResult load_dependency_graph(
    const macho::Image& root_image,
    std::span<const std::byte> root_file_bytes,
    const LoadedImage& root_mapping,
    std::string_view root_path,
    std::string_view executable_path,
    GuestAddressSpace& address_space,
    const ImageLookup& lookup,
    const DependencyGraphConfig& config) {
    return GraphLoader(
        root_image,
        root_file_bytes,
        root_mapping,
        root_path,
        executable_path,
        address_space,
        lookup,
        config).run();
}

std::string_view graph_dependency_state_name(GraphDependencyState state) noexcept {
    switch (state) {
    case GraphDependencyState::loaded: return "loaded";
    case GraphDependencyState::missing_weak: return "missing_weak";
    case GraphDependencyState::deferred_lazy: return "deferred_lazy";
    }
    return "unknown";
}

std::string_view dependency_graph_error_name(DependencyGraphError error) noexcept {
    switch (error) {
    case DependencyGraphError::none: return "none";
    case DependencyGraphError::image_limit: return "image_limit";
    case DependencyGraphError::depth_limit: return "depth_limit";
    case DependencyGraphError::dependency_plan_failure: return "dependency_plan_failure";
    case DependencyGraphError::lookup_failure: return "lookup_failure";
    case DependencyGraphError::dependency_not_found: return "dependency_not_found";
    case DependencyGraphError::parse_failure: return "parse_failure";
    case DependencyGraphError::initializer_metadata_failure: return "initializer_metadata_failure";
    case DependencyGraphError::fixups_payload_failure: return "fixups_payload_failure";
    case DependencyGraphError::exports_failure: return "exports_failure";
    case DependencyGraphError::load_failure: return "load_failure";
    case DependencyGraphError::slice_failure: return "slice_failure";
    case DependencyGraphError::shared_cache_failure: return "shared_cache_failure";
    }
    return "unknown";
}

} // namespace macosarm::dyld
