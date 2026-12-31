#include "macosarm/session.hpp"

#include "macosarm/darwin_commpage.hpp"
#include "macosarm/guest_threads.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <random>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace macosarm {
namespace {

constexpr std::size_t kProgramVarsStructBytes = 5U * sizeof(std::uint64_t);
constexpr std::size_t kProgramVarsArgcOffset = kProgramVarsStructBytes;
constexpr std::size_t kProgramVarsArgvOffset = 48U;
constexpr std::size_t kProgramVarsEnvpOffset = 56U;
constexpr std::size_t kProgramVarsPrognameOffset = 64U;
constexpr std::size_t kProgramVarsStorageBytes = 80U;
constexpr std::size_t kArm64PthreadTsdOffset = 224U;
constexpr std::size_t kArm64PthreadErrnoOffset = 172U;
constexpr std::size_t kMainThreadTsdSlots = 10U;
constexpr std::size_t kMainThreadTsdErrnoSlot = 1U;
constexpr std::size_t kMainThreadTsdBytes = kMainThreadTsdSlots * sizeof(std::uint64_t);
constexpr std::size_t kMainThreadBootstrapBytes =
    kArm64PthreadTsdOffset + kMainThreadTsdBytes;
constexpr std::string_view kMainStackAppleKey = "main_stack=";
constexpr std::string_view kPtrMungeAppleKey = "ptr_munge=";

void initialize_main_arguments(CpuState& state, const ProcessStartupLayout& startup) {
    state.x[0] = startup.argc;
    state.x[1] = startup.argv;
    state.x[2] = startup.envp;
    state.x[3] = startup.apple;
    state.x[30] = kSessionMainReturnAddress;
}

[[nodiscard]] VmResult materialize_main_return(GuestAddressSpace& address_space) {
    const VmResult mapped = address_space.map(
        kSessionMainReturnAddress,
        GuestAddressSpace::kPageSize,
        Protection::read | Protection::execute);
    if (!mapped) {
        return mapped;
    }
    // mov x16, #1; svc #0x80; brk #0. Keep x0 (main's int return value)
    // intact and charge every instruction to the normal execution budget.
    constexpr std::array<std::byte, 12> code{
        std::byte{0x30}, std::byte{0x00}, std::byte{0x80}, std::byte{0xd2},
        std::byte{0x01}, std::byte{0x10}, std::byte{0x00}, std::byte{0xd4},
        std::byte{0x00}, std::byte{0x00}, std::byte{0x20}, std::byte{0xd4}};
    const VmResult loaded = address_space.load_bytes(kSessionMainReturnAddress, code);
    if (!loaded) {
        (void)address_space.unmap(kSessionMainReturnAddress, GuestAddressSpace::kPageSize);
    }
    return loaded;
}

struct ProgramVarsMaterializationResult {
    bool success{};
    std::uint64_t address{};
    VmError vm_error{VmError::none};
};

struct MainThreadBootstrapMaterializationResult {
    bool success{};
    std::uint64_t tsd_base{};
    std::uint64_t self_address{};
    ProcessStartupError startup_error{ProcessStartupError::none};
    VmError vm_error{VmError::none};
};

void encode_u32(
    std::array<std::byte, kProgramVarsStorageBytes>& bytes,
    std::size_t offset,
    std::uint32_t value) {
    for (std::size_t index = 0; index < sizeof(value); ++index) {
        bytes.at(offset + index) =
            static_cast<std::byte>((value >> (index * 8U)) & 0xffU);
    }
}

void encode_u64(
    std::array<std::byte, kProgramVarsStorageBytes>& bytes,
    std::size_t offset,
    std::uint64_t value) {
    for (std::size_t index = 0; index < sizeof(value); ++index) {
        bytes.at(offset + index) =
            static_cast<std::byte>((value >> (index * 8U)) & 0xffU);
    }
}

void encode_main_thread_u64(
    std::array<std::byte, kMainThreadBootstrapBytes>& bytes,
    std::size_t offset,
    std::uint64_t value) {
    for (std::size_t index = 0; index < sizeof(value); ++index) {
        bytes.at(offset + index) =
            static_cast<std::byte>((value >> (index * 8U)) & 0xffU);
    }
}

[[nodiscard]] bool has_apple_key(
    std::span<const std::string_view> apple,
    std::string_view key) noexcept {
    for (const std::string_view entry : apple) {
        if (entry.starts_with(key)) {
            return true;
        }
    }
    return false;
}

[[nodiscard]] bool append_hex_u64(std::string& output, std::uint64_t value) {
    std::array<char, 16U> digits{};
    const auto converted = std::to_chars(digits.data(), digits.data() + digits.size(), value, 16);
    if (converted.ec != std::errc{}) {
        return false;
    }
    output.append("0x");
    output.append(digits.data(), converted.ptr);
    return true;
}

[[nodiscard]] std::uint64_t make_ptr_munge_token() {
    std::random_device entropy;
    const std::uint64_t high = static_cast<std::uint64_t>(entropy()) & 0xffffffffULL;
    const std::uint64_t low = static_cast<std::uint64_t>(entropy()) & 0xffffffffULL;
    const std::uint64_t token = (high << 32U) | low;
    // libpthread requires a nonzero process token. The fallback is only a
    // rehosting compatibility value for the pathological all-zero entropy
    // result; it is not an Apple kernel security or pointer-authentication claim.
    return token != 0 ? token : 0x6d61636f7361726dULL;
}

[[nodiscard]] std::optional<std::string> make_ptr_munge_apple_entry() {
    std::string entry{kPtrMungeAppleKey};
    entry.reserve(32U);
    if (!append_hex_u64(entry, make_ptr_munge_token())) {
        return std::nullopt;
    }
    return entry;
}

[[nodiscard]] std::optional<std::string> make_main_stack_apple_entry(
    std::uint64_t stack_base,
    std::uint64_t stack_size) {
    if (stack_size > std::numeric_limits<std::uint64_t>::max() - stack_base) {
        return std::nullopt;
    }

    const std::uint64_t stack_top = stack_base + stack_size;
    std::string entry{kMainStackAppleKey};
    entry.reserve(96U);
    if (!append_hex_u64(entry, stack_top)) {
        return std::nullopt;
    }
    entry.push_back(',');
    if (!append_hex_u64(entry, stack_size)) {
        return std::nullopt;
    }
    entry.push_back(',');
    if (!append_hex_u64(entry, stack_base)) {
        return std::nullopt;
    }
    entry.push_back(',');
    if (!append_hex_u64(entry, stack_size)) {
        return std::nullopt;
    }
    return entry;
}

[[nodiscard]] LoadResult load_dylinker(const SessionDyldBootstrapConfig& config,
    const macho::Image& executable, GuestAddressSpace& vm) {
    if (!config.image_lookup || executable.dynamic_linker.empty()) {
        return {{}, LoadError::wrong_file_type, VmError::none};
    }
    const auto file = config.image_lookup(executable.dynamic_linker);
    if (file.status != dyld::ImageLookupStatus::found) {
        return {{}, LoadError::wrong_file_type, VmError::none};
    }
    const auto slice = macho::select_arm64_slice(file.bytes);
    if (!slice) return {{}, LoadError::wrong_file_type, VmError::none};
    auto parsed = macho::parse(slice.bytes);
    if (!parsed || parsed.image.file_type != macho::kMhDylinker) {
        return {{}, LoadError::wrong_file_type, VmError::none};
    }
    auto& image = parsed.image;
    if (!image.has_dylinker_entry) return {{}, LoadError::missing_entry_point, VmError::none};

    // Place the loader under the same bounded address policy as other dylibs.
    const auto& graph = config.bootstrap.dependency_graph;
    std::uint64_t end = 0;
    for (const auto& segment : image.segments) {
        end = std::max(end, segment.vm_address + segment.vm_size);
    }
    constexpr auto mask = GuestAddressSpace::kPageSize - 1;
    if (end == 0 || end > UINT64_MAX - mask) return {{}, LoadError::malformed_segment, VmError::none};
    const auto size = (end + mask) & ~mask;
    const auto base = vm.find_free_range(graph.relocation_base, size);
    if (!base || *base >= graph.relocation_limit || size > graph.relocation_limit - *base) {
        return {{}, LoadError::address_space_exhausted, VmError::none};
    }
    const auto text = std::find_if(image.segments.begin(), image.segments.end(), [](const auto& segment) {
        return segment.name == "__TEXT";
    });
    if (text == image.segments.end() || text->vm_address < text->file_offset ||
        image.dylinker_entry_address < text->vm_address - text->file_offset) {
        return {{}, LoadError::bad_entry_point, VmError::none};
    }
    image.entry_file_offset = image.dylinker_entry_address - (text->vm_address - text->file_offset);
    image.has_entry_point = true;
    for (auto& segment : image.segments) segment.vm_address += *base;
    return load_shared_image(image, slice.bytes, vm);
}

[[nodiscard]] bool materialize_native_cache(const SessionDyldBootstrapConfig& config,
    GuestAddressSpace& vm, SessionResult& result) {
    const auto& graph = config.bootstrap.dependency_graph;
    auto fixups = graph.shared_cache_fixups;
    fixups.pointer_auth = config.bootstrap.fixups.pointer_auth;
    fixups.defer_fixup_pages = true;
    const auto mapped = dyld::map_shared_cache_set(graph.shared_cache, vm, fixups,
                                                 graph.max_shared_cache_bytes, false);
    if (!mapped) {
        result.message = mapped.detail;
        if (mapped.mapping.slide_error != dyld::SharedCacheSlideError::none) {
            result.message += " [";
            result.message += dyld::shared_cache_slide_error_name(mapped.mapping.slide_error);
            result.message += ']';
        }
        result.vm_error = mapped.mapping.vm_error;
        return false;
    }
    const auto& index = *graph.shared_cache.front().index;
    const auto& header = index.mappings.front();
    const auto base = header.address + fixups.slide;
    constexpr auto page = GuestAddressSpace::kPageSize;
    if (header.file_offset != 0 || index.dynamic_data_offset == 0 ||
        (index.dynamic_data_offset & (page - 1)) != 0 || index.dynamic_data_offset > UINT64_MAX - base ||
        index.dynamic_data_max_size < page || index.dynamic_data_offset >= index.shared_region_size ||
        page > index.shared_region_size - index.dynamic_data_offset) {
        result.message = "invalid shared-cache dynamic data region";
        return false;
    }
    const auto address = base + index.dynamic_data_offset;
    const auto region = vm.map(address, page, Protection::read);
    if (!region) {
        result.vm_error = region.error;
        return false;
    }
    // dyld's DynamicRegion v3 uses a synthetic file ID and zero CPU-variant flags.
    constexpr std::string_view magic = "dyld_data    v3";
    constexpr std::string_view cache_path = "/System/Library/dyld/dyld_shared_cache_";
    const auto suffix = index.architecture == dyld::SharedCacheArchitecture::arm64e ? "arm64e" : "arm64";
    constexpr std::size_t path_offset = 80;
    std::array<std::byte, path_offset + cache_path.size() + sizeof("arm64e")> data{};
    std::ranges::copy(std::as_bytes(std::span(magic.data(), magic.size())), data.begin());
    data[16] = std::byte{1}; // fsid
    data[24] = std::byte{1}; // inode
    data[36] = static_cast<std::byte>(path_offset);
    const std::string path = std::string(cache_path) + suffix;
    std::ranges::copy(std::as_bytes(std::span(path.data(), path.size())), data.begin() + path_offset);
    const auto written = vm.load_bytes(address, data);
    if (!written) {
        result.vm_error = written.error;
        return false;
    }
    vm.set_shared_cache_base(base);
    return true;
}

[[nodiscard]] ProgramVarsMaterializationResult materialize_program_vars(
    GuestAddressSpace& address_space,
    const ProcessStartupLayout& startup,
    const ProcessStartupConfig& startup_config,
    const LoadedImage& image,
    std::uint64_t stack_base) {
    ProgramVarsMaterializationResult result;

    if (stack_base > std::numeric_limits<std::uint64_t>::max() - kProgramVarsStorageBytes ||
        startup.stack_pointer < stack_base + kProgramVarsStorageBytes ||
        startup.argc > std::numeric_limits<std::uint32_t>::max()) {
        return result;
    }

    std::uint64_t progname = 0;
    if (!startup_config.arguments.empty()) {
        std::array<std::byte, sizeof(std::uint64_t)> argv0_bytes{};
        const VmResult argv0_read = address_space.read(startup.argv, argv0_bytes);
        if (!argv0_read) {
            result.vm_error = argv0_read.error;
            return result;
        }

        std::uint64_t argv0 = 0;
        for (std::size_t index = 0; index < argv0_bytes.size(); ++index) {
            argv0 |= static_cast<std::uint64_t>(
                         std::to_integer<unsigned char>(argv0_bytes[index]))
                     << (index * 8U);
        }

        const std::string_view argument0 = startup_config.arguments.front();
        const std::size_t separator = argument0.find_last_of('/');
        const std::size_t basename_offset =
            separator == std::string_view::npos ? 0U : separator + 1U;
        if (basename_offset > std::numeric_limits<std::uint64_t>::max() - argv0) {
            return result;
        }
        progname = argv0 + static_cast<std::uint64_t>(basename_offset);
    }

    const std::uint64_t argc_slot = stack_base + kProgramVarsArgcOffset;
    const std::uint64_t argv_slot = stack_base + kProgramVarsArgvOffset;
    const std::uint64_t envp_slot = stack_base + kProgramVarsEnvpOffset;
    const std::uint64_t progname_slot = stack_base + kProgramVarsPrognameOffset;

    std::array<std::byte, kProgramVarsStorageBytes> bytes{};
    encode_u64(bytes, 0U, image.preferred_load_address);
    encode_u64(bytes, 8U, argc_slot);
    encode_u64(bytes, 16U, argv_slot);
    encode_u64(bytes, 24U, envp_slot);
    encode_u64(bytes, 32U, progname_slot);
    encode_u32(bytes, kProgramVarsArgcOffset, static_cast<std::uint32_t>(startup.argc));
    encode_u64(bytes, kProgramVarsArgvOffset, startup.argv);
    encode_u64(bytes, kProgramVarsEnvpOffset, startup.envp);
    encode_u64(bytes, kProgramVarsPrognameOffset, progname);

    const VmResult written = address_space.write(stack_base, bytes);
    if (!written) {
        result.vm_error = written.error;
        return result;
    }

    result.success = true;
    result.address = stack_base;
    return result;
}

[[nodiscard]] MainThreadBootstrapMaterializationResult materialize_main_thread_bootstrap(
    GuestAddressSpace& address_space,
    const ProcessStartupLayout& startup,
    std::uint64_t stack_base) {
    MainThreadBootstrapMaterializationResult result;
    constexpr std::uint64_t kProgramVarsBytes =
        static_cast<std::uint64_t>(kProgramVarsStorageBytes);
    constexpr std::uint64_t kBootstrapBytes =
        static_cast<std::uint64_t>(kMainThreadBootstrapBytes);
    constexpr std::uint64_t kTsdOffset =
        static_cast<std::uint64_t>(kArm64PthreadTsdOffset);
    constexpr std::uint64_t kErrnoOffset =
        static_cast<std::uint64_t>(kArm64PthreadErrnoOffset);

    if (stack_base > std::numeric_limits<std::uint64_t>::max() - kProgramVarsBytes) {
        result.startup_error = ProcessStartupError::address_overflow;
        return result;
    }
    const std::uint64_t self_address = stack_base + kProgramVarsBytes;
    if (self_address > std::numeric_limits<std::uint64_t>::max() - kBootstrapBytes) {
        result.startup_error = ProcessStartupError::address_overflow;
        return result;
    }
    const std::uint64_t bootstrap_end = self_address + kBootstrapBytes;
    if (startup.stack_pointer < bootstrap_end) {
        result.startup_error = ProcessStartupError::insufficient_stack;
        return result;
    }

    const std::uint64_t tsd_base = self_address + kTsdOffset;
    const std::uint64_t errno_address = self_address + kErrnoOffset;
    std::array<std::byte, kMainThreadBootstrapBytes> bytes{};
    encode_main_thread_u64(bytes, kArm64PthreadTsdOffset, self_address);
    encode_main_thread_u64(
        bytes,
        kArm64PthreadTsdOffset + kMainThreadTsdErrnoSlot * sizeof(std::uint64_t),
        errno_address);

    const VmResult written = address_space.write(self_address, bytes);
    if (!written) {
        result.startup_error = ProcessStartupError::memory_failure;
        result.vm_error = written.error;
        return result;
    }

    result.success = true;
    result.tsd_base = tsd_base;
    result.self_address = self_address;
    return result;
}

} // namespace

SessionResult run_macho_session(
    std::span<const std::byte> file_bytes,
    ExecutionBackend& backend,
    DarwinHostServices& host,
    const SessionConfig& config) {

    SessionResult result{};
    std::uint64_t remaining_budget = config.instruction_budget;
    std::uint64_t initializer_instructions = 0;
    const macho::Arm64SliceResult slice = macho::select_arm64_slice(file_bytes);
    if (!slice) {
        result.error = SessionError::container_failure;
        result.slice_error = slice.error;
        return result;
    }
    result.container_offset = slice.container_offset;
    file_bytes = slice.bytes;
    const macho::ParseResult parsed = macho::parse(file_bytes);
    if (!parsed) {
        result.error = SessionError::parse_failure;
        result.parse_error = parsed.error;
        result.message = parsed.message;
        return result;
    }

    GuestAddressSpace address_space;
    const LoadResult loaded = load_executable(parsed.image, file_bytes, address_space);
    if (!loaded) {
        result.error = SessionError::load_failure;
        result.load_error = loaded.error;
        result.vm_error = loaded.vm_error;
        return result;
    }
    result.image = loaded.image;
    const bool native_dyld = config.dyld && config.dyld->execute_dylinker;

    const DarwinCommpageResult commpage = materialize_darwin_commpage(address_space);
    if (!commpage) {
        result.error = SessionError::commpage_failure;
        result.vm_error = commpage.vm_error;
        return result;
    }

    const VmResult stack = address_space.map(
        config.stack_base,
        config.stack_size,
        Protection::read | Protection::write);
    if (!stack) {
        result.error = SessionError::stack_failure;
        result.vm_error = stack.error;
        return result;
    }

    ProcessStartupConfig startup_config = config.startup;
    std::string generated_main_stack;
    std::string generated_ptr_munge;
    std::string executable_path_apple;
    std::string stack_guard_apple;
    std::string malloc_entropy_apple;
    std::vector<std::string_view> augmented_apple;
    if (config.dyld.has_value()) {
        const bool needs_main_stack = !has_apple_key(config.startup.apple, kMainStackAppleKey);
        const bool needs_ptr_munge = !has_apple_key(config.startup.apple, kPtrMungeAppleKey);
        if (needs_main_stack || needs_ptr_munge) {
            augmented_apple.assign(config.startup.apple.begin(), config.startup.apple.end());
        }
        if (needs_main_stack) {
            const std::optional<std::string> main_stack = make_main_stack_apple_entry(
                config.stack_base,
                config.stack_size);
            if (!main_stack.has_value()) {
                result.error = SessionError::startup_failure;
                result.startup.error = ProcessStartupError::address_overflow;
                return result;
            }
            generated_main_stack = *main_stack;
            augmented_apple.emplace_back(generated_main_stack);
        }
        if (needs_ptr_munge) {
            const std::optional<std::string> ptr_munge = make_ptr_munge_apple_entry();
            if (!ptr_munge.has_value()) {
                result.error = SessionError::startup_failure;
                result.startup.error = ProcessStartupError::address_overflow;
                return result;
            }
            generated_ptr_munge = *ptr_munge;
            augmented_apple.emplace_back(generated_ptr_munge);
        }
        if (native_dyld) {
            if (!needs_main_stack && !needs_ptr_munge) {
                augmented_apple.assign(config.startup.apple.begin(), config.startup.apple.end());
            }
            if (!has_apple_key(augmented_apple, "executable_path=")) {
                executable_path_apple = "executable_path=";
                executable_path_apple += config.dyld->executable_path;
                augmented_apple.emplace_back(executable_path_apple);
            }
            if (!has_apple_key(augmented_apple, "stack_guard=")) {
                stack_guard_apple = "stack_guard=";
                (void)append_hex_u64(stack_guard_apple, make_ptr_munge_token() & ~0xffULL);
                augmented_apple.emplace_back(stack_guard_apple);
            }
            if (!has_apple_key(augmented_apple, "malloc_entropy=")) {
                malloc_entropy_apple = "malloc_entropy=";
                (void)append_hex_u64(malloc_entropy_apple, make_ptr_munge_token());
                malloc_entropy_apple.push_back(',');
                (void)append_hex_u64(malloc_entropy_apple, make_ptr_munge_token());
                augmented_apple.emplace_back(malloc_entropy_apple);
            }
            startup_config.executable_header = loaded.image.preferred_load_address;
        }
        if (!augmented_apple.empty()) {
            startup_config.apple = augmented_apple;
        }
    }

    result.startup = build_process_startup(
        address_space,
        config.stack_base,
        config.stack_size,
        startup_config);
    if (!result.startup) {
        result.error = SessionError::startup_failure;
        result.vm_error = result.startup.vm_error;
        return result;
    }

    CpuState state{};
    // Constructing a context allocates a process ID. A caller-supplied
    // context already identifies this process, including across exec.
    std::optional<MachContext> owned_mach_context;
    MachContext& mach_context = config.mach_context ? *config.mach_context : owned_mach_context.emplace();
    mach_context.set_executable_uuid(parsed.image.uuid);
    if (config.dyld.has_value() && !config.dyld->executable_path.empty()) {
        mach_context.set_executable_path(std::string(config.dyld->executable_path));
    } else if (!config.startup.arguments.empty()) {
        mach_context.set_executable_path(std::string(config.startup.arguments.front()));
    }
    if (!config.startup.arguments.empty()) {
        std::vector<std::string> args;
        args.reserve(config.startup.arguments.size());
        for (const auto a : config.startup.arguments) args.emplace_back(a);
        mach_context.set_executable_arguments(std::move(args));
    }
    if (!config.startup.environment.empty()) {
        std::vector<std::string> env;
        env.reserve(config.startup.environment.size());
        for (const auto e : config.startup.environment) env.emplace_back(e);
        mach_context.set_executable_environment(std::move(env));
    }
    if (native_dyld) {
        if (!materialize_native_cache(*config.dyld, address_space, result)) {
            result.error = SessionError::dylinker_failure;
            return result;
        }
        const auto dylinker = load_dylinker(*config.dyld, parsed.image, address_space);
        if (!dylinker) {
            result.error = SessionError::dylinker_failure;
            result.load_error = dylinker.error;
            result.vm_error = dylinker.vm_error;
            return result;
        }
        const auto initialized = initialize_cpu(state, dylinker.image, result.startup.layout.stack_pointer);
        if (!initialized) {
            result.error = SessionError::cpu_init_failure;
            result.cpu_error = initialized.error;
            return result;
        }
        GuestThreadGroup threads(address_space, mach_context, remaining_budget);
        result.process = threads.run_with_workloops(state, backend, host, config.trace_sink);
        result.final_state = state;
        return result;
    }
    const CpuInitResult initialized = initialize_cpu(
        state,
        loaded.image,
        result.startup.layout.stack_pointer);
    if (!initialized) {
        result.error = SessionError::cpu_init_failure;
        result.cpu_error = initialized.error;
        return result;
    }

    const VmResult main_return = materialize_main_return(address_space);
    if (!main_return) {
        result.error = SessionError::entry_return_failure;
        result.vm_error = main_return.error;
        return result;
    }
    initialize_main_arguments(state, result.startup.layout);

    if (config.dyld.has_value()) {
        const SessionDyldBootstrapConfig& dyld_config = *config.dyld;
        if (dyld_config.root_path.empty() ||
            dyld_config.executable_path.empty() ||
            (!dyld_config.image_lookup && dyld_config.bootstrap.dependency_graph.shared_cache.empty())) {
            result.error = SessionError::bootstrap_config_failure;
            return result;
        }

        dyld::ImageGraphBootstrapConfig bootstrap_config = dyld_config.bootstrap;
        if (config.budget_includes_initializers) {
            if (remaining_budget == 0) {
                result.process.reason = ProcessStopReason::instruction_budget;
                result.final_state = state;
                return result;
            }
            bootstrap_config.execution.total_instruction_budget = std::min(
                bootstrap_config.execution.total_instruction_budget, remaining_budget);
        }
        if (config.trace_sink != nullptr) {
            bootstrap_config.execution.trace_sink = config.trace_sink;
        }
        if (bootstrap_config.program_vars == 0) {
            const ProgramVarsMaterializationResult program_vars = materialize_program_vars(
                address_space,
                result.startup.layout,
                startup_config,
                loaded.image,
                config.stack_base);
            if (!program_vars.success) {
                result.error = SessionError::program_vars_failure;
                result.vm_error = program_vars.vm_error;
                return result;
            }
            result.program_vars_address = program_vars.address;
            bootstrap_config.program_vars = program_vars.address;
        } else {
            result.program_vars_address = bootstrap_config.program_vars;
        }

        // Apple open-source early pthread bootstrap requires both pthread-self
        // and errno to be available through direct TSD before __pthread_init
        // finishes. Slot zero points back to the pthread base, while slot one
        // points at the source-grounded pthread_s::err_no cell. This remains
        // only the minimal early bootstrap contract, not a complete pthread_s.
        const MainThreadBootstrapMaterializationResult main_thread =
            materialize_main_thread_bootstrap(
                address_space,
                result.startup.layout,
                config.stack_base);
        if (!main_thread.success) {
            result.error = SessionError::startup_failure;
            result.startup.error = main_thread.startup_error;
            result.startup.vm_error = main_thread.vm_error;
            result.vm_error = main_thread.vm_error;
            return result;
        }
        state.tpidrro_el0 = main_thread.tsd_base;

        // The complete session must share one Mach namespace. A nested
        // initializer-only context would reset reply ports before main.
        bootstrap_config.execution.mach_context = &mach_context;
        result.bootstrap = dyld::bootstrap_image_graph(
            parsed.image,
            file_bytes,
            loaded.image,
            dyld_config.root_path,
            dyld_config.executable_path,
            address_space,
            dyld_config.image_lookup,
            result.startup.layout,
            state,
            backend,
            host,
            bootstrap_config);
        if (!result.bootstrap) {
            result.error = SessionError::bootstrap_failure;
            return result;
        }
        if (config.budget_includes_initializers) {
            initializer_instructions = result.bootstrap.initialization.execution.instructions_executed;
            remaining_budget -= initializer_instructions;
        }

        // Initializers intentionally leave the CPU at their return sentinel and
        // may mutate every general-purpose register. Restore the executable
        // entry ABI from durable startup state before translated main begins,
        // while preserving the kernel-owned read-only thread pointer register.
        const std::uint64_t tpidrro_el0 = state.tpidrro_el0;
        const CpuInitResult restored = initialize_cpu(
            state,
            loaded.image,
            result.startup.layout.stack_pointer);
        if (!restored) {
            result.error = SessionError::cpu_init_failure;
            result.cpu_error = restored.error;
            return result;
        }
        state.tpidrro_el0 = tpidrro_el0;
    }

    // dyld/dyldMain.cpp calls an LC_MAIN entry as
    // int main(int argc, const char* argv[], const char* envp[], const char* apple[]).
    // Restore these registers after initializers, which may clobber all of them.
    // Our return stub provides the freestanding exit path; libSystem atexit and
    // C++ termination handlers are not modeled by this stub.
    initialize_main_arguments(state, result.startup.layout);

    result.process = run_process(
        state,
        address_space,
        backend,
        host,
        mach_context,
        remaining_budget,
        nullptr,
        config.trace_sink);
    result.process.instructions_executed += initializer_instructions;
    result.final_state = state;
    return result;
}

std::string_view session_error_name(SessionError error) noexcept {
    switch (error) {
    case SessionError::none: return "none";
    case SessionError::parse_failure: return "parse_failure";
    case SessionError::load_failure: return "load_failure";
    case SessionError::commpage_failure: return "commpage_failure";
    case SessionError::stack_failure: return "stack_failure";
    case SessionError::startup_failure: return "startup_failure";
    case SessionError::program_vars_failure: return "program_vars_failure";
    case SessionError::cpu_init_failure: return "cpu_init_failure";
    case SessionError::bootstrap_config_failure: return "bootstrap_config_failure";
    case SessionError::bootstrap_failure: return "bootstrap_failure";
    case SessionError::entry_return_failure: return "entry_return_failure";
    case SessionError::container_failure: return "container_failure";
    case SessionError::dylinker_failure: return "dylinker_failure";
    }
    return "unknown";
}

} // namespace macosarm
