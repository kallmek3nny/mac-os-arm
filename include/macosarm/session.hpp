#pragma once

#include "macosarm/dyld_graph_bootstrap.hpp"
#include "macosarm/execution.hpp"
#include "macosarm/image_loader.hpp"
#include "macosarm/macho.hpp"
#include "macosarm/macho_container.hpp"
#include "macosarm/process.hpp"
#include "macosarm/process_startup.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace macosarm {

// Runtime-owned RX page below the modeled commpage. LC_MAIN returns here;
// the stub exits with main's result through the ordinary Darwin syscall path.
constexpr std::uint64_t kSessionMainReturnAddress = 0x0000000FFFFF0000ULL;

struct SessionDyldBootstrapConfig {
    std::string_view root_path{};
    std::string_view executable_path{};
    dyld::ImageLookup image_lookup{};
    dyld::ImageGraphBootstrapConfig bootstrap{};
    bool execute_dylinker{};
};

struct SessionConfig {
    std::uint64_t stack_base{0x700000000ULL};
    std::uint64_t stack_size{8ULL * 1024ULL * 1024ULL};
    std::uint64_t instruction_budget{1'000'000ULL};
    ProcessStartupConfig startup{};
    std::optional<SessionDyldBootstrapConfig> dyld{};
    // Optional caller-owned Mach namespace shared by dyld initializers and the
    // translated process. Null keeps the legacy session-owned namespace.
    MachContext* mach_context{};
    // Optional caller-owned sink for initializer and main-process dispatches.
    ProcessTraceSink* trace_sink{};
    // Charge constructors and main against instruction_budget as one total.
    bool budget_includes_initializers{};
};

enum class SessionError {
    none,
    parse_failure,
    load_failure,
    commpage_failure,
    stack_failure,
    startup_failure,
    program_vars_failure,
    cpu_init_failure,
    bootstrap_config_failure,
    bootstrap_failure,
    entry_return_failure,
    container_failure,
    dylinker_failure,
};

struct SessionResult {
    SessionError error{SessionError::none};
    macho::ErrorCode parse_error{macho::ErrorCode::none};
    LoadError load_error{LoadError::none};
    VmError vm_error{VmError::none};
    CpuInitError cpu_error{CpuInitError::none};
    ProcessStartupResult startup{};
    std::uint64_t program_vars_address{};
    LoadedImage image{};
    dyld::ImageGraphBootstrapResult bootstrap{};
    CpuState final_state{};
    ProcessResult process{};
    std::string message;
    macho::SliceError slice_error{macho::SliceError::none};
    std::uint64_t container_offset{};

    [[nodiscard]] explicit operator bool() const noexcept {
        return error == SessionError::none;
    }
};

[[nodiscard]] SessionResult run_macho_session(
    std::span<const std::byte> file_bytes,
    ExecutionBackend& backend,
    DarwinHostServices& host,
    const SessionConfig& config = {});

[[nodiscard]] std::string_view session_error_name(SessionError error) noexcept;

} // namespace macosarm
