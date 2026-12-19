#pragma once

#include "macosarm/mach_trap.hpp"

#include <cstdint>
#include <memory>
#include <string_view>

namespace macosarm {

inline constexpr std::string_view kHostFSEventsServiceName = "com.apple.FSEvents";

// Internal macOS fseventsd wire flag bits translated into public
// kFSEventStreamEventFlag* bits by FSEvents.framework _implementation_callback_rpc.
inline constexpr std::uint32_t kFSEventWireItemCreated      = 0x00000001U;
inline constexpr std::uint32_t kFSEventWireItemRemoved      = 0x00000002U;
inline constexpr std::uint32_t kFSEventWireItemInodeMetaMod = 0x00000004U;
inline constexpr std::uint32_t kFSEventWireItemRenamed      = 0x00000008U;
inline constexpr std::uint32_t kFSEventWireItemModified     = 0x00000010U;
inline constexpr std::uint32_t kFSEventWireItemChangeOwner  = 0x00000100U;
inline constexpr std::uint32_t kFSEventWireItemIsHardlink   = 0x00100000U;
inline constexpr std::uint32_t kFSEventWireOwnEvent         = 0x00200000U;
inline constexpr std::uint32_t kFSEventWireItemIsSymlink    = 0x00400000U;
inline constexpr std::uint32_t kFSEventWireItemIsFile       = 0x00800000U;
inline constexpr std::uint32_t kFSEventWireItemIsDir        = 0x01000000U;
inline constexpr std::uint32_t kFSEventWireHistoryDone      = 0x08000000U;
inline constexpr std::uint32_t kFSEventWireMustScanSubDirs  = 0x20000000U;

// Clean-room macOS FSEvents daemon ("com.apple.FSEvents") event bus.
// Guest filesystem mutations call record_event(); matching FSEventStreams
// receive live FSEventsD2F_server callback_rpc (msgh_id 67000) Mach messages
// with out-of-line path, flag, and event-ID descriptors.
class HostFSEventsBus {
public:
    struct State;

    explicit HostFSEventsBus(std::shared_ptr<State> state) noexcept;
    ~HostFSEventsBus();

    // Record a filesystem event at a canonical guest POSIX path and push
    // live notifications to all matching active FSEventStreams.
    std::uint64_t record_event(
        std::string_view guest_path,
        std::uint32_t wire_flags,
        bool from_self_process = true);

    [[nodiscard]] std::uint64_t current_event_id() const noexcept;

private:
    std::shared_ptr<State> state_;
};

// Install clean-room macOS FSEvents daemon ("com.apple.FSEvents", MIG 66000..66006,
// callback MIG 67000) and return the live event bus handle for syscall hooks.
[[nodiscard]] std::shared_ptr<HostFSEventsBus> install_host_fsevents(MachContext& context);

} // namespace macosarm
