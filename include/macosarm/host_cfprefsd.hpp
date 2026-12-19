#pragma once

#include "macosarm/mach_trap.hpp"
#include "macosarm/posix_shm.hpp"

#include <memory>
#include <string_view>

namespace macosarm {

inline constexpr std::string_view kHostCfprefsdAgentServiceName = "com.apple.cfprefsd.agent";
inline constexpr std::string_view kHostCfprefsdDaemonServiceName = "com.apple.cfprefsd.daemon";
inline constexpr std::string_view kHostCfprefsdAgentShmName = "apple.cfprefs.501v1";
inline constexpr std::string_view kHostCfprefsdDaemonShmName = "apple.cfprefs.daemonv1";

// Shared multi-process cfprefsd store (agent + daemon domain tables and POSIX
// shm generation pages) attachable to both parent and child MachContexts.
struct HostCfprefsdStore;

[[nodiscard]] std::shared_ptr<HostCfprefsdStore> create_host_cfprefsd_store(
    std::shared_ptr<PosixShmRegistry> shm_registry);

// Install clean-room macOS cfprefsd XPC services ("com.apple.cfprefsd.agent"
// and "com.apple.cfprefsd.daemon") backed by POSIX shared-memory generation
// pages ("apple.cfprefs.501v1" and "apple.cfprefs.daemonv1"), supporting
// CFPreferences and NSUserDefaults read/write/delete/multi-message/sync.
void install_host_cfprefsd(
    MachContext& context,
    std::shared_ptr<PosixShmRegistry> shm_registry);

void install_host_cfprefsd(
    MachContext& context,
    std::shared_ptr<HostCfprefsdStore> store);

} // namespace macosarm
