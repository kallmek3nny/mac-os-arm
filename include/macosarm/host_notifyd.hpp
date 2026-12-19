#pragma once

#include "macosarm/mach_trap.hpp"
#include "macosarm/posix_shm.hpp"

#include <cstdint>
#include <memory>
#include <string_view>

namespace macosarm {

inline constexpr std::string_view kHostNotifydServiceName = "com.apple.system.notification_center";
inline constexpr std::string_view kHostNotifydShmName = "apple.shm.notification_center";

// Shared multi-process notifyd state (notification names, 64-bit state words,
// and the "apple.shm.notification_center" shared-memory counter table) that
// can be attached to both a parent and its spawned/forked/exec'd child processes.
struct HostNotifydBus;

[[nodiscard]] std::shared_ptr<HostNotifydBus> create_host_notifyd_bus(
    std::shared_ptr<PosixShmRegistry> shm_registry);

// Install clean-room Darwin notifyd daemon ("com.apple.system.notification_center"
// MIG subsystem + "apple.shm.notification_center" shared-memory counter table)
// supporting libsystem_notify.dylib and CFNotificationCenterGetDarwinNotifyCenter().
void install_host_notifyd(
    MachContext& context,
    std::shared_ptr<PosixShmRegistry> shm_registry);

void install_host_notifyd(
    MachContext& context,
    std::shared_ptr<HostNotifydBus> bus);

} // namespace macosarm
