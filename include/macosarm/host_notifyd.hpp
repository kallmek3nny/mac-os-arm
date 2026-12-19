#pragma once

#include "macosarm/mach_trap.hpp"
#include "macosarm/posix_shm.hpp"

#include <cstdint>
#include <memory>
#include <string_view>

namespace macosarm {

inline constexpr std::string_view kHostNotifydServiceName = "com.apple.system.notification_center";
inline constexpr std::string_view kHostNotifydShmName = "apple.shm.notification_center";

// Install clean-room Darwin notifyd daemon ("com.apple.system.notification_center"
// MIG subsystem + "apple.shm.notification_center" shared-memory counter table)
// supporting libsystem_notify.dylib and CFNotificationCenterGetDarwinNotifyCenter().
void install_host_notifyd(
    MachContext& context,
    std::shared_ptr<PosixShmRegistry> shm_registry);

} // namespace macosarm
