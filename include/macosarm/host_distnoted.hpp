#pragma once

#include "macosarm/mach_trap.hpp"

#include <string_view>

namespace macosarm {

inline constexpr std::string_view kHostDistnotedUserServiceName =
    "com.apple.distributed_notifications@Uv3";
inline constexpr std::string_view kHostDistnotedSystemServiceName =
    "com.apple.distributed_notifications@1v3";

// Install clean-room macOS distnoted XPC daemon
// ("com.apple.distributed_notifications@Uv3" and "@1v3") supporting
// CFNotificationCenterGetDistributedCenter() and NSDistributedNotificationCenter
// observer registration, suspension, unregistration, and live XPC notification
// dispatch with serialized userInfo payloads.
void install_host_distnoted(MachContext& context);

} // namespace macosarm
