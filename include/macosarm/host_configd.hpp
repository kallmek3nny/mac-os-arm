#pragma once

#include "macosarm/mach_trap.hpp"

#include <string_view>

namespace macosarm {

inline constexpr std::string_view kHostConfigdServiceName = "com.apple.SystemConfiguration.configd";

// Install clean-room macOS SystemConfiguration configd daemon
// ("com.apple.SystemConfiguration.configd" MIG subsystem 20000..20026)
// serving SCDynamicStore queries, mutations, regex pattern matching, and
// live Mach-port change notifications.
void install_host_configd(MachContext& context);

} // namespace macosarm
