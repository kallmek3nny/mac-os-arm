#pragma once

#include "macosarm/mach_trap.hpp"

#include <string_view>

namespace macosarm {

inline constexpr std::string_view kHostPowerdServiceName = "com.apple.PowerManagement.control";

// Install clean-room macOS powerd daemon ("com.apple.PowerManagement.control",
// IOKit PowerManagement MIG subsystem 73000..73035) supporting IOPMAssertion
// lifecycle/properties/status queries, IOPSCopyPowerSourcesInfo, IOPMConnection,
// IOPMGetUUID, and NSProcessInfo beginActivityWithOptions:reason:.
void install_host_powerd(MachContext& context);

} // namespace macosarm
