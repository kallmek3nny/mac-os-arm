#pragma once

#include "macosarm/mach_trap.hpp"

#include <string_view>

namespace macosarm {

inline constexpr std::string_view kHostOpendirectorydMembershipServiceName =
    "com.apple.system.opendirectoryd.membership";
inline constexpr std::string_view kHostOpendirectorydLibinfoServiceName =
    "com.apple.system.opendirectoryd.libinfo";

// Install clean-room macOS opendirectoryd XPC pipe services:
//   - "com.apple.system.opendirectoryd.membership": mbr_identifier_translate,
//     mbr_check_membership, mbr_check_service_membership.
//   - "com.apple.system.opendirectoryd.libinfo": getpwuid, getpwnam, getpwuuid,
//     getpwent, getgrgid, getgrnam, getgruuid, getgrent, getgrouplist,
//     getservbyname, getservbyport.
// Replies are stamped with root audit credentials (pid=1, euid=0) as required
// by stock libsystem_info.dylib __od_rpc_call.
void install_host_opendirectoryd(MachContext& context);

} // namespace macosarm
