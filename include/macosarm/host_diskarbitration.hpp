#pragma once

#include "macosarm/mach_trap.hpp"

#include <cstdint>
#include <functional>
#include <string>
#include <string_view>

namespace macosarm {

inline constexpr std::string_view kHostDiskArbitrationServiceName =
    "com.apple.DiskArbitration.diskarbitrationd";

struct HostDiskCapacity {
    std::uint64_t media_size_bytes{512ULL * 1024ULL * 1024ULL * 1024ULL};
    std::uint32_t block_size_bytes{4096U};
    bool writable{true};
    std::string volume_name{"Macintosh HD"};
};

using HostDiskCapacityProvider = std::function<HostDiskCapacity()>;

// Install clean-room macOS DiskArbitration daemon
// ("com.apple.DiskArbitration.diskarbitrationd", MIG 0..21) supporting
// DASessionCreate, DADiskCreateFromBSDName, DADiskCreateFromVolumePath,
// DADiskCopyDescription, DACopyAllDiskDescriptions, and live
// DARegisterDiskAppearedCallback / DASessionSetDispatchQueue / CFRunLoop delivery.
void install_host_diskarbitration(
    MachContext& context,
    HostDiskCapacityProvider capacity_provider = {});

} // namespace macosarm
