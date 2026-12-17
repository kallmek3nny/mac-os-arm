#pragma once

#include "macosarm/mach_bootstrap.hpp"
#include "macosarm/mach_trap.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace macosarm {

// Decoded subset of Apple's IOKit OSSerializeBinary (0x000000d3) format.
struct IoPropertyValue {
    enum class Kind : std::uint8_t {
        null_value,
        boolean,
        number,
        string,
        symbol,
        data,
        dictionary,
    };

    Kind kind{Kind::null_value};
    bool bool_value{};
    std::uint64_t number_value{};
    std::uint32_t number_bits{64U};
    std::string string_value{};
    std::vector<std::byte> data_value{};
    std::unordered_map<std::string, IoPropertyValue> dict_value{};
};

using IoPropertyMap = std::unordered_map<std::string, IoPropertyValue>;

// Parse an OSSerializeBinary (0x000000d3) or legacy XML matching/properties
// dictionary into an IoPropertyMap.
[[nodiscard]] std::optional<IoPropertyMap> parse_iokit_properties(std::span<const std::byte> bytes);

// Serialize an IoPropertyMap into Apple's OSSerializeBinary (0x000000d3) wire format.
[[nodiscard]] std::vector<std::byte> serialize_iokit_dictionary(const IoPropertyMap& dict);

// Serialize a single IoPropertyValue into OSSerializeBinary (0x000000d3) wire format.
[[nodiscard]] std::vector<std::byte> serialize_iokit_value(const IoPropertyValue& value);

// Install the virtual IOKit kernel service (host_get_io_main + iokit 2800 MIG
// server + iokit_user_client_trap -100) including IOSurfaceRoot /
// IOSurfaceRootUserClient and virtual IORegistry discovery on MachContext.
// Returns the assigned io_main Mach port.
std::uint32_t install_host_iokit(MachContext& context);

// Register the virtual IOAccelerator ("MacOSArmGPUAccelerator") service backed
// by HostGpuDevice on the MachContext's IOKit kernel service, enabling
// Metal.framework MTLCreateSystemDefaultDevice() discovery and GPU command
// execution (auto-installing IOKit if not yet installed).
std::uint32_t install_host_gpu(MachContext& context, HostFramebufferCallback on_present = {});

} // namespace macosarm
