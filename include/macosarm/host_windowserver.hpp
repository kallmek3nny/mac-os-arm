#pragma once

#include "macosarm/mach_bootstrap.hpp"

#include <cstdint>

namespace macosarm {

// Register the host SkyLight / WindowServer Mach service
// ("com.apple.windowserver.active"), providing virtual display configuration
// (1280x800@60Hz), SkyLight connections, backing stores, window compositing,
// framebuffer presentation, and input event delivery to unmodified macOS 27
// SkyLight / CoreGraphics / AppKit applications.
[[nodiscard]] std::uint32_t install_host_windowserver(
    MachContext& context,
    HostFramebufferCallback on_present,
    HostEventPollCallback on_poll_event);

} // namespace macosarm
