#pragma once

#include "macosarm/mach_bootstrap.hpp"

#include <cstdint>
#include <deque>
#include <filesystem>
#include <memory>
#include <span>
#include <string>

namespace macosarm {

// Write a standard 8-bit RGBA PNG file from tightly packed or strided RGBA8888
// pixel data (zero external library dependencies).
[[nodiscard]] bool write_rgba_png(
    const std::filesystem::path& output_path,
    std::uint32_t width,
    std::uint32_t height,
    std::uint32_t stride,
    std::span<const std::uint8_t> rgba,
    std::string* error = nullptr);

// Live bidirectional host display window (Win32 on Windows, headless event
// queue on all platforms) backing com.apple.macosarm.display.
class HostDisplaySession {
public:
    explicit HostDisplaySession(bool open_native_window);
    ~HostDisplaySession();
    HostDisplaySession(const HostDisplaySession&) = delete;
    HostDisplaySession& operator=(const HostDisplaySession&) = delete;

    // Scripted input is already expressed in guest framebuffer coordinates.
    void inject_event(HostInputEvent event);
    // Convert top-left client coordinates to the current framebuffer. Out-of-
    // bounds positions are retained during a drag. Returns false for ignored
    // events, such as a button-up after capture has already been cancelled.
    [[nodiscard]] bool inject_client_pointer(HostInputEvent event, std::uint32_t client_width,
                                             std::uint32_t client_height);
    void cancel_client_pointer();
    void present(HostFramebuffer framebuffer);
    [[nodiscard]] HostInputEvent poll_event(std::uint32_t timeout_ms);
    void hold_open(std::uint32_t duration_ms);

    [[nodiscard]] const HostFramebuffer* last_framebuffer() const noexcept;
    [[nodiscard]] std::uint32_t frame_count() const noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// Present a captured RGBA8888 framebuffer in a native host window (Win32 on
// Windows). If duration_ms == 0, blocks until the user closes the window;
// otherwise closes automatically after duration_ms milliseconds.
[[nodiscard]] bool present_framebuffer_window(
    const HostFramebuffer& framebuffer,
    std::uint32_t duration_ms = 0,
    std::string* error = nullptr);

} // namespace macosarm
