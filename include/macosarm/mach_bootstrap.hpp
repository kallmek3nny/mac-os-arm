#pragma once

#include "macosarm/mach_trap.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace macosarm {

using HostMachRequest = MachContext::HostMachRequest;

struct XpcDictionary;

// Decoded subset of Apple's XPC binary wire format ("XPC@", version 5).
struct XpcValue {
    enum class Kind : std::uint32_t {
        null_value = 0x00001000U,
        boolean = 0x00002000U,
        int64 = 0x00003000U,
        uint64 = 0x00004000U,
        double_value = 0x00005000U,
        date = 0x00007000U,
        data = 0x00008000U,
        string = 0x00009000U,
        uuid = 0x0000a000U,
        mach_send = 0x0000d000U,
        array = 0x0000e000U,
        dictionary = 0x0000f000U,
        mach_recv = 0x00015000U,
    };

    Kind kind{Kind::null_value};
    bool bool_value{};
    std::int64_t int64_value{};
    std::uint64_t uint64_value{};
    std::string string_value{};
    std::vector<std::byte> data_value{};
    std::uint32_t port_value{};
    std::vector<XpcValue> array_value{};
    std::shared_ptr<XpcDictionary> dict_value{};
};

struct XpcEntry {
    std::string key;
    XpcValue value;
};

struct XpcDictionary {
    std::vector<XpcEntry> entries;

    [[nodiscard]] const XpcValue* find(std::string_view key) const noexcept;
    [[nodiscard]] std::optional<bool> get_bool(std::string_view key) const noexcept;
    [[nodiscard]] std::optional<std::string_view> get_string(std::string_view key) const noexcept;
    [[nodiscard]] std::optional<std::int64_t> get_int64(std::string_view key) const noexcept;
    [[nodiscard]] std::optional<std::uint64_t> get_uint64(std::string_view key) const noexcept;
    [[nodiscard]] std::optional<double> get_double(std::string_view key) const noexcept;
    [[nodiscard]] std::optional<std::span<const std::byte>> get_data(std::string_view key) const noexcept;
};

// Standard libxpc Mach message IDs.
inline constexpr std::uint32_t kXpcMessageIdRequest = 0x10000000U;
inline constexpr std::uint32_t kXpcMessageIdReply = 0x20000000U;
inline constexpr std::uint32_t kXpcMessageIdW00t = 0x77303074U;       // 'w00t'
inline constexpr std::uint32_t kXpcMessageIdW00tInline = 0x77494e74U; // 'wINt'

// Compute byte offset of the inline Mach message body (past header and any
// complex descriptor array). Returns std::nullopt if truncated.
[[nodiscard]] std::optional<std::size_t> mach_inline_body_offset(
    std::span<const std::byte> bytes, bool complex) noexcept;

// Parse an "XPC@" v5 serialized dictionary from a Mach message body (starting at
// the XPC magic). Returns std::nullopt if malformed or truncated.
[[nodiscard]] std::optional<XpcDictionary> parse_xpc_dictionary(std::span<const std::byte> bytes);

// Parse an "XPC@" v5 serialized dictionary from a complete Mach message, binding
// any mach_send / mach_recv entries in wire order to the Mach port descriptors.
[[nodiscard]] std::optional<XpcDictionary> parse_xpc_mach_message(
    std::span<const std::byte> bytes, bool complex);

// Serialize a dictionary into Apple's "XPC@" v5 wire format. Any mach_send
// entries are appended in order to out_ports so the caller can emit matching
// Mach port descriptors in a complex Mach message header.
[[nodiscard]] std::vector<std::byte> serialize_xpc_dictionary(
    const XpcDictionary& dict,
    std::vector<std::uint32_t>& out_ports);

// Build a complete Mach message (simple or complex) carrying an XPC dictionary.
[[nodiscard]] std::vector<std::byte> build_xpc_mach_message(
    std::uint32_t reply_port,
    std::uint32_t message_id,
    const XpcDictionary& dict);

// Host-captured RGBA8888 guest framebuffer presented through the host display
// Mach service ("com.apple.macosarm.display").
struct HostFramebuffer {
    std::uint32_t width{};
    std::uint32_t height{};
    std::uint32_t stride{};
    std::string title;
    std::vector<std::uint8_t> rgba;
};

using HostFramebufferCallback = std::function<void(HostFramebuffer)>;

// Input event delivered from the host display window (or scripted test
// injection) back to a guest over com.apple.macosarm.display.
struct HostInputEvent {
    static constexpr std::uint32_t kNone = 0U;
    static constexpr std::uint32_t kMouseDown = 1U;
    static constexpr std::uint32_t kMouseUp = 2U;
    static constexpr std::uint32_t kMouseMove = 3U;
    static constexpr std::uint32_t kKeyDown = 4U;
    static constexpr std::uint32_t kKeyUp = 5U;
    static constexpr std::uint32_t kClose = 6U;
    static constexpr std::uint32_t kScroll = 7U;

    std::uint32_t kind{kNone};
    std::int32_t x{};
    std::int32_t y{};
    std::uint32_t button_or_key{};
    std::uint32_t modifiers{};
    std::uint32_t char_code{};
};

using HostEventPollCallback = std::function<HostInputEvent(std::uint32_t timeout_ms)>;

// Standard service name for presenting guest RGBA framebuffers to the host.
inline constexpr std::string_view kHostDisplayServiceName = "com.apple.macosarm.display";
// Message ID ("MACD") for direct raw Mach OOL framebuffer presentation.
inline constexpr std::uint32_t kHostDisplayPresentMessageId = 0x4d414344U;
// Message ID ("MACE") for polling the next host input event.
inline constexpr std::uint32_t kHostDisplayPollEventMessageId = 0x4d414345U;

// Shared multi-process pasteboard store backing "com.apple.pasteboard.1"
// across parent and spawned/forked/exec'd child processes.
struct HostPasteboardStore;

[[nodiscard]] std::shared_ptr<HostPasteboardStore> create_host_pasteboard_store();

// Call the returned function on this process's context when it resumes after
// running a synchronous child. Mach port names belong to the receiving process.
using HostPasteboardSync = std::function<void(MachContext&)>;
HostPasteboardSync install_host_pasteboard(
    MachContext& context,
    std::shared_ptr<HostPasteboardStore> shared_store = {});

// Install the host Mach bootstrap service on MachContext::kDefaultBootstrapPort
// (handling both libxpc bootstrap_look_up3 XPC pipe routines and legacy MIG
// bootstrap_look_up2) along with minimal host services (cfprefsd, notifyd).
void install_host_bootstrap(MachContext& context);

// Register the host display service ("com.apple.macosarm.display") on the given
// MachContext (auto-enabling host bootstrap if not already installed). Returns
// the assigned Mach service port.
[[nodiscard]] std::uint32_t install_host_display_service(
    MachContext& context,
    HostFramebufferCallback on_present,
    HostEventPollCallback on_poll_event = {});

// Register the host SkyLight / WindowServer service
// ("com.apple.windowserver.active") providing virtual displays, SkyLight
// connections, backing stores, window compositing, and input events.
[[nodiscard]] std::uint32_t install_host_windowserver(
    MachContext& context,
    HostFramebufferCallback on_present = {},
    HostEventPollCallback on_poll_event = {});

} // namespace macosarm
