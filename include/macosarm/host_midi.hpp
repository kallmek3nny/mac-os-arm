#pragma once

#include "macosarm/mach_trap.hpp"
#include "macosarm/posix_shm.hpp"

#include <cstdint>
#include <memory>
#include <string_view>
#include <vector>

namespace macosarm {

inline constexpr std::string_view kHostMidiServerServiceName = "com.apple.midiserver";
inline constexpr std::string_view kHostMidiServerIoServiceName = "com.apple.midiserver.io";

inline constexpr std::uint32_t kHostMidiLoopbackDeviceRef = 0x1001U;
inline constexpr std::uint32_t kHostMidiLoopbackEntityRef = 0x1002U;
inline constexpr std::uint32_t kHostMidiLoopbackSourceRef = 0x1003U;
inline constexpr std::uint32_t kHostMidiLoopbackDestinationRef = 0x1004U;

struct HostMidiEvent {
    std::uint32_t port_ref{};
    std::uint32_t endpoint_ref{};
    std::uint64_t timestamp{};
    std::uint16_t protocol{};
    std::vector<std::uint32_t> words{};
};

// Host MIDI session capturing all packets transmitted by guest CoreMIDI clients.
class HostMidiSession {
public:
    HostMidiSession();
    ~HostMidiSession();
    HostMidiSession(const HostMidiSession&) = delete;
    HostMidiSession& operator=(const HostMidiSession&) = delete;

    void record_event(HostMidiEvent event);
    [[nodiscard]] std::vector<HostMidiEvent> captured_events() const;
    [[nodiscard]] std::size_t event_count() const noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// Install clean-room macOS 27 CoreMIDI daemon services ("com.apple.midiserver" MIG
// subsystem 8000..8051 and "com.apple.midiserver.io" ring-buffer IO router) backed
// by PosixShmRegistry shared memory ("Apple MIDI in/out <pid>").
void install_host_midi_server(
    MachContext& context,
    std::shared_ptr<PosixShmRegistry> shm_registry,
    HostMidiSession& session);

} // namespace macosarm
