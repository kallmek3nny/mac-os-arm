#pragma once

#include "macosarm/mach_trap.hpp"

#include <cstdint>
#include <filesystem>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace macosarm {

inline constexpr std::string_view kHostAudioServiceName = "com.apple.macosarm.audio";
inline constexpr std::string_view kHostCoreAudioHalServiceName = "com.apple.audio.audiohald";
inline constexpr std::uint32_t kHostAudioConfigureMessageId = 0x41554443U; // "AUDC"
inline constexpr std::uint32_t kHostAudioSubmitMessageId = 0x41554450U;    // "AUDP"

struct HostAudioFormat {
    std::uint32_t sample_rate{44100U};
    std::uint16_t channels{2U};
    std::uint16_t bits_per_sample{16U};
    bool is_float{false};
};

// Write standard little-endian RIFF/WAVE 16-bit PCM file (zero external dependencies).
[[nodiscard]] bool write_wav_pcm16(
    const std::filesystem::path& output_path,
    std::uint32_t sample_rate,
    std::uint16_t channels,
    std::span<const std::int16_t> samples,
    std::string* error = nullptr);

// Host audio capture & optional native playback session (Win32 waveOut on Windows,
// deterministic capture buffer on all platforms).
class HostAudioSession {
public:
    explicit HostAudioSession(bool play_native_audio = false);
    ~HostAudioSession();
    HostAudioSession(const HostAudioSession&) = delete;
    HostAudioSession& operator=(const HostAudioSession&) = delete;

    // Interleaved little-endian signed PCM16, packed PCM24, PCM32 or Float32.
    // A channel-count or sample-rate change begins a new WAV capture. Changes
    // in input representation preserve the already converted samples.
    [[nodiscard]] bool configure(HostAudioFormat format);
    [[nodiscard]] bool submit_pcm_bytes(std::span<const std::byte> bytes);
    void flush_playback();

    [[nodiscard]] HostAudioFormat format() const noexcept;
    [[nodiscard]] std::span<const std::int16_t> captured_pcm16() const noexcept;
    [[nodiscard]] std::uint32_t submitted_buffers() const noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// Register com.apple.macosarm.audio on MachContext so guest apps can configure
// stream formats and stream PCM16/Float32 buffers over Mach OOL IPC.
[[nodiscard]] std::uint32_t install_host_audio_service(
    MachContext& context,
    HostAudioSession& session);

} // namespace macosarm
