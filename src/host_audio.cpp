#include "macosarm/host_audio.hpp"
#include "macosarm/mach_bootstrap.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cmath>
#include <cstring>
#include <fstream>
#include <limits>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

namespace macosarm {
namespace {

constexpr std::size_t kMaxCapturedSamples = 48000U * 2U * 30U; // 30s stereo 48kHz cap

void write_u16_le(std::vector<std::uint8_t>& out, std::uint16_t v) {
    out.push_back(static_cast<std::uint8_t>(v & 0xffU));
    out.push_back(static_cast<std::uint8_t>((v >> 8U) & 0xffU));
}

void write_u32_le(std::vector<std::uint8_t>& out, std::uint32_t v) {
    for (std::size_t i = 0U; i < 4U; ++i) {
        out.push_back(static_cast<std::uint8_t>((v >> (i * 8U)) & 0xffU));
    }
}

[[nodiscard]] std::uint32_t read_u32(std::span<const std::byte> b, std::size_t off) noexcept {
    if (off + 4U > b.size()) return 0U;
    std::uint32_t v = 0U;
    for (std::size_t i = 0U; i < 4U; ++i) {
        v |= static_cast<std::uint32_t>(std::to_integer<unsigned char>(b[off + i])) << (i * 8U);
    }
    return v;
}

void write_u32_buf(std::vector<std::byte>& b, std::size_t off, std::uint32_t v) noexcept {
    if (off + 4U > b.size()) return;
    for (std::size_t i = 0U; i < 4U; ++i) {
        b[off + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
    }
}

void send_audio_reply(MachContext& ctx, std::uint32_t reply_port, std::uint32_t req_id, std::uint32_t status) {
    if (reply_port == 0U) return;
    std::vector<std::byte> reply(36U, std::byte{0});
    write_u32_buf(reply, 0U, static_cast<std::uint32_t>(kMachMsgTypeMoveSendOnce) << 8U);
    write_u32_buf(reply, 4U, 36U);
    write_u32_buf(reply, 12U, reply_port);
    write_u32_buf(reply, 20U, req_id + 100U);
    write_u32_buf(reply, 32U, status);
    (void)ctx.enqueue_host_reply(reply_port, std::move(reply));
}

#if defined(_WIN32)
struct WinWaveFormatEx {
    std::uint16_t wFormatTag;
    std::uint16_t nChannels;
    std::uint32_t nSamplesPerSec;
    std::uint32_t nAvgBytesPerSec;
    std::uint16_t nBlockAlign;
    std::uint16_t wBitsPerSample;
    std::uint16_t cbSize;
};

struct WinWaveHdr {
    char* lpData;
    std::uint32_t dwBufferLength;
    std::uint32_t dwBytesRecorded;
    std::uintptr_t dwUser;
    std::uint32_t dwFlags;
    std::uint32_t dwLoops;
    WinWaveHdr* lpNext;
    std::uintptr_t reserved;
};

using FnWaveOutOpen = std::uint32_t(WINAPI*)(void**, std::uint32_t, const WinWaveFormatEx*, std::uintptr_t, std::uintptr_t, std::uint32_t);
using FnWaveOutPrepare = std::uint32_t(WINAPI*)(void*, WinWaveHdr*, std::uint32_t);
using FnWaveOutWrite = std::uint32_t(WINAPI*)(void*, WinWaveHdr*, std::uint32_t);
using FnWaveOutUnprepare = std::uint32_t(WINAPI*)(void*, WinWaveHdr*, std::uint32_t);
using FnWaveOutClose = std::uint32_t(WINAPI*)(void*);
#endif

} // namespace

bool write_wav_pcm16(
    const std::filesystem::path& output_path,
    std::uint32_t sample_rate,
    std::uint16_t channels,
    std::span<const std::int16_t> samples,
    std::string* error) {
    if (sample_rate < 8000U || sample_rate > 192000U || channels < 1U || channels > 8U) {
        if (error) *error = "invalid WAV format parameters";
        return false;
    }
    const std::uint64_t data_bytes_64 = static_cast<std::uint64_t>(samples.size()) * 2ULL;
    if (data_bytes_64 > std::numeric_limits<std::uint32_t>::max() - 44U) {
        if (error) *error = "WAV payload exceeds 32-bit RIFF size";
        return false;
    }
    const auto data_bytes = static_cast<std::uint32_t>(data_bytes_64);
    const std::uint16_t block_align = static_cast<std::uint16_t>(channels * 2U);
    const std::uint32_t byte_rate = sample_rate * block_align;

    std::vector<std::uint8_t> wav;
    wav.reserve(44U + data_bytes);
    const auto put_tag = [&](const char tag[4]) {
        for (int i = 0; i < 4; ++i) wav.push_back(static_cast<std::uint8_t>(tag[i]));
    };
    put_tag("RIFF");
    write_u32_le(wav, 36U + data_bytes);
    put_tag("WAVE");
    put_tag("fmt ");
    write_u32_le(wav, 16U);
    write_u16_le(wav, 1U); // WAVE_FORMAT_PCM
    write_u16_le(wav, channels);
    write_u32_le(wav, sample_rate);
    write_u32_le(wav, byte_rate);
    write_u16_le(wav, block_align);
    write_u16_le(wav, 16U);
    put_tag("data");
    write_u32_le(wav, data_bytes);
    for (const std::int16_t s : samples) {
        write_u16_le(wav, static_cast<std::uint16_t>(s));
    }

    std::ofstream out(output_path, std::ios::binary | std::ios::trunc);
    if (!out) {
        if (error) *error = "failed to open WAV output path";
        return false;
    }
    out.write(reinterpret_cast<const char*>(wav.data()), static_cast<std::streamsize>(wav.size()));
    if (!out) {
        if (error) *error = "failed writing WAV data";
        return false;
    }
    return true;
}

struct HostAudioSession::Impl {
    bool play_native{};
    HostAudioFormat fmt{};
    std::vector<std::int16_t> pcm16;
    std::uint32_t buffer_count{};

#if defined(_WIN32)
    HMODULE winmm{};
    FnWaveOutOpen pWaveOutOpen{};
    FnWaveOutPrepare pWaveOutPrepare{};
    FnWaveOutWrite pWaveOutWrite{};
    FnWaveOutUnprepare pWaveOutUnprepare{};
    FnWaveOutClose pWaveOutClose{};
    void* wave_out{};

    void close_wave_out() noexcept {
        if (wave_out && pWaveOutClose) {
            pWaveOutClose(wave_out);
            wave_out = nullptr;
        }
    }

    bool ensure_wave_out() noexcept {
        if (!play_native) return false;
        if (wave_out != nullptr) return true;
        if (!winmm) {
            winmm = LoadLibraryW(L"winmm.dll");
            if (!winmm) return false;
            pWaveOutOpen = reinterpret_cast<FnWaveOutOpen>(
                reinterpret_cast<void*>(GetProcAddress(winmm, "waveOutOpen")));
            pWaveOutPrepare = reinterpret_cast<FnWaveOutPrepare>(
                reinterpret_cast<void*>(GetProcAddress(winmm, "waveOutPrepareHeader")));
            pWaveOutWrite = reinterpret_cast<FnWaveOutWrite>(
                reinterpret_cast<void*>(GetProcAddress(winmm, "waveOutWrite")));
            pWaveOutUnprepare = reinterpret_cast<FnWaveOutUnprepare>(
                reinterpret_cast<void*>(GetProcAddress(winmm, "waveOutUnprepareHeader")));
            pWaveOutClose = reinterpret_cast<FnWaveOutClose>(
                reinterpret_cast<void*>(GetProcAddress(winmm, "waveOutClose")));
        }
        if (!pWaveOutOpen || !pWaveOutPrepare || !pWaveOutWrite || !pWaveOutUnprepare || !pWaveOutClose) {
            return false;
        }
        WinWaveFormatEx wf{};
        wf.wFormatTag = 1U; // PCM
        wf.nChannels = fmt.channels;
        wf.nSamplesPerSec = fmt.sample_rate;
        wf.wBitsPerSample = 16U;
        wf.nBlockAlign = static_cast<std::uint16_t>(fmt.channels * 2U);
        wf.nAvgBytesPerSec = wf.nSamplesPerSec * wf.nBlockAlign;
        return pWaveOutOpen(&wave_out, 0xffffffffU /* WAVE_MAPPER */, &wf, 0U, 0U, 0U) == 0U;
    }

    void play_chunk(std::span<const std::int16_t> chunk) noexcept {
        if (chunk.empty() || !ensure_wave_out()) return;
        std::vector<std::int16_t> buf(chunk.begin(), chunk.end());
        WinWaveHdr hdr{};
        hdr.lpData = reinterpret_cast<char*>(buf.data());
        hdr.dwBufferLength = static_cast<std::uint32_t>(buf.size() * 2U);
        if (pWaveOutPrepare(wave_out, &hdr, sizeof(hdr)) != 0U) return;
        if (pWaveOutWrite(wave_out, &hdr, sizeof(hdr)) == 0U) {
            for (int wait = 0; wait < 200 && (hdr.dwFlags & 1U /* WHDR_DONE */) == 0U; ++wait) {
                Sleep(10);
            }
        }
        pWaveOutUnprepare(wave_out, &hdr, sizeof(hdr));
    }

    ~Impl() {
        close_wave_out();
        if (winmm) FreeLibrary(winmm);
    }
#endif
};

HostAudioSession::HostAudioSession(bool play_native_audio)
    : impl_(std::make_unique<Impl>()) {
    impl_->play_native = play_native_audio;
}

HostAudioSession::~HostAudioSession() = default;

bool HostAudioSession::configure(HostAudioFormat format) {
    if (format.sample_rate < 8000U || format.sample_rate > 192000U ||
        format.channels < 1U || format.channels > 8U) {
        return false;
    }
    if (format.is_float && format.bits_per_sample != 32U) return false;
    if (!format.is_float && format.bits_per_sample != 16U) return false;
#if defined(_WIN32)
    impl_->close_wave_out();
#endif
    impl_->fmt = format;
    return true;
}

bool HostAudioSession::submit_pcm_bytes(std::span<const std::byte> bytes) {
    if (bytes.empty()) return true;
    const std::size_t sample_bytes = impl_->fmt.is_float ? 4U : 2U;
    const std::size_t sample_count = bytes.size() / sample_bytes;
    if (sample_count == 0U) return false;

    std::vector<std::int16_t> converted;
    converted.reserve(sample_count);
    if (impl_->fmt.is_float) {
        for (std::size_t i = 0U; i < sample_count; ++i) {
            const std::uint32_t bits = read_u32(bytes, i * 4U);
            float v = std::bit_cast<float>(bits);
            if (!std::isfinite(v)) v = 0.0f;
            v = std::clamp(v, -1.0f, 1.0f);
            converted.push_back(static_cast<std::int16_t>(std::lround(v * 32767.0f)));
        }
    } else {
        for (std::size_t i = 0U; i < sample_count; ++i) {
            const std::uint16_t raw =
                static_cast<std::uint16_t>(std::to_integer<unsigned char>(bytes[i * 2U])) |
                static_cast<std::uint16_t>(static_cast<std::uint16_t>(std::to_integer<unsigned char>(bytes[i * 2U + 1U])) << 8U);
            converted.push_back(static_cast<std::int16_t>(raw));
        }
    }

    if (impl_->pcm16.size() + converted.size() <= kMaxCapturedSamples) {
        impl_->pcm16.insert(impl_->pcm16.end(), converted.begin(), converted.end());
    }
    ++impl_->buffer_count;
#if defined(_WIN32)
    if (impl_->play_native) {
        impl_->play_chunk(converted);
    }
#endif
    return true;
}

void HostAudioSession::flush_playback() {
#if defined(_WIN32)
    impl_->close_wave_out();
#endif
}

HostAudioFormat HostAudioSession::format() const noexcept { return impl_->fmt; }
std::span<const std::int16_t> HostAudioSession::captured_pcm16() const noexcept { return impl_->pcm16; }
std::uint32_t HostAudioSession::submitted_buffers() const noexcept { return impl_->buffer_count; }

std::uint32_t install_host_audio_service(MachContext& context, HostAudioSession& session) {
    install_host_bootstrap(context);
    if (const auto existing = context.lookup_host_service(kHostAudioServiceName)) {
        return *existing;
    }
    return context.register_host_service(
        std::string(kHostAudioServiceName),
        [&session](MachContext& ctx, const MachContext::HostMachRequest& req) -> std::uint32_t {
            if (req.message_id == kHostAudioConfigureMessageId) {
                // Payload after 24-byte Mach header: u32 sample_rate, u32 channels, u32 bits, u32 is_float.
                if (req.bytes.size() < 40U) {
                    send_audio_reply(ctx, req.reply_port, req.message_id, 4U /* KERN_INVALID_ARGUMENT */);
                    return kMachMsgSuccess;
                }
                HostAudioFormat fmt{};
                fmt.sample_rate = read_u32(req.bytes, 24U);
                fmt.channels = static_cast<std::uint16_t>(read_u32(req.bytes, 28U));
                fmt.bits_per_sample = static_cast<std::uint16_t>(read_u32(req.bytes, 32U));
                fmt.is_float = read_u32(req.bytes, 36U) != 0U;
                const bool ok = session.configure(fmt);
                send_audio_reply(ctx, req.reply_port, req.message_id, ok ? 0U : 4U);
                return kMachMsgSuccess;
            }
            if (req.message_id == kHostAudioSubmitMessageId) {
                bool ok = false;
                if (!req.out_of_line_memory.empty()) {
                    ok = session.submit_pcm_bytes(req.out_of_line_memory[0].bytes);
                } else if (req.bytes.size() > 28U) {
                    const std::uint32_t byte_len = read_u32(req.bytes, 24U);
                    if (byte_len <= req.bytes.size() - 28U) {
                        ok = session.submit_pcm_bytes(req.bytes.subspan(28U, byte_len));
                    }
                }
                send_audio_reply(ctx, req.reply_port, req.message_id, ok ? 0U : 4U);
                return kMachMsgSuccess;
            }
            send_audio_reply(ctx, req.reply_port, req.message_id, 4U);
            return kMachMsgSuccess;
        });
}

} // namespace macosarm
