#include "macosarm/host_audio.hpp"
#include "macosarm/mach_bootstrap.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cmath>
#include <cstring>
#include <fstream>
#include <limits>
#include <unordered_map>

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
    if (samples.size() % channels != 0) {
        if (error) *error = "incomplete interleaved PCM frame";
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
    if (!format.is_float && format.bits_per_sample != 16U && format.bits_per_sample != 24U &&
        format.bits_per_sample != 32U) return false;
    // A WAV capture has a single rate and channel layout. Representation-only
    // changes can continue the same stream after conversion to PCM16.
    if (format.sample_rate != impl_->fmt.sample_rate || format.channels != impl_->fmt.channels) {
        impl_->pcm16.clear();
        impl_->buffer_count = 0;
#if defined(_WIN32)
        impl_->close_wave_out();
#endif
    }
    impl_->fmt = format;
    return true;
}

bool HostAudioSession::submit_pcm_bytes(std::span<const std::byte> bytes) {
    if (bytes.empty()) return true;
    const std::size_t sample_bytes = impl_->fmt.bits_per_sample / 8U;
    const auto channels = impl_->fmt.channels;
    if (bytes.size() % (sample_bytes * channels)) return false;
    const std::size_t sample_count = bytes.size() / sample_bytes;
    const auto remaining = kMaxCapturedSamples - impl_->pcm16.size();
    const auto capture_count = std::min(sample_count, remaining - remaining % channels);
    const auto convert_count = impl_->play_native ? sample_count : capture_count;
    std::vector<std::int16_t> converted;
    converted.reserve(convert_count);
    if (impl_->fmt.is_float) {
        for (std::size_t i = 0U; i < convert_count; ++i) {
            const std::uint32_t bits = read_u32(bytes, i * 4U);
            float v = std::bit_cast<float>(bits);
            if (!std::isfinite(v)) v = 0.0f;
            v = std::clamp(v, -1.0f, 1.0f);
            converted.push_back(static_cast<std::int16_t>(std::lround(v * 32767.0f)));
        }
    } else {
        // Signed packed little-endian PCM: the high two bytes retain the sign
        // and most significant amplitude bits for all three integer widths.
        for (std::size_t i = 0; i < convert_count; ++i) {
            const auto off = (i + 1) * sample_bytes - 2;
            const auto raw = static_cast<std::uint16_t>(std::to_integer<unsigned>(bytes[off]) |
                (std::to_integer<unsigned>(bytes[off + 1]) << 8));
            converted.push_back(std::bit_cast<std::int16_t>(raw));
        }
    }

    impl_->pcm16.insert(impl_->pcm16.end(), converted.begin(), converted.begin() + static_cast<std::ptrdiff_t>(capture_count));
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

namespace {

constexpr std::uint32_t kHalMigBase = 1010000U;
constexpr std::uint32_t kHalErrUnknownProperty = 0x77686f3fU; // 'who?'
constexpr std::uint32_t kHalErrBadObject = 0x216f626aU;       // '!obj'

constexpr std::uint32_t kHalObjSystem = 1U;
constexpr std::uint32_t kHalObjOutputDevice = 42U;
constexpr std::uint32_t kHalObjOutputStream = 43U;

constexpr std::uint32_t fourcc(char a, char b, char c, char d) noexcept {
    return (static_cast<std::uint32_t>(static_cast<unsigned char>(a)) << 24U) |
           (static_cast<std::uint32_t>(static_cast<unsigned char>(b)) << 16U) |
           (static_cast<std::uint32_t>(static_cast<unsigned char>(c)) << 8U) |
           static_cast<std::uint32_t>(static_cast<unsigned char>(d));
}

struct HalIoContextState {
    std::uint32_t io_id{};
    std::uint32_t client_port{};
    std::uint32_t server_work_port{};
    std::uint32_t shmem_port{};
    std::uint32_t cycle_seq{};
    std::uint32_t requested_frames{}; // zero follows the device default
    std::uint32_t frames{};
    double sample_rate{};
    bool active{false};
};

struct CoreAudioHalState {
    std::uint32_t service_port{};
    std::uint32_t workgroup_port{};
    double sample_rate{44100.0};
    std::uint32_t buffer_frames{512U};
    std::uint32_t next_io_ctx_id{100U};
    bool running{false};
    std::unordered_map<std::uint32_t, std::shared_ptr<HalIoContextState>> io_contexts;
};

void write_u64_b(std::vector<std::byte>& b, std::size_t off, std::uint64_t v) noexcept {
    for (std::size_t i = 0U; i < 8U; ++i) {
        b[off + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
    }
}

void write_ndr(std::vector<std::byte>& b, std::size_t off) noexcept {
    // Standard little-endian Darwin NDR_record: {0, 0, 0, 0, 1, 0, 0, 0}
    b[off + 0U] = std::byte{0};
    b[off + 1U] = std::byte{0};
    b[off + 2U] = std::byte{0};
    b[off + 3U] = std::byte{0};
    b[off + 4U] = std::byte{1};
    b[off + 5U] = std::byte{0};
    b[off + 6U] = std::byte{0};
    b[off + 7U] = std::byte{0};
}

void send_hal_simple_reply(
    MachContext& ctx,
    std::uint32_t reply_port,
    std::uint32_t req_id,
    std::uint32_t ret_code,
    std::span<const std::byte> extra = {}) {
    if (reply_port == 0U) return;
    std::vector<std::byte> reply(36U + extra.size(), std::byte{0});
    write_u32_buf(reply, 0U, static_cast<std::uint32_t>(kMachMsgTypeMoveSendOnce) << 8U);
    write_u32_buf(reply, 4U, static_cast<std::uint32_t>(reply.size()));
    write_u32_buf(reply, 12U, reply_port);
    write_u32_buf(reply, 20U, req_id + 100U);
    write_ndr(reply, 24U);
    write_u32_buf(reply, 32U, ret_code);
    if (!extra.empty()) {
        std::copy(extra.begin(), extra.end(), reply.begin() + 36U);
    }
    (void)ctx.enqueue_host_reply(reply_port, std::move(reply));
}

void send_hal_u32_reply(MachContext& ctx, std::uint32_t reply_port, std::uint32_t req_id, std::uint32_t value) {
    std::array<std::byte, 4> extra{};
    for (std::size_t i = 0U; i < 4U; ++i) extra[i] = static_cast<std::byte>((value >> (i * 8U)) & 0xffU);
    send_hal_simple_reply(ctx, reply_port, req_id, 0U, extra);
}

void send_hal_f64_reply(MachContext& ctx, std::uint32_t reply_port, std::uint32_t req_id, double value) {
    const auto bits = std::bit_cast<std::uint64_t>(value);
    std::array<std::byte, 8> extra{};
    for (std::size_t i = 0U; i < 8U; ++i) extra[i] = static_cast<std::byte>((bits >> (i * 8U)) & 0xffU);
    send_hal_simple_reply(ctx, reply_port, req_id, 0U, extra);
}

void send_hal_ool_reply(
    MachContext& ctx,
    std::uint32_t reply_port,
    std::uint32_t req_id,
    std::vector<std::byte> payload,
    std::uint32_t element_count) {
    if (reply_port == 0U) return;
    std::vector<std::byte> reply(56U, std::byte{0});
    write_u32_buf(reply, 0U, kMachMsgBitsComplex | (static_cast<std::uint32_t>(kMachMsgTypeMoveSendOnce) << 8U));
    write_u32_buf(reply, 4U, 56U);
    write_u32_buf(reply, 12U, reply_port);
    write_u32_buf(reply, 20U, req_id + 100U);
    write_u32_buf(reply, 24U, 1U); // msgh_descriptor_count = 1
    // OOL descriptor at 0x1c..0x2b (address at 0x1c, deallocate=1/copy=1/type=1 at 0x24..0x27, size at 0x28)
    reply[0x24U] = std::byte{1}; // deallocate = true
    reply[0x25U] = std::byte{1}; // copy = MACH_MSG_VIRTUAL_COPY
    reply[0x26U] = std::byte{0};
    reply[0x27U] = std::byte{1}; // MACH_MSG_OOL_DESCRIPTOR
    write_u32_buf(reply, 0x28U, static_cast<std::uint32_t>(payload.size()));
    write_ndr(reply, 0x2cU);
    write_u32_buf(reply, 0x34U, element_count);
    std::vector<MachMessageOolMemory> ools;
    if (!payload.empty()) {
        ools.push_back(MachMessageOolMemory{std::move(payload), 0x1cU, 0ULL, 1U});
    }
    (void)ctx.enqueue_ool_reply(reply_port, std::move(reply), std::move(ools));
}

void send_hal_utf16_reply(MachContext& ctx, std::uint32_t reply_port, std::uint32_t req_id, std::string_view text) {
    std::vector<std::byte> utf16;
    utf16.reserve(text.size() * 2U);
    for (char c : text) {
        utf16.push_back(static_cast<std::byte>(static_cast<unsigned char>(c)));
        utf16.push_back(std::byte{0});
    }
    send_hal_ool_reply(ctx, reply_port, req_id, std::move(utf16), static_cast<std::uint32_t>(text.size()));
}

[[nodiscard]] std::vector<std::byte> make_asbd_bytes(double sample_rate) {
    // 40-byte AudioStreamBasicDescription: stereo 32-bit float interleaved LPCM
    std::vector<std::byte> b(40U, std::byte{0});
    write_u64_b(b, 0U, std::bit_cast<std::uint64_t>(sample_rate));
    write_u32_buf(b, 8U, fourcc('l', 'p', 'c', 'm'));
    write_u32_buf(b, 12U, 9U); // kAudioFormatFlagIsFloat (1) | kAudioFormatFlagIsPacked (8)
    write_u32_buf(b, 16U, 8U); // mBytesPerPacket
    write_u32_buf(b, 20U, 1U); // mFramesPerPacket
    write_u32_buf(b, 24U, 8U); // mBytesPerFrame
    write_u32_buf(b, 28U, 2U); // mChannelsPerFrame
    write_u32_buf(b, 32U, 32U); // mBitsPerChannel
    write_u32_buf(b, 36U, 0U);
    return b;
}

[[nodiscard]] std::vector<std::byte> make_ranged_asbd_bytes(double sample_rate) {
    auto b = make_asbd_bytes(sample_rate);
    b.resize(56U, std::byte{0});
    write_u64_b(b, 40U, std::bit_cast<std::uint64_t>(44100.0));
    write_u64_b(b, 48U, std::bit_cast<std::uint64_t>(48000.0));
    return b;
}

[[nodiscard]] bool hal_query_u32(
    const CoreAudioHalState& st, std::uint32_t obj, std::uint32_t sel, std::uint32_t scope, std::uint32_t& out) {
    const bool is_in = (scope == fourcc('i', 'n', 'p', 't'));
    if (const auto io = st.io_contexts.find(obj); io != st.io_contexts.end() && sel == fourcc('f','s','i','z')) {
        const auto frames = io->second->requested_frames;
        out = frames ? frames : st.buffer_frames;
        return true;
    }
    if (obj == kHalObjSystem) {
        switch (sel) {
        case fourcc('c', 'l', 'a', 's'): out = fourcc('a', 's', 'y', 's'); return true;
        case fourcc('b', 'c', 'l', 's'): out = fourcc('a', 'o', 'b', 'j'); return true;
        case fourcc('o', 'w', 'n', 'r'): out = 0U; return true;
        case fourcc('v', 'e', 'r', 's'): out = 1U; return true;
        case fourcc('d', 'O', 'u', 't'): out = kHalObjOutputDevice; return true;
        case fourcc('s', 'O', 'u', 't'): out = kHalObjOutputDevice; return true;
        case fourcc('s', 'h', 'r', 'd'): out = kHalObjOutputDevice; return true;
        case fourcc('d', 'I', 'n', ' '): out = 0U; return true;
        case fourcc('m', 'l', 'k', 'f'): out = 0U; return true;
        case fourcc('i', 'n', 'i', 't'): out = 0U; return true;
        case fourcc('r', 'u', 'n', ' '): out = 1U; return true;
        case fourcc('m', 'i', 'x', ' '): out = 0U; return true;
        case fourcc('p', 'm', 'u', 't'): out = 1U; return true;
        case fourcc('p', 'o', 'w', 'r'): out = 0U; return true;
        case fourcc('s', 'l', 'p', ' '): out = 0U; return true;
        default: return false;
        }
    }
    if (obj == kHalObjOutputDevice) {
        switch (sel) {
        case fourcc('c', 'l', 'a', 's'): out = fourcc('a', 'd', 'e', 'v'); return true;
        case fourcc('b', 'c', 'l', 's'): out = fourcc('a', 'o', 'b', 'j'); return true;
        case fourcc('o', 'w', 'n', 'r'): out = kHalObjSystem; return true;
        case fourcc('t', 'r', 'a', 'n'): out = fourcc('b', 'l', 't', 'n'); return true;
        case fourcc('l', 'i', 'v', 'n'): out = 1U; return true;
        case fourcc('g', 'o', 'i', 'n'): out = st.running ? 1U : 0U; return true;
        case fourcc('g', 'o', 'n', 'e'): out = st.running ? 1U : 0U; return true;
        case fourcc('h', 'i', 'd', 'n'): out = 0U; return true;
        case fourcc('c', 'a', 'n', '?'):
        case fourcc('d', 'f', 'l', 't'): out = is_in ? 0U : 1U; return true;
        case fourcc('s', 'd', 'e', 'f'):
        case fourcc('s', 'f', 'l', 't'): out = is_in ? 0U : 1U; return true;
        case fourcc('f', 's', 'i', 'z'): out = st.buffer_frames; return true;
        case fourcc('r', 'i', 'n', 'g'): out = st.buffer_frames; return true;
        case fourcc('l', 't', 'n', 'c'): out = 0U; return true;
        case fourcc('s', 'f', 't', 'o'): out = 0U; return true;
        case fourcc('h', 'o', 'g', ' '): out = 0xffffffffU; return true;
        case fourcc('c', 'l', 'k', 'd'): out = 0U; return true;
        case fourcc('j', 'a', 'c', 'k'): out = 1U; return true;
        case fourcc('m', 'u', 't', 'e'): out = 0U; return true;
        default: return false;
        }
    }
    if (obj == kHalObjOutputStream) {
        switch (sel) {
        case fourcc('c', 'l', 'a', 's'): out = fourcc('a', 's', 't', 'r'); return true;
        case fourcc('b', 'c', 'l', 's'): out = fourcc('a', 'o', 'b', 'j'); return true;
        case fourcc('o', 'w', 'n', 'r'): out = kHalObjOutputDevice; return true;
        case fourcc('s', 'a', 'c', 't'): out = 1U; return true;
        case fourcc('s', 'd', 'i', 'r'): out = 0U; return true; // output
        case fourcc('t', 'e', 'r', 'm'): out = 0x0301U; return true; // Speaker
        case fourcc('s', 'c', 'h', 'n'): out = 1U; return true;
        case fourcc('l', 't', 'n', 'c'): out = 0U; return true;
        default: return false;
        }
    }
    return false;
}

[[nodiscard]] bool hal_query_u32_array(
    std::uint32_t obj, std::uint32_t sel, std::uint32_t scope, std::vector<std::uint32_t>& out) {
    const bool is_in = (scope == fourcc('i', 'n', 'p', 't'));
    if (obj == kHalObjSystem) {
        if (sel == fourcc('d', 'e', 'v', '#') || sel == fourcc('o', 'w', 'n', 'd')) {
            out = {kHalObjOutputDevice};
            return true;
        }
        if (sel == fourcc('b', 'o', 'x', '#') || sel == fourcc('c', 'l', 'k', '#') ||
            sel == fourcc('p', 'l', 'g', '#') || sel == fourcc('p', 'r', 's', '#') ||
            sel == fourcc('t', 'p', 's', '#')) {
            out.clear();
            return true;
        }
    } else if (obj == kHalObjOutputDevice) {
        if (sel == fourcc('s', 't', 'm', '#')) {
            out = is_in ? std::vector<std::uint32_t>{} : std::vector<std::uint32_t>{kHalObjOutputStream};
            return true;
        }
        if (sel == fourcc('o', 'w', 'n', 'd')) {
            out = {kHalObjOutputStream};
            return true;
        }
        if (sel == fourcc('c', 't', 'r', 'l') || sel == fourcc('a', 'k', 'i', 'n')) {
            out.clear();
            return true;
        }
        if (sel == fourcc('d', 'c', 'h', '2')) {
            out = {1U, 2U};
            return true;
        }
    } else if (obj == kHalObjOutputStream) {
        if (sel == fourcc('o', 'w', 'n', 'd') || sel == fourcc('c', 'n', 't', '#')) {
            out.clear();
            return true;
        }
    }
    return false;
}

[[nodiscard]] bool hal_query_string(std::uint32_t obj, std::uint32_t sel, std::string& out) {
    if (obj == kHalObjSystem) {
        if (sel == fourcc('n', 'a', 'm', 'e') || sel == fourcc('l', 'n', 'a', 'm')) { out = "System"; return true; }
        if (sel == fourcc('m', 'a', 'k', 'r') || sel == fourcc('l', 'm', 'a', 'k')) { out = "Apple"; return true; }
    } else if (obj == kHalObjOutputDevice) {
        if (sel == fourcc('n', 'a', 'm', 'e') || sel == fourcc('l', 'n', 'a', 'm')) { out = "macOS ARM Host Output"; return true; }
        if (sel == fourcc('m', 'a', 'k', 'r') || sel == fourcc('l', 'm', 'a', 'k')) { out = "mac-os-arm"; return true; }
        if (sel == fourcc('u', 'i', 'd', ' ')) { out = "macosarm-host-output-0"; return true; }
        if (sel == fourcc('m', 'u', 'i', 'd')) { out = "macosarm-host-output-model"; return true; }
    } else if (obj == kHalObjOutputStream) {
        if (sel == fourcc('n', 'a', 'm', 'e') || sel == fourcc('l', 'n', 'a', 'm')) { out = "Output Stream 1"; return true; }
    }
    return false;
}

[[nodiscard]] bool hal_query_raw(
    const CoreAudioHalState& st, std::uint32_t obj, std::uint32_t sel, std::uint32_t scope, std::vector<std::byte>& out) {
    const bool is_in = (scope == fourcc('i', 'n', 'p', 't'));
    if (obj == kHalObjOutputDevice) {
        if (sel == fourcc('s', 'l', 'a', 'y')) {
            if (is_in) {
                out.assign(8U, std::byte{0}); // mNumberBuffers = 0
            } else {
                out.assign(24U, std::byte{0});
                write_u32_buf(out, 0U, 1U); // mNumberBuffers = 1
                write_u32_buf(out, 8U, 2U); // mBuffers[0].mNumberChannels = 2
            }
            return true;
        }
        if (sel == fourcc('p', 'f', 't', ' ') || sel == fourcc('v', 'f', 't', ' ') || sel == fourcc('s', 'f', 'm', 't')) {
            out = make_asbd_bytes(st.sample_rate);
            return true;
        }
        if (sel == fourcc('p', 'f', 't', '#') || sel == fourcc('v', 'f', 't', '#')) {
            out = make_ranged_asbd_bytes(st.sample_rate);
            return true;
        }
        if (sel == fourcc('n', 's', 'r', '#')) {
            out.assign(32U, std::byte{0});
            write_u64_b(out, 0U, std::bit_cast<std::uint64_t>(44100.0));
            write_u64_b(out, 8U, std::bit_cast<std::uint64_t>(44100.0));
            write_u64_b(out, 16U, std::bit_cast<std::uint64_t>(48000.0));
            write_u64_b(out, 24U, std::bit_cast<std::uint64_t>(48000.0));
            return true;
        }
        if (sel == fourcc('f', 's', 'z', '#')) {
            out.assign(16U, std::byte{0});
            write_u64_b(out, 0U, std::bit_cast<std::uint64_t>(64.0));
            write_u64_b(out, 8U, std::bit_cast<std::uint64_t>(4096.0));
            return true;
        }
        if (sel == fourcc('d', 'c', 'h', '2')) {
            out.assign(8U, std::byte{0});
            write_u32_buf(out, 0U, 1U);
            write_u32_buf(out, 4U, 2U);
            return true;
        }
    } else if (obj == kHalObjOutputStream) {
        if (sel == fourcc('p', 'f', 't', ' ') || sel == fourcc('v', 'f', 't', ' ') || sel == fourcc('s', 'f', 'm', 't')) {
            out = make_asbd_bytes(st.sample_rate);
            return true;
        }
        if (sel == fourcc('p', 'f', 't', '#') || sel == fourcc('v', 'f', 't', '#')) {
            out = make_ranged_asbd_bytes(st.sample_rate);
            return true;
        }
    } else if (st.io_contexts.contains(obj)) {
        if (sel == fourcc('g', 'r', 'i', 'd')) {
            if (is_in) {
                out.clear();
                return true;
            }
            // 56-byte (0x38) HALB_IOStreamDescription: 16B header + 40B AudioStreamBasicDescription
            out.assign(56U, std::byte{0});
            write_u32_buf(out, 0U, kHalObjOutputStream); // mStreamID
            write_u32_buf(out, 4U, 1U);                  // mStartingChannel
            write_u32_buf(out, 8U, 1U);                  // mIsActive / enabled
            write_u32_buf(out, 12U, 0U);
            const auto asbd = make_asbd_bytes(st.sample_rate);
            std::copy(asbd.begin(), asbd.end(), out.begin() + 16U);
            return true;
        }
    }
    return false;
}

[[nodiscard]] bool hal_has_property(const CoreAudioHalState& st, std::uint32_t obj, std::uint32_t sel, std::uint32_t scope) {
    if (st.io_contexts.contains(obj) && sel == fourcc('f','s','i','z')) return true;
    if (obj != kHalObjSystem && obj != kHalObjOutputDevice && obj != kHalObjOutputStream) return false;
    std::uint32_t u32v = 0U;
    if (hal_query_u32(st, obj, sel, scope, u32v)) return true;
    std::vector<std::uint32_t> arr;
    if (hal_query_u32_array(obj, sel, scope, arr)) return true;
    std::string str;
    if (hal_query_string(obj, sel, str)) return true;
    if (obj == kHalObjOutputDevice && sel == fourcc('n', 's', 'r', 't')) return true;
    std::vector<std::byte> raw;
    if (hal_query_raw(st, obj, sel, scope, raw)) return true;
    return false;
}

void install_coreaudio_hal_daemon(MachContext& context, HostAudioSession& session) {
    if (context.lookup_host_service(kHostCoreAudioHalServiceName)) return;
    auto state = std::make_shared<CoreAudioHalState>();
    const std::uint32_t port = context.register_host_service(
        std::string(kHostCoreAudioHalServiceName),
        [state, &session](MachContext& ctx, const MachContext::HostMachRequest& req) -> std::uint32_t {
            const std::uint32_t id = req.message_id;
            if (id < kHalMigBase || id >= kHalMigBase + 72U) {
                send_hal_simple_reply(ctx, req.reply_port, id, 0xfffffed1U /* MIG_BAD_ID */);
                return kMachMsgSuccess;
            }
            const std::uint32_t op = id - kHalMigBase;

            // Open / Close / Listener / Settings no-ops
            if (op == 0U || op == 1U || op == 35U || op == 36U || op == 37U ||
                op == 46U || op == 53U || op == 60U || op == 61U || op == 62U || op == 66U || op == 71U ||
                op == 8U || op == 9U || op == 10U || op == 4U || op == 12U) {
                if (op == 12U || op == 4U) { // IOContext_Stop / DestroyIOContext
                    const std::uint32_t stop_id = read_u32(req.bytes, 0x20U);
                    if (const auto it = state->io_contexts.find(stop_id); it != state->io_contexts.end() && it->second->active) {
                        it->second->active = false;
                        state->running = std::any_of(state->io_contexts.begin(), state->io_contexts.end(),
                            [](const auto& entry) { return entry.second->active; });
                        if (it->second->client_port != 0U) {
                            ctx.cancel_scheduled_host_replies(it->second->client_port);
                        }
                        if (req.address_space != nullptr && it->second->shmem_port != 0U) {
                            if (const auto shm_addr = ctx.host_memory_mapped_address(it->second->shmem_port, *req.address_space)) {
                                std::array<std::byte, 4> one{std::byte{1}, std::byte{0}, std::byte{0}, std::byte{0}};
                                (void)req.address_space->write(shm_addr + 0x12cU, one); // mStopFlag = 1
                            }
                        }
                        if (it->second->client_port != 0U && ctx.is_receive_port(it->second->client_port)) {
                            std::vector<std::byte> smsg(24U, std::byte{0});
                            write_u32_buf(smsg, 0U, 0U);
                            write_u32_buf(smsg, 4U, 24U);
                            write_u32_buf(smsg, 12U, it->second->client_port);
                            write_u32_buf(smsg, 20U, 0U);
                            (void)ctx.enqueue_host_reply(it->second->client_port, std::move(smsg));
                        }
                    }
                    if (op == 4U) {
                        if (const auto it = state->io_contexts.find(stop_id); it != state->io_contexts.end()) {
                            ctx.unregister_host_service(it->second->shmem_port);
                            ctx.unregister_host_service(it->second->server_work_port);
                            state->io_contexts.erase(it);
                        }
                    }
                }
                send_hal_simple_reply(ctx, req.reply_port, id, 0U);
                return kMachMsgSuccess;
            }
            if (op == 59U) { // IOContext_Fetch_Workgroup_Port
                const std::uint32_t io_id = read_u32(req.bytes, 0x20U);
                if (state->workgroup_port == 0U) {
                    state->workgroup_port = ctx.register_host_service(
                        "com.apple.audio.audiohald.workgroup." + std::to_string(io_id),
                        [](MachContext&, const MachContext::HostMachRequest&) -> std::uint32_t {
                            return kMachMsgSuccess;
                        });
                }
                std::vector<std::byte> reply(0x28U, std::byte{0});
                write_u32_buf(reply, 0U, kMachMsgBitsComplex | (static_cast<std::uint32_t>(kMachMsgTypeMoveSendOnce) << 8U));
                write_u32_buf(reply, 4U, 0x28U);
                write_u32_buf(reply, 12U, req.reply_port);
                write_u32_buf(reply, 20U, id + 100U);
                write_u32_buf(reply, 24U, 1U); // 1 port descriptor
                write_u32_buf(reply, 0x1cU, state->workgroup_port);
                reply[0x26U] = std::byte{17}; // MACH_MSG_TYPE_PORT_SEND
                reply[0x27U] = std::byte{0};
                (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply));
                return kMachMsgSuccess;
            }
            if (op == 63U || op == 64U || op == 65U) { // IOContext_Start*_Shmem
                const std::uint32_t client_port = read_u32(req.bytes, 0x1cU);
                const std::uint32_t io_id = read_u32(req.bytes, 0x30U);
                const auto found = state->io_contexts.find(io_id);
                if (found == state->io_contexts.end()) {
                    send_hal_simple_reply(ctx, req.reply_port, id, kHalErrBadObject);
                    return kMachMsgSuccess;
                }
                const auto io_ctx = found->second;

                // Allocate 64 KB (4 x 16 KB pages) shared IO buffer:
                //   Page 0 (+0x0000): HALB_IOHeader (sample rate, frame count, cycle seq, stop flag)
                //   Page 1 (+0x4000): HALB_IOBufferManager size table: {out_count=1, out_bytes=frames*8, in_count=0}
                //   Page 2 (+0x8000): Output PCM buffer (stereo Float32, frames * 8 bytes)
                constexpr std::uint32_t kShmemSize = 0x10000U;
                const std::uint32_t frames = io_ctx->requested_frames ? io_ctx->requested_frames : state->buffer_frames;
                const std::uint32_t out_bytes = frames * 8U;
                std::vector<std::byte> shmem_init(kShmemSize, std::byte{0});
                write_u64_b(shmem_init, 0x00U, std::bit_cast<std::uint64_t>(1000000000.0 / state->sample_rate));
                write_u64_b(shmem_init, 0x08U, std::bit_cast<std::uint64_t>(1.0));
                write_u64_b(shmem_init, 0x10U, std::bit_cast<std::uint64_t>(static_cast<double>(frames)));
                write_u32_buf(shmem_init, 0x18U, frames);
                write_u32_buf(shmem_init, 0x4000U, 1U);        // 1 output stream
                write_u32_buf(shmem_init, 0x4004U, out_bytes); // output stream 0 byte size
                write_u32_buf(shmem_init, 0x4008U, 0U);        // 0 input streams
                const auto shmem_port = ctx.register_host_memory_entry(std::move(shmem_init));
                if (!shmem_port) {
                    send_hal_simple_reply(ctx, req.reply_port, id, kMachKernResourceShortage);
                    return kMachMsgSuccess;
                }

                const bool new_work_port = !io_ctx->server_work_port;
                if (new_work_port) {
                    const std::string svc_name = "com.apple.audio.audiohald.io." + std::to_string(io_id);
                    io_ctx->server_work_port = ctx.register_host_service(
                        svc_name,
                        [io_ctx, &session](
                            MachContext& wctx, const MachContext::HostMachRequest& wreq) -> std::uint32_t {
                            if (!io_ctx->active) return kMachMsgSuccess;
                            // Work ports survive Stop/Start. Read the current stream
                            // dimensions on every cycle, including after a resize.
                            const auto frames = io_ctx->frames;
                            const auto shm_addr = wreq.address_space
                                ? wctx.host_memory_mapped_address(io_ctx->shmem_port, *wreq.address_space) : 0;
                            // If this is cycle >= 1, harvest the fresh Float32 stereo PCM written by guest IOProc!
                            if (io_ctx->cycle_seq >= 1U && shm_addr != 0U && wreq.address_space != nullptr) {
                                std::vector<std::byte> pcm(frames * 8U);
                                if (wreq.address_space->read(shm_addr + 0x8000U, pcm)) {
                                    (void)session.submit_pcm_bytes(pcm);
                                }
                            }
                            const std::uint32_t prev_cycle = io_ctx->cycle_seq;
                            ++io_ctx->cycle_seq;
                            if (shm_addr != 0U && wreq.address_space != nullptr) {
                                std::vector<std::byte> hdr(0x130U, std::byte{0});
                                const double ticks_per_frame = 1000000000.0 / io_ctx->sample_rate;
                                const double sample_time = static_cast<double>(io_ctx->cycle_seq - 1U) * static_cast<double>(frames);
                                const std::uint64_t host_time = wreq.now_nanoseconds != 0ULL
                                    ? wreq.now_nanoseconds
                                    : static_cast<std::uint64_t>(io_ctx->cycle_seq) * 10000000ULL;
                                write_u64_b(hdr, 0x00U, std::bit_cast<std::uint64_t>(ticks_per_frame));
                                write_u64_b(hdr, 0x08U, std::bit_cast<std::uint64_t>(1.0));
                                write_u64_b(hdr, 0x10U, std::bit_cast<std::uint64_t>(static_cast<double>(frames)));
                                write_u32_buf(hdr, 0x18U, frames);
                                write_u64_b(hdr, 0x20U, std::bit_cast<std::uint64_t>(sample_time));
                                write_u64_b(hdr, 0x28U, host_time);
                                // Populate inNow (+0x60), inInputTime (+0xa0), outOutputTime (+0xe0) AudioTimeStamp (64 bytes each):
                                //   +0x00: double mSampleTime
                                //   +0x08: uint64 mHostTime
                                //   +0x10: double mRateScalar
                                //   +0x18: uint64 mWordClockTime
                                //   +0x20..+0x37: SMPTETime (24 bytes)
                                //   +0x38: uint32 mFlags (7 = SampleTimeValid | HostTimeValid | RateScalarValid)
                                for (const std::size_t ts_off : {std::size_t{0x60U}, std::size_t{0xa0U}, std::size_t{0xe0U}}) {
                                    write_u64_b(hdr, ts_off + 0x00U, std::bit_cast<std::uint64_t>(sample_time));
                                    write_u64_b(hdr, ts_off + 0x08U, host_time);
                                    write_u64_b(hdr, ts_off + 0x10U, std::bit_cast<std::uint64_t>(1.0));
                                    write_u32_buf(hdr, ts_off + 0x38U, 0x7U);
                                }
                                write_u32_buf(hdr, 0x120U, io_ctx->cycle_seq);          // +0x120 mCycleNumber
                                write_u32_buf(hdr, 0x128U, 0U);                         // +0x128 mOverloadFlag
                                write_u32_buf(hdr, 0x12cU, io_ctx->active ? 0U : 1U);   // +0x12c mStopFlag
                                (void)wreq.address_space->write(shm_addr, hdr);
                            }
                            // Reply to client_port with simple 24-byte message (msgh_id = cycle_seq).
                            // Cycle 0 replies immediately; subsequent cycles pace at frames / sample_rate
                            // so HALB_IOThread yields cleanly to the main thread and runs at real-time cadence.
                            const std::uint32_t dst_port = wreq.reply_port != 0U ? wreq.reply_port : io_ctx->client_port;
                            if (dst_port != 0U) {
                                std::vector<std::byte> rmsg(24U, std::byte{0});
                                write_u32_buf(rmsg, 0U, 0U);
                                write_u32_buf(rmsg, 4U, 24U);
                                write_u32_buf(rmsg, 12U, dst_port);
                                write_u32_buf(rmsg, 20U, io_ctx->active ? io_ctx->cycle_seq : 0U);
                                if (prev_cycle >= 1U && wreq.now_nanoseconds != 0ULL) {
                                    const auto period_ns = static_cast<std::uint64_t>(
                                        (static_cast<double>(frames) * 1000000000.0) / io_ctx->sample_rate);
                                    const auto now = wreq.now_nanoseconds;
                                    wctx.schedule_host_reply(dst_port, now + std::min<std::uint64_t>(period_ns, UINT64_MAX - now), std::move(rmsg));
                                } else {
                                    (void)wctx.enqueue_host_reply(dst_port, std::move(rmsg));
                                }
                            }
                            return kMachMsgSuccess;
                        });
                    if (!io_ctx->server_work_port) {
                        ctx.unregister_host_service(shmem_port);
                        send_hal_simple_reply(ctx, req.reply_port, id, kMachKernResourceShortage);
                        return kMachMsgSuccess;
                    }
                }

                // Reply (0x40 complex, 2 port descriptors: server_work_port at 0x1c, shmem_port at 0x28, shmem_size at 0x3c)
                std::vector<std::byte> reply(0x40U, std::byte{0});
                write_u32_buf(reply, 0U, kMachMsgBitsComplex | (static_cast<std::uint32_t>(kMachMsgTypeMoveSendOnce) << 8U));
                write_u32_buf(reply, 4U, 0x40U);
                write_u32_buf(reply, 12U, req.reply_port);
                write_u32_buf(reply, 20U, id + 100U);
                write_u32_buf(reply, 24U, 2U); // 2 port descriptors
                write_u32_buf(reply, 0x1cU, io_ctx->server_work_port);
                reply[0x26U] = std::byte{17}; // MACH_MSG_TYPE_PORT_SEND
                reply[0x27U] = std::byte{0};
                write_u32_buf(reply, 0x28U, shmem_port);
                reply[0x32U] = std::byte{17}; // MACH_MSG_TYPE_PORT_SEND
                reply[0x33U] = std::byte{0};
                write_ndr(reply, 0x34U);
                write_u32_buf(reply, 0x3cU, kShmemSize);
                if (!ctx.enqueue_host_reply(req.reply_port, std::move(reply))) {
                    ctx.unregister_host_service(shmem_port);
                    if (new_work_port) {
                        ctx.unregister_host_service(io_ctx->server_work_port);
                        io_ctx->server_work_port = 0;
                    }
                    return kMachSendNoBuffer;
                }
                // Publish a fresh generation only once the client can receive it.
                // Old guest mappings are independent snapshots and remain mapped.
                if (io_ctx->client_port) ctx.cancel_scheduled_host_replies(io_ctx->client_port);
                ctx.unregister_host_service(io_ctx->shmem_port);
                io_ctx->shmem_port = shmem_port;
                io_ctx->client_port = client_port;
                io_ctx->cycle_seq = 0;
                io_ctx->frames = frames;
                io_ctx->sample_rate = state->sample_rate;
                io_ctx->active = true;
                state->running = true;
                (void)session.configure({static_cast<std::uint32_t>(io_ctx->sample_rate), 2, 32, true});
                return kMachMsgSuccess;
            }
            if (op == 7U) { // ReadSetting
                send_hal_simple_reply(ctx, req.reply_port, id, kHalErrUnknownProperty);
                return kMachMsgSuccess;
            }
            if (op == 2U) { // GetObjectInfo
                const std::uint32_t obj = read_u32(req.bytes, 0x20U);
                std::uint32_t cls = 0U, base_cls = fourcc('a', 'o', 'b', 'j');
                if (obj == kHalObjSystem) cls = fourcc('a', 's', 'y', 's');
                else if (obj == kHalObjOutputDevice) cls = fourcc('a', 'd', 'e', 'v');
                else if (obj == kHalObjOutputStream) cls = fourcc('a', 's', 't', 'r');
                else if (state->io_contexts.contains(obj)) cls = fourcc('i', 'o', 'c', 't');
                else {
                    send_hal_simple_reply(ctx, req.reply_port, id, kHalErrBadObject);
                    return kMachMsgSuccess;
                }
                std::vector<std::byte> reply(0x38U, std::byte{0});
                write_u32_buf(reply, 0U, kMachMsgBitsComplex | (static_cast<std::uint32_t>(kMachMsgTypeMoveSendOnce) << 8U));
                write_u32_buf(reply, 4U, 0x38U);
                write_u32_buf(reply, 12U, req.reply_port);
                write_u32_buf(reply, 20U, id + 100U);
                write_u32_buf(reply, 24U, 1U); // 1 port descriptor
                write_u32_buf(reply, 0x1cU, state->service_port);
                reply[0x26U] = std::byte{17}; // MACH_MSG_TYPE_PORT_SEND
                reply[0x27U] = std::byte{0};  // MACH_MSG_PORT_DESCRIPTOR
                write_ndr(reply, 0x28U);
                write_u32_buf(reply, 0x30U, cls);
                write_u32_buf(reply, 0x34U, base_cls);
                (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply));
                return kMachMsgSuccess;
            }
            if (op == 3U) { // CreateIOContext
                const std::uint32_t io_id = state->next_io_ctx_id++;
                auto io = std::make_shared<HalIoContextState>();
                io->io_id = io_id;
                state->io_contexts.emplace(io_id, std::move(io));
                send_hal_u32_reply(ctx, req.reply_port, id, io_id);
                return kMachMsgSuccess;
            }
            if (op == 13U || op == 14U) { // HasProperty / IsPropertySettable
                const std::uint32_t obj = read_u32(req.bytes, 0x20U);
                const std::uint32_t sel = read_u32(req.bytes, 0x24U);
                const std::uint32_t scope = read_u32(req.bytes, 0x28U);
                const bool ans = (op == 13U)
                    ? hal_has_property(*state, obj, sel, scope)
                    : ((obj == kHalObjOutputDevice && (sel == fourcc('f', 's', 'i', 'z') || sel == fourcc('n', 's', 'r', 't'))) ||
                       (state->io_contexts.contains(obj) && sel == fourcc('f', 's', 'i', 'z')));
                send_hal_u32_reply(ctx, req.reply_port, id, ans ? 1U : 0U);
                return kMachMsgSuccess;
            }
            if (op == 15U) { // GetPropertyData (raw OOL bytes)
                const std::uint32_t obj = read_u32(req.bytes, 0x34U);
                const std::uint32_t sel = read_u32(req.bytes, 0x38U);
                const std::uint32_t scope = read_u32(req.bytes, 0x3cU);
                std::vector<std::byte> raw;
                if (hal_query_raw(*state, obj, sel, scope, raw)) {
                    const auto sz = static_cast<std::uint32_t>(raw.size());
                    send_hal_ool_reply(ctx, req.reply_port, id, std::move(raw), sz);
                    return kMachMsgSuccess;
                }
                std::uint32_t u32v = 0U;
                if (hal_query_u32(*state, obj, sel, scope, u32v)) {
                    std::vector<std::byte> b(4U);
                    write_u32_buf(b, 0U, u32v);
                    send_hal_ool_reply(ctx, req.reply_port, id, std::move(b), 4U);
                    return kMachMsgSuccess;
                }
                send_hal_simple_reply(ctx, req.reply_port, id, kHalErrUnknownProperty);
                return kMachMsgSuccess;
            }
            if (op == 16U) { // GetPropertyData_DI32
                const std::uint32_t obj = read_u32(req.bytes, 0x20U);
                const std::uint32_t sel = read_u32(req.bytes, 0x24U);
                const std::uint32_t scope = read_u32(req.bytes, 0x28U);
                std::uint32_t val = 0U;
                if (hal_query_u32(*state, obj, sel, scope, val)) {
                    send_hal_u32_reply(ctx, req.reply_port, id, val);
                } else {
                    send_hal_simple_reply(ctx, req.reply_port, id, kHalErrUnknownProperty);
                }
                return kMachMsgSuccess;
            }
            if (op == 19U) { // GetPropertyData_DAI32
                const std::uint32_t obj = read_u32(req.bytes, 0x20U);
                const std::uint32_t sel = read_u32(req.bytes, 0x24U);
                const std::uint32_t scope = read_u32(req.bytes, 0x28U);
                std::vector<std::uint32_t> vals;
                if (hal_query_u32_array(obj, sel, scope, vals)) {
                    std::vector<std::byte> raw(vals.size() * 4U);
                    for (std::size_t i = 0U; i < vals.size(); ++i) write_u32_buf(raw, i * 4U, vals[i]);
                    send_hal_ool_reply(ctx, req.reply_port, id, std::move(raw), static_cast<std::uint32_t>(vals.size()));
                } else {
                    send_hal_simple_reply(ctx, req.reply_port, id, kHalErrUnknownProperty);
                }
                return kMachMsgSuccess;
            }
            if (op == 21U) { // GetPropertyData_DCFString
                const std::uint32_t obj = read_u32(req.bytes, 0x20U);
                const std::uint32_t sel = read_u32(req.bytes, 0x24U);
                std::string str;
                if (hal_query_string(obj, sel, str)) {
                    send_hal_utf16_reply(ctx, req.reply_port, id, str);
                } else {
                    send_hal_simple_reply(ctx, req.reply_port, id, kHalErrUnknownProperty);
                }
                return kMachMsgSuccess;
            }
            if (op == 27U) { // GetPropertyData_DPList
                const std::uint32_t obj = read_u32(req.bytes, 0x20U);
                const std::uint32_t sel = read_u32(req.bytes, 0x24U);
                if (obj == kHalObjOutputDevice && sel == fourcc('i', 'o', 'c', 't')) {
                    constexpr std::string_view kEmptyPlist =
                        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
                        "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
                        "<plist version=\"1.0\"><dict/></plist>\n";
                    std::vector<std::byte> raw(kEmptyPlist.size());
                    for (std::size_t i = 0U; i < kEmptyPlist.size(); ++i) {
                        raw[i] = static_cast<std::byte>(static_cast<unsigned char>(kEmptyPlist[i]));
                    }
                    send_hal_ool_reply(ctx, req.reply_port, id, std::move(raw),
                                       static_cast<std::uint32_t>(kEmptyPlist.size()));
                    return kMachMsgSuccess;
                }
                send_hal_simple_reply(ctx, req.reply_port, id, kHalErrUnknownProperty);
                return kMachMsgSuccess;
            }
            if (op == 25U) { // GetPropertyData_DF64
                const std::uint32_t obj = read_u32(req.bytes, 0x20U);
                const std::uint32_t sel = read_u32(req.bytes, 0x24U);
                if (obj == kHalObjOutputDevice && sel == fourcc('n', 's', 'r', 't')) {
                    send_hal_f64_reply(ctx, req.reply_port, id, state->sample_rate);
                } else {
                    send_hal_simple_reply(ctx, req.reply_port, id, kHalErrUnknownProperty);
                }
                return kMachMsgSuccess;
            }
            if (op == 30U) { // SetPropertyData_DI32
                const std::uint32_t obj = read_u32(req.bytes, 0x20U);
                const std::uint32_t sel = read_u32(req.bytes, 0x24U);
                const std::uint32_t val = read_u32(req.bytes, 0x30U);
                if (sel == fourcc('f', 's', 'i', 'z')) {
                    // After registering an IOProc, stock CoreAudio addresses
                    // the IO context directly for buffer frame size changes.
                    if (val < 64U || val > 4096U) {
                        send_hal_simple_reply(ctx, req.reply_port, id, fourcc('n','o','p','e'));
                        return kMachMsgSuccess;
                    }
                    if (obj == kHalObjOutputDevice) state->buffer_frames = val;
                    else if (const auto io = state->io_contexts.find(obj); io != state->io_contexts.end()) {
                        io->second->requested_frames = val;
                    } else {
                        send_hal_simple_reply(ctx, req.reply_port, id, kHalErrBadObject);
                        return kMachMsgSuccess;
                    }
                }
                send_hal_simple_reply(ctx, req.reply_port, id, 0U);
                return kMachMsgSuccess;
            }
            if (op == 32U) { // SetPropertyData_DF64
                const std::uint32_t obj = read_u32(req.bytes, 0x20U);
                const std::uint32_t sel = read_u32(req.bytes, 0x24U);
                if (obj == kHalObjOutputDevice && sel == fourcc('n', 's', 'r', 't') && req.bytes.size() >= 0x38U) {
                    std::uint64_t bits = 0U;
                    for (std::size_t i = 0U; i < 8U; ++i) {
                        bits |= static_cast<std::uint64_t>(std::to_integer<std::uint8_t>(req.bytes[0x30U + i])) << (i * 8U);
                    }
                    const double sr = std::bit_cast<double>(bits);
                    if (sr >= 8000.0 && sr <= 192000.0) state->sample_rate = sr;
                }
                send_hal_simple_reply(ctx, req.reply_port, id, 0U);
                return kMachMsgSuccess;
            }
            if (op >= 29U && op <= 34U) {
                send_hal_simple_reply(ctx, req.reply_port, id, 0U);
                return kMachMsgSuccess;
            }
            send_hal_simple_reply(ctx, req.reply_port, id, kHalErrUnknownProperty);
            return kMachMsgSuccess;
        });
    state->service_port = port;
}

} // namespace

std::uint32_t install_host_audio_service(MachContext& context, HostAudioSession& session) {
    install_host_bootstrap(context);
    install_coreaudio_hal_daemon(context, session);
    if (const auto existing = context.lookup_host_service(kHostAudioServiceName)) {
        return *existing;
    }
    return context.register_host_service(
        std::string(kHostAudioServiceName),
        [&session](MachContext& ctx, const MachContext::HostMachRequest& req) -> std::uint32_t {
            if (req.message_id == kHostAudioConfigureMessageId) {
                // Payload after 24-byte Mach header: u32 sample_rate, u32 channels, u32 bits, u32 is_float.
                if (req.bytes.size() != 40U || read_u32(req.bytes, 28) > 8 || read_u32(req.bytes, 32) > 32 ||
                    read_u32(req.bytes, 36) > 1 || (read_u32(req.bytes, 0) & kMachMsgBitsComplex)) {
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
                if (req.out_of_line_memory.size() == 1 && req.bytes.size() == 44 && read_u32(req.bytes, 24) == 1) {
                    ok = session.submit_pcm_bytes(req.out_of_line_memory[0].bytes);
                } else if (req.bytes.size() >= 28U && !(read_u32(req.bytes, 0) & kMachMsgBitsComplex)) {
                    const std::uint32_t byte_len = read_u32(req.bytes, 24U);
                    if (byte_len <= req.bytes.size() - 28U && req.bytes.size() - 28U - byte_len < 4) {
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
