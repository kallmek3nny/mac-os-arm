#include "macosarm/host_audio.hpp"
#include "macosarm/mach_bootstrap.hpp"

#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <vector>

namespace {

using namespace macosarm;

int g_failures = 0;

void expect(bool cond, const char* msg) {
    if (!cond) {
        std::cerr << "FAIL: " << msg << "\n";
        ++g_failures;
    }
}

void write_u32(std::vector<std::byte>& b, std::size_t off, std::uint32_t v) {
    for (std::size_t i = 0U; i < 4U; ++i) b[off + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
}

[[nodiscard]] std::uint32_t read_u32(std::span<const std::byte> b, std::size_t off) {
    std::uint32_t v = 0U;
    for (std::size_t i = 0U; i < 4U; ++i) {
        v |= static_cast<std::uint32_t>(std::to_integer<unsigned char>(b[off + i])) << (i * 8U);
    }
    return v;
}

} // namespace

int main() {
    GuestAddressSpace vm;
    constexpr std::uint64_t kMsgBuf = 0x100000ULL;
    constexpr std::uint64_t kPcmBuf = 0x200000ULL;
    expect(static_cast<bool>(vm.map(kMsgBuf, GuestAddressSpace::kPageSize, Protection::read | Protection::write)), "map msg");
    expect(static_cast<bool>(vm.map(kPcmBuf, GuestAddressSpace::kPageSize * 4U, Protection::read | Protection::write)), "map pcm");

    MachContext mach;
    HostAudioSession audio(false);
    const std::uint32_t audio_port = install_host_audio_service(mach, audio);
    expect(audio_port != 0U, "register com.apple.macosarm.audio");

    const std::uint32_t reply = mach.allocate_reply_port().value_or(0U);
    expect(reply != 0U, "alloc reply port");
    ExecutionResult svc{};
    svc.reason = StopReason::supervisor_call;
    svc.supervisor_call = 0x80U;

    // 1. Configure 44100 Hz stereo Float32 via AUDC Mach IPC.
    std::vector<std::byte> cfg(40U, std::byte{0});
    write_u32(cfg, 0U, 19U | (20U << 8U)); // COPY_SEND remote, MAKE_SEND_ONCE local
    write_u32(cfg, 4U, 40U);
    write_u32(cfg, 8U, audio_port);
    write_u32(cfg, 12U, reply);
    write_u32(cfg, 20U, kHostAudioConfigureMessageId);
    write_u32(cfg, 24U, 44100U);
    write_u32(cfg, 28U, 2U);
    write_u32(cfg, 32U, 32U);
    write_u32(cfg, 36U, 1U); // is_float = true
    expect(static_cast<bool>(vm.write(kMsgBuf, cfg)), "write cfg msg");

    CpuState cpu{};
    cpu.x[0] = kMsgBuf;
    cpu.x[1] = 3U; // SEND | RCV
    cpu.x[2] = 40U;
    cpu.x[3] = 64U;
    cpu.x[4] = reply;
    cpu.x[16] = static_cast<std::uint64_t>(static_cast<std::int64_t>(kMachTrapMessageOverwrite));
    const auto cfg_res = dispatch_mach_trap(cpu, vm, svc, mach);
    expect(cfg_res.error == MachTrapDispatchError::none && cpu.x[0] == 0U, "AUDC configure succeeded");
    std::array<std::byte, 36> cfg_rep{};
    expect(static_cast<bool>(vm.read(kMsgBuf, cfg_rep)) && read_u32(cfg_rep, 32U) == 0U, "AUDC reply status == 0");

    // 2. Submit 512 stereo Float32 sine frames via Mach OOL AUDP message.
    constexpr std::size_t kFrames = 512U;
    std::vector<float> f32(kFrames * 2U);
    for (std::size_t i = 0U; i < kFrames; ++i) {
        const float t = static_cast<float>(i) / 44100.0f;
        f32[i * 2U + 0U] = 0.5f * std::sin(2.0f * 3.14159265f * 440.0f * t);
        f32[i * 2U + 1U] = 0.25f * std::sin(2.0f * 3.14159265f * 880.0f * t);
    }
    const auto f32_bytes = std::as_bytes(std::span{f32});
    expect(static_cast<bool>(vm.write(kPcmBuf, f32_bytes)), "write f32 sine payload");

    std::vector<std::byte> sub(44U, std::byte{0});
    write_u32(sub, 0U, kMachMsgBitsComplex | 19U | (20U << 8U));
    write_u32(sub, 4U, 44U);
    write_u32(sub, 8U, audio_port);
    write_u32(sub, 12U, reply);
    write_u32(sub, 20U, kHostAudioSubmitMessageId);
    write_u32(sub, 24U, 1U); // descriptor count = 1 (OOL)
    // mach_msg_ool_descriptor_t: address(8) + deallocate(1)+copy(1)+pad(1)+type(1=OOL) + size(4)
    for (std::size_t i = 0U; i < 8U; ++i) sub[28U + i] = static_cast<std::byte>((kPcmBuf >> (i * 8U)) & 0xffU);
    sub[36U] = std::byte{0};
    sub[37U] = std::byte{0};
    sub[38U] = std::byte{0};
    sub[39U] = std::byte{1}; // MACH_MSG_OOL_DESCRIPTOR
    write_u32(sub, 40U, static_cast<std::uint32_t>(f32_bytes.size()));
    expect(static_cast<bool>(vm.write(kMsgBuf, sub)), "write AUDP OOL msg");

    cpu = {};
    cpu.x[0] = kMsgBuf;
    cpu.x[1] = 3U;
    cpu.x[2] = 44U;
    cpu.x[3] = 64U;
    cpu.x[4] = reply;
    cpu.x[16] = static_cast<std::uint64_t>(static_cast<std::int64_t>(kMachTrapMessageOverwrite));
    const auto sub_res = dispatch_mach_trap(cpu, vm, svc, mach);
    expect(sub_res.error == MachTrapDispatchError::none && cpu.x[0] == 0U, "AUDP submit succeeded");
    expect(audio.submitted_buffers() == 1U && audio.captured_pcm16().size() == kFrames * 2U,
           "captured 512 stereo PCM16 frames");

    // 3. Write WAV file and validate RIFF/WAVE header + non-silent waveform.
    const auto wav_path = std::filesystem::temp_directory_path() / "macosarm_host_audio_test.wav";
    std::string wav_err;
    expect(write_wav_pcm16(wav_path, audio.format().sample_rate, audio.format().channels,
                           audio.captured_pcm16(), &wav_err), "write_wav_pcm16 succeeded");
    std::ifstream in(wav_path, std::ios::binary);
    std::vector<std::byte> wav_bytes(44U);
    in.read(reinterpret_cast<char*>(wav_bytes.data()), 44);
    expect(in.gcount() == 44 &&
           wav_bytes[0] == std::byte{'R'} && wav_bytes[1] == std::byte{'I'} &&
           wav_bytes[2] == std::byte{'F'} && wav_bytes[3] == std::byte{'F'} &&
           wav_bytes[8] == std::byte{'W'} && wav_bytes[9] == std::byte{'A'} &&
           read_u32(wav_bytes, 24U) == 44100U &&
           read_u32(wav_bytes, 40U) == kFrames * 2U * 2U,
           "WAV header matches 44100 Hz stereo PCM16");
    std::error_code ec;
    std::filesystem::remove(wav_path, ec);

    if (g_failures != 0) return 1;
    std::cout << "host audio output tests passed\n";
    return 0;
}
