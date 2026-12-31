#include "macosarm/darwin_syscall.hpp"
#include "macosarm/host_audio.hpp"
#include "macosarm/mach_bootstrap.hpp"

#include <array>
#include <bit>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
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
    {
        HostAudioSession sink(false);
        const std::array<std::uint8_t, 12> packed24{
            0xff, 0xff, 0x7f, 0x00, 0x00, 0x80, 0x56, 0x34, 0x12, 0xff, 0xff, 0xff};
        const auto bytes = std::as_bytes(std::span{packed24});
        expect(sink.configure({48000, 2, 24, false}) && !sink.submit_pcm_bytes(bytes.first(3)) &&
               !sink.submit_pcm_bytes(bytes.first(7)) && !sink.submitted_buffers() && sink.captured_pcm16().empty(),
               "reject incomplete stereo frames before capturing a prefix");
        expect(sink.submit_pcm_bytes(bytes) && sink.captured_pcm16().size() == 4 &&
               sink.captured_pcm16()[0] == 32767 && sink.captured_pcm16()[1] == -32768 &&
               sink.captured_pcm16()[2] == 0x1234 && sink.captured_pcm16()[3] == -1, "packed PCM24 sign and byte order");
        const std::array<std::int32_t, 2> integers{INT32_MIN, INT32_MAX};
        expect(sink.configure({48000, 2, 32, false}) && sink.submit_pcm_bytes(std::as_bytes(std::span{integers})) &&
               sink.captured_pcm16().size() == 6 && sink.captured_pcm16()[4] == -32768 && sink.captured_pcm16()[5] == 32767,
               "PCM32 conversion preserves existing same-layout samples");
        const std::array<float, 4> floats{2.0f, -2.0f, std::numeric_limits<float>::quiet_NaN(), std::numeric_limits<float>::infinity()};
        expect(sink.configure({48000, 2, 32, true}) && sink.submit_pcm_bytes(std::as_bytes(std::span{floats})) &&
               sink.captured_pcm16().size() == 10 && sink.captured_pcm16()[6] == 32767 && sink.captured_pcm16()[7] == -32767 &&
               !sink.captured_pcm16()[8] && !sink.captured_pcm16()[9] && !sink.configure({48000, 2, 24, true}) &&
               sink.submitted_buffers() == 3, "Float32 clipping and invalid reconfiguration preserve capture");
        expect(sink.configure({44100, 2, 16, false}) && sink.captured_pcm16().empty() && !sink.submitted_buffers() &&
               sink.submit_pcm_bytes(bytes) && sink.configure({44100, 7, 16, false}) && sink.captured_pcm16().empty(),
               "start a fresh capture on rate or channel change");
        constexpr std::size_t limit = 48000 * 2 * 30;
        const std::vector<std::int16_t> block(7 * 2048, 17);
        for (std::size_t n = 0; n < limit; n += block.size()) {
            expect(sink.submit_pcm_bytes(std::as_bytes(std::span{block})), "submit bounded capture block");
        }
        expect(sink.captured_pcm16().size() == limit - limit % 7 && sink.captured_pcm16().back() == 17,
               "capture cap keeps all complete frames of the final block");
    }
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
    expect(!write_wav_pcm16(wav_path, 44100, 2, audio.captured_pcm16().first(3), &wav_err),
           "WAV writer rejects a partial channel frame");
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

    // 4. Verify CoreAudio HAL daemon (com.apple.audio.audiohald) MIG RPCs,
    //    shared-memory IO cycle harvesting, scheduled host replies, thread_policy_set/get,
    //    and work_interval_ctl / kqueue_workloop_ctl syscalls.
    const auto hal_port_opt = mach.lookup_host_service(kHostCoreAudioHalServiceName);
    expect(hal_port_opt.has_value() && *hal_port_opt != 0U, "com.apple.audio.audiohald registered");
    if (hal_port_opt) {
        const std::uint32_t hal_port = *hal_port_opt;
        constexpr std::uint32_t kHalBase = 1010000U;
        const auto fourcc = [](char a, char b, char c, char d) noexcept -> std::uint32_t {
            return (static_cast<std::uint32_t>(static_cast<unsigned char>(a)) << 24U) |
                   (static_cast<std::uint32_t>(static_cast<unsigned char>(b)) << 16U) |
                   (static_cast<std::uint32_t>(static_cast<unsigned char>(c)) << 8U) |
                   static_cast<std::uint32_t>(static_cast<unsigned char>(d));
        };
        struct TestClockHost final : DarwinHostServices {
            std::uint64_t now{};
            HostWriteResult write(std::int32_t, std::span<const std::byte> bytes) override {
                return {bytes.size(), 0U};
            }
            HostMonotonicTimeResult monotonic_time() noexcept override {
                return {now, 0U};
            }
        };
        const auto hal_rpc = [&](std::vector<std::byte>& msg, std::uint32_t rcv_cap,
                                 std::uint64_t now_ns = 0ULL) -> std::vector<std::byte> {
            expect(static_cast<bool>(vm.write(kMsgBuf, msg)), "write hal rpc");
            CpuState c{};
            c.x[0] = kMsgBuf;
            c.x[1] = 3U; // SEND | RCV
            c.x[2] = msg.size();
            c.x[3] = rcv_cap;
            c.x[4] = reply;
            c.x[16] = static_cast<std::uint64_t>(static_cast<std::int64_t>(kMachTrapMessageOverwrite));
            TestClockHost host;
            host.now = now_ns;
            const auto r = dispatch_mach_trap(c, vm, svc, mach, nullptr, &host);
            expect(r.error == MachTrapDispatchError::none && c.x[0] == 0U, "hal mach_msg succeeded");
            std::vector<std::byte> rep(rcv_cap);
            expect(static_cast<bool>(vm.read(kMsgBuf, rep)), "read hal reply");
            return rep;
        };

        for (const auto [field, value] : std::array<std::array<unsigned, 2>, 3>{{{28, 65538}, {32, 65568}, {36, 2}}}) {
            auto invalid = cfg;
            write_u32(invalid, field, value);
            expect(read_u32(hal_rpc(invalid, 64), 32) == kMachKernInvalidArgument && audio.format().is_float &&
                   audio.submitted_buffers() == 1, "AUDC validates full-width fields before narrowing");
        }
        auto incomplete = sub;
        write_u32(incomplete, 40, 4);
        expect(read_u32(hal_rpc(incomplete, 64), 32) == kMachKernInvalidArgument && audio.submitted_buffers() == 1,
               "AUDP rejects a partial OOL stereo frame");

        // 4a. GetPropertyData_DI32 (op=16): system 'vers' == 1, 'dOut' == 42
        auto make_prop_req = [&](std::uint32_t op, std::uint32_t obj, std::uint32_t sel, std::uint32_t scope) {
            std::vector<std::byte> m(48U, std::byte{0});
            write_u32(m, 0U, 19U | (20U << 8U));
            write_u32(m, 4U, 48U);
            write_u32(m, 8U, hal_port);
            write_u32(m, 12U, reply);
            write_u32(m, 20U, kHalBase + op);
            m[28U] = std::byte{1}; // NDR little-endian
            write_u32(m, 32U, obj);
            write_u32(m, 36U, sel);
            write_u32(m, 40U, scope);
            return m;
        };
        auto req_vers = make_prop_req(16U, 1U, fourcc('v', 'e', 'r', 's'), fourcc('g', 'l', 'o', 'b'));
        const auto rep_vers = hal_rpc(req_vers, 64U);
        expect(read_u32(rep_vers, 32U) == 0U && read_u32(rep_vers, 36U) == 1U, "audiohald system 'vers' == 1");

        auto req_dout = make_prop_req(16U, 1U, fourcc('d', 'O', 'u', 't'), fourcc('g', 'l', 'o', 'b'));
        const auto rep_dout = hal_rpc(req_dout, 64U);
        expect(read_u32(rep_dout, 32U) == 0U && read_u32(rep_dout, 36U) == 42U, "audiohald 'dOut' == 42");

        // 4b. GetPropertyData_DF64 (op=25): device 42 'nsrt' == 44100.0
        auto req_sr = make_prop_req(25U, 42U, fourcc('n', 's', 'r', 't'), fourcc('g', 'l', 'o', 'b'));
        const auto rep_sr = hal_rpc(req_sr, 64U);
        const std::uint64_t sr_bits = static_cast<std::uint64_t>(read_u32(rep_sr, 36U)) |
            (static_cast<std::uint64_t>(read_u32(rep_sr, 40U)) << 32U);
        expect(read_u32(rep_sr, 32U) == 0U && std::bit_cast<double>(sr_bits) == 44100.0,
               "audiohald device 'nsrt' == 44100.0");

        // 4c. CreateIOContext (op=3) + Fetch_Workgroup_Port (op=59) + Start_Shmem (op=63)
        std::vector<std::byte> req_cio(56U, std::byte{0});
        write_u32(req_cio, 0U, 19U | (20U << 8U));
        write_u32(req_cio, 4U, 56U);
        write_u32(req_cio, 8U, hal_port);
        write_u32(req_cio, 12U, reply);
        write_u32(req_cio, 20U, kHalBase + 3U);
        const auto rep_cio = hal_rpc(req_cio, 64U);
        const std::uint32_t io_id = read_u32(rep_cio, 36U);
        expect(read_u32(rep_cio, 32U) == 0U && io_id >= 100U, "CreateIOContext allocates io_id");

        std::vector<std::byte> req_wg(36U, std::byte{0});
        write_u32(req_wg, 0U, 19U | (20U << 8U));
        write_u32(req_wg, 4U, 36U);
        write_u32(req_wg, 8U, hal_port);
        write_u32(req_wg, 12U, reply);
        write_u32(req_wg, 20U, kHalBase + 59U);
        write_u32(req_wg, 32U, io_id);
        const auto rep_wg = hal_rpc(req_wg, 64U);
        expect(read_u32(rep_wg, 24U) == 1U && read_u32(rep_wg, 28U) != 0U,
               "IOContext_Fetch_Workgroup_Port returns port");

        const std::uint32_t client_port = mach.allocate_reply_port().value_or(0U);
        expect(client_port != 0U, "alloc client IO port");
        std::vector<std::byte> req_start(52U, std::byte{0});
        write_u32(req_start, 0U, kMachMsgBitsComplex | 19U | (20U << 8U));
        write_u32(req_start, 4U, 52U);
        write_u32(req_start, 8U, hal_port);
        write_u32(req_start, 12U, reply);
        write_u32(req_start, 20U, kHalBase + 63U);
        write_u32(req_start, 24U, 1U);
        write_u32(req_start, 28U, client_port);
        req_start[38U] = std::byte{20}; // MAKE_SEND
        write_u32(req_start, 48U, io_id);
        const auto rep_start = hal_rpc(req_start, 72U);
        const std::uint32_t work_port = read_u32(rep_start, 0x1cU);
        const std::uint32_t shmem_port = read_u32(rep_start, 0x28U);
        const std::uint32_t shmem_size = read_u32(rep_start, 0x3cU);
        expect(read_u32(rep_start, 24U) == 2U && work_port != 0U && shmem_port != 0U && shmem_size == 0x10000U,
               "IOContext_Start_Shmem returns work_port + 64KB shmem_port");

        // Map shmem_port into guest VM and run cycle 0 + cycle 1 (paced scheduled reply) + Stop (op=12).
        constexpr std::uint64_t kShmBase = 0x400000ULL;
        expect(static_cast<bool>(vm.map(kShmBase, shmem_size, Protection::read | Protection::write)), "map shmem");
        if (const auto* init_bytes = mach.host_memory_entry(shmem_port)) {
            expect(static_cast<bool>(vm.write(kShmBase, *init_bytes)), "init shmem");
        }
        mach.record_host_memory_mapping(shmem_port, kShmBase, vm);

        // Cycle 0: immediate reply to client_port with msgh_id == 1.
        std::vector<std::byte> io_msg(24U, std::byte{0});
        write_u32(io_msg, 0U, 19U);
        write_u32(io_msg, 4U, 24U);
        write_u32(io_msg, 8U, work_port);
        write_u32(io_msg, 20U, 0U);
        expect(static_cast<bool>(vm.write(kMsgBuf, io_msg)), "write cycle 0");
        {
            CpuState c{};
            c.x[0] = kMsgBuf;
            c.x[1] = 3U; // SEND | RCV on client_port
            c.x[2] = 24U;
            c.x[3] = 32U;
            c.x[4] = client_port;
            c.x[16] = static_cast<std::uint64_t>(static_cast<std::int64_t>(kMachTrapMessageOverwrite));
            const auto r = dispatch_mach_trap(c, vm, svc, mach);
            expect(r.error == MachTrapDispatchError::none && c.x[0] == 0U, "IO cycle 0 immediate reply");
            std::array<std::byte, 24> r0{};
            expect(static_cast<bool>(vm.read(kMsgBuf, r0)) && read_u32(r0, 20U) == 1U, "IO cycle 0 msgh_id == 1");
        }

        // Write 512 stereo Float32 samples (0.5f) into shm + 0x8000, send cycle 1 with now=1000ns -> paced reply!
        std::vector<float> hal_pcm(512U * 2U, 0.5f);
        expect(static_cast<bool>(vm.write(kShmBase + 0x8000U, std::as_bytes(std::span{hal_pcm}))), "write hal pcm");
        const std::size_t prev_bufs = audio.submitted_buffers();
        write_u32(io_msg, 20U, 1U);
        expect(static_cast<bool>(vm.write(kMsgBuf, io_msg)), "write cycle 1");
        {
            TestClockHost host;
            host.now = 1000000ULL;
            CpuState c{};
            c.x[0] = kMsgBuf;
            c.x[1] = 1U; // SEND only to inspect scheduled reply timer
            c.x[2] = 24U;
            c.x[16] = static_cast<std::uint64_t>(static_cast<std::int64_t>(kMachTrapMessageOverwrite));
            const auto r = dispatch_mach_trap(c, vm, svc, mach, nullptr, &host);
            expect(r.error == MachTrapDispatchError::none && c.x[0] == 0U, "IO cycle 1 send ok");
            expect(audio.submitted_buffers() == prev_bufs + 1U, "audiohald harvested Float32 PCM from shmem");
            const auto deadline = mach.next_timer_deadline();
            expect(deadline.has_value() && *deadline > host.now, "audiohald scheduled paced next-cycle reply");
            mach.expire_waits(*deadline);
            expect(mach.pending_message(client_port).has_value(), "expire_waits delivered scheduled IO reply");
        }

        // Stop (op=12) cancels pending replies and sets mStopFlag == 1.
        std::vector<std::byte> req_stop(36U, std::byte{0});
        write_u32(req_stop, 0U, 19U | (20U << 8U));
        write_u32(req_stop, 4U, 36U);
        write_u32(req_stop, 8U, hal_port);
        write_u32(req_stop, 12U, reply);
        write_u32(req_stop, 20U, kHalBase + 12U);
        write_u32(req_stop, 32U, io_id);
        const auto rep_stop = hal_rpc(req_stop, 64U);
        std::array<std::byte, 4> stop_flag{};
        expect(read_u32(rep_stop, 32U) == 0U && vm.read(kShmBase + 0x12cU, stop_flag) &&
               read_u32(stop_flag, 0U) == 1U, "IOContext_Stop sets mStopFlag=1");

        const auto send_cycle = [&](std::uint64_t time) {
            TestClockHost host;
            host.now = time;
            CpuState c{};
            c.x[0] = kMsgBuf;
            c.x[1] = kMachSendMsg;
            c.x[2] = io_msg.size();
            c.x[16] = static_cast<std::uint64_t>(kMachTrapMessageOverwrite);
            return vm.write(kMsgBuf, io_msg) && dispatch_mach_trap(c, vm, svc, mach, nullptr, &host) && !c.x[0];
        };
        const auto stopped = audio.submitted_buffers();
        expect(send_cycle(20000000) && audio.submitted_buffers() == stopped && !mach.next_timer_deadline(),
               "late work request after stop cannot re-submit stale PCM");
        const auto fsiz = fourcc('f','s','i','z'), glob = fourcc('g','l','o','b');
        auto has_size = make_prop_req(13, io_id, fsiz, glob);
        auto can_set = make_prop_req(14, io_id, fsiz, glob);
        expect(read_u32(hal_rpc(has_size, 64), 36) && read_u32(hal_rpc(can_set, 64), 36),
               "stock HAL discovers frame size on its IO context");
        auto resize = make_prop_req(30, io_id, fsiz, glob);
        resize.resize(52);
        write_u32(resize, 4, 52);
        write_u32(resize, 48, 4097);
        expect(read_u32(hal_rpc(resize, 64), 32) != 0, "reject frame count beyond shmem extent");
        write_u32(resize, 48, 256);
        expect(!read_u32(hal_rpc(resize, 64), 32), "set HAL buffer size while stopped");
        auto context_size = make_prop_req(16, io_id, fsiz, glob);
        auto device_size = make_prop_req(16, 42, fsiz, glob);
        expect(read_u32(hal_rpc(context_size, 64), 36) == 256 && read_u32(hal_rpc(device_size, 64), 36) == 512,
               "per-IOProc size preserves the device default");
        auto set_rate = make_prop_req(32, 42, fourcc('n','s','r','t'), fourcc('g','l','o','b'));
        set_rate.resize(56);
        write_u32(set_rate, 4, 56);
        const auto new_rate = std::bit_cast<std::uint64_t>(48000.0);
        write_u32(set_rate, 48, static_cast<std::uint32_t>(new_rate));
        write_u32(set_rate, 52, static_cast<std::uint32_t>(new_rate >> 32));
        expect(!read_u32(hal_rpc(set_rate, 64), 32), "set HAL sample rate while stopped");
        const auto restart = hal_rpc(req_start, 72);
        const auto new_shmem = read_u32(restart, 40);
        const auto* contents = mach.host_memory_entry(new_shmem);
        expect(read_u32(restart, 28) == work_port && contents && read_u32(*contents, 0x4004) == 2048 &&
               vm.write(kShmBase, *contents) && audio.format().sample_rate == 48000 && audio.captured_pcm16().empty(),
               "restart reuses the work port with fresh dimensions and capture");
        expect(!mach.host_memory_entry(shmem_port) && !mach.is_host_service_port(shmem_port),
               "restart retires the old memory entry and service slot");
        mach.record_host_memory_mapping(new_shmem, kShmBase, vm);
        expect(send_cycle(30000000) && vm.write(kShmBase + 0x8000, std::as_bytes(std::span{hal_pcm})) &&
               send_cycle(40000000) && audio.submitted_buffers() == 1 && audio.captured_pcm16().size() == 512 &&
               mach.next_timer_deadline() == 45333333ULL, "restarted HAL uses 256 stereo frames at 48 kHz");
        expect(!read_u32(hal_rpc(req_stop, 64), 32) && !mach.next_timer_deadline(), "stop cancels the new cycle deadline");

        // A stopped context can be reused more times than the entire service
        // table holds. Its work port stays stable while the memory entry rotates.
        auto previous = new_shmem;
        for (std::size_t i = 0; i < MachContext::kMaxHostServices + 8; ++i) {
            while (mach.pop_message(client_port)) {}
            const auto started = hal_rpc(req_start, 72);
            const auto memory_port = read_u32(started, 40);
            if (read_u32(started, 28) != work_port || !memory_port || memory_port == previous ||
                !mach.host_memory_entry(memory_port) || mach.is_host_service_port(previous) ||
                mach.host_memory_entry(previous) || read_u32(hal_rpc(req_stop, 64), 32)) {
                expect(false, "HAL restart cannot consume a service slot per cycle");
                break;
            }
            previous = memory_port;
        }
        while (mach.pop_message(client_port)) {}
        const auto final_start = hal_rpc(req_start, 72);
        const auto final_mem = read_u32(final_start, 40);
        mach.record_host_memory_mapping(final_mem, kShmBase, vm);
        constexpr auto page = GuestAddressSpace::kPageSize;
        expect(vm.protect_range(kShmBase + page, page, Protection::read) &&
               mach.host_memory_mapped_address(final_mem, vm) == kShmBase, "protection splits preserve HAL ownership");
        const std::array marker{std::byte{0x65}, std::byte{0x44}, std::byte{0x12}, std::byte{0x7f}};
        const auto captured = audio.submitted_buffers();
        expect(vm.unmap_range(kShmBase + 2 * page, page) &&
               vm.map(kShmBase + 2 * page, page, Protection::read | Protection::write) &&
               !mach.host_memory_mapped_address(final_mem, vm) && vm.write(kShmBase + 0x12c, marker) &&
               send_cycle(50000000) && send_cycle(60000000) && audio.submitted_buffers() == captured,
               "a replaced output page revokes access to the entire HAL view");
        auto destroy = req_stop;
        write_u32(destroy, 20, kHalBase + 4);
        expect(!read_u32(hal_rpc(destroy, 64), 32) && !mach.next_timer_deadline() &&
               !mach.host_memory_entry(final_mem) && !mach.is_host_service_port(work_port) &&
               vm.read(kShmBase + 0x12c, stop_flag) && stop_flag == marker &&
               read_u32(hal_rpc(req_start, 72), 32) == fourcc('!','o','b','j'),
               "destroy cancels pending work, releases both ports and cannot write to a stale view");
    }

    // 5. Verify thread_policy_set (3617) + thread_policy_get (3618) Mach RPCs and
    //    work_interval_ctl (#499) + kqueue_workloop_ctl (#530) Darwin syscalls.
    {
        std::vector<std::byte> tps(56U, std::byte{0});
        write_u32(tps, 0U, 19U | (21U << 8U));
        write_u32(tps, 4U, 56U);
        write_u32(tps, 8U, mach.thread_self_port());
        write_u32(tps, 12U, reply);
        write_u32(tps, 20U, 3617U); // thread_policy_set
        tps[28U] = std::byte{1};
        write_u32(tps, 32U, 2U); // THREAD_TIME_CONSTRAINT_POLICY
        write_u32(tps, 36U, 4U); // count = 4
        expect(static_cast<bool>(vm.write(kMsgBuf, tps)), "write thread_policy_set");
        CpuState c{};
        c.x[0] = kMsgBuf;
        c.x[1] = 3U;
        c.x[2] = 56U;
        c.x[3] = 64U;
        c.x[4] = reply;
        c.x[16] = static_cast<std::uint64_t>(static_cast<std::int64_t>(kMachTrapMessageOverwrite));
        const auto r1 = dispatch_mach_trap(c, vm, svc, mach);
        std::array<std::byte, 36> r1b{};
        expect(r1.error == MachTrapDispatchError::none && c.x[0] == 0U && vm.read(kMsgBuf, r1b) &&
               read_u32(r1b, 20U) == 3717U && read_u32(r1b, 32U) == 0U,
               "thread_policy_set (3617) succeeds");

        std::vector<std::byte> tpg(44U, std::byte{0});
        write_u32(tpg, 0U, 19U | (21U << 8U));
        write_u32(tpg, 4U, 44U);
        write_u32(tpg, 8U, mach.thread_self_port());
        write_u32(tpg, 12U, reply);
        write_u32(tpg, 20U, 3618U); // thread_policy_get
        tpg[28U] = std::byte{1};
        write_u32(tpg, 32U, 1U); // THREAD_STANDARD_POLICY
        write_u32(tpg, 36U, 1U); // count = 1
        expect(static_cast<bool>(vm.write(kMsgBuf, tpg)), "write thread_policy_get");
        c = {};
        c.x[0] = kMsgBuf;
        c.x[1] = 3U;
        c.x[2] = 44U;
        c.x[3] = 64U;
        c.x[4] = reply;
        c.x[16] = static_cast<std::uint64_t>(static_cast<std::int64_t>(kMachTrapMessageOverwrite));
        const auto r2 = dispatch_mach_trap(c, vm, svc, mach);
        std::array<std::byte, 48> r2b{};
        expect(r2.error == MachTrapDispatchError::none && c.x[0] == 0U && vm.read(kMsgBuf, r2b) &&
               read_u32(r2b, 20U) == 3718U && read_u32(r2b, 32U) == 0U && read_u32(r2b, 36U) == 1U,
               "thread_policy_get (3618) succeeds");

        struct DummyHost final : DarwinHostServices {
            HostWriteResult write(std::int32_t, std::span<const std::byte> bytes) override {
                return {bytes.size(), 0U};
            }
        } dummy_host;
        CpuState sc{};
        sc.x[0] = 5U; // WORK_INTERVAL_OPERATION_JOIN_PORT
        sc.x[1] = 0U;
        sc.x[16] = kDarwinSysWorkIntervalCtl;
        const auto s1 = dispatch_darwin_syscall(sc, vm, svc, dummy_host, mach);
        expect(s1.error == SyscallDispatchError::none && (sc.pstate & kA64PstateCarry) == 0U && sc.x[0] == 0U,
               "work_interval_ctl (#499) succeeds");

        sc = {};
        sc.x[0] = 1U; // KQUEUE_WORKLOOP_CTL_CREATE
        sc.x[2] = kMsgBuf;
        sc.x[3] = 36U;
        sc.x[16] = kDarwinSysKqueueWorkloopCtl;
        const auto s2 = dispatch_darwin_syscall(sc, vm, svc, dummy_host, mach);
        expect(s2.error == SyscallDispatchError::none && (sc.pstate & kA64PstateCarry) == 0U && sc.x[0] == 0U,
               "kqueue_workloop_ctl (#530) succeeds");
    }

    if (g_failures != 0) return 1;
    std::cout << "host audio output tests passed\n";
    return 0;
}
