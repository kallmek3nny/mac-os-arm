#include "macosarm/address_space.hpp"
#include "macosarm/darwin_syscall.hpp"
#include "macosarm/execution.hpp"
#include "macosarm/mach_trap.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <memory>
#include <string>
#include <vector>

namespace {

using namespace macosarm;

int fail(const char* msg) {
    std::cerr << "test_posix_spawn_attrs failed: " << msg << '\n';
    return 1;
}

bool carry_set(const CpuState& st) {
    return (st.pstate & kA64PstateCarry) != 0U;
}

void write_u16(std::span<std::byte> b, std::size_t o, std::uint16_t v) {
    b[o] = static_cast<std::byte>(v & 0xffU);
    b[o + 1U] = static_cast<std::byte>((v >> 8U) & 0xffU);
}

void write_u32(std::span<std::byte> b, std::size_t o, std::uint32_t v) {
    for (std::size_t i = 0; i < 4U; ++i) b[o + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
}

void write_u64(std::span<std::byte> b, std::size_t o, std::uint64_t v) {
    for (std::size_t i = 0; i < 8U; ++i) b[o + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
}

struct MockFpObj {
    std::string name;
};

struct ShortBacking final : MemoryBacking {
    static constexpr char text[] = "value";
    VmResult probe(std::uint64_t offset, std::uint64_t size, bool) const noexcept override {
        return {offset > sizeof(text) || size > sizeof(text) - offset ? VmError::backing_unavailable : VmError::none};
    }
    VmResult read(std::uint64_t offset, std::span<std::byte> out) const noexcept override {
        if (auto result = probe(offset, out.size(), false); !result) return result;
        std::memcpy(out.data(), text + offset, out.size());
        return {};
    }
    VmResult write(std::uint64_t, std::span<const std::byte>) noexcept override { return {VmError::protection}; }
    VmResult sync(std::uint64_t, std::uint64_t, bool, bool) noexcept override { return {}; }
};

class MockSpawnHost final : public DarwinHostServices {
public:
    HostSpawnRequest last_spawn{};
    HostSpawnRequest last_exec{};
    bool saw_spawn{false};
    bool saw_exec{false};
    std::uint32_t exec_signal{};
    std::shared_ptr<MockFpObj> fp_obj{std::make_shared<MockFpObj>(MockFpObj{"pipe_write_end"})};

    HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0U, kDarwinErrnoEbadf}; }

    HostFileportExportResult export_fileport_descriptor(std::int32_t fd) override {
        if (fd == 7) return {fp_obj, 0U};
        return {{}, kDarwinErrnoEbadf};
    }

    HostSpawnResult spawn_process(const HostSpawnRequest& req) override {
        last_spawn = req;
        saw_spawn = true;
        return {0x20055U, 0U};
    }

    HostExecResult exec_image(const HostSpawnRequest& req) override {
        last_exec = req;
        saw_exec = true;
        return {0U, true, 42, exec_signal};
    }
};

} // namespace

int main() {
    GuestAddressSpace vm;
    constexpr std::uint64_t kMem = 0x100200000ULL;
    if (!vm.map(kMem, 65536U, Protection::read | Protection::write)) return fail("map mem");

    const ExecutionResult exec{StopReason::supervisor_call, 1U, kDarwinSvcImmediate, VmError::none};
    MockSpawnHost host;
    MachContext ctx;
    const auto main_id = ctx.main_thread_identity();
    ctx.set_process_group_id(0x10010U);
    ctx.set_session_id(0x10005U);
    // Parent masks SIGINT (bit 1) and ignores SIGUSR1 (sig 30) and SIGUSR2 (sig 31).
    ctx.thread_signals(main_id.thread_id).mask = (1U << 1U);
    ctx.signals().actions[30].handler = 1U; // SIG_IGN
    ctx.signals().actions[31].handler = 1U; // SIG_IGN

    {
        ctx.set_parent_process_id(707);
        (void)ctx.set_umask(0077);
        ctx.set_process_priority(7);
        ctx.set_executable_path("/old/image");
        ctx.set_executable_arguments({"old", "arguments"});
        const MachContext next{MachContext::ExecImage{ctx}};
        if (next.process_id() != ctx.process_id() || next.parent_process_id() != 707 ||
            next.process_group_id() != ctx.process_group_id() || next.session_id() != ctx.session_id() ||
            next.umask() != 0077 || next.process_priority() != 7 || !next.executable_path().empty() ||
            !next.executable_arguments().empty() || next.pthread_registered()) {
            return fail("exec preserves process state and starts with fresh image metadata");
        }
        MachContext forked;
        forked.copy_fork_state_from(next);
        if (forked.process_id() == next.process_id() || forked.parent_process_id() != next.process_id()) {
            return fail("fork after exec assigns a fresh child PID");
        }
    }

    // Create a fileport for fd 7 via fileport_makeport (#430)
    std::uint32_t fport = 0U;
    {
        CpuState st{};
        st.x[0] = 7U;
        st.x[1] = kMem;
        st.x[16] = kDarwinSysFileportMakeport;
        if (!dispatch_darwin_syscall(st, vm, exec, host, ctx, &main_id, false) || carry_set(st)) {
            return fail("fileport_makeport failed");
        }
        std::array<std::byte, 4> pb{};
        if (!vm.read(kMem, pb)) return fail("read fport");
        for (std::size_t i = 0; i < 4U; ++i) fport |= static_cast<std::uint32_t>(std::to_integer<unsigned char>(pb[i])) << (i * 8U);
        if (fport == 0U) return fail("zero fport");
    }

    // Write path, argv, envp
    const std::uint64_t path_addr = kMem + 0x100U;
    const std::uint64_t argv_addr = kMem + 0x200U;
    const std::uint64_t envp_addr = kMem + 0x240U;
    const std::uint64_t pid_addr = kMem + 0x280U;
    const std::uint64_t adesc_addr = kMem + 0x300U;
    const std::uint64_t attr_addr = kMem + 0x400U;
    const std::uint64_t fa_addr = kMem + 0x1000U;

    const char path_str[] = "/usr/bin/uname";
    if (!vm.write(path_addr, std::as_bytes(std::span{path_str}))) return fail("write path");
    std::array<std::byte, 16> ptrs{};
    write_u64(ptrs, 0U, path_addr);
    write_u64(ptrs, 8U, 0ULL);
    if (!vm.write(argv_addr, ptrs)) return fail("write argv");
    ptrs.fill(std::byte{0});
    if (!vm.write(envp_addr, ptrs)) return fail("write envp");

    // XNU counts the strings, their NULs, and the LP64 pointer tables for
    // argv and envp together. The last byte of each string is the last mapped
    // byte. Reusing the same pointer must still charge every occurrence.
    {
        constexpr auto end = kMem + 65536;
        constexpr auto arg = end - 8184;
        constexpr auto vector = kMem + 32768;
        constexpr auto env = vector + 2048;
        std::string text(8183, 'x');
        text.back() = 'Z';
        std::array<std::byte, 128 * 8> many{};
        for (unsigned i = 0; i < 127; ++i) write_u64(many, i * 8, arg);
        std::array<std::byte, 16> vars{};
        write_u64(vars, 0, arg + 16);
        if (!vm.write(arg, std::as_bytes(std::span{text.c_str(), text.size() + 1})) ||
            !vm.write(vector, many) || !vm.write(env, vars)) return fail("prepare long exec vectors");

        const auto invoke = [&](bool replace, std::uint64_t args, std::uint64_t envp, unsigned error) {
            host.saw_spawn = host.saw_exec = false;
            std::array<std::byte, 4> marker{};
            marker.fill(std::byte{0x71});
            if (!vm.write(pid_addr, marker)) return false;
            CpuState st{};
            st.x[16] = replace ? kDarwinSysExecve : kDarwinSysPosixSpawn;
            st.x[0] = replace ? path_addr : pid_addr;
            st.x[1] = replace ? args : path_addr;
            st.x[2] = replace ? envp : 0;
            st.x[3] = args;
            st.x[4] = envp;
            const auto result = dispatch_darwin_syscall(st, vm, exec, host, ctx, &main_id, false);
            if (!result || carry_set(st) != (error != 0)) return false;
            if (error) {
                std::array<std::byte, 4> got{};
                return st.x[0] == error && result.action == SyscallAction::resume && !host.saw_exec && !host.saw_spawn &&
                       vm.read(pid_addr, got) && got == marker;
            }
            return replace ? host.saw_exec && !host.saw_spawn && result.action == SyscallAction::exit_process && result.exit_status == 42
                           : host.saw_spawn && !host.saw_exec && st.x[0] == 0;
        };
        // 127 * (8184 + 8) + (8168 + 8) + two null pointers = 1 MiB.
        for (bool replace : {false, true}) {
            if (!invoke(replace, vector, env, 0)) return fail("exact ARG_MAX rejected");
            const auto& req = replace ? host.last_exec : host.last_spawn;
            if (req.arguments.size() != 127 || req.arguments.front() != text || req.arguments.back() != text ||
                req.environment.size() != 1 || req.environment.front() != text.substr(16)) {
                return fail("long argument or environment truncated");
            }
        }
        write_u64(vars, 0, arg + 15);
        if (!vm.write(env, vars) || !invoke(false, vector, env, 7 /* E2BIG */) || !invoke(true, vector, env, 7)) {
            return fail("combined vector exceeds ARG_MAX by one byte");
        }
        const std::array<std::byte, 1> nonzero{std::byte{'!'}};
        if (!vm.write(end - 1, nonzero) || !invoke(false, vector, 0, kDarwinErrnoEfault) ||
            !invoke(true, argv_addr, env, kDarwinErrnoEfault)) return fail("missing terminator beyond 4096 bytes");
        write_u64(vars, 0, path_addr);
        if (!vm.write(end - 8, std::span{vars}.first(8)) || !invoke(false, end - 8, 0, kDarwinErrnoEfault) ||
            !invoke(true, argv_addr, UINT64_MAX - 3, kDarwinErrnoEfault)) return fail("unterminated or overflowing pointer table");
        const auto backing_addr = end + vm.kPageSize;
        write_u64(vars, 0, backing_addr);
        if (!vm.map_backed(backing_addr, vm.kPageSize, Protection::read, Protection::read, std::make_shared<ShortBacking>(), 0) ||
            !vm.write(env, vars) || !invoke(true, argv_addr, env, 0) || host.last_exec.environment.size() != 1 ||
            host.last_exec.environment.front() != "value") return fail("fault beyond a string terminator");
    }

    // Populate _posix_spawnattr (flags=SETPGROUP|SETSIGDEF|SETSIGMASK|CLOEXEC_DEFAULT, sigdef=USR1, sigmask=SIGTERM, pgroup=0)
    std::array<std::byte, 16> attr{};
    write_u16(attr, 0U, 0x400eU);       // 0x4000 | 0x0008 | 0x0004 | 0x0002
    write_u32(attr, 4U, 1U << 29U);     // SIGUSR1 (30) -> default
    write_u32(attr, 8U, 1U << 14U);     // SIGTERM (15) -> masked
    write_u32(attr, 12U, 0U);           // pgroup = 0 (new pgroup = child pid)
    if (!vm.write(attr_addr, attr)) return fail("write attr");

    // Populate 3 file actions: PSFA_FILEPORT_DUP2 (type=4), PSFA_CHDIR (type=5), PSFA_FCHDIR (type=6)
    constexpr std::size_t kActSz = 0x410U;
    std::vector<std::byte> fa_buf(8U + 3U * kActSz, std::byte{0});
    write_u32(fa_buf, 0U, 3U); // alloc
    write_u32(fa_buf, 4U, 3U); // count
    // Action 0: PSFA_FILEPORT_DUP2 (fport -> fd 9)
    write_u32(fa_buf, 8U + 0U, 4U);
    write_u32(fa_buf, 8U + 4U, fport);
    write_u32(fa_buf, 8U + 8U, 9U);
    // Action 1: PSFA_CHDIR ("/tmp")
    write_u32(fa_buf, 8U + kActSz + 0U, 5U);
    std::memcpy(fa_buf.data() + 8U + kActSz + 8U, "/tmp", 5U);
    // Action 2: PSFA_FCHDIR (fd 4)
    write_u32(fa_buf, 8U + 2U * kActSz + 0U, 6U);
    write_u32(fa_buf, 8U + 2U * kActSz + 4U, 4U);
    if (!vm.write(fa_addr, fa_buf)) return fail("write fa");

    std::array<std::byte, 32> adesc{};
    write_u64(adesc, 0U, 16ULL);
    write_u64(adesc, 8U, attr_addr);
    write_u64(adesc, 16U, fa_buf.size());
    write_u64(adesc, 24U, fa_addr);
    if (!vm.write(adesc_addr, adesc)) return fail("write adesc");

    // 1. Dispatch posix_spawn
    {
        CpuState st{};
        st.x[0] = pid_addr;
        st.x[1] = path_addr;
        st.x[2] = adesc_addr;
        st.x[3] = argv_addr;
        st.x[4] = envp_addr;
        st.x[16] = kDarwinSysPosixSpawn;
        const auto res = dispatch_darwin_syscall(st, vm, exec, host, ctx, &main_id, false);
        if (!res || carry_set(st) || !host.saw_spawn) return fail("posix_spawn failed");
        if (host.last_spawn.flags != 0x400eU ||
            host.last_spawn.sigdefault != (1U << 29U) ||
            host.last_spawn.sigmask != (1U << 14U) ||
            host.last_spawn.pgroup != 0U ||
            host.last_spawn.parent_pgroup != 0x10010U ||
            host.last_spawn.parent_sid != 0x10005U ||
            host.last_spawn.parent_sigmask != (1U << 1U) ||
            host.last_spawn.parent_ignored_signals != ((1U << 29U) | (1U << 30U))) {
            return fail("spawn attr fields mismatch");
        }
        if (host.last_spawn.file_actions.size() != 3U) return fail("file_actions count != 3");
        const auto& a0 = host.last_spawn.file_actions[0];
        const auto& a1 = host.last_spawn.file_actions[1];
        const auto& a2 = host.last_spawn.file_actions[2];
        if (a0.type != 4U || a0.new_fd != 9 || a0.fileport_object.get() != host.fp_obj.get()) {
            return fail("PSFA_FILEPORT_DUP2 mismatch");
        }
        if (a1.type != 5U || a1.path != "/tmp") return fail("PSFA_CHDIR mismatch");
        if (a2.type != 6U || a2.fd != 4) return fail("PSFA_FCHDIR mismatch");
    }

    // 2. Invalid fileport in PSFA_FILEPORT_DUP2 -> EBADF
    {
        write_u32(fa_buf, 8U + 4U, 0xdeadU);
        if (!vm.write(fa_addr, fa_buf)) return fail("write bad fa");
        CpuState st{};
        st.x[0] = pid_addr;
        st.x[1] = path_addr;
        st.x[2] = adesc_addr;
        st.x[3] = argv_addr;
        st.x[4] = envp_addr;
        st.x[16] = kDarwinSysPosixSpawn;
        const auto res = dispatch_darwin_syscall(st, vm, exec, host, ctx, &main_id, false);
        if (!res || !carry_set(st) || st.x[0] != kDarwinErrnoEbadf) return fail("bad fileport != EBADF");
    }

    // 3. POSIX_SPAWN_SETEXEC (0x0040) routes through exec_image and exits with child status 42
    {
        write_u32(fa_buf, 8U + 4U, fport);
        if (!vm.write(fa_addr, fa_buf)) return fail("restore fa");
        write_u16(attr, 0U, 0x0040U); // POSIX_SPAWN_SETEXEC
        if (!vm.write(attr_addr, attr)) return fail("write setexec attr");
        CpuState st{};
        st.x[0] = 0U;
        st.x[1] = path_addr;
        st.x[2] = adesc_addr;
        st.x[3] = argv_addr;
        st.x[4] = envp_addr;
        st.x[16] = kDarwinSysPosixSpawn;
        const auto res = dispatch_darwin_syscall(st, vm, exec, host, ctx, &main_id, false);
        if (!res || !host.saw_exec || res.action != SyscallAction::exit_process || res.exit_status != 42 ||
            res.terminating_signal) {
            return fail("POSIX_SPAWN_SETEXEC failed");
        }
        host.exec_signal = kDarwinSigterm;
        const auto killed = dispatch_darwin_syscall(st, vm, exec, host, ctx, &main_id, false);
        if (!killed || killed.action != SyscallAction::exit_process || killed.exit_status != 143 ||
            killed.terminating_signal != kDarwinSigterm) return fail("SETEXEC lost the termination signal");
    }

    return 0;
}
