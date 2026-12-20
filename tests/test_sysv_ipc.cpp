#include "macosarm/address_space.hpp"
#include "macosarm/darwin_syscall.hpp"
#include "macosarm/guest_threads.hpp"
#include "macosarm/mach_trap.hpp"
#include "macosarm/sysv_ipc.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <vector>

namespace {

using namespace macosarm;

int fail(const char* msg) {
    std::cerr << "test_sysv_ipc failed: " << msg << '\n';
    return 1;
}

void write_u16(std::span<std::byte> b, std::size_t o, std::uint16_t v) {
    b[o] = static_cast<std::byte>(v & 0xffU);
    b[o + 1U] = static_cast<std::byte>((v >> 8U) & 0xffU);
}

void write_u64(std::span<std::byte> b, std::size_t o, std::uint64_t v) {
    for (std::size_t i = 0; i < 8U; ++i) b[o + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
}

std::uint16_t read_u16(std::span<const std::byte> b, std::size_t o) {
    return static_cast<std::uint16_t>(
        static_cast<std::uint32_t>(std::to_integer<unsigned char>(b[o])) |
        (static_cast<std::uint32_t>(std::to_integer<unsigned char>(b[o + 1U])) << 8U));
}

std::uint64_t read_u64(std::span<const std::byte> b, std::size_t o) {
    std::uint64_t v = 0;
    for (std::size_t i = 0; i < 8U; ++i) {
        v |= static_cast<std::uint64_t>(std::to_integer<unsigned char>(b[o + i])) << (i * 8U);
    }
    return v;
}

class MockSysvHost final : public DarwinHostServices {
public:
    SysvIpcRegistry ipc;
    HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0U, kDarwinErrnoEbadf}; }
    HostWallClockResult wall_clock() override { return {1766188800, 0U, 0U}; }
    SysvIpcRegistry* sysv_ipc_registry() override { return &ipc; }
};

SyscallDispatchResult run_sys(
    CpuState& st, GuestAddressSpace& vm, DarwinHostServices& host, MachContext& mach,
    std::uint64_t num, const MachThreadIdentity& caller, bool coop = true) {
    st.x[16] = num;
    st.pstate = 0U;
    const ExecutionResult exec{StopReason::supervisor_call, 1U, kDarwinSvcImmediate, VmError::none};
    return dispatch_darwin_syscall(st, vm, exec, host, mach, &caller, coop);
}

} // namespace

int main() {
    MockSysvHost host;
    GuestAddressSpace vm;
    MachContext mach;
    const std::uint64_t scratch = 0x100000ULL;
    if (!vm.map(scratch, 0x8000U, Protection::read | Protection::write)) return fail("map scratch");
    const std::uint64_t code_base = 0x200000ULL;
    if (!vm.map(code_base, 0x4000U, Protection::read | Protection::execute)) return fail("map code");
    std::array<std::byte, 4> nop{std::byte{0x1f}, std::byte{0x20}, std::byte{0x03}, std::byte{0xd5}};
    if (!vm.load_bytes(code_base, nop)) return fail("load nop");
    if (!vm.map(0x210000ULL, 0x4000U, Protection::read | Protection::write)) return fail("map stack");

    GuestThreadGroup group(vm, mach, 1000000ULL);
    CpuState main_cpu{};
    main_cpu.pc = code_base;
    main_cpu.sp = 0x213000ULL;
    if (!group.add_main(main_cpu)) return fail("add_main");
    CpuState worker_cpu{};
    worker_cpu.pc = code_base;
    const auto w_add = group.add_owned_worker(worker_cpu, 0x4000U);
    if (!w_add) return fail("add_worker");
    const auto main_id = mach.main_thread_identity();
    const auto worker_id = group.find(w_add.thread_id)->identity;

    // 1. System V SHM: shmget, shmat RW + RO, shared visibility, shmctl IPC_STAT/IPC_RMID, shmdt
    {
        CpuState st{};
        st.x[0] = 0x1234U;
        st.x[1] = 4096U;
        st.x[2] = kDarwinIpcCreat | kDarwinIpcExcl | 0660U;
        if (!run_sys(st, vm, host, mach, kDarwinSysShmget, main_id) || (st.pstate & kA64PstateCarry) != 0U) {
            return fail("shmget");
        }
        const auto shmid = static_cast<std::int32_t>(static_cast<std::uint32_t>(st.x[0]));

        // Duplicate IPC_CREAT | IPC_EXCL -> EEXIST
        st = {};
        st.x[0] = 0x1234U;
        st.x[1] = 4096U;
        st.x[2] = kDarwinIpcCreat | kDarwinIpcExcl | 0660U;
        if (!run_sys(st, vm, host, mach, kDarwinSysShmget, main_id) ||
            (st.pstate & kA64PstateCarry) == 0U || st.x[0] != kDarwinErrnoEexist) {
            return fail("shmget EEXIST");
        }

        // shmat RW
        st = {};
        st.x[0] = static_cast<std::uint64_t>(static_cast<std::uint32_t>(shmid));
        st.x[1] = 0U;
        st.x[2] = 0U;
        if (!run_sys(st, vm, host, mach, kDarwinSysShmat, main_id) || (st.pstate & kA64PstateCarry) != 0U) {
            return fail("shmat RW");
        }
        const std::uint64_t rw_addr = st.x[0];
        const char msg[] = "sysv-shm-data";
        if (!vm.write(rw_addr, std::as_bytes(std::span{msg, sizeof(msg)}))) return fail("write shm");

        // shmat RO sees same backing, cannot be written
        st = {};
        st.x[0] = static_cast<std::uint64_t>(static_cast<std::uint32_t>(shmid));
        st.x[1] = 0U;
        st.x[2] = kDarwinShmRdonly;
        if (!run_sys(st, vm, host, mach, kDarwinSysShmat, main_id) || (st.pstate & kA64PstateCarry) != 0U) {
            return fail("shmat RO");
        }
        const std::uint64_t ro_addr = st.x[0];
        std::array<std::byte, sizeof(msg)> readback{};
        if (!vm.read(ro_addr, readback) || std::memcmp(readback.data(), msg, sizeof(msg)) != 0) {
            return fail("shmat RO readback");
        }
        if (vm.write(ro_addr, readback)) return fail("shmat RO unexpectedly writable");

        // shmctl IPC_STAT -> 76 bytes, nattch == 2
        st = {};
        st.x[0] = static_cast<std::uint64_t>(static_cast<std::uint32_t>(shmid));
        st.x[1] = kDarwinIpcStat;
        st.x[2] = scratch;
        if (!run_sys(st, vm, host, mach, kDarwinSysShmctl, main_id) || (st.pstate & kA64PstateCarry) != 0U) {
            return fail("shmctl IPC_STAT");
        }
        std::array<std::byte, kDarwinShmidDsSize> ds{};
        if (!vm.read(scratch, ds) || read_u64(ds, 0x18U) != 4096ULL || read_u16(ds, 0x28U) != 2U) {
            return fail("shmctl IPC_STAT fields");
        }

        // shmdt both + IPC_RMID
        st = {}; st.x[0] = ro_addr;
        if (!run_sys(st, vm, host, mach, kDarwinSysShmdt, main_id) || (st.pstate & kA64PstateCarry) != 0U) return fail("shmdt RO");
        st = {}; st.x[0] = rw_addr;
        if (!run_sys(st, vm, host, mach, kDarwinSysShmdt, main_id) || (st.pstate & kA64PstateCarry) != 0U) return fail("shmdt RW");
        st = {};
        st.x[0] = static_cast<std::uint64_t>(static_cast<std::uint32_t>(shmid));
        st.x[1] = kDarwinIpcRmid;
        st.x[2] = 0U;
        if (!run_sys(st, vm, host, mach, kDarwinSysShmctl, main_id) || (st.pstate & kA64PstateCarry) != 0U) return fail("shmctl IPC_RMID");
    }

    // 2. System V Semaphores: semget, SETVAL/GETVAL, atomic semop, cooperative blocking + IPC_RMID -> EIDRM
    {
        CpuState st{};
        st.x[0] = kDarwinIpcPrivate;
        st.x[1] = 2U;
        st.x[2] = kDarwinIpcCreat | 0600U;
        if (!run_sys(st, vm, host, mach, kDarwinSysSemget, main_id) || (st.pstate & kA64PstateCarry) != 0U) return fail("semget");
        const auto semid = static_cast<std::int32_t>(static_cast<std::uint32_t>(st.x[0]));

        // SETVAL sem[0] = 1
        st = {};
        st.x[0] = static_cast<std::uint64_t>(static_cast<std::uint32_t>(semid));
        st.x[1] = 0U;
        st.x[2] = kDarwinSemSetval;
        st.x[3] = 1U;
        if (!run_sys(st, vm, host, mach, kDarwinSysSemctl, main_id) || (st.pstate & kA64PstateCarry) != 0U) return fail("SETVAL");

        // Atomic semop: sem[0] -1 AND sem[1] -1 with IPC_NOWAIT -> fails EAGAIN without touching sem[0]!
        std::array<std::byte, 12> sops{};
        write_u16(sops, 0U, 0U); write_u16(sops, 2U, static_cast<std::uint16_t>(-1)); write_u16(sops, 4U, kDarwinIpcNowait);
        write_u16(sops, 6U, 1U); write_u16(sops, 8U, static_cast<std::uint16_t>(-1)); write_u16(sops, 10U, kDarwinIpcNowait);
        if (!vm.write(scratch + 0x200U, sops)) return fail("write sops");
        st = {};
        st.x[0] = static_cast<std::uint64_t>(static_cast<std::uint32_t>(semid));
        st.x[1] = scratch + 0x200U;
        st.x[2] = 2U;
        if (!run_sys(st, vm, host, mach, kDarwinSysSemop, main_id) ||
            (st.pstate & kA64PstateCarry) == 0U || st.x[0] != kDarwinErrnoEagain) {
            return fail("atomic semop EAGAIN");
        }
        // sem[0] MUST still be 1 (atomicity!)
        st = {};
        st.x[0] = static_cast<std::uint64_t>(static_cast<std::uint32_t>(semid));
        st.x[1] = 0U;
        st.x[2] = kDarwinSemGetval;
        if (!run_sys(st, vm, host, mach, kDarwinSysSemctl, main_id) || st.x[0] != 1U) return fail("atomicity violated");

        // Cooperative blocking semop(-5) on worker -> parks, then IPC_RMID wakes with EIDRM
        std::array<std::byte, 6> blk_op{};
        write_u16(blk_op, 0U, 0U); write_u16(blk_op, 2U, static_cast<std::uint16_t>(-5)); write_u16(blk_op, 4U, 0U);
        if (!vm.write(scratch + 0x240U, blk_op)) return fail("write blk_op");
        st = {};
        st.x[0] = static_cast<std::uint64_t>(static_cast<std::uint32_t>(semid));
        st.x[1] = scratch + 0x240U;
        st.x[2] = 1U;
        st.pc = code_base + 4U;
        const auto br = run_sys(st, vm, host, mach, kDarwinSysSemop, worker_id, true);
        if (!br || br.action != SyscallAction::block_thread) return fail("semop did not block");

        st = {};
        st.x[0] = static_cast<std::uint64_t>(static_cast<std::uint32_t>(semid));
        st.x[1] = 0U;
        st.x[2] = kDarwinIpcRmid;
        if (!run_sys(st, vm, host, mach, kDarwinSysSemctl, main_id) || (st.pstate & kA64PstateCarry) != 0U) return fail("semctl IPC_RMID");
        const auto done = mach.take_wait_completion(worker_id, &vm);
        if (!done || !done->result || *done->result != kDarwinErrnoEidrm) return fail("semop waiter did not get EIDRM");
    }

    // 3. System V Message Queues: msgget, msgsnd, msgrcv (type matching, E2BIG, MSG_NOERROR, ENOMSG, IPC_RMID)
    {
        CpuState st{};
        st.x[0] = kDarwinIpcPrivate;
        st.x[1] = kDarwinIpcCreat | 0600U;
        if (!run_sys(st, vm, host, mach, kDarwinSysMsgget, main_id) || (st.pstate & kA64PstateCarry) != 0U) return fail("msgget");
        const auto msqid = static_cast<std::int32_t>(static_cast<std::uint32_t>(st.x[0]));

        const auto send_msg = [&](std::int64_t mtype, std::string_view body) -> bool {
            std::vector<std::byte> pkt(8U + body.size());
            write_u64(pkt, 0U, static_cast<std::uint64_t>(mtype));
            std::memcpy(pkt.data() + 8U, body.data(), body.size());
            if (!vm.write(scratch + 0x400U, pkt)) return false;
            CpuState s{};
            s.x[0] = static_cast<std::uint64_t>(static_cast<std::uint32_t>(msqid));
            s.x[1] = scratch + 0x400U;
            s.x[2] = body.size();
            s.x[3] = 0U;
            return static_cast<bool>(run_sys(s, vm, host, mach, kDarwinSysMsgsnd, main_id)) &&
                   (s.pstate & kA64PstateCarry) == 0U;
        };
        if (!send_msg(10, "ten-payload") || !send_msg(3, "three") || !send_msg(7, "seven")) return fail("msgsnd x3");

        // msgrcv msgtyp = -8 -> lowest mtype <= 8 -> type 3 ("three")
        st = {};
        st.x[0] = static_cast<std::uint64_t>(static_cast<std::uint32_t>(msqid));
        st.x[1] = scratch + 0x500U;
        st.x[2] = 32U;
        st.x[3] = static_cast<std::uint64_t>(-8LL);
        st.x[4] = kDarwinIpcNowait;
        if (!run_sys(st, vm, host, mach, kDarwinSysMsgrcv, main_id) || st.x[0] != 5U) return fail("msgrcv -8");
        std::array<std::byte, 16> rx{};
        if (!vm.read(scratch + 0x500U, rx) || read_u64(rx, 0U) != 3ULL || std::memcmp(rx.data() + 8, "three", 5) != 0) {
            return fail("msgrcv -8 content");
        }

        // msgtyp = 10 with msgsz = 4 without MSG_NOERROR -> E2BIG
        st = {};
        st.x[0] = static_cast<std::uint64_t>(static_cast<std::uint32_t>(msqid));
        st.x[1] = scratch + 0x500U;
        st.x[2] = 4U;
        st.x[3] = 10U;
        st.x[4] = kDarwinIpcNowait;
        if (!run_sys(st, vm, host, mach, kDarwinSysMsgrcv, main_id) ||
            (st.pstate & kA64PstateCarry) == 0U || st.x[0] != kDarwinErrnoE2big) {
            return fail("msgrcv E2BIG");
        }

        // msgtyp = 10 with MSG_NOERROR -> truncated 4 bytes ("ten-")
        st = {};
        st.x[0] = static_cast<std::uint64_t>(static_cast<std::uint32_t>(msqid));
        st.x[1] = scratch + 0x500U;
        st.x[2] = 4U;
        st.x[3] = 10U;
        st.x[4] = kDarwinIpcNowait | kDarwinMsgNoerror;
        if (!run_sys(st, vm, host, mach, kDarwinSysMsgrcv, main_id) || st.x[0] != 4U) return fail("msgrcv MSG_NOERROR");
        if (!vm.read(scratch + 0x500U, rx) || std::memcmp(rx.data() + 8, "ten-", 4) != 0) return fail("msgrcv trunc");

        // IPC_RMID
        st = {};
        st.x[0] = static_cast<std::uint64_t>(static_cast<std::uint32_t>(msqid));
        st.x[1] = kDarwinIpcRmid;
        st.x[2] = 0U;
        if (!run_sys(st, vm, host, mach, kDarwinSysMsgctl, main_id) || (st.pstate & kA64PstateCarry) != 0U) return fail("msgctl IPC_RMID");
    }

    return 0;
}
