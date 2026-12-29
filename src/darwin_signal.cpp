#include "darwin_signal.hpp"

#include "macosarm/pointer_auth.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>

namespace macosarm {
namespace {

constexpr std::uint32_t kSigCantMask =
    (1U << (kDarwinSigkill - 1U)) | (1U << (kDarwinSigstop - 1U));
constexpr std::uint32_t kArmThreadState64NoPtrauth = 0x1U;
constexpr std::uint64_t kArm64RedzoneLength = 128U;
constexpr std::size_t kSiginfo64Size = 104U;
constexpr std::size_t kUcontext64Size = 56U;
constexpr std::size_t kMcontext64Size = kDarwinUcFlavorSize64; // 816 bytes
constexpr std::size_t kSigframe64Size = kSiginfo64Size + kUcontext64Size + kMcontext64Size; // 976 bytes

[[nodiscard]] constexpr std::uint32_t signal_bit(std::uint32_t signum) noexcept {
    return 1U << (signum - 1U);
}

[[nodiscard]] constexpr bool valid_signum(std::int32_t signum) noexcept {
    return signum > 0 && static_cast<std::uint32_t>(signum) < kDarwinNsig;
}

[[nodiscard]] constexpr bool default_signal_ignores(std::uint32_t signum) noexcept {
    switch (signum) {
    case kDarwinSigchld:
    case kDarwinSigurg:
    case kDarwinSigwinch:
    case kDarwinSiginfo:
    case kDarwinSigcont:
        return true;
    default:
        return false;
    }
}

[[nodiscard]] bool signal_is_ignored(const GuestSignalState& signals, std::uint32_t signum) noexcept {
    if (signum == kDarwinSigkill || signum == kDarwinSigstop) return false;
    const auto& action = signals.actions[signum];
    if (action.handler == kDarwinSigIgn) return true;
    if (action.handler == kDarwinSigDfl && default_signal_ignores(signum)) return true;
    return false;
}

void set_success(CpuState& state, std::uint64_t value) noexcept {
    state.x[0] = value;
    state.pstate &= ~kA64PstateCarry;
}

void set_error(CpuState& state, std::uint32_t darwin_errno) noexcept {
    state.x[0] = darwin_errno;
    state.pstate |= kA64PstateCarry;
}

[[nodiscard]] std::uint32_t read_u32_le(std::span<const std::byte> bytes, std::size_t offset) noexcept {
    std::uint32_t value = 0;
    for (std::size_t i = 0; i < 4; ++i) {
        value |= static_cast<std::uint32_t>(std::to_integer<unsigned char>(bytes[offset + i])) << (i * 8U);
    }
    return value;
}

[[nodiscard]] std::uint64_t read_u64_le(std::span<const std::byte> bytes, std::size_t offset) noexcept {
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < 8; ++i) {
        value |= static_cast<std::uint64_t>(std::to_integer<unsigned char>(bytes[offset + i])) << (i * 8U);
    }
    return value;
}

void write_u32_le(std::span<std::byte> bytes, std::size_t offset, std::uint32_t value) noexcept {
    for (std::size_t i = 0; i < 4; ++i) {
        bytes[offset + i] = static_cast<std::byte>((value >> (i * 8U)) & 0xffU);
    }
}

void write_u64_le(std::span<std::byte> bytes, std::size_t offset, std::uint64_t value) noexcept {
    for (std::size_t i = 0; i < 8; ++i) {
        bytes[offset + i] = static_cast<std::byte>((value >> (i * 8U)) & 0xffU);
    }
}

[[nodiscard]] MachThreadIdentity active_identity(const MachContext& context,
                                                 const MachThreadIdentity* current_thread) noexcept {
    return current_thread != nullptr ? *current_thread : context.main_thread_identity();
}

void clear_pending_everywhere(GuestSignalState& signals, std::uint32_t mask) noexcept {
    signals.pending_process &= ~mask;
    for (auto& [id, thread] : signals.threads) {
        static_cast<void>(id);
        thread.pending &= ~mask;
    }
}

[[nodiscard]] std::uint32_t next_deliverable_signal(const GuestSignalState& signals,
                                                    const GuestThreadSignalState& thread) noexcept {
    if (thread.signals_disabled) {
        const std::uint32_t kill_bit = signal_bit(kDarwinSigkill);
        if ((thread.pending | signals.pending_process) & kill_bit) return kDarwinSigkill;
        return 0;
    }
    const std::uint32_t candidates = (thread.pending | signals.pending_process) & ~thread.mask;
    if (!candidates) return 0;
    for (std::uint32_t sig = 1; sig < kDarwinNsig; ++sig) {
        if (candidates & signal_bit(sig)) return sig;
    }
    return 0;
}

[[nodiscard]] std::uint64_t generate_sigreturn_token(DarwinHostServices& host,
                                                     std::uint64_t thread_id,
                                                     std::uint32_t pid) noexcept {
    std::uint64_t token = 0;
    if (host.fill_entropy(std::as_writable_bytes(std::span(&token, 1))).error == 0 && token != 0) {
        return token;
    }
    // Deterministic non-zero fallback for minimal unit-test hosts without CSPRNG.
    token = (thread_id * 0x9e3779b97f4a7c15ULL) ^ (static_cast<std::uint64_t>(pid) << 17U) ^ 0xa5a55a5a12345678ULL;
    return token != 0 ? token : 0x13579bdf2468ace0ULL;
}

} // namespace

GuestThreadSignalState& MachContext::thread_signals(std::uint64_t thread_id) {
    return signals_.threads[thread_id];
}

const GuestThreadSignalState* MachContext::find_thread_signals(std::uint64_t thread_id) const noexcept {
    const auto it = signals_.threads.find(thread_id);
    return it == signals_.threads.end() ? nullptr : &it->second;
}

void MachContext::inherit_thread_signal_mask(std::uint64_t parent_thread_id, std::uint64_t child_thread_id) {
    std::uint32_t inherited_mask = 0;
    if (const auto* parent = find_thread_signals(parent_thread_id)) {
        inherited_mask = parent->mask & ~kSigCantMask;
    }
    auto& child = signals_.threads[child_thread_id];
    child.mask = inherited_mask;
}

std::optional<MachThreadIdentity> MachContext::find_thread_by_port(std::uint32_t port) const noexcept {
    if (port == thread_self_port_) return main_thread_identity();
    for (const auto& worker : active_worker_threads_) {
        if (worker && worker->thread_self_port == port) return *worker;
    }
    return std::nullopt;
}

std::uint32_t MachContext::begin_signal_suspend_wait(const MachWaitContinuation& continuation) noexcept {
    if (continuation.kind != MachWaitKind::signal_suspend) return kDarwinErrnoEinval;
    const auto result = register_wait(continuation);
    return result == kMachKernSuccess ? 0U
        : (result == kMachKernResourceShortage ? kDarwinErrnoEnomem : kDarwinErrnoEinval);
}

std::uint32_t MachContext::begin_signal_wait(const MachWaitContinuation& continuation) noexcept {
    if (continuation.kind != MachWaitKind::signal_wait) return kDarwinErrnoEinval;
    const auto result = register_wait(continuation);
    return result == kMachKernSuccess ? 0U
        : (result == kMachKernResourceShortage ? kDarwinErrnoEnomem : kDarwinErrnoEinval);
}

bool MachContext::wake_signal_waiters(std::uint32_t signum,
                                      std::optional<std::uint64_t> target_thread_id,
                                      bool& consumed_by_sigwait) noexcept {
    consumed_by_sigwait = false;
    if (signum == 0 || signum >= kDarwinNsig) return false;
    const std::uint32_t bit = signal_bit(signum);

    // POSIX sigwait receives pending signals before normal signal disposition.
    WaitRecord* selected_sigwait = nullptr;
    for (auto& wait : waits_) {
        if (!wait || wait->continuation.result || wait->continuation.kind != MachWaitKind::signal_wait) continue;
        if (target_thread_id && wait->continuation.thread.thread_id != *target_thread_id) continue;
        const auto wait_mask = static_cast<std::uint32_t>(wait->continuation.arguments[2]);
        if ((wait_mask & bit) == 0) continue;
        if (!selected_sigwait || wait->sequence < selected_sigwait->sequence) selected_sigwait = &*wait;
    }
    if (selected_sigwait != nullptr) {
        selected_sigwait->continuation.signal_number = signum;
        selected_sigwait->continuation.result = 0U;
        consumed_by_sigwait = true;
        return true;
    }

    if (signal_is_ignored(signals_, signum)) return false;

    // Wake a thread parked in sigsuspend (or interruptible wait) if it can take this signal.
    WaitRecord* selected_suspend = nullptr;
    for (auto& wait : waits_) {
        if (!wait || wait->continuation.result || wait->continuation.kind != MachWaitKind::signal_suspend) continue;
        if (target_thread_id && wait->continuation.thread.thread_id != *target_thread_id) continue;
        const auto* tstate = find_thread_signals(wait->continuation.thread.thread_id);
        const std::uint32_t mask = tstate ? tstate->mask : 0U;
        if (tstate && tstate->signals_disabled && signum != kDarwinSigkill) continue;
        if ((mask & bit) != 0 && signum != kDarwinSigkill) continue;
        if (!selected_suspend || wait->sequence < selected_suspend->sequence) selected_suspend = &*wait;
    }
    if (selected_suspend != nullptr) {
        selected_suspend->continuation.result = kDarwinErrnoEintr;
        return true;
    }

    // Wake a thread parked in an interruptible I/O wait (poll/select/kevent/read/write)
    // or POSIX sem_wait if it can take this unmasked, non-ignored signal.
    WaitRecord* selected_io = nullptr;
    for (auto& wait : waits_) {
        if (!wait || wait->continuation.result) continue;
        if (wait->continuation.kind != MachWaitKind::io_wait &&
            wait->continuation.kind != MachWaitKind::posix_sem &&
            wait->continuation.kind != MachWaitKind::sysv_ipc) {
            continue;
        }
        if (target_thread_id && wait->continuation.thread.thread_id != *target_thread_id) continue;
        const auto* tstate = find_thread_signals(wait->continuation.thread.thread_id);
        const std::uint32_t mask = tstate ? tstate->mask : 0U;
        if (tstate && tstate->signals_disabled && signum != kDarwinSigkill) continue;
        if ((mask & bit) != 0 && signum != kDarwinSigkill) continue;
        if (!selected_io || wait->sequence < selected_io->sequence) selected_io = &*wait;
    }
    if (selected_io != nullptr) {
        selected_io->continuation.result = kDarwinErrnoEintr;
        return true;
    }
    return false;
}

void post_process_signal(
    MachContext& context,
    std::uint32_t signum,
    std::uint32_t si_code) noexcept {
    if (signum == 0U || signum >= kDarwinNsig) return;
    auto& signals = context.signals();
    bool consumed = false;
    (void)context.wake_signal_waiters(signum, std::nullopt, consumed);
    if (!consumed && !signal_is_ignored(signals, signum)) {
        signals.pending_process |= signal_bit(signum);
        signals.pending_info[signum] = {si_code, context.process_id(), kDarwinSyntheticUserId};
        (void)context.wake_signal_waiters(signum, std::nullopt, consumed);
    }
}

SyscallDispatchResult dispatch_darwin_signal(
    CpuState& state,
    GuestAddressSpace& address_space,
    DarwinHostServices& host,
    MachContext& context,
    const MachThreadIdentity* current_thread,
    bool cooperative,
    std::uint64_t syscall_number) {

    const auto finish = [&]() {
        return SyscallDispatchResult{SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    };
    const auto reject = [&](std::uint32_t error) {
        set_error(state, error);
        return finish();
    };
    const auto identity = active_identity(context, current_thread);
    auto& signals = context.signals();

    switch (syscall_number) {
    case kDarwinSysSigaction: {
        const auto signum = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        const std::uint64_t nsa_addr = state.x[1];
        const std::uint64_t osa_addr = state.x[2];
        if (!valid_signum(signum) || static_cast<std::uint32_t>(signum) == kDarwinSigkill ||
            static_cast<std::uint32_t>(signum) == kDarwinSigstop) {
            return reject(kDarwinErrnoEinval);
        }
        const auto sig = static_cast<std::uint32_t>(signum);
        GuestSignalAction incoming{};
        std::uint32_t incoming_raw_flags = 0;
        if (nsa_addr != 0U) {
            std::array<std::byte, 24> nsa_bytes{};
            if (!address_space.read(nsa_addr, nsa_bytes)) return reject(kDarwinErrnoEfault);
            incoming.handler = read_u64_le(nsa_bytes, 0);
            incoming.trampoline = read_u64_le(nsa_bytes, 8);
            incoming.mask = read_u32_le(nsa_bytes, 16) & ~kSigCantMask;
            incoming_raw_flags = read_u32_le(nsa_bytes, 20);
            incoming.flags = incoming_raw_flags & kDarwinSaUserspaceMask;
        }
        if (osa_addr != 0U) {
            const auto& old = signals.actions[sig];
            std::array<std::byte, 16> osa_bytes{};
            write_u64_le(osa_bytes, 0, old.handler);
            write_u32_le(osa_bytes, 8, old.mask);
            write_u32_le(osa_bytes, 12, old.flags);
            if (!address_space.write(osa_addr, osa_bytes)) return reject(kDarwinErrnoEfault);
        }
        if (nsa_addr != 0U) {
            if (signals.sigreturn_validation == 0) {
                signals.sigreturn_validation = (incoming_raw_flags & kDarwinSaValidateSigreturn) ? 1U : 2U;
            }
            signals.actions[sig] = incoming;
            if (signal_is_ignored(signals, sig)) {
                clear_pending_everywhere(signals, signal_bit(sig));
            }
        }
        set_success(state, 0U);
        return finish();
    }

    case kDarwinSysSigprocmask:
    case kDarwinSysPthreadSigmask: {
        const auto how = static_cast<std::uint32_t>(state.x[0]);
        const std::uint64_t set_addr = state.x[1];
        const std::uint64_t oset_addr = state.x[2];
        auto& tstate = context.thread_signals(identity.thread_id);
        const std::uint32_t old_mask = tstate.mask;
        std::uint32_t new_mask = old_mask;
        if (set_addr != 0U) {
            std::array<std::byte, 4> set_bytes{};
            if (!address_space.read(set_addr, set_bytes)) return reject(kDarwinErrnoEfault);
            const std::uint32_t mask_arg = read_u32_le(set_bytes, 0) & ~kSigCantMask;
            switch (how) {
            case kDarwinSigBlock: new_mask = old_mask | mask_arg; break;
            case kDarwinSigUnblock: new_mask = old_mask & ~mask_arg; break;
            case kDarwinSigSetmask: new_mask = mask_arg; break;
            default: return reject(kDarwinErrnoEinval);
            }
        }
        if (oset_addr != 0U) {
            std::array<std::byte, 4> oset_bytes{};
            write_u32_le(oset_bytes, 0, old_mask);
            if (!address_space.write(oset_addr, oset_bytes)) return reject(kDarwinErrnoEfault);
        }
        if (set_addr != 0U) {
            tstate.mask = new_mask & ~kSigCantMask;
        }
        set_success(state, 0U);
        return finish();
    }

    case kDarwinSysSigpending: {
        const std::uint64_t osv_addr = state.x[0];
        const auto& tstate = context.thread_signals(identity.thread_id);
        const std::uint32_t pending = tstate.pending | signals.pending_process;
        if (osv_addr != 0U) {
            std::array<std::byte, 4> bytes{};
            write_u32_le(bytes, 0, pending);
            if (!address_space.write(osv_addr, bytes)) return reject(kDarwinErrnoEfault);
        }
        set_success(state, 0U);
        return finish();
    }

    case kDarwinSysSigaltstack: {
        const std::uint64_t nss_addr = state.x[0];
        const std::uint64_t oss_addr = state.x[1];
        auto& tstate = context.thread_signals(identity.thread_id);
        if (!tstate.altstack_enabled) {
            tstate.altstack_flags |= kDarwinSsDisable;
        }
        const bool onstack = (tstate.altstack_flags & kDarwinSsOnstack) != 0U;
        if (oss_addr != 0U) {
            std::array<std::byte, 24> oss_bytes{};
            write_u64_le(oss_bytes, 0, tstate.altstack_sp);
            write_u64_le(oss_bytes, 8, tstate.altstack_size);
            write_u32_le(oss_bytes, 16, tstate.altstack_flags);
            if (!address_space.write(oss_addr, oss_bytes)) return reject(kDarwinErrnoEfault);
        }
        if (nss_addr == 0U) {
            set_success(state, 0U);
            return finish();
        }
        std::array<std::byte, 24> nss_bytes{};
        if (!address_space.read(nss_addr, nss_bytes)) return reject(kDarwinErrnoEfault);
        const std::uint64_t sp = read_u64_le(nss_bytes, 0);
        const std::uint64_t size = read_u64_le(nss_bytes, 8);
        const std::uint32_t flags = read_u32_le(nss_bytes, 16);
        if ((flags & ~kDarwinSsDisable) != 0U) return reject(kDarwinErrnoEinval);
        if (flags & kDarwinSsDisable) {
            if (onstack) return reject(kDarwinErrnoEinval);
            tstate.altstack_enabled = false;
            tstate.altstack_flags = kDarwinSsDisable;
            set_success(state, 0U);
            return finish();
        }
        if (onstack) return reject(kDarwinErrnoEperm);
        if (size < kDarwinOldMinSigStkSz) return reject(kDarwinErrnoEnomem);
        if (sp > std::numeric_limits<std::uint64_t>::max() - size) return reject(kDarwinErrnoEinval);
        tstate.altstack_enabled = true;
        tstate.altstack_sp = sp;
        tstate.altstack_size = size;
        tstate.altstack_flags = 0U;
        set_success(state, 0U);
        return finish();
    }

    case kDarwinSysKill: {
        const auto pid = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        const auto signum = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[1]));
        if (signum < 0 || static_cast<std::uint32_t>(signum) >= kDarwinNsig) {
            return reject(kDarwinErrnoEinval);
        }
        const auto self_pid = static_cast<std::int32_t>(context.process_id());
        const auto self_pgid = static_cast<std::int32_t>(context.process_group_id());
        const bool targets_self = (pid == self_pid) || (pid == 0) || (pid == -1) || (pid == -self_pgid);
        if (!targets_self) {
            const bool targets_child =
                (pid > 0 && static_cast<bool>(host.peek_child_exit(static_cast<std::uint32_t>(pid)))) ||
                (pid < -1 && host.has_child_in_pgid(static_cast<std::uint32_t>(-pid)));
            if (!targets_child) return reject(kDarwinErrnoEsrch);
            set_success(state, 0U);
            return finish();
        }
        if (signum != 0) {
            post_process_signal(context, static_cast<std::uint32_t>(signum), kDarwinSiUser);
        }
        set_success(state, 0U);
        return finish();
    }

    case kDarwinSysPthreadKill: {
        const auto thread_port = static_cast<std::uint32_t>(state.x[0]);
        const auto signum = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[1]));
        const auto target = context.find_thread_by_port(thread_port);
        if (!target) return reject(kDarwinErrnoEsrch);
        if (signum < 0 || static_cast<std::uint32_t>(signum) >= kDarwinNsig) {
            return reject(kDarwinErrnoEinval);
        }
        auto& target_state = context.thread_signals(target->thread_id);
        if (target_state.signals_disabled) return reject(kDarwinErrnoEsrch);
        if (signum != 0) {
            const auto sig = static_cast<std::uint32_t>(signum);
            bool consumed = false;
            (void)context.wake_signal_waiters(sig, target->thread_id, consumed);
            if (!consumed && !signal_is_ignored(signals, sig)) {
                target_state.pending |= signal_bit(sig);
                signals.pending_info[sig] = {kDarwinSiUser, context.process_id(), kDarwinSyntheticUserId};
                (void)context.wake_signal_waiters(sig, target->thread_id, consumed);
            }
        }
        set_success(state, 0U);
        return finish();
    }

    case kDarwinSysDisableThreadsignal: {
        context.thread_signals(identity.thread_id).signals_disabled = true;
        set_success(state, 0U);
        return finish();
    }

    case kDarwinSysSigsuspend:
    case kDarwinSysSigsuspendNocancel: {
        // XNU passes the sigset_t mask value directly in x0 (not a pointer).
        const std::uint32_t mask = static_cast<std::uint32_t>(state.x[0]) & ~kSigCantMask;
        auto& tstate = context.thread_signals(identity.thread_id);
        tstate.saved_oldmask = tstate.mask;
        tstate.has_saved_oldmask = true;
        tstate.mask = mask;
        if (next_deliverable_signal(signals, tstate) != 0U) {
            return reject(kDarwinErrnoEintr);
        }
        if (cooperative) {
            MachWaitContinuation saved{};
            saved.thread = identity;
            saved.resume_pc = state.pc;
            saved.call_number = static_cast<std::int64_t>(syscall_number);
            for (std::size_t i = 0; i < saved.arguments.size(); ++i) saved.arguments[i] = state.x[i];
            saved.kind = MachWaitKind::signal_suspend;
            if (const auto err = context.begin_signal_suspend_wait(saved)) {
                tstate.mask = tstate.saved_oldmask;
                tstate.has_saved_oldmask = false;
                return reject(err);
            }
            return {SyscallDispatchError::none, SyscallAction::block_thread, syscall_number, 0};
        }
        tstate.mask = tstate.saved_oldmask;
        tstate.has_saved_oldmask = false;
        return reject(kDarwinErrnoEintr);
    }

    case kDarwinSysSigwait:
    case kDarwinSysSigwaitNocancel: {
        const std::uint64_t set_addr = state.x[0];
        const std::uint64_t sig_addr = state.x[1];
        std::array<std::byte, 4> set_bytes{};
        if (!address_space.read(set_addr, set_bytes)) return reject(kDarwinErrnoEfault);
        if (sig_addr != 0U && !address_space.probe_write(sig_addr, 4U)) return reject(kDarwinErrnoEfault);
        const std::uint32_t wait_set = read_u32_le(set_bytes, 0) & ~kSigCantMask;
        auto& tstate = context.thread_signals(identity.thread_id);
        const std::uint32_t available = (tstate.pending | signals.pending_process) & wait_set;
        if (available != 0U) {
            std::uint32_t chosen = 0;
            for (std::uint32_t sig = 1; sig < kDarwinNsig; ++sig) {
                if (available & signal_bit(sig)) {
                    chosen = sig;
                    break;
                }
            }
            if (chosen != 0U) {
                const std::uint32_t bit = signal_bit(chosen);
                if (tstate.pending & bit) tstate.pending &= ~bit;
                else signals.pending_process &= ~bit;
                if (sig_addr != 0U) {
                    std::array<std::byte, 4> out{};
                    write_u32_le(out, 0, chosen);
                    if (!address_space.write(sig_addr, out)) return reject(kDarwinErrnoEfault);
                }
                set_success(state, 0U);
                return finish();
            }
        }
        if (cooperative) {
            MachWaitContinuation saved{};
            saved.thread = identity;
            saved.resume_pc = state.pc;
            saved.call_number = static_cast<std::int64_t>(syscall_number);
            saved.arguments[0] = set_addr;
            saved.arguments[1] = sig_addr;
            saved.arguments[2] = wait_set;
            saved.kind = MachWaitKind::signal_wait;
            if (const auto err = context.begin_signal_wait(saved)) return reject(err);
            return {SyscallDispatchError::none, SyscallAction::block_thread, syscall_number, 0};
        }
        return reject(kDarwinErrnoEintr);
    }

    case kDarwinSysSigreturn: {
        const std::uint64_t uctx_addr = state.x[0];
        const auto infostyle = static_cast<std::uint32_t>(state.x[1]);
        const std::uint64_t token = state.x[2];
        auto& tstate = context.thread_signals(identity.thread_id);

        if (infostyle == kDarwinUcSetAltStack) {
            tstate.altstack_flags |= kDarwinSsOnstack;
            set_success(state, 0U);
            return finish();
        }
        if (infostyle == kDarwinUcResetAltStack) {
            tstate.altstack_flags &= ~kDarwinSsOnstack;
            set_success(state, 0U);
            return finish();
        }

        std::array<std::byte, kUcontext64Size> uctx_bytes{};
        if (!address_space.read(uctx_addr, uctx_bytes)) return reject(kDarwinErrnoEfault);
        const std::uint32_t uc_onstack = read_u32_le(uctx_bytes, 0);
        const std::uint32_t uc_sigmask = read_u32_le(uctx_bytes, 4);
        const std::uint64_t uc_mcsize = read_u64_le(uctx_bytes, 40);
        const std::uint64_t uc_mcontext = read_u64_le(uctx_bytes, 48);
        if (uc_mcsize != kMcontext64Size) return reject(kDarwinErrnoEinval);

        std::array<std::byte, kMcontext64Size> mctx_bytes{};
        if (!address_space.read(uc_mcontext, mctx_bytes)) return reject(kDarwinErrnoEfault);

        if (signals.sigreturn_validation != 2U) {
            const std::uint64_t expected_token = uctx_addr ^ tstate.sigreturn_token;
            if (token != expected_token) return reject(kDarwinErrnoEinval);
        }

        const std::uint64_t restored_pc = PointerAuthenticator::strip(read_u64_le(mctx_bytes, 272));
        if ((restored_pc & 3U) != 0U) return reject(kDarwinErrnoEinval);

        if (uc_onstack & 1U) tstate.altstack_flags |= kDarwinSsOnstack;
        else tstate.altstack_flags &= ~kDarwinSsOnstack;
        tstate.mask = uc_sigmask & ~kSigCantMask;
        tstate.has_saved_oldmask = false;

        for (std::size_t i = 0; i < 29; ++i) {
            state.x[i] = read_u64_le(mctx_bytes, 16 + i * 8);
        }
        state.x[29] = read_u64_le(mctx_bytes, 248); // fp
        state.x[30] = read_u64_le(mctx_bytes, 256); // lr
        state.sp = read_u64_le(mctx_bytes, 264);
        state.pc = restored_pc;
        state.pstate = read_u32_le(mctx_bytes, 280) & 0xf0000000U;
        for (std::size_t i = 0; i < 32; ++i) {
            state.vectors[i].low = read_u64_le(mctx_bytes, 288 + i * 16);
            state.vectors[i].high = read_u64_le(mctx_bytes, 288 + i * 16 + 8);
        }
        state.fpsr = read_u32_le(mctx_bytes, 800);
        state.fpcr = read_u32_le(mctx_bytes, 804);
        if (tstate.pending_sigreturn > 0U) --tstate.pending_sigreturn;

        // XNU EJUSTRETURN: leave restored x0 and NZCV intact.
        static_cast<void>(host);
        return finish();
    }

    default:
        return reject(kDarwinErrnoEnosys);
    }
}

[[nodiscard]] SignalDeliveryResult deliver_signal_frame(
    CpuState& state,
    GuestAddressSpace& address_space,
    DarwinHostServices& host,
    MachContext& context,
    const MachThreadIdentity& identity,
    GuestThreadSignalState& tstate,
    std::uint32_t sig,
    const GuestPendingSignalInfo& info,
    std::uint64_t si_addr,
    std::uint64_t es_far,
    std::uint32_t es_esr,
    std::uint32_t es_exception) {
    auto& signals = context.signals();
    const GuestSignalAction action = signals.actions[sig];
    const std::uint32_t bit = signal_bit(sig);

    // Caught signal: build ARM64 user_sigframe64 and redirect to sa_tramp.
    if ((action.flags & kDarwinSaResethand) != 0U && sig != kDarwinSigill && sig != kDarwinSigtrap) {
        signals.actions[sig].handler = kDarwinSigDfl;
        signals.actions[sig].flags &= ~(kDarwinSaSiginfo | kDarwinSaResethand);
    }

    const std::uint32_t old_mask = tstate.has_saved_oldmask ? tstate.saved_oldmask : tstate.mask;
    tstate.has_saved_oldmask = false;
    const bool was_onstack = (tstate.altstack_flags & kDarwinSsOnstack) != 0U;

    std::uint64_t stack_top = state.sp;
    std::uint64_t stack_size = 0;
    const bool use_altstack = tstate.altstack_enabled && !was_onstack && ((action.flags & kDarwinSaOnstack) != 0U);
    if (use_altstack) {
        stack_top = tstate.altstack_sp + tstate.altstack_size;
        stack_size = tstate.altstack_size;
    }
    const std::uint64_t needed = kSigframe64Size + kArm64RedzoneLength;
    if (stack_top < needed) {
        return {SignalDeliveryKind::terminated, kDarwinSigsegv};
    }
    const std::uint64_t frame_sp = (stack_top - needed) & ~15ULL;
    const std::uint64_t sinfo_addr = frame_sp;
    const std::uint64_t uctx_addr = frame_sp + kSiginfo64Size;
    const std::uint64_t mctx_addr = uctx_addr + kUcontext64Size;

    const std::uint64_t tramp_pc = PointerAuthenticator::strip(action.trampoline);
    std::array<std::byte, 4> tramp_insn{};
    if (tramp_pc == 0U || (tramp_pc & 3U) != 0U || !address_space.fetch_code(tramp_pc, tramp_insn)) {
        return {SignalDeliveryKind::terminated, kDarwinSigsegv};
    }

    if (tstate.pending_sigreturn == 0U) {
        tstate.sigreturn_token = generate_sigreturn_token(host, identity.thread_id, context.process_id());
    }

    std::array<std::byte, kSigframe64Size> frame{};
    // 1. user64_siginfo_t (104 bytes @ 0)
    write_u32_le(frame, 0, sig);
    write_u32_le(frame, 4, 0U); // si_errno
    write_u32_le(frame, 8, info.code);
    write_u32_le(frame, 12, info.sender_pid);
    write_u32_le(frame, 16, info.sender_uid);
    write_u32_le(frame, 20, 0U); // si_status
    write_u64_le(frame, 24, si_addr); // si_addr
    write_u64_le(frame, 48, state.sp); // pad[0]

    // 2. user_ucontext64 (56 bytes @ 104)
    write_u32_le(frame, kSiginfo64Size + 0, was_onstack ? 1U : 0U);
    write_u32_le(frame, kSiginfo64Size + 4, old_mask);
    write_u64_le(frame, kSiginfo64Size + 8, frame_sp);
    write_u64_le(frame, kSiginfo64Size + 16, stack_size);
    write_u32_le(frame, kSiginfo64Size + 24, was_onstack ? kDarwinSsOnstack : 0U);
    write_u64_le(frame, kSiginfo64Size + 32, 0U); // uc_link
    write_u64_le(frame, kSiginfo64Size + 40, kMcontext64Size);
    write_u64_le(frame, kSiginfo64Size + 48, mctx_addr);

    // 3. mcontext64_t (816 bytes @ 160): arm_exception_state64_t + arm_thread_state64_t + arm_neon_state64_t
    constexpr std::size_t mc = kSiginfo64Size + kUcontext64Size;
    write_u64_le(frame, mc + 0, es_far);
    write_u32_le(frame, mc + 8, es_esr);
    write_u32_le(frame, mc + 12, es_exception);
    for (std::size_t i = 0; i < 29; ++i) {
        write_u64_le(frame, mc + 16 + i * 8, state.x[i]);
    }
    write_u64_le(frame, mc + 248, state.x[29]); // fp
    write_u64_le(frame, mc + 256, state.x[30]); // lr
    write_u64_le(frame, mc + 264, state.sp);
    write_u64_le(frame, mc + 272, state.pc);
    write_u32_le(frame, mc + 280, state.pstate);
    write_u32_le(frame, mc + 284, kArmThreadState64NoPtrauth);
    for (std::size_t i = 0; i < 32; ++i) {
        write_u64_le(frame, mc + 288 + i * 16, state.vectors[i].low);
        write_u64_le(frame, mc + 288 + i * 16 + 8, state.vectors[i].high);
    }
    write_u32_le(frame, mc + 800, state.fpsr);
    write_u32_le(frame, mc + 804, state.fpcr);

    if (!address_space.write(frame_sp, frame)) {
        return {SignalDeliveryKind::terminated, kDarwinSigsegv};
    }

    // Commit thread signal state and transition CPU to __sigtramp.
    if (use_altstack) tstate.altstack_flags |= kDarwinSsOnstack;
    std::uint32_t delivery_mask = (tstate.mask | action.mask) & ~kSigCantMask;
    if ((action.flags & kDarwinSaNodefer) == 0U) delivery_mask |= bit;
    tstate.mask = delivery_mask & ~kSigCantMask;
    ++tstate.pending_sigreturn;

    const std::uint32_t infostyle = (action.flags & kDarwinSaSiginfo) ? kDarwinUcFlavor : kDarwinUcTrad;
    const std::uint64_t token = uctx_addr ^ tstate.sigreturn_token;
    const std::uint64_t interrupted_pc = PointerAuthenticator::strip(state.pc);
    state.x[0] = action.handler;
    state.x[1] = infostyle;
    state.x[2] = sig;
    state.x[3] = sinfo_addr;
    state.x[4] = uctx_addr;
    state.x[5] = token;
    state.x[30] = interrupted_pc;
    state.sp = frame_sp;
    state.pc = tramp_pc;
    state.pstate = 0U;
    return {SignalDeliveryKind::delivered, sig};
}

SignalDeliveryResult deliver_pending_signal(
    CpuState& state,
    GuestAddressSpace& address_space,
    DarwinHostServices& host,
    MachContext& context,
    const MachThreadIdentity* current_thread) {

    const auto identity = active_identity(context, current_thread);
    auto& signals = context.signals();
    if (signals.pending_process == 0U && !context.find_thread_signals(identity.thread_id)) {
        return {SignalDeliveryKind::none, 0};
    }

    auto& tstate = context.thread_signals(identity.thread_id);
    while (true) {
        const std::uint32_t sig = next_deliverable_signal(signals, tstate);
        if (sig == 0U) return {SignalDeliveryKind::none, 0};

        const std::uint32_t bit = signal_bit(sig);
        if (tstate.pending & bit) tstate.pending &= ~bit;
        else signals.pending_process &= ~bit;

        if (sig == kDarwinSigkill) {
            return {SignalDeliveryKind::terminated, sig};
        }

        const GuestSignalAction action = signals.actions[sig];
        if (action.handler == kDarwinSigIgn) continue;
        if (action.handler == kDarwinSigDfl) {
            if (default_signal_ignores(sig)) continue;
            return {SignalDeliveryKind::terminated, sig};
        }

        return deliver_signal_frame(
            state, address_space, host, context, identity, tstate,
            sig, signals.pending_info[sig], state.pc, 0U, 0U, 0U);
    }
}

SignalDeliveryResult deliver_synchronous_fault(
    CpuState& state,
    GuestAddressSpace& address_space,
    DarwinHostServices& host,
    MachContext& context,
    const MachThreadIdentity* current_thread,
    std::uint32_t signum,
    std::uint32_t si_code,
    std::uint64_t fault_address,
    std::uint32_t esr,
    std::uint32_t exception_num) {

    if (signum == 0U || signum >= kDarwinNsig) return {SignalDeliveryKind::none, 0};
    auto& signals = context.signals();
    const GuestSignalAction action = signals.actions[signum];
    if (action.handler == kDarwinSigDfl || action.handler == kDarwinSigIgn) {
        return {SignalDeliveryKind::none, signum};
    }
    const auto identity = active_identity(context, current_thread);
    auto& tstate = context.thread_signals(identity.thread_id);
    if (tstate.signals_disabled || (tstate.mask & signal_bit(signum)) != 0U) {
        return {SignalDeliveryKind::none, signum};
    }
    const GuestPendingSignalInfo info{si_code, context.process_id(), kDarwinSyntheticUserId};
    return deliver_signal_frame(
        state, address_space, host, context, identity, tstate,
        signum, info, fault_address, fault_address, esr, exception_num);
}

} // namespace macosarm
