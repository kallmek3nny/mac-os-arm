#include "mach_semaphore_fixture.hpp"

#include <cstdlib>

int main() {
    using namespace macosarm;
    using namespace semaphore_test;
    for (const auto syscall : {kDarwinSysSemwaitSignal, kDarwinSysSemwaitSignalNocancel}) {
        Fixture f;
        const auto wait = f.create(1), signal = f.create();
        expect(wait != 0 && signal != 0, "BSD semwait uses Mach-created objects");
        expect(f.bsd(syscall, {wait, 0, 0, 0xffffffffffffffffULL, 0xffffffffffffffffULL, 0xffffffffU}) && f.posix(0) &&
                   f.host.clock_reads == 0 && f.host.wall_reads == 0 && f.host.waits == 0,
               "untimed calls ignore all timeout fields and acquire a preposted token");
        expect(f.bsd(syscall, {wait, signal, 1, 2, 0, 0}) && f.posix(60) && f.mach(-38, {signal, 0, 0}) && f.kernel(0),
               "relative truth values select a poll that posts the mutex semaphore even on ETIMEDOUT");
        expect(f.bsd(syscall, {0, 0, 1, 1, 0, 0xffffffffU}) && f.posix(22) && f.host.clock_reads == 0,
               "invalid relative nanoseconds map to EINVAL before any port or clock access");
        expect(f.bsd(syscall, {wait, 0, 1, 1, 0, 20000000}) && f.posix(60) && f.host.last_deadline == f.host.now + 20000000,
               "relative semaphore timeouts return Darwin ETIMEDOUT after the native deadline");
        f.host.status = HostWaitStatus::interrupted;
        expect(f.bsd(syscall, {wait, 0, 0, 0, 0, 0}) && f.posix(4) && f.host.last_deadline == 0,
               "interrupted indefinite waits map to EINTR");
        f.host.status = HostWaitStatus::reached;

        expect(f.bsd(syscall, {wait, 0, 1, 0, static_cast<std::uint64_t>(f.host.wall_seconds + 1), 100000000}) &&
                   f.posix(60) && f.host.last_deadline == f.host.now + 900000000,
               "absolute realtime deadlines subtract the wall snapshot with a nanosecond borrow");
        const auto clock_reads = f.host.clock_reads;
        expect(f.bsd(syscall, {wait, 0, 1, 0, static_cast<std::uint64_t>(f.host.wall_seconds - 1), 0xffffffffU}) && f.posix(60) &&
                   f.host.clock_reads == clock_reads, "an already-expired absolute deadline becomes a poll before nanosecond validation");
        expect(f.context.signal_semaphore(wait) == 0 &&
                   f.bsd(syscall, {wait, 0, 1, 0, static_cast<std::uint64_t>(f.host.wall_seconds), 200000000}) && f.posix(0),
               "absolute equality can consume an existing token without a blocking call");
        f.host.wall_seconds = -1; f.host.wall_microseconds = 900000;
        expect(f.bsd(syscall, {wait, 0, 1, 0, 0, 0}) && f.posix(60) && f.host.last_deadline == f.host.now + 100000000,
               "pre-epoch wall snapshots are subtracted without unsigned comparison errors");
        f.host.wall_seconds = 1700000000; f.host.wall_microseconds = 200000;

        for (const auto seconds : {1ULL << 32, 0xffffffffffffffffULL}) {
            expect(f.context.signal_semaphore(wait) == 0 && f.bsd(syscall, {wait, 0, 1, 1, seconds, 0xffffffffU}) && f.posix(4) &&
                       f.mach(-38, {wait, 0, 0}) && f.kernel(49),
                   "oversized or negative seconds clamp and discard nanoseconds; immediate acquisition consumes the token but reports EINTR");
        }
        expect(f.context.signal_semaphore(wait) == 0 && f.bsd(syscall, {wait, 0, 1, 1, 0xffffffffU, 0}) && f.posix(0),
               "an exactly uint32-representable seconds count is not marked truncated");
        expect(f.bsd(syscall, {wait, wait, 1, 1, 1ULL << 32, 0}) && f.posix(0) &&
                   f.mach(-38, {wait, 0, 0}) && f.kernel(49), "a self-signaled queued wait uses continuation success rather than immediate truncation EINTR");

        f.host.status = HostWaitStatus::budget_exhausted;
        expect(f.bsd(syscall, {wait, signal, 1, 1, 0, 100}).error == SyscallDispatchError::wait_budget_exhausted &&
                   f.state.x[0] == wait && f.state.pstate == 0xb0000000U && f.mach(-38, {signal, 0, 0}) && f.kernel(0),
               "runtime bounds stop BSD waits while preserving the prior mutex signal");
        f.host.status = HostWaitStatus::unavailable;
        expect(f.bsd(syscall, {wait, 0, 1, 1, 0, 100}).error == SyscallDispatchError::host_wait_failure,
               "host waiting failure is not fabricated as a POSIX error result");
        f.host.status = HostWaitStatus::reached;
        f.host.explicit_wakeup = true; f.host.wakeup = f.host.now;
        expect(f.bsd(syscall, {wait, 0, 1, 1, 0, 100}).error == SyscallDispatchError::host_contract_violation,
               "BSD waits reject a host's early successful wakeup");
        f.host.explicit_wakeup = false;
        f.host.clock_error = kDarwinErrnoEio;
        expect(f.context.signal_semaphore(wait) == 0 && f.bsd(syscall, {wait, 0, 1, 1, 0, 100}).error == SyscallDispatchError::host_clock_failure &&
                   f.mach(-38, {wait, 0, 0}) && f.kernel(0), "failed monotonic observations precede token consumption");
        f.host.clock_error = 0;
        f.host.wall_error = kDarwinErrnoEio;
        expect(f.bsd(syscall, {0, 0, 1, 0, 0, 0}).error == SyscallDispatchError::host_clock_failure,
               "absolute deadlines query the wall clock before semaphore lookup");
        f.host.wall_error = 0; f.host.wall_microseconds = 1000000;
        expect(f.bsd(syscall, {wait, 0, 1, 0, 0, 0}).error == SyscallDispatchError::host_contract_violation,
               "invalid wall fractions are rejected without semaphore effects");
        f.host.wall_microseconds = 200000;
        expect(f.context.signal_semaphore(wait) == 0 &&
                   f.bsd(syscall, {(1ULL << 40) | wait, 0, 1ULL << 40, 1, 0xffffffffffffffffULL, 0xffffffffU}) && f.posix(0),
               "port and boolean arguments use their low words while the seconds field remains 64-bit");
        expect(f.bsd(syscall, {0, signal, 1, 1, 0, 0}) && f.posix(22) && f.mach(-38, {signal, 0, 0}) && f.kernel(49),
               "invalid wait capabilities do not post an otherwise valid mutex semaphore");
    }
    expect(syscall_dispatch_error_name(SyscallDispatchError::wait_budget_exhausted) == "wait_budget_exhausted" &&
               syscall_dispatch_error_name(SyscallDispatchError::host_wait_failure) == "host_wait_failure" &&
               syscall_dispatch_error_name(SyscallDispatchError::host_clock_failure) == "host_clock_failure",
           "BSD wait failures expose stable process diagnostics");
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
