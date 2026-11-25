#include "mach_semaphore_fixture.hpp"

#include <cstdlib>

int main() {
    using namespace macosarm;
    using namespace semaphore_test;
    Fixture f;
    const auto first = f.create(2);
    auto bytes = f.read();
    expect(first != 0 && word(bytes, 0) == (kMachMsgBitsComplex | (18U << 8U)) && word(bytes, 4) == 40 &&
               word(bytes, 8) == 0 && word(bytes, 12) == f.reply && word(bytes, 20) == 3518 && word(bytes, 24) == 1 &&
               word(bytes, 32) == 0 && word(bytes, 36) == 0x00110000U && f.host.clock_reads == 0 && f.host.waits == 0,
           "semaphore_create returns the published one-port MIG reply without querying the host");
    expect(f.mach(-36, {first}, false) && f.kernel(0) && f.mach(-38, {first, 0, 0}, false) && f.kernel(0) &&
               f.mach(-38, {first, 0, 0}, false) && f.kernel(49), "initial tokens are consumed once and zero-duration polls require no host");
    expect(f.mach(-34, {first}) && f.kernel(0) && f.mach(-38, {first, 0, 0}) && f.kernel(49),
           "signal-all with no waiters creates no preposted credit");
    expect(f.mach(-33, {(1ULL << 40) | first}) && f.kernel(0) && f.mach(-36, {first}) && f.kernel(0),
           "ordinary signal preposts one token and trap port names use their low word");
    for (const auto policy : {0U, 2U, 4U, 6U}) {
        const auto port = f.create(0, policy);
        expect(port != 0 && f.context.release_semaphore(port), "XNU's user policy mask accepts FIFO/LIFO and obsolete PREPOST");
    }
    expect(f.create(-1) == 0 && f.reply_error(3418, 4) && f.create(0, 1) == 0 && f.reply_error(3418, 4),
           "negative initial counts and the obsolete fixed-priority policy are rejected by the server");
    auto malformed = f.create_request(0); malformed[28] = std::byte{0};
    expect(f.send(malformed) && f.reply_error(3418, static_cast<std::uint32_t>(-304)), "foreign create NDR is rejected with MIG_BAD_ARGUMENTS");

    expect(f.send(f.create_request(1), 1) && f.kernel(0), "send-only semaphore creation queues its reply");
    const auto* pending = f.context.peek_message(f.reply);
    expect(pending != nullptr, "created semaphore reply is pending");
    const auto reserved = pending != nullptr ? word(*pending, 28) : 0;
    expect(reserved != 0 && f.mach(-33, {reserved}) && f.kernel(15) && !f.context.release_semaphore(reserved),
           "an undelivered semaphore right cannot be used or deallocated");
    expect(f.receive(39) && f.kernel(kMachRcvTooLarge) && f.context.semaphore_status(reserved) == 15,
           "short receives retain an inaccessible in-transit semaphore");
    std::array<std::byte, 40> marker{}; marker.fill(std::byte{0xa5});
    expect(f.memory.write(Fixture::base + Fixture::page - 4, marker) &&
               f.memory.protect_range(Fixture::base + Fixture::page, Fixture::page, Protection::read) &&
               f.receive(40, Fixture::base + Fixture::page - 4) && f.kernel(kMachRcvInvalidData) &&
               f.context.semaphore_status(reserved) == 15 &&
               f.memory.protect_range(Fixture::base + Fixture::page, Fixture::page, Protection::read | Protection::write),
           "failed copyout neither exposes nor discards the semaphore grant");
    expect(f.receive(40) && f.kernel(0) && f.context.semaphore_status(reserved) == 0 &&
               f.mach(-36, {reserved}) && f.kernel(0), "successful receive publishes the retained initial token");
    expect(f.mach(-18, {f.context.task_self_port(), reserved}) && f.kernel(0) && f.mach(-33, {reserved}) && f.kernel(15),
           "last-right deallocation frees the semaphore and rejects stale names");

    const auto waiter = f.create(), signal = f.create();
    expect(f.mach(-38, {0, 0, 0xffffffffU}) && f.kernel(18) && f.mach(-39, {0, 0, 0, 1000000000}) && f.kernel(18),
           "timed waits validate nanoseconds before either port");
    expect(f.mach(-37, {0, f.context.task_self_port()}) && f.kernel(20) && f.mach(-37, {waiter, 0}) && f.kernel(15),
           "signal-right lookup precedes wait-right lookup; explicit null signal ports are invalid");
    expect(f.mach(-36, {f.reply}) && f.kernel(17), "a receive-only queue is the wrong right type for semaphore waits");
    expect(f.mach(-39, {waiter, signal, 0, 0}) && f.kernel(49) && f.mach(-38, {signal, 0, 0}) && f.kernel(0),
           "a timed-out poll still posts the signal semaphore");
    expect(f.mach(-39, {waiter, waiter, 0, 0}) && f.kernel(49) && f.mach(-38, {waiter, 0, 0}) && f.kernel(0),
           "same-object zero-timeout waits poll before preposting their own signal");
    const auto waits = f.host.waits;
    expect(f.mach(-37, {waiter, waiter}) && f.kernel(0) && f.host.waits == waits &&
               f.mach(-38, {waiter, 0, 0}) && f.kernel(49), "a blocking same-object wait is woken by its own signal without a leftover token");
    expect(f.mach(-38, {waiter, 1, 25}) && f.kernel(49) && f.host.last_deadline == f.host.now + 1000000025ULL,
           "empty timed waits block against the shared counter deadline and return KERN_OPERATION_TIMED_OUT");
    f.host.status = HostWaitStatus::interrupted;
    expect(f.mach(-39, {waiter, signal, 0, 20}) && f.kernel(14) && f.mach(-38, {signal, 0, 0}) && f.kernel(0),
           "interruption leaves a committed signal credit available");
    f.host.status = HostWaitStatus::budget_exhausted;
    expect(f.mach(-39, {waiter, signal, 0, 20}).error == MachTrapDispatchError::wait_budget_exhausted &&
               f.state.x[0] == waiter && f.mach(-38, {signal, 0, 0}) && f.kernel(0),
           "wait-budget stops preserve prior signal effects without fabricating a guest timeout");
    f.host.status = HostWaitStatus::reached; f.host.explicit_wakeup = true; f.host.wakeup = f.host.now;
    expect(f.mach(-38, {waiter, 0, 20}).error == MachTrapDispatchError::host_contract_violation,
           "an early successful host wake is not a valid semaphore timeout");
    f.host.explicit_wakeup = false;
    expect(f.mach(-36, {waiter}).error == MachTrapDispatchError::host_contract_violation,
           "expiry cannot complete an indefinite semaphore wait");
    f.host.status = HostWaitStatus::interrupted;
    expect(f.mach(-36, {waiter}) && f.kernel(14) && f.host.last_deadline == 0, "untimed empty waits use the indefinite interruptible host contract");
    expect(f.mach(-36, {waiter}, false).error == MachTrapDispatchError::host_wait_failure,
           "empty waits without an adapter stop explicitly");
    expect(f.context.signal_semaphore(waiter) == 0, "clock-failure test posts a token");
    f.host.clock_error = kDarwinErrnoEio;
    expect(f.mach(-38, {waiter, 0, 1}).error == MachTrapDispatchError::host_clock_failure &&
               f.mach(-38, {waiter, 0, 0}) && f.kernel(0), "clock failure before a timed wait preserves an available token");
    f.host.clock_error = 0; f.host.status = HostWaitStatus::reached;
    f.host.now = std::numeric_limits<std::uint64_t>::max() - 2;
    expect(f.mach(-38, {waiter, 0, 20}) && f.kernel(49) && f.host.last_deadline == std::numeric_limits<std::uint64_t>::max(),
           "relative semaphore deadlines saturate at UINT64_MAX like XNU");
    f.host.now = 1000000000000ULL;

    const auto full = f.create(std::numeric_limits<std::int32_t>::max());
    expect(full != 0 && f.mach(-33, {full}) && f.kernel(6) && f.mach(-37, {full, full}) && f.kernel(0),
           "bounded counts reject overflow while same-object consume/post at the ceiling remains valid");
    expect(f.mach(-39, {waiter, full, 0, 0}) && f.kernel(6), "a saturated signal target rejects the pair before mutating counts");

    auto destroy = f.destroy_request(first);
    destroy[38] = std::byte{19};
    expect(f.send(destroy) && f.reply_error(3419, static_cast<std::uint32_t>(-304)) && f.context.semaphore_status(first) == 0,
           "malformed destroy descriptors do not consume the semaphore right");
    expect(f.send(f.destroy_request(first), 3, 35) && f.kernel(kMachRcvTooLarge) && f.context.semaphore_status(first) == 15 &&
               f.receive() && f.reply_error(3419, 0), "valid MOVE_SEND destruction commits at send and its acknowledgment survives receive retries");
    const auto replacement = f.create();
    expect(replacement != first && replacement != reserved, "released semaphore names never recycle into later objects");
    expect(f.send(f.destroy_request(0)) && f.reply_error(3419, 4) &&
               f.send(f.destroy_request(first)) && f.kernel(kMachSendInvalidRight), "null and unknown destroy capabilities have distinct RPC/transport failures");
    for (std::size_t i = 0; i < kMachMsgMaxQueueDepth; ++i) expect(f.context.enqueue_message(f.reply, std::vector<std::byte>(24)), "queue fills for transactional send test");
    expect(f.send(f.destroy_request(replacement), 1) && f.kernel(kMachSendNoBuffer) && f.context.semaphore_status(replacement) == 0 &&
               f.send(f.create_request(0), 1) && f.kernel(kMachSendNoBuffer), "full reply queues prevent create/destroy side effects");
    for (std::size_t i = 0; i < kMachMsgMaxQueueDepth; ++i) expect(f.context.pop_message(f.reply), "test queue drains");

    Fixture capped;
    std::vector<std::uint32_t> ports;
    for (std::size_t i = 0; i < MachContext::kMaxSemaphores; ++i) {
        const auto port = capped.create();
        expect(port != 0, "semaphore capacity accepts live objects below its bound");
        ports.push_back(port);
    }
    expect(capped.create() == 0 && capped.reply_error(3418, 6), "live semaphore cap is enforced by a MIG resource error");
    for (const auto port : ports) expect(capped.context.release_semaphore(port), "bounded semaphores release");
    expect(capped.create() > ports.back(), "capacity is reclaimed without recycling lifetime identities");
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
