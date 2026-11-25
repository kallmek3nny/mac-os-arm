#pragma once

#include "macosarm/address_space.hpp"
#include "macosarm/execution.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <optional>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace macosarm {

class DarwinHostServices;

constexpr std::int64_t kMachTrapAbsoluteTime = -3;
constexpr std::int64_t kMachTrapContinuousTime = -4;
constexpr std::int64_t kMachTrapVmAllocate = -10;
constexpr std::int64_t kMachTrapVmDeallocate = -12;
constexpr std::int64_t kMachTrapVmProtect = -14;
constexpr std::int64_t kMachTrapVmMap = -15;
constexpr std::int64_t kMachTrapPortAllocate = -16;
constexpr std::int64_t kMachTrapPortDeallocate = -18;
constexpr std::int64_t kMachTrapPortModRefs = -19;
constexpr std::int64_t kMachTrapPortInsertRight = -21;
constexpr std::int64_t kMachTrapPortConstruct = -24;
constexpr std::int64_t kMachTrapPortType = -76;
constexpr std::int64_t kMachTrapReplyPort = -26;
constexpr std::int64_t kMachTrapThreadSelf = -27;
constexpr std::int64_t kMachTrapTaskSelf = -28;
constexpr std::int64_t kMachTrapHostSelf = -29;
constexpr std::int64_t kMachTrapMessage = -31;
constexpr std::int64_t kMachTrapSemaphoreSignal = -33;
constexpr std::int64_t kMachTrapSemaphoreSignalAll = -34;
constexpr std::int64_t kMachTrapSemaphoreSignalThread = -35;
constexpr std::int64_t kMachTrapSemaphoreWait = -36;
constexpr std::int64_t kMachTrapSemaphoreWaitSignal = -37;
constexpr std::int64_t kMachTrapSemaphoreTimedwait = -38;
constexpr std::int64_t kMachTrapSemaphoreTimedwaitSignal = -39;
constexpr std::int64_t kMachTrapTimebaseInfo = -89;
constexpr std::int64_t kMachTrapWaitUntil = -90;
constexpr std::int64_t kMachTrapClockSleep = -62;

constexpr std::uint32_t kMachKernSuccess = 0;
constexpr std::uint32_t kMachKernInvalidAddress = 1;
constexpr std::uint32_t kMachKernProtectionFailure = 2;
constexpr std::uint32_t kMachKernNoSpace = 3;
constexpr std::uint32_t kMachKernInvalidArgument = 4;
constexpr std::uint32_t kMachKernFailure = 5;
constexpr std::uint32_t kMachKernResourceShortage = 6;
constexpr std::uint32_t kMachKernAborted = 14;
constexpr std::uint32_t kMachKernInvalidName = 15;
constexpr std::uint32_t kMachKernInvalidRight = 17;
constexpr std::uint32_t kMachKernInvalidValue = 18;
constexpr std::uint32_t kMachKernInvalidCapability = 20;
constexpr std::uint32_t kMachKernAlreadyWaiting = 30;
constexpr std::uint32_t kMachKernTerminated = 37;
constexpr std::uint32_t kMachKernNotSupported = 46;
constexpr std::uint32_t kMachKernNotWaiting = 48;
constexpr std::uint32_t kMachKernOperationTimedOut = 49;

constexpr std::uint64_t kMachVmFlagsAnywhere = 0x1;
constexpr std::uint32_t kMachVmProtRead = 0x1;
constexpr std::uint32_t kMachVmProtWrite = 0x2;
constexpr std::uint32_t kMachVmProtExecute = 0x4;
constexpr std::uint32_t kMachVmProtMask =
    kMachVmProtRead | kMachVmProtWrite | kMachVmProtExecute;

constexpr std::uint32_t kMachPortOptionsReplyPort = 0x1000;
constexpr std::uint32_t kMachPortOptionsQueueLimit = 0x2;
constexpr std::uint32_t kMachPortOptionsInsertSend = 0x10;
constexpr std::size_t kMachPortOptionsSize = 24;
constexpr std::uint32_t kMachPortRightSend = 0;
constexpr std::uint32_t kMachPortRightReceive = 1;
constexpr std::uint32_t kMachPortRightSendOnce = 2;
constexpr std::uint32_t kMachPortRightPortSet = 3;
constexpr std::uint32_t kMachPortRightDeadName = 4;
constexpr std::uint32_t kMachPortDead = 0xffffffffU;
constexpr std::uint32_t kMachPortUrefsMax = 65535;
constexpr std::uint32_t kMachPortDefaultQueueLimit = 5;
constexpr std::uint32_t kMachMsgTypeMoveSend = 17;
constexpr std::uint32_t kMachMsgTypeMoveSendOnce = 18;
constexpr std::uint32_t kMachMsgTypeCopySend = 19;
constexpr std::uint32_t kMachMsgTypeMakeSend = 20;
constexpr std::uint32_t kMachMsgTypeMakeSendOnce = 21;

constexpr std::uint32_t kMachMsgSuccess = 0;
constexpr std::uint32_t kMachSendInvalidData = 0x10000002;
constexpr std::uint32_t kMachSendInvalidDest = 0x10000003;
constexpr std::uint32_t kMachSendTimedOut = 0x10000004;
constexpr std::uint32_t kMachSendInvalidVoucher = 0x10000005;
constexpr std::uint32_t kMachSendMsgTooSmall = 0x10000008;
constexpr std::uint32_t kMachSendInvalidReply = 0x10000009;
constexpr std::uint32_t kMachSendInvalidRight = 0x1000000a;
constexpr std::uint32_t kMachSendInvalidNotify = 0x1000000b;
constexpr std::uint32_t kMachSendNoBuffer = 0x1000000d;
constexpr std::uint32_t kMachSendTooLarge = 0x1000000e;
constexpr std::uint32_t kMachSendInvalidType = 0x1000000f;
constexpr std::uint32_t kMachSendInvalidHeader = 0x10000010;
constexpr std::uint32_t kMachRcvInvalidName = 0x10004002;
constexpr std::uint32_t kMachRcvTimedOut = 0x10004003;
constexpr std::uint32_t kMachRcvTooLarge = 0x10004004;
constexpr std::uint32_t kMachRcvInvalidData = 0x10004008;
constexpr std::uint32_t kMachRcvHeaderError = 0x1000400b;
constexpr std::uint32_t kMachMsgIpcSpace = 0x00002000;

constexpr std::uint32_t kMachSendMsg = 0x00000001;
constexpr std::uint32_t kMachRcvMsg = 0x00000002;
constexpr std::uint32_t kMachSendTimeout = 0x00000010;
constexpr std::uint32_t kMachRcvTimeout = 0x00000100;
constexpr std::uint32_t kMachMsgSimpleSupportedOptions =
    kMachSendMsg | kMachRcvMsg | kMachSendTimeout | kMachRcvTimeout;
constexpr std::uint32_t kMachMsgBitsRemoteMask = 0x0000001f;
constexpr std::uint32_t kMachMsgBitsLocalMask = 0x00001f00;
constexpr std::uint32_t kMachMsgBitsComplex = 0x80000000U;
constexpr std::size_t kMachMsgHeaderSize = 24;
constexpr std::size_t kMachMsgMaxInlineSize = 1024 * 1024;
constexpr std::size_t kMachMsgMaxQueueDepth = 64;

// Only a structurally accepted copyin, NOT a kernel pthread registration.
// No thread creation, QoS promises or feature bits follow from this record.
struct PthreadRegistrationPreflight {
    std::uint64_t threadstart{};
    std::uint64_t wqthread{};
    std::uint64_t record_size{};
    // The bounded, source-defined copyin/copyout span, not the caller's
    // potentially newer record size. Never implies a successful copyout.
    std::uint64_t record_address{};
    std::uint32_t copyout_size{};
    std::uint64_t dispatch_queue_offset{};
    std::uint32_t pthread_size{};
    std::uint32_t tsd_offset{};
    std::uint32_t return_to_kernel_offset{};
    std::uint32_t mach_thread_self_offset{};
    std::uint32_t wq_quantum_expiry_offset{};
    std::uint32_t joinable_offset_bits{};
    bool copyout_writable{};
    // Observational ARM64 startup prerequisites. XNU stores function
    // pointers without validating executable mappings during registration.
    // These flags do not grant registration or make arbitrary code safe.
    bool threadstart_executable{};
    bool wqthread_executable{};
};

// Per-context identity for a translated guest thread, not a host pthread.
struct MachThreadIdentity {
    std::uint64_t thread_id{};
    std::uint32_t thread_self_port{};
    friend constexpr bool operator==(const MachThreadIdentity&, const MachThreadIdentity&) = default;
};

enum class MachWaitKind { semaphore, absolute_deadline, clock_sleep };

// A suspended syscall, independent of any host CPU-state pointer. A completed
// result survives object destruction until the owning thread consumes it.
struct MachWaitContinuation {
    MachThreadIdentity thread;
    std::uint32_t semaphore{};
    std::uint64_t deadline{};
    std::uint64_t resume_pc{};
    std::int64_t call_number{};
    std::array<std::uint64_t, 8> arguments{};
    std::optional<std::uint32_t> result{};
    MachWaitKind kind{MachWaitKind::semaphore};
    // First observed expiry, preserved until return. Interrupted clock sleeps
    // instead copy their converted target from deadline.
    std::uint64_t wakeup_nanoseconds{};
};

using MachSemaphoreContinuation = MachWaitContinuation;

struct MachSemaphoreWaitResult {
    std::uint32_t result{};
    bool needs_wait{};
    bool continuation{};
};

struct MachPortResult {
    std::uint32_t result{};
    std::uint32_t value{};
    [[nodiscard]] explicit operator bool() const noexcept { return result == kMachKernSuccess; }
};

class MachContext {
public:
    // Synthetic POSIX pid namespace: one stable pid per translated process
    // context, not the host pid or a promise of fork/exec support.
    static constexpr std::uint32_t kFirstSyntheticProcessId = 0x10000;
    static constexpr std::uint32_t kDefaultTaskSelfPort = 0x101;
    static constexpr std::uint32_t kDefaultThreadSelfPort = 0x102;
    // Single translated main-thread identity, scoped to a MachContext.
    // This is a userspace rehosting value, not an Apple kernel thread ID.
    static constexpr std::uint64_t kSyntheticMainThreadId = 0x100000001ULL;
    static constexpr std::uint32_t kFirstWorkerThreadPort = 0x10000;
    static constexpr std::size_t kMaxGuestThreads = 64;
    static constexpr std::uint32_t kDefaultHostSelfPort = 0x103;
    static constexpr std::uint32_t kSystemClockPort = 0x104;
    static constexpr std::uint32_t kCalendarClockPort = 0x105;
    static constexpr std::uint32_t kFirstReplyPort = 0x2000;
    static constexpr std::size_t kMaxReplyPorts = 4096;
    static constexpr std::uint32_t kFirstSemaphorePort = 0x40000000U;
    static constexpr std::size_t kMaxSemaphores = 4096;
    static constexpr std::uint64_t kVmAnywhereBase = 0x1000000000ULL;

    MachContext();

    // A preflight never changes the separate committed registration state.
    // A future implementation must complete XNU startup/copyout contracts
    // before it is allowed to commit, or to enable bsdthread_create.
    void observe_pthread_registration_preflight(
        PthreadRegistrationPreflight candidate) const noexcept {
        pthread_registration_preflight_ = candidate;
    }
    [[nodiscard]] const std::optional<PthreadRegistrationPreflight>&
    pthread_registration_preflight() const noexcept {
        return pthread_registration_preflight_;
    }
    [[nodiscard]] bool pthread_registered() const noexcept {
        return pthread_registered_;
    }

    [[nodiscard]] std::uint32_t process_id() const noexcept { return process_id_; }
    [[nodiscard]] std::uint32_t task_self_port() const noexcept { return task_self_port_; }
    [[nodiscard]] std::uint32_t thread_self_port() const noexcept { return thread_self_port_; }
    [[nodiscard]] std::uint64_t thread_id() const noexcept { return thread_id_; }
    [[nodiscard]] std::uint32_t host_self_port() const noexcept { return host_self_port_; }
    [[nodiscard]] MachThreadIdentity main_thread_identity() const noexcept {
        return {thread_id_, thread_self_port_};
    }
    [[nodiscard]] std::optional<MachThreadIdentity> allocate_worker_thread_identity() noexcept;
    // Retire the exact live worker identity. Thread IDs and Mach port names
    // never recycle: stale guest handles must not resolve to a later worker.
    [[nodiscard]] bool retire_worker_thread_identity(MachThreadIdentity identity) noexcept;
    [[nodiscard]] bool is_active_worker_thread_identity(
        MachThreadIdentity identity) const noexcept;
    [[nodiscard]] bool has_thread_port(std::uint32_t port) const noexcept;
    [[nodiscard]] bool acquire_host_self_send_right() noexcept;
    [[nodiscard]] bool has_host_self_send_right() const noexcept {
        return host_self_send_refs_ != 0;
    }
    [[nodiscard]] bool release_host_self_send_right() noexcept;
    [[nodiscard]] static std::optional<std::uint32_t> clock_id(std::uint32_t port) noexcept;
    [[nodiscard]] static std::uint32_t clock_port(std::uint32_t id) noexcept;
    [[nodiscard]] bool has_clock_send_right(std::uint32_t port) const noexcept;
    [[nodiscard]] bool release_clock_send_right(std::uint32_t port) noexcept;
    // The grant is reserved while queued and becomes usable only when popped
    // after successful guest copyout. Failed receives leave it in transit.
    [[nodiscard]] bool can_reserve_clock_right(std::uint32_t id) const noexcept;
    [[nodiscard]] bool enqueue_clock_reply(std::uint32_t reply_port, std::vector<std::byte> message, std::uint32_t id);
    // Created objects become usable only when their server-issued right is
    // delivered. Failed reply publication can discard a reserved object.
    [[nodiscard]] std::optional<std::uint32_t> allocate_semaphore(std::int32_t count, std::uint32_t policy = 0);
    [[nodiscard]] bool discard_reserved_semaphore(std::uint32_t port) noexcept;
    [[nodiscard]] bool enqueue_semaphore_reply(std::uint32_t reply_port, std::vector<std::byte> message, std::uint32_t port);
    [[nodiscard]] std::uint32_t semaphore_status(std::uint32_t port) const noexcept;
    [[nodiscard]] bool release_semaphore(std::uint32_t port) noexcept;
    [[nodiscard]] bool destroy_semaphore(std::uint32_t port) noexcept;
    [[nodiscard]] std::uint32_t signal_semaphore(std::uint32_t port, bool all = false) noexcept;
    [[nodiscard]] std::uint32_t signal_semaphore_thread(std::uint32_t port, std::uint32_t thread_port) noexcept;
    [[nodiscard]] MachSemaphoreWaitResult begin_semaphore_wait(
        std::uint32_t wait_port, std::optional<std::uint32_t> signal_port, bool polling,
        const MachWaitContinuation* continuation = nullptr) noexcept;
    [[nodiscard]] std::uint32_t begin_deadline_wait(const MachWaitContinuation& continuation) noexcept;
    [[nodiscard]] const MachWaitContinuation* wait_continuation(MachThreadIdentity thread) const noexcept;
    [[nodiscard]] std::optional<MachWaitContinuation> take_wait_completion(MachThreadIdentity thread) noexcept;
    [[nodiscard]] bool discard_wait(MachThreadIdentity thread) noexcept;
    [[nodiscard]] bool interrupt_wait(MachThreadIdentity thread) noexcept;
    [[nodiscard]] std::optional<std::uint64_t> next_wait_deadline() const noexcept;
    void expire_waits(std::uint64_t now) noexcept;

    // Compatibility names from the semaphore-only continuation API.
    [[nodiscard]] const MachWaitContinuation* semaphore_continuation(MachThreadIdentity thread) const noexcept { return wait_continuation(thread); }
    [[nodiscard]] std::optional<MachWaitContinuation> take_semaphore_completion(MachThreadIdentity thread) noexcept { return take_wait_completion(thread); }
    [[nodiscard]] bool discard_semaphore_wait(MachThreadIdentity thread) noexcept { return discard_wait(thread); }
    [[nodiscard]] bool interrupt_semaphore_wait(MachThreadIdentity thread) noexcept { return interrupt_wait(thread); }
    [[nodiscard]] std::optional<std::uint64_t> next_semaphore_deadline() const noexcept { return next_wait_deadline(); }
    void expire_semaphore_waits(std::uint64_t now) noexcept { expire_waits(now); }
    [[nodiscard]] MachPortResult allocate_port(std::uint32_t right,
        std::uint32_t queue_limit = kMachPortDefaultQueueLimit, bool insert_send = false);
    [[nodiscard]] MachPortResult port_type(std::uint32_t name) const noexcept;
    [[nodiscard]] MachPortResult port_refs(std::uint32_t name, std::uint32_t right) const noexcept;
    [[nodiscard]] std::uint32_t mod_port_refs(std::uint32_t name, std::uint32_t right, std::int32_t delta) noexcept;
    [[nodiscard]] std::uint32_t insert_port_right(std::uint32_t name, std::uint32_t source, std::uint32_t disposition) noexcept;
    [[nodiscard]] std::uint32_t port_destroy_status(std::uint32_t name) const noexcept;
    [[nodiscard]] std::uint32_t destroy_port(std::uint32_t name) noexcept;
    [[nodiscard]] std::uint32_t deallocate_port(std::uint32_t name) noexcept;
    [[nodiscard]] std::uint32_t send_local_message(std::vector<std::byte> message, bool nonblocking);
    [[nodiscard]] std::uint32_t receive_message(std::uint32_t name, GuestAddressSpace& memory,
        std::uint64_t address, std::uint64_t capacity);
    // Host-managed legacy helper uses the transport's hard queue-depth cap.
    [[nodiscard]] std::optional<std::uint32_t> allocate_reply_port();
    [[nodiscard]] bool rollback_reply_port_allocation(std::uint32_t port) noexcept;
    [[nodiscard]] bool is_receive_port(std::uint32_t port) const noexcept;
    [[nodiscard]] bool is_port_set(std::uint32_t port) const noexcept;
    [[nodiscard]] bool enqueue_message(std::uint32_t port, std::vector<std::byte> message);
    [[nodiscard]] const std::vector<std::byte>* peek_message(std::uint32_t port) const noexcept;
    [[nodiscard]] bool pop_message(std::uint32_t port) noexcept;
    [[nodiscard]] std::size_t queued_message_count(std::uint32_t port) const noexcept;

private:
    mutable std::optional<PthreadRegistrationPreflight> pthread_registration_preflight_{};
    bool pthread_registered_{};
    std::uint32_t process_id_{};
    std::uint32_t task_self_port_{kDefaultTaskSelfPort};
    std::uint32_t thread_self_port_{kDefaultThreadSelfPort};
    std::uint64_t thread_id_{kSyntheticMainThreadId};
    std::uint32_t host_self_port_{kDefaultHostSelfPort};
    std::uint32_t host_self_send_refs_{0};
    std::array<std::uint32_t, 2> clock_send_refs_{};
    std::array<std::uint32_t, 2> pending_clock_refs_{};
    enum class SemaphorePhase { reserved, queued, ready, orphaned };
    struct Semaphore {
        std::int32_t count{};
        SemaphorePhase phase{SemaphorePhase::reserved};
        std::uint32_t policy{};
    };
    std::unordered_map<std::uint32_t, Semaphore> semaphores_;
    std::uint64_t next_semaphore_port_{kFirstSemaphorePort};
    struct WaitRecord {
        MachWaitContinuation continuation;
        std::uint64_t sequence{};
    };
    std::array<std::optional<WaitRecord>, kMaxGuestThreads> waits_{};
    std::uint64_t next_wait_sequence_{1};
    [[nodiscard]] bool has_semaphore_waiters(std::uint32_t port) const noexcept;
    [[nodiscard]] WaitRecord* select_semaphore_waiter(std::uint32_t port, std::optional<std::uint32_t> thread = std::nullopt) noexcept;
    void collect_orphan_semaphores() noexcept;
    std::uint32_t next_reply_port_{kFirstReplyPort};
    // Bound *simultaneously* active workers, not lifetime thread creations.
    // The monotonic serial is intentionally separate from reclaimed slots.
    std::uint64_t next_worker_serial_{};
    std::array<std::optional<MachThreadIdentity>, kMaxGuestThreads - 1U>
        active_worker_threads_{};
    struct QueuedMessage {
        struct ReplyRight {
            std::uint32_t target{};
            std::uint32_t type{};
        };
        std::vector<std::byte> bytes;
        std::optional<std::uint32_t> clock_grant;
        std::optional<std::uint32_t> semaphore_grant{};
        std::optional<ReplyRight> reply_grant{};
    };
    enum class PortKind { receive, send_once, dead_name, port_set, reserved_send_once };
    struct LocalPort {
        PortKind kind{PortKind::receive};
        std::uint32_t refs{}; // Send urefs on receive entries; one on send-once entries.
        std::uint32_t target{}; // Receive-object name for a send-once entry.
        std::uint32_t queue_limit{kMachPortDefaultQueueLimit};
        std::deque<QueuedMessage> messages;
    };
    std::unordered_map<std::uint32_t, LocalPort> local_ports_;
    [[nodiscard]] std::optional<std::uint32_t> allocate_local_name(LocalPort port);
    void rollback_local_name(std::uint32_t name) noexcept;
    void drop_receive(std::uint32_t name, bool retain_dead_refs) noexcept;
    void consume_local_send(std::uint32_t name) noexcept;
};

enum class MachTrapDispatchError {
    none,
    not_supervisor_call,
    unsupported_svc,
    not_mach_trap,
    unsupported_trap,
    port_namespace_exhausted,
    host_contract_violation,
    host_clock_failure,
    host_wait_failure,
    wait_budget_exhausted,
};

[[nodiscard]] MachTrapDispatchError refresh_wait_deadlines(MachContext& context, DarwinHostServices* host);
[[nodiscard]] inline MachTrapDispatchError refresh_semaphore_deadlines(MachContext& context, DarwinHostServices* host) {
    return refresh_wait_deadlines(context, host);
}

struct MachTrapDispatchResult {
    MachTrapDispatchError error{MachTrapDispatchError::none};
    std::int64_t trap_number{};
    std::uint32_t returned_port{};
    bool blocked{};

    [[nodiscard]] explicit operator bool() const noexcept {
        return error == MachTrapDispatchError::none;
    }
};

[[nodiscard]] std::int64_t decode_darwin_trap_number(const CpuState& state) noexcept;

[[nodiscard]] MachTrapDispatchResult dispatch_mach_trap(
    CpuState& state,
    GuestAddressSpace& address_space,
    const ExecutionResult& execution,
    MachContext& context);

[[nodiscard]] MachTrapDispatchResult dispatch_mach_trap(
    CpuState& state,
    GuestAddressSpace& address_space,
    const ExecutionResult& execution,
    MachContext& context,
    const MachThreadIdentity* current_thread,
    // Optional native observations for host/clock services; never retained.
    DarwinHostServices* host = nullptr,
    bool cooperative = false);

[[nodiscard]] std::string_view mach_trap_dispatch_error_name(MachTrapDispatchError error) noexcept;

} // namespace macosarm
