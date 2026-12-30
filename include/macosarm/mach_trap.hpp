#pragma once

#include "macosarm/address_space.hpp"
#include "macosarm/execution.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace macosarm {

class DarwinHostServices;

constexpr std::int64_t kMachTrapAbsoluteTime = -3;
constexpr std::int64_t kMachTrapContinuousTime = -4;
constexpr std::int64_t kDarwinArmPlatformTrap = -2147483648LL;
constexpr std::int64_t kMachTrapVmAllocate = -10;
constexpr std::int64_t kMachTrapVmPurgableControl = -11;
constexpr std::int64_t kMachTrapVmDeallocate = -12;
constexpr std::int64_t kMachTrapTaskDyldProcessInfoNotifyGet = -13;
constexpr std::int64_t kMachTrapVmProtect = -14;
constexpr std::int64_t kMachTrapVmMap = -15;
constexpr std::int64_t kMachTrapPortAllocate = -16;
constexpr std::int64_t kMachTrapPortDeallocate = -18;
constexpr std::int64_t kMachTrapPortModRefs = -19;
constexpr std::int64_t kMachTrapPortMoveMember = -20;
constexpr std::int64_t kMachTrapPortInsertRight = -21;
constexpr std::int64_t kMachTrapPortInsertMember = -22;
constexpr std::int64_t kMachTrapPortExtractMember = -23;
constexpr std::int64_t kMachTrapPortConstruct = -24;
constexpr std::int64_t kMachTrapPortDestruct = -25;
constexpr std::int64_t kMachTrapPortGetAttributes = -40;
constexpr std::int64_t kMachTrapPortGuard = -41;
constexpr std::int64_t kMachTrapPortUnguard = -42;
constexpr std::int64_t kMachTrapTaskNameForPid = -44;
constexpr std::int64_t kMachTrapTaskForPid = -45;
constexpr std::int64_t kMachTrapPidForTask = -46;
constexpr std::int64_t kMachTrapMacxSwapon = -48;
constexpr std::int64_t kMachTrapMacxSwapoff = -49;
constexpr std::int64_t kMachTrapMacxTriggers = -51;
constexpr std::int64_t kMachTrapMacxBackingStoreSuspend = -52;
constexpr std::int64_t kMachTrapMacxBackingStoreRecovery = -53;
constexpr std::int64_t kMachTrapExclavesCtl = -88;
constexpr std::int64_t kMachTrapPortType = -76;
constexpr std::int64_t kMachTrapPortRequestNotification = -77;
constexpr std::uint32_t kMachNotifyPortDeleted = 0x41;
constexpr std::uint32_t kMachNotifySendPossible = 0x42;
constexpr std::uint32_t kMachNotifyPortDestroyed = 0x45;
constexpr std::uint32_t kMachNotifyNoSenders = 0x46;
constexpr std::uint32_t kMachNotifySendOnce = 0x47;
constexpr std::uint32_t kMachNotifyDeadName = 0x48;
constexpr std::int64_t kMachTrapReplyPort = -26;
constexpr std::int64_t kMachTrapThreadSelf = -27;
constexpr std::int64_t kMachTrapTaskSelf = -28;
constexpr std::int64_t kMachTrapHostSelf = -29;
constexpr std::int64_t kMachTrapMessage = -31;
constexpr std::int64_t kMachTrapMessageOverwrite = -32;
constexpr std::int64_t kMachTrapGenerateActivityId = -43;
constexpr std::int64_t kMachTrapMessage2 = -47;
constexpr std::int64_t kMachTrapThreadGetSpecialReplyPort = -50;
constexpr std::int64_t kMachTrapSwtchPri = -59;
constexpr std::int64_t kMachTrapSwtch = -60;
constexpr std::int64_t kMachTrapThreadSwitch = -61;
constexpr std::int64_t kMachTrapPfzExit = -58;
constexpr std::int64_t kMachTrapVmReclaimUpdateAccounting = -63;
constexpr std::int64_t kMachTrapVoucherExtractAttrRecipe = -72;
constexpr std::int64_t kMachTrapDebugControlPortForPid = -96;
constexpr std::int64_t kMachTrapHostCreateVoucher = -70;
constexpr std::int64_t kMachTrapSemaphoreSignal = -33;
constexpr std::int64_t kMachTrapSemaphoreSignalAll = -34;
constexpr std::int64_t kMachTrapSemaphoreSignalThread = -35;
constexpr std::int64_t kMachTrapSemaphoreWait = -36;
constexpr std::int64_t kMachTrapSemaphoreWaitSignal = -37;
constexpr std::int64_t kMachTrapSemaphoreTimedwait = -38;
constexpr std::int64_t kMachTrapSemaphoreTimedwaitSignal = -39;
constexpr std::int64_t kMachTrapTimebaseInfo = -89;
constexpr std::int64_t kMachTrapWaitUntil = -90;
constexpr std::int64_t kMachTrapTimerCreate = -91;
constexpr std::int64_t kMachTrapTimerDestroy = -92;
constexpr std::int64_t kMachTrapTimerArm = -93;
constexpr std::int64_t kMachTrapTimerCancel = -94;
constexpr std::int64_t kMachTrapIokitUserClient = -100;
constexpr std::int64_t kMachTrapTimerArmLeeway = -95;
constexpr std::int64_t kMachTrapClockSleep = -62;

constexpr std::uint32_t kMachKernSuccess = 0;
constexpr std::uint32_t kMachKernInvalidAddress = 1;
constexpr std::uint32_t kMachKernProtectionFailure = 2;
constexpr std::uint32_t kMachKernNoSpace = 3;
constexpr std::uint32_t kMachKernInvalidArgument = 4;
constexpr std::uint32_t kMachKernFailure = 5;
constexpr std::uint32_t kMachKernResourceShortage = 6;
constexpr std::uint32_t kMachKernNoAccess = 8;
constexpr std::uint32_t kMachKernAlreadyInSet = 11;
constexpr std::uint32_t kMachKernNotInSet = 12;
constexpr std::uint32_t kMachKernNameExists = 13;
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
constexpr std::uint64_t kMachVmFlagsPurgable = 0x2;
constexpr std::uint32_t kMachVmProtRead = 0x1;
constexpr std::uint32_t kMachVmProtWrite = 0x2;
constexpr std::uint32_t kMachVmProtExecute = 0x4;
constexpr std::uint32_t kMachVmProtMask =
    kMachVmProtRead | kMachVmProtWrite | kMachVmProtExecute;

constexpr std::uint32_t kMachPortOptionsContextAsGuard = 0x1;
constexpr std::uint32_t kMachPortOptionsQueueLimit = 0x2;
constexpr std::uint32_t kMachPortOptionsTempOwner = 0x4;
constexpr std::uint32_t kMachPortOptionsImportanceReceiver = 0x8;
constexpr std::uint32_t kMachPortOptionsInsertSend = 0x10;
constexpr std::uint32_t kMachPortOptionsStrict = 0x20;
constexpr std::uint32_t kMachPortOptionsDenapReceiver = 0x40;
constexpr std::uint32_t kMachPortOptionsImmovableReceive = 0x80;
constexpr std::uint32_t kMachPortOptionsFilterMsg = 0x100;
constexpr std::uint32_t kMachPortOptionsTgBlockTracking = 0x200;
constexpr std::uint32_t kMachPortOptionsConnection = 0x800;
constexpr std::uint32_t kMachPortAnonymousService = 0xfffffffeU;
constexpr std::uint32_t kMachPortOptionsReplyPort = 0x1000;
constexpr std::uint32_t kMachPortOptionsEnforceReply = 0x2000;
constexpr std::uint32_t kMachPortOptionsProvisionalReplyPort = 0x4000;
constexpr std::uint32_t kMachPortOptionsExceptionPort = 0x8000;
constexpr std::size_t kMachPortOptionsSize = 24;
constexpr std::uint32_t kMachPortRightSend = 0;
constexpr std::uint32_t kMachPortRightReceive = 1;
constexpr std::uint32_t kMachPortRightSendOnce = 2;
constexpr std::uint32_t kMachPortRightPortSet = 3;
constexpr std::uint32_t kMachPortRightDeadName = 4;
constexpr std::uint32_t kMachPortDead = 0xffffffffU;
constexpr std::uint32_t kMachPortUrefsMax = 65535;
constexpr std::uint32_t kMachPortDefaultQueueLimit = 5;
constexpr std::uint32_t kMachPortMaxQueueLimit = 1024;
constexpr std::uint32_t kMachMsgTypeMoveReceive = 16;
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
constexpr std::uint32_t kMachSendInvalidMemory = 0x1000000c;
constexpr std::uint32_t kMachSendInterrupted = 0x10000007;
constexpr std::uint32_t kMachSendMsgTooSmall = 0x10000008;
constexpr std::uint32_t kMachSendInvalidReply = 0x10000009;
constexpr std::uint32_t kMachSendInvalidRight = 0x1000000a;
constexpr std::uint32_t kMachSendInvalidNotify = 0x1000000b;
constexpr std::uint32_t kMachSendNoBuffer = 0x1000000d;
constexpr std::uint32_t kMachSendTooLarge = 0x1000000e;
constexpr std::uint32_t kMachSendInvalidType = 0x1000000f;
constexpr std::uint32_t kMachSendInvalidHeader = 0x10000010;
constexpr std::uint32_t kMachSendInvalidOptions = 0x10000013;
constexpr std::uint32_t kMachSendAuxTooSmall = 0x10000018;
constexpr std::uint32_t kMachSendAuxTooLarge = 0x10000019;
constexpr std::uint32_t kMachRcvInvalidName = 0x10004002;
constexpr std::uint32_t kMachRcvTimedOut = 0x10004003;
constexpr std::uint32_t kMachRcvTooLarge = 0x10004004;
constexpr std::uint32_t kMachRcvInterrupted = 0x10004005;
constexpr std::uint32_t kMachRcvInvalidData = 0x10004008;
constexpr std::uint32_t kMachRcvPortDied = 0x10004009;
constexpr std::uint32_t kMachRcvHeaderError = 0x1000400b;
constexpr std::uint32_t kMachRcvBodyError = 0x1000400c;
constexpr std::uint32_t kMachRcvInvalidArguments = 0x10004013;
constexpr std::uint32_t kMachMsgIpcSpace = 0x00002000;
constexpr std::uint32_t kMachMsgVmSpace = 0x00001000;
constexpr std::uint32_t kMachMsgVmKernel = 0x00000400;

constexpr std::uint32_t kMachSendMsg = 0x00000001;
constexpr std::uint32_t kMachRcvMsg = 0x00000002;
constexpr std::uint32_t kMachRcvLarge = 0x00000004;
constexpr std::uint32_t kMachRcvLargeIdentity = 0x00000008;
constexpr std::uint32_t kMachSendTimeout = 0x00000010;
constexpr std::uint32_t kMachSendOverride = 0x00000020;
constexpr std::uint32_t kMachMsgStrictReply = 0x00000200;
constexpr std::uint32_t kMachSendSyncOverride = 0x00100000;
constexpr std::uint32_t kMachRcvTimeout = 0x00000100;
constexpr std::uint32_t kMachRcvVoucher = 0x00000800;
constexpr std::uint32_t kMachRcvTrailerSeqno = 0x01000000;
constexpr std::uint32_t kMachRcvTrailerSender = 0x02000000;
constexpr std::uint32_t kMachRcvTrailerAudit = 0x03000000;
constexpr std::uint32_t kMachRcvTrailerContext = 0x04000000;
constexpr std::uint32_t kMachRcvTrailerAV = 0x07000000;
constexpr std::uint32_t kMachRcvTrailerMask = 0x0f000000;
constexpr std::uint32_t kMachMsgReceiveOptions = kMachRcvLarge | kMachRcvLargeIdentity | kMachRcvTrailerMask;
constexpr std::uint32_t kMachMsgSimpleSupportedOptions =
    kMachSendMsg | kMachRcvMsg | kMachSendTimeout | kMachRcvTimeout | kMachMsgReceiveOptions;
constexpr std::uint32_t kMachMsgBitsRemoteMask = 0x0000001f;
constexpr std::uint32_t kMachMsgBitsLocalMask = 0x00001f00;
constexpr std::uint32_t kMachMsgBitsVoucherMask = 0x001f0000;
constexpr std::uint32_t kMachMsgBitsComplex = 0x80000000U;
constexpr std::size_t kMachMsgHeaderSize = 24;
constexpr std::size_t kMachMsgMaxInlineSize = 1024 * 1024;
constexpr std::size_t kMachMsgAuxHeaderSize = 8;
constexpr std::size_t kMachMsgMaxAuxSize = 1024;
constexpr std::size_t kMachMsgMaxOolSize = 16 * 1024 * 1024;
constexpr std::size_t kMachMsgMaxOolPortCount = 4096;
constexpr std::size_t kMachMsgMaxDescriptors = 4096;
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

struct GuestWorkqueue {
    static constexpr std::uint16_t read_filter = 0xffff; // EVFILT_READ (-1)
    static constexpr std::uint16_t write_filter = 0xfffe; // EVFILT_WRITE (-2)
    static constexpr std::uint16_t vnode_filter = 0xfffc; // EVFILT_VNODE (-4)
    static constexpr std::uint16_t proc_filter = 0xfffb; // EVFILT_PROC (-5)
    static constexpr std::uint16_t signal_filter = 0xfffa; // EVFILT_SIGNAL (-6)
    static constexpr std::uint16_t timer_filter = 0xfff9; // EVFILT_TIMER (-7)
    static constexpr std::uint16_t mach_filter = 0xfff8; // EVFILT_MACHPORT
    static constexpr std::uint16_t user_filter = 0xfff6; // EVFILT_USER
    static constexpr std::uint16_t sock_filter = 0xfff3; // EVFILT_SOCK (-13)
    static constexpr std::uint16_t memory_filter = 0xfff2; // EVFILT_MEMORYSTATUS
    static constexpr std::uint16_t workloop_filter = 0xffef; // EVFILT_WORKLOOP
    static constexpr std::size_t max_events = 256;
    struct Event {
        std::uint64_t workloop{}; // zero identifies the default workqueue
        std::uint64_t ident{};
        std::uint16_t filter{};
        std::optional<std::uint64_t> specific_udata;
        std::array<std::byte, 72> record{};
        std::uint32_t interests{};
        std::uint32_t value{};
        bool ready{};
        bool disabled{};
        bool report_vanish{};
        std::uint64_t timer_next_ns{};
        std::uint64_t timer_period_ns{};
        bool timer_absolute{};
        bool timer_fired_once{};
        std::uint64_t vnode_seq{};
    };
    std::vector<Event> events;
    // Pre-posted NOTE_WL_SYNC_WAKE (workloop, ident) pairs awaiting NOTE_WL_SYNC_WAIT.
    std::vector<std::pair<std::uint64_t, std::uint64_t>> sync_wakes;
    // Pressure transitions belong to the guest. Registration alone is quiet.
    void notify_memory_status(std::uint32_t notes) noexcept {
        for (auto& event : events) {
            if (event.filter != memory_filter) continue;
            event.value |= notes & event.interests & 0x3fU;
            event.ready = event.value != 0;
        }
    }
    bool open{};
    std::uint64_t serial_number_offset{};
    std::uint64_t label_offset{};
    std::uint32_t main_priority{};
    // Bounded FIFO of libdispatch root queue requests. No host threads.
    static constexpr std::size_t max_requests = 63;
    std::deque<std::uint32_t> pending_priorities;
    std::uint32_t worker_port{};
    std::uint64_t active_workloop{};
    bool active_kevent_upcall{};
    bool worker_task_voucher{};
    bool main_task_voucher{};
};

// Per-context identity for a translated guest thread, not a host pthread.
struct MachThreadIdentity {
    std::uint64_t thread_id{};
    std::uint32_t thread_self_port{};
    friend constexpr bool operator==(const MachThreadIdentity&, const MachThreadIdentity&) = default;
};

enum class MachWaitKind {
    semaphore,
    absolute_deadline,
    clock_sleep,
    message_receive,
    message_send,
    user_lock,
    signal_suspend,
    signal_wait,
    io_wait,
    psynch,
    exception_reply,
    workloop_sync,
    posix_sem,
    sysv_ipc,
    eventlink,
};

struct GuestExceptionHandler {
    std::uint32_t port{};
    std::uint32_t behavior{};
    std::uint32_t flavor{};
};

struct GuestPsynchWaitElement {
    std::uint16_t state{}; // 1=INWAIT, 2=PREPOST, 3=BROADCAST
    std::uint16_t flags{};
    std::uint32_t lockseq{};
    std::uint32_t count{1};
    std::uint32_t retval{};
    MachThreadIdentity thread{};
};

struct GuestPsynchQueue {
    std::deque<GuestPsynchWaitElement> list;
    std::uint32_t firstnum{};
    std::uint32_t lastnum{};
};

struct GuestPsynchWaitQueue {
    std::uint64_t addr{};
    std::uint16_t type{};   // 0=uninit, 1=MTX, 2=CVAR, 4=RWLOCK
    std::uint16_t kflags{}; // 1=INITCLEARED, 2=ZEROEDOUT, 8=OVERLAP_GUARD
    std::uint32_t inqueue{};
    std::uint32_t fakecount{};
    std::uint32_t highseq{};
    std::uint32_t lowseq{};
    std::uint32_t lword{};
    std::uint32_t uword{};
    std::uint32_t sword{};
    std::uint32_t lastunlockseq{};
    std::uint32_t lastseqword{};
    std::uint32_t nextseqword{};
    struct {
        std::uint32_t count{};
        std::uint32_t lseq{};
        std::uint32_t sseq{};
    } prepost{};
    struct {
        std::uint32_t type{}; // 0=NONE, 1=READ, 2=WRITE
        std::uint32_t count{};
        std::uint32_t seq{};
        std::uint32_t returnbits{};
    } intr{};
    std::array<GuestPsynchQueue, 2> queues{}; // 0=READ, 1=WRITE
};

struct GuestPsynchState {
    std::unordered_map<std::uint64_t, GuestPsynchWaitQueue> queues;
};

struct GuestAioEntry {
    std::uint64_t user_aiocbp{};
    std::int32_t fd{-1};
    std::uint32_t error_val{};
    std::int64_t return_val{};
};

struct GuestAioState {
    static constexpr std::size_t kMaxRequestsPerProcess = 16U;
    std::vector<GuestAioEntry> done;

    [[nodiscard]] bool has_any_work() const noexcept { return !done.empty(); }
    [[nodiscard]] bool is_queued(std::uint64_t aiocbp) const noexcept {
        for (const auto& entry : done) {
            if (entry.user_aiocbp == aiocbp) return true;
        }
        return false;
    }
    [[nodiscard]] const GuestAioEntry* find_done(std::uint64_t aiocbp) const noexcept {
        for (const auto& entry : done) {
            if (entry.user_aiocbp == aiocbp) return &entry;
        }
        return nullptr;
    }
    [[nodiscard]] bool erase_done(std::uint64_t aiocbp, GuestAioEntry* out = nullptr) noexcept {
        for (auto it = done.begin(); it != done.end(); ++it) {
            if (it->user_aiocbp == aiocbp) {
                if (out != nullptr) *out = *it;
                done.erase(it);
                return true;
            }
        }
        return false;
    }
};

enum class GuestIoWaitMode { fd_read, fd_write, poll_set, kqueue, aio_suspend };

struct GuestIoWaitSpec {
    bool active{};
    GuestIoWaitMode mode{GuestIoWaitMode::fd_read};
    std::int32_t fd{-1};
    std::vector<std::pair<std::int32_t, std::int16_t>> poll_fds;
    bool has_host_socket{};
    bool has_pselect_mask{};
    std::uint32_t saved_sigmask{};
    std::vector<std::uint64_t> aio_pointers{};
};

struct GuestSignalAction {
    std::uint64_t handler{};
    std::uint64_t trampoline{};
    std::uint32_t mask{};
    std::uint32_t flags{};
};

struct GuestPendingSignalInfo {
    std::uint32_t code{};
    std::uint32_t sender_pid{};
    std::uint32_t sender_uid{};
};

struct GuestThreadSignalState {
    std::uint32_t mask{};
    std::uint32_t pending{};
    std::uint64_t altstack_sp{};
    std::uint64_t altstack_size{};
    std::uint32_t altstack_flags{0x0004U}; // SS_DISABLE
    bool altstack_enabled{};
    bool signals_disabled{};
    bool has_saved_oldmask{};
    std::uint32_t saved_oldmask{};
    std::uint64_t sigreturn_token{};
    std::uint32_t pending_sigreturn{};
};

struct GuestSignalState {
    std::array<GuestSignalAction, 32> actions{};
    std::array<GuestPendingSignalInfo, 32> pending_info{};
    std::uint32_t pending_process{};
    std::uint8_t sigreturn_validation{}; // 0 = default, 1 = enabled, 2 = disabled
    std::unordered_map<std::uint64_t, GuestThreadSignalState> threads;
};

struct MachMessageBuffer {
    std::uint64_t address{};
    std::uint64_t capacity{};
};

struct MachMessageReceiveBuffers {
    MachMessageBuffer message;
    std::optional<MachMessageBuffer> auxiliary{};
    bool vector{};
};

struct MachMessageOolMemory {
    std::vector<std::byte> bytes;
    std::size_t address_offset{};
    std::uint64_t source_address{};
    std::uint32_t descriptor_type{1};
};

struct MachMessageOolPortArray {
    std::vector<std::uint32_t> names;
    std::size_t address_offset{};
    std::uint64_t source_address{};
    std::uint32_t disposition{};
};

struct MachMessageSend {
    std::vector<std::byte> message;
    std::vector<std::byte> auxiliary{};
    std::vector<MachMessageOolMemory> out_of_line_memory{};
    std::vector<MachMessageOolPortArray> out_of_line_ports{};
    std::vector<std::pair<std::uint64_t, std::uint64_t>> source_deallocations{};
    // Parked sends revalidate each original source page before unmapping.
    struct SourcePage {
        std::uint64_t address;
        std::uint64_t allocation_id;
    };
    std::vector<SourcePage> deallocation_pages{};
};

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
    std::uint32_t receive_member{}; // Endpoint holding the reserved message head.
    std::optional<MachMessageReceiveBuffers> vector_receive{}; // Captured before either phase can park.
    std::uint32_t lock_waiters{};
    std::uint32_t signal_number{};
    std::uint32_t psynch_retval{};
    std::uint64_t psynch_addr{};
    std::uint8_t psynch_type{};
    std::uint8_t psynch_queue{};
    GuestIoWaitSpec io_wait{};
    std::uint64_t sysv_wait_key{};
    // Mach exception delivery state (MachWaitKind::exception_reply).
    std::uint32_t exception_reply_port{};
    std::uint32_t exception_flavor{};
    bool exception_state_valid{};
    std::array<std::uint32_t, 68> exception_new_state{};
    bool exception_is_memory_fault{};
    VmError exception_vm_error{VmError::none};
    std::uint32_t exception_fallback_signum{};
    std::uint32_t exception_fallback_code{};
    std::uint32_t exception_fallback_esr{};
    std::uint32_t exception_fallback_exc{};
    std::uint64_t exception_fallback_addr{};
    std::uint64_t exception_fallback_pc{};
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

struct MachPortPeekResult {
    std::uint32_t result{};
    std::uint32_t sequence{};
    std::uint32_t size{};
    std::uint32_t id{};
    bool guest_sender{};
};

struct MachPortReceiveStatus {
    bool in_port_set{};
    std::uint32_t sequence{};
    std::uint32_t make_send_count{};
    std::uint32_t queue_limit{};
    std::uint32_t message_count{};
    std::uint32_t send_once_rights{};
    bool has_send_rights{};
    bool port_destroyed_requested{};
    bool no_senders_requested{};
    std::uint32_t flags{};
};

struct MachPortSpaceBasicInfo {
    std::uint32_t genno_mask{};
    std::uint32_t table_size{};
    std::uint32_t table_next{};
    std::uint32_t table_inuse{};
};

struct GuestThreadInspection {
    MachThreadIdentity identity{};
    CpuState* cpu{};
    std::uint64_t instructions{};
    std::uint64_t thread_handle{};
    std::uint64_t dispatch_qaddr{};
    std::uint32_t run_state{1U}; // TH_STATE_RUNNING=1, STOPPED=2, WAITING=3
    bool is_workloop{};
};

class GuestThreadInspector {
public:
    virtual ~GuestThreadInspector() = default;
    [[nodiscard]] virtual std::optional<GuestThreadInspection> inspect_thread(std::uint32_t thread_port) noexcept = 0;
    [[nodiscard]] virtual std::vector<std::uint32_t> list_active_thread_ports() const = 0;
    virtual void on_thread_suspend_changed(std::uint32_t thread_port, std::uint32_t suspend_count) noexcept = 0;
};

class MachContext {
public:
    // Synthetic POSIX pid namespace: one stable pid per translated process
    // context, not the host pid or a promise of fork/exec support.
    static constexpr std::uint32_t kFirstSyntheticProcessId = 0x10000;
    static constexpr std::uint32_t kDefaultTaskSelfPort = 0x101;
    // libplatform treats the low Mach thread-name bit as the no-waiters bit.
    static constexpr std::uint32_t kDefaultThreadSelfPort = 0x107;
    // Single translated main-thread identity, scoped to a MachContext.
    // This is a userspace rehosting value, not an Apple kernel thread ID.
    static constexpr std::uint64_t kSyntheticMainThreadId = 0x100000001ULL;
    // libplatform borrows both low bits of thread port names in unfair locks.
    static constexpr std::uint32_t kFirstWorkerThreadPort = 0x10003;
    static constexpr std::size_t kMaxGuestThreads = 64;
    static constexpr std::uint32_t kDefaultHostSelfPort = 0x103;
    static constexpr std::uint32_t kSystemClockPort = 0x104;
    static constexpr std::uint32_t kCalendarClockPort = 0x105;
    static constexpr std::uint32_t kDefaultBootstrapPort = 0x203;
    static constexpr std::uint32_t kFirstHostServicePort = 0x207;
    static constexpr std::size_t kMaxHostServices = 512;
    static constexpr std::uint32_t kFirstExceptionReplyPort = 0x1803;
    static constexpr std::uint32_t kFirstReplyPort = 0x2000;
    static constexpr std::size_t kMaxReplyPorts = 4096;
    static constexpr std::size_t kMaxPortSetMemberships = 4096;
    static constexpr std::uint32_t kFirstSemaphorePort = 0x40000000U;
    static constexpr std::size_t kMaxSemaphores = 4096;
    static constexpr std::uint32_t kFirstEventlinkPort = 0x50000000U;
    static constexpr std::size_t kMaxEventlinkPairs = 1024;
    static constexpr std::uint32_t kFirstTaskSuspendTokenPort = 0x60000000U;
    static constexpr std::size_t kMaxTaskSuspendTokens = 256;
    static constexpr std::uint32_t kFirstTaskIdentityTokenPort = 0x61000000U;
    static constexpr std::size_t kMaxTaskIdentityTokens = 256;
    static constexpr std::uint64_t kVmAnywhereBase = 0x1000000000ULL;

    MachContext();

    // Only a completed guest copyout publishes the validated entry points.
    void observe_pthread_registration_preflight(
        PthreadRegistrationPreflight candidate) const noexcept {
        pthread_registration_preflight_ = candidate;
    }
    [[nodiscard]] const std::optional<PthreadRegistrationPreflight>&
    pthread_registration_preflight() const noexcept {
        return pthread_registration_preflight_;
    }
    void commit_pthread_registration() noexcept { pthread_registration_ = pthread_registration_preflight_; }
    [[nodiscard]] bool pthread_registered() const noexcept { return pthread_registration_.has_value(); }
    [[nodiscard]] const std::optional<PthreadRegistrationPreflight>& pthread_registration() const noexcept {
        return pthread_registration_;
    }
    [[nodiscard]] GuestWorkqueue& workqueue() noexcept { return workqueue_; }

    struct IntervalTimerState {
        std::uint64_t interval_ns{};
        std::uint64_t deadline_ns{};
        bool armed{};
    };
    void set_interval_timer(std::uint32_t which, std::uint64_t now_ns,
                            std::uint64_t value_ns, std::uint64_t interval_ns,
                            std::uint64_t& prev_remaining_ns, std::uint64_t& prev_interval_ns) noexcept;
    void get_interval_timer(std::uint32_t which, std::uint64_t now_ns,
                            std::uint64_t& remaining_ns, std::uint64_t& interval_ns) const noexcept;
    [[nodiscard]] bool has_armed_interval_timer() const noexcept;
    [[nodiscard]] std::optional<std::uint64_t> next_interval_timer_deadline() const noexcept;
    void poll_interval_timers(std::uint64_t now_ns) noexcept;

    [[nodiscard]] std::uint32_t process_id() const noexcept { return process_id_; }
    [[nodiscard]] std::uint32_t parent_process_id() const noexcept { return parent_process_id_; }
    void set_parent_process_id(std::uint32_t ppid) noexcept { parent_process_id_ = ppid; }
    [[nodiscard]] std::uint32_t process_group_id() const noexcept { return pgid_ != 0U ? pgid_ : process_id_; }
    [[nodiscard]] std::uint32_t session_id() const noexcept { return sid_ != 0U ? sid_ : process_id_; }
    void set_process_group_id(std::uint32_t pgid) noexcept { pgid_ = pgid; }
    void set_session_id(std::uint32_t sid) noexcept { sid_ = sid; }
    void copy_fork_state_from(const MachContext& parent) {
        parent_process_id_ = parent.process_id_;
        pgid_ = parent.process_group_id();
        sid_ = parent.session_id();
        executable_uuid_ = parent.executable_uuid_;
        executable_path_ = parent.executable_path_;
        executable_arguments_ = parent.executable_arguments_;
        executable_environment_ = parent.executable_environment_;
        umask_ = parent.umask_;
        process_priority_ = parent.process_priority_;
        sysv_shm_attachments_ = parent.sysv_shm_attachments_;
        purgable_states_ = parent.purgable_states_;
        pthread_registration_ = parent.pthread_registration_;
        pthread_registration_preflight_ = parent.pthread_registration_preflight_;
        signals_.actions = parent.signals_.actions;
        signals_.sigreturn_validation = parent.signals_.sigreturn_validation;
        signals_.pending_process = 0U;
        if (const auto* parent_main = parent.find_thread_signals(parent.thread_id_)) {
            auto& child_main = signals_.threads[thread_id_];
            child_main.mask = parent_main->mask;
            child_main.altstack_sp = parent_main->altstack_sp;
            child_main.altstack_size = parent_main->altstack_size;
            child_main.altstack_flags = parent_main->altstack_flags;
            child_main.altstack_enabled = parent_main->altstack_enabled;
        }
    }
    void set_executable_uuid(const std::array<std::uint8_t, 16>& uuid) noexcept { executable_uuid_ = uuid; }
    [[nodiscard]] const std::array<std::uint8_t, 16>& executable_uuid() const noexcept { return executable_uuid_; }
    void set_executable_path(std::string path) { executable_path_ = std::move(path); }
    [[nodiscard]] std::string_view executable_path() const noexcept { return executable_path_; }
    void set_executable_arguments(std::vector<std::string> args) { executable_arguments_ = std::move(args); }
    [[nodiscard]] const std::vector<std::string>& executable_arguments() const noexcept { return executable_arguments_; }
    void set_executable_environment(std::vector<std::string> env) { executable_environment_ = std::move(env); }
    [[nodiscard]] const std::vector<std::string>& executable_environment() const noexcept { return executable_environment_; }
    [[nodiscard]] std::vector<std::uint32_t> active_fileport_names() const {
        std::vector<std::uint32_t> out;
        for (const auto& [name, port] : local_ports_) {
            if (port.kind == PortKind::fileport && port.refs > 0U) out.push_back(name);
        }
        std::sort(out.begin(), out.end());
        return out;
    }
    [[nodiscard]] std::uint32_t umask() const noexcept { return umask_; }
    [[nodiscard]] std::uint32_t set_umask(std::uint32_t next) noexcept {
        const auto old = umask_;
        umask_ = next & 0777U;
        return old;
    }
    // Instructions the running slice has retired. The thread table is charged
    // only when the slice ends, so a thread asking about itself needs both.
    [[nodiscard]] std::uint64_t slice_instructions() const noexcept { return slice_instructions_; }
    void set_slice_instructions(std::uint64_t count) noexcept { slice_instructions_ = count; }
    // XNU OS_REASON_TOTAL_USER_FAULTS_PER_PROC: false once the process has used its allowance.
    [[nodiscard]] bool record_user_fault() noexcept {
        if (user_faults_ >= 5U) return false;
        ++user_faults_;
        return true;
    }
    [[nodiscard]] std::int32_t process_priority() const noexcept { return process_priority_; }
    void set_process_priority(std::int32_t prio) noexcept {
        if (prio < -20) prio = -20;
        if (prio > 20) prio = 20;
        process_priority_ = prio;
    }
    struct ThreadCancelState {
        bool pending{};
        bool canceled{};
        bool disabled{};
    };
    [[nodiscard]] bool process_freezable() const noexcept { return process_freezable_; }
    void set_process_freezable(bool value) noexcept { process_freezable_ = value; }
    [[nodiscard]] std::array<std::byte, 24>& process_cpu_usage_policy() noexcept { return cpu_usage_policy_; }
    [[nodiscard]] const std::array<std::byte, 24>& process_cpu_usage_policy() const noexcept { return cpu_usage_policy_; }
    [[nodiscard]] ThreadCancelState& thread_cancel_state(std::uint64_t tid) { return thread_cancel_[tid]; }
    [[nodiscard]] std::int32_t get_iopolicy(std::int32_t scope, std::int32_t iotype, std::uint64_t tid) const noexcept {
        const std::uint64_t key = (static_cast<std::uint64_t>(static_cast<std::uint32_t>(scope)) << 32U) |
                                  static_cast<std::uint32_t>(iotype);
        if (scope == 1 /* IOPOL_SCOPE_THREAD */) {
            if (const auto tit = thread_iopolicies_.find(tid); tit != thread_iopolicies_.end()) {
                if (const auto pit = tit->second.find(iotype); pit != tit->second.end()) return pit->second;
            }
            return iotype == 0 ? 1 /* IOPOL_IMPORTANT */ : 0;
        }
        if (const auto pit = process_iopolicies_.find(key); pit != process_iopolicies_.end()) {
            return pit->second;
        }
        if (iotype == 0) return scope == 2 /* DARWIN_BG */ ? 4 /* IOPOL_UTILITY */ : 1 /* IOPOL_IMPORTANT */;
        return 0;
    }
    void set_iopolicy(std::int32_t scope, std::int32_t iotype, std::int32_t policy, std::uint64_t tid) {
        if (scope == 1 /* IOPOL_SCOPE_THREAD */) {
            thread_iopolicies_[tid][iotype] = policy;
        } else {
            const std::uint64_t key = (static_cast<std::uint64_t>(static_cast<std::uint32_t>(scope)) << 32U) |
                                      static_cast<std::uint32_t>(iotype);
            process_iopolicies_[key] = policy;
        }
    }
    void set_thread_name(std::uint64_t thread_id, std::string name) {
        if (name.size() > 63U) name.resize(63U);
        thread_names_[thread_id] = std::move(name);
    }
    [[nodiscard]] std::string thread_name(std::uint64_t thread_id) const {
        const auto it = thread_names_.find(thread_id);
        return it == thread_names_.end() ? std::string{} : it->second;
    }
    [[nodiscard]] std::optional<std::uint32_t> create_fileport(std::shared_ptr<void> object);
    [[nodiscard]] std::shared_ptr<void> lookup_fileport(std::uint32_t name) const noexcept;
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
    void register_purgable_allocation(std::uint64_t allocation_id) { purgable_states_[allocation_id] = 0U; }
    [[nodiscard]] std::optional<std::uint32_t> purgable_state(std::uint64_t allocation_id) const noexcept {
        const auto it = purgable_states_.find(allocation_id);
        return it == purgable_states_.end() ? std::nullopt : std::optional<std::uint32_t>{it->second};
    }
    void set_purgable_state(std::uint64_t allocation_id, std::uint32_t state) { purgable_states_[allocation_id] = state; }
    void erase_purgable_allocation(std::uint64_t allocation_id) noexcept { purgable_states_.erase(allocation_id); }

    [[nodiscard]] bool has_thread_port(std::uint32_t port) const noexcept;
    [[nodiscard]] std::optional<MachThreadIdentity> find_thread_by_port(std::uint32_t port) const noexcept;
    void set_thread_inspector(GuestThreadInspector* inspector) noexcept { thread_inspector_ = inspector; }
    [[nodiscard]] GuestThreadInspector* thread_inspector() const noexcept { return thread_inspector_; }
    [[nodiscard]] std::vector<std::uint32_t> active_thread_ports() const;
    [[nodiscard]] std::uint32_t thread_suspend_count(std::uint32_t port) const noexcept;
    [[nodiscard]] std::uint32_t suspend_thread(std::uint32_t port) noexcept;
    [[nodiscard]] std::uint32_t resume_thread(std::uint32_t port) noexcept;
    [[nodiscard]] GuestSignalState& signals() noexcept { return signals_; }
    [[nodiscard]] const GuestSignalState& signals() const noexcept { return signals_; }
    [[nodiscard]] GuestThreadSignalState& thread_signals(std::uint64_t thread_id);
    [[nodiscard]] const GuestThreadSignalState* find_thread_signals(std::uint64_t thread_id) const noexcept;
    void inherit_thread_signal_mask(std::uint64_t parent_thread_id, std::uint64_t child_thread_id);
    [[nodiscard]] std::uint32_t begin_signal_suspend_wait(const MachWaitContinuation& continuation) noexcept;
    [[nodiscard]] std::uint32_t begin_signal_wait(const MachWaitContinuation& continuation) noexcept;
    [[nodiscard]] std::uint32_t begin_io_wait(const MachWaitContinuation& continuation) noexcept;
    [[nodiscard]] std::uint32_t begin_posix_sem_wait(const MachWaitContinuation& continuation) noexcept;
    [[nodiscard]] bool wake_posix_sem_waiter(std::uint64_t sem_id) noexcept;
    [[nodiscard]] std::uint32_t begin_sysv_ipc_wait(const MachWaitContinuation& continuation) noexcept;
    void wake_sysv_ipc_waiters(std::uint64_t wait_key, std::uint32_t result_code = 0U) noexcept;

    struct SysvShmAttachment {
        std::int32_t shmid{-1};
        std::uint64_t mapped_size{};
    };
    void record_sysv_shm_attach(std::uint64_t addr, std::int32_t shmid, std::uint64_t mapped_size) {
        sysv_shm_attachments_[addr] = SysvShmAttachment{shmid, mapped_size};
    }
    [[nodiscard]] std::optional<SysvShmAttachment> take_sysv_shm_attach(std::uint64_t addr) noexcept {
        const auto it = sysv_shm_attachments_.find(addr);
        if (it == sysv_shm_attachments_.end()) return std::nullopt;
        const auto att = it->second;
        sysv_shm_attachments_.erase(it);
        return att;
    }
    [[nodiscard]] const std::unordered_map<std::uint64_t, SysvShmAttachment>& sysv_shm_attachments() const noexcept {
        return sysv_shm_attachments_;
    }
    [[nodiscard]] GuestPsynchState& psynch() noexcept { return psynch_; }
    [[nodiscard]] GuestAioState& aio() noexcept { return aio_; }
    [[nodiscard]] const GuestAioState& aio() const noexcept { return aio_; }
    void wake_aio_suspend_waiters(std::uint64_t aiocbp) noexcept;
    [[nodiscard]] std::uint32_t begin_psynch_wait(const MachWaitContinuation& continuation) noexcept;
    [[nodiscard]] bool wake_psynch_waiter(MachThreadIdentity thread, std::uint32_t retval) noexcept;
    [[nodiscard]] std::uint32_t abort_psynch_wait(const MachWaitContinuation& continuation,
                                                  std::uint32_t error, bool discarding) noexcept;
    void poll_io_waits(DarwinHostServices* host, std::uint64_t now_nanoseconds) noexcept;
    [[nodiscard]] bool has_active_io_wait() const noexcept;
    [[nodiscard]] bool has_host_socket_io_wait() const noexcept;
    [[nodiscard]] bool wake_signal_waiters(std::uint32_t signum, std::optional<std::uint64_t> target_thread_id,
                                           bool& consumed_by_sigwait) noexcept;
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
    struct EventlinkWaitResult {
        std::uint32_t kr{};
        std::uint64_t count{};
        bool blocked{};
    };
    [[nodiscard]] std::optional<std::pair<std::uint32_t, std::uint32_t>> create_eventlink_pair();
    [[nodiscard]] bool is_eventlink_port(std::uint32_t port) const noexcept {
        return eventlinks_.find(port) != eventlinks_.end();
    }
    [[nodiscard]] bool is_voucher_port(std::uint32_t port) const noexcept {
        const auto it = local_ports_.find(port);
        return it != local_ports_.end() && it->second.kind == PortKind::task_voucher && it->second.refs > 0U;
    }
    [[nodiscard]] std::uint32_t destroy_eventlink(std::uint32_t port) noexcept;
    [[nodiscard]] bool release_eventlink(std::uint32_t port) noexcept;
    [[nodiscard]] std::uint32_t associate_eventlink(std::uint32_t port, std::uint32_t thread_port, std::uint32_t option) noexcept;
    [[nodiscard]] std::uint32_t disassociate_eventlink(std::uint32_t port, std::uint32_t option) noexcept;
    [[nodiscard]] std::uint32_t signal_eventlink(std::uint32_t port) noexcept;
    [[nodiscard]] EventlinkWaitResult wait_eventlink(
        std::uint32_t port, bool also_signal, std::uint64_t wait_count,
        std::uint64_t deadline, std::uint32_t clock_id, std::uint32_t option,
        MachThreadIdentity caller, bool cooperative, std::uint64_t resume_pc, std::uint64_t now_ns) noexcept;
    [[nodiscard]] std::uint32_t begin_deadline_wait(const MachWaitContinuation& continuation) noexcept;
    [[nodiscard]] std::uint32_t begin_user_lock_wait(const MachWaitContinuation& continuation) noexcept;
    [[nodiscard]] std::uint32_t wake_user_lock(std::uint64_t address, std::uint32_t operation,
        MachThreadIdentity caller, std::uint32_t target) noexcept;
    [[nodiscard]] std::uint32_t begin_workloop_sync_wait(const MachWaitContinuation& continuation) noexcept;
    void wake_workloop_sync(std::uint64_t workloop, std::uint64_t ident, bool record_prewake) noexcept;
    [[nodiscard]] std::uint32_t begin_receive_wait(const MachWaitContinuation& continuation) noexcept;
    [[nodiscard]] std::uint32_t begin_send_wait(const MachWaitContinuation& continuation,
        std::uint32_t destination, MachMessageSend send, GuestAddressSpace* memory = nullptr) noexcept;
    [[nodiscard]] const MachWaitContinuation* wait_continuation(MachThreadIdentity thread) const noexcept;
    [[nodiscard]] std::optional<MachWaitContinuation> take_wait_completion(
        MachThreadIdentity thread, GuestAddressSpace* memory = nullptr);
    [[nodiscard]] bool discard_wait(MachThreadIdentity thread) noexcept;
    [[nodiscard]] bool interrupt_wait(MachThreadIdentity thread) noexcept;
    [[nodiscard]] std::optional<std::uint64_t> next_wait_deadline() const noexcept;
    [[nodiscard]] std::uint32_t create_timer();
    [[nodiscard]] std::uint32_t timer_status(std::uint32_t port) const noexcept;
    [[nodiscard]] std::uint32_t set_timer(std::uint32_t port, std::optional<std::uint64_t> deadline,
                                         std::uint64_t& previous) noexcept;
    [[nodiscard]] std::optional<std::uint64_t> next_timer_deadline() const noexcept;
    void expire_waits(std::uint64_t now) noexcept;

    // Compatibility names from the semaphore-only continuation API.
    [[nodiscard]] const MachWaitContinuation* semaphore_continuation(MachThreadIdentity thread) const noexcept { return wait_continuation(thread); }
    [[nodiscard]] std::optional<MachWaitContinuation> take_semaphore_completion(MachThreadIdentity thread) noexcept { return take_wait_completion(thread); }
    [[nodiscard]] bool discard_semaphore_wait(MachThreadIdentity thread) noexcept { return discard_wait(thread); }
    [[nodiscard]] bool interrupt_semaphore_wait(MachThreadIdentity thread) noexcept { return interrupt_wait(thread); }
    [[nodiscard]] std::optional<std::uint64_t> next_semaphore_deadline() const noexcept { return next_wait_deadline(); }
    void expire_semaphore_waits(std::uint64_t now) noexcept { expire_waits(now); }
    [[nodiscard]] MachPortResult allocate_port(std::uint32_t right,
        std::uint32_t queue_limit = kMachPortDefaultQueueLimit, bool insert_send = false,
        std::uint64_t context = 0, std::uint32_t options = 0,
        std::optional<std::uint32_t> requested_name = std::nullopt);
    [[nodiscard]] MachPortResult port_type(std::uint32_t name) const noexcept;
    [[nodiscard]] std::uint32_t assert_port_guard(std::uint32_t name, std::uint64_t guard) const noexcept;
    [[nodiscard]] std::uint32_t set_port_importance(std::uint32_t name, bool temporary_owner) noexcept;
    [[nodiscard]] MachPortResult service_port_throttled(std::uint32_t name) const noexcept;
    [[nodiscard]] std::uint32_t set_service_port_throttled(std::uint32_t name, bool throttled) noexcept;
    [[nodiscard]] MachPortResult port_kobject_type(std::uint32_t name) const noexcept;
    [[nodiscard]] std::uint32_t register_task_ports(std::uint32_t reply_port,
        const std::array<std::uint32_t, 3>& names, std::vector<std::byte> reply);
    [[nodiscard]] bool enqueue_registered_ports(std::uint32_t reply_port, std::vector<std::byte> reply);
    [[nodiscard]] MachPortResult port_refs(std::uint32_t name, std::uint32_t right) const noexcept;
    [[nodiscard]] std::uint32_t mod_port_refs(std::uint32_t name, std::uint32_t right, std::int32_t delta) noexcept;
    [[nodiscard]] std::uint32_t insert_port_right(std::uint32_t name, std::uint32_t source, std::uint32_t disposition) noexcept;
    [[nodiscard]] std::uint32_t enqueue_extracted_right(std::uint32_t reply_port, std::uint32_t name,
        std::uint32_t disposition, std::vector<std::byte> reply);
    [[nodiscard]] std::uint32_t move_port_member(std::uint32_t member, std::uint32_t set);
    [[nodiscard]] std::uint32_t insert_port_member(std::uint32_t member, std::uint32_t set);
    [[nodiscard]] std::uint32_t extract_port_member(std::uint32_t member, std::uint32_t set) noexcept;
    [[nodiscard]] std::uint32_t port_set_members(std::uint32_t set, std::vector<std::byte>& names) const;
    void snapshot_port_names(std::vector<std::byte>& names, std::vector<std::byte>& types) const;
    [[nodiscard]] MachPortSpaceBasicInfo snapshot_port_space(std::vector<std::byte>& table) const;
    [[nodiscard]] std::uint32_t port_receive_status(std::uint32_t name, MachPortReceiveStatus& status) const noexcept;
    [[nodiscard]] std::uint32_t set_port_make_send_count(std::uint32_t name, std::uint32_t count) noexcept;
    [[nodiscard]] std::uint32_t set_port_sequence(std::uint32_t name, std::uint32_t sequence) noexcept;
    [[nodiscard]] std::uint32_t get_port_context(std::uint32_t name, std::uint64_t& value) const noexcept;
    [[nodiscard]] std::uint32_t set_port_context(std::uint32_t name, std::uint64_t value) noexcept;
    [[nodiscard]] MachPortResult port_queue_limit(std::uint32_t name) const noexcept;
    [[nodiscard]] std::uint32_t set_port_queue_limit(std::uint32_t name, std::uint32_t limit) noexcept;
    [[nodiscard]] MachPortPeekResult peek_port_message(std::uint32_t name, std::uint32_t sequence) const noexcept;
    [[nodiscard]] std::uint32_t port_destroy_status(std::uint32_t name) const noexcept;
    [[nodiscard]] std::uint32_t request_port_destroyed(std::uint32_t name, std::uint32_t notify,
        GuestAddressSpace& memory, std::uint64_t previous);
    [[nodiscard]] std::uint32_t request_no_senders(std::uint32_t name, std::uint32_t sync, std::uint32_t notify,
        GuestAddressSpace& memory, std::uint64_t previous);
    [[nodiscard]] std::uint32_t request_dead_name(std::uint32_t name, std::uint32_t msgid, std::uint32_t sync,
        std::uint32_t notify, std::uint32_t notify_poly, std::uint32_t& previous_out);
    [[nodiscard]] std::uint32_t destroy_port(std::uint32_t name) noexcept;
    [[nodiscard]] std::uint32_t destruct_port(std::uint32_t name, std::int32_t send_delta, std::uint64_t guard = 0) noexcept;
    [[nodiscard]] std::uint32_t guard_port(std::uint32_t name, std::uint64_t guard, bool strict) noexcept;
    [[nodiscard]] std::uint32_t unguard_port(std::uint32_t name, std::uint64_t guard) noexcept;
    [[nodiscard]] std::uint32_t swap_port_guard(std::uint32_t name, std::uint64_t old_guard, std::uint64_t new_guard) noexcept;
    [[nodiscard]] MachPortResult port_send_rights(std::uint32_t name) const noexcept;
    [[nodiscard]] std::uint32_t port_dnrequest_info(std::uint32_t name, std::uint32_t& total, std::uint32_t& used) const noexcept;
    [[nodiscard]] MachPortSpaceBasicInfo port_space_basic_info() const noexcept;
    [[nodiscard]] std::uint32_t deallocate_port(std::uint32_t name) noexcept;
    struct HostMachRequest {
        std::uint32_t destination_port{};
        std::uint32_t reply_port{};
        std::uint32_t message_id{};
        bool complex{};
        std::span<const std::byte> bytes{};
        std::span<const MachMessageOolMemory> out_of_line_memory{};
        GuestAddressSpace* address_space{};
        std::uint64_t now_nanoseconds{};
    };
    using HostMachServiceHandler = std::function<std::uint32_t(MachContext&, const HostMachRequest&)>;
    using HostIokitTrapHandler = std::function<std::uint32_t(
        MachContext&, GuestAddressSpace&, std::uint32_t, std::uint32_t, std::span<const std::uint64_t, 6>)>;

    void set_bootstrap_port(std::uint32_t port) noexcept { bootstrap_port_ = port; }
    [[nodiscard]] std::uint32_t bootstrap_port() const noexcept { return bootstrap_port_; }
    [[nodiscard]] std::optional<std::uint32_t> task_special_port(std::uint32_t which) const noexcept {
        if (which == 0U || which > 10U) return std::nullopt;
        if (const auto it = task_special_ports_.find(which); it != task_special_ports_.end()) {
            return it->second;
        }
        switch (which) {
        case 1U: return task_self_port_; // TASK_KERNEL_PORT
        case 2U: return host_self_port_; // TASK_HOST_PORT
        case 3U: return task_self_port_; // TASK_NAME_PORT
        case 4U: return bootstrap_port_; // TASK_BOOTSTRAP_PORT
        default: return 0U;
        }
    }
    [[nodiscard]] bool set_task_special_port(std::uint32_t which, std::uint32_t port) {
        if (which == 0U || which > 10U) return false;
        if (which == 4U) bootstrap_port_ = port;
        task_special_ports_[which] = port;
        return true;
    }
    [[nodiscard]] std::uint32_t task_category_role() const noexcept { return task_category_role_; }
    void set_task_category_role(std::uint32_t role) noexcept { task_category_role_ = role; }
    [[nodiscard]] std::array<std::uint32_t, 2> task_base_qos() const noexcept { return task_base_qos_; }
    void set_task_base_qos(std::array<std::uint32_t, 2> qos) noexcept { task_base_qos_ = qos; }
    [[nodiscard]] std::array<std::uint32_t, 2> task_override_qos() const noexcept { return task_override_qos_; }
    void set_task_override_qos(std::array<std::uint32_t, 2> qos) noexcept { task_override_qos_ = qos; }
    [[nodiscard]] const std::array<std::uint32_t, 16>& task_suppression_policy() const noexcept { return task_suppression_policy_; }
    void set_task_suppression_policy(const std::array<std::uint32_t, 16>& pol) noexcept { task_suppression_policy_ = pol; }
    [[nodiscard]] std::uint32_t task_suspend_count() const noexcept { return task_suspend_count_; }
    void increment_task_suspend_count() noexcept { ++task_suspend_count_; }
    [[nodiscard]] bool decrement_task_suspend_count() noexcept {
        if (task_suspend_count_ == 0U) return false;
        --task_suspend_count_;
        return true;
    }
    [[nodiscard]] std::int32_t task_phys_footprint_limit_mb() const noexcept { return task_phys_footprint_limit_mb_; }
    [[nodiscard]] std::int32_t set_task_phys_footprint_limit_mb(std::int32_t new_limit_mb) noexcept {
        const std::int32_t old = task_phys_footprint_limit_mb_;
        task_phys_footprint_limit_mb_ = new_limit_mb;
        return old;
    }
    [[nodiscard]] std::uint32_t task_exc_guard_behavior() const noexcept { return task_exc_guard_behavior_; }
    void set_task_exc_guard_behavior(std::uint32_t behavior) noexcept { task_exc_guard_behavior_ = behavior; }
    [[nodiscard]] std::uint32_t task_mach_voucher() const noexcept { return task_mach_voucher_; }
    void set_task_mach_voucher(std::uint32_t voucher) noexcept { task_mach_voucher_ = voucher; }
    [[nodiscard]] std::uint32_t thread_mach_voucher(std::uint32_t thread_port) const noexcept {
        const auto it = thread_mach_vouchers_.find(thread_port);
        return it != thread_mach_vouchers_.end() ? it->second : 0U;
    }
    void set_thread_mach_voucher(std::uint32_t thread_port, std::uint32_t voucher) {
        if (voucher == 0U) thread_mach_vouchers_.erase(thread_port);
        else thread_mach_vouchers_[thread_port] = voucher;
    }
    void retain_voucher_send_right(std::uint32_t name) noexcept;
    [[nodiscard]] std::optional<std::uint32_t> create_task_suspend_token();
    [[nodiscard]] bool is_task_suspend_token_port(std::uint32_t port) const noexcept {
        return task_suspend_tokens_.find(port) != task_suspend_tokens_.end();
    }
    [[nodiscard]] bool consume_task_suspend_token(std::uint32_t port) noexcept;
    [[nodiscard]] bool release_task_suspend_token(std::uint32_t port) noexcept {
        return consume_task_suspend_token(port);
    }
    [[nodiscard]] std::optional<std::uint32_t> create_task_identity_token();
    [[nodiscard]] bool is_task_identity_token_port(std::uint32_t port) const noexcept {
        return task_identity_tokens_.find(port) != task_identity_tokens_.end();
    }
    [[nodiscard]] bool release_task_identity_token(std::uint32_t port) noexcept {
        return task_identity_tokens_.erase(port) > 0U;
    }
    [[nodiscard]] const std::unordered_map<std::uint64_t, std::uint32_t>& purgable_states() const noexcept {
        return purgable_states_;
    }
    [[nodiscard]] bool deny_attach() const noexcept { return deny_attach_; }
    void set_deny_attach(bool v) noexcept { deny_attach_ = v; }
    [[nodiscard]] bool privexec() const noexcept { return privexec_; }
    void set_privexec(bool v) noexcept { privexec_ = v; }
    [[nodiscard]] std::int32_t fd_owner(std::int32_t fd) const noexcept {
        const auto it = fd_owners_.find(fd);
        return it != fd_owners_.end() ? it->second : 0;
    }
    void set_fd_owner(std::int32_t fd, std::int32_t owner) {
        if (owner == 0) fd_owners_.erase(fd);
        else fd_owners_[fd] = owner;
    }
    void set_io_main_port(std::uint32_t port) noexcept { io_main_port_ = port; }
    [[nodiscard]] std::uint32_t io_main_port() const noexcept { return io_main_port_; }
    void set_csr_active_config(std::uint32_t config) noexcept { csr_active_config_ = config; }
    [[nodiscard]] std::uint32_t csr_active_config() const noexcept { return csr_active_config_; }
    void set_iokit_state(std::shared_ptr<void> state) noexcept { iokit_state_ = std::move(state); }
    [[nodiscard]] const std::shared_ptr<void>& iokit_state() const noexcept { return iokit_state_; }
    [[nodiscard]] std::uint32_t register_host_service(std::string name, HostMachServiceHandler handler);
    [[nodiscard]] std::uint32_t register_host_service_at(std::uint32_t port, std::string name, HostMachServiceHandler handler);
    [[nodiscard]] bool adopt_host_service_port(std::uint32_t port, HostMachServiceHandler handler);
    void unregister_host_service(std::uint32_t port) noexcept;
    [[nodiscard]] std::optional<std::uint32_t> lookup_host_service(std::string_view name) const noexcept;
    // Guest-hosted launchd bootstrap service registry (bootstrap_register2,
    // bootstrap_check_in, xpc_connection_create_mach_service listener, NSXPCListener).
    [[nodiscard]] bool register_guest_bootstrap_service(std::string name, std::uint32_t port);
    [[nodiscard]] std::optional<std::uint32_t> checkin_guest_bootstrap_service(std::string name);
    [[nodiscard]] std::optional<std::uint32_t> lookup_bootstrap_service(std::string_view name) noexcept;
    [[nodiscard]] bool is_bootstrap_service_port(std::uint32_t port) const noexcept;
    void set_port_connection_service(std::uint32_t port, std::uint32_t service_port) noexcept;
    [[nodiscard]] bool is_connection_for_service(std::uint32_t connection_port, std::uint32_t service_port) const noexcept;
    [[nodiscard]] bool is_host_service_port(std::uint32_t port) const noexcept;
    [[nodiscard]] std::uint32_t dispatch_host_service(const HostMachRequest& request);
    void set_iokit_trap_handler(HostIokitTrapHandler handler) { iokit_trap_handler_ = std::move(handler); }
    [[nodiscard]] std::uint32_t dispatch_iokit_trap(
        GuestAddressSpace& memory, std::uint32_t port, std::uint32_t index,
        std::span<const std::uint64_t, 6> args);
    struct GuestMemoryEntry {
        std::uint64_t address{};
        std::uint64_t size{};
        std::shared_ptr<MemoryBacking> backing{};
        std::uint64_t backing_offset{};
        std::uint32_t max_permission{kMachVmProtRead | kMachVmProtWrite};
    };
    struct GuestIoSurfaceEntry {
        std::uint32_t surface_id{};
        std::uint64_t guest_address{};
        std::uint32_t width{};
        std::uint32_t height{};
        std::uint32_t bytes_per_row{};
        std::uint32_t pixel_format{};
    };
    [[nodiscard]] std::uint32_t register_host_memory_entry(std::vector<std::byte> bytes);
    [[nodiscard]] const std::vector<std::byte>* host_memory_entry(std::uint32_t port) const noexcept;
    void record_host_memory_mapping(std::uint32_t port, std::uint64_t guest_address) {
        if (port != 0U && guest_address != 0U) host_memory_mapped_addresses_[port] = guest_address;
    }
    [[nodiscard]] std::uint64_t host_memory_mapped_address(std::uint32_t port) const noexcept {
        const auto it = host_memory_mapped_addresses_.find(port);
        return it != host_memory_mapped_addresses_.end() ? it->second : 0U;
    }
    [[nodiscard]] std::uint32_t register_guest_memory_entry(
        std::uint64_t guest_address, std::uint64_t size, std::shared_ptr<MemoryBacking> backing = {},
        std::uint64_t backing_offset = 0U,
        std::uint32_t max_permission = kMachVmProtRead | kMachVmProtWrite);
    [[nodiscard]] std::optional<GuestMemoryEntry> guest_memory_entry(std::uint32_t port) const noexcept;
    void register_guest_iosurface(GuestIoSurfaceEntry entry) {
        guest_iosurfaces_[entry.surface_id] = entry;
    }
    void register_guest_iosurface_port(std::uint32_t port, std::uint32_t surface_id) {
        guest_iosurface_ports_[port] = surface_id;
    }
    using IoSurfacePresentCallback = std::function<void(GuestAddressSpace&, std::uint32_t)>;
    void set_on_iosurface_presented(IoSurfacePresentCallback cb) {
        on_iosurface_presented_ = std::move(cb);
    }
    void record_presented_iosurface(GuestAddressSpace& address_space, std::uint32_t surface_id) {
        if (surface_id == 0U) return;
        std::erase(presented_iosurfaces_, surface_id);
        presented_iosurfaces_.push_back(surface_id);
        if (presented_iosurfaces_.size() > 16U) {
            presented_iosurfaces_.erase(presented_iosurfaces_.begin());
        }
        if (on_iosurface_presented_) {
            on_iosurface_presented_(address_space, surface_id);
        }
    }
    [[nodiscard]] const std::vector<std::uint32_t>& presented_iosurfaces() const noexcept {
        return presented_iosurfaces_;
    }
    [[nodiscard]] std::optional<GuestIoSurfaceEntry> guest_iosurface(std::uint32_t surface_id) const noexcept {
        if (const auto it = guest_iosurfaces_.find(surface_id); it != guest_iosurfaces_.end()) {
            return it->second;
        }
        return std::nullopt;
    }
    [[nodiscard]] std::optional<GuestIoSurfaceEntry> guest_iosurface_for_port(std::uint32_t port) const noexcept {
        if (const auto pit = guest_iosurface_ports_.find(port); pit != guest_iosurface_ports_.end()) {
            return guest_iosurface(pit->second);
        }
        return std::nullopt;
    }
    [[nodiscard]] bool enqueue_host_reply(std::uint32_t reply_port, std::vector<std::byte> reply,
        std::optional<std::uint32_t> host_sender_pid = std::nullopt);
    void schedule_host_reply(std::uint32_t reply_port, std::uint64_t deadline_nanoseconds,
        std::vector<std::byte> reply);
    void cancel_scheduled_host_replies(std::uint32_t reply_port) noexcept;

    // Mach exception ports (task-wide and per-thread) and thread-to-thread exception delivery.
    struct ExceptionPortSnapshot {
        std::uint32_t mask{};
        std::uint32_t port{};
        std::uint32_t behavior{};
        std::uint32_t flavor{};
    };
    void set_exception_ports(std::optional<std::uint32_t> thread_port,
                             std::uint32_t exception_mask, std::uint32_t port,
                             std::uint32_t behavior, std::uint32_t flavor);
    [[nodiscard]] std::vector<ExceptionPortSnapshot> get_exception_ports(
        std::optional<std::uint32_t> thread_port, std::uint32_t exception_mask) const;
    [[nodiscard]] std::optional<GuestExceptionHandler> find_exception_handler(
        std::uint32_t thread_port, std::uint32_t exception_type) const noexcept;
    [[nodiscard]] bool has_other_live_thread(MachThreadIdentity thread) const noexcept;
    [[nodiscard]] bool begin_exception_delivery(
        const CpuState& faulting_state,
        MachThreadIdentity thread,
        std::uint32_t exception_type,
        std::uint64_t code0,
        std::uint64_t code1,
        bool is_memory_fault,
        VmError vm_error,
        std::uint32_t fallback_signum,
        std::uint32_t fallback_si_code,
        std::uint32_t fallback_esr,
        std::uint64_t fallback_addr,
        std::uint64_t fallback_pc);
    [[nodiscard]] bool is_exception_reply_port(std::uint32_t port) const noexcept;
    [[nodiscard]] std::uint32_t complete_exception_reply(
        std::uint32_t reply_port, std::span<const std::byte> message) noexcept;

    [[nodiscard]] std::uint32_t send_local_message(std::vector<std::byte> message, bool nonblocking);
    // Leaves the input intact and reports the endpoint when a send can wait for space.
    [[nodiscard]] std::uint32_t send_local_message(MachMessageSend& send, bool nonblocking,
        std::uint32_t& blocked_destination, GuestAddressSpace* memory = nullptr);
    struct PendingMessage {
        std::uint32_t member;
        std::size_t size;
        std::size_t auxiliary_size;
    };
    [[nodiscard]] std::optional<PendingMessage> pending_message(std::uint32_t name) const noexcept;
    [[nodiscard]] std::uint32_t receive_message(std::uint32_t name, GuestAddressSpace& memory,
        std::uint64_t address, std::uint64_t capacity, std::uint32_t options = 0, bool minimum_trailer = false);
    [[nodiscard]] std::uint32_t receive_message(std::uint32_t name, GuestAddressSpace& memory,
        const MachMessageReceiveBuffers& buffers, std::uint32_t options, bool minimum_trailer);
    // Host-managed legacy helper uses the transport's hard queue-depth cap.
    [[nodiscard]] std::optional<std::uint32_t> allocate_reply_port();
    [[nodiscard]] bool rollback_reply_port_allocation(std::uint32_t port) noexcept;
    [[nodiscard]] bool is_receive_port(std::uint32_t port) const noexcept;
    [[nodiscard]] std::uint32_t bind_special_reply_port(MachThreadIdentity thread);
    [[nodiscard]] bool is_special_reply_port(std::uint32_t name) const noexcept;
    [[nodiscard]] bool owns_special_reply_port(std::uint32_t name, MachThreadIdentity thread) const noexcept;
    [[nodiscard]] std::uint32_t create_task_voucher(GuestAddressSpace& memory, std::uint64_t output);
    [[nodiscard]] std::uint32_t task_voucher_name() const noexcept;
    [[nodiscard]] bool is_local_message_destination(std::uint32_t port) const noexcept;
    [[nodiscard]] bool is_port_set(std::uint32_t port) const noexcept;
    [[nodiscard]] bool enqueue_message(std::uint32_t port, std::vector<std::byte> message);
    // Stage the reply before a fixed remap can replace an existing reservation.
    [[nodiscard]] bool enqueue_remap_reply(std::uint32_t port, std::vector<std::byte> reply,
        GuestAddressSpace& memory, GuestAddressSpace&& prepared, std::uint64_t address, std::uint64_t size);
    [[nodiscard]] bool enqueue_ool_reply(std::uint32_t port, std::vector<std::byte> message,
        std::vector<MachMessageOolMemory> arrays);
    [[nodiscard]] bool enqueue_ool_ports_reply(std::uint32_t port, std::vector<std::byte> message,
        std::size_t descriptor_offset, std::uint32_t disposition, std::vector<std::uint32_t> targets);
    [[nodiscard]] const std::vector<std::byte>* peek_message(std::uint32_t port) const noexcept;
    [[nodiscard]] bool pop_message(std::uint32_t port) noexcept;
    [[nodiscard]] std::size_t queued_message_count(std::uint32_t port) const noexcept;

private:
    mutable std::optional<PthreadRegistrationPreflight> pthread_registration_preflight_{};
    std::optional<PthreadRegistrationPreflight> pthread_registration_{};
    GuestWorkqueue workqueue_{};
    GuestSignalState signals_{};
    GuestPsynchState psynch_{};
    GuestAioState aio_{};
    std::uint32_t process_id_{};
    std::uint32_t parent_process_id_{1U};
    std::uint32_t pgid_{};
    std::uint32_t sid_{};
    std::array<std::uint8_t, 16> executable_uuid_{};
    std::string executable_path_{};
    std::vector<std::string> executable_arguments_{};
    std::vector<std::string> executable_environment_{};
    std::uint32_t umask_{0022U};
    std::uint64_t slice_instructions_{};
    std::uint32_t user_faults_{};
    bool process_freezable_{true};
    std::array<std::byte, 24> cpu_usage_policy_{};
    std::int32_t process_priority_{0};
    std::unordered_map<std::uint64_t, std::string> thread_names_;
    std::unordered_map<std::uint64_t, ThreadCancelState> thread_cancel_;
    std::unordered_map<std::uint64_t, std::int32_t> process_iopolicies_;
    std::unordered_map<std::uint64_t, std::unordered_map<std::int32_t, std::int32_t>> thread_iopolicies_;
    std::unordered_map<std::uint64_t, std::uint32_t> purgable_states_{};
    std::uint32_t task_self_port_{kDefaultTaskSelfPort};
    std::uint32_t thread_self_port_{kDefaultThreadSelfPort};
    std::uint64_t thread_id_{kSyntheticMainThreadId};
    std::uint32_t host_self_port_{kDefaultHostSelfPort};
    std::uint32_t host_self_send_refs_{0};
    std::uint32_t bootstrap_port_{0};
    std::unordered_map<std::uint32_t, std::uint32_t> task_special_ports_;
    std::uint32_t task_category_role_{0};
    std::array<std::uint32_t, 2> task_base_qos_{};
    std::array<std::uint32_t, 2> task_override_qos_{};
    std::array<std::uint32_t, 16> task_suppression_policy_{};
    std::uint32_t task_suspend_count_{0};
    std::int32_t task_phys_footprint_limit_mb_{-1};
    std::uint32_t task_exc_guard_behavior_{0};
    std::uint32_t task_mach_voucher_{0};
    std::unordered_map<std::uint32_t, std::uint32_t> thread_mach_vouchers_;
    std::unordered_set<std::uint32_t> task_suspend_tokens_;
    std::uint32_t next_task_suspend_token_port_{kFirstTaskSuspendTokenPort};
    std::unordered_set<std::uint32_t> task_identity_tokens_;
    std::uint32_t next_task_identity_token_port_{kFirstTaskIdentityTokenPort};
    bool deny_attach_{false};
    bool privexec_{false};
    std::unordered_map<std::int32_t, std::int32_t> fd_owners_;
    std::uint32_t io_main_port_{0};
    std::uint32_t csr_active_config_{0};
    std::shared_ptr<void> iokit_state_{};
    HostIokitTrapHandler iokit_trap_handler_{};
    struct HostServiceEntry {
        std::string name;
        HostMachServiceHandler handler;
        std::uint32_t send_refs{1};
    };
    std::unordered_map<std::uint32_t, HostServiceEntry> host_services_;
    std::unordered_map<std::string, std::uint32_t> host_service_names_;
    std::unordered_map<std::string, std::uint32_t> guest_bootstrap_services_;
    std::unordered_map<std::uint32_t, std::vector<std::byte>> host_memory_entries_;
    std::unordered_map<std::uint32_t, std::uint64_t> host_memory_mapped_addresses_;
    std::unordered_map<std::uint32_t, GuestMemoryEntry> guest_memory_entries_;
    std::unordered_map<std::uint32_t, GuestIoSurfaceEntry> guest_iosurfaces_;
    std::unordered_map<std::uint32_t, std::uint32_t> guest_iosurface_ports_;
    std::vector<std::uint32_t> presented_iosurfaces_;
    IoSurfacePresentCallback on_iosurface_presented_;
    struct ScheduledHostReply {
        std::uint32_t reply_port{};
        std::uint64_t deadline_nanoseconds{};
        std::vector<std::byte> message;
    };
    std::vector<ScheduledHostReply> scheduled_host_replies_;
    std::uint32_t next_host_service_port_{kFirstHostServicePort};
    std::array<GuestExceptionHandler, 16> task_exception_handlers_{};
    std::unordered_map<std::uint32_t, std::array<GuestExceptionHandler, 16>> thread_exception_handlers_;
    std::unordered_map<std::uint32_t, MachThreadIdentity> pending_exception_replies_;
    std::uint32_t next_exception_reply_port_{kFirstExceptionReplyPort};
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
    struct EventlinkEndpoint {
        std::uint32_t port{};
        std::uint64_t sync_counter{};
        std::uint64_t wait_counter{std::numeric_limits<std::uint64_t>::max()};
        // nullopt = unassociated, 0 = ASSOCIATE_ON_WAIT (wild), >0 = specific thread_id
        std::optional<std::uint64_t> associated_thread{};
    };
    struct EventlinkPairState {
        std::array<EventlinkEndpoint, 2> endpoints{};
        bool active{true};
    };
    struct EventlinkPortEntry {
        std::shared_ptr<EventlinkPairState> pair;
        std::size_t side{};
        std::uint32_t refs{1U};
    };
    std::unordered_map<std::uint32_t, EventlinkPortEntry> eventlinks_;
    std::uint64_t next_eventlink_port_{kFirstEventlinkPort};
    void wake_eventlink_waiters(std::uint32_t endpoint_port, std::uint32_t kr, std::uint64_t out_count, bool all) noexcept;
    struct WaitRecord {
        MachWaitContinuation continuation;
        std::uint64_t sequence{};
        std::uint32_t send_destination{};
        MachMessageSend send{};
        GuestAddressSpace* memory{};
        std::uint32_t lock_owner{};
    };
    std::array<std::optional<WaitRecord>, kMaxGuestThreads> waits_{};
    std::array<IntervalTimerState, 3> interval_timers_{};
    std::uint64_t next_wait_sequence_{1};
    [[nodiscard]] std::uint32_t register_wait(MachWaitContinuation continuation,
        std::uint32_t destination = 0, MachMessageSend send = {}, GuestAddressSpace* memory = nullptr) noexcept;
    [[nodiscard]] bool has_semaphore_waiters(std::uint32_t port) const noexcept;
    [[nodiscard]] WaitRecord* select_semaphore_waiter(std::uint32_t port, std::optional<std::uint32_t> thread = std::nullopt) noexcept;
    void collect_orphan_semaphores() noexcept;
    std::uint32_t next_reply_port_{kFirstReplyPort};
    // Bound *simultaneously* active workers, not lifetime thread creations.
    // The monotonic serial is intentionally separate from reclaimed slots.
    std::uint64_t next_worker_serial_{};
    std::array<std::optional<MachThreadIdentity>, kMaxGuestThreads - 1U>
        active_worker_threads_{};
    GuestThreadInspector* thread_inspector_{nullptr};
    std::unordered_map<std::uint32_t, std::uint32_t> thread_suspend_counts_;
    std::unordered_map<std::uint32_t, bool> retired_thread_ports_;
    std::unordered_map<std::uint64_t, SysvShmAttachment> sysv_shm_attachments_;
    struct QueuedMessage {
        struct ReplyRight {
            std::uint32_t target{};
            std::uint32_t type{};
            std::size_t offset{8};
            std::shared_ptr<void> fileport_object{};
        };
        std::vector<std::byte> bytes;
        std::optional<std::uint32_t> clock_grant;
        std::optional<std::uint32_t> semaphore_grant{};
        std::optional<ReplyRight> reply_grant{};
        bool guest_sender{};
        std::vector<std::byte> auxiliary{};
        std::vector<ReplyRight> port_grants{};
        std::vector<MachMessageOolMemory> out_of_line_memory{};
        struct OolPortGrant {
            std::size_t address_offset{};
            std::uint32_t disposition{};
            std::vector<std::uint32_t> targets;
        };
        std::vector<OolPortGrant> out_of_line_ports{};
        std::uint32_t receive_grant{}; // one in-transit receive right
        bool task_voucher{};
        bool timer_expiration{};
        std::optional<std::uint32_t> host_sender_pid{};
    };
    enum class PortKind { receive, send_once, dead_name, port_set, reserved_send_once, task_voucher, fileport };
    struct LocalPort {
        PortKind kind{PortKind::receive};
        std::uint32_t refs{}; // Send urefs on receive entries; one on send-once entries.
        // Receive target for send-once; last successfully received member for sets.
        std::uint32_t target{};
        std::shared_ptr<void> fileport_object{};
        std::uint32_t queue_limit{kMachPortDefaultQueueLimit};
        std::deque<QueuedMessage> messages;
        std::vector<std::uint32_t> member_sets;
        bool receive_reserved{};
        std::uint32_t receive_sequence{};
        std::uint32_t make_send_count{};
        std::uint64_t context{};
        std::optional<std::uint64_t> guard;
        std::uint32_t options{};
        std::uint32_t connection_service_port{};
        bool service_throttled{};
        std::uint32_t destroyed_notify{};
        std::uint32_t no_senders_notify{};
        std::uint32_t dead_name_notify{};
        bool awaiting_sender{};
        bool receive_in_transit{};
        std::optional<MachThreadIdentity> special_reply_owner;
        bool timer{};
        std::optional<std::uint64_t> timer_deadline;
    };
    std::unordered_map<std::uint32_t, LocalPort> local_ports_;
    // Explicit names reserve an XNU index; never recycle a published generation
    // while queued guest messages can still identify the old port by name.
    std::unordered_map<std::uint32_t, std::uint64_t> named_generations_;
    std::array<QueuedMessage::ReplyRight, 3> registered_ports_{};
    template <class Visitor> void visit_port_names(Visitor&& visit) const;
    std::size_t port_set_memberships_{};
    [[nodiscard]] std::uint32_t port_membership_status(std::uint32_t member, std::uint32_t set) const noexcept;
    [[nodiscard]] std::uint32_t receive_right_status(std::uint32_t name) const noexcept;
    void offer_receive_message(std::uint32_t member, LocalPort& port) noexcept;
    void expire_timers(std::uint64_t now) noexcept;
    void offer_send_space(std::uint32_t name, LocalPort& port) noexcept;
    void close_receive_waits(std::uint32_t name) noexcept;
    void release_receive_message(std::uint32_t member) noexcept;
    [[nodiscard]] std::uint32_t deliver_message(std::uint32_t member, std::uint32_t receive_name,
        GuestAddressSpace& memory, const MachMessageReceiveBuffers& buffers, std::uint32_t options, bool minimum_trailer);
    void drop_port_set(std::uint32_t name) noexcept;
    [[nodiscard]] std::optional<std::uint32_t> allocate_local_name(LocalPort port);
    void rollback_local_name(std::uint32_t name) noexcept;
    void drop_receive(std::uint32_t name, bool retain_dead_refs) noexcept;
    [[nodiscard]] bool live_endpoint(std::uint32_t name) const noexcept;
    void check_no_senders(std::uint32_t name) noexcept;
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
