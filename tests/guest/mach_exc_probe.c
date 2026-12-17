#include <stddef.h>
#include <stdint.h>

// Verify Darwin Mach exception port delivery (EXC_BAD_ACCESS ->
// mach_exception_raise_state_identity 2407) with real stock libSystem:
//   1. task_set_exception_ports / task_get_exception_ports / task_swap_exception_ports
//   2. PROT_NONE guard-page write fault -> exception thread calls mprotect(RW) and retries
//   3. Unmapped load trap -> exception thread rewrites ARM_THREAD_STATE64 PC & x0
//   4. KERN_FAILURE reply -> clean fallback to POSIX SIGSEGV handler via __sigtramp
extern uint32_t mach_task_self_;
extern int mach_port_allocate(uint32_t task, int right, uint32_t *name);
extern int mach_port_insert_right(uint32_t task, uint32_t name, uint32_t poly, uint32_t polyPoly);
extern int task_set_exception_ports(uint32_t task, uint32_t mask, uint32_t port, uint32_t behavior, int flavor);
extern int task_get_exception_ports(uint32_t task, uint32_t mask, uint32_t *masks, uint32_t *count,
                                    uint32_t *ports, uint32_t *behaviors, int *flavors);
extern int task_swap_exception_ports(uint32_t task, uint32_t mask, uint32_t new_port, uint32_t behavior,
                                     int flavor, uint32_t *masks, uint32_t *count, uint32_t *old_ports,
                                     uint32_t *old_behaviors, int *old_flavors);
extern int mach_msg(void *msg, uint32_t option, uint32_t send_size, uint32_t rcv_size,
                    uint32_t rcv_name, uint32_t timeout, uint32_t notify);
extern int pthread_create(void **thread, const void *attr, void *(*start)(void *), void *arg);
extern int pthread_join(void *thread, void **retval);
extern void *mmap(void *addr, size_t len, int prot, int flags, int fd, long long offset);
extern int mprotect(void *addr, size_t len, int prot);
extern int munmap(void *addr, size_t len);
extern int puts(const char *s);

struct darwin_sigaction {
    void *sa_handler;
    uint32_t sa_mask;
    int sa_flags;
};

struct darwin_siginfo {
    int si_signo;
    int si_errno;
    int si_code;
    int si_pid;
    uint32_t si_uid;
    int si_status;
    void *si_addr;
    uint64_t si_value;
    long si_band;
    uint64_t pad[7];
};

struct darwin_arm_exception_state64 {
    uint64_t far;
    uint32_t esr;
    uint32_t exception;
};

struct darwin_arm_thread_state64 {
    uint64_t x[29];
    uint64_t fp;
    uint64_t lr;
    uint64_t sp;
    uint64_t pc;
    uint32_t cpsr;
    uint32_t flags;
};

struct darwin_mcontext64 {
    struct darwin_arm_exception_state64 es;
    struct darwin_arm_thread_state64 ss;
};

struct darwin_ucontext64 {
    int uc_onstack;
    uint32_t uc_sigmask;
    uint64_t uc_stack[3];
    void *uc_link;
    uint64_t uc_mcsize;
    struct darwin_mcontext64 *uc_mcontext;
};

extern int sigaction(int sig, const struct darwin_sigaction *act, struct darwin_sigaction *oact);

typedef struct {
    uint32_t msgh_bits;
    uint32_t msgh_size;
    uint32_t msgh_remote_port;
    uint32_t msgh_local_port;
    uint32_t msgh_voucher_port;
    int32_t  msgh_id;
} mach_msg_header_t;

typedef struct {
    mach_msg_header_t hdr;
    uint32_t msgh_descriptor_count;
    uint32_t thread_port;
    uint32_t pad1;
    uint32_t type1;
    uint32_t task_port;
    uint32_t pad2;
    uint32_t type2;
    uint8_t  ndr[8];
    uint32_t exception;
    uint32_t codeCnt;
    uint64_t code[2];
    uint32_t flavor;
    uint32_t old_stateCnt;
    uint32_t old_state[68];
    uint8_t  trailer[64];
} __attribute__((packed)) exc_req_t;

typedef struct {
    mach_msg_header_t hdr;
    uint8_t  ndr[8];
    int32_t  RetCode;
    uint32_t flavor;
    uint32_t new_stateCnt;
    uint32_t new_state[68];
} __attribute__((packed)) exc_reply_t;

static uint32_t g_exc_port = 0;
static void *g_guard_page = 0;
static volatile int g_mach_events = 0;
static volatile int g_posix_fallback = 0;

static void segv_fallback_handler(int sig, struct darwin_siginfo *info, void *uctx_ptr) {
    struct darwin_ucontext64 *uc = (struct darwin_ucontext64 *)uctx_ptr;
    if (sig == 11 && info && uc && uc->uc_mcontext &&
        (uint64_t)info->si_addr == 0x55550000cafe0ULL) {
        g_posix_fallback = 1;
        uc->uc_mcontext->ss.x[0] = 0x5678ULL;
        uc->uc_mcontext->ss.pc += 4U;
    }
}

static void *exc_thread(void *arg) {
    (void)arg;
    for (int i = 0; i < 3; ++i) {
        exc_req_t req;
        int kr = mach_msg(&req, 2 /* MACH_RCV_MSG */, 0, sizeof(req), g_exc_port, 0, 0);
        if (kr != 0 || req.hdr.msgh_id != 2407 || req.exception != 1 || req.flavor != 6 || req.old_stateCnt != 68) {
            return (void *)1;
        }
        exc_reply_t rep;
        for (size_t k = 0; k < sizeof(rep); ++k) ((uint8_t *)&rep)[k] = 0;
        rep.hdr.msgh_bits = 18; // MACH_MSG_TYPE_MOVE_SEND_ONCE
        rep.hdr.msgh_remote_port = req.hdr.msgh_remote_port;
        rep.hdr.msgh_id = req.hdr.msgh_id + 100;
        rep.ndr[4] = 1;

        if (i == 0 && req.code[0] == 2 /* KERN_PROTECTION_FAILURE */ &&
            req.code[1] == (uint64_t)(uintptr_t)g_guard_page) {
            mprotect(g_guard_page, 16384, 3);
            rep.hdr.msgh_size = sizeof(rep);
            rep.RetCode = 0;
            rep.flavor = 6;
            rep.new_stateCnt = 68;
            for (int k = 0; k < 68; ++k) rep.new_state[k] = req.old_state[k];
            g_mach_events |= 1;
        } else if (i == 1 && req.code[0] == 1 /* KERN_INVALID_ADDRESS */ &&
                   req.code[1] == 0x55550000beef0ULL) {
            rep.hdr.msgh_size = sizeof(rep);
            rep.RetCode = 0;
            rep.flavor = 6;
            rep.new_stateCnt = 68;
            for (int k = 0; k < 68; ++k) rep.new_state[k] = req.old_state[k];
            uint64_t pc = (uint64_t)rep.new_state[64] | ((uint64_t)rep.new_state[65] << 32);
            pc += 4;
            rep.new_state[64] = (uint32_t)pc;
            rep.new_state[65] = (uint32_t)(pc >> 32);
            rep.new_state[0] = 0xCAFE;
            rep.new_state[1] = 0;
            g_mach_events |= 2;
        } else {
            // Decline (KERN_FAILURE = 5) -> kernel must fall back to POSIX SIGSEGV!
            rep.hdr.msgh_size = 36;
            rep.RetCode = 5;
            g_mach_events |= 4;
        }
        if (mach_msg(&rep, 1 /* MACH_SEND_MSG */, rep.hdr.msgh_size, 0, 0, 0, 0) != 0) {
            return (void *)2;
        }
    }
    return 0;
}

__attribute__((noinline)) static uint64_t trigger_unmapped_load(volatile uint64_t *p) {
    uint64_t out = 0;
    __asm__ volatile(
        "mov x0, #0\n"
        "ldr x0, [%1]\n"
        "mov %0, x0\n"
        : "=r"(out)
        : "r"(p)
        : "x0", "memory"
    );
    return out;
}

int main(void) {
    uint32_t task = mach_task_self_;
    if (mach_port_allocate(task, 1 /* RECEIVE */, &g_exc_port) != 0) return 1;
    if (mach_port_insert_right(task, g_exc_port, g_exc_port, 20 /* MAKE_SEND */) != 0) return 2;
    if (task_set_exception_ports(task, 2 /* EXC_MASK_BAD_ACCESS */, g_exc_port, 0x80000003U, 6) != 0) return 3;

    uint32_t masks[32], ports[32], behaviors[32], cnt = 32;
    int flavors[32];
    if (task_get_exception_ports(task, 2, masks, &cnt, ports, behaviors, flavors) != 0) return 4;
    if (cnt != 1 || masks[0] != 2 || ports[0] != g_exc_port || behaviors[0] != 0x80000003U || flavors[0] != 6) return 5;

    uint32_t swap_cnt = 32;
    if (task_swap_exception_ports(task, 2, g_exc_port, 0x80000003U, 6, masks, &swap_cnt, ports, behaviors, flavors) != 0) return 6;
    if (swap_cnt != 1 || ports[0] != g_exc_port) return 7;

    struct darwin_sigaction sa;
    sa.sa_handler = (void *)segv_fallback_handler;
    sa.sa_mask = 0;
    sa.sa_flags = 0x0040; // SA_SIGINFO
    if (sigaction(11 /* SIGSEGV */, &sa, 0) != 0) return 8;

    void *thr = 0;
    if (pthread_create(&thr, 0, exc_thread, 0) != 0) return 9;

    // 1. PROT_NONE guard page write -> mprotect + retry
    g_guard_page = mmap(0, 16384, 0, 0x1002, -1, 0);
    if (!g_guard_page || g_guard_page == (void *)-1) return 10;
    *(volatile uint32_t *)g_guard_page = 0x1337C0DE;
    uint32_t val = *(volatile uint32_t *)g_guard_page;
    munmap(g_guard_page, 16384);
    if (val != 0x1337C0DE) return 11;

    // 2. Unmapped load -> Mach handler rewrites PC & x0
    uint64_t trap_val = trigger_unmapped_load((volatile uint64_t *)0x55550000beef0ULL);
    if (trap_val != 0xCAFEULL) return 12;

    // 3. Unmapped load declined by Mach handler -> POSIX SIGSEGV fallback
    uint64_t fb_val = trigger_unmapped_load((volatile uint64_t *)0x55550000cafe0ULL);
    if (fb_val != 0x5678ULL || !g_posix_fallback) return 13;

    void *thr_ret = 0;
    if (pthread_join(thr, &thr_ret) != 0 || thr_ret != 0) return 14;
    if (g_mach_events != 7) return 15;

    puts("stock mach exception delivery");
    return 43;
}
