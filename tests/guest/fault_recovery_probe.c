// Exercises synchronous hardware fault delivery through stock macOS 27 __sigtramp:
// 1. PROT_NONE guard page write -> SIGSEGV(SEGV_ACCERR) on sigaltstack -> mprotect(RW) -> retry store
// 2. Unmapped read -> SIGSEGV(SEGV_MAPERR) -> handler skips faulting ldr & sets recovery register
// 3. ARM64 brk #0x1234 -> SIGTRAP(TRAP_BRKPT) with ESR check -> handler advances pc += 4
typedef unsigned int uint32_t;
typedef unsigned long uint64_t;

typedef struct {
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
} siginfo_t;

typedef struct {
    uint64_t far;
    uint32_t esr;
    uint32_t exception;
} arm_exception_state64_t;

typedef struct {
    uint64_t x[29];
    uint64_t fp;
    uint64_t lr;
    uint64_t sp;
    uint64_t pc;
    uint32_t cpsr;
    uint32_t flags;
} arm_thread_state64_t;

typedef struct {
    arm_exception_state64_t es;
    arm_thread_state64_t ss;
} mcontext64_prefix_t;

typedef struct {
    int uc_onstack;
    uint32_t uc_sigmask;
    void *ss_sp;
    uint64_t ss_size;
    int ss_flags;
    int pad;
    void *uc_link;
    uint64_t uc_mcsize;
    mcontext64_prefix_t *uc_mcontext;
} ucontext_t;

struct sigaction {
    void (*sa_sigaction)(int, siginfo_t *, void *);
    uint32_t sa_mask;
    int sa_flags;
};

struct stack_t {
    void *ss_sp;
    uint64_t ss_size;
    int ss_flags;
};

extern int sigaction(int, const struct sigaction *, struct sigaction *);
extern int sigaltstack(const struct stack_t *, struct stack_t *);
extern void *mmap(void *, unsigned long, int, int, int, long);
extern int mprotect(void *, unsigned long, int);
extern int munmap(void *, unsigned long);
extern int puts(const char *);
extern void _exit(int);

static char g_altstack[65536] __attribute__((aligned(16)));
static unsigned char *g_guard_page = 0;
static volatile int g_segv_accerr_ok = 0;
static volatile int g_segv_maperr_ok = 0;
static volatile int g_trap_ok = 0;
static volatile uint64_t g_alt_sp_seen = 0;

static void segv_handler(int sig, siginfo_t *info, void *uctx_raw) {
    ucontext_t *uc = (ucontext_t *)uctx_raw;
    uint64_t cur_sp = 0;
    __asm__ volatile("mov %0, sp" : "=r"(cur_sp));
    g_alt_sp_seen = cur_sp;

    if (sig == 11 && info->si_code == 2 /* SEGV_ACCERR */ &&
        info->si_addr == g_guard_page + 128 &&
        uc->uc_mcontext->es.far == (uint64_t)(g_guard_page + 128)) {
        if (mprotect(g_guard_page, 16384, 3 /* PROT_READ|PROT_WRITE */) == 0) {
            g_segv_accerr_ok = 1;
        }
        return;
    }
    if (sig == 11 && info->si_code == 1 /* SEGV_MAPERR */ &&
        (uint64_t)info->si_addr == 0x55550000dead0ULL &&
        uc->uc_mcontext->es.far == 0x55550000dead0ULL) {
        uc->uc_mcontext->ss.pc += 4;
        uc->uc_mcontext->ss.x[0] = 0x4343ULL;
        g_segv_maperr_ok = 1;
        return;
    }
    _exit(98);
}

static void trap_handler(int sig, siginfo_t *info, void *uctx_raw) {
    ucontext_t *uc = (ucontext_t *)uctx_raw;
    if (sig == 5 && info->si_code == 1 /* TRAP_BRKPT */ &&
        (uc->uc_mcontext->es.esr & 0xffffU) == 0x1234U) {
        uc->uc_mcontext->ss.pc += 4;
        g_trap_ok = 1;
        return;
    }
    _exit(97);
}

__attribute__((noinline))
static uint64_t probe_unmapped_load(volatile uint64_t *ptr) {
    uint64_t result = 0;
    __asm__ volatile(
        "mov x0, #0\n"
        "ldr x0, [%1]\n"
        "mov %0, x0\n"
        : "=r"(result) : "r"(ptr) : "x0");
    return result;
}

int main(void) {
    struct stack_t ss = { g_altstack, sizeof(g_altstack), 0 };
    if (sigaltstack(&ss, 0) != 0) return 1;
    struct sigaction sa = { segv_handler, 0, 0x0040 /* SA_SIGINFO */ | 0x0001 /* SA_ONSTACK */ };
    if (sigaction(11 /* SIGSEGV */, &sa, 0) != 0) return 2;
    struct sigaction sa_trap = { trap_handler, 0, 0x0040 | 0x0001 };
    if (sigaction(5 /* SIGTRAP */, &sa_trap, 0) != 0) return 3;

    g_guard_page = (unsigned char *)mmap(0, 16384, 0, 0x1002, -1, 0);
    if (g_guard_page == (void *)-1 || !g_guard_page) return 4;
    volatile uint32_t *slot = (volatile uint32_t *)(g_guard_page + 128);
    *slot = 0x12345678U;
    uint32_t readback = *slot;
    int on_altstack = (g_alt_sp_seen >= (uint64_t)g_altstack &&
                       g_alt_sp_seen < (uint64_t)(g_altstack + sizeof(g_altstack)));

    uint64_t recovered = probe_unmapped_load((volatile uint64_t *)0x55550000dead0ULL);
    __asm__ volatile("brk #0x1234");

    munmap(g_guard_page, 16384);
    if (!g_segv_accerr_ok || readback != 0x12345678U || !on_altstack ||
        !g_segv_maperr_ok || recovered != 0x4343ULL || !g_trap_ok) {
        return 10;
    }
    return puts("stock hardware fault recovery") < 0 ? 11 : 43;
}
