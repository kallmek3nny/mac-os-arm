// SDK-free real macOS 27 libSystem / libpthread POSIX signal probe.
typedef unsigned int sigset_t;
typedef struct _opaque_pthread_t *pthread_t;
struct _opaque_pthread_attr_t;

typedef struct {
    int si_signo;
    int si_errno;
    int si_code;
    int si_pid;
    unsigned int si_uid;
    int si_status;
    void *si_addr;
    void *si_value;
    long si_band;
    unsigned long __pad[7];
} siginfo_t;

struct sigaction {
    union {
        void (*__sa_handler)(int);
        void (*__sa_sigaction)(int, siginfo_t *, void *);
    } __sigaction_u;
    sigset_t sa_mask;
    int sa_flags;
};

typedef struct {
    void *ss_sp;
    unsigned long ss_size;
    int ss_flags;
} stack_t;

extern int sigaction(int, const struct sigaction *, struct sigaction *);
extern int sigprocmask(int, const sigset_t *, sigset_t *);
extern int sigpending(sigset_t *);
extern int sigaltstack(const stack_t *, stack_t *);
extern int sigwait(const sigset_t *, int *);
extern int sigsuspend(const sigset_t *);
extern int *__error(void);
extern int raise(int);
extern int kill(int, int);
extern int getpid(void);
extern int pthread_create(pthread_t *, const struct _opaque_pthread_attr_t *, void *(*)(void *), void *);
extern int pthread_join(pthread_t, void **);
extern int pthread_kill(pthread_t, int);
extern int pthread_sigmask(int, const sigset_t *, sigset_t *);
extern long write(int, const void *, unsigned long);

enum {
    kSigUsr1 = 30,
    kSigUsr2 = 31,
    kSigBlock = 1,
    kSigUnblock = 2,
    kSaOnstack = 0x0001,
    kSaResethand = 0x0004,
    kSaSiginfo = 0x0040,
};

static unsigned char alt_stack_mem[65536] __attribute__((aligned(16)));
static volatile int usr1_count;
static volatile int usr1_signo;
static volatile int usr1_pid;
static volatile unsigned int usr1_uid;
static volatile int usr1_on_altstack;
static volatile int usr2_count;

static void usr1_handler(int sig, siginfo_t *info, void *ucontext) {
    volatile unsigned char local_marker = 0x42;
    unsigned long sp_approx = (unsigned long)&local_marker;
    unsigned long lo = (unsigned long)alt_stack_mem;
    unsigned long hi = lo + sizeof(alt_stack_mem);
    if (sp_approx >= lo && sp_approx < hi) {
        usr1_on_altstack = 1;
    }
    usr1_signo = sig;
    if (info) {
        usr1_pid = info->si_pid;
        usr1_uid = info->si_uid;
    }
    (void)ucontext;
    usr1_count += 1;
}

static void usr2_handler(int sig) {
    if (sig == kSigUsr2) {
        usr2_count += 1;
    }
}

static _Atomic int worker_waiting;
static volatile int worker_received;
static _Atomic int suspend_waiting;
static volatile int suspend_errno;
static volatile int suspend_restored_mask;

static void *sigwait_worker(void *arg) {
    (void)arg;
    sigset_t set = 1U << (kSigUsr2 - 1U);
    if (pthread_sigmask(kSigBlock, &set, 0) != 0) return (void *)1;
    worker_waiting = 1;
    int got = 0;
    if (sigwait(&set, &got) != 0) return (void *)2;
    worker_received = got;
    return (void *)0;
}

static void *sigsuspend_worker(void *arg) {
    (void)arg;
    sigset_t block_usr1 = 1U << (kSigUsr1 - 1U);
    if (pthread_sigmask(kSigBlock, &block_usr1, 0) != 0) return (void *)1;
    suspend_waiting = 1;
    sigset_t empty = 0;
    if (sigsuspend(&empty) != -1) return (void *)2;
    suspend_errno = *__error();
    sigset_t after = 0;
    if (pthread_sigmask(kSigBlock, 0, &after) != 0) return (void *)3;
    suspend_restored_mask = (after & block_usr1) != 0 ? 1 : 0;
    return (void *)0;
}

int main(void) {
    // 1. Register 64 KiB alternate signal stack.
    stack_t ss = {alt_stack_mem, sizeof(alt_stack_mem), 0};
    if (sigaltstack(&ss, 0) != 0) return 1;

    // 2. Install SA_SIGINFO | SA_ONSTACK handler for SIGUSR1 via real macOS 27 sigaction + __sigtramp.
    struct sigaction sa1 = {};
    sa1.__sigaction_u.__sa_sigaction = usr1_handler;
    sa1.sa_flags = kSaSiginfo | kSaOnstack;
    if (sigaction(kSigUsr1, &sa1, 0) != 0) return 2;

    // Keep live FP/SIMD state across raise() to confirm sigreturn restores NEON registers.
    volatile double a = 123.5;
    volatile double b = 456.25;
    double sum_before = a + b;
    if (raise(kSigUsr1) != 0) return 3;
    double sum_after = a + b;
    if (sum_before != 579.75 || sum_after != 579.75) return 4;
    if (usr1_count != 1 || usr1_signo != kSigUsr1) return 5;
    if (usr1_pid != getpid() || usr1_uid != 501U) return 6;
    if (!usr1_on_altstack) return 7;

    // 3. Block SIGUSR2, raise via kill(), verify sigpending, unblock and observe delivery + SA_RESETHAND.
    struct sigaction sa2 = {};
    sa2.__sigaction_u.__sa_handler = usr2_handler;
    sa2.sa_flags = kSaResethand;
    if (sigaction(kSigUsr2, &sa2, 0) != 0) return 8;

    sigset_t mask2 = 1U << (kSigUsr2 - 1U);
    if (sigprocmask(kSigBlock, &mask2, 0) != 0) return 9;
    if (kill(getpid(), kSigUsr2) != 0) return 10;
    if (usr2_count != 0) return 11;

    sigset_t pend = 0;
    if (sigpending(&pend) != 0) return 12;
    if ((pend & mask2) == 0) return 13;

    if (sigprocmask(kSigUnblock, &mask2, 0) != 0) return 14;
    if (usr2_count != 1) return 15;

    struct sigaction after2 = {};
    if (sigaction(kSigUsr2, 0, &after2) != 0) return 16;
    if (after2.__sigaction_u.__sa_handler != 0) return 17;

    // 4. Multi-threaded pthread_kill -> sigwait wakeup.
    pthread_t worker = 0;
    if (pthread_create(&worker, 0, sigwait_worker, 0) != 0) return 18;
    for (unsigned i = 0; i < 500000 && !worker_waiting; ++i) {}
    if (!worker_waiting) return 19;
    if (pthread_kill(worker, kSigUsr2) != 0) return 20;
    void *status = (void *)99;
    if (pthread_join(worker, &status) != 0) return 21;
    if (status != 0 || worker_received != kSigUsr2) return 22;

    // 5. Multi-threaded pthread_kill -> sigsuspend wakeup + mask restoration.
    pthread_t suspender = 0;
    if (pthread_create(&suspender, 0, sigsuspend_worker, 0) != 0) return 24;
    for (unsigned i = 0; i < 500000 && !suspend_waiting; ++i) {}
    if (!suspend_waiting) return 25;
    if (pthread_kill(suspender, kSigUsr1) != 0) return 26;
    void *suspend_status = (void *)99;
    if (pthread_join(suspender, &suspend_status) != 0) return 27;
    if (suspend_status != 0 || suspend_errno != 4 || !suspend_restored_mask || usr1_count != 2) return 28;

    static const char msg[] = "stock signals\n";
    return write(1, msg, sizeof(msg) - 1) == sizeof(msg) - 1 ? 43 : 23;
}
