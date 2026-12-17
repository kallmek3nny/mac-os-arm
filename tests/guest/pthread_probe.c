// SDK-free declarations for the guest's libSystem and libpthread.
typedef struct _opaque_pthread_t *pthread_t;
struct _opaque_pthread_attr_t;
extern int pthread_create(pthread_t *, const struct _opaque_pthread_attr_t *, void *(*)(void *), void *);
extern int pthread_join(pthread_t, void **);
extern pthread_t pthread_self(void);
extern unsigned pthread_mach_thread_np(pthread_t);
extern int *__error(void);
extern long write(int, const void *, unsigned long);

enum { abort_probe = -1, set_errno = 1, read_errno = 2 };
static _Atomic int phase;
static struct worker {
    _Atomic int ready;
    int input, result;
    void *argument;
    pthread_t self;
    unsigned port;
    volatile int *slot;
} first = {.input = 0x1357}, second = {.input = 0x2468};

static void *run(struct worker *worker, void *argument) {
    worker->argument = argument;
    worker->self = pthread_self();
    worker->port = worker->self ? pthread_mach_thread_np(worker->self) : 0;
    worker->slot = __error();

    // The caller validates both live threads and their arguments before use.
    worker->ready = set_errno;
    while (!phase) {}
    if (phase != set_errno) return 0;
    *worker->slot = *(int *)argument;
    worker->ready = read_errno;
    while (phase == set_errno) {}
    worker->result = *worker->slot;
    if (__error() != worker->slot) worker->result = 0;
    return &worker->result;
}

static void *run_first(void *argument) { return run(&first, argument); }
static void *run_second(void *argument) { return run(&second, argument); }

static int both_ready(int step) {
    // Allow multiple guest scheduling quanta, with a bounded failure path.
    for (unsigned i = 0; i < 500000; ++i) {
        if (first.ready == step && second.ready == step) return 1;
    }
    return 0;
}

static int valid_port(unsigned port) { return port && port != ~0U; }

static int check_workers(pthread_t caller, pthread_t a, pthread_t b) {
    if (!both_ready(set_errno)) return 3;
    if (first.argument != &first.input || second.argument != &second.input) return 4;
    if (pthread_self() != caller || first.self != a || second.self != b) return 5;
    unsigned port = pthread_mach_thread_np(caller);
    if (!valid_port(port) || !valid_port(first.port) || !valid_port(second.port) ||
        first.port == second.port || first.port == port || second.port == port ||
        first.port != pthread_mach_thread_np(a) || second.port != pthread_mach_thread_np(b)) return 6;
    volatile int *slot = __error();
    if (!slot || !first.slot || !second.slot || first.slot == second.slot ||
        first.slot == slot || second.slot == slot) return 7;

    // Only atomic synchronization separates the caller's errno store and load.
    *slot = 0x5a5a;
    phase = set_errno;
    if (!both_ready(read_errno)) return 8;
    if (*slot != 0x5a5a || __error() != slot) return 9;
    return 0;
}

int main(void) {
    pthread_t caller = pthread_self(), a = 0, b = 0;
    if (!caller) return 5;
    if (pthread_create(&a, 0, run_first, &first.input)) return 1;
    if (pthread_create(&b, 0, run_second, &second.input)) {
        phase = abort_probe;
        if (a && a != caller) pthread_join(a, 0);
        return 2;
    }
    if (!a || !b || a == b || a == caller || b == caller) {
        phase = abort_probe;
        return 5; // No safe pair of handles to join.
    }
    int failure = check_workers(caller, a, b);
    phase = failure ? abort_probe : read_errno;
    void *first_result = 0, *second_result = 0;
    int join_a = pthread_join(a, &first_result);
    int join_b = pthread_join(b, &second_result);
    if (failure) return failure;
    if (join_a) return 10;
    if (join_b) return 11;
    if (first_result != &first.result || second_result != &second.result) return 12;
    if (first.result != first.input || second.result != second.input) return 13;
    static const char message[] = "stock pthread\n";
    return write(1, message, sizeof(message) - 1) == sizeof(message) - 1 ? 43 : 14;
}
