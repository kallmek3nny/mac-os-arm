typedef unsigned int u32;
typedef unsigned long u64;
extern u32 current_thread_port(void);
extern u32 semaphore_signal(u64);
extern u32 semaphore_signal_thread(u64, u64);
extern u32 semaphore_wait(u64);
extern long semwait_signal(u64, u64, u64, u64, long, u64);
extern long semwait_signal_nocancel(u64, u64, u64, u64, long, u64);
extern __attribute__((noreturn)) void thread_done(void);

struct shared_state {
    volatile u32 phase, waiter_port;
    volatile u32 results[3];
    volatile u32 failures;
};
_Static_assert(sizeof(struct shared_state) == 24, "compiled cooperative shared state");

void thread_entry(u64 role, u64 first, u64 second, struct shared_state* shared) {
    if (role == 0) {
        shared->waiter_port = current_thread_port();
        if (semwait_signal(first, 0, 0, 0, 0, 0) != 0 || shared->phase != 1) shared->failures += 1;
        shared->phase = 2;
        shared->results[0] += 1;
        if (semaphore_signal(second)) shared->failures += 1;
    } else if (role == 1) {
        shared->phase = 1;
        if (!shared->waiter_port || semaphore_signal_thread(first, shared->waiter_port)) shared->failures += 1;
        if (semaphore_wait(second) || shared->phase != 2) shared->failures += 1;
        shared->phase = 3;
        shared->results[1] += 1;
    } else {
        const long result = semwait_signal_nocancel(first, 0, 1, 1, 0, 1000000);
        if (result != -60) shared->failures += 1;
        shared->results[2] = (u32)-result;
    }
    thread_done();
}
