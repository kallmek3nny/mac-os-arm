// Reuse the published waiter and timed-wait paths, with a signaler that is
// correct even when instruction-quantum switches occur before the wait parks.
#define thread_entry cooperative_body
#include "cooperative_semaphore.c"
#undef thread_entry

void thread_entry(u64 role, u64 first, u64 second, struct shared_state* shared) {
    if (role != 1) {
        cooperative_body(role, first, second, shared);
        return;
    }
    shared->phase = 1;
    u32 result;
    do {
        __asm__ volatile("yield");
        result = shared->waiter_port ? semaphore_signal_thread(first, shared->waiter_port) : 48;
    } while (result == 48);
    if (result || semaphore_wait(second) || shared->phase != 2) shared->failures += 1;
    shared->phase = 3;
    shared->results[1] += 1;
    thread_done();
}
