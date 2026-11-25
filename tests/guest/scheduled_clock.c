typedef unsigned int u32;
typedef unsigned long u64;

struct clock_time { u32 seconds, nanoseconds; };
extern u32 raw_wait_until(u64);
extern u32 raw_clock_sleep(u64, u64, u64, u64, volatile struct clock_time*);
extern u64 absolute_time_kernel(void);
extern u32 semaphore_signal(u64);
extern long semwait_signal(u64, u64, u64, u64, long, u64);
extern long semwait_signal_nocancel(u64, u64, u64, u64, long, u64);
extern __attribute__((noreturn)) void thread_done(void);

struct result_slot {
    u32 entered, done, result, failures;
    u64 observed;
    struct clock_time wake;
};
struct shared_state {
    u64 epoch;
    u32 clock_name, interrupt_mode;
    volatile struct result_slot slots[5];
};
_Static_assert(sizeof(struct result_slot) == 32, "compiled clock result layout");
_Static_assert(sizeof(struct shared_state) == 176, "compiled clock shared layout");

void thread_entry(u64 role, u64 first, u64 second, struct shared_state* shared) {
    volatile struct result_slot* slot = &shared->slots[role];
    const u64 epoch = shared->epoch;
    slot->result = 0xcccccccc;
    slot->wake.seconds = slot->wake.nanoseconds = 0xa5a5a5a5;
    slot->entered = 1;
    u32 result, expected;
    u64 minimum = epoch;
    if (shared->interrupt_mode) {
        expected = role == 2 ? 4 : 14;
        if (role == 0) result = raw_wait_until(0);
        else if (role == 1) result = raw_clock_sleep(0, 1, 0, 20000, &slot->wake);
        else result = (u32)-semwait_signal(first, 0, 0, 0, 0, 0);
    } else {
        expected = role == 3 ? 60 : 0;
        if (role == 0) {
            minimum += 10000;
            result = raw_wait_until(minimum);
            if (semaphore_signal(first)) slot->failures += 1;
        } else if (role == 1) {
            minimum += 20000;
            result = raw_clock_sleep(0, 1, 0, 20000, &slot->wake);
        } else if (role == 2) {
            minimum += 10000;
            result = (u32)-semwait_signal(first, 0, 1, 1, 0, 50000);
        } else if (role == 3) {
            minimum += 30000;
            result = (u32)-semwait_signal_nocancel(second, 0, 1, 1, 0, 30000);
        } else {
            minimum += 40000;
            result = raw_clock_sleep(shared->clock_name, 0, minimum / 1000000000,
                                     minimum % 1000000000, &slot->wake);
        }
    }
    slot->result = result;
    slot->observed = absolute_time_kernel();
    if (result != expected || slot->observed < minimum) slot->failures += 1;
    if (role == 1 || role == 4) {
        const u64 wake = (u64)slot->wake.seconds * 1000000000 + slot->wake.nanoseconds;
        const u64 expected_wake = shared->interrupt_mode ? epoch + 20000 : slot->observed;
        if (wake != expected_wake) slot->failures += 1;
    }
    slot->done = 1;
    thread_done();
}
