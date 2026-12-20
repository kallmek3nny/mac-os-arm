#include <stdint.h>

typedef uint32_t mach_port_t;
typedef uint32_t kern_return_t;
typedef uint32_t natural_t;
typedef int32_t integer_t;
typedef uint32_t mach_msg_type_number_t;
typedef uint64_t mach_vm_address_t;
typedef uint64_t mach_vm_size_t;
typedef void* pthread_t;

struct time_value {
    integer_t seconds;
    integer_t microseconds;
};

struct thread_basic_info {
    struct time_value user_time;
    struct time_value system_time;
    integer_t cpu_usage;
    integer_t policy;
    integer_t run_state;
    integer_t flags;
    integer_t suspend_count;
    integer_t sleep_time;
};

struct thread_identifier_info {
    uint64_t thread_id;
    uint64_t thread_handle;
    uint64_t dispatch_qaddr;
};

struct thread_extended_info {
    uint64_t pth_user_time;
    uint64_t pth_system_time;
    int32_t pth_cpu_usage;
    int32_t pth_policy;
    int32_t pth_run_state;
    int32_t pth_flags;
    int32_t pth_sleep_time;
    int32_t pth_curpri;
    int32_t pth_priority;
    int32_t pth_maxpriority;
    char pth_name[64];
};

struct arm_thread_state64 {
    uint64_t x[29];
    uint64_t fp;
    uint64_t lr;
    uint64_t sp;
    uint64_t pc;
    uint32_t cpsr;
    uint32_t flags;
};

struct arm_neon_state64 {
    uint64_t v[32][2];
    uint32_t fpsr;
    uint32_t fpcr;
    uint32_t pad[2];
};

extern mach_port_t mach_task_self_;
extern mach_port_t mach_thread_self(void);
extern kern_return_t mach_port_deallocate(mach_port_t task, mach_port_t name);
extern kern_return_t mach_vm_deallocate(mach_port_t target, mach_vm_address_t address, mach_vm_size_t size);
extern kern_return_t task_threads(mach_port_t target_task, mach_port_t** act_list, mach_msg_type_number_t* act_listCnt);
extern kern_return_t thread_suspend(mach_port_t target_act);
extern kern_return_t thread_resume(mach_port_t target_act);
extern kern_return_t thread_info(mach_port_t target_act, natural_t flavor, void* info_out, mach_msg_type_number_t* cnt);
extern kern_return_t thread_get_state(mach_port_t target_act, natural_t flavor, void* state, mach_msg_type_number_t* cnt);
extern kern_return_t thread_set_state(mach_port_t target_act, natural_t flavor, const void* state, mach_msg_type_number_t cnt);
extern int pthread_create(pthread_t* thread, const void* attr, void* (*start_routine)(void*), void* arg);
extern int pthread_join(pthread_t thread, void** value_ptr);
extern int sched_yield(void);
extern int puts(const char* s);
extern void* memset(void* dst, int c, unsigned long n);

#define KERN_SUCCESS          0
#define KERN_INVALID_ARGUMENT 4
#define KERN_FAILURE          5

#define THREAD_BASIC_INFO         3
#define THREAD_BASIC_INFO_COUNT   10
#define THREAD_IDENTIFIER_INFO    4
#define THREAD_IDENTIFIER_INFO_COUNT 6
#define THREAD_EXTENDED_INFO      5
#define THREAD_EXTENDED_INFO_COUNT 28

#define TH_STATE_RUNNING 1
#define TH_STATE_STOPPED 2

#define ARM_THREAD_STATE64        6
#define ARM_THREAD_STATE64_COUNT  68
#define ARM_NEON_STATE64          17
#define ARM_NEON_STATE64_COUNT    132

static volatile uint32_t g_worker_ready = 0;
static volatile uint32_t g_worker_go = 0;
static volatile uint32_t g_worker_done = 0;
static volatile mach_port_t g_worker_self_port = 0;
static volatile uint64_t g_observed_x21 = 0;
static volatile uint64_t g_observed_v9_lo = 0;
static volatile uint64_t g_observed_v9_hi = 0;

static void* worker_entry(void* arg) {
    (void)arg;
    g_worker_self_port = mach_thread_self();

    uint64_t magic_v8[2] = {0x0102030405060708ULL, 0x1112131415161718ULL};
    uint64_t out_x21 = 0;
    uint64_t out_v9[2] = {0, 0};

    __asm__ volatile(
        "mov x20, %[magic_x20]\n"
        "mov x21, #0\n"
        "ldr q8, [%[v8_ptr]]\n"
        "movi v9.16b, #0\n"
        "mov w9, #1\n"
        "stlr w9, [%[ready_ptr]]\n"
        "1:\n"
        "ldar w9, [%[go_ptr]]\n"
        "cbz w9, 1b\n"
        "mov %[out_x21], x21\n"
        "str q9, [%[v9_out]]\n"
        : [out_x21] "=r"(out_x21)
        : [magic_x20] "r"(0x1122334455667788ULL),
          [v8_ptr] "r"(magic_v8),
          [ready_ptr] "r"(&g_worker_ready),
          [go_ptr] "r"(&g_worker_go),
          [v9_out] "r"(out_v9)
        : "x9", "x20", "x21", "v8", "v9", "memory"
    );

    g_observed_x21 = out_x21;
    g_observed_v9_lo = out_v9[0];
    g_observed_v9_hi = out_v9[1];
    __atomic_store_n(&g_worker_done, 1U, __ATOMIC_RELEASE);
    return (void*)0x42;
}

int main(void) {
    mach_port_t self_task = mach_task_self_;
    mach_port_t main_port = mach_thread_self();

    pthread_t worker = 0;
    if (pthread_create(&worker, 0, worker_entry, 0) != 0) return 10;

    while (__atomic_load_n(&g_worker_ready, __ATOMIC_ACQUIRE) == 0U) {
        (void)sched_yield();
    }

    /* 1. Enumerate task threads via task_threads() OOL ports */
    mach_port_t* thread_list = 0;
    mach_msg_type_number_t thread_cnt = 0;
    if (task_threads(self_task, &thread_list, &thread_cnt) != KERN_SUCCESS) return 11;
    if (thread_list == 0 || thread_cnt < 2) return 12;

    int found_main = 0;
    int found_worker = 0;
    mach_port_t worker_port = 0;
    for (mach_msg_type_number_t i = 0; i < thread_cnt; ++i) {
        if (thread_list[i] == main_port) found_main = 1;
        if (thread_list[i] == g_worker_self_port) {
            found_worker = 1;
            worker_port = thread_list[i];
        }
    }
    if (!found_main || !found_worker || worker_port == 0) return 13;

    /* 2. Nested thread_suspend (x2) + thread_info (BASIC, IDENTIFIER, EXTENDED) */
    if (thread_suspend(worker_port) != KERN_SUCCESS) return 14;
    if (thread_suspend(worker_port) != KERN_SUCCESS) return 15;

    struct thread_basic_info basic;
    memset(&basic, 0, sizeof(basic));
    mach_msg_type_number_t cnt = THREAD_BASIC_INFO_COUNT;
    if (thread_info(worker_port, THREAD_BASIC_INFO, &basic, &cnt) != KERN_SUCCESS) return 16;
    if (cnt != THREAD_BASIC_INFO_COUNT || basic.run_state != TH_STATE_STOPPED || basic.suspend_count != 2) return 17;

    struct thread_identifier_info main_id_info, worker_id_info;
    memset(&main_id_info, 0, sizeof(main_id_info));
    memset(&worker_id_info, 0, sizeof(worker_id_info));
    cnt = THREAD_IDENTIFIER_INFO_COUNT;
    if (thread_info(main_port, THREAD_IDENTIFIER_INFO, &main_id_info, &cnt) != KERN_SUCCESS || cnt != THREAD_IDENTIFIER_INFO_COUNT) return 18;
    cnt = THREAD_IDENTIFIER_INFO_COUNT;
    if (thread_info(worker_port, THREAD_IDENTIFIER_INFO, &worker_id_info, &cnt) != KERN_SUCCESS || cnt != THREAD_IDENTIFIER_INFO_COUNT) return 19;
    if (worker_id_info.thread_id == 0 || worker_id_info.thread_id == main_id_info.thread_id) return 20;

    struct thread_extended_info ext;
    memset(&ext, 0, sizeof(ext));
    cnt = THREAD_EXTENDED_INFO_COUNT;
    if (thread_info(worker_port, THREAD_EXTENDED_INFO, &ext, &cnt) != KERN_SUCCESS || cnt != THREAD_EXTENDED_INFO_COUNT) return 21;
    if (ext.pth_run_state != TH_STATE_STOPPED || ext.pth_policy != 1) return 22;

    /* 3. thread_get_state (ARM_THREAD_STATE64 + ARM_NEON_STATE64) on suspended worker */
    struct arm_thread_state64 gpr;
    memset(&gpr, 0, sizeof(gpr));
    cnt = ARM_THREAD_STATE64_COUNT;
    if (thread_get_state(worker_port, ARM_THREAD_STATE64, &gpr, &cnt) != KERN_SUCCESS || cnt != ARM_THREAD_STATE64_COUNT) return 23;
    if (gpr.x[20] != 0x1122334455667788ULL || gpr.sp == 0 || gpr.pc == 0) return 24;

    struct arm_neon_state64 neon;
    memset(&neon, 0, sizeof(neon));
    cnt = ARM_NEON_STATE64_COUNT;
    if (thread_get_state(worker_port, ARM_NEON_STATE64, &neon, &cnt) != KERN_SUCCESS || cnt != ARM_NEON_STATE64_COUNT) return 25;
    if (neon.v[8][0] != 0x0102030405060708ULL || neon.v[8][1] != 0x1112131415161718ULL) return 26;

    /* 4. Inject new GPR (x21) and NEON (v9) register state into suspended worker via thread_set_state */
    gpr.x[21] = 0xCAFEBABEDEADBEEFULL;
    if (thread_set_state(worker_port, ARM_THREAD_STATE64, &gpr, ARM_THREAD_STATE64_COUNT) != KERN_SUCCESS) return 27;

    neon.v[9][0] = 0xA1A2A3A4A5A6A7A8ULL;
    neon.v[9][1] = 0xB1B2B3B4B5B6B7B8ULL;
    if (thread_set_state(worker_port, ARM_NEON_STATE64, &neon, ARM_NEON_STATE64_COUNT) != KERN_SUCCESS) return 28;

    /* Self ARM_THREAD_STATE64 set must fail with KERN_INVALID_ARGUMENT */
    if (thread_set_state(main_port, ARM_THREAD_STATE64, &gpr, ARM_THREAD_STATE64_COUNT) != KERN_INVALID_ARGUMENT) return 29;

    /* 5. Verify nested suspend: signal go, resume once -> worker still suspended (count == 1) */
    __atomic_store_n(&g_worker_go, 1U, __ATOMIC_RELEASE);
    if (thread_resume(worker_port) != KERN_SUCCESS) return 30;
    (void)sched_yield();
    (void)sched_yield();
    cnt = THREAD_BASIC_INFO_COUNT;
    if (thread_info(worker_port, THREAD_BASIC_INFO, &basic, &cnt) != KERN_SUCCESS) return 31;
    if (basic.suspend_count != 1 || __atomic_load_n(&g_worker_done, __ATOMIC_ACQUIRE) != 0U) return 32;

    /* Second resume brings suspend_count to 0 -> worker runs and observes injected x21 and v9 */
    if (thread_resume(worker_port) != KERN_SUCCESS) return 33;
    /* Resuming an already running thread -> KERN_FAILURE */
    if (thread_resume(worker_port) != KERN_FAILURE) return 34;

    void* ret_val = 0;
    if (pthread_join(worker, &ret_val) != 0 || ret_val != (void*)0x42) return 35;

    if (g_observed_x21 != 0xCAFEBABEDEADBEEFULL) return 36;
    if (g_observed_v9_lo != 0xA1A2A3A4A5A6A7A8ULL || g_observed_v9_hi != 0xB1B2B3B4B5B6B7B8ULL) return 37;

    /* 6. Clean up returned thread ports + OOL array */
    for (mach_msg_type_number_t i = 0; i < thread_cnt; ++i) {
        if (mach_port_deallocate(self_task, thread_list[i]) != KERN_SUCCESS) return 38;
    }
    if (mach_vm_deallocate(self_task, (mach_vm_address_t)(uintptr_t)thread_list,
                           (mach_vm_size_t)thread_cnt * sizeof(mach_port_t)) != KERN_SUCCESS) {
        return 39;
    }

    puts("stock mach thread ok");
    return 43;
}
