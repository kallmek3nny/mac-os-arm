#include <stdint.h>

typedef uint32_t mach_port_t;
typedef uint32_t kern_return_t;
typedef uint32_t natural_t;
typedef int32_t integer_t;
typedef uint32_t mach_msg_type_number_t;
typedef uint64_t mach_vm_address_t;
typedef uint64_t mach_vm_size_t;
typedef int32_t pid_t;

#define KERN_SUCCESS 0
#define MACH_PORT_RIGHT_RECEIVE 1
#define MACH_MSG_TYPE_MAKE_SEND 20

#define HOST_LOAD_INFO       1
#define HOST_VM_INFO         2
#define HOST_CPU_LOAD_INFO   3
#define HOST_VM_INFO64       4
#define HOST_EXPIRED_TASK_INFO 6

#define PROCESSOR_BASIC_INFO    1
#define PROCESSOR_CPU_LOAD_INFO 2

#define TASK_EVENTS_INFO       2
#define TASK_THREAD_TIMES_INFO 3
#define TASK_BASIC_INFO_64     18
#define TASK_EXTMOD_INFO       19
#define MACH_TASK_BASIC_INFO   20
#define TASK_VM_INFO           22
#define TASK_VM_INFO_PURGEABLE 23
#define TASK_POWER_INFO_V2     26

#define TASK_KERNEL_PORT        1
#define TASK_HOST_PORT          2
#define TASK_DEBUG_CONTROL_PORT 10

struct vm_statistics64 {
    natural_t free_count;
    natural_t active_count;
    natural_t inactive_count;
    natural_t wire_count;
    uint64_t zero_fill_count;
    uint64_t reactivations;
    uint64_t pageins;
    uint64_t pageouts;
    uint64_t faults;
    uint64_t cow_faults;
    uint64_t lookups;
    uint64_t hits;
    uint64_t purges;
    natural_t purgeable_count;
    natural_t speculative_count;
    uint64_t decompressions;
    uint64_t compressions;
    uint64_t swapins;
    uint64_t swapouts;
    natural_t compressor_page_count;
    natural_t throttled_count;
    natural_t external_page_count;
    natural_t internal_page_count;
    uint64_t total_uncompressed_pages_in_compressor;
    uint64_t swapped_count;
};

struct mach_task_basic_info {
    uint64_t virtual_size;
    uint64_t resident_size;
    uint64_t resident_size_max;
    uint32_t user_time[2];
    uint32_t system_time[2];
    int32_t policy;
    int32_t suspend_count;
};

extern mach_port_t mach_task_self_;
extern mach_port_t mach_host_self(void);
extern kern_return_t mach_port_allocate(mach_port_t task, uint32_t right, mach_port_t* name);
extern kern_return_t mach_port_insert_right(mach_port_t task, mach_port_t name, mach_port_t poly, uint32_t polyPoly);
extern kern_return_t mach_port_deallocate(mach_port_t task, mach_port_t name);
extern kern_return_t mach_vm_allocate(mach_port_t task, mach_vm_address_t* addr, mach_vm_size_t size, int flags);
extern kern_return_t mach_vm_purgable_control(mach_port_t task, mach_vm_address_t addr, int control, int* state);
extern kern_return_t mach_vm_deallocate(mach_port_t target, mach_vm_address_t addr, mach_vm_size_t size);
extern kern_return_t host_statistics(mach_port_t host, int flavor, void* info, mach_msg_type_number_t* cnt);
extern kern_return_t host_statistics64(mach_port_t host, int flavor, void* info, mach_msg_type_number_t* cnt);
extern kern_return_t host_processor_info(mach_port_t host, int flavor, natural_t* out_ncpu,
                                         integer_t** out_info, mach_msg_type_number_t* out_cnt);
extern kern_return_t host_get_boot_info(mach_port_t host, char* boot_info);
extern kern_return_t task_info(mach_port_t target, natural_t flavor, void* info, mach_msg_type_number_t* cnt);
extern kern_return_t task_get_special_port(mach_port_t task, int which, mach_port_t* out);
extern kern_return_t task_set_special_port(mach_port_t task, int which, mach_port_t port);
extern kern_return_t pid_for_task(mach_port_t task, int* pid);
extern kern_return_t task_for_pid(mach_port_t task, int pid, mach_port_t* out);
extern pid_t getpid(void);
extern int puts(const char* s);
extern int strcmp(const char* a, const char* b);
extern void* memset(void* dst, int c, unsigned long n);

int main(void) {
    mach_port_t host = mach_host_self();
    mach_port_t task = mach_task_self_;

    /* 1. host_statistics (HOST_LOAD_INFO, HOST_VM_INFO, HOST_CPU_LOAD_INFO) */
    uint32_t load[6];
    memset(load, 0, sizeof(load));
    mach_msg_type_number_t cnt = 6;
    if (host_statistics(host, HOST_LOAD_INFO, load, &cnt) != KERN_SUCCESS || cnt != 6 || load[0] == 0) return 10;

    uint32_t vm32[15];
    memset(vm32, 0, sizeof(vm32));
    cnt = 15;
    if (host_statistics(host, HOST_VM_INFO, vm32, &cnt) != KERN_SUCCESS || cnt != 15 ||
        vm32[0] == 0 || vm32[1] == 0) return 11;

    uint32_t cpu_load[4];
    memset(cpu_load, 0, sizeof(cpu_load));
    cnt = 4;
    if (host_statistics(host, HOST_CPU_LOAD_INFO, cpu_load, &cnt) != KERN_SUCCESS || cnt != 4 ||
        cpu_load[0] == 0 || cpu_load[2] == 0) return 12;

    /* 2. host_statistics64 (HOST_VM_INFO64) */
    struct vm_statistics64 vm64;
    memset(&vm64, 0, sizeof(vm64));
    cnt = (mach_msg_type_number_t)(sizeof(vm64) / sizeof(uint32_t));
    if (cnt != 40) return 13;
    if (host_statistics64(host, HOST_VM_INFO64, &vm64, &cnt) != KERN_SUCCESS || cnt != 40) return 14;
    if (vm64.free_count == 0 || vm64.active_count == 0 || vm64.internal_page_count != vm64.active_count ||
        vm64.swapped_count || vm64.faults < vm64.cow_faults) return 15;
    vm64.swapped_count = 0x123456789abcdef0ULL;
    cnt = 39;
    if (host_statistics64(host, HOST_VM_INFO64, &vm64, &cnt) || cnt != 38 || vm64.swapped_count != 0x123456789abcdef0ULL) return 44;
    vm64.decompressions = 0x1234;
    cnt = 37;
    if (host_statistics64(host, HOST_VM_INFO64, &vm64, &cnt) || cnt != 24 || vm64.decompressions != 0x1234) return 45;
    vm32[12] = 0xcafe;
    cnt = 13;
    if (host_statistics(host, HOST_VM_INFO, vm32, &cnt) || cnt != 12 || vm32[12] != 0xcafe) return 46;
    uint32_t power[26];
    cnt = 26;
    if (host_statistics64(host, HOST_EXPIRED_TASK_INFO, power, &cnt) || cnt != 26) return 47;
    cnt = 22;
    if (task_info(task, TASK_POWER_INFO_V2, power, &cnt) || cnt != 22 || !power[0]) return 48;
    cnt = 26;
    if (task_info(task, TASK_POWER_INFO_V2, power, &cnt) || cnt != 26 || !power[0]) return 49;

    /* Only the two touched pages belong in the volatile count. */
    const uint64_t page = 16384;
    mach_vm_address_t region = 0;
    if (mach_vm_allocate(task, &region, 3 * page, 3 /* ANYWHERE | PURGABLE */)) return 50;
    volatile unsigned char* bytes = (volatile unsigned char*)region;
    bytes[0] = 1;
    bytes[2 * page] = 2;
    const uint32_t old_volatile = vm64.purgeable_count;
    const uint64_t old_purges = vm64.purges;
    int state = 1;
    if (mach_vm_purgable_control(task, region, 0, &state) || state) return 51;
    cnt = 40;
    if (host_statistics64(host, HOST_VM_INFO64, &vm64, &cnt) || cnt != 40 || vm64.purgeable_count != old_volatile + 2) return 52;
    cnt = 14;
    if (host_statistics(host, HOST_VM_INFO, vm32, &cnt) || cnt != 14 || vm32[12] != vm64.purgeable_count) return 53;
    state = 2;
    if (mach_vm_purgable_control(task, region, 0, &state) || state != 1) return 54;
    cnt = 40;
    if (host_statistics64(host, HOST_VM_INFO64, &vm64, &cnt) || vm64.purgeable_count != old_volatile ||
        vm64.purges != old_purges + 2 || mach_vm_deallocate(task, region, 3 * page)) return 55;

    /* 3. host_processor_info (PROCESSOR_BASIC_INFO + PROCESSOR_CPU_LOAD_INFO) OOL memory */
    natural_t ncpu = 0;
    integer_t* pinfo = 0;
    mach_msg_type_number_t pcnt = 0;
    if (host_processor_info(host, PROCESSOR_BASIC_INFO, &ncpu, &pinfo, &pcnt) != KERN_SUCCESS) return 16;
    if (ncpu == 0 || pinfo == 0 || pcnt != ncpu * 5 || pinfo[0] != 0x0100000c || pinfo[2] != 1) return 17;
    if (mach_vm_deallocate(task, (mach_vm_address_t)(uintptr_t)pinfo, (mach_vm_size_t)pcnt * 4U) != KERN_SUCCESS) return 18;

    ncpu = 0; pinfo = 0; pcnt = 0;
    if (host_processor_info(host, PROCESSOR_CPU_LOAD_INFO, &ncpu, &pinfo, &pcnt) != KERN_SUCCESS) return 19;
    if (ncpu == 0 || pinfo == 0 || pcnt != ncpu * 4 || pinfo[0] == 0 || pinfo[2] == 0) return 20;
    if (mach_vm_deallocate(task, (mach_vm_address_t)(uintptr_t)pinfo, (mach_vm_size_t)pcnt * 4U) != KERN_SUCCESS) return 21;

    /* 4. host_get_boot_info */
    char boot_info[4096];
    memset(boot_info, 0, sizeof(boot_info));
    if (host_get_boot_info(host, boot_info) != KERN_SUCCESS ||
        strcmp(boot_info, "macOS 27 (mac-os-arm)") != 0) return 22;

    /* 5. Expanded task_info (EVENTS, THREAD_TIMES, BASIC_INFO_64, EXTMOD, MACH_TASK_BASIC_INFO, TASK_VM_INFO) */
    uint32_t ev[8];
    cnt = 8;
    if (task_info(task, TASK_EVENTS_INFO, ev, &cnt) != KERN_SUCCESS || cnt != 8 || ev[0] == 0) return 23;

    uint32_t tt[4];
    cnt = 4;
    if (task_info(task, TASK_THREAD_TIMES_INFO, tt, &cnt) != KERN_SUCCESS || cnt != 4 || tt[1] == 0) return 24;

    uint32_t tb64[10];
    cnt = 10;
    if (task_info(task, TASK_BASIC_INFO_64, tb64, &cnt) != KERN_SUCCESS || cnt != 10 || tb64[9] != 1) return 25;

    uint32_t extmod[16];
    cnt = 16;
    if (task_info(task, TASK_EXTMOD_INFO, extmod, &cnt) != KERN_SUCCESS || cnt != 16) return 26;

    struct mach_task_basic_info mtbi;
    memset(&mtbi, 0, sizeof(mtbi));
    cnt = 12;
    if (task_info(task, MACH_TASK_BASIC_INFO, &mtbi, &cnt) != KERN_SUCCESS || cnt != 12) return 27;
    if (mtbi.virtual_size == 0 || mtbi.resident_size == 0 || mtbi.resident_size > mtbi.virtual_size) return 28;

    uint32_t tvm[93];
    memset(tvm, 0, sizeof(tvm));
    cnt = 40;
    if (task_info(task, TASK_VM_INFO, tvm, &cnt) != KERN_SUCCESS || cnt != 38) return 29;
    uint64_t footprint = (uint64_t)tvm[36] | ((uint64_t)tvm[37] << 32);
    if (footprint != mtbi.resident_size || tvm[30] || tvm[31] || mtbi.resident_size_max < footprint) return 30;
    cnt = 93;
    if (task_info(task, TASK_VM_INFO_PURGEABLE, tvm, &cnt) != KERN_SUCCESS || cnt != 93 || tvm[3] != 16384) return 42;

    /* 6. task_get_special_port + task_set_special_port + pid_for_task / task_for_pid */
    mach_port_t sp = 0;
    if (task_get_special_port(task, TASK_KERNEL_PORT, &sp) != KERN_SUCCESS || sp != task) return 31;
    if (task_get_special_port(task, TASK_HOST_PORT, &sp) != KERN_SUCCESS || sp != host) return 32;

    mach_port_t custom = 0;
    if (mach_port_allocate(task, MACH_PORT_RIGHT_RECEIVE, &custom) != KERN_SUCCESS) return 33;
    if (mach_port_insert_right(task, custom, custom, MACH_MSG_TYPE_MAKE_SEND) != KERN_SUCCESS) return 34;
    if (task_set_special_port(task, TASK_DEBUG_CONTROL_PORT, custom) != KERN_SUCCESS) return 35;
    sp = 0;
    if (task_get_special_port(task, TASK_DEBUG_CONTROL_PORT, &sp) != KERN_SUCCESS || sp != custom) return 36;
    (void)mach_port_deallocate(task, custom);

    int tpid = 0;
    if (pid_for_task(task, &tpid) != KERN_SUCCESS || tpid != getpid()) return 37;
    mach_port_t self_again = 0;
    if (task_for_pid(task, getpid(), &self_again) != KERN_SUCCESS || self_again != task) return 38;

    (void)mach_port_deallocate(task, host);
    puts("stock mach host task stats ok");
    return 43;
}
