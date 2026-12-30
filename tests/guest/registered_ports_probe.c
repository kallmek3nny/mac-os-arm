#include <stddef.h>
#include <stdint.h>

typedef uint32_t port_t;
typedef struct { uint32_t flags, len; } port_qos;
extern port_t mach_task_self_;
extern port_t mach_host_self(void);
extern port_t mach_thread_self(void);
extern int mach_ports_register(port_t, port_t*, uint32_t);
extern int mach_ports_lookup(port_t, port_t**, uint32_t*);
extern int mach_port_allocate_name(port_t, uint32_t, port_t);
extern int mach_port_allocate_qos(port_t, uint32_t, port_qos*, port_t*);
extern int mach_port_allocate_full(port_t, uint32_t, port_t, port_qos*, port_t*);
extern int _kernelrpc_mach_port_construct(port_t, const uint32_t*, uint64_t, port_t*);
extern int _kernelrpc_mach_port_insert_right(port_t, port_t, port_t, uint32_t);
extern int mach_port_get_context(port_t, port_t, uint64_t*);
extern int mach_port_insert_right(port_t, port_t, port_t, uint32_t);
extern int mach_port_get_refs(port_t, port_t, uint32_t, uint32_t*);
extern int mach_port_deallocate(port_t, port_t);
extern int mach_port_destroy(port_t, port_t);
extern int mach_port_kobject(port_t, port_t, uint32_t*, uint64_t*);
extern int mach_port_kernel_object(port_t, port_t, uint32_t*, uint32_t*);
extern int mach_port_kobject_description(port_t, port_t, uint32_t*, uint64_t*, char*);
extern int task_create_identity_token(port_t, port_t*);
extern int mach_vm_deallocate(port_t, uint64_t, uint64_t);
extern int puts(const char*);
extern int getpid(void);
extern int snprintf(char*, size_t, const char*, ...);
extern int strcmp(const char*, const char*);

int main(void) {
    const port_t task = mach_task_self_, thread = mach_thread_self(), host = mach_host_self();
    uint32_t type = 0, address32 = UINT32_MAX;
    uint64_t address = UINT64_MAX;
    if (mach_port_kobject(task, task, &type, &address) || type != 2 || address) return 10;
    if (mach_port_kernel_object(task, thread, &type, &address32) || type != 1 || address32) return 11;
    if (mach_port_kobject(task, host, &type, &address) || type != 3 || address) return 12;
    port_t token = 0;
    if (task_create_identity_token(task, &token) || !token) return 13;
    char desc[512], expected[64];
    const int pid = getpid();
    snprintf(expected, sizeof(expected), "%d,%d,1", pid, pid);
    if (mach_port_kobject_description(task, token, &type, &address, desc) || type != 50 || address ||
        strcmp(desc, expected)) return 14;
    if (mach_port_deallocate(task, token)) return 15;

    const port_t first = 0x7903;
    if (mach_port_allocate_name(task, 1, first)) return 16;
    if (mach_port_allocate_name(task, 1, first) != 13) return 17;
    if (mach_port_kobject_description(task, first, &type, &address, desc) || type != UINT32_MAX || desc[0]) return 18;
    port_qos qos = {2, 1024}; // Legacy preallocation is validated and cleared.
    port_t second = 0;
    if (mach_port_allocate_qos(task, 1, &qos, &second) || !second || qos.flags || qos.len != 1024) return 19;
    qos.flags = 1;
    port_t set = 0x7a03;
    if (mach_port_allocate_full(task, 3, 0, &qos, &set) || set != 0x7a03 || qos.flags != 1) return 20;
    if (mach_port_kobject(task, set, &type, &address) != 17) return 21;
    if (mach_port_insert_right(task, first, first, 20) || _kernelrpc_mach_port_insert_right(task, second, second, 20)) return 22;

    // Call the actual MIG stub to exercise the fallback without taking trap -24.
    const uint32_t options[6] = {0x12, 3};
    port_t constructed = 0;
    uint64_t context = 0;
    if (_kernelrpc_mach_port_construct(task, options, 0x12345678abcdef12ULL, &constructed)) return 35;
    if (mach_port_get_context(task, constructed, &context) || context != 0x12345678abcdef12ULL) return 36;
    if (mach_port_destroy(task, constructed)) return 37;

    port_t ports[2] = {first, second};
    if (mach_ports_register(task, ports, 2)) return 23;
    if (mach_port_deallocate(task, first) || mach_port_deallocate(task, second)) return 24;
    uint32_t refs = 1;
    if (mach_port_get_refs(task, first, 0, &refs) || refs != 0) return 25;
    port_t* found = NULL;
    uint32_t count = 0;
    if (mach_ports_lookup(task, &found, &count) || !found || count != 3) return 26;
    if (found[0] != first || found[1] != second || found[2]) return 27;
    if (mach_port_get_refs(task, first, 0, &refs) || refs != 1) return 28;
    if (mach_vm_deallocate(task, (uintptr_t)found, count * sizeof(*found))) return 29;
    if (mach_ports_register(task, NULL, 0)) return 30;
    if (mach_ports_lookup(task, &found, &count) || count != 3 || !found || found[0] || found[1] || found[2]) return 31;
    if (mach_vm_deallocate(task, (uintptr_t)found, count * sizeof(*found))) return 32;
    if (mach_port_destroy(task, first) || mach_port_destroy(task, second) || mach_port_destroy(task, set)) return 33;
    if (mach_port_deallocate(task, thread) || mach_port_deallocate(task, host)) return 34;
    puts("stock registered ports allocation kobject ok");
    return 43;
}
