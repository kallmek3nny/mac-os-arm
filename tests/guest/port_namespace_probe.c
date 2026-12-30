#include <stdint.h>

typedef uint32_t port_t;
struct ipc_entry { uint32_t name, collision, type, refs, object, next, hash; };
struct ipc_space { uint32_t mask, size, next, tree_size, tree_small, tree_hash; };
extern port_t mach_task_self_;
extern int mach_port_allocate(port_t, uint32_t, port_t*);
extern int mach_port_rename(port_t, port_t, port_t);
extern int mach_port_set_mscount(port_t, port_t, uint32_t);
extern int mach_port_set_seqno(port_t, port_t, uint32_t);
extern int mach_port_insert_member(port_t, port_t, port_t);
extern int mach_port_get_set_status(port_t, port_t, port_t**, uint32_t*);
extern int mach_port_space_info(port_t, struct ipc_space*, struct ipc_entry**, uint32_t*, void**, uint32_t*);
extern int mach_port_space_basic_info(port_t, uint32_t*);
extern int mach_port_get_attributes(port_t, port_t, int, uint32_t*, uint32_t*);
extern int _kernelrpc_mach_port_get_attributes(port_t, port_t, int, uint32_t*, uint32_t*);
extern int mach_port_guard(port_t, port_t, uint64_t, int);
extern int mach_port_assert_attributes(port_t, port_t, int, const uint32_t*, uint32_t);
extern int mach_port_unguard(port_t, port_t, uint64_t);
extern int mach_port_get_service_port_info(port_t, port_t, void*);
extern int _kernelrpc_mach_port_special_reply_port_reset_link(port_t, port_t, int*);
extern int mach_port_destroy(port_t, port_t);
extern int mach_vm_deallocate(port_t, uint64_t, uint64_t);
extern int puts(const char*);

int main(void) {
    const port_t task = mach_task_self_;
    port_t port = 0, set = 0;
    if (mach_port_allocate(task, 1, &port) || mach_port_allocate(task, 3, &set)) return 10;
    if (mach_port_rename(task, port, 0x7903) != -303) return 11; // obsolete MIG slot
    if (mach_port_set_mscount(task, port, 7) || mach_port_set_seqno(task, port, 19)) return 12;
    if (mach_port_insert_member(task, port, set)) return 13;
    port_t* members = 0;
    uint32_t count = 0;
    if (mach_port_get_set_status(task, set, &members, &count) || count != 1 || !members || members[0] != port) return 14;
    if (mach_vm_deallocate(task, (uintptr_t)members, sizeof(*members))) return 15;

    const uint32_t guard[] = {0x11112222, 0x33334444};
    if (mach_port_guard(task, port, 0x3333444411112222ULL, 1) || mach_port_assert_attributes(task, port, 8, guard, 2)) return 16;
    uint32_t fast[10], mig[17];
    count = 10;
    if (mach_port_get_attributes(task, port, 2, fast, &count) || count != 10) return 17;
    count = 17;
    if (_kernelrpc_mach_port_get_attributes(task, port, 7, mig, &count) || count != 17) return 18;
    for (unsigned i = 0; i < 10; ++i) if (fast[i] != mig[i]) return 19;
    if (fast[0] != 1 || fast[1] != 19 || fast[2] != 7 || (fast[9] & 6) != 6) return 20;
    if (mach_port_unguard(task, port, 0x3333444411112222ULL)) return 21;

    struct ipc_entry* table = 0;
    struct ipc_space space;
    void* tree = (void*)1;
    uint32_t n_tree = 1, basic[6];
    if (mach_port_space_basic_info(task, basic)) return 22;
    if (mach_port_space_info(task, &space, &table, &count, &tree, &n_tree)) return 23;
    if (!table || count != space.size || count != basic[1] || space.mask != 255 || tree || n_tree) return 24;
    uint32_t active = 0, found = 0;
    for (uint32_t i = 1; i < count; ++i) {
        if (!table[i].type) continue;
        ++active;
        if (table[i].name == port && table[i].type == 0x20000) found |= 1;
        if (table[i].name == set && table[i].type == 0x80000) found |= 2;
        if (table[i].name == task && table[i].type == 0x10000 && table[i].refs) found |= 4;
    }
    if (found != 7 || active != basic[3]) return 25;
    if (mach_vm_deallocate(task, (uintptr_t)table, count * sizeof(*table))) return 26;
    char service[256];
    int lost = 0;
    if (mach_port_get_service_port_info(task, port, service) != 46 ||
        _kernelrpc_mach_port_special_reply_port_reset_link(task, port, &lost) != 46) return 27;
    if (mach_port_destroy(task, port) || mach_port_destroy(task, set)) return 28;
    puts("stock port namespace metadata ok");
    return 43;
}
