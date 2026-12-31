#include <stddef.h>
#include <stdint.h>

extern int puts(const char* s);
extern int memcmp(const void* a, const void* b, size_t n);
extern void* memcpy(void* dst, const void* src, size_t n);
extern void* memset(void* dst, int c, size_t n);

typedef uint32_t mach_port_t;
typedef uint64_t mach_vm_address_t;
typedef uint64_t mach_vm_size_t;
typedef uint64_t mach_vm_offset_t;
typedef uint64_t memory_object_size_t;
typedef uint64_t memory_object_offset_t;
typedef int32_t vm_prot_t;
typedef uint32_t vm_inherit_t;
typedef int32_t kern_return_t;

extern mach_port_t mach_task_self_;
extern kern_return_t mach_port_deallocate(mach_port_t task, mach_port_t name);
extern kern_return_t mach_vm_allocate(mach_port_t target, mach_vm_address_t* address, mach_vm_size_t size, int flags);
extern kern_return_t mach_vm_deallocate(mach_port_t target, mach_vm_address_t address, mach_vm_size_t size);
extern kern_return_t mach_make_memory_entry_64(
    mach_port_t target_task, memory_object_size_t* size, memory_object_offset_t offset,
    vm_prot_t permission, mach_port_t* object_handle, mach_port_t parent_entry);
extern kern_return_t mach_vm_map(
    mach_port_t target_task, mach_vm_address_t* address, mach_vm_size_t size, mach_vm_offset_t mask,
    int flags, mach_port_t object, memory_object_offset_t offset, int copy,
    vm_prot_t cur_protection, vm_prot_t max_protection, vm_inherit_t inheritance);
extern kern_return_t mach_vm_remap(
    mach_port_t target_task, mach_vm_address_t* target_address, mach_vm_size_t size, mach_vm_offset_t mask,
    int flags, mach_port_t src_task, mach_vm_address_t src_address, int copy,
    vm_prot_t* cur_protection, vm_prot_t* max_protection, vm_inherit_t inheritance);
extern kern_return_t mach_vm_purgable_control(
    mach_port_t target_task, mach_vm_address_t address, int control, int* state);
struct vm_purgeable_stat { uint64_t count, size; };
struct vm_purgeable_info {
    struct vm_purgeable_stat fifo[8], obsolete, lifo[8];
};
extern kern_return_t task_purgable_info(mach_port_t task, struct vm_purgeable_info* info);

typedef void* xpc_object_t;
extern xpc_object_t xpc_shmem_create(void* region, size_t length);
extern size_t xpc_shmem_map(xpc_object_t xshmem, void** region);
extern xpc_object_t xpc_dictionary_create(const char* const* keys, const xpc_object_t* values, size_t count);
extern void xpc_dictionary_set_value(xpc_object_t xdict, const char* key, xpc_object_t value);
extern xpc_object_t xpc_dictionary_get_value(xpc_object_t xdict, const char* key);
extern void xpc_release(xpc_object_t object);

#define VM_FLAGS_ANYWHERE 0x0001
#define VM_FLAGS_PURGABLE 0x0002
#define VM_FLAGS_OVERWRITE 0x4000
#define VM_PROT_READ 0x01
#define VM_PROT_WRITE 0x02
#define VM_PROT_IS_MASK 0x40
#define MAP_MEM_NAMED_CREATE 0x020000
#define VM_INHERIT_SHARE 0
#define VM_INHERIT_COPY 1
#define VM_PURGABLE_SET_STATE 0
#define VM_PURGABLE_GET_STATE 1
#define VM_PURGABLE_PURGE_ALL 2
#define VM_PURGABLE_NONVOLATILE 0
#define VM_PURGABLE_VOLATILE 1
#define VM_PURGABLE_EMPTY 2
#define VM_PURGABLE_BEHAVIOR_LIFO 0x40
#define VM_VOLATILE_GROUP_7 0x700

int main(void) {
    const mach_vm_size_t kPage = 16384ULL;
    mach_port_t self = mach_task_self_;

    // 1. Unmodified stock libxpc xpc_shmem_create + xpc_dictionary + xpc_shmem_map live coherence!
    mach_vm_address_t xpc_buf = 0;
    if (mach_vm_allocate(self, &xpc_buf, 2U * kPage, VM_FLAGS_ANYWHERE) != 0) return 10;
    memcpy((void*)xpc_buf, "XPC_SHMEM_INIT_47", 17);
    xpc_object_t shmem = xpc_shmem_create((void*)xpc_buf, (size_t)(2U * kPage));
    if (!shmem) return 11;

    xpc_object_t dict = xpc_dictionary_create(0, 0, 0);
    if (!dict) return 12;
    xpc_dictionary_set_value(dict, "buf", shmem);
    xpc_object_t got = xpc_dictionary_get_value(dict, "buf");
    if (!got) return 13;

    void* xpc_mapped = 0;
    size_t mapped_len = xpc_shmem_map(got, &xpc_mapped);
    if (mapped_len != (size_t)(2U * kPage) || !xpc_mapped || xpc_mapped == (void*)xpc_buf) return 14;
    if (memcmp(xpc_mapped, "XPC_SHMEM_INIT_47", 17) != 0) return 15;
    // Live bidirectional write through xpc_shmem view!
    memcpy((char*)xpc_mapped + 64, "LIVE_FROM_MAPPED", 16);
    if (memcmp((const char*)xpc_buf + 64, "LIVE_FROM_MAPPED", 16) != 0) return 16;
    memcpy((char*)xpc_buf + kPage + 8, "LIVE_PAGE_TWO", 13);
    if (memcmp((const char*)xpc_mapped + kPage + 8, "LIVE_PAGE_TWO", 13) != 0) return 17;
    mach_vm_deallocate(self, (mach_vm_address_t)xpc_mapped, 2U * kPage);
    xpc_release(dict);
    xpc_release(shmem);
    mach_vm_deallocate(self, xpc_buf, 2U * kPage);

    // 2. Stock mach_make_memory_entry_64 (NAMED_CREATE + sub-entry) + mach_vm_map (shared & copy=1)
    memory_object_size_t esz = 2U * kPage;
    mach_port_t mem_entry = 0;
    if (mach_make_memory_entry_64(self, &esz, 0, VM_PROT_READ | VM_PROT_WRITE | MAP_MEM_NAMED_CREATE,
                                  &mem_entry, 0) != 0 || mem_entry == 0) return 20;
    mach_vm_address_t v1 = 0, v2 = 0, vcopy = 0;
    if (mach_vm_map(self, &v1, 2U * kPage, 0, VM_FLAGS_ANYWHERE, mem_entry, 0, 0,
                    VM_PROT_READ | VM_PROT_WRITE | VM_PROT_IS_MASK,
                    VM_PROT_READ | VM_PROT_WRITE | VM_PROT_IS_MASK, VM_INHERIT_SHARE) != 0) return 21;
    memcpy((char*)v1 + kPage + 16, "SUB_ENTRY_DATA", 14);

    // Sub-entry for page 1
    memory_object_size_t sub_sz = kPage;
    mach_port_t sub_entry = 0;
    if (mach_make_memory_entry_64(self, &sub_sz, kPage, VM_PROT_READ | VM_PROT_WRITE,
                                  &sub_entry, mem_entry) != 0 || sub_entry == 0) return 22;
    if (mach_vm_map(self, &v2, kPage, 0, VM_FLAGS_ANYWHERE, sub_entry, 0, 0,
                    VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, VM_INHERIT_SHARE) != 0) return 23;
    if (memcmp((const char*)v2 + 16, "SUB_ENTRY_DATA", 14) != 0) return 24;

    // Isolated copy=1 snapshot of sub-entry
    if (mach_vm_map(self, &vcopy, kPage, 0, VM_FLAGS_ANYWHERE, sub_entry, 0, 1,
                    VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, VM_INHERIT_COPY) != 0) return 25;
    memcpy((char*)vcopy + 16, "COPY_ISOLATED!", 14);
    if (memcmp((const char*)v2 + 16, "SUB_ENTRY_DATA", 14) != 0) return 26;
    mach_vm_deallocate(self, vcopy, kPage);
    mach_vm_deallocate(self, v2, kPage);
    mach_vm_deallocate(self, v1, 2U * kPage);
    mach_port_deallocate(self, sub_entry);
    mach_port_deallocate(self, mem_entry);

    // 3. Stock mach_vm_remap mirrored circular ring buffer (copy=0, VM_FLAGS_OVERWRITE) + copy=1
    mach_vm_address_t ring = 0;
    if (mach_vm_allocate(self, &ring, 2U * kPage, VM_FLAGS_ANYWHERE) != 0) return 30;
    mach_vm_address_t second_half = ring + kPage;
    vm_prot_t cur_p = 0, max_p = 0;
    if (mach_vm_remap(self, &second_half, kPage, 0, VM_FLAGS_OVERWRITE,
                      self, ring, 0 /* copy=FALSE */, &cur_p, &max_p, VM_INHERIT_SHARE) != 0) return 31;
    if (second_half != ring + kPage) return 32;
    // Write 8 bytes straddling page boundary [ring + kPage - 4 .. ring + kPage + 4)
    memcpy((char*)ring + kPage - 4, "RINGWRAP", 8);
    if (memcmp((const char*)ring, "WRAP", 4) != 0 ||
        memcmp((const char*)ring + kPage - 4, "RING", 4) != 0) return 33;

    // Copy remap (copy=1, VM_FLAGS_ANYWHERE)
    mach_vm_address_t copy_remap = 0;
    if (mach_vm_remap(self, &copy_remap, kPage, 0, VM_FLAGS_ANYWHERE,
                      self, ring, 1 /* copy=TRUE */, &cur_p, &max_p, VM_INHERIT_COPY) != 0) return 34;
    if (memcmp((const char*)copy_remap, "WRAP", 4) != 0) return 35;
    memcpy((char*)copy_remap, "XXXX", 4);
    if (memcmp((const char*)ring, "WRAP", 4) != 0) return 36;
    mach_vm_deallocate(self, copy_remap, kPage);
    mach_vm_deallocate(self, ring, 2U * kPage);

    // 4. Stock mach_vm_purgable_control
    mach_vm_address_t purg = 0;
    if (mach_vm_allocate(self, &purg, 3 * kPage, VM_FLAGS_ANYWHERE | VM_FLAGS_PURGABLE) != 0) return 40;
    volatile unsigned char* data = (volatile unsigned char*)purg;
    data[0] = 0x57;
    data[2 * kPage] = 0x39;
    struct vm_purgeable_info before, info;
    if (task_purgable_info(self, &before)) return 44;
    int st = VM_PURGABLE_VOLATILE | VM_PURGABLE_BEHAVIOR_LIFO | VM_VOLATILE_GROUP_7;
    if (mach_vm_purgable_control(self, purg, VM_PURGABLE_SET_STATE, &st) != 0 || st != VM_PURGABLE_NONVOLATILE) return 41;
    st = 0;
    if (mach_vm_purgable_control(self, purg, VM_PURGABLE_GET_STATE, &st) != 0 || st != VM_PURGABLE_VOLATILE) return 42;
    if (task_purgable_info(self, &info) || info.lifo[7].count != before.lifo[7].count + 1 ||
        info.lifo[7].size != before.lifo[7].size + 2 * kPage || data[0] != 0x57 || data[2 * kPage] != 0x39) return 45;
    if (mach_vm_purgable_control(self, 0, VM_PURGABLE_PURGE_ALL, &st) ||
        mach_vm_purgable_control(self, purg + kPage, VM_PURGABLE_GET_STATE, &st) || st != VM_PURGABLE_EMPTY) return 46;
    if (task_purgable_info(self, &info) || info.lifo[7].count || info.lifo[7].size) return 47;
    st = VM_PURGABLE_VOLATILE;
    if (mach_vm_purgable_control(self, purg, VM_PURGABLE_SET_STATE, &st) || st != VM_PURGABLE_EMPTY) return 48;
    st = VM_PURGABLE_NONVOLATILE;
    if (mach_vm_purgable_control(self, purg, VM_PURGABLE_SET_STATE, &st) || st != VM_PURGABLE_EMPTY ||
        data[0] || data[kPage] || data[2 * kPage]) return 49;
    data[kPage] = 0xba;
    if (mach_vm_purgable_control(self, 0, VM_PURGABLE_PURGE_ALL, &st) || data[kPage] != 0xba) return 50;
    if (mach_vm_deallocate(self, purg, 3 * kPage)) return 51;

    puts("stock mach vm shmem remap ok");
    return 43;
}
