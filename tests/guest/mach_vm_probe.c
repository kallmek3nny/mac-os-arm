#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

extern int puts(const char *s);
extern int memcmp(const void *a, const void *b, size_t n);
extern void *memcpy(void *dst, const void *src, size_t n);
extern void *memset(void *dst, int c, size_t n);

extern uint32_t mach_task_self_;
extern int32_t mach_vm_allocate(uint32_t target, uint64_t *address, uint64_t size, int flags);
extern int32_t mach_vm_deallocate(uint32_t target, uint64_t address, uint64_t size);
extern int32_t mach_vm_protect(uint32_t target, uint64_t address, uint64_t size, int set_max, int32_t prot);
extern int32_t mach_vm_inherit(uint32_t target, uint64_t address, uint64_t size, uint32_t inh);
extern int32_t mach_vm_read(uint32_t target, uint64_t address, uint64_t size, uint64_t *data, uint32_t *dataCnt);
extern int32_t mach_vm_read_overwrite(uint32_t target, uint64_t address, uint64_t size, uint64_t data, uint64_t *outsize);
extern int32_t mach_vm_write(uint32_t target, uint64_t address, uint64_t data, uint32_t dataCnt);
extern int32_t mach_vm_copy(uint32_t target, uint64_t src, uint64_t size, uint64_t dst);
extern int32_t mach_vm_msync(uint32_t target, uint64_t address, uint64_t size, uint32_t sync_flags);
extern int32_t mach_vm_behavior_set(uint32_t target, uint64_t address, uint64_t size, int32_t behavior);
extern int32_t mach_vm_region(uint32_t target, uint64_t *address, uint64_t *size, int32_t flavor,
                              int32_t *info, uint32_t *infoCnt, uint32_t *object_name);
extern int32_t mach_vm_region_recurse(uint32_t target, uint64_t *address, uint64_t *size,
                                      uint32_t *nesting_depth, int32_t *info, uint32_t *infoCnt);
extern int32_t mach_vm_page_range_query(uint32_t target, uint64_t address, uint64_t size,
                                        uint64_t dispositions, uint64_t *dispositions_count);

static int fail(const char *msg) {
    puts(msg);
    return 1;
}

int main(void) {
    uint32_t task = mach_task_self_;
    uint64_t base = 0;
    if (mach_vm_allocate(task, &base, 0x8000ULL /* 2 pages */, 1 /* VM_FLAGS_ANYWHERE */) != 0 || base == 0) {
        return fail("mach_vm_allocate failed");
    }

    // Seed first page (leaving second page untouched) and set sequential behavior.
    const char payload[24] = "STOCK_MACH_VM_MIG_OK_43!";
    memcpy((void *)base, payload, 24U);

    if (mach_vm_behavior_set(task, base, 0x8000ULL, 2 /* VM_BEHAVIOR_SEQUENTIAL */) != 0) {
        return fail("mach_vm_behavior_set failed");
    }
    if (mach_vm_inherit(task, base, 0x8000ULL, 1 /* VM_INHERIT_COPY */) != 0) {
        return fail("mach_vm_inherit failed");
    }
    if (mach_vm_msync(task, base, 0x8000ULL, 2 /* VM_SYNC_SYNCHRONOUS */) != 0) {
        return fail("mach_vm_msync failed");
    }

    // 1. mach_vm_region(VM_REGION_BASIC_INFO_64 = 9)
    uint64_t q_addr = base + 0x123ULL;
    uint64_t q_size = 0;
    int32_t basic_info[10];
    uint32_t basic_cnt = 9U;
    uint32_t obj_name = 0;
    memset(basic_info, 0, sizeof(basic_info));
    if (mach_vm_region(task, &q_addr, &q_size, 9, basic_info, &basic_cnt, &obj_name) != 0) {
        return fail("mach_vm_region BASIC_INFO_64 failed");
    }
    if (q_addr != base || q_size != 0x8000ULL || basic_cnt != 9U ||
        basic_info[0] != 3 /* RW */ || basic_info[7] != 2 /* SEQUENTIAL */) {
        return fail("mach_vm_region BASIC_INFO_64 mismatch");
    }

    // 2. mach_vm_region_recurse(VM_REGION_SUBMAP_INFO_COUNT_64 = 19)
    q_addr = base;
    q_size = 0;
    uint32_t depth = 0;
    int32_t submap_info[21];
    uint32_t submap_cnt = 19U;
    memset(submap_info, 0, sizeof(submap_info));
    if (mach_vm_region_recurse(task, &q_addr, &q_size, &depth, submap_info, &submap_cnt) != 0) {
        return fail("mach_vm_region_recurse failed");
    }
    if (q_addr != base || q_size != 0x8000ULL || submap_cnt != 19U ||
        submap_info[0] != 3 || submap_info[6] != 1 /* 1 resident page */ ||
        submap_info[9] != 1 /* 1 dirty page */) {
        return fail("mach_vm_region_recurse mismatch");
    }

    // 3. mach_vm_page_range_query: page 0 PRESENT|DIRTY (0x11), page 1 untouched (0)
    int32_t disps[2] = {-1, -1};
    uint64_t dcnt = 2ULL;
    if (mach_vm_page_range_query(task, base, 0x8000ULL, (uint64_t)(uintptr_t)disps, &dcnt) != 0 ||
        dcnt != 2ULL || (disps[0] & 0x11) != 0x11 || disps[1] != 0) {
        return fail("mach_vm_page_range_query mismatch");
    }

    // 4. mach_vm_read_overwrite: valid + unmapped safe error (KERN_INVALID_ADDRESS = 1)
    char rbuf[32];
    memset(rbuf, 0, sizeof(rbuf));
    uint64_t outsz = 0;
    if (mach_vm_read_overwrite(task, base, 24ULL, (uint64_t)(uintptr_t)rbuf, &outsz) != 0 ||
        outsz != 24ULL || memcmp(rbuf, payload, 24U) != 0) {
        return fail("mach_vm_read_overwrite valid read failed");
    }
    // __PAGEZERO (0x0..0x100000000) is mapped PROT_NONE -> KERN_PROTECTION_FAILURE (2);
    // truly unmapped hole above heap -> KERN_INVALID_ADDRESS (1).
    if (mach_vm_read_overwrite(task, 0x12340000ULL, 16ULL, (uint64_t)(uintptr_t)rbuf, &outsz) != 2) {
        return fail("mach_vm_read_overwrite __PAGEZERO did not return KERN_PROTECTION_FAILURE");
    }
    if (mach_vm_read_overwrite(task, 0x6f0000000ULL, 16ULL, (uint64_t)(uintptr_t)rbuf, &outsz) != 1) {
        return fail("mach_vm_read_overwrite unmapped did not return KERN_INVALID_ADDRESS");
    }

    // 5. mach_vm_read: receives kernel-allocated OOL copy, verify bytes, then deallocate it!
    uint64_t ool_ptr = 0;
    uint32_t ool_cnt = 0;
    if (mach_vm_read(task, base, 24ULL, &ool_ptr, &ool_cnt) != 0 ||
        ool_ptr == 0 || ool_cnt != 24U || memcmp((const void *)ool_ptr, payload, 24U) != 0) {
        return fail("mach_vm_read OOL failed");
    }
    if (mach_vm_deallocate(task, ool_ptr, ool_cnt) != 0) {
        return fail("mach_vm_deallocate OOL copy failed");
    }

    // 6. mach_vm_write + mach_vm_copy + RO protection check!
    const char upd[24] = "UPDATED_VIA_VM_WRITE_OK!";
    if (mach_vm_write(task, base + 0x1000ULL, (uint64_t)(uintptr_t)upd, 24U) != 0 ||
        memcmp((const void *)(base + 0x1000ULL), upd, 24U) != 0) {
        return fail("mach_vm_write RW failed");
    }
    if (mach_vm_copy(task, base + 0x1000ULL, 24ULL, base + 0x2000ULL) != 0 ||
        memcmp((const void *)(base + 0x2000ULL), upd, 24U) != 0) {
        return fail("mach_vm_copy failed");
    }

    if (mach_vm_protect(task, base, 0x4000ULL, 0, 1 /* VM_PROT_READ */) != 0) {
        return fail("mach_vm_protect RO failed");
    }
    if (mach_vm_write(task, base, (uint64_t)(uintptr_t)upd, 24U) != 2 /* KERN_PROTECTION_FAILURE */) {
        return fail("mach_vm_write RO did not return KERN_PROTECTION_FAILURE");
    }

    if (mach_vm_deallocate(task, base, 0x8000ULL) != 0) {
        return fail("mach_vm_deallocate failed");
    }

    puts("stock mach vm ok");
    return 43;
}
