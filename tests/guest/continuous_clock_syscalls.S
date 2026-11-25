#include "time_syscalls.S"

.globl _continuous_time_kernel
_continuous_time_kernel:
    mov w16, #-4
    svc #0x80
    ret
