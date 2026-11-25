#include "mach_host_syscalls.S"

.globl _timebase_info
_timebase_info:
    mov w16, #-89
    svc #0x80
    ret
.globl _absolute_time_kernel
_absolute_time_kernel:
    mov w16, #-3
    svc #0x80
    ret
.globl _raw_gettimeofday
_raw_gettimeofday:
    mov w16, #116
    b Lfile_syscall
