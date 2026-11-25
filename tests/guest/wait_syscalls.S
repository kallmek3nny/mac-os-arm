#include "time_syscalls.S"

.globl _raw_wait_until
_raw_wait_until:
    mov w16, #-90
    svc #0x80
    ret
.globl _raw_clock_sleep
_raw_clock_sleep:
    mov w16, #-62
    svc #0x80
    ret
