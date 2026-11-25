#include "sysctl_syscalls.S"

.globl _mach_host_self
_mach_host_self:
    mov x16, #-29
    svc #0x80
    ret
.globl _mach_task_self
_mach_task_self:
    mov x16, #-28
    svc #0x80
    ret
.globl _mach_reply_port
_mach_reply_port:
    mov x16, #-26
    svc #0x80
    ret
.globl _mach_port_deallocate
_mach_port_deallocate:
    mov x16, #-18
    svc #0x80
    ret
.globl _mach_message
_mach_message:
    mov x16, #-31
    svc #0x80
    ret
