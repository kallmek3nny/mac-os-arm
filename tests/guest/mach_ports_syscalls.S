#include "cooperative_semaphore_syscalls.S"

.globl _port_allocate
_port_allocate:
    mov w16, #-16
    svc #0x80
    ret
.globl _port_mod_refs
_port_mod_refs:
    mov w16, #-19
    svc #0x80
    ret
.globl _port_insert_right
_port_insert_right:
    mov w16, #-21
    svc #0x80
    ret
.globl _port_construct
_port_construct:
    mov w16, #-24
    svc #0x80
    ret
.globl _port_type
_port_type:
    mov w16, #-76
    svc #0x80
    ret
