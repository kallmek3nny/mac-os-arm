#include "cooperative_semaphore_syscalls.S"

.globl _mach_message_overwrite
_mach_message_overwrite:
    mov w16, #-32
    svc #0x80
    ret
.globl _mach_message2
_mach_message2:
    mov w16, #-47
    svc #0x80
    ret
.globl _guest_pid
_guest_pid:
    mov w16, #20
    svc #0x80
    ret
.globl _guest_euid
_guest_euid:
    mov w16, #25
    svc #0x80
    ret
.globl _guest_egid
_guest_egid:
    mov w16, #43
    svc #0x80
    ret
.globl _vm_deallocate
_vm_deallocate:
    mov w16, #-12
    svc #0x80
    ret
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
.globl _port_move_member
_port_move_member:
    mov w16, #-20
    svc #0x80
    ret
.globl _port_insert_right
_port_insert_right:
    mov w16, #-21
    svc #0x80
    ret
.globl _port_insert_member
_port_insert_member:
    mov w16, #-22
    svc #0x80
    ret
.globl _port_extract_member
_port_extract_member:
    mov w16, #-23
    svc #0x80
    ret
.globl _port_construct
_port_construct:
    mov w16, #-24
    svc #0x80
    ret
.globl _port_destruct
_port_destruct:
    mov w16, #-25
    svc #0x80
    ret
.globl _port_type
_port_type:
    mov w16, #-76
    svc #0x80
    ret
