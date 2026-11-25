#include "unlink_syscalls.S"

.globl _vm_map
_vm_map:
    mov x16, #197
    b Lfile_syscall
.globl _vm_unmap
_vm_unmap:
    mov x16, #73
    b Lfile_syscall
.globl _vm_protect
_vm_protect:
    mov x16, #74
    b Lfile_syscall
