#include "file_map_syscalls.S"

.globl _vm_advise
_vm_advise:
    mov x16, #75
    b Lfile_syscall
.globl _vm_mincore
_vm_mincore:
    mov x16, #78
    b Lfile_syscall
.globl _vm_sync
_vm_sync:
    mov x16, #65
    b Lfile_syscall
