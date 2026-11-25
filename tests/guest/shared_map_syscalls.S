#include "file_map_syscalls.S"

.globl _vm_sync
_vm_sync:
    mov x16, #65
    b Lfile_syscall
.globl _vm_sync_nocancel
_vm_sync_nocancel:
    mov x16, #405
    b Lfile_syscall
.globl _file_truncate
_file_truncate:
    mov x16, #201
    b Lfile_syscall
.globl _path_rename
_path_rename:
    mov x16, #128
    b Lfile_syscall
.globl _path_truncate
_path_truncate:
    mov x16, #200
    b Lfile_syscall
