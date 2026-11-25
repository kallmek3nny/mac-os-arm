#include "directory_syscalls.S"

.globl _path_unlink
_path_unlink:
    mov x16, #10
    b Lfile_syscall
.globl _file_pwrite
_file_pwrite:
    mov x16, #154
    b Lfile_syscall
.globl _file_sync
_file_sync:
    mov x16, #95
    b Lfile_syscall
