#include "rename_syscalls.S"

.globl _path_lstat
_path_lstat:
    mov x16, #340
    b Lfile_syscall
.globl _path_readlink
_path_readlink:
    mov x16, #58
    b Lfile_syscall
