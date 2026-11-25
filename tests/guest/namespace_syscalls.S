#include "directory_syscalls.S"

.globl _path_mkdir
_path_mkdir:
    mov x16, #136
    b Lfile_syscall
.globl _path_rmdir
_path_rmdir:
    mov x16, #137
    b Lfile_syscall
