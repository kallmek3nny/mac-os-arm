#include "hardlink_syscalls.S"

.globl _path_symlink
_path_symlink:
    mov x16, #57
    b Lfile_syscall
.globl _at_symlink
_at_symlink:
    mov x16, #474
    b Lfile_syscall
