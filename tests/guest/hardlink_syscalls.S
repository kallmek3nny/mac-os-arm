#include "resize_syscalls.S"

.globl _path_link
_path_link:
    mov x16, #9
    b Lfile_syscall
.globl _at_link
_at_link:
    mov x16, #471
    b Lfile_syscall
