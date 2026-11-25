#include "unlink_syscalls.S"

.globl _path_rename
_path_rename:
    mov x16, #128
    b Lfile_syscall
