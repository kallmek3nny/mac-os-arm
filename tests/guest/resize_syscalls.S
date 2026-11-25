#include "at_syscalls.S"

.globl _path_truncate
_path_truncate:
    mov x16, #200
    b Lfile_syscall
.globl _file_truncate
_file_truncate:
    mov x16, #201
    b Lfile_syscall
