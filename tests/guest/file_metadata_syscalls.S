#include "at_syscalls.S"

.globl _path_access
_path_access:
    mov x16, #33
    b Lfile_syscall
.globl _at_access
_at_access:
    mov x16, #466
    b Lfile_syscall
.globl _path_utimes
_path_utimes:
    mov x16, #138
    b Lfile_syscall
.globl _file_utimes
_file_utimes:
    mov x16, #139
    b Lfile_syscall
