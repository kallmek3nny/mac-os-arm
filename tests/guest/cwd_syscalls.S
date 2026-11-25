#include "file_syscalls.S"

.globl _dir_chdir
_dir_chdir:
    mov x16, #12
    b Lfile_syscall
.globl _dir_fchdir
_dir_fchdir:
    mov x16, #13
    b Lfile_syscall
.globl _dir_stat
_dir_stat:
    mov x16, #338
    b Lfile_syscall
