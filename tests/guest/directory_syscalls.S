#include "cwd_syscalls.S"

.globl _dir_entries
_dir_entries:
    mov x16, #344
    b Lfile_syscall
