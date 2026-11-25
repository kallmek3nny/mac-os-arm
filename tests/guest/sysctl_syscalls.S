#include "file_map_syscalls.S"

.globl _raw_sysctl
_raw_sysctl:
    mov x16, #202
    b Lfile_syscall
.globl _raw_sysctlbyname
_raw_sysctlbyname:
    mov x16, #274
    b Lfile_syscall
