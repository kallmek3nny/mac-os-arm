#include "rename_syscalls.S"

.globl _path_statfs
_path_statfs:
    mov x16, #345
    b Lfile_syscall
.globl _fd_statfs
_fd_statfs:
    mov x16, #346
    b Lfile_syscall
.globl _mount_list
_mount_list:
    mov x16, #347
    b Lfile_syscall
.globl _path_attrs
_path_attrs:
    mov x16, #220
    b Lfile_syscall
.globl _fd_attrs
_fd_attrs:
    mov x16, #228
    b Lfile_syscall
