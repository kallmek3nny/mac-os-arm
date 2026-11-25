#include "symlink_syscalls.S"

.globl _at_open
_at_open:
    mov x16, #463
    b Lfile_syscall
.globl _at_open_nocancel
_at_open_nocancel:
    mov x16, #464
    b Lfile_syscall
.globl _at_stat
_at_stat:
    mov x16, #470
    b Lfile_syscall
.globl _at_readlink
_at_readlink:
    mov x16, #473
    b Lfile_syscall
.globl _at_mkdir
_at_mkdir:
    mov x16, #475
    b Lfile_syscall
.globl _at_unlink
_at_unlink:
    mov x16, #472
    b Lfile_syscall
.globl _at_rename
_at_rename:
    mov x16, #465
    b Lfile_syscall
