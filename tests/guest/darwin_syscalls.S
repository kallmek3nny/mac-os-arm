// Darwin ARM64 BSD trap ABI: x16 is the syscall number, svc #0x80 enters
// the kernel, and carry reports a positive errno in x0. These freestanding
// veneers return negative errno values; no libSystem or host SDK is needed.
.text
.p2align 2
.globl _darwin_read
_darwin_read:
    mov x16, #3
    b Lsyscall

.globl _darwin_write
_darwin_write:
    mov x16, #4
    b Lsyscall

.globl _darwin_open
_darwin_open:
    mov x16, #5
    b Lsyscall

.globl _darwin_wait4
_darwin_wait4:
    mov x16, #7
    b Lsyscall

.globl _darwin_getpid
_darwin_getpid:
    mov x16, #20
    b Lsyscall

.globl _darwin_kill
_darwin_kill:
    mov x16, #37
    b Lsyscall

.globl _darwin_execve
_darwin_execve:
    mov x16, #59
    b Lsyscall

.globl _darwin_waitid
_darwin_waitid:
    mov x16, #173
    b Lsyscall

.globl _darwin_getppid
_darwin_getppid:
    mov x16, #39
    b Lsyscall

.globl _darwin_umask
_darwin_umask:
    mov x16, #60
    b Lsyscall

.globl _darwin_getpgrp
_darwin_getpgrp:
    mov x16, #81
    b Lsyscall

.globl _darwin_setpriority
_darwin_setpriority:
    mov x16, #96
    b Lsyscall

.globl _darwin_getpriority
_darwin_getpriority:
    mov x16, #100
    b Lsyscall

.globl _darwin_proc_info
_darwin_proc_info:
    mov x16, #336
    b Lsyscall

.globl _darwin_sysctl
_darwin_sysctl:
    mov x16, #202
    b Lsyscall

.globl _darwin_fcntl
_darwin_fcntl:
    mov x16, #92
    b Lsyscall

.globl _darwin_spawn
_darwin_spawn:
    mov x16, #244
    b Lsyscall

.globl _darwin_unknown
_darwin_unknown:
    mov x16, #65535
Lsyscall:
    svc #0x80
    b.cc Lreturn
    neg x0, x0
Lreturn:
    ret
