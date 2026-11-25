#include "wait_syscalls.S"

.globl _semaphore_signal
_semaphore_signal:
    mov w16, #-33
    svc #0x80
    ret
.globl _semaphore_signal_all
_semaphore_signal_all:
    mov w16, #-34
    svc #0x80
    ret
.globl _semaphore_wait
_semaphore_wait:
    mov w16, #-36
    svc #0x80
    ret
.globl _semaphore_wait_signal
_semaphore_wait_signal:
    mov w16, #-37
    svc #0x80
    ret
.globl _semaphore_timedwait
_semaphore_timedwait:
    mov w16, #-38
    svc #0x80
    ret
.globl _semaphore_timedwait_signal
_semaphore_timedwait_signal:
    mov w16, #-39
    svc #0x80
    ret
.globl _semwait_signal
_semwait_signal:
    mov w16, #334
    b Lfile_syscall
.globl _semwait_signal_nocancel
_semwait_signal_nocancel:
    mov w16, #423
    b Lfile_syscall
