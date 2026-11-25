#include "semaphore_syscalls.S"

.globl _current_thread_port
_current_thread_port:
    mov w16, #-27
    svc #0x80
    ret
.globl _semaphore_signal_thread
_semaphore_signal_thread:
    mov w16, #-35
    svc #0x80
    ret
.globl _thread_done
_thread_done:
    mov x0, #0
    mov x1, #0
    mov x2, #0
    mov x3, #0
    mov w16, #361
    svc #0x80
    brk #0
