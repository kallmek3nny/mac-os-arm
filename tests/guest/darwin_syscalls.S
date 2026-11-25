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

.globl _darwin_unknown
_darwin_unknown:
    mov x16, #65535
Lsyscall:
    svc #0x80
    b.cc Lreturn
    neg x0, x0
Lreturn:
    ret
