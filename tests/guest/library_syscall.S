.text
.p2align 2
.globl _library_getpid
_library_getpid:
    mov x16, #20
    svc #0x80
    ret
