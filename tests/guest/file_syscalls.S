.text
.p2align 2
.globl _file_open
_file_open:
    mov x16, #5
    b Lfile_syscall
.globl _file_open_nocancel
_file_open_nocancel:
    mov x16, #398
    b Lfile_syscall
.globl _file_read
_file_read:
    mov x16, #3
    b Lfile_syscall
.globl _file_write
_file_write:
    mov x16, #4
    b Lfile_syscall
.globl _file_pread
_file_pread:
    mov x16, #153
    b Lfile_syscall
.globl _file_seek
_file_seek:
    mov x16, #199
    b Lfile_syscall
.globl _file_dup
_file_dup:
    mov x16, #41
    b Lfile_syscall
.globl _file_close
_file_close:
    mov x16, #6
    b Lfile_syscall
.globl _file_fcntl
_file_fcntl:
    mov x16, #92
    b Lfile_syscall
.globl _file_stat
_file_stat:
    mov x16, #339
Lfile_syscall:
    svc #0x80
    b.cc Lfile_return
    neg x0, x0
Lfile_return:
    ret
