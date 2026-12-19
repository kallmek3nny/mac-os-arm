#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

extern int puts(const char *s);
extern int atoi(const char *s);
extern void *memcpy(void *dst, const void *src, size_t n);
extern void *memset(void *dst, int c, size_t n);
extern int open(const char *path, int oflag, ...);
extern int64_t write(int fd, const void *buf, size_t nbyte);
extern int close(int fd);
extern int unlink(const char *path);
extern int setxattr(const char *path, const char *name, const void *value, size_t size, uint32_t position, int options);
extern int64_t sendmsg(int socket, const void *message, int flags);

struct darwin_iovec {
    void *iov_base;
    size_t iov_len;
};

struct darwin_msghdr {
    void *msg_name;
    uint32_t msg_namelen;
    uint32_t _pad0;
    struct darwin_iovec *msg_iov;
    int32_t msg_iovlen;
    uint32_t _pad1;
    void *msg_control;
    uint32_t msg_controllen;
    int32_t msg_flags;
};

struct darwin_cmsghdr {
    uint32_t cmsg_len;
    int32_t cmsg_level;
    int32_t cmsg_type;
};

static int fail(const char *msg) {
    puts(msg);
    return 1;
}

int main(int argc, char **argv) {
    if (argc < 2) return fail("kq helper missing sock fd arg");
    int sock_fd = atoi(argv[1]);
    if (sock_fd < 0) return fail("kq helper invalid sock fd");

    // 1. Append to parent's watched file AND attach an xattr (triggers cross-process DISPATCH_SOURCE_TYPE_VNODE!).
    int wfd = open("/work/dispatch_watch.txt", 0x000a /* O_RDWR | O_APPEND */);
    if (wfd < 0) return fail("kq helper open dispatch_watch.txt failed");
    if (write(wfd, "_FROM_CHILD", 11U) != 11) {
        close(wfd);
        return fail("kq helper append failed");
    }
    close(wfd);
    if (setxattr("/work/dispatch_watch.txt", "user.vnode_ping", "1", 1U, 0, 0) != 0) {
        return fail("kq helper setxattr failed");
    }

    // 2. Create a secret file, open it O_RDONLY, send the open FD over AF_UNIX via SCM_RIGHTS, and unlink it!
    int sfd = open("/work/secret_from_child.txt", 0x0602 /* O_RDWR|O_CREAT|O_TRUNC */, 0600U);
    if (sfd < 0) return fail("kq helper create secret failed");
    if (write(sfd, "PASSED_VIA_SCM_RIGHTS_43", 24U) != 24) {
        close(sfd);
        return fail("kq helper write secret failed");
    }
    close(sfd);

    int pass_fd = open("/work/secret_from_child.txt", 0 /* O_RDONLY */);
    if (pass_fd < 0) return fail("kq helper reopen secret failed");

    char tag[4] = {'F', 'D', 'O', 'K'};
    struct darwin_iovec iov = {tag, 4U};
    uint8_t cbuf[16];
    memset(cbuf, 0, sizeof(cbuf));
    struct darwin_cmsghdr cmsg = {16U, 0xffff /* SOL_SOCKET */, 1 /* SCM_RIGHTS */};
    memcpy(cbuf, &cmsg, 12U);
    memcpy(cbuf + 12U, &pass_fd, 4U);

    struct darwin_msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = 16U;

    if (sendmsg(sock_fd, &msg, 0) != 4) {
        close(pass_fd);
        return fail("kq helper sendmsg SCM_RIGHTS failed");
    }
    close(pass_fd);
    // Unlink path immediately: parent can ONLY read the secret through the received open file descriptor!
    (void)unlink("/work/secret_from_child.txt");
    close(sock_fd);

    // Exit with distinctive status 19 to verify EVFILT_PROC + DISPATCH_SOURCE_TYPE_PROC + waitid + waitpid!
    return 19;
}
