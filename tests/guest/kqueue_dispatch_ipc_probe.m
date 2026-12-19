#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

extern int puts(const char *s);
extern int memcmp(const void *a, const void *b, size_t n);
extern void *memcpy(void *dst, const void *src, size_t n);
extern void *memset(void *dst, int c, size_t n);

extern int open(const char *path, int oflag, ...);
extern int64_t read(int fd, void *buf, size_t nbyte);
extern int64_t write(int fd, const void *buf, size_t nbyte);
extern int close(int fd);
extern int mkdir(const char *path, uint16_t mode);
extern int unlink(const char *path);
extern int rename(const char *oldpath, const char *newpath);
extern int link(const char *path1, const char *path2);
extern int chmod(const char *path, uint16_t mode);
extern int setxattr(const char *path, const char *name, const void *value, size_t size, uint32_t position, int options);

extern int kqueue(void);
extern int kevent(int kq, const void *changelist, int nchanges, void *eventlist, int nevents, const void *timeout);
extern int socketpair(int domain, int type, int protocol, int sv[2]);
extern int64_t recvmsg(int socket, void *message, int flags);
extern int posix_spawn(int32_t *pid, const char *path, const void *file_actions,
                       const void *attrp, char *const argv[], char *const envp[]);
extern int waitid(uint32_t idtype, uint32_t id, void *infop, int options);
extern int32_t waitpid(int32_t pid, int *stat_loc, int options);

typedef void *dispatch_queue_t;
typedef void *dispatch_semaphore_t;
typedef void *dispatch_source_t;
typedef const void *dispatch_source_type_t;
typedef uint64_t dispatch_time_t;

extern const struct dispatch_source_type_s _dispatch_source_type_vnode;
extern const struct dispatch_source_type_s _dispatch_source_type_proc;
extern dispatch_queue_t dispatch_queue_create(const char *label, void *attr);
extern dispatch_semaphore_t dispatch_semaphore_create(long value);
extern long dispatch_semaphore_signal(dispatch_semaphore_t dsema);
extern long dispatch_semaphore_wait(dispatch_semaphore_t dsema, dispatch_time_t timeout);
extern dispatch_time_t dispatch_time(dispatch_time_t when, int64_t delta);
extern dispatch_source_t dispatch_source_create(dispatch_source_type_t type, uintptr_t handle,
                                                unsigned long mask, dispatch_queue_t queue);
extern void dispatch_source_set_event_handler(dispatch_source_t source, void (^handler)(void));
extern unsigned long dispatch_source_get_data(dispatch_source_t source);
extern void dispatch_source_cancel(dispatch_source_t source);
extern void dispatch_resume(void *object);
extern void dispatch_release(void *object);

struct darwin_kevent {
    uint64_t ident;
    int16_t filter;
    uint16_t flags;
    uint32_t fflags;
    int64_t data;
    void *udata;
};

struct darwin_timespec {
    int64_t tv_sec;
    int64_t tv_nsec;
};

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

struct darwin_siginfo {
    int32_t si_signo;
    int32_t si_errno;
    int32_t si_code;
    int32_t si_pid;
    uint32_t si_uid;
    int32_t si_status;
    uint64_t rest[10];
};

static int fail(const char *msg) {
    puts(msg);
    return 1;
}

static void format_uint(char *out, int val) {
    char tmp[16];
    int n = 0;
    if (val == 0) tmp[n++] = '0';
    while (val > 0) {
        tmp[n++] = (char)('0' + (val % 10));
        val /= 10;
    }
    for (int i = 0; i < n; ++i) out[i] = tmp[n - 1 - i];
    out[n] = '\0';
}

int main(void) {
    if (mkdir("/work", 0755U) != 0) return fail("mkdir /work failed");

    // 1. Raw BSD kqueue EVFILT_VNODE watching BOTH a file and its parent directory!
    int wfd = open("/work/watched.txt", 0x0602 /* O_RDWR|O_CREAT|O_TRUNC */, 0644U);
    if (wfd < 0) return fail("create watched.txt failed");
    if (write(wfd, "INIT", 4U) != 4) return fail("write INIT failed");
    int dfd = open("/work", 0 /* O_RDONLY */);
    if (dfd < 0) return fail("open /work failed");

    int kq = kqueue();
    if (kq < 0) return fail("kqueue failed");

    struct darwin_kevent regs[2];
    memset(regs, 0, sizeof(regs));
    regs[0].ident = (uint64_t)wfd;
    regs[0].filter = -4; // EVFILT_VNODE
    regs[0].flags = 0x0025U; // EV_ADD | EV_ENABLE | EV_CLEAR
    regs[0].fflags = 0x3fU; // DELETE|WRITE|EXTEND|ATTRIB|LINK|RENAME
    regs[1].ident = (uint64_t)dfd;
    regs[1].filter = -4; // EVFILT_VNODE
    regs[1].flags = 0x0025U;
    regs[1].fflags = 0x02U; // NOTE_WRITE
    struct darwin_timespec zero_ts = {0, 0};
    if (kevent(kq, regs, 2, NULL, 0, &zero_ts) != 0) return fail("kevent add vnode failed");

    // Write + extend -> NOTE_WRITE | NOTE_EXTEND
    if (write(wfd, "_EXT", 4U) != 4) return fail("extend write failed");
    struct darwin_kevent ev[4];
    int nev = kevent(kq, NULL, 0, ev, 4, &zero_ts);
    if (nev != 1 || ev[0].ident != (uint64_t)wfd || (ev[0].fflags & 0x06U) != 0x06U) {
        return fail("kqueue EVFILT_VNODE WRITE|EXTEND mismatch");
    }

    // chmod + setxattr -> NOTE_ATTRIB (0x08)
    if (chmod("/work/watched.txt", 0600U) != 0) return fail("chmod failed");
    nev = kevent(kq, NULL, 0, ev, 4, &zero_ts);
    if (nev != 1 || ev[0].ident != (uint64_t)wfd || (ev[0].fflags & 0x08U) == 0U) {
        return fail("kqueue EVFILT_VNODE ATTRIB mismatch");
    }

    // Hardlink -> NOTE_LINK (0x10) on file + NOTE_WRITE (0x02) on /work dir!
    if (link("/work/watched.txt", "/work/watched_hl.txt") != 0) return fail("link failed");
    nev = kevent(kq, NULL, 0, ev, 4, &zero_ts);
    bool saw_link = false, saw_dir_write = false;
    for (int i = 0; i < nev; ++i) {
        if (ev[i].ident == (uint64_t)wfd && (ev[i].fflags & 0x10U)) saw_link = true;
        if (ev[i].ident == (uint64_t)dfd && (ev[i].fflags & 0x02U)) saw_dir_write = true;
    }
    if (!saw_link || !saw_dir_write) return fail("kqueue EVFILT_VNODE LINK/dir WRITE mismatch");

    // Rename -> NOTE_RENAME (0x20) on watched file!
    if (rename("/work/watched.txt", "/work/watched_renamed.txt") != 0) return fail("rename failed");
    nev = kevent(kq, NULL, 0, ev, 4, &zero_ts);
    bool saw_rename = false;
    for (int i = 0; i < nev; ++i) {
        if (ev[i].ident == (uint64_t)wfd && (ev[i].fflags & 0x20U)) saw_rename = true;
    }
    if (!saw_rename) return fail("kqueue EVFILT_VNODE RENAME mismatch");

    // Unlink while wfd is STILL OPEN -> NOTE_DELETE (0x01) on unlinked wfd!
    if (unlink("/work/watched_renamed.txt") != 0) return fail("unlink failed");
    nev = kevent(kq, NULL, 0, ev, 4, &zero_ts);
    bool saw_delete = false;
    for (int i = 0; i < nev; ++i) {
        if (ev[i].ident == (uint64_t)wfd && (ev[i].fflags & 0x01U)) saw_delete = true;
    }
    if (!saw_delete) return fail("kqueue EVFILT_VNODE DELETE mismatch");
    close(wfd);
    close(dfd);

    // 2. Unmodified stock libdispatch DISPATCH_SOURCE_TYPE_VNODE + cross-process posix_spawn + AF_UNIX SCM_RIGHTS!
    int df2 = open("/work/dispatch_watch.txt", 0x0602 /* O_RDWR|O_CREAT|O_TRUNC */, 0644U);
    if (df2 < 0) return fail("create dispatch_watch.txt failed");
    if (write(df2, "BASE", 4U) != 4) return fail("write BASE failed");

    dispatch_queue_t q = dispatch_queue_create("com.macosarm.vnode", NULL);
    dispatch_semaphore_t vnode_sem = dispatch_semaphore_create(0);
    __block unsigned long vnode_bits = 0UL;
    dispatch_source_t vsrc = dispatch_source_create(
        &_dispatch_source_type_vnode, (uintptr_t)df2, 0x0eU /* WRITE|EXTEND|ATTRIB */, q);
    if (!vsrc) return fail("dispatch_source_create VNODE failed");
    dispatch_source_set_event_handler(vsrc, ^{
        vnode_bits |= dispatch_source_get_data(vsrc);
        dispatch_semaphore_signal(vnode_sem);
    });
    dispatch_resume(vsrc);

    int sv[2] = {-1, -1};
    if (socketpair(1 /* AF_UNIX */, 1 /* SOCK_STREAM */, 0, sv) != 0) {
        return fail("socketpair AF_UNIX failed");
    }
    char fd_arg[16];
    format_uint(fd_arg, sv[1]);
    char *child_argv[3] = {(char *)"/usr/local/bin/macosarm_kq_helper", fd_arg, NULL};
    char *child_envp[1] = {NULL};
    int32_t child_pid = -1;
    if (posix_spawn(&child_pid, "/usr/local/bin/macosarm_kq_helper", NULL, NULL, child_argv, child_envp) != 0 ||
        child_pid <= 0) {
        return fail("posix_spawn kq helper failed");
    }
    close(sv[1]);

    // 3. Receive child's already-unlinked open file descriptor via AF_UNIX recvmsg SCM_RIGHTS!
    char tag[4] = {0};
    struct darwin_iovec riov = {tag, 4U};
    uint8_t rcbuf[32];
    memset(rcbuf, 0, sizeof(rcbuf));
    struct darwin_msghdr rmsg;
    memset(&rmsg, 0, sizeof(rmsg));
    rmsg.msg_iov = &riov;
    rmsg.msg_iovlen = 1;
    rmsg.msg_control = rcbuf;
    rmsg.msg_controllen = sizeof(rcbuf);
    if (recvmsg(sv[0], &rmsg, 0) != 4 || memcmp(tag, "FDOK", 4U) != 0) {
        return fail("recvmsg SCM_RIGHTS header mismatch");
    }
    if (rmsg.msg_controllen < 16U) return fail("recvmsg missing SCM_RIGHTS control data");
    struct darwin_cmsghdr rcmsg;
    memcpy(&rcmsg, rcbuf, 12U);
    int received_fd = -1;
    memcpy(&received_fd, rcbuf + 12U, 4U);
    if (rcmsg.cmsg_level != 0xffff || rcmsg.cmsg_type != 1 || received_fd < 0) {
        return fail("recvmsg invalid SCM_RIGHTS fd");
    }
    char sbuf[32];
    int64_t sn = read(received_fd, sbuf, sizeof(sbuf));
    close(received_fd);
    close(sv[0]);
    if (sn != 24 || memcmp(sbuf, "PASSED_VIA_SCM_RIGHTS_43", 24U) != 0) {
        return fail("SCM_RIGHTS passed fd read mismatch");
    }

    // 4. Verify libdispatch DISPATCH_SOURCE_TYPE_VNODE fired with child's WRITE|EXTEND|ATTRIB!
    if (dispatch_semaphore_wait(vnode_sem, dispatch_time(0ULL, 2000000000LL)) != 0) {
        return fail("DISPATCH_SOURCE_TYPE_VNODE timed out");
    }
    if ((vnode_bits & 0x0eU) != 0x0eU) {
        return fail("DISPATCH_SOURCE_TYPE_VNODE missing WRITE|EXTEND|ATTRIB");
    }
    dispatch_source_cancel(vsrc);
    dispatch_release(vsrc);
    dispatch_release(vnode_sem);
    close(df2);

    // 5. Verify raw BSD kqueue EVFILT_PROC AND libdispatch DISPATCH_SOURCE_TYPE_PROC for child_pid!
    struct darwin_kevent proc_reg;
    memset(&proc_reg, 0, sizeof(proc_reg));
    proc_reg.ident = (uint64_t)child_pid;
    proc_reg.filter = -5; // EVFILT_PROC
    proc_reg.flags = 0x0005U; // EV_ADD | EV_ENABLE
    proc_reg.fflags = 0x84000000U; // NOTE_EXIT | NOTE_EXITSTATUS
    struct darwin_kevent proc_ev;
    memset(&proc_ev, 0, sizeof(proc_ev));
    if (kevent(kq, &proc_reg, 1, &proc_ev, 1, &zero_ts) != 1 ||
        proc_ev.filter != -5 || (proc_ev.fflags & 0x80000000U) == 0U ||
        ((proc_ev.data >> 8) & 0xff) != 19) {
        return fail("kqueue EVFILT_PROC NOTE_EXIT|NOTE_EXITSTATUS mismatch");
    }
    close(kq);

    dispatch_semaphore_t proc_sem = dispatch_semaphore_create(0);
    __block unsigned long proc_data = 0UL;
    dispatch_source_t psrc = dispatch_source_create(
        &_dispatch_source_type_proc, (uintptr_t)child_pid, 0x80000000UL /* DISPATCH_PROC_EXIT */, q);
    if (!psrc) return fail("dispatch_source_create PROC failed");
    dispatch_source_set_event_handler(psrc, ^{
        proc_data = dispatch_source_get_data(psrc);
        dispatch_semaphore_signal(proc_sem);
    });
    dispatch_resume(psrc);
    if (dispatch_semaphore_wait(proc_sem, dispatch_time(0ULL, 2000000000LL)) != 0 ||
        (proc_data & 0x80000000UL) == 0UL) {
        return fail("DISPATCH_SOURCE_TYPE_PROC did not observe NOTE_EXIT");
    }
    dispatch_source_cancel(psrc);
    dispatch_release(psrc);
    dispatch_release(proc_sem);
    dispatch_release(q);

    // 6. POSIX waitid(P_PID, child_pid, &si, WEXITED | WNOWAIT) followed by waitpid!
    struct darwin_siginfo si;
    memset(&si, 0, sizeof(si));
    if (waitid(1U /* P_PID */, (uint32_t)child_pid, &si, 0x24 /* WEXITED | WNOWAIT */) != 0) {
        return fail("waitid(P_PID, WNOWAIT) failed");
    }
    if (si.si_signo != 20 || si.si_code != 1 || si.si_pid != child_pid || si.si_status != 19) {
        return fail("waitid siginfo_t mismatch");
    }
    int wstatus = 0;
    if (waitpid(child_pid, &wstatus, 0) != child_pid || ((wstatus >> 8) & 0xff) != 19) {
        return fail("waitpid after waitid(WNOWAIT) mismatch");
    }

    puts("stock kqueue dispatch ipc ok");
    return 43;
}
