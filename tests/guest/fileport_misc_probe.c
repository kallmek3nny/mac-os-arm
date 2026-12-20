#include <stdint.h>

typedef uint32_t mach_port_t;
typedef uint32_t kern_return_t;
typedef uint32_t natural_t;
typedef uint32_t mach_msg_type_number_t;
typedef void* pthread_t;
typedef void* xpc_object_t;

#define O_RDWR          0x0002
#define O_CREAT         0x0200
#define O_TRUNC         0x0400

#define SEEK_SET        0
#define PROT_READ       0x1
#define PROT_WRITE      0x2
#define MAP_PRIVATE     0x0002
#define MAP_ANON        0x1000

#define F_PREALLOCATE         42
#define F_SETSIZE             43
#define F_GETPATH_NOFIRMLINK  102
#define F_ALLOCATEALL         0x00000004
#define F_PEOFPOSMODE         3

#define PRIO_PROCESS    0
#define RUSAGE_SELF     0
#define ENOMEM          12

#define MACH_PORT_RIGHT_RECEIVE  1
#define MACH_MSG_TYPE_MAKE_SEND  20
#define MACH_MSG_TYPE_COPY_SEND  19
#define MACH_MSG_TYPE_MOVE_SEND  17
#define MACH_MSGH_BITS_COMPLEX   0x80000000U
#define MACH_SEND_MSG            0x00000001U
#define MACH_RCV_MSG             0x00000002U

#define THREAD_EXTENDED_INFO       5
#define THREAD_EXTENDED_INFO_COUNT 28

struct fstore {
    uint32_t fst_flags;
    int32_t fst_posmode;
    int64_t fst_offset;
    int64_t fst_length;
    int64_t fst_bytesalloc;
};

struct stat_darwin64 {
    int32_t st_dev;
    uint16_t st_mode;
    uint16_t st_nlink;
    uint64_t st_ino;
    uint32_t st_uid;
    uint32_t st_gid;
    int32_t st_rdev;
    int64_t st_atimespec[2];
    int64_t st_mtimespec[2];
    int64_t st_ctimespec[2];
    int64_t st_birthtimespec[2];
    int64_t st_size;
    int64_t st_blocks;
    int32_t st_blksize;
    uint32_t st_flags;
    uint32_t st_gen;
    int32_t st_lspare;
    int64_t st_qspare[2];
};

struct rusage_darwin {
    int64_t ru_utime_sec;
    int32_t ru_utime_usec;
    int32_t _pad0;
    int64_t ru_stime_sec;
    int32_t ru_stime_usec;
    int32_t _pad1;
    int64_t ru_maxrss;
    int64_t ru_rest[13];
};

struct thread_extended_info {
    uint64_t pth_user_time;
    uint64_t pth_system_time;
    int32_t pth_cpu_usage;
    int32_t pth_policy;
    int32_t pth_run_state;
    int32_t pth_flags;
    int32_t pth_sleep_time;
    int32_t pth_curpri;
    int32_t pth_priority;
    int32_t pth_maxpriority;
    char pth_name[64];
};

struct mach_msg_header {
    uint32_t msgh_bits;
    uint32_t msgh_size;
    mach_port_t msgh_remote_port;
    mach_port_t msgh_local_port;
    uint32_t msgh_voucher_port;
    int32_t msgh_id;
};

struct mach_msg_port_descriptor {
    mach_port_t name;
    uint32_t pad1;
    uint16_t pad2;
    uint8_t disposition;
    uint8_t type;
};

struct fileport_msg {
    struct mach_msg_header hdr;
    uint32_t descriptor_count;
    struct mach_msg_port_descriptor desc;
};

struct fileport_rcv_msg {
    struct fileport_msg body;
    uint8_t trailer[64];
};

extern int puts(const char* s);
extern int strcmp(const char* a, const char* b);
extern int memcmp(const void* a, const void* b, unsigned long n);
extern void* memset(void* dst, int c, unsigned long n);
extern int mkdir(const char* path, uint16_t mode);
extern int open(const char* path, int oflag, ...);
extern long read(int fd, void* buf, unsigned long n);
extern long write(int fd, const void* buf, unsigned long n);
extern int close(int fd);
extern int64_t lseek(int fd, int64_t off, int whence);
extern int fstat(int fd, struct stat_darwin64* sb);
extern int unlink(const char* path);
extern int pipe(int fds[2]);
extern int fcntl(int fd, int cmd, ...);
extern void* mmap(void* addr, unsigned long len, int prot, int flags, int fd, int64_t off);
extern int munmap(void* addr, unsigned long len);
extern int mlock(const void* addr, unsigned long len);
extern int munlock(const void* addr, unsigned long len);
extern int getrusage(int who, struct rusage_darwin* ru);
extern int getpriority(int which, uint32_t who);
extern int setpriority(int which, uint32_t who, int prio);
extern pthread_t pthread_self(void);
extern int pthread_setname_np(const char* name);
extern int pthread_getname_np(pthread_t thread, char* buf, unsigned long len);
extern mach_port_t mach_task_self_;
extern mach_port_t mach_thread_self(void);
extern kern_return_t mach_port_allocate(mach_port_t task, uint32_t right, mach_port_t* name);
extern kern_return_t mach_port_insert_right(mach_port_t task, mach_port_t name, mach_port_t poly, uint32_t polyPoly);
extern kern_return_t mach_port_deallocate(mach_port_t task, mach_port_t name);
extern kern_return_t mach_msg(void* msg, uint32_t option, uint32_t send_size, uint32_t rcv_size,
                              mach_port_t rcv_name, uint32_t timeout, mach_port_t notify);
extern kern_return_t thread_info(mach_port_t target, natural_t flavor, void* info, mach_msg_type_number_t* cnt);
extern int fileport_makeport(int fd, mach_port_t* portout);
extern int fileport_makefd(mach_port_t port);
extern xpc_object_t xpc_dictionary_create(const char* const* keys, const xpc_object_t* values, unsigned long count);
extern void xpc_dictionary_set_fd(xpc_object_t dict, const char* key, int fd);
extern int xpc_dictionary_dup_fd(xpc_object_t dict, const char* key);
extern void xpc_release(xpc_object_t obj);
extern int* __error(void);

int main(void) {
    /* 1. Mach fileport_makeport -> mach_msg(MOVE_SEND) -> fileport_makefd on a pipe */
    int pfds[2] = {-1, -1};
    if (pipe(pfds) != 0) return 10;
    const char pmsg[] = "via-mach-fileport!";
    if (write(pfds[1], pmsg, sizeof(pmsg) - 1U) != (long)(sizeof(pmsg) - 1U)) return 11;

    mach_port_t fp = 0;
    if (fileport_makeport(pfds[0], &fp) != 0 || fp == 0) return 12;

    /* Send the fileport with MACH_MSG_TYPE_MOVE_SEND over a local Mach port */
    mach_port_t qport = 0;
    if (mach_port_allocate(mach_task_self_, MACH_PORT_RIGHT_RECEIVE, &qport) != 0) return 13;
    if (mach_port_insert_right(mach_task_self_, qport, qport, MACH_MSG_TYPE_MAKE_SEND) != 0) return 14;

    struct fileport_msg sm;
    memset(&sm, 0, sizeof(sm));
    sm.hdr.msgh_bits = MACH_MSGH_BITS_COMPLEX | MACH_MSG_TYPE_COPY_SEND;
    sm.hdr.msgh_size = sizeof(sm);
    sm.hdr.msgh_remote_port = qport;
    sm.hdr.msgh_id = 0x4301;
    sm.descriptor_count = 1;
    sm.desc.name = fp;
    sm.desc.disposition = MACH_MSG_TYPE_MOVE_SEND;
    sm.desc.type = 0; /* MACH_MSG_PORT_DESCRIPTOR */
    if (mach_msg(&sm, MACH_SEND_MSG, sizeof(sm), 0, 0, 0, 0) != 0) return 15;

    /* Close original reader fd; the queued fileport retains the pipe end! */
    close(pfds[0]);

    struct fileport_rcv_msg rm;
    memset(&rm, 0, sizeof(rm));
    if (mach_msg(&rm, MACH_RCV_MSG, 0, sizeof(rm), qport, 0, 0) != 0) return 16;
    mach_port_t recv_fp = rm.body.desc.name;
    if (recv_fp == 0) return 17;

    int new_rfd = fileport_makefd(recv_fp);
    if (new_rfd < 0) return 18;
    char rbuf[32];
    long rn = read(new_rfd, rbuf, sizeof(rbuf));
    if (rn != (long)(sizeof(pmsg) - 1U) || memcmp(rbuf, pmsg, sizeof(pmsg) - 1U) != 0) return 19;
    close(new_rfd);
    close(pfds[1]);
    (void)mach_port_deallocate(mach_task_self_, recv_fp);
    (void)mach_port_deallocate(mach_task_self_, qport);

    /* 2. Stock libxpc xpc_dictionary_set_fd / xpc_dictionary_dup_fd (uses fileports internally!) */
    (void)mkdir("/tmp", 0755);
    const char* fpath = "/tmp/m43_xpc_fd.txt";
    int ffd = open(fpath, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (ffd < 0) return 20;
    const char xmsg[] = "xpc-fileport-roundtrip";
    if (write(ffd, xmsg, sizeof(xmsg) - 1U) != (long)(sizeof(xmsg) - 1U)) return 21;
    (void)lseek(ffd, 0, SEEK_SET);

    xpc_object_t dict = xpc_dictionary_create(0, 0, 0);
    if (!dict) return 22;
    xpc_dictionary_set_fd(dict, "payload_fd", ffd);
    int dup_fd = xpc_dictionary_dup_fd(dict, "payload_fd");
    if (dup_fd < 0) return 23;
    char xbuf[32];
    if (read(dup_fd, xbuf, sizeof(xbuf)) != (long)(sizeof(xmsg) - 1U) ||
        memcmp(xbuf, xmsg, sizeof(xmsg) - 1U) != 0) {
        return 24;
    }
    close(dup_fd);
    xpc_release(dict);

    /* 3. fcntl F_GETPATH_NOFIRMLINK, F_PREALLOCATE, F_SETSIZE */
    char got_path[1024];
    memset(got_path, 0, sizeof(got_path));
    if (fcntl(ffd, F_GETPATH_NOFIRMLINK, got_path) != 0 || strcmp(got_path, fpath) != 0) return 25;

    struct fstore fs;
    memset(&fs, 0, sizeof(fs));
    fs.fst_flags = F_ALLOCATEALL;
    fs.fst_posmode = F_PEOFPOSMODE;
    fs.fst_length = 8192;
    if (fcntl(ffd, F_PREALLOCATE, &fs) != 0 || fs.fst_bytesalloc < 8192) return 26;

    if (fcntl(ffd, F_SETSIZE, (int64_t)1234) != 0) return 27;
    struct stat_darwin64 st;
    memset(&st, 0, sizeof(st));
    if (fstat(ffd, &st) != 0 || st.st_size != 1234) return 28;
    close(ffd);
    (void)unlink(fpath);

    /* 4. pthread_setname_np / pthread_getname_np + THREAD_EXTENDED_INFO.pth_name */
    if (pthread_setname_np("m43-worker-main") != 0) return 29;
    char tname[64];
    memset(tname, 0, sizeof(tname));
    if (pthread_getname_np(pthread_self(), tname, sizeof(tname)) != 0 ||
        strcmp(tname, "m43-worker-main") != 0) {
        return 30;
    }
    struct thread_extended_info ext;
    memset(&ext, 0, sizeof(ext));
    mach_msg_type_number_t cnt = THREAD_EXTENDED_INFO_COUNT;
    if (thread_info(mach_thread_self(), THREAD_EXTENDED_INFO, &ext, &cnt) != 0 ||
        strcmp(ext.pth_name, "m43-worker-main") != 0) {
        return 31;
    }

    /* 5. mlock / munlock on mapped & unmapped pages */
    void* pg = mmap(0, 16384, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (pg == (void*)(intptr_t)-1) return 32;
    if (mlock(pg, 16384) != 0 || munlock(pg, 16384) != 0) return 33;
    (void)munmap(pg, 16384);
    if (mlock((void*)0x10000, 4096) != -1 || *__error() != ENOMEM) return 34;

    /* 6. getpriority / setpriority + real getrusage */
    if (getpriority(PRIO_PROCESS, 0) != 0) return 35;
    if (setpriority(PRIO_PROCESS, 0, 7) != 0) return 36;
    if (getpriority(PRIO_PROCESS, 0) != 7) return 37;
    if (setpriority(PRIO_PROCESS, 0, -5) != 0) return 38;
    if (getpriority(PRIO_PROCESS, 0) != -5) return 39;

    struct rusage_darwin ru;
    memset(&ru, 0, sizeof(ru));
    if (getrusage(RUSAGE_SELF, &ru) != 0 || ru.ru_maxrss == 0) return 40;

    puts("stock fileport misc ok");
    return 43;
}
