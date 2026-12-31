#include <stdint.h>

typedef void sem_t;
typedef void* pthread_t;
typedef int32_t pid_t;
typedef uint16_t mode_t;

#define SEM_FAILED ((sem_t*)(intptr_t)-1)

#define O_RDWR      0x0002
#define O_CREAT     0x0200
#define O_TRUNC     0x0400
#define O_EXCL      0x0800

#define ENOENT      2
#define EEXIST      17
#define EINVAL      22
#define EAGAIN      35

#define AF_UNIX     1
#define SOCK_STREAM 1

#define PROC_ALL_PIDS           1
#define PROC_PPID_ONLY          6
#define PROC_PIDLISTFDS         1
#define PROC_PIDTASKALLINFO     2
#define PROC_PIDTBSDINFO        3
#define PROC_PIDTASKINFO        4
#define PROC_PIDLISTTHREADS     6
#define PROC_PIDVNODEPATHINFO   9
#define PROC_PIDFDVNODEPATHINFO 2

#define PROX_FDTYPE_VNODE   1
#define PROX_FDTYPE_SOCKET  2
#define PROX_FDTYPE_PIPE    6

struct proc_fdinfo {
    int32_t proc_fd;
    uint32_t proc_fdtype;
};

struct proc_bsdinfo {
    uint32_t pbi_flags;
    uint32_t pbi_status;
    uint32_t pbi_xstatus;
    uint32_t pbi_pid;
    uint32_t pbi_ppid;
    uint32_t pbi_uid;
    uint32_t pbi_gid;
    uint32_t pbi_ruid;
    uint32_t pbi_rgid;
    uint32_t pbi_svuid;
    uint32_t pbi_svgid;
    uint32_t rfu_1;
    char pbi_comm[16];
    char pbi_name[32];
    uint32_t pbi_nfiles;
    uint32_t pbi_pgid;
    uint32_t pbi_pjobc;
    uint32_t e_tdev;
    uint32_t e_tpgid;
    int32_t pbi_nice;
    uint64_t pbi_start_tvsec;
    uint64_t pbi_start_tvusec;
};

struct proc_taskinfo {
    uint64_t pti_virtual_size;
    uint64_t pti_resident_size;
    uint64_t pti_total_user;
    uint64_t pti_total_system;
    uint64_t pti_threads_user;
    uint64_t pti_threads_system;
    int32_t pti_policy;
    int32_t pti_faults;
    int32_t pti_pageins;
    int32_t pti_cow_faults;
    int32_t pti_messages_sent;
    int32_t pti_messages_received;
    int32_t pti_syscalls_mach;
    int32_t pti_syscalls_unix;
    int32_t pti_csw;
    int32_t pti_threadnum;
    int32_t pti_numrunning;
    int32_t pti_priority;
};

struct proc_taskallinfo {
    struct proc_bsdinfo pbsd;
    struct proc_taskinfo ptinfo;
};

struct vinfo_stat {
    uint32_t vst_dev;
    uint16_t vst_mode;
    uint16_t vst_nlink;
    uint64_t vst_ino;
    uint32_t vst_uid;
    uint32_t vst_gid;
    int64_t vst_atime;
    int64_t vst_atimensec;
    int64_t vst_mtime;
    int64_t vst_mtimensec;
    int64_t vst_ctime;
    int64_t vst_ctimensec;
    int64_t vst_birthtime;
    int64_t vst_birthtimensec;
    int64_t vst_size;
    int64_t vst_blocks;
    int32_t vst_blksize;
    uint32_t vst_flags;
    uint32_t vst_gen;
    uint32_t vst_rdev;
    int64_t vst_qspare[2];
};

struct vnode_info {
    struct vinfo_stat vi_stat;
    int32_t vi_type;
    int32_t vi_pad;
    int32_t vi_fsid[2];
};

struct vnode_info_path {
    struct vnode_info vip_vi;
    char vip_path[1024];
};

struct proc_vnodepathinfo {
    struct vnode_info_path pvi_cdir;
    struct vnode_info_path pvi_rdir;
};

struct proc_fileinfo {
    uint32_t fi_openflags;
    uint32_t fi_status;
    int64_t fi_offset;
    int32_t fi_type;
    uint32_t fi_guardflags;
};

struct vnode_fdinfowithpath {
    struct proc_fileinfo pfi;
    struct vnode_info_path pvip;
};

extern int puts(const char* s);
extern int strcmp(const char* a, const char* b);
extern void* memset(void* dst, int c, unsigned long n);
extern int sched_yield(void);
extern pid_t getpid(void);
extern int mkdir(const char* path, mode_t mode);
extern int chdir(const char* path);
extern int open(const char* path, int oflag, ...);
extern long write(int fd, const void* buf, unsigned long nbyte);
extern int close(int fd);
extern int unlink(const char* path);
extern int pipe(int fds[2]);
extern int socketpair(int domain, int type, int protocol, int sv[2]);
extern int pthread_create(pthread_t* t, const void* attr, void* (*fn)(void*), void* arg);
extern int pthread_join(pthread_t t, void** ret);
extern int posix_spawn(pid_t* pid, const char* path, const void* fa, const void* attr,
                       char* const argv[], char* const envp[]);
extern pid_t waitpid(pid_t pid, int* status, int options);
extern int sysctl(int*, unsigned, void*, unsigned long*, void*, unsigned long);
extern int sysctlbyname(const char*, void*, unsigned long*, void*, unsigned long);
extern sem_t* sem_open(const char* name, int oflag, ...);
extern int sem_close(sem_t* sem);
extern int sem_unlink(const char* name);
extern int sem_wait(sem_t* sem);
extern int sem_trywait(sem_t* sem);
extern int sem_post(sem_t* sem);
extern int proc_listpids(uint32_t type, uint32_t typeinfo, void* buffer, int buffersize);
extern int proc_pidinfo(int pid, int flavor, uint64_t arg, void* buffer, int buffersize);
extern int proc_pidfdinfo(int pid, int fd, int flavor, void* buffer, int buffersize);
extern int proc_name(int pid, void* buffer, uint32_t buffersize);
extern int* __error(void);

static sem_t* g_thread_sem = 0;
static volatile uint32_t g_worker_entered = 0;
static volatile uint32_t g_worker_acquired = 0;

static void* sem_waiter_thread(void* arg) {
    (void)arg;
    __atomic_store_n(&g_worker_entered, 1U, __ATOMIC_RELEASE);
    if (sem_wait(g_thread_sem) != 0) return (void*)1;
    __atomic_store_n(&g_worker_acquired, 1U, __ATOMIC_RELEASE);
    return (void*)0x99;
}

int main(void) {
    /* 1. Cross-process POSIX named semaphore via posix_spawn */
    const char* xname = "/m41_xproc_sem";
    (void)sem_unlink(xname);

    sem_t* xsem = sem_open(xname, O_CREAT | O_EXCL, 0644, 0);
    if (xsem == SEM_FAILED) return 10;
    if (sem_open(xname, O_CREAT | O_EXCL, 0644, 0) != SEM_FAILED || *__error() != EEXIST) return 11;
    /* Re-opening same name without O_EXCL returns same handle */
    sem_t* xsem2 = sem_open(xname, 0);
    if (xsem2 != xsem) return 12;
    if (sem_close(xsem2) != 0) return 13;

    if (sem_trywait(xsem) != -1 || *__error() != EAGAIN) return 14;

    char helper_path[] = "/usr/local/bin/macosarm_sem_helper";
    char arg_name[] = "/m41_xproc_sem";
    char* spawn_argv[3] = {helper_path, arg_name, 0};
    char* spawn_env[1] = {0};
    pid_t child = -1;
    if (posix_spawn(&child, helper_path, 0, 0, spawn_argv, spawn_env) != 0 || child <= 0) return 15;
    // Stock libproc sees the completed child until waitpid consumes it.
    // A nonzero argument opts the BSD-info query into zombie lookup.
    pid_t listed[2] = {-1, -1};
    const uint32_t parent = (uint32_t)getpid();
    struct proc_bsdinfo child_info;
    if (proc_listpids(PROC_PPID_ONLY, parent, listed, sizeof(listed)) != (int)sizeof(pid_t) ||
        listed[0] != child || listed[1] != -1) return 51;
    if (proc_pidinfo(child, PROC_PIDTBSDINFO, 1, &child_info, sizeof(child_info)) != (int)sizeof(child_info) ||
        child_info.pbi_pid != (uint32_t)child || child_info.pbi_ppid != parent || child_info.pbi_status != 5 ||
        child_info.pbi_xstatus || strcmp(child_info.pbi_name, "macosarm_sem_helper")) return 52;
    // Stock libSystem must be able to size the list, find the same zombie
    // via the named node, and query it directly by PID without consuming it.
    int mib[] = {1, 14, 1, child};
    uint32_t records[2][162]; // LP64 kinfo_proc, 648 bytes per record
    unsigned long len = 0;
    if (sysctlbyname("kern.proc.all", 0, &len, 0, 0) || len != 7 * sizeof(records[0])) return 54;
    len = sizeof(records);
    if (sysctlbyname("kern.proc.all", records, &len, 0, 0) || len != sizeof(records) ||
        records[0][10] != parent || records[1][10] != (uint32_t)child || records[1][140] != parent ||
        (records[1][9] & 255) != 5 || records[1][141] != child_info.pbi_pgid) return 55;
    len = sizeof(records[0]);
    if (sysctl(mib, 4, records[0], &len, 0, 0) || len != sizeof(records[0]) ||
        records[0][10] != (uint32_t)child || strcmp((const char*)records[0] + 243, "macosarm_sem_hel")) return 56;
    int wstatus = 0;
    if (waitpid(child, &wstatus, 0) != child || wstatus != 0) return 16;
    if (proc_listpids(PROC_PPID_ONLY, parent, listed, sizeof(listed)) != 0 ||
        proc_pidinfo(child, PROC_PIDTBSDINFO, 1, &child_info, sizeof(child_info)) > 0) return 53;
    if (sysctl(mib, 4, records[0], &len, 0, 0) || len) return 57;

    /* Child posted twice -> trywait + wait succeed, 3rd trywait -> EAGAIN */
    if (sem_trywait(xsem) != 0) return 17;
    if (sem_wait(xsem) != 0) return 18;
    if (sem_trywait(xsem) != -1 || *__error() != EAGAIN) return 19;

    /* Unlink while open -> handle remains valid until closed */
    if (sem_unlink(xname) != 0) return 20;
    if (sem_post(xsem) != 0 || sem_trywait(xsem) != 0) return 21;
    if (sem_close(xsem) != 0) return 22;
    if (sem_open(xname, 0) != SEM_FAILED || *__error() != ENOENT) return 23;

    /* 2. Cooperative multi-threaded blocking sem_wait + sem_post */
    const char* tname = "/m41_thread_sem";
    (void)sem_unlink(tname);
    g_thread_sem = sem_open(tname, O_CREAT | O_EXCL, 0644, 0);
    if (g_thread_sem == SEM_FAILED) return 24;

    pthread_t thr = 0;
    if (pthread_create(&thr, 0, sem_waiter_thread, 0) != 0) return 25;
    while (__atomic_load_n(&g_worker_entered, __ATOMIC_ACQUIRE) == 0U) {
        (void)sched_yield();
    }
    (void)sched_yield();
    if (__atomic_load_n(&g_worker_acquired, __ATOMIC_ACQUIRE) != 0U) return 26;

    /* Wake blocked worker via sem_post */
    if (sem_post(g_thread_sem) != 0) return 27;
    void* tret = 0;
    if (pthread_join(thr, &tret) != 0 || tret != (void*)0x99) return 28;
    if (__atomic_load_n(&g_worker_acquired, __ATOMIC_ACQUIRE) != 1U) return 29;
    if (sem_close(g_thread_sem) != 0 || sem_unlink(tname) != 0) return 30;

    /* 3. Expanded libproc / proc_info checks */
    pid_t me = getpid();
    pid_t pids[8];
    memset(pids, 0, sizeof(pids));
    int pbytes = proc_listpids(PROC_ALL_PIDS, 0, pids, sizeof(pids));
    if (pbytes < (int)sizeof(pid_t)) return 31;
    int saw_me = 0;
    for (int i = 0; i < pbytes / (int)sizeof(pid_t); ++i) {
        if (pids[i] == me) saw_me = 1;
    }
    if (!saw_me) return 32;

    char pname[64];
    memset(pname, 0, sizeof(pname));
    if (proc_name(me, pname, sizeof(pname)) <= 0 || pname[0] == '\0') return 33;

    struct proc_taskinfo ti;
    memset(&ti, 0, sizeof(ti));
    if (proc_pidinfo(me, PROC_PIDTASKINFO, 0, &ti, sizeof(ti)) != (int)sizeof(ti)) return 34;
    if (ti.pti_virtual_size == 0 || ti.pti_resident_size == 0 || ti.pti_threadnum < 1) return 35;

    struct proc_taskallinfo tai;
    memset(&tai, 0, sizeof(tai));
    if (proc_pidinfo(me, PROC_PIDTASKALLINFO, 0, &tai, sizeof(tai)) != (int)sizeof(tai)) return 36;
    if (tai.pbsd.pbi_pid != (uint32_t)me || tai.ptinfo.pti_virtual_size != ti.pti_virtual_size) return 37;

    uint64_t tids[16];
    memset(tids, 0, sizeof(tids));
    int tbytes = proc_pidinfo(me, PROC_PIDLISTTHREADS, 0, tids, sizeof(tids));
    if (tbytes < (int)sizeof(uint64_t) || tids[0] == 0) return 38;

    (void)mkdir("/tmp", 0755);
    if (chdir("/tmp") != 0) return 39;

    struct proc_vnodepathinfo vpi;
    memset(&vpi, 0, sizeof(vpi));
    if (proc_pidinfo(me, PROC_PIDVNODEPATHINFO, 0, &vpi, sizeof(vpi)) != (int)sizeof(vpi)) return 40;
    if (strcmp(vpi.pvi_cdir.vip_path, "/tmp") != 0 || strcmp(vpi.pvi_rdir.vip_path, "/") != 0) return 41;

    /* Open regular file, pipe, and socketpair; verify PROC_PIDLISTFDS + PROC_PIDFDVNODEPATHINFO */
    int ffd = open("/tmp/m41_fd_probe.txt", O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (ffd < 0) return 42;
    const char txt[] = "libproc-vnode-test";
    if (write(ffd, txt, sizeof(txt) - 1U) != (long)(sizeof(txt) - 1U)) return 44;

    int pfds[2] = {-1, -1};
    int sfds[2] = {-1, -1};
    if (pipe(pfds) != 0 || socketpair(AF_UNIX, SOCK_STREAM, 0, sfds) != 0) return 45;

    struct proc_fdinfo fdlist[64];
    memset(fdlist, 0, sizeof(fdlist));
    int fbytes = proc_pidinfo(me, PROC_PIDLISTFDS, 0, fdlist, sizeof(fdlist));
    if (fbytes <= 0) return 46;
    int saw_file = 0, saw_pipe = 0, saw_sock = 0;
    for (int i = 0; i < fbytes / (int)sizeof(struct proc_fdinfo); ++i) {
        if (fdlist[i].proc_fd == ffd && fdlist[i].proc_fdtype == PROX_FDTYPE_VNODE) saw_file = 1;
        if (fdlist[i].proc_fd == pfds[0] && fdlist[i].proc_fdtype == PROX_FDTYPE_PIPE) saw_pipe = 1;
        if (fdlist[i].proc_fd == sfds[0] && fdlist[i].proc_fdtype == PROX_FDTYPE_SOCKET) saw_sock = 1;
    }
    if (!saw_file || !saw_pipe || !saw_sock) return 47;

    struct vnode_fdinfowithpath fvp;
    memset(&fvp, 0, sizeof(fvp));
    if (proc_pidfdinfo(me, ffd, PROC_PIDFDVNODEPATHINFO, &fvp, sizeof(fvp)) != (int)sizeof(fvp)) return 48;
    if (strcmp(fvp.pvip.vip_path, "/tmp/m41_fd_probe.txt") != 0) return 49;
    if (fvp.pfi.fi_offset != (int64_t)(sizeof(txt) - 1U) || fvp.pvip.vip_vi.vi_stat.vst_size != (int64_t)(sizeof(txt) - 1U)) {
        return 50;
    }

    close(pfds[0]);
    close(pfds[1]);
    close(sfds[0]);
    close(sfds[1]);
    close(ffd);
    (void)unlink("/tmp/m41_fd_probe.txt");

    puts("stock posix sem proc info ok");
    return 43;
}
