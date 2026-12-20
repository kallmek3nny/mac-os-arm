#include <stdint.h>

typedef int64_t off_t;
typedef uint32_t sigset_t;
typedef int32_t pid_t;
typedef uint16_t mode_t;
typedef uint32_t useconds_t;

struct iovec {
    void* iov_base;
    unsigned long iov_len;
};

struct sf_hdtr {
    struct iovec* headers;
    int hdr_cnt;
    struct iovec* trailers;
    int trl_cnt;
};

struct pollfd {
    int fd;
    short events;
    short revents;
};

struct timeval {
    int64_t tv_sec;
    int32_t tv_usec;
    int32_t _pad;
};

struct itimerval {
    struct timeval it_interval;
    struct timeval it_value;
};

struct sigaction_darwin {
    void (*sa_handler)(int);
    sigset_t sa_mask;
    int sa_flags;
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

struct dirent_darwin64 {
    uint64_t d_ino;
    uint64_t d_seekoff;
    uint16_t d_reclen;
    uint16_t d_namlen;
    uint8_t d_type;
    char d_name[1024];
};

extern int puts(const char* s);
extern int strcmp(const char* a, const char* b);
extern int memcmp(const void* a, const void* b, unsigned long n);
extern void* memset(void* dst, int c, unsigned long n);
extern int mkdir(const char* path, mode_t mode);
extern int mkfifo(const char* path, mode_t mode);
extern int open(const char* path, int oflag, ...);
extern long read(int fd, void* buf, unsigned long nbyte);
extern long write(int fd, const void* buf, unsigned long nbyte);
extern int close(int fd);
extern int stat(const char* path, struct stat_darwin64* sb);
extern int chmod(const char* path, mode_t mode);
extern int rename(const char* oldp, const char* newp);
extern int unlink(const char* path);
extern void* opendir(const char* path);
extern struct dirent_darwin64* readdir(void* dirp);
extern int closedir(void* dirp);
extern int poll(struct pollfd* fds, uint32_t nfds, int timeout);
extern int socketpair(int domain, int type, int protocol, int sv[2]);
extern long recv(int fd, void* buf, unsigned long len, int flags);
extern int sendfile(int fd, int s, off_t offset, off_t* len, struct sf_hdtr* hdtr, int flags);
extern int posix_spawn(pid_t* pid, const char* path, const void* fa, const void* attr,
                       char* const argv[], char* const envp[]);
extern pid_t waitpid(pid_t pid, int* status, int options);
extern int sigaction(int sig, const struct sigaction_darwin* act, struct sigaction_darwin* oact);
extern int sigsuspend(const sigset_t* mask);
extern int sigprocmask(int how, const sigset_t* set, sigset_t* oset);
extern int setitimer(int which, const struct itimerval* val, struct itimerval* oval);
extern int getitimer(int which, struct itimerval* val);
extern useconds_t ualarm(useconds_t usecs, useconds_t interval);
extern int* __error(void);

#define O_RDONLY    0x0000
#define O_WRONLY    0x0001
#define O_RDWR      0x0002
#define O_NONBLOCK  0x0004
#define O_CREAT     0x0200
#define O_TRUNC     0x0400

#define S_IFMT      0170000
#define S_IFIFO     0010000
#define DT_FIFO     1

#define POLLIN      0x0001
#define POLLHUP     0x0010

#define AF_UNIX     1
#define SOCK_STREAM 1

#define SIGALRM     14
#define SIG_BLOCK   1
#define SIG_UNBLOCK 2
#define ITIMER_REAL 0

#define EINTR       4
#define ENXIO       6
#define EBADF       9
#define EEXIST      17
#define EINVAL      22

static volatile int g_alrm_count = 0;

static void on_sigalrm(int sig) {
    if (sig == SIGALRM) {
        g_alrm_count = g_alrm_count + 1;
    }
}

int main(void) {
    /* 1. Named FIFO creation, stat, chmod, readdir DT_FIFO, ENXIO, cross-process IPC, rename, unlink */
    (void)mkdir("/tmp", 0755);
    const char* fifo_path = "/tmp/m39_pipe.fifo";
    const char* fifo_renamed = "/tmp/m39_pipe_moved.fifo";
    (void)unlink(fifo_path);
    (void)unlink(fifo_renamed);

    if (mkfifo(fifo_path, 0640) != 0) return 10;
    if (mkfifo(fifo_path, 0640) != -1 || *__error() != EEXIST) return 11;

    struct stat_darwin64 st;
    memset(&st, 0, sizeof(st));
    if (stat(fifo_path, &st) != 0) return 12;
    if ((st.st_mode & S_IFMT) != S_IFIFO) return 13;
    if ((st.st_mode & 0777) != 0640) return 14;

    if (chmod(fifo_path, 0660) != 0) return 15;
    memset(&st, 0, sizeof(st));
    if (stat(fifo_path, &st) != 0 || (st.st_mode & 0777) != 0660) return 16;

    /* Verify readdir sees DT_FIFO */
    void* dir = opendir("/tmp");
    if (!dir) return 17;
    int saw_fifo_dirent = 0;
    struct dirent_darwin64* de = 0;
    while ((de = readdir(dir)) != 0) {
        if (strcmp(de->d_name, "m39_pipe.fifo") == 0 && de->d_type == DT_FIFO) {
            saw_fifo_dirent = 1;
            break;
        }
    }
    closedir(dir);
    if (!saw_fifo_dirent) return 18;

    /* O_WRONLY | O_NONBLOCK with no reader -> ENXIO */
    if (open(fifo_path, O_WRONLY | O_NONBLOCK) != -1 || *__error() != ENXIO) return 19;

    /* Open reader end, spawn child writer via posix_spawn, verify poll/read/POLLHUP */
    int rfd = open(fifo_path, O_RDONLY | O_NONBLOCK);
    if (rfd < 0) return 20;

    char helper_path[] = "/usr/local/bin/macosarm_fifo_helper";
    char arg_fifo[] = "/tmp/m39_pipe.fifo";
    char* spawn_argv[3];
    spawn_argv[0] = helper_path;
    spawn_argv[1] = arg_fifo;
    spawn_argv[2] = 0;
    char* spawn_env[1];
    spawn_env[0] = 0;

    pid_t child = -1;
    if (posix_spawn(&child, helper_path, 0, 0, spawn_argv, spawn_env) != 0 || child <= 0) {
        close(rfd);
        return 21;
    }
    int wstatus = 0;
    if (waitpid(child, &wstatus, 0) != child || wstatus != 0) {
        close(rfd);
        return 22;
    }

    struct pollfd pfd;
    pfd.fd = rfd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    if (poll(&pfd, 1, 0) != 1 || (pfd.revents & POLLIN) == 0 || (pfd.revents & POLLHUP) == 0) {
        close(rfd);
        return 23;
    }

    char fbuf[64];
    long nread = read(rfd, fbuf, sizeof(fbuf));
    const char expected_fifo[] = "fifo-cross-process-payload!";
    if (nread != (long)(sizeof(expected_fifo) - 1U) ||
        memcmp(fbuf, expected_fifo, sizeof(expected_fifo) - 1U) != 0) {
        close(rfd);
        return 24;
    }
    /* Next read after writer closed -> EOF (0) */
    if (read(rfd, fbuf, sizeof(fbuf)) != 0) {
        close(rfd);
        return 25;
    }
    close(rfd);

    if (rename(fifo_path, fifo_renamed) != 0) return 26;
    if (stat(fifo_path, &st) == 0) return 27;
    if (stat(fifo_renamed, &st) != 0 || (st.st_mode & S_IFMT) != S_IFIFO) return 28;
    if (unlink(fifo_renamed) != 0) return 29;

    /* 2. Darwin sendfile(2) with sf_hdtr headers/trailers + bounded len + error checks */
    const char* sf_file = "/tmp/m39_sendfile_body.txt";
    int ffd = open(sf_file, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (ffd < 0) return 30;
    const char body[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    if (write(ffd, body, sizeof(body) - 1U) != (long)(sizeof(body) - 1U)) {
        close(ffd);
        return 31;
    }

    int sv[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
        close(ffd);
        return 32;
    }

    char hdr1[] = "HTTP/1.1 200 OK\r\n";
    char hdr2[] = "X-Test: m39\r\n\r\n";
    char trl1[] = "\r\n--END--";
    struct iovec hdrs[2];
    hdrs[0].iov_base = hdr1;
    hdrs[0].iov_len = sizeof(hdr1) - 1U;
    hdrs[1].iov_base = hdr2;
    hdrs[1].iov_len = sizeof(hdr2) - 1U;
    struct iovec trls[1];
    trls[0].iov_base = trl1;
    trls[0].iov_len = sizeof(trl1) - 1U;

    struct sf_hdtr hdtr;
    hdtr.headers = hdrs;
    hdtr.hdr_cnt = 2;
    hdtr.trailers = trls;
    hdtr.trl_cnt = 1;

    /* (a) offset=10 ("ABCDEFGHIJ...Z" = 26 bytes), *len=0 (to EOF) + headers + trailers */
    off_t sf_len = 0;
    if (sendfile(ffd, sv[0], 10, &sf_len, &hdtr, 0) != 0) return 33;
    const char expected_sf1[] =
        "HTTP/1.1 200 OK\r\nX-Test: m39\r\n\r\nABCDEFGHIJKLMNOPQRSTUVWXYZ\r\n--END--";
    if (sf_len != (off_t)(sizeof(expected_sf1) - 1U)) return 34;

    char sbuf[128];
    long rbytes = recv(sv[1], sbuf, sizeof(sbuf), 0);
    if (rbytes != (long)(sizeof(expected_sf1) - 1U) ||
        memcmp(sbuf, expected_sf1, sizeof(expected_sf1) - 1U) != 0) {
        return 35;
    }

    /* (b) bounded *len=12 with 5-byte header + offset=2 -> 5 hdr + 7 file ("2345678") */
    char small_hdr[] = "HEAD:";
    struct iovec sh[1];
    sh[0].iov_base = small_hdr;
    sh[0].iov_len = 5;
    struct sf_hdtr hdtr2;
    hdtr2.headers = sh;
    hdtr2.hdr_cnt = 1;
    hdtr2.trailers = 0;
    hdtr2.trl_cnt = 0;
    sf_len = 12;
    if (sendfile(ffd, sv[0], 2, &sf_len, &hdtr2, 0) != 0 || sf_len != 12) return 36;
    rbytes = recv(sv[1], sbuf, sizeof(sbuf), 0);
    if (rbytes != 12 || memcmp(sbuf, "HEAD:2345678", 12) != 0) return 37;

    /* (c) invalid flags -> EINVAL */
    sf_len = 0;
    if (sendfile(ffd, sv[0], 0, &sf_len, 0, 1) != -1 || *__error() != EINVAL) return 38;

    close(sv[0]);
    close(sv[1]);
    close(ffd);
    (void)unlink(sf_file);

    /* 3. POSIX setitimer / getitimer (periodic SIGALRM) + stock libsystem_c ualarm() interrupting poll() */
    struct sigaction_darwin sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sigalrm;
    if (sigaction(SIGALRM, &sa, 0) != 0) return 40;

    /* Block SIGALRM while arming so sigsuspend deterministically catches each tick */
    sigset_t block_alrm = (sigset_t)(1U << (SIGALRM - 1U));
    sigset_t empty_mask = 0;
    if (sigprocmask(SIG_BLOCK, &block_alrm, 0) != 0) return 41;

    struct itimerval itv;
    memset(&itv, 0, sizeof(itv));
    itv.it_value.tv_sec = 0;
    itv.it_value.tv_usec = 12000;     /* 12 ms first tick */
    itv.it_interval.tv_sec = 0;
    itv.it_interval.tv_usec = 12000;  /* 12 ms repeating interval */
    if (setitimer(ITIMER_REAL, &itv, 0) != 0) return 42;

    struct itimerval cur;
    memset(&cur, 0, sizeof(cur));
    if (getitimer(ITIMER_REAL, &cur) != 0) return 43;
    if (cur.it_interval.tv_sec != 0 || cur.it_interval.tv_usec != 12000) return 44;
    if (cur.it_value.tv_sec == 0 && cur.it_value.tv_usec == 0) return 45;

    /* Catch 2 periodic SIGALRM ticks via sigsuspend */
    while (g_alrm_count < 2) {
        int sr = sigsuspend(&empty_mask);
        if (sr != -1 || *__error() != EINTR) return 46;
    }

    /* Disarm and inspect previous value returned in oval */
    struct itimerval zero_itv, prev_itv;
    memset(&zero_itv, 0, sizeof(zero_itv));
    memset(&prev_itv, 0, sizeof(prev_itv));
    if (setitimer(ITIMER_REAL, &zero_itv, &prev_itv) != 0) return 47;
    if (prev_itv.it_interval.tv_usec != 12000) return 48;

    /* Unblock SIGALRM and test unmodified libsystem_c ualarm() interrupting poll(NULL, 0, 5000) */
    if (sigprocmask(SIG_UNBLOCK, &block_alrm, 0) != 0) return 49;
    int before_ualarm = g_alrm_count;
    (void)ualarm(15000, 0);
    int pr = poll(0, 0, 5000);
    if (pr != -1 || *__error() != EINTR) return 50;
    if (g_alrm_count != before_ualarm + 1) return 51;

    puts("stock fifo sendfile itimer ok");
    return 43;
}
