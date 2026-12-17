// SDK-free real macOS 27 libSystem / libpthread pipe, poll, select, kqueue & BSD sockets probe.
typedef struct _opaque_pthread_t *pthread_t;
struct _opaque_pthread_attr_t;
typedef unsigned int socklen_t;

struct pollfd {
    int fd;
    short events;
    short revents;
};

struct timeval {
    long tv_sec;
    int tv_usec;
    int __pad;
};

struct timespec {
    long tv_sec;
    long tv_nsec;
};

struct kevent {
    unsigned long ident;
    short filter;
    unsigned short flags;
    unsigned int fflags;
    long data;
    void *udata;
};

struct sockaddr_un {
    unsigned char sun_len;
    unsigned char sun_family;
    char sun_path[104];
};

struct sockaddr_in {
    unsigned char sin_len;
    unsigned char sin_family;
    unsigned short sin_port;
    unsigned int sin_addr;
    char sin_zero[8];
};

struct sockaddr_in6 {
    unsigned char sin6_len;
    unsigned char sin6_family;
    unsigned short sin6_port;
    unsigned int sin6_flowinfo;
    unsigned char sin6_addr[16];
    unsigned int sin6_scope_id;
};

struct iovec {
    void *iov_base;
    unsigned long iov_len;
};

struct msghdr {
    void *msg_name;
    socklen_t msg_namelen;
    struct iovec *msg_iov;
    int msg_iovlen;
    void *msg_control;
    socklen_t msg_controllen;
    int msg_flags;
};

struct cmsghdr {
    socklen_t cmsg_len;
    int cmsg_level;
    int cmsg_type;
};

extern int pipe(int[2]);
extern long read(int, void *, unsigned long);
extern long write(int, const void *, unsigned long);
extern int close(int);
extern int poll(struct pollfd *, unsigned int, int);
extern int select(int, void *, void *, void *, struct timeval *);
extern int kqueue(void);
extern int kevent(int, const struct kevent *, int, struct kevent *, int, const struct timespec *);
extern int socket(int, int, int);
extern int socketpair(int, int, int, int[2]);
extern int bind(int, const void *, socklen_t);
extern int listen(int, int);
extern int accept(int, void *, socklen_t *);
extern int connect(int, const void *, socklen_t);
extern long send(int, const void *, unsigned long, int);
extern long recv(int, void *, unsigned long, int);
extern long sendto(int, const void *, unsigned long, int, const void *, socklen_t);
extern long recvfrom(int, void *, unsigned long, int, void *, socklen_t *);
extern long sendmsg(int, const struct msghdr *, int);
extern long recvmsg(int, struct msghdr *, int);
extern int shutdown(int, int);
extern int getsockname(int, void *, socklen_t *);
extern int getpeername(int, void *, socklen_t *);
extern int setsockopt(int, int, int, const void *, socklen_t);
extern int getsockopt(int, int, int, void *, socklen_t *);
extern int pthread_create(pthread_t *, const struct _opaque_pthread_attr_t *, void *(*)(void *), void *);
extern int pthread_join(pthread_t, void **);

enum {
    kAfUnix = 1,
    kAfInet = 2,
    kAfInet6 = 30,
    kSockStream = 1,
    kSockDgram = 2,
    kSolSocket = 0xffff,
    kSoReuseaddr = 0x0004,
    kSoNosigpipe = 0x1022,
    kIpprotoTcp = 6,
    kTcpNodelay = 1,
    kScmRights = 1,
    kPollIn = 0x0001,
    kPollOut = 0x0004,
    kEvfiltRead = -1,
    kEvfiltTimer = -7,
    kEvfiltUser = -10,
    kEvAdd = 0x0001,
    kEvOneshot = 0x0010,
    kEvClear = 0x0020,
    kNoteTrigger = 0x01000000,
};

struct pipe_job {
    int rfd;
    char buf[16];
    long n;
    long eof;
};

static void *pipe_reader_worker(void *arg) {
    struct pipe_job *j = arg;
    j->n = read(j->rfd, j->buf, sizeof(j->buf));
    j->eof = read(j->rfd, j->buf + 8, 4);
    return 0;
}

struct kq_trigger_job {
    int kq;
};

static void *kq_trigger_worker(void *arg) {
    struct kq_trigger_job *j = arg;
    struct kevent ev = {0x55, kEvfiltUser, 0, kNoteTrigger, 0, 0};
    (void)kevent(j->kq, &ev, 1, 0, 0, 0);
    return 0;
}

struct tcp_server_job {
    int listen_fd;
    int ok;
};

static void *tcp_server_worker(void *arg) {
    struct tcp_server_job *j = arg;
    int client = accept(j->listen_fd, 0, 0);
    if (client < 0) return 0;
    char buf[16] = {};
    long n = recv(client, buf, sizeof(buf), 0);
    if (n == 4 && buf[0] == 'p' && buf[1] == 'i' && buf[2] == 'n' && buf[3] == 'g') {
        if (send(client, "pong", 4, 0) == 4) j->ok = 1;
    }
    shutdown(client, 1);
    close(client);
    return 0;
}

static unsigned int htonl_u(unsigned int v) {
    return ((v & 0xffU) << 24) | ((v & 0xff00U) << 8) | ((v & 0xff0000U) >> 8) | ((v >> 24) & 0xffU);
}

int main(void) {
    // 1. Multi-threaded blocking pipe read + EOF.
    int pfd[2] = {-1, -1};
    if (pipe(pfd) != 0) return 1;
    struct pipe_job pjob = {.rfd = pfd[0]};
    pthread_t pt = 0;
    if (pthread_create(&pt, 0, pipe_reader_worker, &pjob) != 0) return 2;
    if (write(pfd[1], "pipe!", 5) != 5) return 3;
    close(pfd[1]);
    if (pthread_join(pt, 0) != 0) return 4;
    close(pfd[0]);
    if (pjob.n != 5 || pjob.eof != 0 || pjob.buf[0] != 'p' || pjob.buf[4] != '!') return 5;

    // 2. poll() + select() + kqueue() (EVFILT_USER woken by worker + 5ms EVFILT_TIMER).
    int p2[2] = {-1, -1};
    if (pipe(p2) != 0) return 6;
    if (write(p2[1], "ok", 2) != 2) return 7;
    struct pollfd pf = {.fd = p2[0], .events = kPollIn};
    if (poll(&pf, 1, 0) != 1 || !(pf.revents & kPollIn)) return 8;
    unsigned int rset[32] = {};
    rset[p2[0] / 32] = 1U << (p2[0] % 32);
    struct timeval tv0 = {0, 0, 0};
    if (select(p2[0] + 1, rset, 0, 0, &tv0) != 1) return 9;
    close(p2[0]);
    close(p2[1]);

    int kq = kqueue();
    if (kq < 0) return 10;
    struct kevent add_user = {0x55, kEvfiltUser, kEvAdd | kEvClear, 0, 0, (void *)0x99};
    if (kevent(kq, &add_user, 1, 0, 0, 0) != 0) return 11;
    struct kq_trigger_job kjob = {.kq = kq};
    pthread_t kt = 0;
    if (pthread_create(&kt, 0, kq_trigger_worker, &kjob) != 0) return 12;
    struct kevent out = {};
    struct timespec ts = {2, 0};
    if (kevent(kq, 0, 0, &out, 1, &ts) != 1 || out.ident != 0x55 || out.udata != (void *)0x99) return 13;
    if (pthread_join(kt, 0) != 0) return 14;
    struct kevent add_timer = {0x66, kEvfiltTimer, kEvAdd | kEvOneshot, 0, 5, 0};
    if (kevent(kq, &add_timer, 1, &out, 1, &ts) != 1 || out.ident != 0x66) return 15;
    close(kq);

    // 3. AF_UNIX socketpair + SCM_RIGHTS fd passing.
    int sv[2] = {-1, -1};
    if (socketpair(kAfUnix, kSockStream, 0, sv) != 0) return 16;
    int p3[2] = {-1, -1};
    if (pipe(p3) != 0 || write(p3[1], "SCM", 3) != 3) return 17;
    char byte_out = 'X';
    struct iovec iov_out = {&byte_out, 1};
    struct { struct cmsghdr hdr; int fd; } cmsg_out = {{16, kSolSocket, kScmRights}, p3[0]};
    struct msghdr m_out = {0, 0, &iov_out, 1, &cmsg_out, 16, 0};
    if (sendmsg(sv[0], &m_out, 0) != 1) return 18;
    close(p3[0]);
    close(p3[1]);
    char byte_in = 0;
    struct iovec iov_in = {&byte_in, 1};
    struct { struct cmsghdr hdr; int fd; } cmsg_in = {};
    struct msghdr m_in = {0, 0, &iov_in, 1, &cmsg_in, sizeof(cmsg_in), 0};
    if (recvmsg(sv[1], &m_in, 0) != 1 || byte_in != 'X' || m_in.msg_controllen < 16) return 19;
    char scm_buf[8] = {};
    if (read(cmsg_in.fd, scm_buf, 3) != 3 || scm_buf[0] != 'S' || scm_buf[2] != 'M') return 20;
    close(cmsg_in.fd);
    close(sv[0]);
    close(sv[1]);

    // 4. Multi-threaded AF_INET TCP loopback (127.0.0.1) + getsockname + getpeername + TCP_NODELAY.
    int lsock = socket(kAfInet, kSockStream, 0);
    if (lsock < 0) return 21;
    int one = 1;
    if (setsockopt(lsock, kSolSocket, kSoReuseaddr, &one, sizeof(one)) != 0) return 22;
    struct sockaddr_in addr = {sizeof(addr), kAfInet, 0, htonl_u(0x7f000001U), {}};
    if (bind(lsock, &addr, sizeof(addr)) != 0) return 23;
    socklen_t alen = sizeof(addr);
    if (getsockname(lsock, &addr, &alen) != 0 || addr.sin_port == 0) return 24;
    if (listen(lsock, 4) != 0) return 25;

    struct tcp_server_job sjob = {.listen_fd = lsock};
    pthread_t st = 0;
    if (pthread_create(&st, 0, tcp_server_worker, &sjob) != 0) return 26;

    int csock = socket(kAfInet, kSockStream, 0);
    if (csock < 0) return 27;
    if (setsockopt(csock, kIpprotoTcp, kTcpNodelay, &one, sizeof(one)) != 0) return 28;
    if (setsockopt(csock, kSolSocket, kSoNosigpipe, &one, sizeof(one)) != 0) return 29;
    if (connect(csock, &addr, sizeof(addr)) != 0) return 30;
    struct sockaddr_in peer = {};
    socklen_t plen = sizeof(peer);
    if (getpeername(csock, &peer, &plen) != 0 || peer.sin_port != addr.sin_port) return 31;
    if (send(csock, "ping", 4, 0) != 4) return 32;
    char reply[8] = {};
    if (recv(csock, reply, 4, 0) != 4 || reply[0] != 'p' || reply[3] != 'g') return 33;
    close(csock);
    if (pthread_join(st, 0) != 0 || !sjob.ok) return 34;
    close(lsock);

    // 5. Real AF_INET6 TCP loopback (::1).
    int l6 = socket(kAfInet6, kSockStream, 0);
    if (l6 < 0) return 35;
    struct sockaddr_in6 a6 = {.sin6_len = sizeof(a6), .sin6_family = kAfInet6};
    a6.sin6_addr[15] = 1; // ::1
    if (bind(l6, &a6, sizeof(a6)) != 0) return 36;
    socklen_t a6len = sizeof(a6);
    if (getsockname(l6, &a6, &a6len) != 0 || a6.sin6_port == 0) return 37;
    if (listen(l6, 4) != 0) return 38;
    struct tcp_server_job sjob6 = {.listen_fd = l6};
    pthread_t st6 = 0;
    if (pthread_create(&st6, 0, tcp_server_worker, &sjob6) != 0) return 39;
    int c6 = socket(kAfInet6, kSockStream, 0);
    if (c6 < 0 || connect(c6, &a6, sizeof(a6)) != 0) return 40;
    if (send(c6, "ping", 4, 0) != 4) return 41;
    char reply6[8] = {};
    if (recv(c6, reply6, 4, 0) != 4 || reply6[0] != 'p' || reply6[3] != 'g') return 42;
    close(c6);
    if (pthread_join(st6, 0) != 0 || !sjob6.ok) return 44;
    close(l6);

    static const char ok_msg[] = "stock io sockets\n";
    return write(1, ok_msg, sizeof(ok_msg) - 1) == sizeof(ok_msg) - 1 ? 43 : 45;
}
