#include <stdint.h>

typedef int32_t pid_t;
typedef uint32_t socklen_t;

#define AF_UNIX         1
#define AF_INET         2
#define AF_LINK         18
#define AF_INET6        30
#define SOCK_STREAM     1
#define SOCK_DGRAM      2

#define SOL_LOCAL       0
#define IPPROTO_IP      0
#define IPPROTO_TCP     6
#define IPPROTO_IPV6    41
#define SOL_SOCKET      0xffff

#define LOCAL_PEERCRED  1
#define LOCAL_PEERPID   2
#define LOCAL_PEEREPID  3
#define LOCAL_PEERUUID  4
#define LOCAL_PEERTOKEN 6

#define SO_LINGER       0x0080
#define SO_SNDTIMEO     0x1005
#define SO_RCVTIMEO     0x1006
#define IP_TTL          4
#define IP_TOS          3
#define TCP_KEEPALIVE   0x10
#define TCP_KEEPINTVL   0x101
#define TCP_KEEPCNT     0x102

#define EAGAIN          35

struct sockaddr_un_darwin {
    uint8_t sun_len;
    uint8_t sun_family;
    char sun_path[104];
};

struct sockaddr_hdr {
    uint8_t sa_len;
    uint8_t sa_family;
    uint8_t sa_data[14];
};

struct sockaddr_in_darwin {
    uint8_t sin_len;
    uint8_t sin_family;
    uint16_t sin_port;
    uint8_t sin_addr[4];
    uint8_t sin_zero[8];
};

struct ifaddrs_darwin {
    struct ifaddrs_darwin* ifa_next;
    char* ifa_name;
    uint32_t ifa_flags;
    uint32_t _pad;
    struct sockaddr_hdr* ifa_addr;
    struct sockaddr_hdr* ifa_netmask;
    struct sockaddr_hdr* ifa_dstaddr;
    void* ifa_data;
};

struct timeval_darwin {
    int64_t tv_sec;
    int32_t tv_usec;
    int32_t _pad;
};

struct linger_darwin {
    int32_t l_onoff;
    int32_t l_linger;
};

extern int puts(const char* s);
extern int strcmp(const char* a, const char* b);
extern int memcmp(const void* a, const void* b, unsigned long n);
extern void* memcpy(void* dst, const void* src, unsigned long n);
extern void* memset(void* dst, int c, unsigned long n);
extern unsigned long strlen(const char* s);
extern pid_t getpid(void);
extern int mkdir(const char* path, uint16_t mode);
extern int unlink(const char* path);
extern int close(int fd);
extern int socket(int domain, int type, int protocol);
extern int socketpair(int domain, int type, int protocol, int sv[2]);
extern int bind(int fd, const void* addr, socklen_t len);
extern int listen(int fd, int backlog);
extern int accept(int fd, void* addr, socklen_t* len);
extern long recv(int fd, void* buf, unsigned long len, int flags);
extern int setsockopt(int fd, int level, int opt, const void* val, socklen_t len);
extern int getsockopt(int fd, int level, int opt, void* val, socklen_t* len);
extern int getpeereid(int fd, uint32_t* euid, uint32_t* egid);
extern int getifaddrs(struct ifaddrs_darwin** ifap);
extern void freeifaddrs(struct ifaddrs_darwin* ifa);
extern uint32_t if_nametoindex(const char* ifname);
extern char* if_indextoname(uint32_t ifindex, char* ifname);
extern int posix_spawn(pid_t* pid, const char* path, const void* fa, const void* attr,
                       char* const argv[], char* const envp[]);
extern pid_t waitpid(pid_t pid, int* status, int options);
extern int* __error(void);

int main(void) {
    /* 1. Cross-process AF_UNIX peer credentials (LOCAL_PEERPID/EPID/TOKEN/UUID + stock getpeereid) */
    (void)mkdir("/tmp", 0755);
    const char* spath = "/tmp/m45_peer.sock";
    (void)unlink(spath);

    int srv = socket(AF_UNIX, SOCK_STREAM, 0);
    if (srv < 0) return 10;
    struct sockaddr_un_darwin sun;
    memset(&sun, 0, sizeof(sun));
    unsigned long plen = strlen(spath);
    sun.sun_len = (uint8_t)(2U + plen + 1U);
    sun.sun_family = AF_UNIX;
    memcpy(sun.sun_path, spath, plen + 1U);
    if (bind(srv, &sun, (socklen_t)sizeof(sun)) != 0) return 11;
    if (listen(srv, 4) != 0) return 12;

    char helper_path[] = "/usr/local/bin/macosarm_peercred_helper";
    char arg_sock[] = "/tmp/m45_peer.sock";
    char* spawn_argv[3] = {helper_path, arg_sock, 0};
    char* spawn_env[1] = {0};
    pid_t child = -1;
    if (posix_spawn(&child, helper_path, 0, 0, spawn_argv, spawn_env) != 0 || child <= 0) return 13;
    int wstatus = 0;
    if (waitpid(child, &wstatus, 0) != child || wstatus != 0) return 14;

    int cli = accept(srv, 0, 0);
    if (cli < 0) return 15;

    pid_t peer_pid = -1, peer_epid = -1;
    socklen_t optlen = sizeof(peer_pid);
    if (getsockopt(cli, SOL_LOCAL, LOCAL_PEERPID, &peer_pid, &optlen) != 0 || peer_pid != child) return 16;
    optlen = sizeof(peer_epid);
    if (getsockopt(cli, SOL_LOCAL, LOCAL_PEEREPID, &peer_epid, &optlen) != 0 || peer_epid != child) return 17;

    uint32_t euid = 0, egid = 0;
    if (getpeereid(cli, &euid, &egid) != 0 || euid != 501U || egid != 20U) return 18;

    uint32_t token[8];
    memset(token, 0, sizeof(token));
    optlen = sizeof(token);
    if (getsockopt(cli, SOL_LOCAL, LOCAL_PEERTOKEN, token, &optlen) != 0 ||
        optlen != 32 || token[5] != (uint32_t)child) return 19;

    uint8_t uuid[16];
    memset(uuid, 0, sizeof(uuid));
    optlen = sizeof(uuid);
    if (getsockopt(cli, SOL_LOCAL, LOCAL_PEERUUID, uuid, &optlen) != 0 || optlen != 16 || uuid[0] != 0x4d) return 20;

    char msg[32];
    if (recv(cli, msg, sizeof(msg), 0) != 11 || memcmp(msg, "peercred-ok", 11) != 0) return 21;
    close(cli);
    close(srv);
    (void)unlink(spath);

    /* 2. Cooperative SO_RCVTIMEO timeout on AF_UNIX socketpair (blocking recv -> EAGAIN after 15ms) */
    int sv[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return 22;

    struct timeval_darwin tv;
    memset(&tv, 0, sizeof(tv));
    tv.tv_sec = 0;
    tv.tv_usec = 15000; /* 15ms */
    if (setsockopt(sv[0], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) != 0) return 23;

    struct timeval_darwin got_tv;
    memset(&got_tv, 0, sizeof(got_tv));
    optlen = sizeof(got_tv);
    if (getsockopt(sv[0], SOL_SOCKET, SO_RCVTIMEO, &got_tv, &optlen) != 0 ||
        optlen != 16 || got_tv.tv_sec != 0 || got_tv.tv_usec != 15000) return 24;

    char dummy[8];
    if (recv(sv[0], dummy, sizeof(dummy), 0) != -1 || *__error() != EAGAIN) return 25;
    close(sv[0]);
    close(sv[1]);

    /* 3. Extended INET socket options: SO_LINGER, SO_SNDTIMEO, IP_TTL, IP_TOS, TCP_KEEPALIVE/INTVL/CNT */
    int isock = socket(AF_INET, SOCK_STREAM, 0);
    if (isock < 0) return 26;
    struct linger_darwin lg = {1, 5};
    if (setsockopt(isock, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg)) != 0) return 27;
    struct linger_darwin lg_out = {0, 0};
    optlen = sizeof(lg_out);
    if (getsockopt(isock, SOL_SOCKET, SO_LINGER, &lg_out, &optlen) != 0 ||
        lg_out.l_onoff != 1 || lg_out.l_linger != 5) return 28;

    uint32_t ttl = 42, tos = 0x10, ka = 120, ki = 15, kc = 4, out_u = 0;
    if (setsockopt(isock, IPPROTO_IP, IP_TTL, &ttl, 4) != 0) return 29;
    if (setsockopt(isock, IPPROTO_IP, IP_TOS, &tos, 4) != 0) return 30;
    if (setsockopt(isock, IPPROTO_TCP, TCP_KEEPALIVE, &ka, 4) != 0) return 31;
    if (setsockopt(isock, IPPROTO_TCP, TCP_KEEPINTVL, &ki, 4) != 0) return 32;
    if (setsockopt(isock, IPPROTO_TCP, TCP_KEEPCNT, &kc, 4) != 0) return 33;

    optlen = 4;
    if (getsockopt(isock, IPPROTO_IP, IP_TTL, &out_u, &optlen) != 0 || out_u != 42) return 34;
    optlen = 4;
    if (getsockopt(isock, IPPROTO_TCP, TCP_KEEPALIVE, &out_u, &optlen) != 0 || out_u != 120) return 35;
    optlen = 4;
    if (getsockopt(isock, IPPROTO_TCP, TCP_KEEPCNT, &out_u, &optlen) != 0 || out_u != 4) return 36;
    close(isock);

    /* 4. Multi-interface getifaddrs() + if_nametoindex / if_indextoname (lo0 + en0) */
    if (if_nametoindex("lo0") != 1 || if_nametoindex("en0") != 2) return 37;
    char ifbuf[32];
    memset(ifbuf, 0, sizeof(ifbuf));
    if (if_indextoname(2, ifbuf) == 0 || strcmp(ifbuf, "en0") != 0) return 38;

    struct ifaddrs_darwin* ifap = 0;
    if (getifaddrs(&ifap) != 0 || !ifap) return 39;
    int saw_lo0_v4 = 0, saw_en0_v4 = 0, saw_en0_link = 0, saw_en0_v6 = 0;
    for (struct ifaddrs_darwin* cur = ifap; cur != 0; cur = cur->ifa_next) {
        if (!cur->ifa_name || !cur->ifa_addr) continue;
        if (strcmp(cur->ifa_name, "lo0") == 0 && cur->ifa_addr->sa_family == AF_INET) {
            struct sockaddr_in_darwin* s4 = (struct sockaddr_in_darwin*)cur->ifa_addr;
            if (s4->sin_addr[0] == 127 && s4->sin_addr[3] == 1) saw_lo0_v4 = 1;
        }
        if (strcmp(cur->ifa_name, "en0") == 0) {
            if (cur->ifa_addr->sa_family == AF_LINK) saw_en0_link = 1;
            if (cur->ifa_addr->sa_family == AF_INET) {
                struct sockaddr_in_darwin* s4 = (struct sockaddr_in_darwin*)cur->ifa_addr;
                if (s4->sin_addr[0] == 10 && s4->sin_addr[2] == 2 && s4->sin_addr[3] == 15) saw_en0_v4 = 1;
            }
            if (cur->ifa_addr->sa_family == AF_INET6) saw_en0_v6 = 1;
        }
    }
    freeifaddrs(ifap);
    if (!saw_lo0_v4 || !saw_en0_v4 || !saw_en0_link || !saw_en0_v6) return 40;

    puts("stock socket peercred timeo ok");
    return 43;
}
