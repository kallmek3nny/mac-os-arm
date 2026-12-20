#include <stdint.h>

typedef int32_t pid_t;
typedef uint32_t socklen_t;

#define AF_UNIX         1
#define SOCK_STREAM     1
#define SOL_LOCAL       0
#define LOCAL_PEERPID   2

struct sockaddr_un_darwin {
    uint8_t sun_len;
    uint8_t sun_family;
    char sun_path[104];
};

extern int socket(int domain, int type, int protocol);
extern int connect(int fd, const void* addr, socklen_t len);
extern int getsockopt(int fd, int level, int opt, void* val, socklen_t* len);
extern int getpeereid(int fd, uint32_t* euid, uint32_t* egid);
extern long send(int fd, const void* buf, unsigned long len, int flags);
extern int close(int fd);
extern pid_t getppid(void);
extern void* memset(void* dst, int c, unsigned long n);
extern void* memcpy(void* dst, const void* src, unsigned long n);
extern unsigned long strlen(const char* s);

int main(int argc, char** argv) {
    if (argc < 2) return 10;
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return 11;

    struct sockaddr_un_darwin sun;
    memset(&sun, 0, sizeof(sun));
    unsigned long plen = strlen(argv[1]);
    if (plen >= sizeof(sun.sun_path)) return 12;
    sun.sun_len = (uint8_t)(2U + plen + 1U);
    sun.sun_family = AF_UNIX;
    memcpy(sun.sun_path, argv[1], plen + 1U);

    if (connect(fd, &sun, (socklen_t)sizeof(sun)) != 0) return 13;

    pid_t peer_pid = -1;
    socklen_t optlen = sizeof(peer_pid);
    if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &peer_pid, &optlen) != 0) return 14;
    if (peer_pid != getppid()) return 15;

    uint32_t euid = 0, egid = 0;
    if (getpeereid(fd, &euid, &egid) != 0 || euid != 501U || egid != 20U) return 16;

    const char hi[] = "peercred-ok";
    if (send(fd, hi, sizeof(hi) - 1U, 0) != (long)(sizeof(hi) - 1U)) return 17;
    close(fd);
    return 0;
}
