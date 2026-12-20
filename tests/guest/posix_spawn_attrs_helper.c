#include <stddef.h>
#include <stdint.h>

extern int getpid(void);
extern int getpgrp(void);
extern int getsid(int pid);
extern char* getcwd(char* buf, size_t size);
extern int sigprocmask(int how, const uint32_t* set, uint32_t* oset);
extern int strcmp(const char* a, const char* b);
extern long write(int fd, const void* buf, size_t count);

struct darwin_sigaction {
    void* sa_handler;
    uint32_t sa_mask;
    int32_t sa_flags;
};
extern int sigaction(int sig, const struct darwin_sigaction* act, struct darwin_sigaction* oact);

#define SIGTERM 15
#define SIGUSR1 30
#define SIGUSR2 31
#define SIG_DFL ((void*)0)
#define SIG_IGN ((void*)1)

int main(int argc, char** argv) {
    int me = getpid();
    if (argc >= 2 && strcmp(argv[1], "setsid") == 0) {
        if (getsid(0) != me || getpgrp() != me) return 10;
        if (write(1, "SETSID_OK", 9) != 9) return 11;
        return 0;
    }

    // Verify POSIX_SPAWN_SETPGROUP (pgroup=0 -> pgrp == pid)
    if (getpgrp() != me) return 20;

    // Verify PSFA_CHDIR ("/tmp/spawn48")
    char cwd[256];
    if (!getcwd(cwd, sizeof(cwd)) || strcmp(cwd, "/tmp/spawn48") != 0) return 21;

    // Verify POSIX_SPAWN_SETSIGMASK (SIGTERM blocked, SIGINT NOT blocked)
    uint32_t mask = 0;
    if (sigprocmask(1, 0, &mask) != 0) return 22;
    if ((mask & (1U << (SIGTERM - 1))) == 0U) return 23;
    if ((mask & (1U << 1)) != 0U) return 24;

    // Verify POSIX_SPAWN_SETSIGDEF: SIGUSR1 reset to SIG_DFL, SIGUSR2 stayed SIG_IGN!
    struct darwin_sigaction o1, o2;
    if (sigaction(SIGUSR1, 0, &o1) != 0 || o1.sa_handler != SIG_DFL) return 25;
    if (sigaction(SIGUSR2, 0, &o2) != 0 || o2.sa_handler != SIG_IGN) return 26;

    // Verify PSFA_FILEPORT_DUP2 installed pipe write-end at fd 9!
    if (write(9, "FP_DUP2_OK", 10) != 10) return 27;

    return 0;
}
