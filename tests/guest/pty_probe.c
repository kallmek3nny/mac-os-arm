#include <stddef.h>
#include <stdint.h>

extern int posix_openpt(int);
extern int grantpt(int);
extern int unlockpt(int);
extern char *ptsname(int);
extern char *ttyname(int);
extern int isatty(int);
extern int open(const char *, int, ...);
extern long read(int, void *, size_t);
extern long write(int, const void *, size_t);
extern int close(int);
extern int dup2(int, int);
extern int ioctl(int, unsigned long, ...);
extern int tcgetattr(int, void *);
extern int tcsetattr(int, int, const void *);
extern int tcsetpgrp(int, int);
extern int tcgetpgrp(int);
extern int setsid(void);
extern int setpgid(int, int);
extern int getpgid(int);
extern int getsid(int);
extern int getpid(void);
extern int fork(void);
extern int waitpid(int, int *, int);
extern void _exit(int);
extern int strcmp(const char *, const char *);
extern int memcmp(const void *, const void *, size_t);
extern int puts(const char *);

struct darwin_termios {
    uint64_t c_iflag;
    uint64_t c_oflag;
    uint64_t c_cflag;
    uint64_t c_lflag;
    uint8_t c_cc[20];
    uint32_t pad;
    uint64_t c_ispeed;
    uint64_t c_ospeed;
};

struct darwin_winsize {
    uint16_t ws_row;
    uint16_t ws_col;
    uint16_t ws_xpixel;
    uint16_t ws_ypixel;
};

int main(void) {
    // 1. Character devices: /dev/null, /dev/zero, /dev/urandom.
    int dn = open("/dev/null", 2 /* O_RDWR */);
    if (dn < 0) return 1;
    if (write(dn, "discard", 7) != 7) return 2;
    char tmp[16];
    if (read(dn, tmp, sizeof(tmp)) != 0) return 3;
    close(dn);

    int dz = open("/dev/zero", 0 /* O_RDONLY */);
    if (dz < 0) return 4;
    for (int i = 0; i < 16; ++i) tmp[i] = (char)0x5a;
    if (read(dz, tmp, 16) != 16) return 5;
    for (int i = 0; i < 16; ++i) if (tmp[i] != 0) return 6;
    close(dz);

    int dr = open("/dev/urandom", 0 /* O_RDONLY */);
    if (dr < 0) return 7;
    if (read(dr, tmp, 16) != 16) return 8;
    int any_nonzero = 0;
    for (int i = 0; i < 16; ++i) if (tmp[i] != 0) any_nonzero = 1;
    if (!any_nonzero) return 9;
    close(dr);

    // 2. Allocate PTY via stock libSystem posix_openpt / grantpt / unlockpt / ptsname.
    int master = posix_openpt(0x00020002 /* O_RDWR | O_NOCTTY */);
    if (master < 0) return 10;
    if (grantpt(master) != 0) return 11;
    if (unlockpt(master) != 0) return 12;
    char *sname = ptsname(master);
    if (!sname || strcmp(sname, "/dev/ttys000") != 0) return 13;

    int slave = open(sname, 2 /* O_RDWR */);
    if (slave < 0) return 14;
    if (isatty(slave) != 1) return 15;
    char *tname = ttyname(slave);
    if (!tname || strcmp(tname, "/dev/ttys000") != 0) return 16;

    // 3. Mutable termios + winsize round-trip.
    struct darwin_termios tio;
    if (tcgetattr(slave, &tio) != 0) return 17;
    if ((tio.c_lflag & 0x100ULL /* ICANON */) == 0) return 18;
    if ((tio.c_oflag & 0x3ULL /* OPOST|ONLCR */) != 0x3ULL) return 19;
    if (tcsetattr(slave, 0 /* TCSANOW */, &tio) != 0) return 20;

    struct darwin_winsize ws_in = {40, 120, 960, 640};
    if (ioctl(slave, 0x80087467UL /* TIOCSWINSZ */, &ws_in) != 0) return 21;
    struct darwin_winsize ws_out = {0, 0, 0, 0};
    if (ioctl(master, 0x40087468UL /* TIOCGWINSZ */, &ws_out) != 0) return 22;
    if (ws_out.ws_row != 40 || ws_out.ws_col != 120 || ws_out.ws_xpixel != 960 || ws_out.ws_ypixel != 640) return 23;

    // 4. Write canonical edited line ("helo\x7f!\n" -> "hel!\n") on master before fork.
    if (write(master, "helo\x7f!\n", 7) != 7) return 24;
    // Drain echo from master so only child's reply remains afterward.
    char echo_buf[64];
    long en = read(master, echo_buf, sizeof(echo_buf));
    if (en < 7) return 25;

    // 5. Fork child: setsid, TIOCSCTTY, open("/dev/tty"), tcsetpgrp/tcgetpgrp, read slave, reply on /dev/tty.
    int pid = fork();
    if (pid < 0) return 26;
    if (pid == 0) {
        int mypid = getpid();
        if (setsid() != mypid) _exit(31);
        if (getsid(0) != mypid) _exit(32);
        if (setpgid(0, mypid) != 0) _exit(33);
        if (getpgid(0) != mypid) _exit(34);
        if (ioctl(slave, 0x20007461UL /* TIOCSCTTY */, 0) != 0) _exit(35);
        if (tcsetpgrp(slave, mypid) != 0) _exit(36);
        if (tcgetpgrp(slave) != mypid) _exit(37);
        int ctty = open("/dev/tty", 2 /* O_RDWR */);
        if (ctty < 0) _exit(38);
        char line[32];
        long rn = read(slave, line, sizeof(line));
        if (rn != 5 || memcmp(line, "hel!\n", 5) != 0) _exit(39);
        if (write(ctty, "ok:hel!\n", 8) != 8) _exit(40);
        close(ctty);
        close(slave);
        close(master);
        _exit(0);
    }

    int status = -1;
    if (waitpid(pid, &status, 0) != pid) return 27;
    if (((status >> 8) & 0xff) != 0) return 28 + ((status >> 8) & 0xff);
    close(slave);

    // 6. Master reads ONLCR-expanded "ok:hel!\r\n" and then EOF (all slaves closed).
    char reply[32];
    long got = read(master, reply, sizeof(reply));
    if (got != 9 || memcmp(reply, "ok:hel!\r\n", 9) != 0) return 29;
    if (read(master, reply, sizeof(reply)) != 0) return 30;
    close(master);

    puts("stock pty and devices");
    return 43;
}
