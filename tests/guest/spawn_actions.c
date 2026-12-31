// Exercise XNU's ordered spawn file actions through the raw LP64 trap ABI.
// The same independently linked executable acts as parent and child.
extern long darwin_open(const char *, int, int);
extern long darwin_fcntl(int, int, int);
extern long darwin_spawn(int *, const char *, const void *, const char *const *, const char *const *);
extern long darwin_wait4(int, int *, int, void *);
extern long darwin_waitid(unsigned, unsigned, void *, int);
extern long darwin_execve(const char *, const char *const *, const char *const *);
extern long darwin_kill(int, int);
extern long darwin_getpid(void);
extern long darwin_getppid(void);
extern long darwin_getpgrp(void);
extern long darwin_umask(unsigned);
extern long darwin_setpriority(int, int, int);
extern long darwin_getpriority(int, int);
extern long darwin_proc_info(int, int, int, unsigned long, void *, int);
extern long darwin_sysctl(const int *, unsigned, void *, unsigned long *, const void *, unsigned long);
extern long darwin_read(int, void *, unsigned long);
extern long darwin_write(int, const void *, unsigned long);

enum { OPEN = 0, CLOSE = 1, DUP2 = 2, INHERIT = 3, FCHDIR = 6 };
enum { SETEXEC = 0x40, CLOEXEC_DEFAULT = 0x4000, BAD_FD = -9 };
struct action {
    unsigned type;
    int fd;
    int arg; // destination or open flags
    unsigned short mode;
    char path[1024];
};
_Static_assert(sizeof(struct action) == 0x410, "Darwin file action size");
static struct {
    int allocated, count;
    struct action entries[8];
} actions;

static void add(unsigned type, int fd, int arg) {
    struct action *a = &actions.entries[actions.count++];
    a->type = type;
    a->fd = fd;
    a->arg = arg;
}

static long launch(int *pid, unsigned flags, const char *role) {
    const unsigned attrs[4] = {flags, 0, 0, 0};
    const struct {
        unsigned long attr_size;
        const void *attr;
        unsigned long action_size;
        const void *list;
    } desc = {sizeof(attrs), attrs, sizeof(actions), &actions};
    const char *args[] = {"/spawn", role, 0};
    const char *env[] = {"ROLE=spawn", 0};
    return darwin_spawn(pid, args[0], &desc, args, env);
}

static long fdflags(int fd) { return darwin_fcntl(fd, 1, 0); }

// Pass the previous image's PID and parent through argv without libc.
// The first letter selects execve (r) or SETEXEC (s); the second selects
// a normal return (n) or SIGTERM (k) in the replacement image.
static void put_id(char *dst, unsigned value) {
    for (unsigned i = 0; i < 8; ++i) {
        dst[7 - i] = "0123456789abcdef"[value & 15];
        value >>= 4;
    }
}

static int relay(const char *role) {
    char identity[19];
    put_id(identity + 2, (unsigned)darwin_getpid());
    put_id(identity + 10, (unsigned)darwin_getppid());
    identity[18] = 0;
    if (role[0] == 'r' || role[0] == 's') {
        identity[0] = role[1];
        identity[1] = role[0];
        if (role[0] == 's') {
            (void)launch(0, SETEXEC, identity);
            return 32;
        }
        const char *args[] = {"/spawn", identity, 0};
        const char *env[] = {"ROLE=execv", 0};
        (void)darwin_execve(args[0], args, env);
        return 29;
    }
    for (unsigned i = 2; i < sizeof(identity); ++i) if (role[i] != identity[i]) return 30;
    // KERN_PROCARGS2 must describe the replacement image. Its argument
    // strings start at an eight-byte offset from the path, after argc.
    const int mib[] = {1, 49, (int)darwin_getpid()};
    unsigned words[32];
    unsigned long len = sizeof(words);
    if (darwin_sysctl(mib, 3, words, &len, 0, 0) || words[0] != 2 ||
        len < 4 + 8 + sizeof("/spawn") + sizeof(identity) + sizeof("ROLE=spawn")) return 37;
    const char *path = (const char *)(words + 1);
    for (unsigned i = 0; i < sizeof("/spawn"); ++i) {
        if (path[i] != "/spawn"[i] || path[i + 8] != path[i]) return 38;
    }
    const char *arg = path + 8 + sizeof("/spawn");
    for (unsigned i = 0; i < sizeof(identity); ++i) if (arg[i] != role[i]) return 39;
    const char *env = arg + sizeof(identity);
    const char *expected = role[1] == 'r' ? "ROLE=execv" : "ROLE=spawn";
    for (unsigned i = 0; i < sizeof("ROLE=spawn"); ++i) if (env[i] != expected[i]) return 40;
    // The parent must see the replacement's final nice value. It differs
    // from the original child's inherited value of 7.
    if (darwin_setpriority(0, 0, 9)) return 33;
    unsigned bsd[34];
    if (darwin_proc_info(2, (int)darwin_getpid(), 3, 0, bsd, sizeof(bsd)) != 136 ||
        bsd[4] != (unsigned)darwin_getppid() || bsd[25] != (unsigned)darwin_getpgrp() || bsd[29] != 9) return 34;
    if (role[0] == 'k') {
        (void)darwin_kill((int)darwin_getpid(), 15);
        return 31;
    }
    return 143;
}

static int check_relay(const char *role, unsigned code, unsigned value, int packed) {
    int pid = -1, status = -1;
    unsigned info[26]; // Darwin LP64 siginfo_t
    if (launch(&pid, 0, role) || pid <= 0 ||
        darwin_waitid(1, (unsigned)pid, info, 0x24 /* WEXITED | WNOWAIT */)) return 0;
    unsigned child[34]; // PROC_PIDTBSDINFO
    if (darwin_proc_info(2, pid, 3, 0, child, sizeof(child)) != -3 /* ESRCH */ ||
        darwin_proc_info(2, pid, 3, 1, child, sizeof(child)) != 136 || child[1] != 5 ||
        child[2] != (unsigned)packed || child[3] != (unsigned)pid || child[4] != (unsigned)darwin_getpid() ||
        child[25] != (unsigned)darwin_getpgrp() || child[29] != 9) return 0;
    // Unlike libproc's default lookup, KERN_PROC_PID includes zombies.
    const int mib[] = {1, 14, 1, pid};
    unsigned kp[162]; // LP64 kinfo_proc
    unsigned long len = sizeof(kp);
    if (darwin_sysctl(mib, 4, kp, &len, 0, 0) || len != sizeof(kp) ||
        (kp[9] & 255) != 5 || kp[10] != child[3] || ((kp[60] >> 16) & 255) != child[29] ||
        (kp[70] & 0xffff) != child[2] || kp[140] != child[4] || kp[141] != child[25]) return 0;
    return info[0] == 20 && info[2] == code && info[3] == (unsigned)pid && info[5] == value &&
           darwin_wait4(pid, &status, 0, 0) == pid && status == packed &&
           darwin_proc_info(2, pid, 3, 1, child, sizeof(child)) == -3 &&
           !darwin_sysctl(mib, 4, kp, &len, 0, 0) && len == 0;
}

// Exceed both the former syscall count limits and the startup configuration's
// default of 4096 strings. The two tables together still fit easily in ARG_MAX.
static int large_spawn(void) {
    static const char *args[4099], *env[258];
    static char long_arg[5001];
    for (int i = 0; i < 5000; ++i) long_arg[i] = 'z';
    args[0] = "/spawn";
    for (int i = 1; i < 4097; ++i) args[i] = "";
    args[4097] = long_arg;
    for (int i = 0; i < 256; ++i) env[i] = "A=x";
    env[256] = "TAIL=y";
    int pid = -1, status = -1;
    return !darwin_spawn(&pid, args[0], 0, args, env) && pid > 0 &&
           darwin_wait4(pid, &status, 0, 0) == pid && status == 0x2b00;
}

int main(int argc, char **argv, char **envp) {
    if (argc == 4098) {
        if (*argv[1] || *argv[4096] || argv[4098] || envp[257] || envp[256][5] != 'y') return 41;
        for (int i = 0; i < 5000; ++i) if (argv[4097][i] != 'z') return 42;
        return argv[4097][5000] == 0 ? 43 : 44;
    }
    if (argc == 2) {
        const char mode = argv[1][0];
        if (mode == 'r' || mode == 's' || mode == 'k' || mode == 'n') return relay(argv[1]);
        if (darwin_umask(0022) != 0077 || darwin_getpriority(0, 0) != 7) return 25;
        if (argv[1][0] == 'e') {
            // SETEXEC replaces the original process-group leader. The old
            // image left one completed child for the new image to reap.
            int status = -1, child = -1;
            const int me = (int)darwin_getpid();
            if (darwin_getpid() != darwin_getpgrp() || darwin_getppid() != 1) return 26;
            if (darwin_proc_info(1, 6, me, 0, &child, sizeof(child)) != 4 || child <= 0 || child == me) return 35;
            if (darwin_wait4(-1, &status, 0, 0) != child || status != 0x2b00 ||
                darwin_wait4(-1, &status, 1, 0) != -10 /* ECHILD */) return 27;
            if (darwin_proc_info(1, 6, me, 0, &child, sizeof(child))) return 36;
        } else if (darwin_getpid() == darwin_getppid() || darwin_getppid() != darwin_getpgrp()) {
            return 28;
        }
        if (argv[1][0] == 'd') {
            if (fdflags(10) != BAD_FD || fdflags(11) || fdflags(12) || fdflags(1)) return 20;
            return darwin_write(12, "dup\n", 4) == 4 ? 43 : 21;
        }
        // FCHDIR selected the relative OPEN's directory. Neither the source
        // directory nor an unmentioned ordinary descriptor may leak through.
        if (fdflags(1) != BAD_FD || fdflags(3) != BAD_FD || fdflags(11) != BAD_FD ||
            fdflags(10) || fdflags(13) || fdflags(17)) return 22;
        char data[2];
        if (darwin_read(17, data, 2) != 2 || data[0] != 'o' || data[1] != 'k') return 23;
        if (darwin_write(10, data, 2) != 2 || darwin_write(13, "\n", 1) != 1) return 24;
        return 43;
    }

    if (!large_spawn()) return 17;
    if (darwin_umask(0077) != 0022 || darwin_setpriority(0, 0, 7) || darwin_getpgrp() != darwin_getpid()) return 11;
    if (darwin_open("/payload", 0x100000, 0) != 3 || darwin_fcntl(1, 67, 10) != 10 ||
        darwin_fcntl(1, 0, 11) != 11 || fdflags(10) != 1) return 1;
    actions.allocated = 8;
    // A normal exit(143) and death by SIGTERM have the same shell code.
    // waitid and wait4 must still distinguish them through an exec boundary.
    if (!check_relay("rn", 1, 143, 143 << 8)) return 12;
    if (!check_relay("rk", 2, 15, 15)) return 13;
    if (!check_relay("sn", 1, 143, 143 << 8)) return 14;
    if (!check_relay("sk", 2, 15, 15)) return 15;
    int pid = -1, status = -1;
    add(CLOSE, 10, 0);
    add(DUP2, 10, 1);
    if (launch(&pid, CLOEXEC_DEFAULT, "bad") != BAD_FD || pid != -1 || fdflags(10) != 1) return 2;
    if (launch(&pid, CLOEXEC_DEFAULT | SETEXEC, "bad") != BAD_FD || fdflags(10) != 1) return 3;
    actions.count = 0;
    add(CLOSE, 11, 0);
    add(CLOSE, 11, 0);
    if (launch(&pid, 0, "bad") != BAD_FD || fdflags(11)) return 4;
    actions.count = 0;
    add(99, 0, 0);
    if (launch(&pid, 0, "bad") != -22 || pid != -1) return 5;

    // A close-on-exec source remains usable by file actions. A self-dup
    // keeps its flag, while a distinct destination starts with the flag clear.
    actions.count = 0;
    add(DUP2, 10, 10);
    add(DUP2, 10, 12);
    if (launch(&pid, 0, "dup") || pid <= 0 || darwin_wait4(pid, &status, 0, 0) != pid || status != 0x2b00) return 6;
    if (fdflags(12) != BAD_FD || fdflags(10) != 1) return 7;

    actions.count = 0;
    add(FCHDIR, 3, 0);
    add(INHERIT, 10, 0);
    add(DUP2, 11, 13);
    add(CLOSE, 13, 0);
    add(DUP2, 10, 13);
    add(OPEN, 17, 0x01000000); // O_CLOEXEC cleared by the move to 17
    char *path = actions.entries[actions.count - 1].path;
    path[0] = 'i'; path[1] = 'n'; path[2] = 0;
    if (launch(&pid, CLOEXEC_DEFAULT, "filtered") || pid <= 0) return 8;
    if (fdflags(10) != 1 || fdflags(11) || fdflags(13) != BAD_FD || fdflags(17) != BAD_FD) return 9;
    // A failed replacement must preserve the pending wait and descriptors.
    add(CLOSE, 11, 0);
    add(INHERIT, 11, 0);
    if (launch(0, CLOEXEC_DEFAULT | SETEXEC, "bad") != BAD_FD || fdflags(11)) return 16;
    actions.count -= 2;
    (void)launch(&pid, CLOEXEC_DEFAULT | SETEXEC, "exec");
    return 10; // SETEXEC replaces the current image on success.
}
