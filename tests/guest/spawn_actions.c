// Exercise XNU's ordered spawn file actions through the raw LP64 trap ABI.
// The same independently linked executable acts as parent and child.
extern long darwin_open(const char *, int, int);
extern long darwin_fcntl(int, int, int);
extern long darwin_spawn(int *, const char *, const void *, const char *const *, const char *const *);
extern long darwin_wait4(int, int *, int, void *);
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
    const char *env[] = {0};
    return darwin_spawn(pid, args[0], &desc, args, env);
}

static long fdflags(int fd) { return darwin_fcntl(fd, 1, 0); }

int main(int argc, char **argv) {
    if (argc == 2) {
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

    if (darwin_open("/payload", 0x100000, 0) != 3 || darwin_fcntl(1, 67, 10) != 10 ||
        darwin_fcntl(1, 0, 11) != 11 || fdflags(10) != 1) return 1;
    actions.allocated = 8;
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
    if (launch(&pid, CLOEXEC_DEFAULT, "filtered") ||
        darwin_wait4(pid, &status, 0, 0) != pid || status != 0x2b00) return 8;
    if (fdflags(10) != 1 || fdflags(11) || fdflags(13) != BAD_FD || fdflags(17) != BAD_FD) return 9;
    (void)launch(&pid, CLOEXEC_DEFAULT | SETEXEC, "exec");
    return 10; // SETEXEC replaces the current image on success.
}
