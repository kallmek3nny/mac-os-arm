#include <stddef.h>

// Exercises real stock macOS 27 fork() with private memory isolation, getpid/getppid,
// pipe IPC, waitpid, and classic Unix fork() + dup2() + execve("/usr/bin/sort").
extern int fork(void);
extern int execve(const char *, char *const[], char *const[]);
extern int pipe(int[2]);
extern int dup2(int, int);
extern int close(int);
extern long read(int, void *, unsigned long);
extern long write(int, const void *, unsigned long);
extern int waitpid(int, int *, int);
extern int waitid(unsigned, unsigned, void *, int);
extern int getpid(void);
extern int getppid(void);
extern int memcmp(const void *, const void *, unsigned long);
extern int puts(const char *);
extern void _exit(int);

static volatile int g_shared_var = 100;
static volatile unsigned char pages[4 * 16384] __attribute__((aligned(16384)));

#ifdef PROBE_STOCK_PIPELINE
static int pipeline(void) {
    // The rehost runs forked children cooperatively. Keep the entire fixture
    // below pipe capacity and close the parent's writer before each reader.
    static const char records[] = "7:pear:0\n4:pear:1\n1:apple:2\n9:Banana:3\n6:banana:4\n";
    static const char expected[] = "APPLE\nBANANA\nPEAR\n";
    char *commands[][5] = {
        {"/usr/bin/cut", "-d:", "-f2", 0},
        {"/usr/bin/tr", "a-z", "A-Z", 0},
        {"/usr/bin/sort", "-u", 0},
    };
    char *environment[] = {"LC_ALL=C", 0};
    int input[2], children[3];
    if (pipe(input) || write(input[1], records, sizeof(records) - 1) != (long)sizeof(records) - 1 ||
        close(input[1])) return 20;
    int source = input[0];
    for (int i = 0; i < 3; ++i) {
        int output[2];
        if (pipe(output)) return 21;
        const int pid = fork();
        if (pid < 0) return 22;
        if (!pid) {
            if (dup2(source, 0) != 0 || dup2(output[1], 1) != 1 || close(source) ||
                close(output[0]) || close(output[1])) _exit(80 + i);
            execve(commands[i][0], commands[i], environment);
            _exit(90 + i);
        }
        children[i] = pid;
        if (close(source) || close(output[1])) return 23;
        source = output[0];
    }
    char result[sizeof(expected)];
    size_t used = 0;
    while (used < sizeof(result)) {
        const long n = read(source, result + used, 1);
        if (n < 0) return 24;
        if (!n) break;
        ++used;
    }
    if (close(source)) return 25;
    for (int i = 2; i >= 0; --i) {
        int status = -1;
        if (waitpid(children[i], &status, 0) != children[i] || status) return 26 + i;
        if (waitpid(children[i], &status, 1 /* WNOHANG */) != -1) return 29;
    }
    if (used != sizeof(expected) - 1 || memcmp(result, expected, used)) return 30;
    return 0;
}
#endif

// Re-enter through the stock dynamic linker in a forked process. Report its
// actual PID and parent from inside the replacement image over a private pipe.
// The last argument crosses the old 4096-byte cutoff and the vector includes
// empty strings past the former 128-entry limit.
static int check_exec_identity(void) {
    int fds[2];
    if (pipe(fds)) return 31;
    const int child = fork();
    if (child < 0) return 32;
    if (child == 0) {
        static char long_arg[5001];
        char *args[131];
        for (int i = 0; i < 5000; ++i) long_arg[i] = 'a' + i % 26;
        args[0] = "/stock-probe.arm64";
        args[1] = "pid";
        for (int i = 2; i < 129; ++i) args[i] = "";
        args[129] = long_arg;
        args[130] = 0;
        char *env[] = {0};
        if (close(fds[0]) || dup2(fds[1], 9) != 9 || (fds[1] != 9 && close(fds[1]))) _exit(92);
        execve(args[0], args, env);
        _exit(93);
    }
    int ids[2] = {0, 0}, status = -1;
    if (close(fds[1]) || read(fds[0], ids, sizeof(ids)) != (long)sizeof(ids) || close(fds[0])) return 33;
    if (waitpid(child, &status, 0) != child || status || ids[0] != child || ids[1] != getpid()) return 34;
    return 0;
}

int main(int argc, char **argv) {
    if (argc > 1 && argv[1][0] == 'p') {
        if (argc != 130 || *argv[2] || *argv[128] || argv[130]) return 95;
        for (int i = 0; i < 5000; ++i) if (argv[129][i] != 'a' + i % 26) return 96;
        if (argv[129][5000]) return 97;
        const int ids[2] = {getpid(), getppid()};
        return write(9, ids, sizeof(ids)) == (long)sizeof(ids) ? 0 : 94;
    }
    const int identity = check_exec_identity();
    if (identity) return identity;
    int parent_pid = getpid();
    for (int i = 0; i < 4; ++i) pages[i * 16384] = (unsigned char)(i + 1);

    // 1. Pure fork() + COW isolation + pipe + getpid()/getppid() + waitpid().
    int p1[2];
    if (pipe(p1) != 0) return 1;
    int pid1 = fork();
    if (pid1 < 0) return 2;
    if (pid1 == 0) {
        close(p1[0]);
        if (pages[0] != 1 || pages[16384] != 2 || pages[32768] != 3 || pages[49152] != 4) _exit(90);
        pages[16384] = 77;
        pages[49152] = 88;
        if (pages[0] != 1 || pages[16384] != 77 || pages[32768] != 3 || pages[49152] != 88) _exit(91);
        g_shared_var = 999;
        int info[3] = { getpid(), getppid(), g_shared_var };
        (void)write(p1[1], info, sizeof(info));
        close(p1[1]);
        _exit(0x6712341b);
    }
    close(p1[1]);
    int child_info[3] = {0, 0, 0};
    if (read(p1[0], child_info, sizeof(child_info)) != (long)sizeof(child_info)) return 3;
    close(p1[0]);
    unsigned info[26]; // Darwin LP64 siginfo_t
    for (unsigned i = 0; i < 26; ++i) info[i] = 0xabababab;
    if (waitid(1, (unsigned)pid1, info, 0x09 /* WSTOPPED | WNOHANG */) || info[3] != 0xabababab) return 13;
    if (waitid(1, (unsigned)pid1, info, 0x24 /* WEXITED | WNOWAIT */) || info[0] != 20 || info[2] != 1 ||
        info[3] != (unsigned)pid1 || info[4] || info[5] != 0x6712341b) return 14;
    int st1 = 0;
    if (waitpid(pid1, &st1, 0) != pid1 || st1 != 0x1b00) return 4;
    for (int i = 0; i < 4; ++i) if (pages[i * 16384] != i + 1) return 12;
    if (g_shared_var != 100 || child_info[2] != 999 || child_info[0] != pid1 ||
        child_info[1] != parent_pid || ((st1 >> 8) & 0xff) != 27) {
        return 5;
    }

    // 2. fork() + pipe() + dup2() + execve("/usr/bin/sort") + waitpid().
    int in_p[2], out_p[2];
    if (pipe(in_p) != 0 || pipe(out_p) != 0) return 6;
    const char *unsorted = "pear\napple\norange\nbanana\n";
    if (write(in_p[1], unsorted, 25) != 25) return 7;
    close(in_p[1]);

    int pid2 = fork();
    if (pid2 < 0) return 8;
    if (pid2 == 0) {
        dup2(in_p[0], 0);
        dup2(out_p[1], 1);
        close(in_p[0]);
        close(out_p[0]);
        close(out_p[1]);
        char *argv[] = { "/usr/bin/sort", 0 };
        char *envp[] = { "LC_ALL=C", 0 };
        execve("/usr/bin/sort", argv, envp);
        _exit(127);
    }
    close(in_p[0]);
    close(out_p[1]);
    char sorted[64] = {0};
    long got = read(out_p[0], sorted, sizeof(sorted) - 1);
    close(out_p[0]);
    int st2 = 0;
    if (waitpid(pid2, &st2, 0) != pid2) return 9;
    const char *expected = "apple\nbanana\norange\npear\n";
    if (got != 25 || memcmp(sorted, expected, 25) != 0 || ((st2 >> 8) & 0xff) != 0) return 10;

#ifdef PROBE_STOCK_PIPELINE
    const int error = pipeline();
    if (error) return error;
    return puts("stock fork execve cut tr sort pipeline") < 0 ? 11 : 43;
#else
    return puts("stock fork execve") < 0 ? 11 : 43;
#endif
}
