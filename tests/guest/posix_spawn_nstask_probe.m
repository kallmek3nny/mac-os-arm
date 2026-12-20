#include <stddef.h>
#include <stdint.h>

typedef void* id;
typedef void* SEL;
typedef uint32_t mach_port_t;

extern id objc_getClass(const char* name);
extern SEL sel_registerName(const char* name);
extern id objc_msgSend(id, SEL, ...);
extern void* objc_autoreleasePoolPush(void);
extern void objc_autoreleasePoolPop(void* pool);

extern int puts(const char* s);
extern int strcmp(const char* a, const char* b);
extern int strncmp(const char* a, const char* b, size_t n);
extern size_t strlen(const char* s);
extern int mkdir(const char* path, uint16_t mode);
extern int pipe(int fds[2]);
extern int close(int fd);
extern long read(int fd, void* buf, size_t count);
extern int fileport_makeport(int fd, mach_port_t* port);
extern mach_port_t mach_task_self_;
extern int mach_port_deallocate(mach_port_t task, mach_port_t name);
extern int sigprocmask(int how, const uint32_t* set, uint32_t* oset);

struct darwin_sigaction {
    void* sa_handler;
    uint32_t sa_mask;
    int32_t sa_flags;
};
extern int sigaction(int sig, const struct darwin_sigaction* act, struct darwin_sigaction* oact);

typedef void* posix_spawn_file_actions_t;
typedef void* posix_spawnattr_t;
extern int posix_spawn_file_actions_init(posix_spawn_file_actions_t* fa);
extern int posix_spawn_file_actions_destroy(posix_spawn_file_actions_t* fa);
extern int posix_spawn_file_actions_adddup2(posix_spawn_file_actions_t* fa, int fd, int newfd);
extern int posix_spawn_file_actions_addclose(posix_spawn_file_actions_t* fa, int fd);
extern int posix_spawn_file_actions_addchdir_np(posix_spawn_file_actions_t* fa, const char* path);
extern int posix_spawn_file_actions_add_fileportdup2_np(posix_spawn_file_actions_t* fa, mach_port_t fp, int newfd);
extern int posix_spawnattr_init(posix_spawnattr_t* attr);
extern int posix_spawnattr_destroy(posix_spawnattr_t* attr);
extern int posix_spawnattr_setflags(posix_spawnattr_t* attr, int16_t flags);
extern int posix_spawnattr_setpgroup(posix_spawnattr_t* attr, int pgroup);
extern int posix_spawnattr_setsigmask(posix_spawnattr_t* attr, const uint32_t* sigmask);
extern int posix_spawnattr_setsigdefault(posix_spawnattr_t* attr, const uint32_t* sigdefault);
extern int posix_spawn(int* pid, const char* path, const posix_spawn_file_actions_t* fa,
                       const posix_spawnattr_t* attr, char* const argv[], char* const envp[]);
extern int waitpid(int pid, int* status, int options);

#define POSIX_SPAWN_SETPGROUP 0x0002
#define POSIX_SPAWN_SETSIGDEF 0x0004
#define POSIX_SPAWN_SETSIGMASK 0x0008
#define POSIX_SPAWN_SETSID 0x0400
#define POSIX_SPAWN_CLOEXEC_DEFAULT 0x4000

static int contains_str(const char* hay, const char* needle) {
    size_t nlen = strlen(needle);
    size_t hlen = strlen(hay);
    if (nlen > hlen) return 0;
    for (size_t i = 0; i + nlen <= hlen; ++i) {
        if (strncmp(hay + i, needle, nlen) == 0) return 1;
    }
    return 0;
}

static id nsstr(const char* s) {
    id cls = objc_getClass("NSString");
    return ((id(*)(id, SEL, const char*))objc_msgSend)(cls, sel_registerName("stringWithUTF8String:"), s);
}

static int run_nstask_capture(const char* path, const char* arg1, const char* cwd, char* out, size_t out_cap) {
    id task_cls = objc_getClass("NSTask");
    id pipe_cls = objc_getClass("NSPipe");
    id url_cls = objc_getClass("NSURL");
    id arr_cls = objc_getClass("NSArray");
    if (!task_cls || !pipe_cls || !url_cls || !arr_cls) return -1;

    id task = ((id(*)(id, SEL))objc_msgSend)(
        ((id(*)(id, SEL))objc_msgSend)(task_cls, sel_registerName("alloc")),
        sel_registerName("init"));
    id out_pipe = ((id(*)(id, SEL))objc_msgSend)(pipe_cls, sel_registerName("pipe"));
    id exe_url = ((id(*)(id, SEL, id))objc_msgSend)(
        url_cls, sel_registerName("fileURLWithPath:"), nsstr(path));
    ((void(*)(id, SEL, id))objc_msgSend)(task, sel_registerName("setExecutableURL:"), exe_url);

    if (arg1) {
        id args = ((id(*)(id, SEL, id))objc_msgSend)(arr_cls, sel_registerName("arrayWithObject:"), nsstr(arg1));
        ((void(*)(id, SEL, id))objc_msgSend)(task, sel_registerName("setArguments:"), args);
    }
    if (cwd) {
        id cwd_url = ((id(*)(id, SEL, id))objc_msgSend)(
            url_cls, sel_registerName("fileURLWithPath:"), nsstr(cwd));
        ((void(*)(id, SEL, id))objc_msgSend)(task, sel_registerName("setCurrentDirectoryURL:"), cwd_url);
    }
    ((void(*)(id, SEL, id))objc_msgSend)(task, sel_registerName("setStandardOutput:"), out_pipe);

    id err = 0;
    signed char ok = ((signed char(*)(id, SEL, id*))objc_msgSend)(
        task, sel_registerName("launchAndReturnError:"), &err);
    if (!ok) return -2;

    id read_fh = ((id(*)(id, SEL))objc_msgSend)(out_pipe, sel_registerName("fileHandleForReading"));
    id data = ((id(*)(id, SEL))objc_msgSend)(read_fh, sel_registerName("readDataToEndOfFile"));
    ((void(*)(id, SEL))objc_msgSend)(task, sel_registerName("waitUntilExit"));

    int term = ((int(*)(id, SEL))objc_msgSend)(task, sel_registerName("terminationStatus"));
    if (term != 0) return -3;

    size_t len = ((size_t(*)(id, SEL))objc_msgSend)(data, sel_registerName("length"));
    const char* bytes = ((const char*(*)(id, SEL))objc_msgSend)(data, sel_registerName("bytes"));
    if (len >= out_cap) len = out_cap - 1;
    for (size_t i = 0; i < len; ++i) out[i] = bytes[i];
    out[len] = '\0';
    return 0;
}

int main(void) {
    (void)mkdir("/tmp", 0755);
    (void)mkdir("/tmp/spawn48", 0755);

    // 1. Set parent SIGUSR1 & SIGUSR2 to SIG_IGN and block SIGINT
    struct darwin_sigaction ign;
    ign.sa_handler = (void*)1; // SIG_IGN
    ign.sa_mask = 0;
    ign.sa_flags = 0;
    if (sigaction(30, &ign, 0) != 0) return 10;
    if (sigaction(31, &ign, 0) != 0) return 11;
    uint32_t parent_blk = (1U << 1); // SIGINT
    if (sigprocmask(1 /* SIG_BLOCK */, &parent_blk, 0) != 0) return 12;

    // 2. Spawn helper with SETPGROUP + SETSIGMASK + SETSIGDEF + CLOEXEC_DEFAULT + CHDIR + FILEPORT_DUP2!
    int pfd[2] = {-1, -1};
    if (pipe(pfd) != 0) return 13;
    mach_port_t fp = 0;
    if (fileport_makeport(pfd[1], &fp) != 0 || fp == 0) return 14;

    posix_spawn_file_actions_t fa;
    posix_spawnattr_t attr;
    if (posix_spawn_file_actions_init(&fa) != 0) return 15;
    if (posix_spawnattr_init(&attr) != 0) return 16;
    posix_spawn_file_actions_addchdir_np(&fa, "/tmp/spawn48");
    posix_spawn_file_actions_add_fileportdup2_np(&fa, fp, 9);

    posix_spawnattr_setflags(&attr, (int16_t)(
        POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_CLOEXEC_DEFAULT));
    posix_spawnattr_setpgroup(&attr, 0);
    uint32_t child_mask = (1U << (15 - 1)); // SIGTERM
    uint32_t child_def = (1U << (30 - 1));  // SIGUSR1 reset to default
    posix_spawnattr_setsigmask(&attr, &child_mask);
    posix_spawnattr_setsigdefault(&attr, &child_def);

    int child = -1;
    char* argv1[] = { (char*)"macosarm_spawn_attrs_helper", 0 };
    char* envp[] = { (char*)"PATH=/usr/bin:/bin", 0 };
    int rc = posix_spawn(&child, "/usr/local/bin/macosarm_spawn_attrs_helper", &fa, &attr, argv1, envp);
    posix_spawn_file_actions_destroy(&fa);
    posix_spawnattr_destroy(&attr);
    mach_port_deallocate(mach_task_self_, fp);
    close(pfd[1]);
    if (rc != 0 || child <= 0) return 17;

    char msg[64];
    long n = read(pfd[0], msg, sizeof(msg) - 1);
    close(pfd[0]);
    if (n != 10) return 18;
    msg[n] = '\0';
    if (strcmp(msg, "FP_DUP2_OK") != 0) return 19;
    int status = 0;
    if (waitpid(child, &status, 0) != child || status != 0) return 20;

    // 3. Test POSIX_SPAWN_SETSID
    int sp[2] = {-1, -1};
    if (pipe(sp) != 0) return 21;
    posix_spawn_file_actions_init(&fa);
    posix_spawnattr_init(&attr);
    posix_spawn_file_actions_addclose(&fa, sp[0]);
    posix_spawn_file_actions_adddup2(&fa, sp[1], 1);
    posix_spawn_file_actions_addclose(&fa, sp[1]);
    posix_spawnattr_setflags(&attr, (int16_t)POSIX_SPAWN_SETSID);
    char* argv2[] = { (char*)"macosarm_spawn_attrs_helper", (char*)"setsid", 0 };
    child = -1;
    rc = posix_spawn(&child, "/usr/local/bin/macosarm_spawn_attrs_helper", &fa, &attr, argv2, envp);
    posix_spawn_file_actions_destroy(&fa);
    posix_spawnattr_destroy(&attr);
    close(sp[1]);
    if (rc != 0) return 22;
    n = read(sp[0], msg, sizeof(msg) - 1);
    close(sp[0]);
    if (n != 9) return 23;
    msg[n] = '\0';
    if (strcmp(msg, "SETSID_OK") != 0) return 24;
    if (waitpid(child, &status, 0) != child || status != 0) return 25;

    // 4. Unmodified stock Foundation NSTask + NSPipe + NSFileHandle spawning stock Apple ARM64e /usr/bin/uname & /usr/bin/id!
    void* pool = objc_autoreleasePoolPush();
    char out[512];
    if (run_nstask_capture("/usr/bin/uname", "-a", "/tmp/spawn48", out, sizeof(out)) != 0) return 30;
    if (!contains_str(out, "Darwin macosarm") || !contains_str(out, "arm64")) return 31;

    if (run_nstask_capture("/usr/bin/id", 0, "/tmp/spawn48", out, sizeof(out)) != 0) return 32;
    if (!contains_str(out, "uid=501(macosarm)") || !contains_str(out, "gid=20(staff)")) return 33;
    objc_autoreleasePoolPop(pool);

    puts("stock posix spawn nstask ok");
    return 43;
}
