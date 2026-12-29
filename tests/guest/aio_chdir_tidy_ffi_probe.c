#include <stddef.h>
#include <stdint.h>

extern int puts(const char* s);
extern int snprintf(char* buf, size_t size, const char* fmt, ...);
extern int strcmp(const char* a, const char* b);
extern char* strstr(const char* haystack, const char* needle);
extern int memcmp(const void* a, const void* b, size_t n);
extern void* memset(void* dst, int c, size_t n);
extern size_t strlen(const char* s);

extern int* __error(void);
extern int mkdir(const char* path, uint16_t mode);
extern int open(const char* path, int flags, ...);
extern int close(int fd);
extern long read(int fd, void* buf, size_t n);
extern long write(int fd, const void* buf, size_t n);
extern int chdir(const char* path);
extern char* getcwd(char* buf, size_t size);
extern int sysctlbyname(const char* name, void* oldp, size_t* oldlenp, void* newp, size_t newlen);
extern int kqueue(void);

struct kevent64_s {
    uint64_t ident;
    int16_t filter;
    uint16_t flags;
    uint32_t fflags;
    int64_t data;
    uint64_t udata;
    uint64_t ext[2];
};
extern int kevent64(int kq, const struct kevent64_s* changelist, int nchanges,
                    struct kevent64_s* eventlist, int nevents, unsigned int flags,
                    const void* timeout);

struct sigaction_t {
    void (*sa_handler)(int);
    uint32_t sa_mask;
    int32_t sa_flags;
};
extern int sigaction(int sig, const struct sigaction_t* act, struct sigaction_t* oact);

struct sigevent_t {
    int32_t sigev_notify;
    int32_t sigev_signo;
    uint64_t sigev_value;
    uint64_t sigev_notify_function;
    uint64_t sigev_notify_attributes;
};

struct aiocb_t {
    int32_t aio_fildes;
    int64_t aio_offset;
    void* aio_buf;
    size_t aio_nbytes;
    int32_t aio_reqprio;
    struct sigevent_t aio_sigevent;
    int32_t aio_lio_opcode;
};

extern int aio_read(struct aiocb_t* aiocbp);
extern int aio_write(struct aiocb_t* aiocbp);
extern int aio_error(const struct aiocb_t* aiocbp);
extern long aio_return(struct aiocb_t* aiocbp);
extern int aio_suspend(const struct aiocb_t* const list[], int nent, const void* timeout);
extern int aio_cancel(int fd, struct aiocb_t* aiocbp);
extern int aio_fsync(int op, struct aiocb_t* aiocbp);
extern int lio_listio(int mode, struct aiocb_t* const list[], int nent, struct sigevent_t* sig);

extern int pthread_create(void** thread, const void* attr, void* (*start)(void*), void* arg);
extern int pthread_join(void* thread, void** retval);
extern int pthread_chdir_np(const char* path);
extern int pthread_fchdir_np(int fd);

// /usr/lib/libtidy.A.dylib
extern void* tidyCreate(void);
extern void tidyRelease(void* doc);
extern int tidyOptParseValue(void* doc, const char* optnam, const char* val);
extern int tidyParseString(void* doc, const char* content);
extern int tidyCleanAndRepair(void* doc);
extern int tidySaveString(void* doc, char* buffer, uint32_t* buflen);

// /usr/lib/libffi.dylib
typedef struct {
    size_t size;
    uint16_t alignment;
    uint16_t type;
    void** elements;
} ffi_type;
typedef struct {
    uint32_t abi;
    uint32_t nargs;
    ffi_type** arg_types;
    ffi_type* rtype;
    uint32_t bytes;
    uint32_t flags;
    uint32_t aarch64_nfixedargs;
    uint64_t pad[4];
} ffi_cif;
extern ffi_type ffi_type_sint32;
extern ffi_type ffi_type_sint64;
extern ffi_type ffi_type_double;
extern ffi_type ffi_type_pointer;
extern uint32_t ffi_prep_cif(ffi_cif* cif, uint32_t abi, uint32_t nargs, ffi_type* rtype, ffi_type** atypes);
extern uint32_t ffi_prep_cif_var(ffi_cif* cif, uint32_t abi, uint32_t nfixedargs, uint32_t ntotalargs,
                                 ffi_type* rtype, ffi_type** atypes);
extern void ffi_call(ffi_cif* cif, void (*fn)(void), void* rvalue, void** avalue);

static volatile int g_aio_sig_hits = 0;
static void aio_sig_handler(int sig) {
    if (sig == 30 /* SIGUSR1 */) g_aio_sig_hits += 1;
}

static void* worker_chdir_fn(void* arg) {
    (void)arg;
    char cwd[128];
    memset(cwd, 0, sizeof(cwd));
    if (!getcwd(cwd, sizeof(cwd)) || strcmp(cwd, "/tmp/m56dir/subA") != 0) return (void*)1;
    if (pthread_chdir_np("/tmp/m56dir/subB") != 0) return (void*)2;
    memset(cwd, 0, sizeof(cwd));
    if (!getcwd(cwd, sizeof(cwd)) || strcmp(cwd, "/tmp/m56dir/subB") != 0) return (void*)3;
    int fd = open("fileB.txt", 0 /* O_RDONLY */);
    if (fd < 0) return (void*)4;
    char buf[16];
    memset(buf, 0, sizeof(buf));
    if (read(fd, buf, 5) != 5 || strcmp(buf, "fromB") != 0) {
        close(fd);
        return (void*)5;
    }
    close(fd);
    if (pthread_fchdir_np(-1) != 0) return (void*)6;
    if (pthread_fchdir_np(-1) != -1 || *__error() != 9 /* EBADF */) return (void*)7;
    memset(cwd, 0, sizeof(cwd));
    if (!getcwd(cwd, sizeof(cwd)) || strcmp(cwd, "/tmp/m56dir/subA") != 0) return (void*)8;
    return (void*)0;
}

static int64_t ffi_target_10(int32_t a0, int32_t a1, int32_t a2, int32_t a3,
                             int32_t a4, int32_t a5, int32_t a6, int32_t a7,
                             int64_t a8_stack, double d0, const char* s_stack) {
    return (int64_t)(a0 + a1 + a2 + a3 + a4 + a5 + a6 + a7) + a8_stack * 10LL + (int64_t)(d0 * 10.0) + (int64_t)strlen(s_stack);
}

int main(void) {
    (void)mkdir("/tmp", 0755);
    (void)mkdir("/tmp/m56dir", 0755);
    (void)mkdir("/tmp/m56dir/subA", 0755);
    (void)mkdir("/tmp/m56dir/subB", 0755);

    // 1. kern.aio* sysctls
    {
        int32_t v = 0;
        size_t sz = sizeof(v);
        if (sysctlbyname("kern.aiomax", &v, &sz, 0, 0) != 0 || v != 90) return 10;
        sz = sizeof(v);
        if (sysctlbyname("kern.aioprocmax", &v, &sz, 0, 0) != 0 || v != 16) return 11;
        sz = sizeof(v);
        if (sysctlbyname("kern.aiothreads", &v, &sz, 0, 0) != 0 || v != 4) return 12;
    }

    // 2. POSIX AIO: aio_write, aio_suspend, aio_cancel, aio_fsync, aio_read, SIGEV_KEVENT, lio_listio+SIGEV_SIGNAL
    {
        int fd = open("/tmp/m56dir/aio.bin", 0x0602 /* O_RDWR|O_CREAT|O_TRUNC */, 0644);
        if (fd < 0) return 20;

        char wdata[] = "POSIX-AIO-M56!";
        struct aiocb_t cb;
        memset(&cb, 0, sizeof(cb));
        cb.aio_fildes = fd;
        cb.aio_offset = 0;
        cb.aio_buf = wdata;
        cb.aio_nbytes = 14;
        if (aio_write(&cb) != 0) return 21;
        const struct aiocb_t* list1[1] = {&cb};
        if (aio_suspend(list1, 1, 0) != 0) return 22;
        if (aio_cancel(fd, &cb) != 1 /* AIO_ALLDONE */) return 23;
        if (aio_error(&cb) != 0) return 24;
        if (aio_return(&cb) != 14) return 25;

        if (aio_fsync(0x0080 /* O_SYNC */, &cb) != 0) return 26;
        if (aio_error(&cb) != 0 || aio_return(&cb) != 0) return 27;

        // SIGEV_KEVENT + kevent64 EVFILT_AIO (-3)
        int kq = kqueue();
        if (kq < 0) return 28;
        char rbuf[32];
        memset(rbuf, 0, sizeof(rbuf));
        memset(&cb, 0, sizeof(cb));
        cb.aio_fildes = fd;
        cb.aio_offset = 0;
        cb.aio_buf = rbuf;
        cb.aio_nbytes = 14;
        cb.aio_sigevent.sigev_notify = 4 /* SIGEV_KEVENT */;
        cb.aio_sigevent.sigev_signo = kq;
        cb.aio_sigevent.sigev_value = 0x56cafeULL;
        if (aio_read(&cb) != 0) return 29;
        struct kevent64_s kev;
        memset(&kev, 0, sizeof(kev));
        if (kevent64(kq, 0, 0, &kev, 1, 0, 0) != 1) return 30;
        if (kev.ident != (uint64_t)(uintptr_t)&cb || kev.filter != -3 || kev.fflags != 1 ||
            kev.udata != 0x56cafeULL || kev.ext[0] != 0 || kev.ext[1] != 14) return 31;
        if (memcmp(rbuf, wdata, 14) != 0) return 32;
        // Delivering EVFILT_AIO reaps the entry automatically
        if (aio_return(&cb) != -1 || *__error() != 22 /* EINVAL */) return 33;
        close(kq);

        // lio_listio(LIO_NOWAIT) with SIGEV_SIGNAL (SIGUSR1)
        struct sigaction_t sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = aio_sig_handler;
        if (sigaction(30 /* SIGUSR1 */, &sa, 0) != 0) return 34;

        char w2[] = "TAIL";
        char r2[8];
        memset(r2, 0, sizeof(r2));
        struct aiocb_t lcb[2];
        memset(lcb, 0, sizeof(lcb));
        lcb[0].aio_fildes = fd;
        lcb[0].aio_offset = 14;
        lcb[0].aio_buf = w2;
        lcb[0].aio_nbytes = 4;
        lcb[0].aio_lio_opcode = 2 /* LIO_WRITE */;
        lcb[1].aio_fildes = fd;
        lcb[1].aio_offset = 14;
        lcb[1].aio_buf = r2;
        lcb[1].aio_nbytes = 4;
        lcb[1].aio_lio_opcode = 1 /* LIO_READ */;
        struct aiocb_t* llist[2] = {&lcb[0], &lcb[1]};
        struct sigevent_t lsig;
        memset(&lsig, 0, sizeof(lsig));
        lsig.sigev_notify = 1 /* SIGEV_SIGNAL */;
        lsig.sigev_signo = 30 /* SIGUSR1 */;
        if (lio_listio(1 /* LIO_NOWAIT */, llist, 2, &lsig) != 0) return 35;
        if (g_aio_sig_hits != 1) return 36;
        if (aio_return(&lcb[0]) != 4 || aio_return(&lcb[1]) != 4 || memcmp(r2, "TAIL", 4) != 0) return 37;
        close(fd);
    }

    // 3. Per-thread CWD via pthread_chdir_np / pthread_fchdir_np across two threads
    {
        int fa = open("/tmp/m56dir/subA/fileA.txt", 0x0601, 0644);
        if (fa < 0 || write(fa, "fromA", 5) != 5) return 40;
        close(fa);
        int fb = open("/tmp/m56dir/subB/fileB.txt", 0x0601, 0644);
        if (fb < 0 || write(fb, "fromB", 5) != 5) return 41;
        close(fb);

        if (chdir("/tmp/m56dir/subA") != 0) return 42;
        void* th = 0;
        if (pthread_create(&th, 0, worker_chdir_fn, 0) != 0) return 43;
        void* tret = (void*)99;
        if (pthread_join(th, &tret) != 0 || tret != (void*)0) return 44;

        // Main thread's process CWD is still /tmp/m56dir/subA
        char cwd[128];
        memset(cwd, 0, sizeof(cwd));
        if (!getcwd(cwd, sizeof(cwd)) || strcmp(cwd, "/tmp/m56dir/subA") != 0) return 45;
        int fcheck = open("fileA.txt", 0);
        if (fcheck < 0) return 46;
        char abuf[8];
        memset(abuf, 0, sizeof(abuf));
        if (read(fcheck, abuf, 5) != 5 || strcmp(abuf, "fromA") != 0) return 47;
        close(fcheck);
    }

    // 4. Unmodified stock /usr/lib/libtidy.A.dylib HTML parse + clean + serialize
    {
        void* doc = tidyCreate();
        if (!doc) return 50;
        (void)tidyOptParseValue(doc, "quiet", "yes");
        (void)tidyOptParseValue(doc, "show-warnings", "no");
        (void)tidyOptParseValue(doc, "show-errors", "0");
        const char* dirty = "<title>M56</title><p>Hello <b>mac-os-arm";
        if (tidyParseString(doc, dirty) < 0) return 51;
        if (tidyCleanAndRepair(doc) < 0) return 52;
        char out[1024];
        memset(out, 0, sizeof(out));
        uint32_t outlen = sizeof(out);
        if (tidySaveString(doc, out, &outlen) < 0 || outlen == 0) return 53;
        if (!strstr(out, "<title>M56</title>") || !strstr(out, "<b>mac-os-arm</b>")) return 54;
        tidyRelease(doc);
    }

    // 5. Unmodified stock /usr/lib/libffi.dylib: 11-arg GPR+FP+stack ffi_call + variadic ffi_prep_cif_var(snprintf)
    {
        ffi_cif cif;
        memset(&cif, 0, sizeof(cif));
        ffi_type* atypes[11] = {
            &ffi_type_sint32, &ffi_type_sint32, &ffi_type_sint32, &ffi_type_sint32,
            &ffi_type_sint32, &ffi_type_sint32, &ffi_type_sint32, &ffi_type_sint32,
            &ffi_type_sint64, &ffi_type_double, &ffi_type_pointer
        };
        if (ffi_prep_cif(&cif, 1 /* FFI_DEFAULT_ABI/FFI_SYSV */, 11, &ffi_type_sint64, atypes) != 0) return 60;
        int32_t a0 = 1, a1 = 2, a2 = 3, a3 = 4, a4 = 5, a5 = 6, a6 = 7, a7 = 8;
        int64_t a8 = 200;
        double d0 = 3.5;
        const char* s = "hello";
        void* vals[11] = {&a0, &a1, &a2, &a3, &a4, &a5, &a6, &a7, &a8, &d0, &s};
        int64_t r = 0;
        ffi_call(&cif, (void (*)(void))ffi_target_10, &r, vals);
        // (1+..+8=36) + 2000 + 35 + 5 = 2076
        if (r != 2076) return 61;

        // Variadic Darwin ARM64 ABI via ffi_prep_cif_var -> stock snprintf()
        ffi_cif vcif;
        memset(&vcif, 0, sizeof(vcif));
        ffi_type* vtypes[5] = {
            &ffi_type_pointer, &ffi_type_sint64, &ffi_type_pointer,
            &ffi_type_sint32, &ffi_type_pointer
        };
        if (ffi_prep_cif_var(&vcif, 1, 3, 5, &ffi_type_sint32, vtypes) != 0) return 62;
        char fbuf[64];
        memset(fbuf, 0, sizeof(fbuf));
        char* pbuf = fbuf;
        int64_t bsz = sizeof(fbuf);
        const char* fmt = "m%d:%s";
        int32_t num = 56;
        const char* tag = "ffi";
        void* vvals[5] = {&pbuf, &bsz, &fmt, &num, &tag};
        int64_t vret = 0;
        ffi_call(&vcif, (void (*)(void))snprintf, &vret, vvals);
        if ((int32_t)vret != 7 || strcmp(fbuf, "m56:ffi") != 0) return 63;
    }

    puts("stock aio chdir tidy ffi ok");
    return 43;
}
