#include <stddef.h>
#include <stdint.h>

extern int puts(const char* s);
extern int strcmp(const char* a, const char* b);
extern int memcmp(const void* a, const void* b, size_t n);
extern void* memset(void* dst, int c, size_t n);
extern size_t strlen(const char* s);
extern int* __error(void);

extern int mkdir(const char* path, uint16_t mode);
extern int open(const char* path, int flags, ...);
extern int close(int fd);
extern long write(int fd, const void* buf, size_t n);
extern long read(int fd, void* buf, size_t n);
extern int fstatat(int dirfd, const char* path, void* sb, int flag);

extern int open_dprotected_np(const char* path, int flags, int class_id, int dpflags, ...);
extern int openat_dprotected_np(int fd, const char* path, int flags, int class_id, int dpflags, ...);
extern int mknod(const char* path, uint16_t mode, int dev);
extern int mknodat(int fd, const char* path, uint16_t mode, int dev);
extern int getiopolicy_np(int iotype, int scope);
extern int setiopolicy_np(int iotype, int scope, int policy);
extern int proc_rlimit_control(int pid, int flavor, void* arg);

extern int pthread_create(void** thread, const void* attr, void* (*start)(void*), void* arg);
extern int pthread_join(void* thread, void** retval);
extern int pthread_cancel(void* thread);
extern int pthread_setcancelstate(int state, int* oldstate);
extern void pthread_testcancel(void);
extern int sched_yield(void);

// /usr/lib/libedit.3.dylib
struct histevent_t {
    int num;
    const char* str;
};
extern void* history_init(void);
extern void history_end(void* h);
extern int history(void* h, struct histevent_t* ev, int op, ...);

// /usr/lib/libsasl2.2.dylib
extern int sasl_encode64(const char* in, unsigned inlen, char* out, unsigned outmax, unsigned* outlen);
extern int sasl_decode64(const char* in, unsigned inlen, char* out, unsigned outmax, unsigned* outlen);

// /usr/lib/libresolv.9.dylib
extern int res_9_dn_comp(const char* exp_dn, uint8_t* comp_dn, int length, uint8_t** dnptrs, uint8_t** lastdnptr);
extern int res_9_dn_expand(const uint8_t* msg, const uint8_t* eomorig, const uint8_t* comp_dn, char* exp_dn, int length);

// /System/Library/Frameworks/Accelerate.framework/Versions/A/Frameworks/vecLib.framework/Versions/A/libvDSP.dylib
struct DSPSplitComplex {
    float* realp;
    float* imagp;
};
extern void vDSP_dotpr(const float* A, long IA, const float* B, long IB, float* C, unsigned long N);
extern void* vDSP_create_fftsetup(unsigned long log2n, int radix);
extern void vDSP_fft_zrip(void* setup, struct DSPSplitComplex* C, long IC, unsigned long log2n, int direction);
extern void vDSP_destroy_fftsetup(void* setup);

static volatile int g_cancel_ready = 0;
static volatile int g_cancel_sent = 0;
static void* cancel_worker(void* arg) {
    (void)arg;
    // Start disabled so we exercise __pthread_canceled(2) + __pthread_canceled(1) + __pthread_canceled(0)!
    if (pthread_setcancelstate(0 /* PTHREAD_CANCEL_DISABLE */, 0) != 0) return (void*)98;
    g_cancel_ready = 1;
    while (!g_cancel_sent) sched_yield();
    // Must NOT cancel while disabled!
    pthread_testcancel();
    if (pthread_setcancelstate(1 /* PTHREAD_CANCEL_ENABLE */, 0) != 0) return (void*)99;
    for (;;) {
        pthread_testcancel();
        sched_yield();
    }
    return (void*)77;
}

int main(void) {
    (void)mkdir("/tmp", 0755);
    (void)mkdir("/tmp/m58dir", 0755);

    // 1. iopolicysys (getiopolicy_np / setiopolicy_np)
    {
        if (getiopolicy_np(0 /* DISK */, 0 /* PROCESS */) != 1 /* IMPORTANT */) return 10;
        if (setiopolicy_np(0, 0, 3 /* THROTTLE */) != 0) return 11;
        if (getiopolicy_np(0, 0) != 3) return 12;
        if (setiopolicy_np(0, 1 /* THREAD */, 2 /* PASSIVE */) != 0) return 13;
        if (getiopolicy_np(0, 1) != 2 || getiopolicy_np(0, 0) != 3) return 14;
        if (setiopolicy_np(2 /* VFS_ATIME_UPDATES */, 0, 1 /* OFF */) != 0) return 15;
        if (getiopolicy_np(2, 0) != 1) return 16;
    }

    // 2. open_dprotected_np / openat_dprotected_np + mknod / mknodat + proc_rlimit_control
    {
        int fd = open_dprotected_np("/tmp/m58dir/dp.txt", 0x0602 /* O_RDWR|O_CREAT|O_TRUNC */, 4, 0, 0644);
        if (fd < 0) return 20;
        if (write(fd, "dp-m58", 6) != 6) return 21;
        close(fd);

        int dfd = open("/tmp/m58dir", 0x00100000 /* O_DIRECTORY */);
        if (dfd < 0) return 22;
        int fd2 = openat_dprotected_np(dfd, "dp.txt", 0 /* O_RDONLY */, 4, 0, 0);
        if (fd2 < 0) return 23;
        char buf[16];
        memset(buf, 0, sizeof(buf));
        if (read(fd2, buf, 6) != 6 || strcmp(buf, "dp-m58") != 0) return 24;
        close(fd2);

        if (mknod("/tmp/m58dir/node_fifo", 0010000 | 0644, 0) != 0) return 25;
        if (mknodat(dfd, "node_fifo2", 0010000 | 0600, 0) != 0) return 26;
        uint8_t sb[144];
        memset(sb, 0, sizeof(sb));
        if (fstatat(dfd, "node_fifo2", sb, 0) != 0) return 27;
        uint16_t st_mode = (uint16_t)(sb[4] | ((uint16_t)sb[5] << 8));
        if ((st_mode & 0170000U) != 0010000U) return 28;
        if (mknod("/tmp/m58dir/chr_denied", 0020000 | 0600, 0) != -1 || *__error() != 1 /* EPERM */) return 29;
        close(dfd);

        if (proc_rlimit_control(-1, 1 /* RLIMIT_WAKEUPS_MONITOR */, 0) != 0) return 30;
        if (proc_rlimit_control(-1, 3 /* RLIMIT_THREAD_CPULIMITS */, (void*)(uintptr_t)((50U << 8U) | 50U)) != 0) return 31;
        if (proc_rlimit_control(-1, 4 /* RLIMIT_FOOTPRINT_INTERVAL */, (void*)(uintptr_t)1U) != 0) return 32;
    }

    // 3. Live pthread_cancel / pthread_testcancel (__pthread_markcancel #332 & __pthread_canceled #333)
    {
        void* th = 0;
        if (pthread_create(&th, 0, cancel_worker, 0) != 0) return 35;
        while (!g_cancel_ready) sched_yield();
        if (pthread_cancel(th) != 0) return 36;
        g_cancel_sent = 1;
        void* tret = 0;
        if (pthread_join(th, &tret) != 0 || tret != (void*)(intptr_t)1 /* PTHREAD_CANCELED on Darwin == (void*)1 */) {
            return 37;
        }
    }

    // 4. Unmodified stock /usr/lib/libedit.3.dylib history ring
    {
        void* h = history_init();
        if (!h) return 40;
        struct histevent_t ev;
        memset(&ev, 0, sizeof(ev));
        // histedit.h: H_SETSIZE=1, H_FIRST=3, H_NEXT=6, H_ENTER=10
        if (history(h, &ev, 1 /* H_SETSIZE */, 16) < 0) return 41;
        if (history(h, &ev, 10 /* H_ENTER */, "first-cmd") < 0) return 42;
        if (history(h, &ev, 10 /* H_ENTER */, "second-cmd") < 0) return 44;
        if (history(h, &ev, 3 /* H_FIRST */) < 0 || !ev.str || strcmp(ev.str, "second-cmd") != 0) return 45;
        if (history(h, &ev, 6 /* H_NEXT */) < 0 || !ev.str || strcmp(ev.str, "first-cmd") != 0) return 46;
        history_end(h);
    }

    // 5. Unmodified stock /usr/lib/libsasl2.2.dylib + /usr/lib/libresolv.9.dylib
    {
        const char* plain = "mac-os-arm-m58";
        char b64[64];
        char dec[64];
        unsigned b64len = 0, declen = 0;
        memset(b64, 0, sizeof(b64));
        memset(dec, 0, sizeof(dec));
        if (sasl_encode64(plain, (unsigned)strlen(plain), b64, sizeof(b64), &b64len) != 0 || b64len == 0) return 50;
        if (sasl_decode64(b64, b64len, dec, sizeof(dec), &declen) != 0 ||
            declen != strlen(plain) || memcmp(dec, plain, declen) != 0) return 51;

        uint8_t wire[64];
        memset(wire, 0, sizeof(wire));
        uint8_t* dnptrs[4] = {wire, 0, 0, 0};
        int clen = res_9_dn_comp("api.macosarm.local", wire, sizeof(wire), dnptrs, &dnptrs[3]);
        if (clen <= 0) return 52;
        char exp[64];
        memset(exp, 0, sizeof(exp));
        if (res_9_dn_expand(wire, wire + clen, wire, exp, sizeof(exp)) != clen ||
            strcmp(exp, "api.macosarm.local") != 0) return 53;
    }

    // 6. Unmodified stock Accelerate/vecLib libvDSP.dylib: dot product + radix-2 real FFT roundtrip
    {
        const float A[4] = {1.0f, 2.0f, 3.0f, 4.0f};
        const float B[4] = {5.0f, 6.0f, 7.0f, 8.0f};
        float dot = 0.0f;
        vDSP_dotpr(A, 1, B, 1, &dot, 4);
        // 1*5 + 2*6 + 3*7 + 4*8 = 70
        if (dot < 69.99f || dot > 70.01f) return 60;

        // 8-point real FFT (log2n=3) forward + inverse -> scales by 2*N = 16
        float re[4] = {1.0f, 3.0f, 5.0f, 7.0f};
        float im[4] = {2.0f, 4.0f, 6.0f, 8.0f};
        struct DSPSplitComplex sc = {re, im};
        void* setup = vDSP_create_fftsetup(3, 0 /* kFFTRadix2 */);
        if (!setup) return 61;
        vDSP_fft_zrip(setup, &sc, 1, 3, 1 /* FFT_FORWARD */);
        vDSP_fft_zrip(setup, &sc, 1, 3, -1 /* FFT_INVERSE */);
        vDSP_destroy_fftsetup(setup);
        // Expected: re[0]=16, im[0]=32, re[3]=112, im[3]=128
        if (re[0] < 15.9f || re[0] > 16.1f || im[0] < 31.9f || im[0] > 32.1f ||
            re[3] < 111.9f || re[3] > 112.1f || im[3] < 127.9f || im[3] > 128.1f) {
            return 62;
        }
    }

    puts("stock iopolicy cancel vdsp ok");
    return 43;
}
