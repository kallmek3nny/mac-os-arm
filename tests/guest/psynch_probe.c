typedef struct _opaque_pthread_t *pthread_t;
typedef struct { long sig; char opaque[56]; } pthread_mutex_t;
typedef struct { long sig; char opaque[40]; } pthread_cond_t;
typedef struct { long sig; char opaque[192]; } pthread_rwlock_t;
typedef struct { long sig; char opaque[8]; } pthread_once_t;
typedef unsigned long pthread_key_t;
struct timespec { long tv_sec; long tv_nsec; };
struct timeval { long tv_sec; int tv_usec; };

extern int pthread_create(pthread_t *, const void *, void *(*)(void *), void *);
extern int pthread_join(pthread_t, void **);
extern int pthread_cancel(pthread_t);
extern void pthread_testcancel(void);
extern int sched_yield(void);
extern int pthread_mutex_init(pthread_mutex_t *, const void *);
extern int pthread_mutex_lock(pthread_mutex_t *);
extern int pthread_mutex_unlock(pthread_mutex_t *);
extern int pthread_mutex_destroy(pthread_mutex_t *);
extern int pthread_cond_init(pthread_cond_t *, const void *);
extern int pthread_cond_wait(pthread_cond_t *, pthread_mutex_t *);
extern int pthread_cond_timedwait(pthread_cond_t *, pthread_mutex_t *, const struct timespec *);
extern int pthread_cond_broadcast(pthread_cond_t *);
extern int pthread_cond_destroy(pthread_cond_t *);
extern int pthread_rwlock_init(pthread_rwlock_t *, const void *);
extern int pthread_rwlock_rdlock(pthread_rwlock_t *);
extern int pthread_rwlock_wrlock(pthread_rwlock_t *);
extern int pthread_rwlock_unlock(pthread_rwlock_t *);
extern int pthread_rwlock_destroy(pthread_rwlock_t *);
extern int pthread_once(pthread_once_t *, void (*)(void));
extern int pthread_key_create(pthread_key_t *, void (*)(void *));
extern int pthread_setspecific(pthread_key_t, const void *);
extern void *pthread_getspecific(pthread_key_t);
extern int gettimeofday(struct timeval *, void *);
extern int puts(const char *);

static pthread_mutex_t mtx;
static pthread_cond_t cv;
static pthread_rwlock_t rwl;
static pthread_once_t once_ctrl = {0x30B1BCBA, {0}};
static pthread_key_t tls_key;
static int once_runs;
static int stage;
static int shared_value;
static int destructor_ran;
static int broadcast_woken;
static volatile int cancel_started;

static void init_once_fn(void) { once_runs += 1; }
static void tls_dtor(void *v) { if (v == (void *)0x1234) destructor_ran = 1; }

static void *consumer(void *arg) {
    long id = (long)arg;
    pthread_once(&once_ctrl, init_once_fn);
    if (id == 0) {
        pthread_setspecific(tls_key, (void *)0x1234);
        if (pthread_getspecific(tls_key) != (void *)0x1234) return (void *)1;
    }

    pthread_mutex_lock(&mtx);
    while (stage == 0) {
        pthread_cond_wait(&cv, &mtx);
    }
    broadcast_woken += 1;
    shared_value += 10;
    pthread_mutex_unlock(&mtx);

    pthread_rwlock_rdlock(&rwl);
    int v = shared_value;
    pthread_rwlock_unlock(&rwl);
    return v >= 40 ? (void *)0 : (void *)2;
}

static void *cancel_worker(void *arg) {
    (void)arg;
    cancel_started = 1;
    for (;;) {
        pthread_testcancel();
        sched_yield();
    }
    return 0;
}

int main(void) {
    if (pthread_mutex_init(&mtx, 0) != 0) return 1;
    if (pthread_cond_init(&cv, 0) != 0) return 2;
    if (pthread_rwlock_init(&rwl, 0) != 0) return 3;
    if (pthread_key_create(&tls_key, tls_dtor) != 0) return 4;
    pthread_once(&once_ctrl, init_once_fn);

    // 1) pthread_cond_timedwait expires with ETIMEDOUT (60).
    pthread_mutex_lock(&mtx);
    struct timeval tv = {0, 0};
    gettimeofday(&tv, 0);
    struct timespec ts;
    ts.tv_sec = tv.tv_sec;
    ts.tv_nsec = (long)tv.tv_usec * 1000L + 10000000L;
    if (ts.tv_nsec >= 1000000000L) { ts.tv_sec += 1; ts.tv_nsec -= 1000000000L; }
    int tw = pthread_cond_timedwait(&cv, &mtx, &ts);
    pthread_mutex_unlock(&mtx);
    if (tw != 60) return 11;

    // 2) Contended condvar broadcast + rwlock wrlock->rdlock handoff + TLS destructor.
    if (pthread_rwlock_wrlock(&rwl) != 0) return 12;
    pthread_t t0 = 0, t1 = 0;
    if (pthread_create(&t0, 0, consumer, (void *)0) != 0) return 5;
    if (pthread_create(&t1, 0, consumer, (void *)1) != 0) return 6;

    for (volatile int i = 0; i < 200000; ++i) {}
    pthread_mutex_lock(&mtx);
    shared_value = 23;
    stage = 1;
    pthread_cond_broadcast(&cv);
    pthread_mutex_unlock(&mtx);

    for (volatile int i = 0; i < 200000; ++i) {}
    pthread_rwlock_unlock(&rwl);

    void *r0 = (void *)99, *r1 = (void *)99;
    if (pthread_join(t0, &r0) != 0 || r0 != 0) return 7;
    if (pthread_join(t1, &r1) != 0 || r1 != 0) return 8;
    if (once_runs != 1 || !destructor_ran || broadcast_woken != 2 || shared_value != 43) return 9;

    // 3) pthread_cancel + pthread_testcancel + sched_yield.
    pthread_t tc = 0;
    if (pthread_create(&tc, 0, cancel_worker, 0) != 0) return 13;
    while (!cancel_started) sched_yield();
    if (pthread_cancel(tc) != 0) return 14;
    void *rc = 0;
    if (pthread_join(tc, &rc) != 0 || rc != (void *)1) return 15;

    pthread_rwlock_destroy(&rwl);
    pthread_cond_destroy(&cv);
    pthread_mutex_destroy(&mtx);
    return puts("stock psynch") < 0 ? 10 : 43;
}
