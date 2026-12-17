typedef void *dispatch_queue_t;
typedef void *dispatch_source_t;
typedef void *dispatch_semaphore_t;
typedef unsigned long long dispatch_time_t;

extern const struct dispatch_source_type_s _dispatch_source_type_read;
extern const struct dispatch_source_type_s _dispatch_source_type_timer;
extern dispatch_queue_t dispatch_get_global_queue(long, unsigned long);
extern dispatch_source_t dispatch_source_create(const void *, unsigned long, unsigned long, dispatch_queue_t);
extern void dispatch_source_set_event_handler_f(dispatch_source_t, void (*)(void *));
extern void dispatch_source_set_timer(dispatch_source_t, dispatch_time_t, unsigned long long, unsigned long long);
extern void dispatch_source_cancel(dispatch_source_t);
extern void dispatch_resume(void *);
extern void dispatch_release(void *);
extern dispatch_time_t dispatch_time(dispatch_time_t, long long);
extern dispatch_semaphore_t dispatch_semaphore_create(long);
extern long dispatch_semaphore_wait(dispatch_semaphore_t, dispatch_time_t);
extern long dispatch_semaphore_signal(dispatch_semaphore_t);
extern void dispatch_set_context(void *, void *);
extern int pipe(int[2]);
extern long read(int, void *, unsigned long);
extern long write(int, const void *, unsigned long);
extern int close(int);
extern int puts(const char *);

static int pfd[2];
static dispatch_semaphore_t read_sem;
static dispatch_semaphore_t timer_sem;
static volatile int read_ok;
static volatile int timer_ticks;

static void on_read(void *ctx) {
    dispatch_source_t src = (dispatch_source_t)ctx;
    char buf[16] = {0};
    long n = read(pfd[0], buf, sizeof(buf));
    if (n == 5 && buf[0] == 'h' && buf[4] == 'o') {
        read_ok = 1;
    }
    dispatch_source_cancel(src);
    dispatch_semaphore_signal(read_sem);
}

static void on_timer(void *ctx) {
    dispatch_source_t src = (dispatch_source_t)ctx;
    timer_ticks += 1;
    if (timer_ticks >= 2) {
        dispatch_source_cancel(src);
        dispatch_semaphore_signal(timer_sem);
    }
}

int main(void) {
    if (pipe(pfd) != 0) return 1;
    read_sem = dispatch_semaphore_create(0);
    timer_sem = dispatch_semaphore_create(0);
    dispatch_queue_t q = dispatch_get_global_queue(0, 0);

    dispatch_source_t rsrc = dispatch_source_create(&_dispatch_source_type_read, (unsigned long)pfd[0], 0, q);
    dispatch_set_context(rsrc, rsrc);
    dispatch_source_set_event_handler_f(rsrc, on_read);
    dispatch_resume(rsrc);

    if (write(pfd[1], "hello", 5) != 5) return 2;
    if (dispatch_semaphore_wait(read_sem, dispatch_time(0, 2000000000LL)) != 0) return 3;
    if (!read_ok) return 4;

    dispatch_source_t tsrc = dispatch_source_create(&_dispatch_source_type_timer, 0, 0, q);
    dispatch_set_context(tsrc, tsrc);
    dispatch_source_set_timer(tsrc, dispatch_time(0, 5000000LL), 5000000ULL, 0);
    dispatch_source_set_event_handler_f(tsrc, on_timer);
    dispatch_resume(tsrc);

    if (dispatch_semaphore_wait(timer_sem, dispatch_time(0, 2000000000LL)) != 0) return 5;
    if (timer_ticks < 2) return 6;

    dispatch_release(rsrc);
    dispatch_release(tsrc);
    dispatch_release(read_sem);
    dispatch_release(timer_sem);
    close(pfd[0]);
    close(pfd[1]);
    return puts("stock dispatch source") < 0 ? 7 : 43;
}
