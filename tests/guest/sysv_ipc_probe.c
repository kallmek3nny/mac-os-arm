#include <stdint.h>

typedef int32_t key_t;
typedef int32_t pid_t;
typedef uint16_t mode_t;
typedef void* pthread_t;

#define O_RDWR      0x0002
#define O_CREAT     0x0200
#define O_TRUNC     0x0400

#define IPC_PRIVATE 0
#define IPC_CREAT   001000
#define IPC_EXCL    002000
#define IPC_NOWAIT  004000
#define IPC_RMID    0
#define IPC_SET     1
#define IPC_STAT    2

#define SHM_RDONLY  010000

#define GETPID      4
#define GETVAL      5
#define GETALL      6
#define SETVAL      8
#define SETALL      9

#define MSG_NOERROR 010000

#define E2BIG       7
#define EEXIST      17
#define EAGAIN      35
#define ENOMSG      91

#pragma pack(4)
struct ipc_perm_darwin {
    uint32_t uid;
    uint32_t gid;
    uint32_t cuid;
    uint32_t cgid;
    uint16_t mode;
    uint16_t _seq;
    int32_t _key;
};

struct shmid_ds_darwin {
    struct ipc_perm_darwin shm_perm;
    uint64_t shm_segsz;
    int32_t shm_lpid;
    int32_t shm_cpid;
    uint16_t shm_nattch;
    int64_t shm_atime;
    int64_t shm_dtime;
    int64_t shm_ctime;
    void* shm_internal;
};

struct semid_ds_darwin {
    struct ipc_perm_darwin sem_perm;
    int32_t sem_base;
    uint16_t sem_nsems;
    int64_t sem_otime;
    int32_t sem_pad1;
    int64_t sem_ctime;
    int32_t sem_pad2;
    int32_t sem_pad3[4];
};

struct msqid_ds_darwin {
    struct ipc_perm_darwin msg_perm;
    int32_t msg_first;
    int32_t msg_last;
    uint64_t msg_cbytes;
    uint64_t msg_qnum;
    uint64_t msg_qbytes;
    int32_t msg_lspid;
    int32_t msg_lrpid;
    int64_t msg_stime;
    int32_t msg_pad1;
    int64_t msg_rtime;
    int32_t msg_pad2;
    int64_t msg_ctime;
    int32_t msg_pad3;
    int32_t msg_pad4[4];
};
#pragma pack()

struct sembuf {
    uint16_t sem_num;
    int16_t sem_op;
    int16_t sem_flg;
};

union semun {
    int val;
    struct semid_ds_darwin* buf;
    uint16_t* array;
};

struct msg_pkt {
    long mtype;
    char mtext[64];
};

extern int puts(const char* s);
extern int strcmp(const char* a, const char* b);
extern int memcmp(const void* a, const void* b, unsigned long n);
extern void* memcpy(void* dst, const void* src, unsigned long n);
extern void* memset(void* dst, int c, unsigned long n);
extern int sched_yield(void);
extern int mkdir(const char* path, mode_t mode);
extern int open(const char* path, int oflag, ...);
extern int close(int fd);
extern int unlink(const char* path);
extern key_t ftok(const char* path, int id);
extern int pthread_create(pthread_t* t, const void* attr, void* (*fn)(void*), void* arg);
extern int pthread_join(pthread_t t, void** ret);
extern int posix_spawn(pid_t* pid, const char* path, const void* fa, const void* attr,
                       char* const argv[], char* const envp[]);
extern pid_t waitpid(pid_t pid, int* status, int options);
extern int shmget(key_t key, unsigned long size, int shmflg);
extern void* shmat(int shmid, const void* shmaddr, int shmflg);
extern int shmdt(const void* shmaddr);
extern int shmctl(int shmid, int cmd, struct shmid_ds_darwin* buf);
extern int semget(key_t key, int nsems, int semflg);
extern int semop(int semid, struct sembuf* sops, unsigned long nsops);
extern int semctl(int semid, int semnum, int cmd, ...);
extern int msgget(key_t key, int msgflg);
extern int msgsnd(int msqid, const void* msgp, unsigned long msgsz, int msgflg);
extern long msgrcv(int msqid, void* msgp, unsigned long msgsz, long msgtyp, int msgflg);
extern int msgctl(int msqid, int cmd, struct msqid_ds_darwin* buf);
extern int* __error(void);

static int g_coop_semid = -1;
static int g_coop_msqid = -1;
static volatile uint32_t g_thr_entered = 0;
static volatile uint32_t g_thr_done = 0;

static void* coop_worker(void* arg) {
    (void)arg;
    __atomic_store_n(&g_thr_entered, 1U, __ATOMIC_RELEASE);
    /* Block in System V semop(-2) until main raises sem[0] to 2 */
    struct sembuf op;
    op.sem_num = 0; op.sem_op = -2; op.sem_flg = 0;
    if (semop(g_coop_semid, &op, 1) != 0) return (void*)1;

    /* Block in System V msgrcv(type=7) until main sends type 7 */
    struct msg_pkt rx;
    memset(&rx, 0, sizeof(rx));
    long n = msgrcv(g_coop_msqid, &rx, sizeof(rx.mtext), 7, 0);
    if (n != 8 || memcmp(rx.mtext, "wake-msg", 8) != 0) return (void*)2;

    __atomic_store_n(&g_thr_done, 1U, __ATOMIC_RELEASE);
    return (void*)0x55;
}

int main(void) {
    if (sizeof(struct shmid_ds_darwin) != 76) return 1;
    if (sizeof(struct semid_ds_darwin) != 72) return 2;
    if (sizeof(struct msqid_ds_darwin) != 116) return 3;

    (void)mkdir("/tmp", 0755);
    const char* keyfile = "/tmp/m42_ipc.key";
    int kfd = open(keyfile, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (kfd < 0) return 10;
    close(kfd);

    key_t k_shm = ftok(keyfile, 'S');
    key_t k_sem = ftok(keyfile, 'E');
    key_t k_msg = ftok(keyfile, 'Q');
    if (k_shm == -1 || k_sem == -1 || k_msg == -1) return 11;

    /* 1. Create System V SHM, Semaphore Set (2 sems), and Message Queue */
    int shmid = shmget(k_shm, 4096, IPC_CREAT | IPC_EXCL | 0660);
    if (shmid < 0) return 12;
    if (shmget(k_shm, 4096, IPC_CREAT | IPC_EXCL | 0660) != -1 || *__error() != EEXIST) return 13;

    char* shm_ptr = (char*)shmat(shmid, 0, 0);
    if (shm_ptr == (char*)(intptr_t)-1) return 14;
    const char init_msg[] = "parent-sysv-shm";
    memcpy(shm_ptr, init_msg, sizeof(init_msg));

    struct shmid_ds_darwin shmds;
    memset(&shmds, 0, sizeof(shmds));
    if (shmctl(shmid, IPC_STAT, &shmds) != 0) return 15;
    if (shmds.shm_segsz != 4096 || shmds.shm_nattch != 1 || shmds.shm_perm.mode != 0660) return 16;

    int semid = semget(k_sem, 2, IPC_CREAT | IPC_EXCL | 0660);
    if (semid < 0) return 17;
    uint16_t init_vals[2] = {1, 2};
    union semun su;
    su.array = init_vals;
    if (semctl(semid, 0, SETALL, su) != 0) return 18;
    if (semctl(semid, 0, GETVAL) != 1 || semctl(semid, 1, GETVAL) != 2) return 19;

    int msqid = msgget(k_msg, IPC_CREAT | IPC_EXCL | 0660);
    if (msqid < 0) return 20;

    /* 2. Spawn child process via posix_spawn to mutate SHM, SEM, and MSG queue */
    char helper_path[] = "/usr/local/bin/macosarm_sysv_helper";
    char arg_key[] = "/tmp/m42_ipc.key";
    char* spawn_argv[3] = {helper_path, arg_key, 0};
    char* spawn_env[1] = {0};
    pid_t child = -1;
    if (posix_spawn(&child, helper_path, 0, 0, spawn_argv, spawn_env) != 0 || child <= 0) return 21;
    int wstatus = 0;
    if (waitpid(child, &wstatus, 0) != child || wstatus != 0) return 22;

    /* Verify SHM updated by child (and read-only attach works too!) */
    if (strcmp(shm_ptr, "child-sysv-shm-ok!") != 0) return 23;
    const char* ro_ptr = (const char*)shmat(shmid, 0, SHM_RDONLY);
    if (ro_ptr == (const char*)(intptr_t)-1 || strcmp(ro_ptr, "child-sysv-shm-ok!") != 0) return 24;
    if (shmctl(shmid, IPC_STAT, &shmds) != 0 || shmds.shm_nattch != 2) return 25;
    if (shmdt(ro_ptr) != 0 || shmdt(shm_ptr) != 0) return 26;
    if (shmctl(shmid, IPC_RMID, 0) != 0) return 27;

    /* Verify SEM updated atomically by child: sem[0]=0, sem[1]=5 */
    uint16_t cur_vals[2] = {0, 0};
    su.array = cur_vals;
    if (semctl(semid, 0, GETALL, su) != 0 || cur_vals[0] != 0 || cur_vals[1] != 5) return 28;
    struct semid_ds_darwin semds;
    memset(&semds, 0, sizeof(semds));
    su.buf = &semds;
    if (semctl(semid, 0, IPC_STAT, su) != 0 || semds.sem_nsems != 2) return 29;

    /* Verify MSG queue priority receive (msgtyp = -10 picks lowest type <= 10 -> type 2 first!) */
    struct msqid_ds_darwin msqds;
    memset(&msqds, 0, sizeof(msqds));
    if (msgctl(msqid, IPC_STAT, &msqds) != 0 || msqds.msg_qnum != 2 || msqds.msg_cbytes != 22) return 30;

    struct msg_pkt rx;
    memset(&rx, 0, sizeof(rx));
    /* Too small without MSG_NOERROR -> E2BIG */
    if (msgrcv(msqid, &rx, 4, -10, IPC_NOWAIT) != -1 || *__error() != E2BIG) return 31;
    /* Receive lowest type <= 10 -> type 2 ("prio-2-msg") */
    if (msgrcv(msqid, &rx, sizeof(rx.mtext), -10, IPC_NOWAIT) != 11 ||
        rx.mtype != 2 || strcmp(rx.mtext, "prio-2-msg") != 0) {
        return 32;
    }
    /* Receive remaining type 5 with MSG_NOERROR truncated to 6 bytes ("prio-5") */
    memset(&rx, 0, sizeof(rx));
    if (msgrcv(msqid, &rx, 6, 5, IPC_NOWAIT | MSG_NOERROR) != 6 ||
        rx.mtype != 5 || memcmp(rx.mtext, "prio-5", 6) != 0) {
        return 33;
    }
    /* Empty queue with IPC_NOWAIT -> ENOMSG */
    if (msgrcv(msqid, &rx, sizeof(rx.mtext), 0, IPC_NOWAIT) != -1 || *__error() != ENOMSG) return 34;

    /* 3. Cooperative multi-threaded blocking semop + msgrcv */
    g_coop_semid = semget(IPC_PRIVATE, 1, IPC_CREAT | 0600);
    g_coop_msqid = msgget(IPC_PRIVATE, IPC_CREAT | 0600);
    if (g_coop_semid < 0 || g_coop_msqid < 0) return 35;

    pthread_t thr = 0;
    if (pthread_create(&thr, 0, coop_worker, 0) != 0) return 36;
    while (__atomic_load_n(&g_thr_entered, __ATOMIC_ACQUIRE) == 0U) {
        (void)sched_yield();
    }
    (void)sched_yield();
    if (__atomic_load_n(&g_thr_done, __ATOMIC_ACQUIRE) != 0U) return 37;

    /* Raise sem[0] to 2 -> unblocks worker's semop(-2) */
    struct sembuf wake_op;
    wake_op.sem_num = 0; wake_op.sem_op = +2; wake_op.sem_flg = 0;
    if (semop(g_coop_semid, &wake_op, 1) != 0) return 38;
    (void)sched_yield();
    /* Worker should now be blocked in msgrcv(type=7) */
    if (__atomic_load_n(&g_thr_done, __ATOMIC_ACQUIRE) != 0U) return 39;

    /* Send type 7 message -> unblocks worker's msgrcv */
    struct msg_pkt wm;
    wm.mtype = 7;
    memcpy(wm.mtext, "wake-msg", 8);
    if (msgsnd(g_coop_msqid, &wm, 8, 0) != 0) return 40;

    void* tret = 0;
    if (pthread_join(thr, &tret) != 0 || tret != (void*)0x55) return 41;
    if (__atomic_load_n(&g_thr_done, __ATOMIC_ACQUIRE) != 1U) return 42;

    if (semctl(semid, 0, IPC_RMID) != 0 || msgctl(msqid, IPC_RMID, 0) != 0) return 44;
    if (semctl(g_coop_semid, 0, IPC_RMID) != 0 || msgctl(g_coop_msqid, IPC_RMID, 0) != 0) return 45;
    (void)unlink(keyfile);

    puts("stock sysv ipc ok");
    return 43;
}
