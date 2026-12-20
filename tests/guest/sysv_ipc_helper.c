#include <stdint.h>

typedef int32_t key_t;

struct sembuf {
    uint16_t sem_num;
    int16_t sem_op;
    int16_t sem_flg;
};

struct msg_pkt {
    long mtype;
    char mtext[64];
};

extern key_t ftok(const char* path, int id);
extern int shmget(key_t key, unsigned long size, int shmflg);
extern void* shmat(int shmid, const void* shmaddr, int shmflg);
extern int shmdt(const void* shmaddr);
extern int semget(key_t key, int nsems, int semflg);
extern int semop(int semid, struct sembuf* sops, unsigned long nsops);
extern int msgget(key_t key, int msgflg);
extern int msgsnd(int msqid, const void* msgp, unsigned long msgsz, int msgflg);
extern int strcmp(const char* a, const char* b);
extern void* memcpy(void* dst, const void* src, unsigned long n);

int main(int argc, char** argv) {
    if (argc < 2) return 10;
    key_t k_shm = ftok(argv[1], 'S');
    key_t k_sem = ftok(argv[1], 'E');
    key_t k_msg = ftok(argv[1], 'Q');
    if (k_shm == -1 || k_sem == -1 || k_msg == -1) return 11;

    int shmid = shmget(k_shm, 0, 0);
    if (shmid < 0) return 12;
    char* p = (char*)shmat(shmid, 0, 0);
    if (p == (char*)(intptr_t)-1) return 13;
    if (strcmp(p, "parent-sysv-shm") != 0) return 14;
    const char reply[] = "child-sysv-shm-ok!";
    memcpy(p, reply, sizeof(reply));
    if (shmdt(p) != 0) return 15;

    int semid = semget(k_sem, 0, 0);
    if (semid < 0) return 16;
    /* Atomically consume 1 from sem[0] and add 3 to sem[1] */
    struct sembuf ops[2];
    ops[0].sem_num = 0; ops[0].sem_op = -1; ops[0].sem_flg = 0;
    ops[1].sem_num = 1; ops[1].sem_op = +3; ops[1].sem_flg = 0;
    if (semop(semid, ops, 2) != 0) return 17;

    int msqid = msgget(k_msg, 0);
    if (msqid < 0) return 18;
    struct msg_pkt m1, m2;
    m1.mtype = 5;
    memcpy(m1.mtext, "prio-5-msg", 11);
    m2.mtype = 2;
    memcpy(m2.mtext, "prio-2-msg", 11);
    if (msgsnd(msqid, &m1, 11, 0) != 0) return 19;
    if (msgsnd(msqid, &m2, 11, 0) != 0) return 20;

    return 0;
}
