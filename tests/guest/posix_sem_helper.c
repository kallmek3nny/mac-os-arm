#include <stdint.h>

typedef void sem_t;
#define SEM_FAILED ((sem_t*)(intptr_t)-1)

extern sem_t* sem_open(const char* name, int oflag, ...);
extern int sem_post(sem_t* sem);
extern int sem_close(sem_t* sem);

int main(int argc, char** argv) {
    if (argc < 2) return 10;
    sem_t* s = sem_open(argv[1], 0);
    if (s == SEM_FAILED) return 11;
    if (sem_post(s) != 0) return 12;
    if (sem_post(s) != 0) return 13;
    if (sem_close(s) != 0) return 14;
    return 0;
}
