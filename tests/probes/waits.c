/* waits: what ends a wait of a program whose child exits meanwhile, with SIGCHLD ignored as it
 * is by default, and of one that has a handler.  "int80" makes a chdir by the 32-bit ABI.
 *
 * cc -O1 -o waits waits.c && ./waits
 */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/sem.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t handled;
static int ends[2], semaphore;

static void handler(int sig) {
    (void)sig;
    handled++;
}

static void ready(void) {
    if (write(ends[1], "x", 1) != 1)
        _exit(1);
}
static void blocked_signal(void) { kill(getppid(), SIGUSR2); }
static void handled_signal(void) { kill(getppid(), SIGUSR1); }
static void raise_semaphore(void) {
    struct sembuf up = {0, 1, 0};
    semop(semaphore, &up, 1);
}

/* One child exits and nothing more; a later one ends the wait by `last`, late enough for a busy
 * machine to have run the first one's part. */
static void children(void (*last)(void)) {
    handled = 0;
    fflush(stdout);
    if (!fork()) {
        usleep(30000);
        _exit(0);
    }
    if (!fork()) {
        usleep(300000);
        last();
        _exit(0);
    }
}

#define SAY(name, last, call)                                                                          \
    do {                                                                                               \
        children(last);                                                                                \
        errno = 0;                                                                                     \
        long rc = (call);                                                                              \
        printf("%s: %ld %s, handled %d\n", name, rc, rc < 0 ? strerror(errno) : "", (int)handled);     \
        while (wait(NULL) > 0)                                                                         \
            ;                                                                                          \
    } while (0)

static int int80(void) {
#ifdef __x86_64__
    char *path = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
    long rc;
    strcpy(path, "/");
    __asm__ volatile("int $0x80" : "=a"(rc) : "a"(12L), "b"(path) : "memory", "r8", "r9", "r10", "r11");
    puts((int)rc == 0 ? "done" : strerror(-(int)rc));
#endif
    return 0;
}

int main(int argc, char **argv) {
    struct epoll_event event = {.events = EPOLLIN}, out;
    struct sembuf down = {0, -1, 0};
    sigset_t set, none;
    char byte;
    if (argc > 1 && !strcmp(argv[1], "int80"))
        return int80();
    int epoll = epoll_create1(0);
    semaphore = semget(IPC_PRIVATE, 1, 0600);
    if (pipe(ends) || epoll_ctl(epoll, EPOLL_CTL_ADD, ends[0], &event) || semaphore < 0)
        return 2;
    sigemptyset(&none);
    sigemptyset(&set);
    sigaddset(&set, SIGUSR2);
    sigprocmask(SIG_BLOCK, &set, NULL);
    SAY("epoll_wait", ready, epoll_wait(epoll, &out, 1, -1));
    SAY("epoll_pwait", ready, epoll_pwait(epoll, &out, 1, -1, &none));
    if (read(ends[0], &byte, 1) != 1 || read(ends[0], &byte, 1) != 1)
        return 2;
    SAY("sigwaitinfo", blocked_signal, sigwaitinfo(&set, NULL) == SIGUSR2);
    SAY("semop", raise_semaphore, semop(semaphore, &down, 1));
    signal(SIGUSR1, handler);
    SAY("epoll_wait and a handler", handled_signal, epoll_wait(epoll, &out, 1, -1));
    SAY("sigwaitinfo and a handler", handled_signal, sigwaitinfo(&set, NULL));
    SAY("semop and a handler", handled_signal, semop(semaphore, &down, 1));
    signal(SIGCHLD, handler);
    SAY("epoll_wait and a handler of SIGCHLD", ready, epoll_wait(epoll, &out, 1, -1));
    semctl(semaphore, 0, IPC_RMID);
    return 0;
}
