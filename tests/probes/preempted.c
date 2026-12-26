/* Threads of a program's own, preempted by a timer signal whose handler switches to the next one:
 * a call one of them has under way goes on only after the others have made theirs.  Each looks at
 * a file of its own by stat, open and readlink, on a stack of its own, the stacks in no order.
 * Prints "ok" when none ever got what is another's.
 *
 * preempted DIR [main] */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

enum { THREADS = 12, STACK = 1 << 18 };

static ucontext_t context[THREADS], first;
static char path[THREADS][256], linked[THREADS][256], target[THREADS][32];
static ino_t inode[THREADS];
static volatile int current, over, switches;
static volatile long wrong[3], calls;

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

static void next(int sig) {
    int saved = errno, from = current, to = (from + 1) % THREADS;
    (void)sig;
    current = to;
    switches++;
    swapcontext(&context[from], &context[to]);
    errno = saved;
}

static void look(int i) {
    struct stat st;
    char text[256];
    sigset_t alrm;
    sigemptyset(&alrm);
    sigaddset(&alrm, SIGALRM);
    pthread_sigmask(SIG_UNBLOCK, &alrm, NULL);
    while (!over) {
        memset(&st, 0, sizeof st);
        wrong[0] += stat(path[i], &st) != 0 || st.st_ino != inode[i];
        int fd = open(path[i], O_RDONLY);
        memset(&st, 0, sizeof st);
        wrong[1] += fd < 0 || fstat(fd, &st) != 0 || st.st_ino != inode[i];
        if (fd >= 0)
            close(fd);
        memset(text, 0, sizeof text);
        wrong[2] += readlink(linked[i], text, sizeof text - 1) < 0 || strcmp(text, target[i]) != 0;
        calls++;
    }
    setcontext(&first);
}

static void *run(void *unused) {
    char *stacks = mmap(NULL, THREADS * STACK, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    struct sigaction act = {.sa_handler = next, .sa_flags = SA_RESTART};
    struct itimerval every = {{0, 500}, {0, 500}};
    sigset_t alrm;
    for (int i = 0; i < THREADS; i++) {
        getcontext(&context[i]);
        context[i].uc_stack.ss_sp = stacks + (size_t)(i * 5 % THREADS) * STACK;
        context[i].uc_stack.ss_size = STACK;
        makecontext(&context[i], (void (*)(void))look, 1, i);
        /* A switch sets the mask before the stack: a signal in between would save this context over
         * the one being taken up. */
        sigemptyset(&context[i].uc_sigmask);
        sigaddset(&context[i].uc_sigmask, SIGALRM);
    }
    sigemptyset(&alrm);
    sigaddset(&alrm, SIGALRM);
    sigaction(SIGALRM, &act, NULL);
    pthread_sigmask(SIG_BLOCK, &alrm, NULL);
    setitimer(ITIMER_REAL, &every, NULL);
    swapcontext(&first, &context[0]);
    return unused;
}

/* The timer ends first: signals that come faster than a call is served may keep it from ending. */
static void *stop(void *end) {
    struct itimerval never = {{0, 0}, {0, 0}};
    while (now() < *(double *)end)
        usleep(1000);
    setitimer(ITIMER_REAL, &never, NULL);
    over = 1;
    return NULL;
}

int main(int argc, char **argv) {
    pthread_t runner, stopper;
    struct stat st;
    sigset_t alrm;
    double end = now() + 1.5;
    if (argc < 2)
        return 2;
    for (int i = 0; i < THREADS; i++) {
        /* Of different lengths, as what is left of a longer one would show. */
        snprintf(path[i], sizeof path[i], "%s/%.*s%d", argv[1], 3 * i + 1, "ffffffffffffffffffffffffffffffffffff", i);
        snprintf(linked[i], sizeof linked[i], "%s/link%d", argv[1], i);
        snprintf(target[i], sizeof target[i], "to-%d", i);
        close(open(path[i], O_CREAT | O_WRONLY, 0600));
        if (symlink(target[i], linked[i]) || stat(path[i], &st))
            return 2;
        inode[i] = st.st_ino;
    }
    sigemptyset(&alrm);
    sigaddset(&alrm, SIGALRM);
    pthread_sigmask(SIG_BLOCK, &alrm, NULL);
    pthread_create(&stopper, NULL, stop, &end);
    if (argc > 2) {
        run(NULL);
    } else {
        pthread_create(&runner, NULL, run, NULL);
        pthread_join(runner, NULL);
    }
    pthread_join(stopper, NULL);
    fprintf(stderr, "%ld rounds, %d switches; wrong: %ld stat, %ld open, %ld readlink\n", calls, switches, wrong[0],
            wrong[1], wrong[2]);
    puts(wrong[0] || wrong[1] || wrong[2] || switches < 100 ? "wrong" : "ok");
    return 0;
}
