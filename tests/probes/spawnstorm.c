// Threads that start programs at once, each in one of the ways there are: posix_spawn, fork, and a
// child that runs in this process's memory on a small stack, of a program, a script and a path
// that leads nowhere, all by the same few strings.  Each child must have been the program asked
// for, and every string must read as it did.  Then threads of one process exec two programs at
// once, of which one runs, with the arguments that go with it.  usage: spawnstorm DIR
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

enum { THREADS = 16, ROUNDS = 50, RACES = 60, STACK = 65536 };

extern char **environ;
static char self[4096], other[4096], script[4096], missing[4096];
static int wrong;
static pthread_barrier_t start;

struct call {
    const char *path;
    char **argv;
    int error;
};

static int child(void *p) {
    struct call *call = p;
    execve(call->path, call->argv, environ);
    call->error = errno;
    _exit(120);
}

static void *spawn(void *seed) {
    unsigned r = (unsigned)(long)seed;
    char *stack = mmap(NULL, STACK, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    for (int i = 0; i < ROUNDS; i++) {
        int how = rand_r(&r) % 3, which = rand_r(&r) % 3, code = rand_r(&r) % 100, st = 0;
        const char *path = (const char *[]){self, script, missing}[which];
        char digits[8];
        pid_t p;
        snprintf(digits, sizeof digits, "%d", code);
        char *argv[] = {"spawnstorm", "--exit", digits, NULL};
        struct call call = {path, argv, 0};
        if (how == 0) {
            call.error = posix_spawn(&p, path, NULL, NULL, argv, environ);
        } else if (how == 1) {
            p = clone(child, stack + STACK, CLONE_VM | CLONE_VFORK | SIGCHLD, &call);
        } else if ((p = fork()) == 0) {
            execve(path, argv, environ);
            _exit(errno == ENOENT ? 120 : 121);
        }
        if (how != 0 || call.error == 0)
            waitpid(p, &st, 0);
        int found = which < 2 ? WIFEXITED(st) && WEXITSTATUS(st) == code && call.error == 0
                              : how == 2 ? WEXITSTATUS(st) == 120 : call.error == ENOENT;
        if (!found) {
            __atomic_add_fetch(&wrong, 1, __ATOMIC_SEQ_CST);
            fprintf(stderr, "how %d which %d: status %x, not %d, error %d\n", how, which, st, code, call.error);
        }
    }
    return NULL;
}

static void *exec(void *n) {
    char *argv[] = {"spawnstorm", "--exit", (long)n & 1 ? "11" : "10", (long)n & 1 ? "other" : "spawnstorm", NULL};
    char path[4096];
    strcpy(path, (long)n & 1 ? other : self);
    pthread_barrier_wait(&start);
    execv(path, argv);
    return NULL;
}

/* Whether this program has the name it was to be started by. */
static int is_named(const char *name) {
    char exe[4096] = "";
    if (readlink("/proc/self/exe", exe, sizeof exe - 1) < 0)
        return 0;
    return !strcmp(strrchr(exe, '/') + 1, name);
}

int main(int argc, char **argv) {
    pthread_t t[THREADS];
    for (int i = 1; i + 1 < argc; i++)
        if (!strcmp(argv[i], "--exit"))
            return i + 2 < argc && !is_named(argv[i + 2]) ? 99 : atoi(argv[i + 1]);
    self[readlink("/proc/self/exe", self, sizeof self - 1)] = 0;
    snprintf(script, sizeof script, "%s/script", argv[1]);
    snprintf(other, sizeof other, "%s/other", argv[1]);
    snprintf(missing, sizeof missing, "%s/missing", argv[1]);
    char was[3][4096];
    memcpy(was[0], self, sizeof self);
    memcpy(was[1], script, sizeof script);
    memcpy(was[2], missing, sizeof missing);
    int fd = open(script, O_CREAT | O_WRONLY | O_CLOEXEC, 0755);
    dprintf(fd, "#!%s\n", self);
    close(fd);
    for (long i = 0; i < THREADS; i++)
        pthread_create(&t[i], NULL, spawn, (void *)(i + 1));
    for (int i = 0; i < THREADS; i++)
        pthread_join(t[i], NULL);
    usleep(20000);
    int changed = memcmp(was[0], self, sizeof self) || memcmp(was[1], script, sizeof script) ||
                  memcmp(was[2], missing, sizeof missing);
    char copy[9000];
    snprintf(copy, sizeof copy, "cp '%s' '%s'", self, other);
    int lost = 0, mixed = system(copy) != 0;
    for (int i = 0; i < RACES; i++) {
        int st;
        fflush(stdout);
        pid_t p = fork();
        if (p == 0) {
            alarm(30);
            pthread_barrier_init(&start, NULL, 8);
            for (long n = 0; n < 8; n++)
                pthread_create(&t[n], NULL, exec, (void *)n);
            pause();
        }
        waitpid(p, &st, 0);
        mixed += WIFEXITED(st) && WEXITSTATUS(st) == 99;
        lost += !WIFEXITED(st) || (WEXITSTATUS(st) != 10 && WEXITSTATUS(st) != 11 && WEXITSTATUS(st) != 99);
    }
    printf("programs that were not the one asked for: %d, strings changed: %d, races no exec won: %d, two won: %d\n",
           wrong, changed, lost, mixed);
    return 0;
}
