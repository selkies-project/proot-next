/* orphans: children whose parent ends as soon as it has forked them, and what they start with.
 *
 *   orphans cwd DIR       each is to be in the directory its parent had, all on one CPU
 *   orphans adopt DIR     the same of a program's own children, while it adopts orphans
 *   orphans write FILE    how many could write FILE
 *   orphans leave         leaves one behind that makes no call but ends in a second
 *
 * cc -O1 -o orphans orphans.c && ./orphans cwd /tmp
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void one_cpu(void) {
    cpu_set_t set;
    sched_getaffinity(0, sizeof set, &set);
    for (int cpu = 0; cpu < CPU_SETSIZE; cpu++)
        if (CPU_ISSET(cpu, &set)) {
            CPU_ZERO(&set);
            CPU_SET(cpu, &set);
            break;
        }
    sched_setaffinity(0, sizeof set, &set);
}

/* What a child says on the pipe `from`: '=' for as it should be, '?' for one that was killed. */
static int answer(int from) {
    char said = '?';
    if (read(from, &said, 1) != 1)
        said = '?';
    close(from);
    return said;
}

static void enter(const char *top, int i, char *dir) {
    sprintf(dir, "%s/%d", top, i % 5);
    mkdir(dir, 0755);
    if (chdir(dir))
        _exit(3);
}

static char here(const char *dir) {
    char cwd[4096];
    return getcwd(cwd, sizeof cwd) && !strcmp(cwd, dir) ? '=' : '!';
}

static int orphan(const char *what, const char *arg, int i) {
    int ends[2];
    if (pipe(ends))
        return '?';
    pid_t parent = fork();
    if (!parent) {
        char dir[4096], said;
        if (!strcmp(what, "cwd"))
            enter(arg, i, dir);
        pid_t me = getpid();
        if (fork())
            _exit(0);
        while (getppid() == me)
            ;
        if (!strcmp(what, "cwd"))
            said = here(dir);
        else
            said = open(arg, O_CREAT | O_WRONLY, 0644) < 0 ? '=' : '!';
        _exit(write(ends[1], &said, 1) != 1);
    }
    close(ends[1]);
    int said = answer(ends[0]);
    waitpid(parent, NULL, 0);
    return said;
}

/* A child of ours made while an orphan is on its way to us, and that calls once we have moved. */
static int beside_an_adopted_one(const char *top, int i) {
    int go[2], hold[2], ends[2];
    char dir[4096], byte;
    if (pipe(go) || pipe(hold) || pipe(ends))
        return '?';
    enter(top, i, dir);
    pid_t other = fork();
    if (!other) {
        close(go[1]);
        close(hold[1]);
        if (!fork())
            _exit(read(hold[0], &byte, 1));
        _exit(read(go[0], &byte, 1));
    }
    if (!fork()) {
        close(go[1]);
        close(hold[1]);
        if (read(hold[0], &byte, 1))
            _exit(1);
        byte = here(dir);
        _exit(write(ends[1], &byte, 1) != 1);
    }
    close(go[1]);
    waitpid(other, NULL, 0);
    enter(top, i + 1, dir);
    close(hold[1]);
    close(ends[1]);
    int said = answer(ends[0]);
    close(go[0]);
    close(hold[0]);
    while (waitpid(-1, NULL, 0) > 0)
        ;
    return said;
}

int main(int argc, char **argv) {
    int wrong = 0, killed = 0, rounds = 60;
    if (argc == 2 && !strcmp(argv[1], "leave")) {
        if (!fork()) {
            if (!fork()) {
                struct timespec second = {1, 0};
                syscall(SYS_nanosleep, &second, NULL);
            }
            _exit(0);
        }
        wait(NULL);
        return 0;
    }
    if (argc != 3)
        return 2;
    one_cpu();
    if (!strcmp(argv[1], "adopt"))
        prctl(PR_SET_CHILD_SUBREAPER, 1);
    for (int i = 0; i < rounds; i++) {
        int adopts = !strcmp(argv[1], "adopt");
        int said = adopts ? beside_an_adopted_one(argv[2], i) : orphan(argv[1], argv[2], i);
        wrong += said == '!';
        killed += said == '?';
    }
    printf("wrong %d, without an answer %d\n", wrong, killed);
    return 0;
}
