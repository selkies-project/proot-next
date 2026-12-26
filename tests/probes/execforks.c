/* A signal whose handler forks comes while a process execs: whichever of the two processes the
 * handler returns in goes on to exec, so there is one program more for each fork.  Prints "ok"
 * when none is missing.
 *
 * execforks [ROUNDS] */
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int out;

static void fork_here(int sig) {
    int saved = errno;
    (void)sig;
    if (fork() > 0)
        write(out, "f", 1);
    errno = saved;
}

static void pause_for(long ns) {
    struct timespec from, now;
    clock_gettime(CLOCK_MONOTONIC, &from);
    do
        clock_gettime(CLOCK_MONOTONIC, &now);
    while ((now.tv_sec - from.tv_sec) * 1000000000L + now.tv_nsec - from.tv_nsec < ns);
}

int main(int argc, char **argv) {
    if (argc > 2)
        return write(atoi(argv[1]), "x", 1) != 1;
    int rounds = argc > 1 ? atoi(argv[1]) : 300, forks = 0, missing = 0;
    prctl(PR_SET_CHILD_SUBREAPER, 1);
    for (int i = 0; i < rounds; i++) {
        int ends[2], forked = 0, ran = 0;
        char fd[12], c;
        if (pipe(ends))
            return 2;
        pid_t pid = fork();
        if (pid == 0) {
            close(ends[0]);
            out = ends[1];
            snprintf(fd, sizeof fd, "%d", out);
            signal(SIGWINCH, fork_here);
            write(out, "r", 1);
            execl("/proc/self/exe", "execforks", fd, "ran", NULL);
            _exit(3);
        }
        close(ends[1]);
        read(ends[0], &c, 1);
        pause_for(i * 7 % 300 * 1000);
        kill(pid, SIGWINCH);
        while (read(ends[0], &c, 1) == 1) {
            forked += c == 'f';
            ran += c == 'x';
        }
        close(ends[0]);
        while (waitpid(-1, NULL, 0) > 0) {
        }
        forks += forked;
        missing += ran != 1 + forked;
    }
    fprintf(stderr, "%d rounds, forked in %d, programs missing in %d\n", rounds, forks, missing);
    puts(missing ? "wrong" : "ok");
    return 0;
}
