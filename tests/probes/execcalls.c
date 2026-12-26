/* A signal whose handler makes calls comes while a process execs a program: that runs all the same,
 * where the exec led.  Prints "ok" when it always did.
 *
 * execcalls ROUNDS PROGRAM ARGUMENT...   the program is this one by the name "other", or starts it;
 *                                        its last argument is "ran" */
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void look_around(int sig) {
    int saved = errno;
    struct stat st;
    (void)sig;
    stat("/etc/passwd", &st);
    chdir("/");
    write(3, "h", 1);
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
    if (argc < 3) {
        char exe[4096] = "";
        readlink("/proc/self/exe", exe, sizeof exe - 1);
        char *name = strrchr(exe, '/');
        puts(name && !strcmp(name, "/other") ? "x" : exe);
        return 0;
    }
    int rounds = atoi(argv[1]), handled = 0, wrong = 0;
    char first[256] = "";
    for (int i = 0; i < rounds; i++) {
        int ends[2];
        char text[256], c;
        if (pipe(ends))
            return 2;
        pid_t pid = fork();
        if (pid == 0) {
            close(ends[0]);
            dup2(ends[1], 3);
            dup2(ends[1], 1);
            dup2(ends[1], 2);
            signal(SIGWINCH, look_around);
            write(1, "r", 1);
            execv(argv[2], argv + 2);
            _exit(3);
        }
        close(ends[1]);
        read(ends[0], &c, 1);
        pause_for(i * 7 % 300 * 1000);
        kill(pid, SIGWINCH);
        int length = 0, more;
        while ((more = read(ends[0], text + length, sizeof text - 1 - length)) > 0)
            length += more;
        text[length] = 0;
        close(ends[0]);
        waitpid(pid, NULL, 0);
        int by_handler = text[0] == 'h';
        handled += by_handler;
        if (strcmp(text + by_handler, "x\n") && wrong++ == 0)
            strcpy(first, text);
    }
    fprintf(stderr, "%d rounds, handled in %d, wrong in %d: %s\n", rounds, handled, wrong, first);
    puts(wrong ? "wrong" : "ok");
    return 0;
}
