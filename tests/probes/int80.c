/* Calls of the 32-bit table that take no memory, made by a 64-bit program with int $0x80.
 *
 * int80 DIR */
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int call(long nr, long a, long b, long c) {
    long ret;
    __asm__ volatile("int $0x80" : "=a"(ret) : "a"(nr), "b"(a), "c"(b), "d"(c), "S"(0L), "D"(0L)
                     : "memory", "r8", "r9", "r10", "r11");
    return (int)ret;
}

/* Whether the call made a child, which ends with 7. */
static int child(int pid) {
    int status = 0;
    if (pid == 0)
        _exit(7);
    if (pid < 0)
        return pid;
    return waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 7;
}

int main(int argc, char **argv) {
    char cwd[4096];
    int dir = open(argv[argc - 1], O_RDONLY);
    setbuf(stdout, NULL);
    umask(022);
    printf("getpid %d\n", call(20, 0, 0, 0) == getpid());
    printf("umask %o, then ", call(60, 027, 0, 0));
    printf("%o\n", umask(022));
    printf("fchdir %d, to it %d\n", call(133, dir, 0, 0), getcwd(cwd, sizeof cwd) && !strcmp(cwd, argv[argc - 1]));
    printf("fchdir to none %d\n", call(133, -1, 0, 0));
    printf("fork %d\n", child(call(2, 0, 0, 0)));
    printf("clone %d\n", child(call(120, SIGCHLD, 0, 0)));
    return 0;
}
