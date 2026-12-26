// Calls that never fail with EINTR natively, made for a second by a program whose children end all
// the time and whose SIGCHLD handler has no SA_RESTART: prints how many of each did.  Then two that
// a signal does end, made once each: the open of a FIFO nobody writes to, and a full connect.
//
//   restart FIFO SOCKET
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void handler(int sig) { (void)sig; }

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

static void alarmed(void) {
    struct itimerval in = {.it_value = {.tv_usec = 200000}};
    setitimer(ITIMER_REAL, &in, 0);
}

int main(int argc, char **argv) {
    (void)argc;
    struct sigaction act = {.sa_handler = handler};
    sigaction(SIGCHLD, &act, 0);
    sigaction(SIGALRM, &act, 0);
    enum { FORK, OPEN, STAT, CHDIR, UNLINK, UMASK, CALLS };
    static const char *names[] = {"fork", "open", "stat", "chdir", "unlink", "umask"};
    long ended[CALLS] = {0}, made = 0;
    struct stat st;
    umask(027);
    /* At least twenty rounds, however busy the machine is. */
    for (double end = now() + 1; now() < end || (made < 20 && now() < end + 20); made++) {
        for (int i = 0; i < 3; i++) {
            pid_t pid = fork();
            if (pid == 0) {
                usleep(rand() % 300 + i * 100);
                _exit(0);
            }
            ended[FORK] += pid < 0;
            srand(pid);
        }
        for (int i = 0; i < 6; i++) {
            int fd = open("/etc/passwd", O_RDONLY);
            ended[OPEN] += fd < 0;
            if (fd >= 0) close(fd);
            ended[STAT] += stat("/etc/passwd", &st) != 0;
            ended[CHDIR] += chdir(i & 1 ? "/etc" : "/usr") != 0;
            ended[UNLINK] += unlink("/etc/none-such") != -1 || errno != ENOENT;
            ended[UMASK] += umask(027) != 027;
        }
        while (waitpid(-1, 0, WNOHANG) > 0) {}
    }
    while (wait(0) > 0 || errno == EINTR) {}
    for (int i = 0; i < CALLS; i++) printf("%s %ld\n", names[i], ended[i]);
    if (made < 20) printf("only %ld rounds\n", made);

    mkfifo(argv[1], 0600);
    alarmed();
    printf("fifo %s\n", open(argv[1], O_RDONLY) < 0 ? strerror(errno) : "opened");
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    strncpy(a.sun_path, argv[2], sizeof a.sun_path - 1);
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    bind(s, (struct sockaddr *)&a, sizeof a);
    listen(s, 0);
    connect(socket(AF_UNIX, SOCK_STREAM, 0), (struct sockaddr *)&a, sizeof a);
    alarmed();
    int c = connect(socket(AF_UNIX, SOCK_STREAM, 0), (struct sockaddr *)&a, sizeof a);
    printf("connect %s\n", c < 0 ? strerror(errno) : "connected");
    return 0;
}
