// Changes that show it when they are made twice, or fail with EINTR, under a signal every 100 us or
// so: a second mkdir finds its own directory, a second unlink nothing.  Prints for each kind how
// many calls answered so: "none", as natively, "few" for less than one in twenty, or "many".
//
//   twice run DIR [norestart]   the calls; the handler has SA_RESTART without "norestart"
//   twice old COMMAND...        COMMAND, where seccomp(2) refuses SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV
//                               as Linux before 5.19 does
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void handler(int sig) { (void)sig; }

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

static int as_an_old_kernel(char **command) {
    struct sock_filter code[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_seccomp, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1])),
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, 1 << 5, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EINVAL),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog program = {sizeof code / sizeof *code, code};
    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program)) return 1;
    execvp(command[0], command);
    return 1;
}

int main(int argc, char **argv) {
    if (argc > 2 && !strcmp(argv[1], "old")) return as_an_old_kernel(argv + 2);
    if (argc < 3 || chdir(argv[2])) return 2;
    struct sigaction act = {.sa_handler = handler, .sa_flags = argc > 3 ? 0 : SA_RESTART};
    sigaction(SIGUSR1, &act, 0);
    pid_t parent = getpid(), storm = fork();
    if (storm == 0) {
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        for (unsigned i = 0;; i++) {
            struct timespec pause = {0, 20000 + i * 7919 % 90000};
            nanosleep(&pause, 0);
            if (kill(parent, SIGUSR1)) _exit(0);
        }
    }
    static const char *names[] = {"mkdir", "rmdir", "open", "unlink", "rename", "symlink", "chdir"};
    long wrong[7] = {0}, rounds = 0;
    char name[32], other[32], where[4096], root[4096];
    if (!getcwd(root, sizeof root)) return 2;
    for (double end = now() + 1.5; now() < end; rounds++) {
        snprintf(name, sizeof name, "a%ld", rounds);
        snprintf(other, sizeof other, "b%ld", rounds);
        wrong[0] += mkdir(name, 0700) != 0;
        while (chdir(name) && errno == EINTR) {}
        wrong[6] += chdir("..") != 0;
        while (syscall(SYS_getcwd, where, sizeof where) < 0 && errno == EINTR) {}
        if (strcmp(where, root)) {
            wrong[6]++;
            if (chdir(root)) return 2;
        }
        wrong[1] += rmdir(name) != 0;
        int fd = open(name, O_CREAT | O_EXCL | O_RDWR, 0600);
        wrong[2] += fd < 0;
        if (fd >= 0) close(fd);
        wrong[4] += rename(name, other) != 0;
        wrong[3] += unlink(other) != 0;
        wrong[5] += symlink("nowhere", name) != 0;
        while (unlink(name) && errno == EINTR) {}
    }
    kill(storm, SIGKILL);
    while (wait(0) > 0 || errno == EINTR) {}
    for (int i = 0; i < 7; i++) {
        printf("%s %s\n", names[i], !wrong[i] ? "none" : wrong[i] * 20 < rounds ? "few" : "many");
        fprintf(stderr, "%s %ld of %ld\n", names[i], wrong[i], rounds);
    }
    if (rounds < 20) printf("only %ld rounds\n", rounds);
    return 0;
}
