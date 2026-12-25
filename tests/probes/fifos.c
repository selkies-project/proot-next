// Opens of FIFOs that wait for the other end, in the empty directory argv[1]: while each kind
// waits, twice as many as the supervisor has workers, another process's calls are answered at
// once; each opens once a writer has come, and a signal ends the wait.  The native output is
// what a guest is to get.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef SYS_openat2
#define SYS_openat2 437
#endif

enum { NO_SYMLINKS = 4, WAITING = 8 };

static int limited(const char *path, uint64_t flags, uint64_t resolve) {
    uint64_t how[3] = {flags, 0, resolve};
    return syscall(SYS_openat2, AT_FDCWD, path, how, sizeof how);
}

static int plain(const char *name) { return open(name, O_RDONLY); }
static int by_name_alone(const char *name) { return open(name, O_RDONLY | O_NOFOLLOW); }
static int held_to_no_link(const char *name) { return limited(name, O_RDONLY, NO_SYMLINKS); }
static int maybe_made(const char *name) { return open(name, O_RDONLY | O_CREAT, 0600); }

// Through the link of a descriptor that has it open already, for reading.
static int through_its_link(const char *name) {
    char link[32];
    snprintf(link, sizeof link, "/proc/self/fd/%d", open(name, O_RDONLY | O_NONBLOCK));
    return open(link, O_RDONLY);
}

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

static void handled(int sig) { (void)sig; }

static void each(const char *kind, int (*opens)(const char *)) {
    char name[16];
    struct stat st;
    int status, opened = 0;
    for (int i = 0; i < WAITING; i++) {
        snprintf(name, sizeof name, "f%d", i);
        mkfifo(name, 0600);
        if (!fork()) {
            char c = 0;
            int fd = opens(name);
            _exit(fd >= 0 && read(fd, &c, 1) == 1 && c == 'x' && !(fcntl(fd, F_GETFL) & O_NONBLOCK) ? 0 : 1);
        }
    }
    usleep(300000);
    double start = now();
    for (int i = 0; i < 20; i++)
        stat("f0", &st);
    printf("%s: others are served: %d\n", kind, now() - start < 0.5);
    for (int i = 0; i < WAITING; i++) {
        snprintf(name, sizeof name, "f%d", i);
        int fd = open(name, O_WRONLY);
        if (write(fd, "x", 1) != 1)
            exit(3);
        close(fd);
    }
    for (int i = 0; i < WAITING; i++)
        opened += wait(&status) > 0 && status == 0;
    printf("%s: opened: %d\n", kind, opened);
    alarm(1);
    int fd = opens("f0");
    printf("%s: after a signal: %s\n", kind, fd < 0 ? strerrorname_np(errno) : "open");
    for (int i = 0; i < WAITING; i++) {
        snprintf(name, sizeof name, "f%d", i);
        unlink(name);
    }
    fflush(stdout);
}

static void refused(const char *call, int fd) {
    printf("%s: %s\n", call, fd < 0 ? strerrorname_np(errno) : "open");
}

int main(int argc, char **argv) {
    struct sigaction act = {.sa_handler = handled};
    if (argc != 2 || chdir(argv[1]))
        return 2;
    setvbuf(stdout, NULL, _IOLBF, 0);
    sigaction(SIGALRM, &act, NULL);
    // These wait for no one.
    mkfifo("there", 0600);
    alarm(2);
    refused("to be made for writing", open("there", O_CREAT | O_EXCL | O_WRONLY, 0600));
    refused("to be made for reading", open("there", O_CREAT | O_EXCL | O_RDONLY, 0600));
    refused("as a directory", open("there", O_RDONLY | O_DIRECTORY));
    alarm(0);
    each("plain", plain);
    each("O_NOFOLLOW", by_name_alone);
    each("O_CREAT", maybe_made);
    each("RESOLVE_NO_SYMLINKS", held_to_no_link);
    each("/proc/self/fd", through_its_link);
    return 0;
}
