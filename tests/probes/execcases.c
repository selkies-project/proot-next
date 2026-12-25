// Execs with the edge cases programs meet, each in a child of its own, what came of it printed:
// the errno of an exec that failed, or what the program it started was given.  The test runs it
// natively for the answer and compares.  usage: execcases DIR CASE...
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static char self[4096], dir[2048], *env[] = {"EXECCASES=show", NULL};

// What a started program was given: this probe with EXECCASES in its environment.
static int show(int argc, char **argv) {
    size_t bytes = 0;
    printf("argc %d", argc);
    for (int i = 0; i < argc; i++) {
        bytes += strlen(argv[i]) + 1;
        if (i < 14 && strlen(argv[i]) < 300)
            printf(" [%s]", argv[i]);
    }
    printf(" bytes %zu\n", bytes);
    return 0;
}

static int failed(const char *what) {
    printf("%s: %s\n", what, strerrorname_np(errno));
    fflush(stdout);
    _exit(1);
}

static int run(const char *path, char **argv) {
    execve(path, argv, env);
    return failed("execve");
}

static char *repeat(char c, size_t n) {
    char *s = malloc(n + 1);
    memset(s, c, n);
    s[n] = 0;
    return s;
}

// A vector of `n` entries of `len` bytes.
static char **vector(int n, size_t len) {
    char **v = calloc(n + 1, sizeof *v), *s = repeat('a', len);
    for (int i = 0; i < n; i++)
        v[i] = s;
    return v;
}

// The path of a file of the scratch directory.
static char *in(const char *name) {
    static char paths[4][4096];
    static int next;
    char *p = paths[next++ % 4];
    snprintf(p, sizeof paths[0], "%s/%s", dir, name);
    return p;
}

static char *file(const char *name, const void *data, size_t len, int mode) {
    char *path = in(name);
    unlink(path);
    int fd = open(path, O_WRONLY | O_CREAT, 0700);
    if (fd < 0 || write(fd, data, len) != (ssize_t)len || fchmod(fd, mode) < 0)
        failed(path);
    close(fd);
    return path;
}

// A file of text, `%s` in it standing for this probe.
static char *text(const char *name, const char *format, int mode) {
    char data[6000];
    int len = snprintf(data, sizeof data, format, self);
    return file(name, data, len, mode);
}

// This probe's own file, its bytes `from` replaced by as many of `to`.
static char *copy(const char *name, const char *from, const char *to, int mode) {
    int fd = open(self, O_RDONLY);
    struct stat st;
    fstat(fd, &st);
    char *data = mmap(NULL, st.st_size, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0), *at;
    close(fd);
    if (from && (at = memmem(data, st.st_size, from, strlen(from))))
        memcpy(at, to, strlen(to));
    return file(name, data, st.st_size, mode);
}

static char **shared_argv;

static int exec_shared(void *path) {
    execve(path, shared_argv, env);
    _exit(1);
}

// An exec from a child that runs in this process's memory on an 8 KiB stack, as Go's does on a
// goroutine's and `posix_spawn`'s on one it maps: what lies below the stack is this process's.
static void borrowed_stack(const char *path, int n, size_t len) {
    size_t below = 1 << 20, stack = 8192, changed = 0;
    unsigned char *m = mmap(NULL, below + stack, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    int st;
    memset(m, 0xa5, below);
    shared_argv = vector(n, len);
    fflush(stdout);
    waitpid(clone(exec_shared, m + below + stack, CLONE_VM | CLONE_VFORK | SIGCHLD, (void *)path), &st, 0);
    for (size_t i = 0; i < below; i++)
        changed += m[i] != 0xa5;
    printf("status %x, bytes changed below its stack: %zu\n", st, changed);
}

// The areas execs from children in this process's memory leave behind do not add up.
static void borrowed_again(void) {
    char line[512];
    int maps[2] = {0, 0};
    shared_argv = vector(3, 10);
    for (int pass = 0; pass < 2; pass++) {
        for (int i = 0; i < 20; i++) {
            pid_t p = vfork();
            if (p == 0) {
                execve("/bin/true", shared_argv, env);
                _exit(1);
            }
            waitpid(p, NULL, 0);
        }
        FILE *f = fopen("/proc/self/maps", "r");
        while (fgets(line, sizeof line, f))
            maps[pass]++;
        fclose(f);
    }
    printf("mappings added by 20 more: %d\n", maps[1] - maps[0]);
}

static int one(const char *name) {
    char *two[] = {"zero", "one", NULL};
#define CASE(n) else if (!strcmp(name, n))
    if (0) {
    }
    CASE("args-1000") run(self, vector(1000, 8));
    CASE("args-100000") run(self, vector(100000, 3));
    CASE("args-160000") run(self, vector(160000, 1));
    CASE("args-1.5M") run(self, vector(15, 100000));
    CASE("args-3M") run(self, vector(30, 100000));
    CASE("arg-longest") run(self, (char *[]){"a", repeat('b', 131071), NULL});
    CASE("arg-too-long") run(self, (char *[]){"a", repeat('b', 131072), NULL});
    CASE("arg0-too-long") run(self, (char *[]){repeat('b', 131072), NULL});
    CASE("args-none") run(self, (char *[]){NULL});
    CASE("args-null") run(self, NULL);
    CASE("path-longest") {
        char *p = repeat('/', 4095);
        strcpy(p + 4095 - strlen(self), self);
        run(p, two);
    }
    CASE("spawn-long") {
        pid_t p;
        int st;
        fflush(stdout);
        if ((errno = posix_spawn(&p, self, NULL, NULL, vector(12, 20000), env)))
            failed("posix_spawn");
        waitpid(p, &st, 0);
        printf("status %x\n", st);
    }
    CASE("mode-program") run(copy("p644", NULL, NULL, 0644), two);
    CASE("mode-script") run(text("s644", "#!%s\n", 0644), two);
    CASE("mode-interpreter") {
        char script[5000];
        snprintf(script, sizeof script, "#!%s\n", copy("p644", NULL, NULL, 0644));
        run(text("s", script, 0755), two);
    }
    CASE("mode-loader") {
        run(copy("p", "/lib64/ld-linux-x86-64.so.2", "/etc/hostname\0", 0755), two);
    }
    CASE("missing-interpreter") run(text("s", "#!%s-not\n", 0755), two);
    CASE("missing-loader") run(copy("p", "/ld-linux", "/ld-linuz", 0755), two);
    CASE("missing") run(in("not"), two);
    CASE("missing-directory") run(in("not/here"), two);
    CASE("under-a-file") {
        text("s", "", 0755);
        run(in("s/x"), two);
    }
    CASE("directory") run(dir, two);
    CASE("directory-interpreter") run(text("s", "#!/etc\n", 0755), two);
    CASE("device") run("/dev/null", two);
    CASE("plain-text") run(text("t", "echo ran\n", 0755), two);
    CASE("plain-text-644") run(text("t", "echo ran\n", 0644), two);
    CASE("empty") run(text("t", "", 0755), two);
    CASE("busy-program") {
        char *p = copy("p", NULL, NULL, 0755);
        if (open(p, O_WRONLY) < 0)
            failed("open");
        run(p, two);
    }
    CASE("busy-interpreter") {
        char script[5000], *p = copy("p", NULL, NULL, 0755);
        snprintf(script, sizeof script, "#!%s\n", p);
        if (open(p, O_WRONLY) < 0)
            failed("open");
        run(text("s", script, 0755), two);
    }
    CASE("busy-script") {
        char *p = text("s", "#!%s\n", 0755);
        if (open(p, O_WRONLY) < 0)
            failed("open");
        run(p, two);
    }
    CASE("noexec-mount") {
        char at[100];
        snprintf(at, sizeof at, "/dev/shm/execcases-%d", getpid());
        snprintf(dir, sizeof dir, "/dev/shm");
        copy(strrchr(at, '/') + 1, NULL, NULL, 0755);
        fflush(stdout);
        if (fork() == 0)
            run(at, two);
        wait(NULL);
        file(strrchr(at, '/') + 1, "#!/bin/echo ran\n", 16, 0755);
        fflush(stdout);
        if (fork() == 0)
            run(at, (char *[]){"zero", NULL});
        wait(NULL);
        unlink(at);
    }
    CASE("borrowed-stack") borrowed_stack("/bin/true", 31, 1000);
    CASE("borrowed-again") borrowed_again();
    else {
        printf("no such case\n");
    }
    return 0;
}

int main(int argc, char **argv) {
    if (getenv("EXECCASES"))
        return show(argc, argv);
    self[readlink("/proc/self/exe", self, sizeof self - 1)] = 0;
    snprintf(dir, sizeof dir, "%s", argv[1]);
    for (int i = 2; i < argc; i++) {
        printf("%s: ", argv[i]);
        fflush(stdout);
        pid_t p = fork();
        if (p == 0) {
            alarm(30);
            int rc = one(argv[i]);
            fflush(stdout);
            _exit(rc);
        }
        int st;
        waitpid(p, &st, 0);
        if (WIFSIGNALED(st))
            printf("signal %d\n", WTERMSIG(st));
    }
    return 0;
}
