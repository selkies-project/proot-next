/* Eight threads ask for a program with an argument longer than the kernel takes, over and over,
 * which only the kernel refuses, while another process looks at a file.  Then their first thread
 * execs a program too.  Prints "ok" when each of theirs failed with E2BIG, the other process could
 * go on looking, and the program ran. */
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static char big[200 * 1024];
static volatile int wrong, refused;

static void *ask(void *unused) {
    char *argv[] = {"true", big, NULL};
    for (;;) {
        execv("/bin/true", argv);
        if (errno == E2BIG)
            __atomic_add_fetch(&refused, 1, __ATOMIC_RELAXED);
        else
            wrong = 1;
    }
    return unused;
}

enum { RAN = 7 };

int main(int argc, char **argv) {
    (void)argv;
    if (argc > 1)
        return RAN;
    struct stat st;
    pthread_t thread;
    int status, looks = 0;
    memset(big, 'x', sizeof big - 1);
    pid_t pid = fork();
    if (pid == 0) {
        for (int i = 0; i < 8; i++)
            pthread_create(&thread, NULL, ask, NULL);
        sleep(2);
        if (wrong || refused < 8)
            _exit(1);
        alarm(10);
        execl("/proc/self/exe", "execrefused", "ran", NULL);
        _exit(2);
    }
    usleep(200000);
    for (time_t end = time(NULL) + 2; time(NULL) < end; looks++) {
        stat("/etc/passwd", &st);
        usleep(1000);
    }
    waitpid(pid, &status, 0);
    fprintf(stderr, "%d looks, status %#x\n", looks, status);
    puts(WIFEXITED(status) && WEXITSTATUS(status) == RAN && looks > 50 ? "ok" : "wrong");
    return 0;
}
