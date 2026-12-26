/* Eight threads ask for a program with an argument longer than the kernel takes, over and over,
 * which only the kernel refuses, while another process looks at a file.  Prints "ok" when each
 * exec failed with E2BIG and the other process could go on looking. */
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

int main(void) {
    struct stat st;
    pthread_t thread;
    int status, looks = 0;
    memset(big, 'x', sizeof big - 1);
    pid_t pid = fork();
    if (pid == 0) {
        for (int i = 0; i < 8; i++)
            pthread_create(&thread, NULL, ask, NULL);
        sleep(2);
        _exit(wrong || refused < 8);
    }
    usleep(200000);
    for (time_t end = time(NULL) + 2; time(NULL) < end; looks++) {
        stat("/etc/passwd", &st);
        usleep(1000);
    }
    waitpid(pid, &status, 0);
    fprintf(stderr, "%d looks, status %#x\n", looks, status);
    puts(status == 0 && looks > 50 ? "ok" : "wrong");
    return 0;
}
