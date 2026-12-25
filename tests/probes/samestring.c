// One path string of the program's used by several calls at once: threads that spawn it, and a
// call right after another on it.  A supervisor that stands an alias in for the string must
// show it to no other call and put it back.  In the empty directory argv[1]; prints "ok" lines
// when nothing failed.
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;
static int failed;

static void *spawns(void *unused) {
    char *args[] = {"true", NULL};
    for (int i = 0; i < 40; i++) {
        pid_t pid;
        int status;
        if (posix_spawn(&pid, "/bin/true", NULL, NULL, args, environ) || waitpid(pid, &status, 0) != pid || status)
            __sync_fetch_and_add(&failed, 1);
    }
    return unused;
}

int main(int argc, char **argv) {
    static char name[] = "somefile";
    pthread_t threads[4];
    struct stat st;
    int missed = 0, changed = 0;
    if (argc != 2 || chdir(argv[1]))
        return 2;
    for (int i = 0; i < 4; i++)
        pthread_create(&threads[i], NULL, spawns, NULL);
    for (int i = 0; i < 4; i++)
        pthread_join(threads[i], NULL);
    printf("spawns of one string from four threads that failed: %d\n", failed);
    close(open(name, O_CREAT | O_WRONLY, 0644));
    for (int i = 0; i < 100; i++) {
        int watcher = inotify_init();
        inotify_add_watch(watcher, name, IN_OPEN);
        missed += stat(name, &st) != 0;
        inotify_add_watch(watcher, name, IN_OPEN | IN_CLOSE);
        close(watcher);
    }
    usleep(200000);
    changed = strcmp(name, "somefile") != 0;
    printf("calls that missed the string of the one before: %d, left changed: %d\n", missed, changed);
    failed = 0;
    spawns(NULL);
    printf("spawns after a hundred watches that failed: %d\n", failed);
    return 0;
}
