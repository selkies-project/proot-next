/* Signals around calls the supervisor serves: a handler that makes one while the program waits
 * under a signal mask, a jump out of a handler, and a fork in one, both of which may leave a call
 * of the interrupted program behind.  Run natively it prints "ok" for every case.
 *
 * interrupted [CASE...] */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static char dir[] = "/tmp/interrupted-XXXXXX";
static volatile sig_atomic_t handled, wrong, in_child;
static sigjmp_buf back;

/* Whether two calls that are served give what they should. */
static int served(void) {
    struct stat st;
    return stat(dir, &st) == 0 && S_ISDIR(st.st_mode) && access("/proc/self/exe", R_OK) == 0;
}

static void look(int sig) {
    int saved = errno;
    (void)sig;
    handled++;
    if (!served())
        wrong++;
    errno = saved;
}

static void jump(int sig) {
    (void)sig;
    handled++;
    siglongjmp(back, 1);
}

/* SIGALRM after `first` microseconds, and every `every` from then on. */
static void alarms(int first, int every) {
    struct itimerval t = {{0, every}, {0, first}};
    setitimer(ITIMER_REAL, &t, NULL);
}

/* Comes again a while after it is done, however long that takes. */
static void fork_here(int sig) {
    int saved = errno;
    (void)sig;
    pid_t pid = fork();
    if (pid == 0)
        in_child = 1;
    else if (pid < 0)
        wrong++;
    else
        handled++;
    if (pid != 0)
        alarms(1000, 0);
    errno = saved;
}

static void handle(void (*handler)(int), int flags) {
    struct sigaction act = {.sa_handler = handler, .sa_flags = flags};
    sigemptyset(&act.sa_mask);
    sigaction(SIGALRM, &act, NULL);
}

enum wait { SIGSUSPEND, PPOLL, PSELECT, EPOLL_PWAIT };

/* A handler that makes calls runs while everything but its signal is blocked. */
static int waits(enum wait how) {
    sigset_t alrm, others, now;
    struct timespec limit = {3, 0};
    struct epoll_event event;
    int ret = 0;
    sigemptyset(&alrm);
    sigaddset(&alrm, SIGALRM);
    sigprocmask(SIG_BLOCK, &alrm, NULL);
    sigfillset(&others);
    sigdelset(&others, SIGALRM);
    handle(look, 0);
    alarms(20000, 0);
    errno = 0;
    switch (how) {
    case SIGSUSPEND: ret = sigsuspend(&others); break;
    case PPOLL: ret = ppoll(NULL, 0, &limit, &others); break;
    case PSELECT: ret = pselect(0, NULL, NULL, NULL, &limit, &others); break;
    case EPOLL_PWAIT: ret = epoll_pwait(epoll_create1(0), &event, 1, 3000, &others); break;
    }
    int saved = errno;
    sigprocmask(SIG_BLOCK, NULL, &now);
    return ret == -1 && saved == EINTR && handled == 1 && !wrong && sigismember(&now, SIGALRM) == 1 &&
           sigismember(&now, SIGTERM) == 0 && served();
}

static void *waits_in_a_thread(void *how) {
    return (void *)(long)waits((enum wait)(long)how);
}

/* The same on a stack without an alternate one. */
static int thread_waits(enum wait how) {
    pthread_t thread;
    void *ok = NULL;
    sigset_t alrm;
    sigemptyset(&alrm);
    sigaddset(&alrm, SIGALRM);
    /* Before the thread is there: the alarm is for whichever has it unblocked. */
    pthread_sigmask(SIG_BLOCK, &alrm, NULL);
    pthread_create(&thread, NULL, waits_in_a_thread, (void *)(long)how);
    pthread_join(thread, &ok);
    return ok != NULL;
}

/* More jumps out of calls than calls can be under way. */
static int jumps(int on_fifo) {
    handle(jump, 0);
    alarms(700, 700);
    while (handled < 300)
        if (sigsetjmp(back, 1) == 0)
            for (;;)
                if (on_fifo)
                    close(open("fifo", O_RDONLY));
                else
                    served();
    alarms(0, 0);
    return served();
}

/* On this processor and another at most, where a child often goes on only when its parent is
 * further. */
static void crowd(void) {
    cpu_set_t may, two;
    int here = sched_getcpu();
    sched_getaffinity(0, sizeof may, &may);
    CPU_ZERO(&two);
    for (int i = 0; i < CPU_SETSIZE && CPU_COUNT(&two) < 2; i++)
        if (CPU_ISSET((here + i) % CPU_SETSIZE, &may))
            CPU_SET((here + i) % CPU_SETSIZE, &two);
    sched_setaffinity(0, sizeof two, &two);
}

/* Both processes go on with the call the handler interrupted. */
static int forks(int flags) {
    int failed = 0, children = 0, bad = 0, status;
    crowd();
    handle(fork_here, flags);
    alarms(1000, 0);
    for (time_t end = time(NULL) + 3; handled < 400 && time(NULL) < end;) {
        int lost = !served();
        if (in_child) {
            for (int i = 0; i < 20; i++)
                lost += !served();
            _exit(lost != 0);
        }
        failed += lost;
    }
    alarms(0, 0);
    while (waitpid(-1, &status, 0) > 0) {
        children++;
        bad += status != 0;
    }
    if (failed || bad || wrong || children != handled)
        printf("%d calls failed, %d of %d children, %d of %d forks\n", failed, bad, children, (int)wrong,
               (int)handled);
    return !failed && !bad && !wrong && children == handled;
}

static int forks_on_a_stack(void) {
    stack_t stack = {.ss_sp = malloc(1 << 18), .ss_size = 1 << 18};
    sigaltstack(&stack, NULL);
    return forks(SA_ONSTACK);
}

static char **wanted;

static int is_wanted(const char *name) {
    for (char **w = wanted; *w; w++)
        if (!strcmp(*w, name))
            return 1;
    return !*wanted;
}

#define CASE(name, call)                                                                               \
    if (is_wanted(name)) {                                                                             \
        int status = 0, tries = 0;                                                                     \
        pid_t pid = fork();                                                                            \
        if (pid == 0) {                                                                                \
            int ok = call;                                                                             \
            fflush(stdout);                                                                            \
            _exit(!ok);                                                                                \
        }                                                                                              \
        while (waitpid(pid, &status, WNOHANG) == 0 && tries++ < 1500)                                  \
            usleep(10000);                                                                             \
        if (tries > 1500) {                                                                            \
            kill(pid, SIGKILL);                                                                        \
            waitpid(pid, &status, 0);                                                                  \
        }                                                                                              \
        if (WIFSIGNALED(status))                                                                       \
            printf("%s: %s %d\n", name, tries > 1500 ? "hung," : "signal", WTERMSIG(status));          \
        else                                                                                           \
            printf("%s: %s\n", name, status ? "wrong" : "ok");                                         \
        fflush(stdout);                                                                                \
    }

int main(int argc, char **argv) {
    wanted = argv + (argc > 0);
    if (!mkdtemp(dir) || chdir(dir) || mkfifo("fifo", 0600))
        return 1;
    CASE("sigsuspend", waits(SIGSUSPEND))
    CASE("ppoll", waits(PPOLL))
    CASE("pselect", waits(PSELECT))
    CASE("epoll_pwait", waits(EPOLL_PWAIT))
    CASE("sigsuspend in a thread", thread_waits(SIGSUSPEND))
    CASE("pselect in a thread", thread_waits(PSELECT))
    CASE("jump", jumps(0))
    CASE("jump out of an open", jumps(1))
    CASE("fork", forks(0))
    CASE("fork, restarting", forks(SA_RESTART))
    CASE("fork on a stack of its own", forks_on_a_stack())
    unlink("fifo");
    chdir("/");
    rmdir(dir);
    return 0;
}
