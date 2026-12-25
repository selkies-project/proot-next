// Calls that take a path, each printed with its answer, in the empty directory argv[1]; the native
// output is what a guest is to get.  Modes a umask leaves, a name with a slash or a dot after
// it, what openat2 holds a lookup to, /proc/self, directories moved, removed or closed off
// under a descriptor, flags the kernel refuses, terminals, and a child's directory.
// Errno names come from strerrorname_np (glibc 2.32 and later).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <termios.h>
#include <unistd.h>

#ifndef SYS_openat2
#define SYS_openat2 437
#endif
#ifndef SYS_faccessat2
#define SYS_faccessat2 439
#endif

enum { NO_XDEV = 1, NO_MAGICLINKS = 2, NO_SYMLINKS = 4, BENEATH = 8, IN_ROOT = 16 };

static struct stat st;

// Prints a call's text and its answer.
#define SAY(call) say(#call, (call))
static void say(const char *call, long rc) {
    if (rc < 0)
        printf("%s: %s\n", call, strerrorname_np(errno));
    else
        printf("%s: ok\n", call);
}

static void put(const char *name, char c) {
    int fd = open(name, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (write(fd, &c, 1) != 1)
        exit(3);
    close(fd);
}

// The byte an open file holds, for telling which file was opened; -1 with errno for no file.
#define HOLDS(call) holds(#call, (call))
static void holds(const char *call, int fd) {
    char c = '?';
    if (fd < 0) {
        say(call, fd);
        return;
    }
    if (read(fd, &c, 1) != 1)
        c = '!';
    close(fd);
    printf("%s: holds %c\n", call, c);
}

static void mode(const char *name) {
    if (lstat(name, &st))
        printf("%s: %s\n", name, strerrorname_np(errno));
    else
        printf("%s: mode %o\n", name, st.st_mode);
}

static void made_under(mode_t mask) {
    struct sockaddr_un sa = {AF_UNIX, "sock"};
    printf("umask %o\n", mask);
    umask(mask);
    close(open("file", O_CREAT | O_WRONLY, 0666));
    mkdir("dir", 0777);
    mknod("fifo", S_IFIFO | 0666, 0);
    bind(socket(AF_UNIX, SOCK_STREAM, 0), (void *)&sa, sizeof sa);
    fstat(open(".", O_TMPFILE | O_RDWR, 0666), &st);
    printf("O_TMPFILE: mode %o\n", st.st_mode);
    const char *names[] = {"file", "dir", "fifo", "sock"};
    for (int i = 0; i < 4; i++) {
        mode(names[i]);
        remove(names[i]);
    }
    umask(022);
}

// A default access control list stands in for the umask, of the directory a file is made in.
static void made_under_a_list(void) {
    // Version 2; the owner, the group and the others, each rwx.
    const unsigned char all[] = {2, 0, 0, 0, 1, 0, 7, 0, 255, 255, 255, 255, 4, 0, 7, 0,
                                 255, 255, 255, 255, 32, 0, 7, 0, 255, 255, 255, 255};
    umask(077);
    mkdir("listed", 0700);
    printf("under a list, if the filesystem has them\n");
    setxattr("listed", "system.posix_acl_default", all, sizeof all, 0);
    fstat(open("listed", O_TMPFILE | O_RDWR, 0666), &st);
    printf("O_TMPFILE: mode %o\n", st.st_mode);
    close(open("listed/file", O_CREAT | O_WRONLY, 0666));
    mode("listed/file");
    umask(022);
}

static void slashes_and_dots(void) {
    char buf[16];
    put("file", 'f');
    mkdir("dir", 0755);
    put("dir/in", 'i');
    symlink("dir", "ldir");
    symlink("file", "lfile");
    symlink("nowhere", "dangling");
    SAY(stat("file/", &st));
    SAY(stat("file/.", &st));
    SAY(stat("file/../dir", &st));
    SAY(lstat("ldir/", &st));
    printf("ldir/ is a directory: %d\n", S_ISDIR(st.st_mode));
    SAY(open("file/", O_RDONLY));
    SAY(open("lfile/", O_RDONLY));
    SAY(open("ldir/", O_RDONLY | O_NOFOLLOW));
    SAY(open("new/", O_CREAT | O_WRONLY, 0644));
    SAY(open("dangling", O_CREAT | O_EXCL | O_WRONLY, 0644));
    /* A link to a name with a slash after it makes no file, and that is said before a look. */
    SAY(symlink("made/", "to_new"));
    SAY(open("to_new", O_CREAT | O_WRONLY, 0644));
    SAY(open("to_new", O_WRONLY));
    SAY(symlink("round/", "round"));
    SAY(open("round", O_CREAT | O_WRONLY, 0644));
    SAY(symlink("file/", "to_file"));
    SAY(open("to_file", O_CREAT | O_WRONLY, 0644));
    SAY(symlink("none/made/", "to_none"));
    SAY(open("to_none", O_CREAT | O_WRONLY, 0644));
    SAY(access("file/", F_OK));
    SAY(readlink("ldir/", buf, sizeof buf));
    SAY(readlink("ldir", buf, 0));
    SAY(unlink("file/"));
    SAY(unlink("lfile/"));
    SAY(unlink("ldir/"));
    SAY(unlink("dir/."));
    SAY(rmdir("ldir/"));
    SAY(rmdir("dir/."));
    SAY(rmdir("dir/.."));
    SAY(rename("dir/.", "other"));
    SAY(rename("file/", "other"));
    SAY(rename("file", "other/"));
    SAY(rename("dir/", "other/"));
    SAY(rename("other", "dir"));
    SAY(mkdir("made/", 0755));
    SAY(mkdir("made/.", 0755));
    SAY(mkdir("missing/.", 0755));
    SAY(mkdir("dangling/", 0755));
    SAY(symlink("x", "slink/"));
    SAY(link("file", "hard/"));
    SAY(link("file/", "hard"));
    SAY(mknod("node/", S_IFIFO | 0644, 0));
    SAY(chmod("file/", 0644));
    SAY(truncate("file/", 1));
    HOLDS(open("dir/in", O_RDONLY));
    HOLDS(open("lfile", O_RDONLY));
}

// EAGAIN is the kernel's answer to a scoped `..` while something on the machine is renamed.
static int limited(int dir, const char *path, uint64_t flags, uint64_t resolve) {
    uint64_t how[3] = {flags, flags & O_CREAT ? 0644 : 0, resolve};
    int fd;
    do {
        fd = syscall(SYS_openat2, dir, path, how, sizeof how);
    } while (fd < 0 && errno == EAGAIN);
    return fd;
}

static void openat2_limits(void) {
    char link[32];
    uint64_t longer[4] = {0, 0, 0, 1};
    mkdir("top", 0755);
    mkdir("top/sub", 0755);
    mkdir("top/etc", 0755);
    put("outside", 'o');
    put("top/in", 'i');
    put("top/sub/f", 's');
    put("top/etc/passwd", 'p');
    symlink("../outside", "top/up");
    symlink("/etc/passwd", "top/abs");
    symlink("sub", "top/lsub");
    int top = open("top", O_RDONLY | O_DIRECTORY);
    HOLDS(limited(top, "in", 0, BENEATH));
    HOLDS(limited(top, "lsub/../in", 0, BENEATH));
    HOLDS(limited(top, "../outside", 0, BENEATH));
    HOLDS(limited(top, "up", 0, BENEATH));
    HOLDS(limited(top, "abs", 0, BENEATH));
    HOLDS(limited(top, "/etc/passwd", 0, BENEATH));
    SAY(limited(top, "..", O_DIRECTORY, BENEATH));
    HOLDS(limited(top, "/etc/passwd", 0, IN_ROOT));
    HOLDS(limited(top, "abs", 0, IN_ROOT));
    HOLDS(limited(top, "../../in", 0, IN_ROOT));
    HOLDS(limited(top, "up", 0, IN_ROOT));
    SAY(limited(top, "/new", O_CREAT | O_WRONLY, IN_ROOT));
    SAY(stat("top/new", &st));
    HOLDS(limited(top, "sub/f", 0, NO_SYMLINKS));
    HOLDS(limited(top, "lsub/f", 0, NO_SYMLINKS));
    HOLDS(limited(top, "abs", 0, NO_SYMLINKS));
    HOLDS(limited(top, "in", 0, NO_XDEV));
    SAY(limited(AT_FDCWD, "/proc/version", 0, NO_XDEV));
    snprintf(link, sizeof link, "/proc/self/fd/%d/in", top);
    HOLDS(limited(AT_FDCWD, link, 0, 0));
    HOLDS(limited(AT_FDCWD, link, 0, NO_MAGICLINKS));
    SAY(limited(top, "in", 0, BENEATH | IN_ROOT));
    SAY(limited(top, "in", 0, 1 << 20));
    SAY(limited(top, "in", 1ull << 40, 0));
    SAY(syscall(SYS_openat2, top, "in", longer, 16));
    SAY(syscall(SYS_openat2, top, "in", longer, 32));
}

// Whether the first number /proc file `name` holds is `want`.
static void numbered(const char *name, int want) {
    char buf[64] = "";
    int fd = open(name, O_RDONLY);
    if (read(fd, buf, sizeof buf - 1) < 0)
        buf[0] = 0;
    close(fd);
    printf("%s names the caller: %d\n", name, atoi(buf) == want);
}

static void *in_a_thread(void *unused) {
    char link[64] = "", want[64], comm[32] = "";
    printf("in a thread\n");
    numbered("/proc/self/stat", getpid());
    numbered("/proc/thread-self/stat", syscall(SYS_gettid));
    pthread_setname_np(pthread_self(), "worker");
    int fd = open("/proc/self/comm", O_RDONLY);
    if (read(fd, comm, sizeof comm - 1) > 0)
        printf("comm of the process: %s", comm);
    snprintf(want, sizeof want, "%d/task/%ld", getpid(), syscall(SYS_gettid));
    if (readlink("/proc/thread-self", link, sizeof link - 1) > 0)
        printf("/proc/thread-self reads right: %d\n", !strcmp(link, want));
    return unused;
}

static void proc_self(void) {
    char link[64] = "";
    pthread_t thread;
    if (readlink("/proc/self", link, sizeof link - 1) > 0)
        printf("/proc/self reads right: %d\n", atoi(link) == getpid());
    lstat("/proc/self", &st);
    printf("/proc/self is a link: %d\n", S_ISLNK(st.st_mode));
    pthread_create(&thread, NULL, in_a_thread, NULL);
    pthread_join(thread, NULL);
}

// Nothing is in a removed directory, whatever a new one of its name holds.
static void in_a_removed_directory(const char *top) {
    char link[64], buf[4096];
    mkdir("anew", 0755);
    int dir = open("anew", O_RDONLY | O_DIRECTORY);
    if (chdir("anew") || rmdir("../anew") || mkdir("../anew", 0755) || mkdir("../anew/sub", 0755))
        exit(3);
    put("../anew/sub/x", 'n');
    HOLDS(open("../anew/sub/x", O_RDONLY));
    HOLDS(open("sub/x", O_RDONLY));
    HOLDS(open("./sub/x", O_RDONLY));
    HOLDS(openat(dir, "sub/x", O_RDONLY));
    SAY(open("sub/made", O_CREAT | O_WRONLY, 0644));
    SAY(mkdir("sub/dir", 0755));
    SAY(mkdir("dir", 0755));
    SAY(rename("../anew/sub/x", "x"));
    SAY(chdir("sub"));
    SAY(access("sub", F_OK));
    struct sockaddr_un sa = {AF_UNIX, "sub/s"};
    SAY(bind(socket(AF_UNIX, SOCK_STREAM, 0), (struct sockaddr *)&sa, sizeof sa));
    SAY(limited(AT_FDCWD, "sub/x", 0, BENEATH));
    HOLDS(open("/proc/self/cwd/sub/x", O_RDONLY));
    snprintf(link, sizeof link, "/proc/self/fd/%d/sub/x", dir);
    HOLDS(open(link, O_RDONLY));
    SAY(stat("/proc/self/cwd", &st));
    printf("links of a removed one: %d\n", (int)st.st_nlink);
    SAY(chdir("."));
    SAY(syscall(SYS_getcwd, buf, sizeof buf));
    HOLDS(open("../anew/sub/x", O_RDONLY));
    if (chdir(top))
        exit(3);
}

static void directories_that_change(const char *top) {
    char buf[4096];
    mkdir("gone", 0755);
    int dir = open("gone", O_RDONLY | O_DIRECTORY);
    if (chdir("gone") || rmdir("../gone"))
        exit(3);
    SAY(syscall(SYS_getcwd, buf, sizeof buf));
    SAY(stat(".", &st));
    SAY(open("x", O_CREAT | O_WRONLY, 0644));
    if (chdir(top))
        exit(3);
    mkdir("gone", 0755);
    put("gone/x", 'n');
    HOLDS(openat(dir, "x", O_RDONLY));
    in_a_removed_directory(top);
    dir = open("gone", O_RDONLY | O_DIRECTORY);
    rename("gone", "moved");
    HOLDS(openat(dir, "x", O_RDONLY));
    mkdir("shut", 0755);
    mkdir("shut/in", 0755);
    put("shut/in/x", 'c');
    dir = open("shut/in", O_RDONLY | O_DIRECTORY);
    if (chdir("shut/in"))
        exit(3);
    char inside[4200];
    snprintf(inside, sizeof inside, "%s/shut/in/x", top);
    mkdir("sub", 0755);
    put("sub/y", 'd');
    HOLDS(open(inside, O_RDONLY));
    chmod("..", 0);
    HOLDS(openat(dir, "x", O_RDONLY));
    HOLDS(open("x", O_RDONLY));
    HOLDS(open("sub/y", O_RDONLY));
    HOLDS(open(inside, O_RDONLY));
    snprintf(inside, sizeof inside, "%s/shut/in/sub/y", top);
    HOLDS(open(inside, O_RDONLY));
    fchmodat(open(top, O_RDONLY), "shut", 0755, 0);
    if (chdir(top))
        exit(3);
    dir = open("moved/x", O_RDWR);
    unlink("moved/x");
    SAY(syscall(SYS_faccessat2, dir, "", R_OK, AT_EMPTY_PATH));
    SAY(openat(999, "x", O_RDONLY));
}

// A directory that may not be searched gives not even its two dots.
static void dots_of_a_closed_directory(const char *top) {
    mkdir("nox", 0755);
    chmod("nox", 0600);
    SAY(stat("nox", &st));
    SAY(stat("nox/", &st));
    SAY(stat("nox/.", &st));
    SAY(stat("nox/..", &st));
    SAY(stat("nox/../nox", &st));
    SAY(open("nox/../made", O_CREAT | O_WRONLY, 0600));
    chmod("nox", 0700);
    if (chdir("nox"))
        exit(3);
    chmod(".", 0600);
    SAY(stat(".", &st));
    SAY(stat("..", &st));
    SAY(stat("", &st));
    if (chdir(top))
        exit(3);
    rmdir("nox");
}

// /proc marks the link of a removed directory with these words, which a name may hold too.
static void a_name_that_ends_as_a_removed_ones_link(const char *top) {
    char buf[4096], link[64];
    mkdir("kept (deleted)", 0755);
    put("kept (deleted)/x", 'k');
    int dir = open("kept (deleted)", O_RDONLY | O_DIRECTORY);
    if (chdir("kept (deleted)"))
        exit(3);
    printf("getcwd ends right: %d\n",
           getcwd(buf, sizeof buf) && strstr(buf, "/kept (deleted)") != NULL);
    HOLDS(open("x", O_RDONLY));
    HOLDS(openat(dir, "x", O_RDONLY));
    HOLDS(open("/proc/self/cwd/x", O_RDONLY));
    snprintf(link, sizeof link, "/proc/self/fd/%d/x", dir);
    HOLDS(open(link, O_RDONLY));
    unlink("x");
    rmdir("../kept (deleted)");
    SAY(syscall(SYS_getcwd, buf, sizeof buf));
    if (chdir(top))
        exit(3);
    // Removed, beside another that has the name its link shows.
    mkdir("beside", 0755);
    mkdir("beside (deleted)", 0755);
    put("beside (deleted)/x", 'b');
    if (chdir("beside") || rmdir("../beside"))
        exit(3);
    SAY(syscall(SYS_getcwd, buf, sizeof buf));
    HOLDS(open("x", O_RDONLY));
    if (chdir(top))
        exit(3);
}

// Opened for both, or without waiting for the other end.
static void a_fifo(void) {
    mkfifo("pipe", 0600);
    SAY(open("pipe", O_CREAT | O_RDWR, 0600));
    SAY(limited(AT_FDCWD, "pipe", O_CREAT | O_RDWR, 0));
    SAY(limited(AT_FDCWD, "pipe", O_CREAT | O_RDONLY | O_NONBLOCK, NO_SYMLINKS));
    SAY(limited(AT_FDCWD, "pipe", O_WRONLY | O_NONBLOCK, 0));
}

static void refused_flags(void) {
    put("f", 'f');
    SAY(syscall(SYS_faccessat2, AT_FDCWD, "f", F_OK, 0x40000000));
    SAY(fstatat(AT_FDCWD, "f", &st, 0x40000000));
    SAY(syscall(SYS_fchownat, AT_FDCWD, "f", -1, -1, 0x40000000));
    SAY(syscall(SYS_linkat, AT_FDCWD, "f", AT_FDCWD, "g", 0x40000000));
    SAY(syscall(SYS_utimensat, AT_FDCWD, "f", NULL, 0x40000000));
    long mode_set = syscall(452 /* fchmodat2 */, AT_FDCWD, "f", 0600, 0x40000000);
    printf("fchmodat2: %d\n", mode_set == 0 || (errno != EINVAL && errno != ENOSYS));
    // Refused before anything is looked up, but for what is not refused at all.
    struct timespec omit[2] = {{0, UTIME_OMIT}, {0, UTIME_OMIT}};
    struct statx stx;
    SAY(access("none", 8));
    SAY(syscall(SYS_faccessat2, AT_FDCWD, "none", F_OK, 0x40000000));
    SAY(syscall(SYS_faccessat2, AT_FDCWD, "none/x", F_OK, 0x40000000));
    SAY(fstatat(AT_FDCWD, "none/x", &st, 0x40000000));
    SAY(statx(AT_FDCWD, "f", 0x6000, STATX_TYPE, &stx));
    SAY(statx(AT_FDCWD, "f", 0, 0x80000000, &stx));
    SAY(statx(AT_FDCWD, "none/x", 0x40000000, STATX_TYPE, &stx));
    SAY(syscall(SYS_fchownat, AT_FDCWD, "none/x", -1, -1, 0x40000000));
    SAY(syscall(SYS_utimensat, AT_FDCWD, "none/x", NULL, 0x40000000));
    SAY(utimensat(AT_FDCWD, "none/x", omit, 0));
    SAY(unlinkat(AT_FDCWD, "none/x", 0x40000000));
    SAY(syscall(SYS_linkat, AT_FDCWD, "none", AT_FDCWD, "g", 0x40000000));
    SAY(syscall(SYS_linkat, AT_FDCWD, "f", AT_FDCWD, "none/g", 0x40000000));
    SAY(syscall(SYS_renameat2, AT_FDCWD, "none/x", AT_FDCWD, "g", 0x40000000));
    SAY(syscall(SYS_renameat2, AT_FDCWD, "none/x", AT_FDCWD, "g", 3));
    SAY(truncate("none/x", -1));
    SAY(open("none/x", O_TMPFILE | O_RDONLY, 0600));
    SAY(limited(AT_FDCWD, "none/x", O_TMPFILE, 0));
    SAY(limited(AT_FDCWD, "none/x", 0, 1 << 20));
    SAY(syscall(SYS_openat2, AT_FDCWD, "none/x", (uint64_t[3]){0, 0600, 0}, 24));
    SAY(syscall(SYS_openat2, AT_FDCWD, "none/x", (uint64_t[3]){O_CREAT, 1 << 20, 0}, 24));
    SAY(fchdir(AT_FDCWD));
    SAY(chroot("none"));
    SAY(chroot("f"));
}

static void a_second_name_for_a_socket(void) {
    struct sockaddr_un one = {.sun_family = AF_UNIX, .sun_path = "one"};
    struct sockaddr_un two = {.sun_family = AF_UNIX, .sun_path = "two"};
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    SAY(bind(s, (struct sockaddr *)&one, sizeof one));
    SAY(bind(s, (struct sockaddr *)&two, sizeof two));
    SAY(bind(s, (struct sockaddr *)&one, sizeof one));
    SAY(access("two", F_OK));
}

static void terminals(void) {
    char name[64];
    int master = posix_openpt(O_RDWR | O_NOCTTY);
    if (master < 0 || grantpt(master) || unlockpt(master) || ptsname_r(master, name, sizeof name))
        exit(3);
    fflush(stdout);
    if (!fork()) {
        setsid();
        SAY(open("/dev/tty", O_RDWR));
        int tty = open(name, O_RDWR);
        printf("the first terminal opened is the session's: %d\n", tcgetsid(tty) == getpid());
        SAY(open("/dev/tty", O_RDWR));
        fflush(stdout);
        _exit(0);
    }
    wait(NULL);
}

// A child that is gone before it made a call leaves its state to no later one.
static void children(const char *top) {
    int wrong = 0;
    mkdir("a", 0755);
    mkdir("b", 0755);
    put("a/m", 'a');
    put("b/m", 'b');
    fflush(stdout);
    for (int i = 0; i < 20; i++) {
        int status;
        if (chdir("a"))
            exit(3);
        if (!fork())
            _exit(0);
        wait(NULL);
        if (chdir("../b"))
            exit(3);
        if (!fork()) {
            char c = 0;
            _exit(read(open("m", O_RDONLY), &c, 1) == 1 && c == 'b' ? 0 : 1);
        }
        wait(&status);
        wrong += status != 0;
        if (chdir(top))
            exit(3);
    }
    printf("children in the wrong directory: %d\n", wrong);
}

int main(int argc, char **argv) {
    if (argc != 2 || chdir(argv[1]))
        return 2;
    made_under(077);
    made_under(0);
    made_under_a_list();
    slashes_and_dots();
    openat2_limits();
    proc_self();
    directories_that_change(argv[1]);
    dots_of_a_closed_directory(argv[1]);
    a_name_that_ends_as_a_removed_ones_link(argv[1]);
    a_fifo();
    refused_flags();
    a_second_name_for_a_socket();
    terminals();
    children(argv[1]);
    return 0;
}
