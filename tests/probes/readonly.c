// Calls on a read-only mount, argv[1], which holds f, the directory d with d/f, the link lf to f
// and the FIFO p; argv[2] is a writable directory of another mount.  Each is compared with what
// Linux answers on a read-only bind mount (run there, it prints "0 differ" as well), and the
// order counts: a name that is missing or taken is said before the mount is.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/xattr.h>
#include <unistd.h>

#ifndef SYS_openat2
#define SYS_openat2 437
#endif

enum { NO_SYMLINKS = 4 };

static int differ;

#define IS(want, call) is(want, #call, (call))
static void is(int want, const char *call, long rc) {
    int got = rc < 0 ? errno : 0;
    if (got == want)
        return;
    differ++;
    printf("%s: %s, not %s\n", call, got ? strerrorname_np(got) : "ok", want ? strerrorname_np(want) : "ok");
}

static int limited(const char *path, uint64_t flags, uint64_t mode, uint64_t resolve) {
    uint64_t how[3] = {flags, mode, resolve};
    return syscall(SYS_openat2, AT_FDCWD, path, how, sizeof how);
}

static int bound(const char *path) {
    struct sockaddr_un sa = {.sun_family = AF_UNIX};
    strcpy(sa.sun_path, path);
    return bind(socket(AF_UNIX, SOCK_STREAM, 0), (struct sockaddr *)&sa, sizeof sa);
}

int main(int argc, char **argv) {
    char rw[256], new[256], link_to[64];
    if (argc != 3 || chdir(argv[1]))
        return 2;
    snprintf(rw, sizeof rw, "%s/there", argv[2]);
    snprintf(new, sizeof new, "%s/new", argv[2]);
    close(open(rw, O_CREAT | O_WRONLY, 0644));

    IS(0, open("f", O_RDONLY));
    IS(EROFS, open("f", O_WRONLY));
    IS(EROFS, open("f", O_RDONLY | O_TRUNC));
    IS(EROFS, open("lf", O_WRONLY));
    IS(ELOOP, open("lf", O_WRONLY | O_NOFOLLOW));
    IS(ENOENT, open("none", O_WRONLY));
    IS(ENOENT, open("none", O_RDWR | O_TRUNC));
    IS(EROFS, open("none", O_CREAT | O_WRONLY, 0644));
    IS(ENOENT, open("none/x", O_CREAT | O_WRONLY, 0644));
    IS(EISDIR, open("d", O_RDWR));
    IS(EISDIR, open("d", O_CREAT | O_WRONLY, 0644));
    IS(ENOTDIR, open("f", O_WRONLY | O_DIRECTORY));
    IS(EROFS, open("d", O_TMPFILE | O_RDWR, 0600));
    IS(ENOENT, open("none", O_TMPFILE | O_RDWR, 0600));
    IS(EEXIST, open("f", O_CREAT | O_EXCL | O_WRONLY, 0644));
    IS(EEXIST, open("f", O_CREAT | O_EXCL | O_RDONLY, 0644));
    IS(0, open("f", O_CREAT | O_RDONLY, 0644));
    IS(0, open("lf", O_CREAT | O_RDONLY, 0644));
    IS(0, open("p", O_RDWR));
    IS(0, limited("f", O_CREAT | O_RDONLY, 0644, 0));
    IS(0, limited("f", O_CREAT | O_RDONLY, 0644, NO_SYMLINKS));

    IS(EEXIST, mkdir("d", 0755));
    IS(EROFS, mkdir("none", 0755));
    IS(ENOENT, mkdir("none/x", 0755));
    IS(EEXIST, symlink("a", "f"));
    IS(EROFS, symlink("a", "none"));
    IS(EEXIST, mknod("f", S_IFREG, 0));
    IS(EROFS, mknod("none", S_IFREG | 0600, 0));
    IS(EADDRINUSE, bound("f"));
    IS(EROFS, bound("none"));
    IS(EROFS, unlink("f"));
    IS(EROFS, unlink("none"));
    IS(ENOENT, unlink("none/x"));
    IS(EROFS, rmdir("d"));
    IS(EROFS, rename("f", "none"));
    IS(EROFS, rename("none", "f"));
    IS(EXDEV, rename("f", new));
    IS(EXDEV, rename(rw, "none"));
    IS(EXDEV, rename("none", new));
    IS(EROFS, link("f", "none"));
    IS(ENOENT, link("none", "f"));
    IS(EEXIST, link(rw, "f"));
    IS(EXDEV, link("f", new));

    IS(EROFS, chmod("f", 0600));
    IS(ENOENT, chmod("none", 0600));
    IS(EROFS, chown("f", -1, -1));
    IS(ENOENT, chown("none", -1, -1));
    IS(ENOENT, lchown("none", -1, -1));
    IS(EROFS, utimensat(AT_FDCWD, "f", NULL, 0));
    IS(ENOENT, utimensat(AT_FDCWD, "none", NULL, 0));
    IS(EROFS, truncate("f", 0));
    IS(ENOENT, truncate("none", 0));
    IS(EISDIR, truncate("d", 0));
    IS(EINVAL, truncate("p", 0));
    IS(EROFS, setxattr("f", "user.a", "b", 1, 0));
    IS(ENOENT, setxattr("none", "user.a", "b", 1, 0));
    IS(EROFS, removexattr("f", "user.a"));
    IS(ENOENT, removexattr("none", "user.a"));
    IS(0, access("f", R_OK));
    IS(EROFS, access("f", W_OK));
    IS(EROFS, access("d", W_OK));
    IS(ENOENT, access("none", W_OK));
    IS(0, access("p", W_OK));

    int f = open("f", O_RDONLY), d = open("d", O_RDONLY | O_DIRECTORY), w = open(rw, O_RDWR);
    snprintf(link_to, sizeof link_to, "/proc/self/fd/%d", f);
    IS(EROFS, open(link_to, O_RDWR));
    IS(EROFS, truncate(link_to, 0));
    IS(EROFS, chmod(link_to, 0600));
    IS(EXDEV, linkat(AT_FDCWD, link_to, AT_FDCWD, new, AT_SYMLINK_FOLLOW));
    IS(EROFS, openat(d, "f", O_RDWR));
    IS(ENOENT, openat(d, "none", O_RDWR));
    IS(EROFS, openat(d, "none", O_CREAT | O_RDWR, 0600));
    IS(EROFS, futimens(f, NULL));
    IS(EROFS, syscall(SYS_fchownat, f, "", -1, -1, AT_EMPTY_PATH));
    IS(EROFS, fchmod(f, 0600));
    IS(EROFS, fchmod(d, 0700));
    IS(EROFS, fchown(f, -1, -1));
    IS(EROFS, fsetxattr(f, "user.a", "b", 1, 0));
    IS(EROFS, fremovexattr(f, "user.a"));
    IS(EBADF, fchmod(999, 0600));
    IS(EBADF, fchown(999, -1, -1));
    IS(0, fchmod(w, 0600));
    IS(0, fchown(w, -1, -1));
    IS(0, fsync(w));
    printf("%d differ\n", differ);
    return 0;
}
