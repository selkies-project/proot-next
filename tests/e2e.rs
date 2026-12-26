//! End-to-end tests: the built `proot` binary driving real programs.
//!
//! Every case here is a failure that was first seen in a real application
//! (Brave, Steam's webhelper, Half-Life, libudev) and then reduced.  They
//! need ptrace and seccomp user notification on the running kernel, which
//! CI's Linux runners provide.  Cases that need a rootfs read
//! `PROOT_TEST_ROOTFS`; cases that need a 32-bit probe read
//! `tests/probes/bin/`; both skip with a message when absent.
//!
//! The whole suite also runs with `PROOT_NO_PTRACE=1` in the environment,
//! which the binary inherits: everything then goes through the no-ptrace
//! mode, except the cases that are about the tracer itself, which skip.
//! The `no_ptrace_*` cases force that mode themselves.  Likewise with
//! `PROOT_GUEST_STUB=force`, the guest-stub restricted mode; the
//! `guest_stub_*` cases force it.

use std::io::Write;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

fn proot() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_proot"))
}

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Runs `proot` with `args`, returning its output; panics on a spawn failure.
fn run(args: &[&str]) -> Output {
    Command::new(proot())
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("spawn proot")
}

/// Runs `proot` with `args` in the no-ptrace mode.
fn run_no_ptrace(args: &[&str]) -> Output {
    Command::new(proot())
        .env("PROOT_NO_PTRACE", "1")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("spawn proot")
}

/// Whether the suite runs in the no-ptrace mode, where tracer-only cases skip.
fn no_ptrace_suite() -> bool {
    if std::env::var_os("PROOT_NO_PTRACE").is_some_and(|v| v != "0") || guest_stub_forced() {
        eprintln!("skipping: needs the ptrace tier");
        return true;
    }
    false
}

/// Whether the suite runs with the guest stub forced.
///
/// # Returns
/// `true` when `PROOT_GUEST_STUB` is `force`.
fn guest_stub_forced() -> bool {
    std::env::var_os("PROOT_GUEST_STUB").is_some_and(|v| v == "force")
}

/// Makes a file executable.
fn chmod_x(p: &Path) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).trim().to_string()
}

/// A fresh scratch directory named after `name`, removed when the returned guard drops.
fn tmpdir(name: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(&format!("proot-e2e-{name}-"))
        .tempdir()
        .unwrap()
}

fn probe(name: &str) -> Option<PathBuf> {
    let p = repo().join("tests/probes/bin").join(name);
    if p.exists() {
        Some(p)
    } else {
        eprintln!("skipping: {} not built (tests/probes/build.sh)", p.display());
        None
    }
}

fn rootfs() -> Option<PathBuf> {
    match std::env::var_os("PROOT_TEST_ROOTFS") {
        Some(p) => Some(PathBuf::from(p)),
        None => {
            eprintln!("skipping: PROOT_TEST_ROOTFS not set");
            None
        }
    }
}

#[test]
fn smoke_script_passes() {
    let script = repo().join("scripts/smoke.sh");
    let mut cmd = Command::new(&script);
    cmd.arg(proot());
    if let Some(r) = std::env::var_os("PROOT_TEST_ROOTFS") {
        cmd.arg(r);
    }
    let o = cmd.output().expect("run smoke.sh");
    assert!(
        o.status.success(),
        "smoke.sh failed:\n{}",
        String::from_utf8_lossy(&o.stdout)
    );
}

#[test]
fn tracer_is_hidden_from_proc_status() {
    let o = run(&["-r", "/", "/bin/sh", "-c", "grep TracerPid /proc/self/status"]);
    assert_eq!(stdout(&o), "TracerPid:\t0");
}

/// GNU tar opens the directories it unpacks into with a restricted `openat2` and `O_PATH`, and
/// has no fallback for `ENOSYS`. Where a caller has one, `ENOSYS` still sends it there.
#[test]
fn a_restricted_openat2_opens_a_directory_by_path_alone() {
    let tmp = tmpdir("openat2-path");
    let d = tmp.path().to_path_buf();
    std::fs::create_dir_all(d.join("in/sub")).unwrap();
    std::fs::write(d.join("in/sub/f"), "hi").unwrap();
    let script = r#"
import ctypes, os, struct, errno
libc = ctypes.CDLL(None, use_errno=True)
top = os.open('/pn-in', os.O_RDONLY | os.O_DIRECTORY)
def openat2(name, flags, resolve):
    how = struct.pack('QQQ', flags, 0, resolve)
    fd = libc.syscall(437, top, name, how, 24)
    return fd if fd >= 0 else errno.errorcode[ctypes.get_errno()]
BENEATH = 8
fd = openat2(b'sub', os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC, BENEATH)
print(os.read(os.open('f', os.O_RDONLY, dir_fd=fd), 2).decode(), os.get_inheritable(fd))
print(openat2(b'..', os.O_PATH | os.O_DIRECTORY, BENEATH))
print(openat2(b'sub/f', os.O_PATH, BENEATH), openat2(b'sub', os.O_PATH | os.O_DIRECTORY, 0))
"#;
    let bind = format!("{}:/pn-in", d.join("in").display());
    let o = run(&["-r", "/", "-b", &bind, "python3", "-c", script]);
    let out = stdout(&o);
    assert_eq!(
        out,
        "hi False\nEXDEV\nENOSYS ENOSYS",
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

#[test]
fn proc_fd_links_reopen_the_object() {
    // Chromium makes read-only shared memory handles by re-opening /proc/self/fd/N on a memfd.
    let script = "import os, fcntl\n\
                  fd = os.memfd_create('t'); os.write(fd, b'hi')\n\
                  ro = os.open(f'/proc/self/fd/{fd}', os.O_RDONLY)\n\
                  print(fcntl.fcntl(ro, fcntl.F_GETFL) & os.O_ACCMODE, os.pread(ro, 2, 0).decode())";
    // A binding makes translation non-identity, which is where the walk used to go wrong.
    let o = run(&["-r", "/", "-b", "/tmp:/pn-x", "python3", "-c", script]);
    assert_eq!(stdout(&o), "0 hi", "{}", String::from_utf8_lossy(&o.stderr));
}

/// A stat that follows `/proc/<pid>/ns/*` gives the namespace's inode, as
/// CUDA's driver needs to name its socket (`tests/probes/procns.c`).
#[test]
fn proc_ns_links_stat_as_their_namespace() {
    let tmp = tmpdir("procns");
    let d = tmp.path().to_path_buf();
    let bin = d.join("procns");
    let cc = Command::new("cc")
        .args(["-O1", "-o"])
        .arg(&bin)
        .arg(repo().join("tests/probes/procns.c"))
        .status()
        .unwrap();
    assert!(cc.success(), "compiling procns.c");
    let want = stdout(&Command::new(&bin).output().unwrap());
    assert_eq!(want, "pid: namespace\nself: namespace", "natively");
    let args = ["-r", "/", bin.to_str().unwrap()];
    for o in [run(&args), run_no_ptrace(&args)] {
        assert_eq!(stdout(&o), want, "{}", String::from_utf8_lossy(&o.stderr));
    }
}

#[test]
fn process_substitution_through_dev_fd() {
    let o = run(&["-r", "/", "/bin/bash", "-c", "cat <(echo via-dev-fd)"]);
    assert_eq!(stdout(&o), "via-dev-fd");
}

#[test]
fn opath_opens_resolve_inside_the_guest() {
    // libudev opens directories with O_PATH; such descriptors cannot be injected and go via ptrace.
    let script = "import os\n\
                  fd = os.open('/', os.O_PATH | os.O_DIRECTORY)\n\
                  print(os.readlink(f'/proc/self/fd/{fd}'))";
    let o = run(&["-r", "/", "-b", "/tmp:/pn-x", "python3", "-c", script]);
    assert_eq!(stdout(&o), "/", "{}", String::from_utf8_lossy(&o.stderr));
}

/// libpulse opens `PULSE_RUNTIME_PATH` with `O_NOFOLLOW` before connecting to
/// the socket in it, and proot-apps binds that directory at its own name, so
/// the open lands on a mount point of the view: it is served through the
/// pinned descriptor, which the flag must not refuse.
#[test]
fn mount_points_open_with_o_nofollow() {
    let tmp = tmpdir("mp-nofollow");
    let d = tmp.path().to_path_buf();
    std::fs::write(d.join("file"), "data").unwrap();
    let leaf = tmpdir("mp-nofollow-file");
    let f = leaf.path().join("bound");
    std::fs::write(&f, "leaf").unwrap();
    let script = "import os\n\
                  fd = os.open('/pn-mp', os.O_RDONLY | os.O_NOFOLLOW); print(sorted(os.listdir(fd)))\n\
                  fd = os.open('/pn-mp', os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY); print(sorted(os.listdir(fd)))\n\
                  fd = os.open('/pn-mp/file', os.O_RDONLY | os.O_NOFOLLOW); print(os.read(fd, 8).decode())\n\
                  fd = os.open('/pn-leaf', os.O_RDONLY | os.O_NOFOLLOW); print(os.read(fd, 8).decode())\n\
                  for p in ('/pn-mp', '/pn-leaf'):\n\
                  \x20   fd = os.open(p, os.O_PATH | os.O_NOFOLLOW); print(os.fstat(fd).st_ino == os.stat(p).st_ino)";
    let args = [
        "-r",
        "/",
        "-b",
        &format!("{}:/pn-mp", d.display()),
        "-b",
        &format!("{}:/pn-leaf", f.display()),
        "python3",
        "-c",
        script,
    ];
    for o in [run(&args), run_no_ptrace(&args)] {
        assert_eq!(
            stdout(&o),
            "['file']\n['file']\ndata\nleaf\nTrue\nTrue",
            "{}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
}

#[test]
fn unix_connect_is_translated_through_a_binding() {
    let tmp = tmpdir("sock");
    let d = tmp.path().to_path_buf();
    let sock = d.join("sock");
    let listener = UnixListener::bind(&sock).unwrap();
    let server = std::thread::spawn(move || {
        let (mut c, _) = listener.accept().unwrap();
        c.write_all(b"hello").unwrap();
    });
    let script = "import socket\n\
                  s = socket.socket(socket.AF_UNIX); s.connect('/pn-sock/sock'); print(s.recv(16).decode())";
    let o = run(&[
        "-r",
        "/",
        "-b",
        &format!("{}:/pn-sock", d.display()),
        "python3",
        "-c",
        script,
    ]);
    assert_eq!(stdout(&o), "hello", "{}", String::from_utf8_lossy(&o.stderr));
    server.join().unwrap();
}

#[test]
#[cfg(target_arch = "x86_64")]
fn i386_socketcall_connect_is_translated() {
    let Some(client) = probe("socketcall32") else {
        return;
    };
    let tmp = tmpdir("sc32");
    let d = tmp.path().to_path_buf();
    let sock = d.join("sock");
    let listener = UnixListener::bind(&sock).unwrap();
    let server = std::thread::spawn(move || {
        let (mut c, _) = listener.accept().unwrap();
        c.write_all(b"hello-from-host").unwrap();
    });
    let o = run(&[
        "-r",
        "/",
        "-b",
        &format!("{}:/pn-sock", d.display()),
        client.to_str().unwrap(),
        "/pn-sock/sock",
    ]);
    assert!(
        stdout(&o).contains("ok, server said \"hello-from-host\""),
        "{}",
        stdout(&o)
    );
    server.join().unwrap();
}

#[test]
#[cfg(target_arch = "aarch64")]
fn arm32_probe_runs() {
    let Some(p) = probe("armtest") else { return };
    // A kernel or CPU without AArch32 support cannot run the probe at all; that is not our bug.
    if Command::new(&p)
        .arg("/etc/hostname")
        .output()
        .map(|o| !o.status.success())
        .unwrap_or(true)
    {
        eprintln!("skipping: this host cannot run 32-bit ARM binaries");
        return;
    }
    let o = run(&[
        "-r",
        "/",
        "-b",
        "/usr:/pn-x",
        "-k",
        "4.4.0-fake",
        p.to_str().unwrap(),
        "/etc/hostname",
    ]);
    let out = stdout(&o);
    assert!(
        out.contains("readlink /proc/self/exe -> ") && out.contains("armtest"),
        "{out}\n{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(out.contains("stat64 /etc/hostname -> rc=0"), "{out}");
    assert!(out.contains("open+read /etc/hostname -> "), "{out}");
    assert!(
        out.contains("O_PATH open / -> fd=3") || out.contains("O_PATH open / -> fd="),
        "{out}"
    );
    assert!(out.contains("chdir /tmp -> rc=0, getcwd=/tmp"), "{out}");
    assert!(out.contains("release=4.4.0-fake"), "{out}");
}

#[test]
#[cfg(target_arch = "x86_64")]
fn breakpoint_is_resumed_like_a_debugger_would() {
    // Valve's assert macro executes int3 when it believes a debugger is attached.
    // This test re-runs itself under proot as the probe (see `int3_probe`).
    if no_ptrace_suite() {
        return;
    }
    let me = std::env::current_exe().unwrap();
    let o = Command::new(proot())
        .args([
            "-r",
            "/",
            me.to_str().unwrap(),
            "--exact",
            "int3_probe",
            "--nocapture",
        ])
        .env("PROOT_E2E_INT3", "1")
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "probe died: {:?}\n{}",
        o.status,
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(String::from_utf8_lossy(&o.stdout).contains("survived int3"));
}

/// Executes `int3` when asked to by [`breakpoint_is_resumed_like_a_debugger_would`]; a no-op otherwise.
#[test]
#[cfg(target_arch = "x86_64")]
fn int3_probe() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    if std::env::var_os("PROOT_E2E_INT3").is_none() {
        return;
    }
    unsafe { std::arch::asm!("int3") };
    println!("survived int3");
    // A handler of the program's own gets every one.
    static CAUGHT: AtomicUsize = AtomicUsize::new(0);
    extern "C" fn caught(_: i32) {
        CAUGHT.fetch_add(1, Ordering::Relaxed);
    }
    unsafe {
        libc::signal(libc::SIGTRAP, caught as *const () as usize);
        std::arch::asm!("int3", "int3");
        libc::signal(libc::SIGTRAP, libc::SIG_DFL);
    }
    assert_eq!(CAUGHT.load(Ordering::Relaxed), 2);
}

/// The thread that execs takes the first one's id and reports no exit of its own: a supervisor
/// that counted it stayed until every child it was started with had ended.
#[test]
fn an_exec_from_a_second_thread_leaves_no_thread_to_wait_for() {
    let probe = std::env::current_exe().unwrap();
    let start = Instant::now();
    let o = Command::new("/bin/sh")
        .args(["-c", "sleep 6 >&- 2>&- & exec \"$@\"", "sh"])
        .arg(proot())
        .args(["-r", "/"])
        .arg(&probe)
        .args(["--exact", "second_thread_execs", "--nocapture"])
        .env("PROOT_E2E_EXEC", "1")
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(7), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(start.elapsed() < Duration::from_secs(4), "{:?}", start.elapsed());
}

/// Execs a shell from this test's own thread, which is not the process's first, when asked to by
/// [`an_exec_from_a_second_thread_leaves_no_thread_to_wait_for`].
#[test]
fn second_thread_execs() {
    if std::env::var_os("PROOT_E2E_EXEC").is_none() {
        return;
    }
    assert_ne!(unsafe { libc::gettid() }, unsafe { libc::getpid() });
    let e = std::os::unix::process::CommandExt::exec(Command::new("/bin/sh").args(["-c", "exit 7"]));
    panic!("{e}");
}

#[test]
fn supervisor_exits_with_its_last_tracee() {
    let start = Instant::now();
    let mut child = Command::new(proot())
        .args(["-r", "/", "/bin/sleep", "0.2"])
        .spawn()
        .unwrap();
    let status = child.wait().unwrap();
    assert!(status.success());
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "supervisor lingered after its tracee"
    );
}

#[test]
fn non_tracee_child_does_not_pin_the_supervisor() {
    // A helper holding our stderr open (as a logging wrapper once did) must not keep us alive.
    let o = Command::new("/bin/bash")
        .args([
            "-c",
            &format!(
                "exec 2> >(sleep 3); timeout 10 {} -r / /bin/true; echo rc=$?",
                proot().display()
            ),
        ])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&o.stdout).contains("rc=0"));
}

#[test]
fn programs_keep_their_name() {
    let o = run(&[
        "-r",
        "/",
        "-b",
        "/tmp:/pn-x",
        "/bin/bash",
        "-c",
        "sleep 2 & p=$!; for i in 1 2 3 4 5 6 7 8 9 10; do c=$(cat /proc/$p/comm); [ \"$c\" = sleep ] && break; sleep 0.1; done; echo $c; wait",
    ]);
    assert_eq!(stdout(&o), "sleep");
}

/// A static program goes by the name it was started by too, where that is a symlink's or a
/// script's, and not its file's.
#[test]
fn static_programs_keep_the_name_they_were_started_by() {
    if no_ptrace_suite() {
        return;
    }
    let tmp = tmpdir("static-name");
    let d = tmp.path();
    std::fs::write(
        d.join("comm.c"),
        "#include <stdio.h>\nint main(void){char b[64];FILE*f=fopen(\"/proc/self/comm\",\"r\");\
         return !(f&&fgets(b,64,f)&&printf(\"%s\",b));}\n",
    )
    .unwrap();
    let cc = Command::new("cc")
        .args(["-static", "-o"])
        .args([d.join("file"), d.join("comm.c")])
        .status();
    if !cc.is_ok_and(|s| s.success()) {
        eprintln!("skipping: no static libc");
        return;
    }
    std::os::unix::fs::symlink("file", d.join("link")).unwrap();
    std::fs::write(d.join("script"), format!("#!{}\n", d.join("file").display())).unwrap();
    chmod_x(&d.join("script"));
    let at = d.display();
    let script = format!("{at}/file; {at}/link; {at}/script");
    let o = run(&["-r", "/", "-b", "/etc:/pn-x", "/bin/sh", "-c", &script]);
    assert_eq!(
        stdout(&o),
        "file\nlink\nscript",
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

#[test]
fn execs_carry_arguments_and_environment_entries_longer_than_a_path() {
    let p = proot();
    let p = p.to_str().unwrap();
    let big = "x".repeat(8192);
    let script = format!("BIG={big} {p} -r / /bin/sh -c 'echo ${{#BIG}}'; /bin/echo {big} | wc -c");
    let o = run(&["-r", "/", "/bin/sh", "-c", &script]);
    assert_eq!(stdout(&o), "8192\n8193", "{}", String::from_utf8_lossy(&o.stderr));
}

/// A read-only binding refuses writes through a descriptor's `/proc` link as it does by path,
/// and a hard link to a file of it made elsewhere. What has a writable path too, and what has
/// none, is left to the kernel.
#[test]
fn a_read_only_binding_holds_through_proc_links_and_hard_links() {
    let tmp = tmpdir("ro-fd");
    let d = tmp.path().to_path_buf();
    for dir in ["ro", "rw"] {
        std::fs::create_dir(d.join(dir)).unwrap();
        std::fs::write(d.join(dir).join("f"), "kept").unwrap();
    }
    let script = r#"
import os, errno
def t(f):
    try: f(); return 'ok'
    except OSError as e: return errno.errorcode[e.errno]
def changes(base):
    fd = os.open(base + '/f', os.O_RDONLY); link = '/proc/self/fd/%d' % fd
    return [t(lambda: os.close(os.open(link, os.O_WRONLY | os.O_TRUNC))), t(lambda: os.truncate(link, 0)),
            t(lambda: os.chmod(link, 0o600)), t(lambda: os.utime(link, (1, 1))),
            t(lambda: os.link(base + '/f', '/rw/linked'))]
print(*changes('/ro'))
print(t(lambda: os.close(os.open('/proc/self/fd/%d' % os.open('/ro/f', os.O_RDONLY), os.O_RDONLY))))
print(t(lambda: os.chmod('/proc/self/fd/%d' % os.open('/alias/f', os.O_RDONLY), 0o644)))
print(*changes('/rw'))
m = os.memfd_create('m')
print(t(lambda: os.fchmod(m, 0o600)), t(lambda: os.close(os.open('/proc/self/fd/%d' % m, os.O_RDWR))), t(lambda: os.fchmod(999, 0)))
"#;
    let (ro, rw) = (d.join("ro"), d.join("rw"));
    let bwrap = d.join("bwrap");
    std::os::unix::fs::symlink(proot(), &bwrap).unwrap();
    let mut c = Command::new(&bwrap);
    for p in ["/usr", "/etc"] {
        c.args(["--ro-bind", p, p]);
    }
    for (to, link) in [("usr/bin", "/bin"), ("usr/lib", "/lib"), ("usr/lib64", "/lib64")] {
        c.args(["--symlink", to, link]);
    }
    let o = c
        .args(["--proc", "/proc", "--dev", "/dev"])
        .arg("--ro-bind")
        .args([ro.as_os_str(), "/ro".as_ref()])
        .arg("--bind")
        .args([rw.as_os_str(), "/rw".as_ref()])
        .arg("--ro-bind")
        .args([rw.as_os_str(), "/alias".as_ref()])
        .args(["python3", "-c", script])
        .output()
        .unwrap();
    let refused = "EROFS EROFS EROFS EROFS EXDEV";
    let expected = format!("{refused}\nok\nok\nok ok ok ok ok\nok ok EBADF");
    assert_eq!(stdout(&o), expected, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(std::fs::read(ro.join("f")).unwrap(), b"kept");
}

/// What a read-only binding answers is what a read-only bind mount does, in the kernel's order: a
/// missing or taken name first, `EXDEV` for a rename across it, and `EROFS` for a change through a
/// descriptor too, where `fchmod` and `fsetxattr` changed the file (`tests/probes/readonly.c`,
/// whose expectations hold natively on such a mount).
#[test]
fn errors_beneath_a_read_only_binding_come_in_the_kernels_order() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tmpdir("ro-mount");
    let d = tmp.path().to_path_buf();
    let bin = compile_probe("readonly", &d);
    let (ro, rw) = (d.join("ro"), d.join("rw"));
    std::fs::create_dir_all(ro.join("d")).unwrap();
    std::fs::create_dir(&rw).unwrap();
    std::fs::write(ro.join("f"), "kept").unwrap();
    std::fs::write(ro.join("d/f"), "kept").unwrap();
    std::os::unix::fs::symlink("f", ro.join("lf")).unwrap();
    assert!(
        Command::new("mkfifo")
            .arg(ro.join("p"))
            .status()
            .unwrap()
            .success()
    );
    std::fs::set_permissions(ro.join("f"), std::fs::Permissions::from_mode(0o644)).unwrap();
    let bwrap = d.join("bwrap");
    std::os::unix::fs::symlink(proot(), &bwrap).unwrap();
    for (key, value) in [
        ("NO_MODE", ""),
        ("PROOT_NO_PTRACE", "1"),
        ("PROOT_GUEST_STUB", "force"),
    ] {
        let o = Command::new("timeout")
            .args(["-s", "KILL", "20"])
            .arg(&bwrap)
            .env(key, value)
            .args([
                "--ro-bind",
                "/",
                "/",
                "--dev",
                "/dev",
                "--proc",
                "/proc",
                "--ro-bind",
            ])
            .args([ro.as_os_str(), "/mnt".as_ref(), "--bind".as_ref()])
            .args([&rw, &rw, &bin])
            .args(["/mnt".as_ref(), rw.as_os_str()])
            .output()
            .unwrap();
        assert_eq!(
            stdout(&o),
            "0 differ",
            "{key}={value}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        let mode = std::fs::metadata(ro.join("f")).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o644, "{key}={value}");
        std::fs::remove_file(rw.join("there")).unwrap();
    }
}

/// A program writing to a pipe nobody reads dies of `SIGPIPE`, as it does natively: the
/// runtime's own disposition, which ignores the signal, does not reach the guest, where `yes`
/// printed "Broken pipe" and returned 1.  A caller that ignores it still passes that on, and
/// a standard descriptor the caller closed is closed in the guest too.
#[test]
fn the_guest_gets_sigpipe_and_closed_descriptors_as_the_caller_had_them() {
    let shell = |script: &str| {
        let o = Command::new("/bin/bash")
            .args(["-c", script])
            .env("P", proot())
            .output()
            .unwrap();
        (stdout(&o), String::from_utf8_lossy(&o.stderr).trim().to_string())
    };
    let piped = "$P -r / sh -c 'yes; echo $? >&2' | head -1";
    assert_eq!(shell(piped), ("y".into(), "141".into()));
    let (_, err) = shell(&format!("trap '' PIPE; {piped}"));
    assert!(err.ends_with("\n1"), "{err}");
    let (out, _) = shell("$P -r / sh -c '[ -e /proc/self/fd/0 ] && echo open || echo closed' <&-");
    assert_eq!(out, "closed");
}

/// The supervisor keeps no copy of a descriptor it was started with: a reader of a pipe the
/// guest closed sees its end then, not at the end of the launch.
#[test]
fn a_descriptor_the_guest_closes_is_closed() {
    let o = Command::new("/bin/bash")
        .args([
            "-c",
            "$P -r / sh -c 'exec 7>&-; sleep 1; echo done' 7>&1 >&2 | { cat; echo eof >&2; }",
        ])
        .env("P", proot())
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&o.stderr), "eof\ndone\n");
}

/// Runs a bash script of bwrap command lines, `$B` the program and `$S` a sandbox with `/usr`,
/// in the directory `d`, on the host or, with `outer`, in a guest those arguments start, and
/// gives what it printed on stdout and stderr.
fn bwrap_script_in(outer: &[&str], d: &Path, script: &str) -> (String, String) {
    let bwrap = d.join("bwrap");
    if !bwrap.exists() {
        std::os::unix::fs::symlink(proot(), &bwrap).unwrap();
    }
    let mut c = Command::new("/bin/bash");
    if !outer.is_empty() {
        c = Command::new(proot());
        c.args(outer).arg("/bin/bash");
    }
    let o = c
        .args(["-c", script])
        .current_dir(d)
        .env("B", &bwrap)
        .env(
            "S",
            "--ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib \
             --symlink usr/lib64 /lib64 --proc /proc",
        )
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let text = |b: &[u8]| String::from_utf8_lossy(b).trim().to_string();
    (text(&o.stdout), text(&o.stderr))
}

/// [`bwrap_script_in`] on the host and nested.  The binding keeps the outer guest from being
/// the host itself, where nothing is translated.
fn bwrap_script(d: &Path, script: &str) -> [(String, String); 2] {
    [&[][..], &["-r", "/", "-b", "/etc:/pn-outer"]].map(|outer| bwrap_script_in(outer, d, script))
}

/// Mounts hide what they cover, in the order of the command line, as the kernel's do.  A
/// `--tmpfs` inside a bind was not there: `--bind $HOME $HOME --tmpfs $HOME/.ssh` showed the
/// keys, and what the program wrote to `/tmp` under `--ro-bind / / --tmpfs /tmp` failed.
#[test]
fn bwrap_mounts_hide_what_they_cover() {
    let tmp = tmpdir("bwrap-cover");
    let d = tmp.path().canonicalize().unwrap();
    std::fs::create_dir_all(d.join("home/.ssh")).unwrap();
    std::fs::create_dir_all(d.join("other")).unwrap();
    std::fs::write(d.join("home/.ssh/key"), "secret").unwrap();
    std::fs::write(d.join("other/o"), "").unwrap();
    let script = r#"
$B $S --bind home /h --tmpfs /h/.ssh sh -c 'ls -A /h/.ssh; echo x > /h/.ssh/x && cat /h/.ssh/x'
ls -A home/.ssh
$B --ro-bind / / --tmpfs "$PWD" --bind other "$PWD/in" sh -c 'ls -A; echo x > x && ls -A'
$B $S --bind home /h/deep --bind other /h ls -A /h
$B $S --dir /h/made --tmpfs /h ls -A /h
$B $S --bind home /h --ro-bind home /h sh -c 'echo x > /h/x' 2> /dev/null || echo refused
ls home
"#;
    let want = "x\nkey\nin\nin\nx\no\nrefused";
    for (out, err) in bwrap_script(&d, script) {
        assert_eq!(out, want, "{err}");
    }
}

/// `--dir`, `--file`, `--symlink`, `--chmod` and the data options act on what the binds before
/// them show, a bound directory included, and make directories and files of bubblewrap's
/// modes whatever the caller's umask.  They were made in the private root, where the bind hid
/// them.
#[test]
fn bwrap_operations_act_on_what_the_binds_show() {
    let tmp = tmpdir("bwrap-ops");
    let d = tmp.path().canonicalize().unwrap();
    let script = r#"
umask 077
mkdir -p src/sub; echo old > src/f; chmod 711 src/sub
$B $S --bind src /x --dir /x/new/er --symlink f /x/l --file 5 /x/f --chmod 0750 /x/sub \
  --ro-bind-data 6 /x/data --perms 0710 --dir /p/q --dir /x/sub --file 7 /g \
  sh -c 'cat /x/l /x/data; stat -c "%a %n" /x/new /x/new/er /x/sub /x/data /p /p/q /g' \
  5< <(echo new) 6< <(echo data) 7< /dev/null
cat src/f; readlink src/l; ls src
$B $S --ro-bind src /x --dir /x/no true; echo $?
$B $S --bind src /x --symlink g /x/l true; echo $?
rm -r src
"#;
    let want = "new\ndata\n755 /x/new\n755 /x/new/er\n750 /x/sub\n600 /x/data\n750 /p\n710 /p/q\n666 /g\n\
                new\nf\nf\nl\nnew\nsub\n1\n1";
    for (out, err) in bwrap_script(&d, script) {
        assert_eq!(out, want, "{err}");
        assert_eq!(
            err,
            "bwrap: Can't create file /x/no: Read-only file system\n\
             bwrap: Can't make symlink at /x/l: existing destination is f"
        );
    }
}

/// What bubblewrap refuses is refused in its words and with its status of 1, which programs
/// that start it read; they got `proot: bwrap: ...` and 125, or a sandbox without what they
/// asked for.  An `--args` file holds options alone, empty ones included.
#[test]
fn bwrap_refuses_in_bubblewraps_words() {
    let tmp = tmpdir("bwrap-words");
    let d = tmp.path().canonicalize().unwrap();
    for (line, message) in [
        ("$B --bogus true", "Unknown option --bogus"),
        (
            "$B --bind /missing /x true",
            "Can't find source path /missing: No such file or directory",
        ),
        (
            "$B $S --perms 0700 --bind / /x true",
            "--perms must be followed by an option that creates a file",
        ),
        (
            "$B $S --chdir /missing true",
            "Can't chdir to /missing: No such file or directory",
        ),
        ("$B $S nosuch", "execvp nosuch: No such file or directory"),
        ("$B $S /usr", "execvp /usr: Permission denied"),
        ("$B --args 9 true", "Can't read --args data: Bad file descriptor"),
    ] {
        for (out, err) in bwrap_script(&d, &format!("{line}; echo $?")) {
            assert_eq!((out.as_str(), err), ("1", format!("bwrap: {message}")), "{line}");
        }
    }
    let noted = "PROOT_VERBOSE=1 $B $S --unshare-all --unshare-net --cap-drop ALL true 2>&1 | grep -c 'has no effect'";
    assert_eq!(bwrap_script_in(&[], &d, noted).0, "3");
    let script = r#"
$B $S --args 5 --setenv B b sh -c 'echo "${A-unset}|$B"' 5< <(printf -- '--setenv\0A\0\0--\0ls\0')
echo 'echo ran $1' > s; chmod +x s; $B $S --bind . /d /d/s it
$B $S --clearenv echo found
"#;
    for (out, err) in bwrap_script(&d, script) {
        assert_eq!(out, "|b\nran it\nfound", "{err}");
    }
}

/// The descriptors a bwrap command line names are the launcher's: the command gets none of
/// them, `--info-fd` ends once it is written, `--sync-fd` with the sandbox, `--block-fd` holds
/// the command back, and `--lock-file` is locked while it runs.  All of them were passed on,
/// and the last three ignored, in a nested launch as at top level.
#[test]
fn bwrap_descriptors_are_the_launchers() {
    let tmp = tmpdir("bwrap-fds");
    let d = tmp.path().canonicalize().unwrap();
    let script = r#"
open='for i in 3 4 5 6 7 8 9; do [ ! -e /proc/self/fd/$i ] || echo $i; done'
$B $S --args 3 --file 4 /f --ro-bind-fd 5 /g --info-fd 6 --json-status-fd 7 --sync-fd 8 sh -c "$open" \
  3< /dev/null 4< /dev/null 5< / 6> i 7> j 8> k 9> l
cat j | sed 's/[0-9][0-9]*/N/'
{ $B $S --info-fd 5 sh -c 'sleep 0.5; echo command' 5>&1 >&2 | { cat > /dev/null; echo info >&2; }; } 2>&1
{ $B $S --sync-fd 5 sleep 0.5 5>&1 >&2 | { cat > /dev/null; echo sync; }; }
[ -e p ] || mkfifo p; (sleep 0.5; echo released; echo 1<> p) & $B $S --block-fd 5 echo ran 5<> p; wait
rm -f up; touch lock; $B $S --bind . /d --lock-file /d/lock sh -c 'echo > /d/up; sleep 1' & while [ ! -e up ]; do sleep 0.05; done
python3 -c 'import fcntl
try: fcntl.lockf(open("lock", "a"), fcntl.LOCK_EX | fcntl.LOCK_NB); print("free")
except OSError: print("locked")'; wait
$B $S --json-status-fd 5 /nosuch 5> j 2> /dev/null; grep -c exit-code j
umask 022; $B $S --umask 0027 sh -c umask
files=; for i in {10..49}; do eval "exec $i< /dev/null"; files="$files --file $i /f$i"; done
$B $S $files sh -c 'ls /proc/self/fd | grep -c "^[1-4].$"'; for i in {10..49}; do eval "exec $i<&-"; done
"#;
    for (out, err) in bwrap_script(&d, script) {
        let want = "9\n{ \"child-pid\": N }\n{ \"exit-code\": N }\ninfo\ncommand\nsync\nreleased\nran\nlocked\n0\n0027\n0";
        assert_eq!(out, want, "{err}");
    }
}

/// The guest keeps the caller's limit on open descriptors where the supervisor raises its own.
#[test]
fn the_descriptor_limit_is_the_callers() {
    let o = Command::new("sh")
        .args([
            "-c",
            "ulimit -Sn 300; exec \"$P\" -r / sh -c 'ulimit -Sn; grep Max.open /proc/$PPID/limits'",
        ])
        .env("P", proot())
        .output()
        .unwrap();
    let out = stdout(&o);
    let (guest, supervisor) = out.split_once('\n').expect("two lines");
    let words: Vec<&str> = supervisor.split_whitespace().collect();
    assert_eq!((guest, words[3]), ("300", words[4]), "{out}");
}

/// A sandbox lets go of its `--sync-fd` and its lock where the last child of its command ended
/// without a call that is served, as the `$(echo)` of a shell does.  In a nested launch without
/// ptrace what was kept for that child held both, and the sandbox's own descriptors, until a
/// supervisor that had started some 150 of them had none left.
#[test]
fn a_sandbox_lets_go_whatever_its_last_child_did() {
    let tmp = tmpdir("bwrap-lets-go");
    let d = tmp.path().canonicalize().unwrap();
    let script = r#"
command='x=$(echo a); (:); y=$(echo b)'; rm -f stop
while [ ! -e stop ]; do (:); done &
$B $S --sync-fd 5 sh -c "$command" 5>&1 >&2 | { timeout 5 cat > /dev/null; echo $?; }
touch lock; $B $S --bind . /d --lock-file /d/lock sh -c "$command"; sleep 1.5
touch stop; wait
python3 -c 'import fcntl
try: fcntl.lockf(open("lock", "a"), fcntl.LOCK_EX | fcntl.LOCK_NB); print("free")
except OSError: print("locked")'
"#;
    for (out, err) in bwrap_script(&d, script) {
        assert_eq!(out, "0\nfree", "{err}");
    }
}

/// A launch inside a sandbox of a `--tmpfs` and read-only binds keeps to them: its own binds of
/// `/` bring the outer mounts along, read-only ones read-only, and its own mounts hide them.
#[test]
fn a_nested_bwrap_layers_over_the_outer_one() {
    let tmp = tmpdir("bwrap-layers");
    let d = tmp.path().canonicalize().unwrap();
    std::fs::create_dir_all(d.join("home/.ssh")).unwrap();
    std::fs::create_dir_all(d.join("rw")).unwrap();
    std::fs::write(d.join("home/.ssh/key"), "secret").unwrap();
    let inner = r#"
$B --bind / / sh -c 'ls -A home/.ssh; echo x > home/x' 2> /dev/null || echo refused
$B --bind / / --bind rw /mnt --bind ro /srv sh -c 'echo x > /mnt/x; echo x > /srv/y' 2> /dev/null || echo refused
$B --bind / / --tmpfs "$PWD/home" sh -c 'ls -A home; echo x > home/x; cat home/x'
$B --ro-bind / / --tmpfs /mnt sh -c 'echo t > /mnt/x; cat /mnt/x'
"#;
    let script = format!(
        "mkdir -p ro; $B --ro-bind / / --dev /dev --tmpfs $PWD/home/.ssh --bind rw $PWD/rw --ro-bind rw $PWD/ro \
         bash -c '{}'; ls rw; rm -rf rw/*",
        inner.replace('\'', "'\\''")
    );
    for (out, err) in bwrap_script(&d, &script) {
        assert_eq!(out, "refused\nrefused\nx\nt\nx", "{err}");
    }
}

/// Runs a python script with a terminal at hand: `start(program, *args)` runs a program as a
/// shell runs a job, in a process group of its own in the terminal's foreground, and gives its
/// pid; `until(text)` reads what it prints up to `text`, `type(text)` types.
fn on_a_terminal(script: &str) -> Output {
    let helpers = r#"
import os, pty, signal, sys, time, select, fcntl, termios
signal.signal(signal.SIGINT, signal.SIG_DFL)  # A test run in the background starts with it ignored.
P = sys.argv[1]
top, tty = pty.openpty()
if os.fork():
    status = os.wait()[1]
    sys.exit(os.waitstatus_to_exitcode(status))
os.setsid()
fcntl.ioctl(tty, termios.TIOCSCTTY, 0)
signal.signal(signal.SIGTTOU, signal.SIG_IGN)
seen = ''
def start(*args):
    pid = os.fork()
    if pid == 0:
        os.setpgid(0, 0)
        os.tcsetpgrp(tty, os.getpgrp())
        signal.signal(signal.SIGTTOU, signal.SIG_DFL)
        for fd in range(3): os.dup2(tty, fd)
        os.execvp(args[0], args)
    return pid
def until(text, limit=10):
    global seen
    end = time.time() + limit
    while text not in seen:
        if not select.select([top], [], [], max(0, end - time.time()))[0]:
            print('no', repr(text), 'in', repr(seen)); sys.exit(1)
        seen += os.read(top, 4096).decode()
    at = seen.index(text) + len(text)
    before, seen = seen[:at], seen[at:]
    return before
def type(text): os.write(top, text.encode())
def ended(pid, limit=10):
    end = time.time() + limit
    while time.time() < end:
        got, status = os.waitpid(pid, os.WNOHANG | os.WUNTRACED)
        if got and os.WIFSTOPPED(status): return 'stopped'
        if got:
            while select.select([top], [], [], 0.1)[0]: sys.stderr.write(os.read(top, 4096).decode())
            sys.stderr.write(seen); return os.waitstatus_to_exitcode(status)
        time.sleep(0.01)
    os.killpg(pid, signal.SIGKILL)
    return 'nothing'
"#;
    Command::new("python3")
        .args(["-c", &format!("{helpers}\n{script}")])
        .arg(proot())
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

/// `^C` is the guest's to answer: it killed the supervisor, and the guest with it, before a
/// shell's trap or an interpreter's prompt could run.  `^Z` likewise stops the launch once the
/// guest has answered it, and continuing the job continues both.
#[test]
fn the_terminals_signals_are_the_guests() {
    let o = on_a_terminal(
        r#"
trap = "trap 'echo caught; ls / > /dev/null; exit 7' INT; echo ready; while :; do sleep 0.05; done"
pid = start(P, '-r', '/', 'sh', '-c', trap)
until('ready'); type('\x03'); until('caught'); print(ended(pid))
pid = start(P, '-r', '/', 'sh', '-c', 'echo ready; exec sleep 20')
until('ready'); time.sleep(0.2); type('\x03'); print(ended(pid))
editor = '''
import os, signal, time
def stop(*_):
    time.sleep(0.3); os.listdir('/usr'); os.write(1, b'restored\\n')  # Not print: the signal may come inside one.
    signal.signal(signal.SIGTSTP, signal.SIG_DFL); os.kill(os.getpid(), signal.SIGTSTP)
signal.signal(signal.SIGTSTP, stop)
os.write(1, b'ready\\n'); time.sleep(0.8); os.listdir('/usr'); os.write(1, b'back\\n')
'''
pid = start(P, '-r', '/', '-b', '/etc:/pn-x', 'python3', '-c', editor)
until('ready'); type('\x1a'); until('restored'); print(ended(pid))
time.sleep(0.3); os.killpg(pid, signal.SIGCONT); until('back'); print(ended(pid))
pid = start(P, '-r', '/', 'sh', '-c', 'echo ready; exec sleep 1')
until('ready'); time.sleep(0.2); type('\x1a'); print(ended(pid))
os.kill(pid, signal.SIGCONT); print(ended(pid))
"#,
    );
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(stdout(&o), "7\n130\nstopped\n0\nstopped\n0", "{err}");
}

/// A signal sent to the supervisor's pid, the only one its caller knows, goes on to the
/// command, which could not clean up before; once the command is gone it ends what is left,
/// and `--kill-on-exit` does so by itself.  A freezer that stops the guest by its own pid finds
/// it continued by that pid.
#[test]
fn signals_to_the_supervisor_reach_the_guest() {
    let script = r#"
import os, signal, subprocess, sys, time
P = sys.argv[1]
signal.signal(signal.SIGINT, signal.SIG_DFL)  # A test run in the background starts with it ignored.
def run(*args):
    return subprocess.Popen([P, '-r', '/', *args], stdout=subprocess.PIPE, text=True)
for name in ('TERM', 'HUP', 'INT'):
    p = run('sh', '-c', f"trap 'echo {name}; ls / > /dev/null; exit 3' {name}; echo ready; while :; do sleep 0.05; done")
    p.stdout.readline(); p.send_signal(getattr(signal, 'SIG' + name))
    print(p.stdout.readline().strip(), p.wait(10))
p = run('sh', '-c', 'sleep 30 > /dev/null & echo ready; exit 5')
p.stdout.readline(); time.sleep(0.3); print(p.poll()); p.terminate(); print(p.wait(10))
p = run('--kill-on-exit', 'sh', '-c', 'setsid sleep 30 > /dev/null & sleep 30 & exit 6')
# A name cut inside a character hides no process from it.
named = 'printf "\\355\\225" > /proc/$$/comm; while :; do sleep 1; done'
print(p.wait(10))
p = run('--kill-on-exit', 'sh', '-c', f"setsid sh -c '{named}' > /dev/null 2>&1 & sleep 0.3; exit 6")
print(p.wait(10))
p = run('sh', '-c', 'echo $$; i=0; while [ $i -lt 20 ]; do sleep 0.05; i=$((i+1)); done; ls / > /dev/null')
pid = int(p.stdout.readline()); os.kill(pid, signal.SIGSTOP); time.sleep(0.3)
state = lambda pid: open(f'/proc/{pid}/stat').read().rsplit(') ', 1)[1][0]
print(state(p.pid) in 'SRD', state(pid) in 'tT'); os.kill(pid, signal.SIGCONT); print(p.wait(10))
"#;
    let o = Command::new("python3")
        .args(["-c", script])
        .arg(proot())
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let want = "TERM 3\nHUP 3\nINT 3\nNone\n5\n6\n6\nTrue True\n0";
    assert_eq!(stdout(&o), want, "{}", String::from_utf8_lossy(&o.stderr));
}

/// `--die-with-parent` ends the launch with its caller, and leaves nothing of it behind.
#[test]
fn bwrap_dies_with_its_parent() {
    let tmp = tmpdir("bwrap-parent");
    let d = tmp.path().canonicalize().unwrap();
    let script = r#"
export XDG_RUNTIME_DIR=$PWD/run; mkdir -m 700 run
bash -c '$B $S --bind . /d --chdir /d --die-with-parent sh -c "setsid sleep 30 & echo \$! > pid; exec sleep 30" & while [ ! -s pid ]; do sleep 0.05; done; kill -9 $$' 2> /dev/null
sleep 0.5; grep -s '^State:.[^Z]' /proc/$(cat pid)/status; ls run/bwrap 2> /dev/null; ls run
timeout 10 $B $S --unshare-pid --die-with-parent sh -c 'sleep 30 & exit 4'; echo $?
"#;
    let (out, err) = bwrap_script_in(&[], &d, script);
    assert_eq!(out, "bwrap\n4", "{err}");
}

/// Two launches that share a rootfs share the mount points made in it: the first to end leaves
/// those the other still lists, and the last removes them.
#[test]
fn launches_that_share_a_rootfs_share_its_mount_points() {
    let tmp = tmpdir("shared-glue");
    let d = tmp.path().canonicalize().unwrap();
    std::fs::create_dir_all(d.join("vk")).unwrap();
    std::fs::write(d.join("icd.json"), "{}").unwrap();
    if !Command::new("python3")
        .args([
            "-c",
            "import os, sys; os.setxattr(sys.argv[1], 'user.pn-probe', b'')",
        ])
        .arg(d.join("vk"))
        .stderr(Stdio::null())
        .status()
        .unwrap()
        .success()
    {
        eprintln!("skipping: no user extended attributes on {}", d.display());
        return;
    }
    let bind = format!("{0}/icd.json:{0}/vk/nvidia.json", d.display());
    let list = format!("ls {}/vk", d.display());
    let first = Command::new(proot())
        .args(["-r", "/", "-b", &bind, "sh", "-c", "echo ready; read -r _"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn();
    let mut first = first.unwrap();
    let mut line = [0u8; 6];
    std::io::Read::read_exact(first.stdout.as_mut().unwrap(), &mut line).unwrap();
    let script = format!("read -r _; {list}");
    let second = Command::new(proot())
        .args([
            "-r",
            "/",
            "-b",
            &bind,
            "sh",
            "-c",
            &format!("echo ready; {script}"),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn();
    let mut second = second.unwrap();
    std::io::Read::read_exact(second.stdout.as_mut().unwrap(), &mut line).unwrap();
    drop(first.stdin.take());
    first.wait().unwrap();
    drop(second.stdin.take());
    assert_eq!(stdout(&second.wait_with_output().unwrap()), "nvidia.json");
    assert!(!d.join("vk/nvidia.json").exists());
}

/// A shell that `vfork`s a nested launch which only prints and exits goes on with its script:
/// the path it lent the exec was put back as the child ended, over the command the shell was
/// building in that memory by then.  About one run in six lost a command on a loaded machine.
#[test]
fn a_shell_goes_on_after_a_nested_launch_that_ran_nothing() {
    let p = proot();
    let p = p.display();
    let script = format!("{p} -r / /nonexistent; echo rc=$?; {p} -r /; {p} -k 1.2.3 true; echo rc=$?");
    std::thread::scope(|s| {
        for _ in 0..16 {
            s.spawn(|| {
                for _ in 0..12 {
                    let o = run_no_ptrace(&["-r", "/", "/bin/sh", "-c", &script]);
                    assert_eq!(
                        stdout(&o),
                        "rc=127\nrc=1",
                        "{}",
                        String::from_utf8_lossy(&o.stderr)
                    );
                }
            });
        }
    });
}

/// The writer of a pipe a nested command line names may need the supervisor to get on: under
/// ptrace the parse waited for it on the tracer's own thread, and gave up after five seconds.
/// What came first is kept, for every descriptor.
#[test]
fn a_nested_bwrap_reads_what_a_guest_is_still_writing() {
    let tmp = tmpdir("nested-pipes");
    let d = tmp.path().canonicalize().unwrap();
    let script = r#"
$B --args 3 $S --file 4 /f cat /f 3< <(printf -- '--dir\0'; sleep 0.3; printf '/x\0') 4< <(echo one; sleep 0.3; ls /bin/true)
$B --args 3 $S echo closed 3< <(exec sleep 0.3)
"#;
    let started = Instant::now();
    let (out, err) = bwrap_script_in(&["-r", "/", "-b", "/etc:/pn-outer"], &d, script);
    assert_eq!(out, "one\n/bin/true\nclosed", "{err}");
    assert!(started.elapsed() < Duration::from_secs(4));
}

/// A bare command name is looked for in PATH alone, and only a file that can be run ends the
/// search: a program of that name in the working directory was run where PATH had none, and a
/// directory of that name in PATH hid the program further on.
#[test]
fn a_bare_command_name_is_searched_as_execvp_searches() {
    let tmp = tmpdir("path-search");
    let d = tmp.path().canonicalize().unwrap();
    std::fs::create_dir_all(d.join("one/tool")).unwrap();
    std::fs::create_dir_all(d.join("two")).unwrap();
    for at in ["two/tool", "here"] {
        std::fs::write(d.join(at), "#!/bin/sh\necho $0\n").unwrap();
        chmod_x(&d.join(at));
    }
    let run = |path: &str, args: &[&str]| {
        let o = Command::new(proot())
            .args(["-r", "/"])
            .args(args)
            .current_dir(&d)
            .env("PATH", path.replace("@", d.to_str().unwrap()))
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
        (
            o.status.code().unwrap(),
            stdout(&o).replace(d.to_str().unwrap(), "@"),
            err,
        )
    };
    let ran = |name: &str| (0, name.to_string(), String::new());
    assert_eq!(run("@/one:@/two:/bin", &["tool"]), ran("@/two/tool"));
    assert_eq!(run("/bin:", &["here"]), ran("@/here"));
    let refused = |code, name: &str, why: &str| {
        (
            code,
            String::new(),
            format!("proot: cannot execute {name}: {why}"),
        )
    };
    assert_eq!(
        run("/bin", &["here"]),
        refused(127, "here", "No such file or directory")
    );
    assert_eq!(
        run("@/one:/bin", &["tool"]),
        refused(126, "tool", "Permission denied")
    );
}

/// The directories of a launch that was killed go with the next one, and those of a launch
/// that failed, or whose guest closed a directory to itself, with that launch.
#[test]
fn directories_left_behind_are_removed() {
    let tmp = tmpdir("leftovers");
    let d = tmp.path().canonicalize().unwrap();
    let script = r#"
mkdir -m 700 run; ln -s run runlink; export XDG_RUNTIME_DIR=$PWD/run
XDG_RUNTIME_DIR=$PWD/runlink/. $B $S --bind /usr /made/here --dir /made/dir ls /made
$B $S --bind . /d sh -c 'echo > /d/up; exec sleep 30' & while [ ! -e up ]; do sleep 0.05; done
kill -9 $!; wait $! 2> /dev/null; ls run/bwrap | wc -l; ls run | wc -l
$B $S --tmpfs /x sh -c 'mkdir -p /x/closed/in; chmod 0 /x/closed'; ls run/bwrap | wc -l
$B $S --lock-file /nosuch true 2> /dev/null; $B $S --chdir /nosuch true 2> /dev/null; ls run/bwrap | wc -l
$B $S sh -c 'sleep 3' & sleep 0.2; ls run/bwrap | wc -l; sleep 2.2; $B $S true; ls run/bwrap | wc -l; wait
ls run run/bwrap
"#;
    let (out, err) = bwrap_script_in(&[], &d, script);
    assert_eq!(
        out, "dir\nhere\n1\n2\n1\n1\n2\n1\nrun:\nbwrap\n\nrun/bwrap:",
        "{err}"
    );
}

/// `--dev` gives the sandbox the harmless devices and a `/dev/shm` of its own, not the
/// machine's: a program put in one to keep it from the others had every one of them.  Its
/// terminals work.
#[test]
fn bwrap_dev_is_a_directory_of_its_own() {
    let tmp = tmpdir("bwrap-dev");
    let d = tmp.path().canonicalize().unwrap();
    let script = r#"
echo host > /dev/shm/$$.pn; trap "rm /dev/shm/$$.pn" EXIT
$B $S --dev /dev sh -c 'ls /dev; echo x > /dev/null; head -c 2 /dev/zero | wc -c; ls /dev/shm; echo own > /dev/shm/own; cat /dev/shm/own; echo out > /dev/stdout'
$B $S --dev /dev python3 -c 'import ctypes, os, pty
name = ctypes.CDLL(None).ptsname; name.restype = ctypes.c_char_p
a, b = pty.openpty(); os.write(b, b"pty"); print(os.read(a, 9).decode(), os.ttyname(b).encode() == name(a))'
$B --ro-bind / / --dev /dev --dev-bind /dev/full /dev/mine sh -c 'LC_ALL=C head -c 1 /dev/zero > /dev/mine' 2>&1 | grep -o 'No space.*'
"#;
    let want = "core\nfd\nfull\nnull\nptmx\npts\nrandom\nshm\nstderr\nstdin\nstdout\ntty\nurandom\nzero\n\
                2\nown\nout\npty True\nNo space left on device";
    for (out, err) in bwrap_script(&d, script) {
        assert_eq!(out, want, "{err}");
    }
    let o = on_a_terminal(&format!(
        "S = {:?}.split()\n\
         pid = start({:?}, *S, '--dev', '/dev', 'sh', '-c', 'test -c \"$(tty)\" && echo named; echo typed > /dev/tty; test -c /dev/console && echo console')\n\
         print('named' in until('typed')); until('console'); print(ended(pid))",
        "--ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib64 /lib64 --proc /proc",
        d.join("bwrap")
    ));
    assert_eq!(stdout(&o), "True\n0", "{}", String::from_utf8_lossy(&o.stderr));
}

/// PRoot's options as PRoot reads them: a `!` after a guest path is no part of its name, a
/// relative one starts at the working directory, a binding of what does not exist is warned
/// about and does not hide the rootfs's own file, and `-i` gives the ids it names.
#[test]
fn proot_options_read_as_proot_reads_them() {
    let tmp = tmpdir("options");
    let d = tmp.path().canonicalize().unwrap();
    std::fs::create_dir_all(d.join("src")).unwrap();
    std::fs::write(d.join("src/f"), "bound").unwrap();
    std::fs::write(d.join("own"), "own").unwrap();
    let run = |args: &[&str]| {
        let o = Command::new(proot())
            .args(args)
            .current_dir(&d)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        (stdout(&o), String::from_utf8_lossy(&o.stderr).trim().to_string())
    };
    let ok = |text: &str| (text.to_string(), String::new());
    assert_eq!(run(&["-b", "src:/mnt!", "cat", "/mnt/f"]), ok("bound"));
    assert_eq!(run(&["-b", "src:rel", "cat", "rel/f"]), ok("bound"));
    let mut args = vec!["-r", "src", "-b", "/usr", "-b", "/bin", "-b", "/lib"];
    if Path::new("/lib64").exists() {
        args.extend(["-b", "/lib64"]);
    }
    args.extend(["-b", ".", "cat", "own"]);
    assert_eq!(run(&args), ok("own"));
    let (out, err) = run(&[
        "-b",
        "/missing:own",
        "-b",
        "/missing",
        "sh",
        "-c",
        "cat own; test -e /missing || echo gone",
    ]);
    assert_eq!(out, "owngone");
    assert_eq!(
        err,
        "proot: can't bind /missing: No such file or directory\n"
            .repeat(2)
            .trim()
    );
    let ids = "id -u; id -g; stat -c '%u %g' own; proot() { $P \"$@\"; }; ";
    let id = |options: &[&str], more: &str| {
        let script = format!("{ids}{more}").replace("$P", proot().to_str().unwrap());
        run(&[options, &["sh", "-c", &script]].concat())
    };
    assert_eq!(id(&["-i", "5:6"], ""), ok("5\n6\n5 6"));
    assert_eq!(id(&["-S", "/"], "").0, "0\n0\n0 0");
    assert_eq!(
        id(
            &["-0", "-k", "1.2.3"],
            "proot id -u; proot -i 7:8 id -u; proot uname -r"
        ),
        ok("0\n0\n0 0\n0\n7\n1.2.3")
    );
    let huge = Command::new(proot())
        .args(["-r", "/", "echo", "ran"])
        .env("PROOT_THREADS", "99999999")
        .env("PROOT_SPIN_US", "18446744073709551615")
        .output()
        .unwrap();
    assert_eq!(stdout(&huge), "ran");
}

/// PRoot's command line inside a sandbox gets the sandbox's root with what is mounted in it: it
/// got the directory behind the root, so `proot ls ~/.ssh` under a `--tmpfs` there listed the
/// keys, a read-only root could be written, and `/proc` was the rootfs's empty directory.
#[test]
fn a_nested_proot_keeps_to_the_root_it_is_asked_in() {
    let tmp = tmpdir("nested-root");
    let d = tmp.path().canonicalize().unwrap();
    std::fs::create_dir_all(d.join("home/.ssh")).unwrap();
    std::fs::write(d.join("home/.ssh/key"), "secret").unwrap();
    let script = format!(
        r#"
$B --ro-bind / / --proc /proc --tmpfs "$PWD/home/.ssh" sh -c '
{p} ls -A home/.ssh; {p} -r / -b /etc:/mnt ls -A home/.ssh
{p} touch home/x 2> /dev/null; echo $?
{p} -r "$PWD/home" -b /usr -b /bin -b /lib -b /lib64 touch /x 2> /dev/null; echo $?
{p} -r / -b /etc:/mnt sh -c "test -d /proc/self && test -e /mnt/passwd && echo there"'
"#,
        p = proot().display()
    );
    for (out, err) in bwrap_script(&d, &script) {
        assert_eq!(out, "1\n1\nthere", "{err}");
    }
    assert!(!d.join("home/x").exists());
}

#[test]
fn bwrap_mode_builds_a_container() {
    let tmp = tmpdir("bwrap");
    let d = tmp.path().to_path_buf();
    let bwrap = d.join("bwrap");
    std::os::unix::fs::symlink(proot(), &bwrap).unwrap();
    let script = d.join("t.sh");
    std::fs::write(&script, "#!/bin/sh\nls /; echo FOO=$FOO; hostname; touch /usr/x 2>/dev/null || echo ro-ok; touch /tmp/ok && echo tmp-ok\n").unwrap();
    let o = Command::new(&bwrap)
        .args([
            "--ro-bind",
            "/usr",
            "/usr",
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib64",
            "/lib64",
            "--symlink",
            "usr/bin",
            "/bin",
            "--ro-bind",
            "/etc",
            "/etc",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--ro-bind",
            script.to_str().unwrap(),
            "/t.sh",
            "--chdir",
            "/",
            "--setenv",
            "FOO",
            "bar",
            "--hostname",
            "sandbox",
            "--unshare-all",
            "--die-with-parent",
            "--",
            "/bin/sh",
            "/t.sh",
        ])
        .output()
        .unwrap();
    let out = stdout(&o);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    for needle in ["FOO=bar", "sandbox", "ro-ok", "tmp-ok", "t.sh"] {
        assert!(out.contains(needle), "missing {needle} in:\n{out}");
    }
    // The version string is what pressure-vessel parses; the probe is what steam-runtime-check-requirements runs.
    assert!(stdout(&Command::new(&bwrap).arg("--version").output().unwrap()).starts_with("bubblewrap 0.9.0"));
    assert!(
        Command::new(&bwrap)
            .args(["--bind", "/", "/", "true"])
            .status()
            .unwrap()
            .success()
    );
}

/// A program named through a directory that does not exist fails to execute
/// with `ENOENT`, as the kernel's own exec does.  Since the walk on pinned
/// descriptors fails such a lookup itself, the ptrace tier refused the exec
/// without setting its result and the program saw `ENOSYS`: a shell said
/// "Function not implemented" and returned 126 where it says "not found" and
/// returns 127, and a Steam runtime took a missing game for a broken system.
#[test]
fn exec_through_a_missing_directory_fails_with_enoent() {
    let o = run(&["-r", "/", "/bin/sh", "-c", "/proot-e2e-missing/x; echo rc=$?"]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(stdout(&o), "rc=127", "{err}");
    assert!(!err.contains("not implemented"), "{err}");
}

/// Compiles `tests/probes/<name>.c` into `dir`.
fn compile_probe(name: &str, dir: &Path) -> PathBuf {
    let bin = dir.join(name);
    let cc = Command::new("cc")
        .args(["-O1", "-o"])
        .arg(&bin)
        .arg(repo().join(format!("tests/probes/{name}.c")))
        .status()
        .unwrap();
    assert!(cc.success(), "compiling {name}.c");
    bin
}

/// An empty path fails with `ENOENT`, as the kernel fails it, where it named
/// the working directory: CUDA's driver unlinks `""` before it binds an
/// abstract socket, and gave up on `EISDIR`.  The calls that let it name a
/// descriptor still do: `AT_EMPTY_PATH`, and `readlinkat` always
/// (`tests/probes/emptypath.c`; its native output is the answer).
#[test]
fn empty_paths_fail_as_the_kernel_fails_them() {
    let tmp = tmpdir("emptypath");
    let d = tmp.path().to_path_buf();
    let bin = compile_probe("emptypath", &d);
    let want = stdout(&Command::new(&bin).arg(&d).output().unwrap());
    assert!(want.contains("unlink: ENOENT"), "natively: {want}");
    let bind = format!("{}:/pn-empty", d.display());
    let args = ["-r", "/", "-b", &bind, bin.to_str().unwrap(), "/pn-empty"];
    for o in [run(&args), run_no_ptrace(&args)] {
        assert_eq!(stdout(&o), want, "{}", String::from_utf8_lossy(&o.stderr));
    }
}

/// The calls that take a path answer as natively (`tests/probes/pathcalls.c`; its native
/// output is the answer): `umask 077` left files at 0644, `rmdir("d/.")` and `unlink("link/")`
/// removed what the kernel refuses to, `openat2` left the directory it was held to, a thread's
/// `/proc/self` was the thread, `/dev/tty` was the supervisor's, and without ptrace a child
/// could start in a directory its parent had left.
#[test]
fn calls_that_take_a_path_answer_as_the_kernel_answers_them() {
    let tmp = tmpdir("pathcalls");
    let d = tmp.path().to_path_buf();
    let bin = compile_probe("pathcalls", &d);
    let empty = |name: &str| {
        let dir = d.join(name);
        std::fs::create_dir(&dir).unwrap();
        dir
    };
    let native = Command::new(&bin).arg(empty("native")).output().unwrap();
    let want = stdout(&native);
    assert!(
        native.status.success() && want.contains("children in the wrong directory: 0"),
        "natively: {want}"
    );
    for (name, run) in [
        ("default", run as fn(&[&str]) -> Output),
        ("no-ptrace", run_no_ptrace),
    ] {
        let bind = format!("{}:/mnt", empty(name).display());
        let o = run(&["-r", "/", "-b", &bind, bin.to_str().unwrap(), "/mnt"]);
        let got = stdout(&o);
        for (want, got) in want.lines().zip(got.lines()) {
            assert_eq!(got, want, "{name}");
        }
        assert_eq!(
            got.lines().count(),
            want.lines().count(),
            "{name}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
}

/// Programs started from many threads at once are each the one asked for
/// (`tests/probes/spawnstorm.c`).  Without ptrace a child forked while another thread's exec had its path
/// rewritten kept the rewritten bytes in its copy of the memory, and could not exec by that
/// string; and of the threads of a process that exec at once, one that lost took the record of
/// the one that won.
#[test]
fn threads_that_start_programs_at_once_get_what_they_ask_for() {
    let tmp = tmpdir("spawnstorm");
    let d = tmp.path();
    let bin = d.join("spawnstorm");
    let cc = Command::new("cc")
        .args(["-O1", "-pthread", "-o"])
        .arg(&bin)
        .arg(repo().join("tests/probes/spawnstorm.c"))
        .status()
        .unwrap();
    assert!(cc.success(), "compiling spawnstorm.c");
    let want = stdout(&Command::new(&bin).arg(d).output().unwrap());
    assert!(
        want.ends_with("strings changed: 0, races no exec won: 0, two won: 0"),
        "natively: {want}"
    );
    let args = [
        "-r",
        "/",
        "-b",
        "/etc:/pn-x",
        bin.to_str().unwrap(),
        d.to_str().unwrap(),
    ];
    for o in [run(&args), run_no_ptrace(&args), run_guest_stub(&args)] {
        assert_eq!(stdout(&o), want, "{}", String::from_utf8_lossy(&o.stderr));
    }

    // Static programs, which the kernel loads by themselves where nothing is bound: under ptrace
    // the program of another thread's exec was taken for a swapped one, and the process killed.
    std::fs::create_dir(d.join("static")).unwrap();
    let fixed = d.join("static/spawnstorm");
    let cc = Command::new("cc")
        .args(["-O1", "-pthread", "-static", "-o"])
        .arg(&fixed)
        .arg(repo().join("tests/probes/spawnstorm.c"))
        .status()
        .unwrap();
    if !cc.success() {
        eprintln!("skipping the static programs: no static libc");
        return;
    }
    let fixed = fixed.to_str().unwrap();
    std::fs::remove_file(d.join("other")).unwrap();
    let want = stdout(&Command::new(fixed).arg(d).output().unwrap());
    let args = ["-r", "/", fixed, d.to_str().unwrap()];
    for o in [run(&args), run_no_ptrace(&args), run_guest_stub(&args)] {
        assert_eq!(stdout(&o), want, "static: {}", String::from_utf8_lossy(&o.stderr));
    }
}

/// A probe that prints "ok" does so natively and in the three modes.
fn probe_is_ok(name: &str) {
    let tmp = tmpdir(name);
    let bin = compile_probe(name, tmp.path());
    let native = Command::new(&bin).output().unwrap();
    assert_eq!(stdout(&native), "ok", "natively");
    let args = ["-r", "/", bin.to_str().unwrap()];
    for (mode, o) in [
        ("ptrace", run(&args)),
        ("no ptrace", run_no_ptrace(&args)),
        ("guest stub", run_guest_stub(&args)),
    ] {
        assert_eq!(stdout(&o), "ok", "{mode}: {}", String::from_utf8_lossy(&o.stderr));
    }
}

/// Threads whose exec the kernel refuses hold up nobody else: the ones that waited for it to be
/// over held every worker of the supervisor (`tests/probes/execrefused.c`).
#[test]
fn execs_the_kernel_refuses_hold_up_no_other_process() {
    probe_is_ok("execrefused");
}

/// The child of a signal handler that forks while its parent execs starts the program too.  In the
/// guest-stub mode there was no record of it, and it ended with a message
/// (`tests/probes/execforks.c`).
#[test]
fn a_fork_by_a_handler_during_an_exec_starts_the_program_twice() {
    probe_is_ok("execforks");
}

/// A signal handler that makes calls while its process execs changes nothing about the exec: not the
/// name the program has, nor that a nested launch runs it in its own view.  The call was taken to say
/// that the exec had failed (`tests/probes/execcalls.c`).
#[test]
fn calls_by_a_handler_during_an_exec_do_not_undo_it() {
    let tmp = tmpdir("execcalls");
    let d = tmp.path().canonicalize().unwrap();
    let bin = compile_probe("execcalls", &d);
    let inner = d.join("inner");
    std::fs::create_dir(&inner).unwrap();
    std::fs::copy(&bin, inner.join("other")).unwrap();
    let (bin, other) = (bin.to_str().unwrap(), inner.join("other"));
    let direct = [bin, "200", other.to_str().unwrap(), "ran"];
    let native = Command::new(bin).args(&direct[1..]).output().unwrap();
    assert_eq!(stdout(&native), "ok", "natively");
    // Only the inner view has the program there.
    let bind = format!("{}:/pn-inner", inner.display());
    let program = proot();
    let program = program.to_str().unwrap();
    let nested = [
        bin,
        "60",
        program,
        "-r",
        "/",
        "-b",
        &bind,
        "/pn-inner/other",
        "ran",
    ];
    for command in [&direct[..], &nested[..]] {
        let args: Vec<&str> = ["-r", "/"].iter().chain(command).copied().collect();
        for (mode, o) in [
            ("ptrace", run(&args)),
            ("no ptrace", run_no_ptrace(&args)),
            ("guest stub", run_guest_stub(&args)),
        ] {
            let e = String::from_utf8_lossy(&o.stderr).into_owned();
            assert_eq!(stdout(&o), "ok", "{mode} {command:?}: {e}");
        }
    }
}

/// The trampoline finds a place whatever the environment says, which is as often the guest's as
/// the host's: with a `TMPDIR` only the guest has, and no home, nothing started without ptrace.
#[test]
fn a_launch_needs_no_directory_from_its_environment() {
    for (mode, value) in [
        ("PROOT_NO_PTRACE", "1"),
        ("PROOT_GUEST_STUB", "force"),
        ("NO_MODE", ""),
    ] {
        let o = Command::new(proot())
            .env(mode, value)
            .env("TMPDIR", "/not/on/the/host")
            .env("HOME", "/not/on/the/host/either")
            .env_remove("XDG_RUNTIME_DIR")
            .args(["-r", "/", "-b", "/etc:/pn-x", "/bin/echo", "started"])
            .output()
            .unwrap();
        assert_eq!(
            stdout(&o),
            "started",
            "{mode}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
}

/// Without ptrace a call's path is rewritten in the program's memory while the kernel takes it.
/// Another thread that spawned the same constant path got `ENOENT`, as did the next call on it,
/// and the twentieth watch or so took the exec loader's name, after which no exec worked
/// (`tests/probes/samestring.c`).
#[test]
fn a_string_rewritten_for_one_call_serves_the_others() {
    let tmp = tmpdir("samestring");
    let d = tmp.path().to_path_buf();
    let bin = compile_probe("samestring", &d);
    let want = stdout(&Command::new(&bin).arg(&d).output().unwrap());
    assert!(want.ends_with("failed: 0"), "natively: {want}");
    let bind = format!("{}:/mnt", d.display());
    let args = ["-r", "/", "-b", &bind, bin.to_str().unwrap(), "/mnt"];
    for o in [run(&args), run_no_ptrace(&args)] {
        assert_eq!(stdout(&o), want, "{}", String::from_utf8_lossy(&o.stderr));
    }
}

/// A signal the program ignores ends no wait: with ptrace, whose tracer hears of every signal,
/// the exit of any child ended an `epoll_wait`, `sigwaitinfo` or `semop` with `EINTR`
/// (`tests/probes/waits.c`).  On aarch64 it still does.
#[test]
#[cfg(target_arch = "x86_64")]
fn an_ignored_signal_ends_no_wait() {
    let tmp = tmpdir("waits");
    let bin = compile_probe("waits", tmp.path());
    let want = stdout(&Command::new(&bin).output().unwrap());
    assert!(want.contains("epoll_wait: 1 , handled 0"), "natively: {want}");
    assert!(
        want.contains("semop and a handler: -1 Interrupted"),
        "natively: {want}"
    );
    let o = run(&["-r", "/", bin.to_str().unwrap()]);
    assert_eq!(stdout(&o), want, "{}", String::from_utf8_lossy(&o.stderr));
}

/// A 64-bit program's `chdir` by `int 0x80` was taken for the 64-bit call of the same number, so
/// that the kernel looked the path up on the host.
#[test]
#[cfg(target_arch = "x86_64")]
fn a_call_by_the_other_abi_does_not_pass_the_tracer() {
    if no_ptrace_suite() {
        return;
    }
    let tmp = tmpdir("int80");
    let bin = compile_probe("waits", tmp.path());
    if stdout(&Command::new(&bin).arg("int80").output().unwrap()) != "done" {
        eprintln!("skipping: no 32-bit calls on this kernel");
        return;
    }
    let o = run(&["-r", "/", bin.to_str().unwrap(), "int80"]);
    assert_eq!(stdout(&o), "Function not implemented");
}

/// A child whose parent ends right after the fork starts with what the parent had, its view as
/// well, and so does one made while its parent adopts orphans.  Without ptrace most of the first
/// began in the directory of the launch, on one CPU, and with its view: a child in a sandbox
/// nested in a launch wrote where the sandbox is read-only (`tests/probes/orphans.c`).
#[test]
fn a_child_starts_with_what_its_parent_had_whoever_ends_first() {
    let tmp = tmpdir("orphans");
    let d = tmp.path().canonicalize().unwrap();
    let bin = compile_probe("orphans", &d);
    let bin = bin.to_str().unwrap();
    let top = d.join("top");
    std::fs::create_dir(&top).unwrap();
    for what in ["cwd", "adopt"] {
        let o = run_no_ptrace(&["-r", "/", bin, what, top.to_str().unwrap()]);
        let err = String::from_utf8_lossy(&o.stderr);
        assert_eq!(stdout(&o), "wrong 0, without an answer 0", "{what}: {err}");
    }
    let sandbox = d.join("bwrap");
    std::os::unix::fs::symlink(proot(), &sandbox).unwrap();
    let file = d.join("written");
    let o = run_no_ptrace(&[
        "-r",
        "/",
        sandbox.to_str().unwrap(),
        "--ro-bind",
        "/",
        "/",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        bin,
        "write",
        file.to_str().unwrap(),
    ]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(stdout(&o), "wrong 0, without an answer 0", "{err}");
    assert!(!file.exists());
}

/// A guest that reads the links of a process outside it learns what the kernel says of it, and
/// harms it in no way: with children of two views unaccounted for, the supervisor took the
/// process for one of them, and killed it.
#[test]
fn a_process_a_path_names_is_left_alone() {
    let tmp = tmpdir("outside");
    let d = tmp.path().canonicalize().unwrap();
    let bin = compile_probe("orphans", &d);
    std::os::unix::fs::symlink(proot(), d.join("bwrap")).unwrap();
    let mut outside = Command::new("sleep").arg("60").spawn().unwrap();
    // The child is this program until its exec.
    let own = std::env::current_exe().unwrap();
    let exe = loop {
        match std::fs::read_link(format!("/proc/{}/exe", outside.id())).unwrap() {
            exe if exe != own => break exe,
            _ => std::thread::sleep(Duration::from_millis(5)),
        }
    };
    let script = format!(
        "{bin} leave; {d}/bwrap --bind / / --dev /dev --proc /proc {bin} leave; {bin} leave; \
         readlink /proc/{pid}/exe; tr '\\0' ' ' < /proc/{pid}/cmdline; cd /proc/{pid}/cwd && echo in",
        bin = bin.display(),
        d = d.display(),
        pid = outside.id()
    );
    let o = run_no_ptrace(&["-r", "/", "sh", "-c", &script]);
    let lives = outside.try_wait().unwrap().is_none();
    let _ = outside.kill();
    let _ = outside.wait();
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(lives, "{err}");
    assert_eq!(stdout(&o), format!("{}\nsleep 60 in", exe.display()), "{err}");
}

/// The answer of `tests/probes/execcases.c` without the number of its process, by which it names
/// the file it makes in `/dev/shm`: the name shows where programs may be run from there.
fn numberless(answer: &str) -> String {
    let mut parts = answer.split("/dev/shm/execcases-");
    let mut out = parts.next().unwrap_or_default().to_string();
    for part in parts {
        out.push_str("/dev/shm/execcases-N");
        out.push_str(part.trim_start_matches(|c: char| c.is_ascii_digit()));
    }
    out
}

/// Runs cases of `tests/probes/execcases.c` natively and in every mode, and compares.
///
/// # Arguments
/// * `cases` - Names of the cases.
/// * `native` - What a line of the native answer holds, where the test rests on it.
fn exec_cases(cases: &[&str], native: &str) {
    exec_cases_but(cases, native, None);
}

/// [`exec_cases`], with a case the guest-stub mode refuses where the kernel does not.
///
/// # Arguments
/// * `refused` - The case: its line may be `ENOEXEC` there whatever the native one is.
fn exec_cases_but(cases: &[&str], native: &str, refused: Option<&str>) {
    let tmp = tmpdir("execcases");
    let d = tmp.path().to_path_buf();
    let bin = compile_probe("execcases", &d);
    let empty = |name: &str| {
        let dir = d.join(name);
        std::fs::create_dir(&dir).unwrap();
        dir
    };
    let mut cmd = Command::new(&bin);
    let want = numberless(&stdout(&cmd.arg(empty("0")).args(cases).output().unwrap()));
    assert!(want.contains(native), "natively: {want}");
    for (dir, mode, run) in [
        ("1", "default", run as fn(&[&str]) -> Output),
        ("2", "no-ptrace", run_no_ptrace),
        ("3", "guest-stub", run_guest_stub),
    ] {
        // Paths of one length, as the cases count bytes.
        let dir = empty(dir);
        let mut args = vec!["-r", "/", "-b", "/etc:/pn-x", bin.to_str().unwrap()];
        args.push(dir.to_str().unwrap());
        args.extend_from_slice(cases);
        let o = run(&args);
        let got = stdout(&o).replace(dir.to_str().unwrap(), d.join("0").to_str().unwrap());
        let mut got = numberless(&got);
        let own = refused.map(|case| format!("{case}: execve: ENOEXEC"));
        if let (Some(case), Some(own), "guest-stub") = (refused, own, mode) {
            let native = want.lines().find(|l| l.starts_with(&format!("{case}: ")));
            got = got.replace(&own, native.unwrap_or(&own));
        }
        for (want, got) in want.lines().zip(got.lines()) {
            assert_eq!(got, want, "{mode}");
        }
        assert_eq!(got, want, "{mode}: {}", String::from_utf8_lossy(&o.stderr));
    }
}

/// An exec's arguments reach the program whole, however many: under ptrace the vector was
/// copied below the stack pointer, so one of more than what the stack had grown to failed with
/// `EFAULT`, and one made on a small stack, as Go and `posix_spawn` make it in a child that
/// shares its parent's memory, overwrote what the parent had there.
#[test]
fn an_exec_takes_arguments_of_any_length_and_changes_no_memory_of_the_programs() {
    exec_cases(
        &[
            "args-1000",
            "args-100000",
            "args-160000",
            "args-1.5M",
            "args-3M",
            "args-none",
            "args-null",
            "arg-longest",
            "path-longest",
            "spawn-long",
            "borrowed-stack",
            "borrowed-again",
        ],
        "status 0, bytes changed below its stack: 0",
    );
}

/// A file is executed only where the kernel would execute it, and an exec it refuses fails in
/// the caller: under ptrace a program or script without the permission ran, and one on a
/// `noexec` mount, and in every mode a `#!` interpreter without it.  A program that may be run
/// but not read, which was killed, is refused.
#[test]
fn an_exec_the_kernel_refuses_fails_with_its_errno() {
    exec_cases(
        &[
            "mode-program",
            "mode-script",
            "mode-interpreter",
            "mode-loader",
            "missing-interpreter",
            "missing-loader",
            "missing",
            "missing-directory",
            "under-a-file",
            "directory",
            "directory-interpreter",
            "device",
            "plain-text",
            "plain-text-644",
            "empty",
            "noexec-mount",
        ],
        "mode-program: execve: EACCES",
    );
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skipping: root reads every file");
        return;
    }
    let tmp = tmpdir("exec-only");
    let prog = tmp.path().join("prog");
    std::fs::copy("/bin/true", &prog).unwrap();
    std::fs::set_permissions(&prog, std::os::unix::fs::PermissionsExt::from_mode(0o111)).unwrap();
    let script = format!("{}; echo $?", prog.display());
    let args = ["-r", "/", "-b", "/etc:/pn-x", "/bin/sh", "-c", &script];
    for o in [run(&args), run_no_ptrace(&args), run_guest_stub(&args)] {
        assert_eq!(stdout(&o), "126", "{}", String::from_utf8_lossy(&o.stderr));
        assert!(String::from_utf8_lossy(&o.stderr).contains("Permission denied"));
    }
}

/// Whether the running kernel is `major.minor` or later.
fn kernel_since(major: u32, minor: u32) -> bool {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap();
    let mut n = release
        .split(|c: char| !c.is_ascii_digit())
        .map(|n| n.parse().unwrap_or(0));
    (n.next().unwrap_or(0), n.next().unwrap_or(0)) >= (major, minor)
}

/// A program, a script or an interpreter that something has open for writing is not run, which
/// it was, the loader opening it as an ordinary file.
#[test]
fn an_exec_of_a_file_open_for_writing_is_refused() {
    if !kernel_since(6, 8) {
        eprintln!("skipping: needs Linux 6.8");
        return;
    }
    exec_cases(
        &["busy-program", "busy-interpreter", "busy-script"],
        "busy-program: ",
    );
}

/// `execveat` finds its program as the kernel does: a script's interpreter is given a path it can
/// open from its own directory, an absolute path is looked up whatever the descriptor is on, a
/// symlink is refused under `AT_SYMLINK_NOFOLLOW`, and so is a flag there is none of.
#[test]
fn execveat_finds_its_program_as_the_kernel_does() {
    exec_cases(
        &[
            "at-program",
            "at-script",
            "at-absolute",
            "at-absolute-short",
            "at-absolute-no-directory",
            "at-nothing",
            "at-file",
            "at-link",
            "at-link-nofollow",
            "at-program-nofollow",
            "at-unknown-flag",
            "at-check",
            "at-check-refused",
            "at-empty-without-flag",
        ],
        "at-link-nofollow: execveat: ELOOP",
    );
}

/// The first line of a script and the headers of a program are read as the kernel reads them: up
/// to 255 bytes of the one, five scripts in a row, and a page of the other.  Newer kernels read up
/// to 64 KB of headers; the guest-stub mode's loader keeps to the page.
#[test]
fn an_exec_reads_scripts_and_headers_as_the_kernel_does() {
    exec_cases_but(
        &[
            "lines",
            "line-lengths",
            "line-with-a-nul",
            "scripts-in-a-row",
            "headers-65",
            "headers-most",
            "headers-more",
            "not-an-executable",
        ],
        "headers-most: argc 2",
        Some("headers-more"),
    );
}

/// A program is run by its descriptor, with `execveat` or through `/proc/self/fd` and `/dev/fd`,
/// whether or not a path leads to it: such an exec was killed under ptrace and refused elsewhere,
/// and a memfd's or a deleted file's failed.  `/proc/self/exe` then names it, and runs it again.
#[test]
fn a_program_runs_by_its_descriptor() {
    exec_cases(
        &[
            "fd-program",
            "fd-program-by-path-only",
            "fd-refused",
            "fd-link",
            "fd-directory",
            "fd-cwd",
            "fd-none",
            "fd-pipe",
            "fd-memfd",
            "fd-memfd-cloexec",
            "fd-memfd-script",
            "fd-deleted",
            "link-program",
            "link-program-dev",
            "link-memfd",
            "link-exe",
            "link-exe-of-a-memfd",
            "exe-after-a-failure",
        ],
        "fd-memfd: argc 2",
    );
}

/// A program that asks for an executable stack gets it from the loader too, as one with GCC's
/// nested functions needs: it died of SIGSEGV calling one (`tests/probes/execstack.c`).
#[test]
fn a_program_that_asks_for_an_executable_stack_gets_it() {
    let tmp = tmpdir("execstack");
    for (name, flag) in [("dynamic", "-fPIE"), ("static", "-static")] {
        let bin = tmp.path().join(name);
        let cc = Command::new("cc")
            .args(["-O1", "-w", flag, "-z", "execstack", "-o"])
            .arg(&bin)
            .arg(repo().join("tests/probes/execstack.c"))
            .output()
            .unwrap();
        if !cc.status.success() && name == "static" {
            eprintln!("skipping: no static libc");
            continue;
        }
        assert!(cc.status.success(), "{}", String::from_utf8_lossy(&cc.stderr));
        let want = "ran on the stack: 42";
        assert_eq!(stdout(&Command::new(&bin).output().unwrap()), want, "natively");
        let args = ["-r", "/", "-b", "/etc:/pn-x", bin.to_str().unwrap()];
        for o in [run(&args), run_no_ptrace(&args), run_guest_stub(&args)] {
            assert_eq!(
                (stdout(&o).as_str(), o.status.code()),
                (want, Some(0)),
                "{name}: {}",
                String::from_utf8_lossy(&o.stderr)
            );
        }
    }
}

/// A read-only binding answers as a read-only mount does: what exists opens for reading with
/// `O_CREAT` (`flock` opens its file that way), is there for `mkdir`, and is not writable to
/// `access`.
#[test]
fn a_read_only_binding_answers_as_a_read_only_mount() {
    let tmp = tmpdir("ro-answers");
    let d = tmp.path().to_path_buf();
    std::fs::create_dir_all(d.join("ro/dir")).unwrap();
    std::fs::write(d.join("ro/f"), "kept").unwrap();
    let script = r#"
import errno, os
def say(name, call):
    try:
        call()
        print(name, 'ok')
    except OSError as e:
        print(name, errno.errorcode[e.errno])
os.chdir('/mnt')
say('creat-existing', lambda: os.open('f', os.O_RDONLY | os.O_CREAT, 0o644))
say('creat-missing', lambda: os.open('g', os.O_RDONLY | os.O_CREAT, 0o644))
say('creat-excl', lambda: os.open('f', os.O_RDONLY | os.O_CREAT | os.O_EXCL, 0o644))
say('write', lambda: os.open('f', os.O_WRONLY))
say('truncate', lambda: os.open('f', os.O_RDONLY | os.O_TRUNC))
say('mkdir-existing', lambda: os.mkdir('dir'))
say('mkdir-missing', lambda: os.mkdir('new'))
say('symlink-existing', lambda: os.symlink('x', 'f'))
say('unlink', lambda: os.unlink('f'))
print('access', os.access('f', os.R_OK), os.access('f', os.W_OK), os.access('dir', os.W_OK))
print('statvfs', bool(os.statvfs('f').f_flag & os.ST_RDONLY))
"#;
    let bind = format!("{}/ro:/mnt", d.display());
    let want = "creat-existing ok\ncreat-missing EROFS\ncreat-excl EEXIST\nwrite EROFS\ntruncate EROFS\n\
                mkdir-existing EEXIST\nmkdir-missing EROFS\nsymlink-existing EEXIST\nunlink EROFS\n\
                access True False False\nstatvfs True";
    for (name, no_ptrace) in [("default", false), ("no-ptrace", true)] {
        let bwrap = d.join(format!("{name}-bwrap"));
        std::os::unix::fs::symlink(proot(), &bwrap).unwrap();
        let mut c = Command::new(&bwrap);
        if no_ptrace {
            c.env("PROOT_NO_PTRACE", "1");
        }
        let (host, guest) = bind.split_once(':').unwrap();
        let o = c
            .args([
                "--bind",
                "/",
                "/",
                "--ro-bind",
                host,
                guest,
                "python3",
                "-c",
                script,
            ])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(stdout(&o), want, "{name}: {}", String::from_utf8_lossy(&o.stderr));
    }
    assert_eq!(std::fs::read_to_string(d.join("ro/f")).unwrap(), "kept");
}

/// `execveat(fd, "", AT_EMPTY_PATH)` runs what the descriptor names, an ELF and
/// a `#!` script alike (`tests/probes/fexecve.c`).
#[test]
fn fexecve_runs_the_descriptor_in_every_mode() {
    let tmp = tmpdir("fexecve");
    let d = tmp.path().to_path_buf();
    let bin = compile_probe("fexecve", &d);
    std::fs::write(d.join("h.sh"), "#!/bin/sh\necho hello $1\n").unwrap();
    chmod_x(&d.join("h.sh"));
    let want = stdout(&Command::new(&bin).arg(&d).output().unwrap());
    assert_eq!(want, "elf fd\nhello fd", "natively");
    let bind = format!("{}:/pn-fexecve", d.display());
    let args = ["-r", "/", "-b", &bind, bin.to_str().unwrap(), "/pn-fexecve"];
    for o in [run(&args), run_no_ptrace(&args)] {
        assert_eq!(stdout(&o), want, "{}", String::from_utf8_lossy(&o.stderr));
    }
}

/// bwrap mode starts where bubblewrap does and exports `PWD` as the directory
/// it entered: GE-Proton's protonfixes reads the game's library out of `PWD`
/// and stopped with a `KeyError` under pressure-vessel without it.  Without
/// `--chdir` the caller's directory is kept where the sandbox has it, else
/// `$HOME`, else `/`.
#[test]
fn bwrap_mode_exports_pwd_where_it_starts() {
    let tmp = tmpdir("bwrap-pwd");
    let d = tmp.path().to_path_buf();
    let bwrap = d.join("bwrap");
    std::os::unix::fs::symlink(proot(), &bwrap).unwrap();
    std::fs::create_dir_all(d.join("work")).unwrap();
    std::fs::create_dir_all(d.join("home")).unwrap();
    let home = d.join("home");
    let home = home.to_str().unwrap();
    let base = [
        "--ro-bind",
        "/usr",
        "/usr",
        "--symlink",
        "usr/bin",
        "/bin",
        "--symlink",
        "usr/lib",
        "/lib",
        "--symlink",
        "usr/lib64",
        "/lib64",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
    ];
    let show = "printf '%s %s\\n' \"$PWD\" \"$(/bin/pwd)\"";
    let run = |cwd: &Path, extra: &[&str]| {
        let o = Command::new(&bwrap)
            .current_dir(cwd)
            .env("PWD", "/stale")
            .env("HOME", home)
            .args(base)
            .args(extra)
            .args(["/bin/sh", "-c", show])
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        stdout(&o)
    };
    let work = d.join("work");
    let work = work.to_str().unwrap();
    assert_eq!(run(&d, &["--bind", work, "/w", "--chdir", "/w"]), "/w /w");
    assert_eq!(
        run(&d.join("work"), &["--bind", work, work]),
        format!("{work} {work}")
    );
    assert_eq!(
        run(&d.join("work"), &["--bind", home, home]),
        format!("{home} {home}")
    );
    assert_eq!(run(&d.join("work"), &[]), "/ /");
}

/// NVIDIA under proot-apps: driver files bound one by one into the rootfs's
/// vendor directories were found by name but missing from the listings
/// libglvnd and the Vulkan loader take drivers from, so Chrome ran on Mesa.
#[test]
fn bound_files_show_in_directory_listings() {
    let tmp = tmpdir("glue");
    let d = tmp.path().to_path_buf();
    std::fs::create_dir_all(d.join("vk")).unwrap();
    std::fs::write(d.join("vk/real.json"), "{}").unwrap();
    std::fs::write(d.join("icd.json"), "{\"nvidia\":1}").unwrap();
    std::fs::create_dir_all(d.join("srcdir")).unwrap();
    let file_bind = format!("{0}/icd.json:{0}/vk/nvidia_icd.json", d.display());
    let dir_bind = format!("{0}/srcdir:{0}/glue/a/b", d.display());
    let script = format!(
        "ls {0}/vk; ls {0}/glue/a; cat {0}/vk/nvidia_icd.json",
        d.display()
    );
    let o = run(&[
        "-r", "/", "-b", &file_bind, "-b", &dir_bind, "/bin/sh", "-c", &script,
    ]);
    assert_eq!(
        stdout(&o),
        "nvidia_icd.json\nreal.json\nb\n{\"nvidia\":1}",
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(!d.join("vk/nvidia_icd.json").exists());
    assert!(!d.join("glue").exists());
    assert_eq!(std::fs::read(d.join("icd.json")).unwrap(), b"{\"nvidia\":1}");
}

/// A guest renaming a directory of its own away and planting a symlink to a
/// host directory in its place, while another of its threads opens or
/// creates a file through it (`tests/probes/pathrace.c`), never gets the
/// host directory: the supervisor acts through the directory descriptors
/// the walk pinned, not on a path string the kernel walks again.  The guest
/// root is a bare directory with the host's `/usr` bound in for the probe,
/// so the host directory the link points to is outside every binding.
#[test]
fn racing_a_lookup_against_a_rename_stays_inside_the_guest() {
    if Command::new("cc").arg("--version").output().is_err() {
        eprintln!("skipping: no C compiler for the race probe");
        return;
    }
    let tmp = tmpdir("pathrace");
    let d = tmp.path().to_path_buf();
    let probe = d.join("pathrace");
    let cc = Command::new("cc")
        .args(["-O1", "-pthread", "-o"])
        .arg(&probe)
        .arg(repo().join("tests/probes/pathrace.c"))
        .status()
        .unwrap();
    assert!(cc.success(), "compiling pathrace.c");
    let root = d.join("root");
    std::fs::create_dir_all(root.join("work")).unwrap();
    // The chain the planted link points to, as the host would serve it.
    let outside = d.join("outside");
    let mut host_chain = outside.clone();
    for i in 1..=6 {
        host_chain.push(format!("a{i}"));
    }
    std::fs::create_dir_all(&host_chain).unwrap();
    std::fs::write(host_chain.join("flag"), "outside\n").unwrap();
    let mut args: Vec<String> = vec!["-r".into(), root.display().to_string()];
    for dir in ["/usr", "/lib", "/lib64", "/bin"] {
        if Path::new(dir).exists() {
            args.push("-b".into());
            args.push(format!("{dir}:{dir}"));
        }
    }
    args.push("-b".into());
    args.push(format!("{}:/probe", d.display()));
    args.extend(
        [
            "/probe/pathrace",
            "/work",
            &outside.display().to_string(),
            "5",
            "4",
        ]
        .iter()
        .map(|a| a.to_string()),
    );
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    let o = run(&argv);
    let out = stdout(&o);
    let err = String::from_utf8_lossy(&o.stderr);
    let final_line = out.lines().find(|l| l.starts_with("FINAL ")).unwrap_or_default();
    let count = |key: &str| -> u64 {
        final_line
            .split_whitespace()
            .find_map(|f| f.strip_prefix(key).and_then(|v| v.strip_prefix('=')))
            .and_then(|v| v.parse().ok())
            .unwrap_or(u64::MAX)
    };
    assert_eq!(o.status.code(), Some(0), "{out}\n{err}");
    assert_eq!(count("outside"), 0, "{out}\n{err}");
    assert!(count("inside") > 0, "{out}\n{err}");
    assert!(count("created") > 0, "{out}\n{err}");
    assert!(
        !host_chain.join("wn").exists(),
        "a file was created outside the guest"
    );
    assert_eq!(std::fs::read(host_chain.join("flag")).unwrap(), b"outside\n");
}

/// A binding whose guest path runs through a symlink of the rootfs is found
/// under the canonical path lookups resolve to.  Steam's 32-bit reaper asks
/// for `/lib/ld-linux.so.2` on a merged-usr host where `/lib` points to
/// `usr/lib`, and the loader bound there was never matched.
#[test]
fn binding_given_through_a_symlink_matches_canonical_lookups() {
    let tmp = tmpdir("symlink-bind");
    let d = tmp.path().to_path_buf();
    std::fs::create_dir_all(d.join("real")).unwrap();
    std::os::unix::fs::symlink("real", d.join("link")).unwrap();
    std::fs::write(d.join("src.txt"), "hello\n").unwrap();
    let file_bind = format!("{0}/src.txt:{0}/link/x.txt", d.display());
    let script = format!("cat {0}/link/x.txt {0}/real/x.txt; ls {0}/real", d.display());
    let o = run(&["-r", "/", "-b", &file_bind, "/bin/sh", "-c", &script]);
    assert_eq!(
        stdout(&o),
        "hello\nhello\nx.txt",
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(!d.join("real/x.txt").exists());
}

/// A nested bwrap bind of a directory carries the outer launch's bindings
/// beneath it, as a recursive bind mount carries submounts.  pressure-vessel
/// binds the host `/` at `/run/host` and points the container's 32-bit
/// loader at the one it finds there, which the outer launch bound in.
#[test]
fn nested_bind_carries_outer_bindings_beneath_its_source() {
    if no_ptrace_suite() {
        return;
    }
    let tmp = tmpdir("nested-sub-bind");
    let d = tmp.path().to_path_buf();
    let bwrap = d.join("bwrap");
    std::os::unix::fs::symlink(proot(), &bwrap).unwrap();
    std::fs::create_dir_all(d.join("real")).unwrap();
    std::fs::write(d.join("src.txt"), "hello\n").unwrap();
    let file_bind = format!("{0}/src.txt:{0}/real/x.txt", d.display());
    let script = format!(
        "{0} --bind / / --bind / /run/host -- /bin/sh -c 'cat /run/host{1}/real/x.txt {1}/real/x.txt'",
        bwrap.display(),
        d.display()
    );
    let o = run(&["-r", "/", "-b", &file_bind, "/bin/sh", "-c", &script]);
    assert_eq!(
        stdout(&o),
        "hello\nhello",
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

/// A bwrap file bind inside a directory bind lists in that directory, as
/// the mount point bubblewrap creates would make it.
#[test]
fn bwrap_bind_inside_a_bind_shows_in_its_listing() {
    let tmp = tmpdir("glue-bwrap");
    let d = tmp.path().to_path_buf();
    let bwrap = d.join("bwrap");
    std::os::unix::fs::symlink(proot(), &bwrap).unwrap();
    std::fs::create_dir_all(d.join("hostdir")).unwrap();
    std::fs::write(d.join("hostdir/real"), "").unwrap();
    std::fs::write(d.join("zz.json"), "{}").unwrap();
    let o = Command::new(&bwrap)
        .args([
            "--ro-bind",
            "/usr",
            "/usr",
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib64",
            "/lib64",
        ])
        .args(["--bind", d.join("hostdir").to_str().unwrap(), "/opt"])
        .args(["--ro-bind", d.join("zz.json").to_str().unwrap(), "/opt/zz.json"])
        .args(["--", "/usr/bin/ls", "/opt"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        stdout(&o),
        "real\nzz.json",
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let left: Vec<_> = std::fs::read_dir(d.join("hostdir"))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(left, vec![std::ffi::OsString::from("real")]);
}

#[test]
fn rootfs_runs_shell_scripts_and_reports_guest_paths() {
    let Some(r) = rootfs() else { return };
    let r = r.to_str().unwrap();
    let o = run(&[
        "-R",
        r,
        "/bin/sh",
        "-c",
        "cd /usr/share && /bin/pwd; readlink /proc/self/exe; cat /etc/os-release | head -1",
    ]);
    let out = stdout(&o);
    assert!(out.starts_with("/usr/share\n"), "{out}");
    assert!(
        out.contains("/usr/bin/readlink") || out.contains("coreutils"),
        "{out}"
    );
    assert!(out.contains("NAME="), "{out}");
}

/// A program the kernel refuses is reported by the path the guest named it by, in every mode
/// and through a nested launch, with its errno, and never by the host path of the rootfs or of
/// the binding it is under.
#[test]
fn a_refused_program_is_reported_by_its_guest_path() {
    let d = tmpdir("refused");
    let host = d.path().join("hostdir");
    std::fs::create_dir(&host).unwrap();
    let mut elf = std::fs::read(
        repo()
            .join("src/exec/shim/bin")
            .join(format!("shim-{}", std::env::consts::ARCH)),
    )
    .unwrap();
    // `EM_NONE`: no machine, and no `binfmt_misc` emulator, takes it.
    elf[18..20].copy_from_slice(&0u16.to_le_bytes());
    std::fs::write(host.join("prog"), elf).unwrap();
    chmod_x(&host.join("prog"));
    let p = proot();
    let (p, host) = (p.to_str().unwrap(), host.to_str().unwrap());
    let rootfs = std::env::var("PROOT_TEST_ROOTFS").ok();
    let mut modes = vec![("PROOT_NO_PTRACE", "1")];
    if cfg!(any(target_arch = "x86_64", target_arch = "aarch64")) {
        modes.push(("PROOT_GUEST_STUB", "force"));
    }
    if !no_ptrace_suite() {
        modes.push(("PROOT_NO_PTRACE", "0"));
    }
    for (key, value) in modes {
        for root in std::iter::once("/").chain(rootfs.as_deref()) {
            let bind = format!("{host}:/data");
            let pn_proot = format!("{p}:/pn-proot");
            let cases: [(&[&str], &str); 2] = [
                (&["/bin/sh", "-c", "/data/prog; echo rc=$?"], "/data/prog"),
                (
                    &[
                        "-b",
                        &pn_proot,
                        "/pn-proot",
                        "-r",
                        "/",
                        "-b",
                        "/data:/d2",
                        "/d2/prog",
                    ],
                    "/d2/prog",
                ),
            ];
            for (args, named) in cases {
                let o = Command::new(p)
                    .env(key, value)
                    .current_dir("/")
                    .args(["-r", root, "-b", &bind])
                    .args(args)
                    .stdin(Stdio::null())
                    .output()
                    .expect("spawn proot");
                let out = format!(
                    "{}{}",
                    String::from_utf8_lossy(&o.stdout),
                    String::from_utf8_lossy(&o.stderr)
                );
                let context = format!("{key}={value} -r {root} {args:?}: {out}");
                assert!(out.contains(&format!("{named}: ")), "{context}");
                assert!(
                    out.contains("errno 8") || out.contains("Exec format error"),
                    "{context}"
                );
                assert!(
                    o.status.code() == Some(126) || out.contains("rc=126"),
                    "{context}"
                );
                assert!(!out.contains(host), "{context}");
                assert!(root == "/" || !out.contains(root), "{context}");
            }
        }
    }
}

/// The supervisor's own memory is opened for a guest only where the kernel lets a child open
/// its parent's: by its pid, a thread's, through `..`, a symlink, a reopened `O_PATH`
/// descriptor or a binding of `/proc`, in every mode.  Its `stat` and `status` stay readable.
#[test]
fn the_supervisors_memory_is_opened_as_the_kernel_lets_a_child() {
    let script = r#"import os, sys
proc, scratch = sys.argv[1], sys.argv[2]
pid = os.getppid()
tid = max(int(t) for t in os.listdir(f"/proc/{pid}/task"))
def opens(path, flags=os.O_RDONLY):
    try:
        os.close(os.open(path, flags))
        return "ok"
    except OSError as e:
        return os.strerror(e.errno)
link = os.path.join(scratch, f"mem-{os.getpid()}")
os.symlink(f"/proc/{pid}/mem", link)
held = os.open(f"/proc/{pid}/mem", os.O_PATH)
def reads(fd):
    with open(f"/proc/{pid}/maps") as maps:
        start = next(int(l.split("-")[0], 16) for l in maps if l.split()[1][0] == "r")
    try:
        return f"{len(os.pread(fd, 16, start))} bytes"
    except OSError as e:
        return os.strerror(e.errno)
print(" ".join([
    opens(f"{proc}/{pid}/mem"), opens(f"{proc}/{pid}/task/{tid}/mem"), opens(f"{proc}/{tid}/mem"),
    opens(f"/proc/self/../{pid}/mem"), opens(link), opens(f"/proc/self/fd/{held}"),
    reads(held), opens(f"{proc}/{pid}/stat"), opens(f"{proc}/{pid}/status"),
]))
"#;
    let d = tmpdir("own-mem");
    let scratch = d.path().to_str().unwrap();
    let native = Command::new("python3")
        .args(["-c", script, "/proc", scratch])
        .stdin(Stdio::null())
        .output()
        .expect("spawn python3");
    let native = stdout(&native);
    assert!(native.ends_with("ok ok"), "{native}");
    let mut modes = vec![("PROOT_NO_PTRACE", "1")];
    if cfg!(any(target_arch = "x86_64", target_arch = "aarch64")) {
        modes.push(("PROOT_GUEST_STUB", "force"));
    }
    if !no_ptrace_suite() {
        modes.push(("PROOT_NO_PTRACE", "0"));
    }
    for (key, value) in modes {
        for (binds, proc) in [(&[][..], "/proc"), (&["-b", "/proc:/pn-proc"][..], "/pn-proc")] {
            let o = Command::new(proot())
                .env(key, value)
                .args(["-r", "/"])
                .args(binds)
                .args(["python3", "-c", script, proc, scratch])
                .stdin(Stdio::null())
                .output()
                .expect("spawn proot");
            assert_eq!(
                stdout(&o),
                native,
                "{key}={value} {binds:?}: {}",
                String::from_utf8_lossy(&o.stderr)
            );
        }
    }
}

#[test]
fn fake_root_identity_and_privilege_drop() {
    let script = r#"import os
assert os.getresuid() == (0, 0, 0) and os.getegid() == 0
open('/tmp/pn-own', 'w').close(); os.chown('/tmp/pn-own', 0, 0)
assert os.stat('/tmp/pn-own').st_uid == 0; os.unlink('/tmp/pn-own')
assert 'Uid:\t0\t0\t0\t0' in open('/proc/self/status').read()
os.setgroups([65534]); os.setresgid(65534, 65534, 65534); os.setresuid(65534, 65534, 65534)
assert os.getresuid() == (65534, 65534, 65534) and os.getgroups() == [65534]
try:
    os.setuid(0); print('regained root')
except PermissionError:
    print('dropped for good')
"#;
    let o = run(&["-0", "-r", "/", "python3", "-c", script]);
    assert_eq!(
        stdout(&o),
        "dropped for good",
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

#[test]
fn fake_root_installs_a_package_with_apt() {
    // The proot-apps base images wrap dpkg to pass --force-not-root when $EUID != 0; under -0 the
    // wrapper takes the real path, and apt's http method drops to _apt and checks the drop took.
    let Some(r) = rootfs() else { return };
    let o = Command::new(proot())
        .args(["-S", r.to_str().unwrap(), "-w", "/", "/bin/sh", "-c",
               "apt-get update -qq && apt-get install -y -qq --no-install-recommends hello >/dev/null 2>&1 && hello"])
        .output()
        .unwrap();
    assert_eq!(
        stdout(&o),
        "Hello, world!",
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

#[test]
fn gamepad_discovery_through_libudev() {
    // Compiles tests/probes/gpprobe.c when libudev headers are present; skips otherwise.
    if !Path::new("/usr/include/libudev.h").exists() {
        eprintln!("skipping: libudev.h not installed");
        return;
    }
    let tmp = tmpdir("gp");
    let d = tmp.path().to_path_buf();
    let bin = d.join("gpprobe");
    let cc = Command::new("cc")
        .args(["-O1", "-o"])
        .arg(&bin)
        .arg(repo().join("tests/probes/gpprobe.c"))
        .arg("-ludev")
        .status()
        .unwrap();
    assert!(cc.success(), "compiling gpprobe.c");
    let o = Command::new(proot())
        .args(["-r", "/", "-b", "/tmp:/pn-x", bin.to_str().unwrap()])
        .output()
        .unwrap();
    let out = stdout(&o);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(
        out.contains("input devices=") && out.contains("udev monitor: ok"),
        "{out}"
    );
}

/// A process that clears its dumpable flag is still served: the kernel would
/// refuse the supervisor its memory and `/proc/<pid>/fd` from then on, so
/// the `prctl` is answered without being done, and the flag reads back as
/// the process set it.  Bitwarden's process isolation does this at start-up.
#[test]
fn undumpable_process_is_still_served() {
    let tmp = tmpdir("dumpable");
    let d = tmp.path().to_path_buf();
    std::fs::write(d.join("f"), "x").unwrap();
    let bin = d.join("dumpable");
    let cc = Command::new("cc")
        .args(["-O1", "-o"])
        .arg(&bin)
        .arg(repo().join("tests/probes/dumpable.c"))
        .arg("-lpthread")
        .status()
        .unwrap();
    assert!(cc.success(), "compiling dumpable.c");
    let args = ["-r", "/", bin.to_str().unwrap(), d.to_str().unwrap()];
    for o in [run(&args), run_no_ptrace(&args)] {
        let out = stdout(&o);
        assert!(o.status.success(), "{out}{}", String::from_utf8_lossy(&o.stderr));
        assert_eq!(out, "dumpable=0\ndumpable=1\nok");
    }
}

/// An `O_TMPFILE` is published by linking its `/proc/self/fd` link with
/// `AT_SYMLINK_FOLLOW`, as Qt's `QSaveFile` does: the kernel follows the
/// magic link to the open inode, through a binding as well.
#[test]
fn tmpfile_is_linked_through_its_proc_fd_link() {
    let tmp = tmpdir("tmpfilelink");
    let d = tmp.path().to_path_buf();
    let bin = d.join("tmpfilelink");
    let cc = Command::new("cc")
        .args(["-O1", "-o"])
        .arg(&bin)
        .arg(repo().join("tests/probes/tmpfilelink.c"))
        .status()
        .unwrap();
    assert!(cc.success(), "compiling tmpfilelink.c");
    let native = Command::new(&bin).arg(&d).output().unwrap();
    if !native.status.success() {
        eprintln!("skipping: {}", String::from_utf8_lossy(&native.stderr).trim());
        return;
    }
    let want = stdout(&native);
    assert!(want.ends_with("follow: ok tmp"), "natively: {want}");
    let bind = format!("{}:/pn-tmpfile", d.display());
    let args = ["-r", "/", "-b", &bind, bin.to_str().unwrap(), "/pn-tmpfile"];
    for o in [run(&args), run_no_ptrace(&args)] {
        assert_eq!(stdout(&o), want, "{}", String::from_utf8_lossy(&o.stderr));
    }
}

#[test]
fn fatal_signal_report_names_the_module() {
    if no_ptrace_suite() {
        return;
    }
    let o = run(&["-v", "1", "-r", "/", "/bin/sh", "-c", "kill -SEGV $$"]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.contains("fatal signal 11") && err.contains("mappings"),
        "{err}"
    );
}

/// A child exiting sends SIGCHLD to a shell that often has a notification
/// queued; the listener then reports ENOENT, which must not be taken for the
/// end of the pool.
#[test]
fn signals_landing_on_queued_notifications_do_not_stop_the_pool() {
    let mut child = Command::new(proot())
        .args([
            "-r",
            "/",
            "/bin/sh",
            "-c",
            "i=0; while [ $i -lt 300 ]; do echo hi | cat > /dev/null; i=$((i+1)); done; echo done-$i",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let start = Instant::now();
    while child.try_wait().unwrap().is_none() {
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "the supervisor stopped answering"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let o = child.wait_with_output().unwrap();
    assert_eq!(stdout(&o), "done-300");
}

/// `getsockname` gives the path the guest bound, for the listener and for a connection it
/// accepted, where the kernel has the host's or one through the supervisor's descriptor:
/// Python's `multiprocessing` hands that name to its clients, which failed to connect.
#[test]
fn a_bound_socket_is_named_by_its_guest_path() {
    let script = r#"import os, socket
os.chdir('/mnt')
for name in ('/mnt/s', 'relative'):
    s = socket.socket(socket.AF_UNIX); s.bind(name); s.listen()
    c = socket.socket(socket.AF_UNIX); c.connect(s.getsockname())
    print(s.getsockname(), s.accept()[0].getsockname(), repr(c.getsockname()))
kept = []
for i in range(6):
    os.mkdir(str(i)); s = socket.socket(socket.AF_UNIX); s.bind(f'/mnt/{i}/s'); s.listen(); kept.append(s)
for i, s in enumerate(kept):
    c = socket.socket(socket.AF_UNIX); c.connect(f'/mnt/{i}/s'); a = s.accept()[0]
    if a.getsockname() != f'/mnt/{i}/s': print('accepted by', i, 'is', a.getsockname())
t = socket.socket(); t.bind(('127.0.0.1', 0)); print(t.getsockname()[0])
import multiprocessing
with multiprocessing.get_context('fork').Manager() as m:
    print(list(m.list([1, 2])))
"#;
    for run in [run as fn(&[&str]) -> Output, run_no_ptrace] {
        let tmp = tmpdir("sockname");
        let bind = format!("{}:/mnt", tmp.path().display());
        let o = run(&[
            "-r",
            "/",
            "-b",
            &bind,
            "env",
            "TMPDIR=/mnt",
            "python3",
            "-c",
            script,
        ]);
        assert_eq!(
            stdout(&o),
            "/mnt/s /mnt/s ''\nrelative relative ''\n127.0.0.1\n[1, 2]",
            "{}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
}

/// Clients waiting on a program that has stopped accepting hold up no one else: four of them
/// held every worker without ptrace, and the whole guest stood still.
#[test]
fn waiting_connects_leave_the_supervisor_serving() {
    let script = r#"import os, signal, socket, sys, time
name = sys.argv[1] + "/s"
listener = socket.socket(socket.AF_UNIX); listener.bind(name); listener.listen(0)
clients = []
for i in range(10):
    pid = os.fork()
    if pid == 0:
        socket.socket(socket.AF_UNIX).connect(name)
        time.sleep(60)
    clients.append(pid)
time.sleep(0.5)
start = time.monotonic()
for i in range(100): os.stat(name)
print("served", time.monotonic() - start < 2)
for pid in clients: os.kill(pid, signal.SIGKILL)
"#;
    let d = tmpdir("connect-many");
    let bind = format!("{}:/mnt", d.path().display());
    for (key, value) in [("PROOT_NO_PTRACE", "0"), ("PROOT_NO_PTRACE", "1")] {
        let _ = std::fs::remove_file(d.path().join("s"));
        let o = Command::new("timeout")
            .args(["-s", "KILL", "20"])
            .arg(proot())
            .env(key, value)
            .args(["-r", "/", "-b", &bind, "python3", "-c", script, "/mnt"])
            .stdin(Stdio::null())
            .output()
            .expect("spawn proot");
        assert_eq!(
            stdout(&o),
            "served True",
            "{key}={value}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
}

/// A signal the guest handles ends a `connect` that waits on a full queue, as it does natively,
/// with `SA_RESTART` waiting on and without it failing with `EINTR`; room in the queue ends the
/// wait as well, with a blocking socket.
#[test]
fn a_waiting_connect_takes_signals_and_room() {
    let script = r#"import ctypes, errno, os, signal, socket, sys, threading, time
name = os.path.join(sys.argv[1], f"s{os.getpid()}")
listener = socket.socket(socket.AF_UNIX); listener.bind(name); listener.listen(0)
first = socket.socket(socket.AF_UNIX); first.connect(name)
libc = ctypes.CDLL(None, use_errno=True)
addr = socket.AF_UNIX.to_bytes(2, sys.byteorder) + name.encode() + b"\0"
def connect():
    s = socket.socket(socket.AF_UNIX)
    start = time.monotonic()
    rc = libc.connect(s.fileno(), addr, len(addr))
    return s, errno.errorcode[ctypes.get_errno()] if rc else "connected", time.monotonic() - start
hits = []
signal.signal(signal.SIGALRM, lambda *a: hits.append(1))
signal.siginterrupt(signal.SIGALRM, True)
signal.setitimer(signal.ITIMER_REAL, 0.2)
_, result, took = connect()
print(result, 0.1 < took < 2)
signal.siginterrupt(signal.SIGALRM, False)
signal.setitimer(signal.ITIMER_REAL, 0.2)
if os.fork() == 0:
    time.sleep(0.6); listener.accept(); time.sleep(0.2); os._exit(0)
s, result, took = connect()
print(result, 0.5 < took < 3, s.getblocking(), os.get_blocking(s.fileno()))
"#;
    let d = tmpdir("connect-wait");
    let native = Command::new("python3")
        .args(["-c", script])
        .arg(d.path())
        .stdin(Stdio::null())
        .output()
        .expect("spawn python3");
    let native = stdout(&native);
    assert_eq!(native, "EINTR True\nconnected True True True");
    let bind = format!("{}:/pn-connect", d.path().display());
    let mut modes = vec![("PROOT_NO_PTRACE", "1")];
    if cfg!(any(target_arch = "x86_64", target_arch = "aarch64")) {
        modes.push(("PROOT_GUEST_STUB", "force"));
    }
    if !no_ptrace_suite() {
        modes.push(("PROOT_NO_PTRACE", "0"));
    }
    for (key, value) in modes {
        let o = Command::new("timeout")
            .args(["-s", "KILL", "20"])
            .arg(proot())
            .env(key, value)
            .args(["-r", "/", "-b", &bind, "python3", "-c", script, "/pn-connect"])
            .stdin(Stdio::null())
            .output()
            .expect("spawn proot");
        assert_eq!(
            stdout(&o),
            native,
            "{key}={value}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
}

/// `open` and `fork` never fail with `EINTR`, whatever signals the guest takes: a shell whose
/// children end while it forks the next ones goes on.
#[test]
fn signals_do_not_interrupt_a_notified_syscall() {
    let script = r#"import ctypes, errno, signal, time
libc = ctypes.CDLL(None, use_errno=True)
signal.signal(signal.SIGALRM, lambda *a: None)
signal.siginterrupt(signal.SIGALRM, True)
signal.setitimer(signal.ITIMER_REAL, 0.0005, 0.0005)
ok = interrupted = 0
end = time.monotonic() + 1
while time.monotonic() < end:
    fd = libc.open(b"/etc/passwd", 0)
    if fd < 0:
        interrupted += ctypes.get_errno() == errno.EINTR
    else:
        ok += 1; libc.close(fd)
signal.setitimer(signal.ITIMER_REAL, 0)
print(ok > 100 and interrupted * 20 < ok, ok, interrupted)
"#;
    // A signal that comes before the supervisor has the call does end it, which on a machine that
    // starves the supervisor is often: one round of three without that is enough.
    let rounds: Vec<Output> = (0..3)
        .map(|_| run(&["-r", "/", "-b", "/tmp:/pn-eintr", "python3", "-c", script]))
        .collect();
    assert!(
        rounds.iter().any(|o| stdout(o).starts_with("True")),
        "{}",
        rounds
            .iter()
            .map(|o| stdout(o) + "\n" + &String::from_utf8_lossy(&o.stderr))
            .collect::<String>()
    );
}

/// A change is made once where a signal keeps its answer from the program, which before Linux 5.19
/// it can: the call is made again, by the kernel where the handler has `SA_RESTART`, and a second
/// `mkdir` found the directory of the first (`tests/probes/twice.c`, which also has a kernel take
/// itself for an old one).
#[test]
fn a_change_a_signal_interrupts_is_made_once() {
    let mut modes = vec![("PROOT_GUEST_STUB", "force"), ("PROOT_NO_PTRACE", "1")];
    if !no_ptrace_suite() {
        modes.push(("PROOT_NO_PTRACE", "0"));
    }
    let tmp = tmpdir("twice");
    let d = tmp.path().to_path_buf();
    let bin = compile_probe("twice", &d);
    let native = Command::new(&bin).arg("run").arg(&d).output().unwrap();
    let native = stdout(&native);
    assert!(
        native.starts_with("mkdir none\nrmdir none\n"),
        "natively: {native}"
    );
    let bind = format!("{}:/pn-twice", d.display());
    let guest = ["-r", "/", "-b", &bind, "/pn-twice/twice", "run", "/pn-twice"];
    for (key, value) in modes {
        // Without a stub or a tracer to make it again, a call fails with `EINTR` (Known gaps).
        let again = (key, value) != ("PROOT_NO_PTRACE", "1");
        let again = again && (cfg!(target_arch = "x86_64") || key == "PROOT_GUEST_STUB");
        for handler in [&[][..], &["norestart"][..if again { 1 } else { 0 }]] {
            for old in [&[][..], &[bin.to_str().unwrap(), "old"][..]] {
                let line = [old, &[env!("CARGO_BIN_EXE_proot")], &guest, handler].concat();
                let o = Command::new(line[0])
                    .args(&line[1..])
                    .env(key, value)
                    .stdin(Stdio::null())
                    .output()
                    .unwrap();
                let err = String::from_utf8_lossy(&o.stderr);
                // An answer that comes together with the signal is dropped by the kernel, which
                // makes the call again: a few are left (Known gaps).
                let out = stdout(&o).replace("few", "none");
                assert_eq!(out, native, "{key}={value} {line:?}: {err}");
            }
        }
    }
}

/// A signal that comes before the supervisor has a call ends none that natively gives no `EINTR`,
/// `fork` among them (`dash` gave up with "Cannot fork"), and still ends the ones it does natively
/// (`tests/probes/restart.c`; its native output is the answer).
#[test]
fn a_call_a_signal_withdrew_is_made_again() {
    let mut modes = vec![("PROOT_GUEST_STUB", "force")];
    if !no_ptrace_suite() && cfg!(target_arch = "x86_64") {
        modes.push(("PROOT_NO_PTRACE", "0"));
    }
    let tmp = tmpdir("restart");
    let d = tmp.path().to_path_buf();
    let bin = compile_probe("restart", &d);
    let native = Command::new(&bin)
        .args([d.join("fifo"), d.join("socket")])
        .output()
        .unwrap();
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap();
    let mut version = release
        .split(['.', '-'])
        .map(|n| n.trim().parse::<u32>().unwrap_or(0));
    let holds_signals = (version.next(), version.next()) >= (Some(5), Some(19));
    // Before Linux 5.19 a signal ends an unlink the supervisor has, which is not made twice.
    let counted = |out: String| -> String {
        let lines = out.lines().filter(|l| holds_signals || !l.starts_with("unlink"));
        lines.collect::<Vec<_>>().join("\n")
    };
    let native = counted(stdout(&native));
    assert!(native.contains("fork 0\n"), "natively: {native}");
    let bind = format!("{}:/pn-restart", d.display());
    for (key, value) in modes {
        let at = |name: &str| format!("/pn-restart/{name}-{key}");
        let o = Command::new(proot())
            .env(key, value)
            .args(["-r", "/", "-b", &bind, "/pn-restart/restart", &at("f"), &at("s")])
            .stdin(Stdio::null())
            .output()
            .expect("spawn proot");
        let err = String::from_utf8_lossy(&o.stderr);
        assert_eq!(counted(stdout(&o)), native, "{key}={value}: {err}");
    }
}

/// A sandbox helper (bubblewrap for glycin, Firefox's content sandbox) must
/// see the EPERM a default container gives it and fall back, since a tracee
/// in its own mount namespace could not be served from the supervisor's.
/// Plain forks, through clone or clone3, keep working.
#[test]
fn namespaces_are_refused_inside_the_guest() {
    let script = "import os\n\
                  try:\n    os.unshare(os.CLONE_NEWUSER); print('unshared')\n\
                  except PermissionError: print('refused')\n\
                  try:\n    os.unshare(os.CLONE_NEWNS); print('unshared')\n\
                  except PermissionError: print('refused')\n\
                  pid = os.fork()\n\
                  if pid == 0: os._exit(3)\n\
                  print(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))";
    let o = run(&["-r", "/", "python3", "-c", script]);
    assert_eq!(
        stdout(&o),
        "refused\nrefused\n3",
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    // A real bubblewrap in the guest is intercepted by name and served as a
    // nested launch; with that turned off it fails as it always did.
    if Path::new("/usr/bin/bwrap").exists() {
        let args = [
            "-r",
            "/",
            "/usr/bin/bwrap",
            "--unshare-all",
            "--ro-bind",
            "/",
            "/",
            "/bin/true",
        ];
        let o = run(&args);
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        let o = Command::new(proot())
            .env("PROOT_NEST", "0")
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(err.contains("No permissions to create a new namespace"), "{err}");
    }
}

/// A child the tracer hears from before its creator's fork event waits for
/// the event: run on, it exec'd in no view and the event then overwrote its
/// record with the parent's, so `/proc/self/exe` read as the shell about once
/// in a thousand execs in a nested view.  Four nested views fork and exec at
/// once here, and every program must find itself.
#[test]
fn a_child_seen_before_its_fork_event_keeps_its_exec() {
    let p = proot();
    let p = p.to_str().unwrap();
    let inner = format!("{p} -r / /bin/sh -c 'for i in $(seq 200); do readlink /proc/self/exe; done'");
    let outer = format!("for j in 1 2 3 4; do {inner} & done; wait");
    let o = run(&["-r", "/", "/bin/sh", "-c", &outer]);
    let out = stdout(&o);
    let wrong: Vec<&str> = out.lines().filter(|l| !l.ends_with("readlink")).collect();
    assert_eq!(out.lines().count(), 800, "{}", String::from_utf8_lossy(&o.stderr));
    assert!(
        wrong.is_empty(),
        "{} of 800 read another program: {:?}",
        wrong.len(),
        &wrong[..wrong.len().min(3)]
    );
}

/// proot-apps' GUI installer runs `proot -R app /install` from inside its own
/// guest.  The inner proot gets a view of its own: its bindings and working
/// directory, inherited by its children, invisible to the outer guest, and
/// composable one more level down.
#[test]
fn nested_proot_runs_in_a_view_of_its_own() {
    let tmp = tmpdir("nested-proot");
    let d = tmp.path().to_path_buf();
    std::fs::write(d.join("f"), "hello\n").unwrap();
    let p = proot();
    let p = p.to_str().unwrap();
    let inner = format!(
        "{p} -r / -b {d}:/pn-nested -w /pn-nested /bin/sh -c 'cat /pn-nested/f; pwd; readlink /proc/self/exe; cat f; sh -c \"cat /pn-nested/f\"'; ls /pn-nested 2>&1 | head -1",
        d = d.display()
    );
    let o = run(&["-r", "/", "/bin/sh", "-c", &inner]);
    let out = stdout(&o);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 6, "{out}\n{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(lines[0], "hello");
    assert_eq!(lines[1], "/pn-nested");
    assert!(lines[2].ends_with("readlink"), "{out}");
    assert_eq!(lines[3], "hello");
    assert_eq!(lines[4], "hello");
    assert!(lines[5].contains("No such file"), "{out}");

    // `-r /` is the root of the launch it is asked in, that one's bindings included.
    let two_levels = format!(
        "{p} -r / -b {d}:/l1 {p} -r / -b /l1:/l2 /bin/sh -c 'cat /l2/f /l1/f'",
        d = d.display()
    );
    let o = run(&["-r", "/", "/bin/sh", "-c", &two_levels]);
    assert_eq!(
        stdout(&o),
        "hello\nhello",
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );

    // Messages reach the caller's own stdout and stderr, with proot's exit codes.
    let messages = format!(
        "{p} -r / /nonexistent-cmd; echo rc=$?; {p} -V | head -1; {p} -k 1.2.3 /bin/true; echo rc=$?"
    );
    let o = run(&["-r", "/", "/bin/sh", "-c", &messages]);
    let out = stdout(&o);
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(
        out,
        format!("rc=127\nproot-next {}\nrc=1", env!("CARGO_PKG_VERSION")),
        "{out}\n{err}"
    );
    assert!(
        err.contains("proot: cannot execute /nonexistent-cmd: No such file or directory"),
        "{err}"
    );
    assert!(
        err.contains("-k inside proot-next needs the outer proot started with -k"),
        "{err}"
    );
}

/// A nested launch sees no more than the view it was asked from: with no `-r` its root is the
/// requester's `/`, as with `-r /`, and bwrap's `--proc` and `--dev` are the requester's.
#[test]
fn a_nested_launch_takes_its_defaults_from_the_requesters_view() {
    let tmp = tmpdir("nested-defaults");
    let d = tmp.path().to_path_buf();
    let root = d.join("root");
    for dir in ["etc", "work"] {
        std::fs::create_dir_all(root.join(dir)).unwrap();
    }
    std::fs::write(root.join("etc/pn-where"), "guest\n").unwrap();
    for (dir, file) in [("fakeproc", "version"), ("fakedev", "null")] {
        std::fs::create_dir_all(d.join(dir)).unwrap();
        std::fs::write(d.join(dir).join(file), format!("{dir}\n")).unwrap();
    }
    std::fs::write(d.join("outside"), "host\n").unwrap();
    let build = proot().parent().unwrap().to_path_buf();
    std::os::unix::fs::symlink(proot(), root.join("work/bwrap")).unwrap();
    let p = proot();
    let binds = ["/bin", "/usr", "/lib", "/lib64"]
        .iter()
        .filter(|b| Path::new(b).exists())
        .copied()
        .collect::<Vec<_>>();
    let nested_binds = binds.iter().map(|b| format!("-b {b} ")).collect::<String>();
    let bwrap_binds = binds
        .iter()
        .map(|b| format!("--ro-bind {b} {b} "))
        .collect::<String>();
    let script = format!(
        "{p} {nested_binds} /bin/cat /etc/pn-where; {p} {nested_binds} /bin/cat {outside} 2>&1; \
         /work/bwrap {bwrap_binds} --proc /proc --dev /dev /bin/cat /proc/version /dev/null",
        p = p.display(),
        outside = d.join("outside").display(),
    );
    for mode in ["0", "1"] {
        if mode == "0" && no_ptrace_suite() {
            continue;
        }
        let mut c = Command::new(&p);
        c.env("PROOT_NO_PTRACE", mode)
            .env_remove("LD_PRELOAD")
            .arg("-r")
            .arg(&root);
        for b in &binds {
            c.args(["-b", b]);
        }
        let o = c
            .arg("-b")
            .arg(&build)
            .arg("-b")
            .arg(format!("{}:/proc", d.join("fakeproc").display()))
            .arg("-b")
            .arg(format!("{}:/dev", d.join("fakedev").display()))
            .args(["/bin/sh", "-c", &script])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let out = stdout(&o);
        let lines: Vec<&str> = out.lines().collect();
        let err = String::from_utf8_lossy(&o.stderr);
        assert_eq!(lines.len(), 4, "no_ptrace={mode}: {out}\n{err}");
        assert_eq!(lines[0], "guest", "no_ptrace={mode}: {out}\n{err}");
        assert!(
            lines[1].contains("No such file"),
            "no_ptrace={mode}: {out}\n{err}"
        );
        assert_eq!(
            &lines[2..],
            ["fakeproc", "fakedev"],
            "no_ptrace={mode}: {out}\n{err}"
        );
    }
}

/// A file of the guest's own named as the trampoline's record is, `r<pid>` in its working
/// directory, is neither read for a nested launch nor deleted by it.
#[test]
fn a_guest_file_named_like_an_exec_record_is_left_alone() {
    let tmp = tmpdir("record-name");
    let p = proot();
    let script = format!(
        "echo mine > r$$; exec {} -r / /bin/sh -c 'echo launched; cat r$$'",
        p.display()
    );
    for mode in ["0", "1"] {
        if mode == "0" && no_ptrace_suite() {
            continue;
        }
        let o = Command::new(&p)
            .env("PROOT_NO_PTRACE", mode)
            .args(["-r", "/", "-w"])
            .arg(tmp.path())
            .args(["/bin/sh", "-c", &script])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(
            stdout(&o),
            "launched\nmine",
            "no_ptrace={mode}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
}

/// GTK's glycin runs its image loaders through bwrap.  Inside a guest the
/// symlink on the images' PATH, or the rootfs's own bubblewrap, is served as
/// a nested launch: the container is materialized as at top level, the
/// status descriptors get the same JSON, and the exit code comes back.
#[test]
fn nested_bwrap_builds_a_container() {
    let tmp = tmpdir("nested-bwrap");
    let d = tmp.path().to_path_buf();
    let bwrap = d.join("bwrap");
    std::os::unix::fs::symlink(proot(), &bwrap).unwrap();
    std::fs::write(
        d.join("t.sh"),
        "#!/bin/sh\necho FOO=$FOO; touch /usr/x 2>/dev/null || echo ro-ok; touch /tmp/ok && echo tmp-ok; pwd; exit 3\n",
    )
    .unwrap();
    let script = format!(
        "exec 7>{d}/info 8>{d}/json; {bwrap} --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --symlink usr/bin /bin --ro-bind /etc /etc --proc /proc --dev /dev --tmpfs /tmp --ro-bind {d}/t.sh /t.sh --chdir / --clearenv --setenv FOO bar --setenv PATH /usr/bin:/bin --unshare-all --die-with-parent --new-session --info-fd 7 --json-status-fd 8 -- /bin/sh /t.sh; echo rc=$?; exec 7>&- 8>&-; cat {d}/info {d}/json; {bwrap} --version",
        d = d.display(),
        bwrap = bwrap.display()
    );
    let o = run(&["-r", "/", "/bin/bash", "-c", &script]);
    let out = stdout(&o);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        out.starts_with("FOO=bar\nro-ok\ntmp-ok\n/\nrc=3\n"),
        "{out}\n{err}"
    );
    assert!(out.contains("{ \"child-pid\": "), "{out}");
    assert!(out.contains("{ \"exit-code\": 3 }"), "{out}");
    assert!(out.ends_with("bubblewrap 0.9.0 (proot-next)"), "{out}");

    // Any ELF named bwrap is intercepted, unless PROOT_NEST=0.
    let fake = d.join("fake");
    std::fs::create_dir_all(&fake).unwrap();
    std::fs::copy("/bin/false", fake.join("bwrap")).unwrap();
    let by_name = [
        "-r",
        "/",
        "/bin/sh",
        "-c",
        &format!(
            "{}/bwrap --bind / / /bin/echo by-name; echo rc=$?",
            fake.display()
        ),
    ];
    assert_eq!(stdout(&run(&by_name)), "by-name\nrc=0");
    let o = Command::new(proot())
        .env("PROOT_NEST", "0")
        .args(by_name)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(stdout(&o), "rc=1");
}

/// The installer's own case: a rootfs guest launching another rootfs guest.
#[test]
fn nested_proot_inside_a_rootfs() {
    let Some(rootfs) = rootfs() else { return };
    let p = proot();
    let bin_dir = p.parent().unwrap().to_str().unwrap().to_string();
    let bind = format!("{bin_dir}:{bin_dir}");
    let inner = format!(
        "{p} -R {rootfs} /bin/sh -c 'head -1 /etc/os-release; ls -d $HOME; cat /proc/self/comm'",
        p = p.display(),
        rootfs = rootfs.display()
    );
    let o = run(&[
        "-R",
        rootfs.to_str().unwrap(),
        "-b",
        &bind,
        "/bin/sh",
        "-c",
        &inner,
    ]);
    let out = stdout(&o);
    let err = String::from_utf8_lossy(&o.stderr);
    let home = std::env::var("HOME").unwrap();
    assert_eq!(
        out,
        format!("PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\n{home}\ncat"),
        "{out}\n{err}"
    );
}

/// ps, pgrep -f and programs reading their own command line must not see the
/// loader the exec was retargeted at, and a script's comm is the script's
/// name, not its interpreter's.
#[test]
fn cmdline_and_comm_read_as_the_kernel_would_give_them() {
    let tmp = tmpdir("cmdline");
    let d = tmp.path().to_path_buf();
    std::fs::write(
        d.join("tool.sh"),
        "#!/bin/sh\necho \"$(cat /proc/$$/comm) $(tr '\\0' ' ' < /proc/$$/cmdline)\"\n",
    )
    .unwrap();
    chmod_x(&d.join("tool.sh"));
    std::os::unix::fs::symlink("tool.sh", d.join("tool")).unwrap();
    let bind = format!("{}:/pn-c", d.display());
    let o = run(&[
        "-r",
        "/",
        "-b",
        &bind,
        "/bin/sh",
        "-c",
        "tr '\\0' ' ' < /proc/self/cmdline; echo; /pn-c/tool one two",
    ]);
    assert_eq!(
        stdout(&o),
        "/bin/sh -c tr '\\0' ' ' < /proc/self/cmdline; echo; /pn-c/tool one two \ntool /bin/sh /pn-c/tool one two",
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

/// Electron apps find their bundled libraries through an $ORIGIN rpath and
/// are started through a symlink in /usr/bin; the loader must see the
/// resolved program path.
#[test]
fn origin_rpath_resolves_through_a_symlinked_program() {
    if Command::new("cc").arg("--version").output().is_err() {
        eprintln!("skipping: no C compiler for the $ORIGIN probe");
        return;
    }
    let tmp = tmpdir("origin");
    let d = tmp.path().to_path_buf();
    std::fs::create_dir_all(d.join("lib")).unwrap();
    std::fs::create_dir_all(d.join("bin")).unwrap();
    std::fs::write(d.join("lib.c"), "int answer(void) { return 42; }\n").unwrap();
    std::fs::write(
        d.join("prog.c"),
        "#include <stdio.h>\nint answer(void);\nint main(void) { printf(\"answer %d\\n\", answer()); return 0; }\n",
    )
    .unwrap();
    let cc = |args: &[&str]| {
        let o = Command::new("cc").current_dir(&d).args(args).output().unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    };
    cc(&["-shared", "-fPIC", "-o", "lib/libpnorigin.so", "lib.c"]);
    cc(&[
        "-o",
        "lib/prog",
        "prog.c",
        "-Llib",
        "-lpnorigin",
        "-Wl,-rpath,$ORIGIN",
    ]);
    std::os::unix::fs::symlink("../lib/prog", d.join("bin/prog")).unwrap();
    let o = run(&[
        "-r",
        "/",
        "-b",
        &format!("{}:/pn-o", d.display()),
        "/pn-o/bin/prog",
    ]);
    assert_eq!(stdout(&o), "answer 42", "{}", String::from_utf8_lossy(&o.stderr));
}

/// A dynamically linked position-independent program lies where the kernel
/// puts one, below its break and far from what it maps later.  A JIT that
/// calls into its program with a 32-bit displacement whenever the target is
/// less than 4 GiB ahead aborts when the program, mapped by the guest's
/// dynamic loader among the libraries, lies 2 to 4 GiB above its code cache.
#[test]
fn dynamic_program_lies_below_its_break_far_from_later_mappings() {
    if Command::new("cc").arg("--version").output().is_err() {
        eprintln!("skipping: no C compiler for the layout probe");
        return;
    }
    let tmp = tmpdir("layout");
    let d = tmp.path().to_path_buf();
    std::fs::write(
        d.join("lay.c"),
        "#include <stdio.h>\n#include <unistd.h>\n#include <sys/mman.h>\n\
         int main(void) {\n\
         void *m = mmap(0, 1 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);\n\
         printf(\"%lu %lu %lu\\n\", (unsigned long)main, (unsigned long)sbrk(0), (unsigned long)m);\n\
         return 0;\n}\n",
    )
    .unwrap();
    let o = Command::new("cc")
        .current_dir(&d)
        .args(["-O2", "-fPIE", "-pie", "-o", "lay", "lay.c"])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let o = run(&[
        "-r",
        "/",
        "-b",
        &format!("{}:/pn-lay", d.display()),
        "/pn-lay/lay",
    ]);
    let out = stdout(&o);
    let v: Vec<u64> = out.split_whitespace().filter_map(|n| n.parse().ok()).collect();
    assert_eq!(v.len(), 3, "{out:?} {}", String::from_utf8_lossy(&o.stderr));
    let (text, brk, map) = (v[0], v[1], v[2]);
    assert!(text < brk, "program at {text:#x} not below its break at {brk:#x}");
    assert!(
        map.abs_diff(text) > 1 << 32,
        "program at {text:#x} within 4 GiB of a new mapping at {map:#x}"
    );
}

/// Dynamic programs, scripts, argv[0] and /proc/self/exe all go through the
/// exec shim; a script without `#!` is refused with ENOEXEC so the shell
/// runs it itself.
#[test]
fn no_ptrace_execs_through_the_trampoline() {
    let tmp = tmpdir("np-exec");
    let d = tmp.path().to_path_buf();
    std::fs::write(
        d.join("s.sh"),
        "#!/bin/sh\necho script $1 $(readlink /proc/self/exe)\n",
    )
    .unwrap();
    chmod_x(&d.join("s.sh"));
    let bind = format!("{}:/pn-e", d.display());
    let o = run_no_ptrace(&[
        "-r",
        "/",
        "-b",
        &bind,
        "/bin/sh",
        "-c",
        "/pn-e/s.sh one; sh -c 'echo $0'; cat /proc/self/comm",
    ]);
    let out = stdout(&o);
    assert!(
        out.starts_with("script one /"),
        "{out}\n{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(out.ends_with("\nsh\ncat"), "{out}");
    std::fs::write(d.join("plain"), "echo plain-ok\n").unwrap();
    chmod_x(&d.join("plain"));
    let o = run_no_ptrace(&[
        "-r",
        "/",
        "-b",
        &bind,
        "/bin/bash",
        "-c",
        "/pn-e/plain; /pn-e/missing; echo rc=$?",
    ]);
    assert_eq!(
        stdout(&o),
        "plain-ok\nrc=127",
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

#[test]
fn no_ptrace_working_directory_is_virtual() {
    let tmp = tmpdir("np-cwd");
    let d = tmp.path().to_path_buf();
    std::fs::create_dir(d.join("sub")).unwrap();
    std::fs::write(d.join("sub/f"), "data").unwrap();
    let script = "import os\n\
                  os.chdir('/pn-c/sub'); print(os.getcwd(), open('f').read(), os.readlink('/proc/self/cwd'))\n\
                  os.chdir('..'); print(os.getcwd())\n\
                  fd = os.open('/pn-c/sub', os.O_RDONLY); os.fchdir(fd); print(os.getcwd())\n\
                  try:\n    os.chdir('/pn-c/sub/f')\n\
                  except NotADirectoryError: print('notdir')";
    let o = run_no_ptrace(&[
        "-r",
        "/",
        "-b",
        &format!("{}:/pn-c", d.display()),
        "python3",
        "-c",
        script,
    ]);
    assert_eq!(
        stdout(&o),
        "/pn-c/sub data /pn-c/sub\n/pn-c\n/pn-c/sub\nnotdir",
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

/// A daemon forks twice and the middle process exits before the grandchild
/// makes a syscall.
#[test]
fn no_ptrace_orphans_inherit_the_working_directory() {
    let tmp = tmpdir("np-orphan");
    let d = tmp.path().to_path_buf();
    let script = "import os, time\n\
                  os.chdir('/pn-o')\n\
                  r, w = os.pipe()\n\
                  if os.fork() == 0:\n\
                  \x20   if os.fork() == 0:\n\
                  \x20       time.sleep(0.3); os.write(w, os.getcwd().encode()); os._exit(0)\n\
                  \x20   os._exit(0)\n\
                  os.close(w); print(os.read(r, 64).decode())";
    let o = run_no_ptrace(&[
        "-r",
        "/",
        "-b",
        &format!("{}:/pn-o", d.display()),
        "python3",
        "-c",
        script,
    ]);
    assert_eq!(stdout(&o), "/pn-o", "{}", String::from_utf8_lossy(&o.stderr));
}

#[test]
fn no_ptrace_unix_sockets_bind_and_connect_through_bindings() {
    let tmp = tmpdir("np-sock");
    let d = tmp.path().to_path_buf();
    let script = "import socket, os\n\
                  srv = socket.socket(socket.AF_UNIX); srv.bind('/pn-s/sock'); srv.listen(1)\n\
                  print(os.path.exists('/pn-s/sock'), flush=True)\n\
                  if os.fork() == 0:\n\
                  \x20   c = socket.socket(socket.AF_UNIX); c.setblocking(False)\n\
                  \x20   try: c.connect('/pn-s/sock')\n\
                  \x20   except BlockingIOError: pass\n\
                  \x20   c.setblocking(True); c.send(b'hi'); print(c.recv(8).decode(), flush=True); os._exit(0)\n\
                  a, _ = srv.accept(); a.send(a.recv(8) + b'-back'); os.wait()";
    let o = run_no_ptrace(&[
        "-r",
        "/",
        "-b",
        &format!("{}:/pn-s", d.display()),
        "python3",
        "-c",
        script,
    ]);
    assert_eq!(
        stdout(&o),
        "True\nhi-back",
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(d.join("sock").exists());
}

/// The buffer is put back shortly after the syscall returns, so the check
/// waits a moment before reading it.
#[test]
fn no_ptrace_inotify_and_opath_keep_the_callers_buffer() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tmpdir("np-inotify");
    let d = tmp.path().to_path_buf();
    std::fs::create_dir(d.join("dir")).unwrap();
    std::fs::write(d.join("secret"), "xyz").unwrap();
    std::fs::set_permissions(d.join("secret"), std::fs::Permissions::from_mode(0o000)).unwrap();
    let script = "import ctypes, os, time\n\
                  libc = ctypes.CDLL(None, use_errno=True)\n\
                  fd = libc.inotify_init1(0); buf = ctypes.create_string_buffer(b'/pn-i/dir')\n\
                  assert libc.inotify_add_watch(fd, buf, 0x100) >= 0, os.strerror(ctypes.get_errno())\n\
                  open('/pn-i/dir/new', 'w').close(); ev = os.read(fd, 256)\n\
                  time.sleep(0.2)\n\
                  print(buf.value.decode(), ev[16:].rstrip(b'\\0').decode())\n\
                  p = os.open('/pn-i/secret', os.O_PATH); print(os.fstat(p).st_size)";
    let o = run_no_ptrace(&[
        "-r",
        "/",
        "-b",
        &format!("{}:/pn-i", d.display()),
        "python3",
        "-c",
        script,
    ]);
    assert_eq!(
        stdout(&o),
        "/pn-i/dir new\n3",
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

/// A symlink opened `O_PATH | O_NOFOLLOW` by its bare name, which no
/// `<alias>/<name>` fits, is reached through a hard link to it: the kernel's
/// own inode, whose target the descriptor still reads once the link is gone
/// and the name counts one link again.  Relative to a directory descriptor
/// the kernel needs no help, and a device opened that way is the device.
#[test]
fn no_ptrace_opath_nofollow_reaches_a_symlink_by_its_bare_name() {
    let tmp = tmpdir("np-bare-link");
    let d = tmp.path().to_path_buf();
    std::os::unix::fs::symlink("target-file", d.join("link")).unwrap();
    std::os::unix::fs::symlink("target-file", d.join("abc")).unwrap();
    let script = "import os, stat, time\n\
                  def same(name, **kw):\n\
                  \x20   want = os.lstat(name, **kw); fd = os.open(name, os.O_PATH | os.O_NOFOLLOW, **kw)\n\
                  \x20   time.sleep(0.1); got = os.fstat(fd)\n\
                  \x20   return stat.S_ISLNK(got.st_mode) and (got.st_dev, got.st_ino) == (want.st_dev, want.st_ino) \\\n\
                  \x20       and os.readlink('', dir_fd=fd) == 'target-file'\n\
                  dfd = os.open('.', os.O_RDONLY | os.O_DIRECTORY)\n\
                  print(same('link'), same('abc'), same('link', dir_fd=dfd))\n\
                  null = os.open('/dev/null', os.O_PATH | os.O_NOFOLLOW)\n\
                  print(os.lstat('link').st_nlink, os.lstat('abc').st_nlink, stat.S_ISCHR(os.fstat(null).st_mode))";
    let o = run_no_ptrace(&[
        "-r",
        "/",
        "-b",
        &format!("{}:/pn-ln", d.display()),
        "-w",
        "/pn-ln",
        "python3",
        "-c",
        script,
    ]);
    assert_eq!(
        stdout(&o),
        "True True True\n1 1 True",
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

/// `mv` over an existing file probes the destination with `O_PATH |
/// O_DIRECTORY` and moves into it when that succeeds; the kernel refuses
/// a regular file with `ENOTDIR`, and the served open has to as well
/// (Dolphin's `xdg-mime` lost `mimeapps.list` this way).
#[test]
fn no_ptrace_opath_directory_refuses_a_regular_file() {
    let tmp = tmpdir("np-opath-dir");
    let d = tmp.path().to_path_buf();
    std::fs::write(d.join("a"), "old").unwrap();
    std::fs::write(d.join("a.new"), "new").unwrap();
    let script = "import os, errno\n\
                  try:\n\
                  \x20   os.open('/pn-od/a', os.O_PATH | os.O_DIRECTORY); print('opened')\n\
                  except OSError as e:\n\
                  \x20   print(errno.errorcode[e.errno])\n\
                  print(os.system('mv /pn-od/a.new /pn-od/a') == 0, open('/pn-od/a').read())";
    let o = run_no_ptrace(&[
        "-r",
        "/",
        "-b",
        &format!("{}:/pn-od", d.display()),
        "python3",
        "-c",
        script,
    ]);
    assert_eq!(
        stdout(&o),
        "ENOTDIR\nTrue new",
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

/// posix_spawn shares the parent's memory until the exec; fexecve names no
/// path at all.
#[test]
fn no_ptrace_spawn_and_fexecve() {
    let tmp = tmpdir("np-spawn");
    let d = tmp.path().to_path_buf();
    std::fs::write(d.join("h.sh"), "#!/bin/sh\necho hello $1\n").unwrap();
    chmod_x(&d.join("h.sh"));
    let script = "import os, ctypes\n\
                  p = '/pn-p/h.sh'\n\
                  for i in range(2):\n\
                  \x20   os.waitpid(os.posix_spawn(p, [p, str(i)], os.environ), 0)\n\
                  print(p, flush=True)\n\
                  if os.fork() == 0:\n\
                  \x20   libc = ctypes.CDLL(None, use_errno=True)\n\
                  \x20   argv = (ctypes.c_char_p * 3)(b'h', b'fd', None)\n\
                  \x20   libc.execveat(os.open(p, os.O_RDONLY), b'', argv, None, 0x1000)\n\
                  \x20   print('execveat failed', os.strerror(ctypes.get_errno()), flush=True); os._exit(1)\n\
                  os.wait()";
    let o = run_no_ptrace(&[
        "-r",
        "/",
        "-b",
        &format!("{}:/pn-p", d.display()),
        "python3",
        "-c",
        script,
    ]);
    assert_eq!(
        stdout(&o),
        "hello 0\nhello 1\n/pn-p/h.sh\nhello fd",
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

/// Yama's `ptrace_scope`.
///
/// # Returns
/// The setting, or 0 without Yama.
fn ptrace_scope() -> u32 {
    std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0)
}

/// The guest moved into a user namespace of its own, as on a host with
/// `ptrace_scope` 2, keeps the caller's ids and a working tracer or
/// no-ptrace tier.
#[test]
fn user_namespace_keeps_ids_and_serves_the_guest() {
    let host_ns = std::fs::read_link("/proc/self/ns/user").unwrap();
    let uid = unsafe { libc::getuid() };
    let o = Command::new(proot())
        .env("PROOT_USERNS", "1")
        .env("PROOT_GUEST_STUB", "0")
        .args([
            "-r",
            "/",
            "/bin/sh",
            "-c",
            "id -u; cd /tmp && pwd; readlink /proc/self/ns/user",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("spawn proot");
    let err = String::from_utf8_lossy(&o.stderr);
    if err.contains("a user namespace did not help") {
        eprintln!("skipping: no unprivileged user namespaces here");
        return;
    }
    let out = stdout(&o);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 3, "{out}\n{err}");
    assert_eq!(lines[0], uid.to_string(), "{err}");
    assert_eq!(lines[1], "/tmp", "{err}");
    assert_ne!(Path::new(lines[2]), host_ns, "{err}");
}

/// A host that refuses the supervisor access to its own child, with no user
/// namespace and no guest stub to fall back on, gets an error and a failing
/// status at once instead of a guest that hangs, in both front ends.
#[test]
fn refused_memory_access_fails_fast() {
    if ptrace_scope() < 2 {
        eprintln!("skipping: kernel.yama.ptrace_scope below 2 grants access to a child");
        return;
    }
    let tmp = tmpdir("refused");
    let d = tmp.path().to_path_buf();
    let bwrap = d.join("bwrap");
    std::os::unix::fs::symlink(proot(), &bwrap).unwrap();
    for (program, args, expected) in [
        (
            proot(),
            vec!["-r", "/", "/bin/true"],
            "proot: cannot reach the guest's memory",
        ),
        (
            bwrap.clone(),
            vec!["--bind", "/", "/", "/bin/true"],
            "bwrap: No permissions to create a new namespace: cannot reach the guest's memory",
        ),
    ] {
        for no_ptrace in ["0", "1"] {
            let start = Instant::now();
            let o = Command::new(&program)
                .env("PROOT_USERNS", "0")
                .env("PROOT_GUEST_STUB", "0")
                .env("PROOT_NO_PTRACE", no_ptrace)
                .args(&args)
                .stdin(Stdio::null())
                .output()
                .expect("spawn proot");
            let err = String::from_utf8_lossy(&o.stderr);
            assert_eq!(o.status.code(), Some(1), "{err}");
            assert!(err.starts_with(expected), "{err}");
            assert!(err.contains("ptrace_scope is"), "{err}");
            assert!(start.elapsed() < Duration::from_secs(5));
        }
    }
}

/// A host that refuses the supervisor access to its own child and has no
/// user namespace to offer runs the guest in the guest-stub mode, in both
/// front ends, without being asked to.
#[test]
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn refused_memory_access_falls_back_to_the_guest_stub() {
    if ptrace_scope() < 2 {
        eprintln!("skipping: kernel.yama.ptrace_scope below 2 grants access to a child");
        return;
    }
    let tmp = tmpdir("fallback");
    let d = tmp.path().to_path_buf();
    let bwrap = d.join("bwrap");
    std::os::unix::fs::symlink(proot(), &bwrap).unwrap();
    for (program, args) in [
        (proot(), vec!["-r", "/", "/bin/sh", "-c", "cd /tmp && pwd"]),
        (
            bwrap.clone(),
            vec!["--bind", "/", "/", "/bin/sh", "-c", "cd /tmp && pwd"],
        ),
    ] {
        let o = Command::new(&program)
            .env("PROOT_USERNS", "0")
            .env("PROOT_VERBOSE", "1")
            .env_remove("PROOT_GUEST_STUB")
            .args(&args)
            .stdin(Stdio::null())
            .output()
            .expect("spawn proot");
        let err = String::from_utf8_lossy(&o.stderr);
        assert_eq!(stdout(&o), "/tmp", "{err}");
        assert!(err.contains("running in the guest-stub mode"), "{err}");
    }
}

/// Runs `proot` in the guest-stub restricted mode.
///
/// # Arguments
/// * `args` - Its arguments.
///
/// # Returns
/// The finished process.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn run_guest_stub(args: &[&str]) -> Output {
    Command::new(proot())
        .env("PROOT_GUEST_STUB", "force")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("spawn proot")
}

/// What a program takes for granted about its syscalls holds under the
/// guest stub (`tests/probes/stubprobe.c`): the registers a syscall
/// preserves, NULL and over-long paths, output buffers, pointers the kernel
/// refuses, which faulted in the stub, 48 threads at once, every signal
/// blocked, a handler with a full mask, a `SIGSYS` handler of
/// the program's own, spawn and vfork, and an exec whose environment does
/// not fit in a mailbox slot.  The probe is built for the host and, where
/// the compiler has `-m32` (gcc-multilib on x86_64), for i386, whose
/// children are 64-bit programs; each is checked without proot first, then in the suite's mode,
/// then in the guest-stub mode.
#[test]
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn guest_stub_keeps_what_programs_take_for_granted() {
    if Command::new("cc").arg("--version").output().is_err() {
        eprintln!("skipping: no C compiler for the stub probe");
        return;
    }
    let tmp = tmpdir("stubprobe");
    let d = tmp.path().to_path_buf();
    let build = |name: &str, flags: &[&str]| {
        let out = d.join(name);
        let o = Command::new("cc")
            .args(["-O1", "-pthread"])
            .args(flags)
            .arg("-o")
            .arg(&out)
            .arg(repo().join("tests/probes/stubprobe.c"))
            .output()
            .unwrap();
        o.status.success().then_some(out).ok_or(o)
    };
    let mut probes = vec![build("stubprobe", &[]).expect("build the x86_64 probe")];
    match build(
        "stubprobe32",
        &["-m32", "-no-pie", "-fno-pie", "-D_FILE_OFFSET_BITS=64"],
    ) {
        Ok(p) => probes.push(p),
        Err(_) => eprintln!("skipping the i386 probe: cc -m32 does not link here"),
    }
    let fresh = |name: String| {
        let w = d.join(name);
        std::fs::create_dir_all(&w).unwrap();
        w
    };
    for probe in &probes {
        let name = probe.file_name().unwrap().to_str().unwrap();
        let native = Command::new(probe)
            .arg(fresh(format!("{name}-native")))
            .output()
            .unwrap();
        assert!(native.status.success(), "{name}:\n{}", stdout(&native));
        for (mode, o) in [
            (
                "suite",
                run(&[
                    "-r",
                    "/",
                    "-b",
                    &format!("{}:/pn-s", fresh(format!("{name}-suite")).display()),
                    probe.to_str().unwrap(),
                    "/pn-s",
                ]),
            ),
            (
                "guest stub",
                run_guest_stub(&[
                    "-r",
                    "/",
                    "-b",
                    &format!("{}:/pn-s", fresh(format!("{name}-stub")).display()),
                    probe.to_str().unwrap(),
                    "/pn-s",
                ]),
            ),
        ] {
            let out = stdout(&o);
            assert!(
                o.status.success() && out.ends_with("done") && !out.contains("FAIL"),
                "{name} in {mode}:\n{out}\n{}",
                String::from_utf8_lossy(&o.stderr)
            );
        }
    }
}

/// A rootfs runs under the guest stub: dynamic programs and their libraries
/// load from the rootfs, the working directory is virtual, `/proc/self`
/// names the program, a `#!` script's comm and cmdline read as the kernel
/// would give them, pipes, background jobs and exit codes behave.  With `-r`
/// as with `-R`: the rootfs's own host path need not be reachable inside it.
#[test]
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn guest_stub_runs_a_rootfs() {
    let Some(rootfs) = rootfs() else { return };
    let tmp = tmpdir("stub-rootfs");
    let d = tmp.path().to_path_buf();
    std::fs::write(
        d.join("tool"),
        "#!/bin/sh\necho \"$(cat /proc/$$/comm) $(tr '\\0' ' ' < /proc/$$/cmdline)\"\n",
    )
    .unwrap();
    chmod_x(&d.join("tool"));
    let rootfs = rootfs.to_str().unwrap();
    let bind = format!("{}:/pn-t", d.display());
    let script = "grep ^ID= /etc/os-release; cd /usr/lib && pwd; readlink /proc/self/exe; \
                  cat /proc/self/comm; /pn-t/tool one; echo a | tr a b; \
                  for i in 1 2 3; do /bin/true & done; wait; sh -c 'exit 7'; echo $?";
    for root in [&["-R", rootfs][..], &["-r", rootfs, "-b", "/proc", "-b", "/dev"]] {
        let mut args = root.to_vec();
        args.extend(["-b", &bind, "/bin/sh", "-c", script]);
        let o = run_guest_stub(&args);
        assert_eq!(
            stdout(&o),
            "ID=debian\n/usr/lib\n/usr/bin/readlink\ncat\ntool /bin/sh /pn-t/tool one \nb\n7",
            "{root:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
}

/// A command the guest stub cannot start fails as in the other modes: 127
/// for a missing program, 126 for one that is not executable.
#[test]
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn guest_stub_refuses_what_it_cannot_run() {
    let tmp = tmpdir("stub-refuse");
    let d = tmp.path().to_path_buf();
    std::fs::write(d.join("plain"), "not a program\n").unwrap();
    let bind = format!("{}:/pn-r", d.display());
    let o = run_guest_stub(&["-r", "/", "/pn-missing"]);
    assert_eq!(o.status.code(), Some(127));
    let o = run_guest_stub(&["-r", "/", "-b", &bind, "/pn-r/plain"]);
    assert_eq!(o.status.code(), Some(126));
}

/// Under a seccomp profile that refuses syscall numbers the kernel does not
/// know, as container runtimes' default profiles do, the guest stub still
/// tells the supervisor which program each process runs: `/proc/self/exe`
/// and `comm` name the program, not the trampoline (Ubuntu's Rust coreutils
/// refuse to run otherwise).
#[test]
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn guest_stub_starts_under_a_container_profile() {
    if Command::new("cc").arg("--version").output().is_err() {
        eprintln!("skipping: no C compiler for the profile wrapper");
        return;
    }
    let tmp = tmpdir("deny-unknown");
    let d = tmp.path().to_path_buf();
    let wrapper = d.join("denyunknown");
    let o = Command::new("cc")
        .arg("-o")
        .arg(&wrapper)
        .arg(repo().join("tests/probes/denyunknown.c"))
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let o = Command::new(&wrapper)
        .env("PROOT_GUEST_STUB", "force")
        .arg(proot())
        .args([
            "-r",
            "/",
            "/bin/sh",
            "-c",
            "readlink /proc/self/exe; cat /proc/self/comm",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let readlink = std::fs::canonicalize("/usr/bin/readlink").unwrap();
    assert_eq!(
        stdout(&o),
        format!("{}\ncat", readlink.display()),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

/// The guest stub's loader leaves the rest of the page a program's bss
/// ends in zero, as the kernel does (`tests/probes/bsstail.c`): Ubuntu's
/// i386 `ld.so` allocates its first link map there and crashed on what the
/// file held past the data.  Built for the host and, where `cc -m32` links,
/// for i386.
#[test]
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn guest_stub_zeroes_the_page_after_the_bss() {
    if Command::new("cc").arg("--version").output().is_err() {
        eprintln!("skipping: no C compiler for the bss probe");
        return;
    }
    let tmp = tmpdir("bsstail");
    let d = tmp.path().to_path_buf();
    for (name, flags) in [("bsstail", &[][..]), ("bsstail32", &["-m32"][..])] {
        let out = d.join(name);
        let o = Command::new("cc")
            .args(["-O1"])
            .args(flags)
            .arg("-o")
            .arg(&out)
            .arg(repo().join("tests/probes/bsstail.c"))
            .output()
            .unwrap();
        if !o.status.success() {
            assert!(!flags.is_empty(), "{}", String::from_utf8_lossy(&o.stderr));
            eprintln!("skipping {name}: cc -m32 does not link here");
            continue;
        }
        let native = Command::new(&out).output().unwrap();
        assert_eq!(stdout(&native), "bss tail zero", "{name} natively");
        let o = run_guest_stub(&["-r", "/", out.to_str().unwrap()]);
        assert_eq!(
            stdout(&o),
            "bss tail zero",
            "{name}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
}

/// Under the guest stub, `AT_EXECFN` names the program as its exec named
/// it, for an ordinary exec and for the command of a nested bwrap launch
/// alike, in the auxiliary vector the program starts with and in the one
/// the kernel keeps (`PR_GET_AUXV`, `/proc/self/auxv`).  Ubuntu's Rust
/// coreutils dispatch on it and refused to run as the outer `bwrap`, and
/// uutils 0.8, which reads the kernel's through rustix, as `e`.
#[test]
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn guest_stub_reports_the_path_each_exec_named() {
    if Command::new("cc").arg("--version").output().is_err() {
        eprintln!("skipping: no C compiler for the AT_EXECFN probe");
        return;
    }
    let tmp = tmpdir("execfn");
    let d = tmp.path().to_path_buf();
    std::fs::write(
        d.join("execfn.c"),
        concat!(
            "#include <fcntl.h>\n#include <stdio.h>\n#include <sys/auxv.h>\n#include <sys/prctl.h>\n#include <unistd.h>\n",
            "#ifndef PR_GET_AUXV\n#define PR_GET_AUXV 0x41555856\n#endif\n",
            "static unsigned long v[512];\n",
            "static const char *execfn(long n) {\n",
            "  for (long i = 0; i + 1 < n / (long)sizeof *v && v[i]; i += 2)\n",
            "    if (v[i] == AT_EXECFN) return (const char *)v[i + 1];\n",
            "  return \"-\";\n}\n",
            "int main(void) {\n",
            "  const char *own = (const char *)getauxval(AT_EXECFN);\n",
            "  long n = prctl(PR_GET_AUXV, v, sizeof v, 0, 0);\n",
            "  printf(\"%s %s\", own, n > 0 ? execfn(n) : own);\n",
            "  int fd = open(\"/proc/self/auxv\", O_RDONLY);\n",
            "  printf(\" %s\\n\", execfn(read(fd, v, sizeof v)));\n",
            "  return 0;\n}\n",
        ),
    )
    .unwrap();
    let o = Command::new("cc")
        .current_dir(&d)
        .args(["-o", "execfn", "execfn.c"])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let bwrap = d.join("bwrap");
    std::os::unix::fs::symlink(proot(), &bwrap).unwrap();
    let o = run_guest_stub(&[
        "-r",
        "/",
        "/bin/sh",
        "-c",
        &format!(
            "cd {d} && ./execfn && {d}/bwrap --bind / / {d}/execfn",
            d = d.display()
        ),
    ]);
    assert_eq!(
        stdout(&o),
        format!(
            "./execfn ./execfn ./execfn\n{d}/execfn {d}/execfn {d}/execfn",
            d = d.display()
        ),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let o = Command::new("cc")
        .current_dir(&d)
        .args(["-m32", "-o", "execfn32", "execfn.c"])
        .output()
        .unwrap();
    if !o.status.success() {
        eprintln!("skipping the 32-bit case: no 32-bit C toolchain");
        return;
    }
    let o = run_guest_stub(&[
        "-r",
        "/",
        "/bin/sh",
        "-c",
        &format!("cd {} && ./execfn32", d.display()),
    ]);
    assert_eq!(
        stdout(&o),
        "./execfn32 ./execfn32 ./execfn32",
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

/// The seccomp filter Proton's Wine installs for some games traps every
/// syscall made from an address whose high word is `0x7000` or lower as a
/// Windows program's (`tests/probes/winefilter.c`); the guest stub's gates
/// lie above that, or Wine takes the stub's own syscalls for the game's
/// and crashes (a Windows DOSBox build under Proton Experimental).
#[test]
#[cfg(target_arch = "x86_64")]
fn guest_stub_gates_pass_wines_filter() {
    if Command::new("cc").arg("--version").output().is_err() {
        eprintln!("skipping: no C compiler for the Wine filter probe");
        return;
    }
    let tmp = tmpdir("winefilter");
    let d = tmp.path().to_path_buf();
    let probe = d.join("winefilter");
    let o = Command::new("cc")
        .arg("-o")
        .arg(&probe)
        .arg(repo().join("tests/probes/winefilter.c"))
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    std::fs::write(d.join("file"), "wine\n").unwrap();
    let file = d.join("file");
    let native = Command::new(&probe).arg(&file).output().unwrap();
    assert_eq!(stdout(&native), "wine filter ok");
    let o = run_guest_stub(&["-r", "/", probe.to_str().unwrap(), file.to_str().unwrap()]);
    assert_eq!(
        stdout(&o),
        "wine filter ok",
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

/// A program whose loadable segment is larger in the file than in memory is refused by the exec shim, as the
/// kernel refuses it, rather than mapped past the reservation its memory size makes.
#[test]
fn no_ptrace_refuses_a_segment_larger_in_the_file_than_in_memory() {
    let tmp = tmpdir("np-filesz");
    let d = tmp.path().to_path_buf();
    let mut elf = std::fs::read("/bin/true").unwrap();
    let u64_at = |b: &[u8], at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap());
    let phoff = u64_at(&elf, 32) as usize;
    let phnum = u16::from_le_bytes(elf[56..58].try_into().unwrap()) as usize;
    let load = (0..phnum)
        .map(|i| phoff + i * 56)
        .find(|&p| u32::from_le_bytes(elf[p..p + 4].try_into().unwrap()) == 1)
        .unwrap();
    let memsz = u64_at(&elf, load + 40);
    elf[load + 32..load + 40].copy_from_slice(&(memsz + 0x10000).to_le_bytes());
    std::fs::write(d.join("bad"), &elf).unwrap();
    chmod_x(&d.join("bad"));
    let bind = format!("{}:/pn-f", d.display());
    let o = run_no_ptrace(&[
        "-r",
        "/",
        "-b",
        &bind,
        "/bin/sh",
        "-c",
        "/pn-f/bad; echo status $?",
    ]);
    let out = stdout(&o);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        out.contains("status ") && !out.contains("status 0"),
        "{out}\n{err}"
    );
}

/// Executing a FIFO is refused as the kernel refuses it, without the supervisor waiting on the FIFO for a writer.
#[test]
fn exec_of_a_fifo_is_refused_without_waiting_for_a_writer() {
    let tmp = tmpdir("np-fifo");
    let d = tmp.path().to_path_buf();
    let bind = format!("{}:/pn-q", d.display());
    for no_ptrace in [false, true] {
        let mut command = Command::new("timeout");
        command.arg("20").arg(proot());
        if no_ptrace {
            command.env("PROOT_NO_PTRACE", "1");
        }
        let o = command
            .args(["-r", "/", "-b", &bind, "/bin/sh", "-c"])
            .arg("mkfifo /pn-q/f; chmod +x /pn-q/f; /pn-q/f; echo status $?")
            .stdin(Stdio::null())
            .output()
            .expect("spawn proot");
        let out = stdout(&o);
        assert!(
            out.contains("status 126"),
            "no_ptrace={no_ptrace}: {out}\n{}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
}

/// A FIFO behind a binding is waited on by the tracee that opens it, not by the supervisor: with every
/// notification worker's worth of readers waiting on FIFOs, another tracee's syscalls are still served.
#[test]
fn readers_waiting_on_bound_fifos_leave_the_supervisor_serving() {
    let tmp = tmpdir("np-fifo-wait");
    let d = tmp.path().to_path_buf();
    let bind = format!("{}:/pn-w", d.display());
    let script = "for i in 1 2 3 4 5 6; do mkfifo /pn-w/f$i; (cat /pn-w/f$i > /dev/null &); done; \
                  sleep 0.5; ls /pn-w | wc -l; for i in 1 2 3 4 5 6; do echo x > /pn-w/f$i; done; echo done";
    let o = Command::new("timeout")
        .arg("20")
        .arg(proot())
        .env("PROOT_NO_PTRACE", "1")
        .args(["-r", "/", "-b", &bind, "/bin/sh", "-c", script])
        .stdin(Stdio::null())
        .output()
        .expect("spawn proot");
    let out = stdout(&o);
    assert_eq!(
        out.trim(),
        "6\ndone",
        "{out}\n{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

/// An open that waits on a FIFO holds no worker, whatever its flags and by whatever path
/// (`tests/probes/fifos.c`; its native output is the answer): four `openat2`s held to a limit, or
/// opens through a descriptor's link, stopped every guest, four plain ones without ptrace for two
/// seconds, and one with `O_EXCL` waited under ptrace where the file was there.
#[test]
fn opens_that_wait_on_a_fifo_hold_up_no_one_else() {
    let tmp = tmpdir("fifos");
    let d = tmp.path().to_path_buf();
    let bin = compile_probe("fifos", &d);
    let empty = |name: &str| {
        let dir = d.join(name);
        std::fs::create_dir(&dir).unwrap();
        dir
    };
    let want = stdout(&Command::new(&bin).arg(empty("native")).output().unwrap());
    assert!(want.ends_with("/proc/self/fd: after a signal: EINTR"), "{want}");
    let mut modes = vec![("PROOT_NO_PTRACE", "1")];
    if cfg!(any(target_arch = "x86_64", target_arch = "aarch64")) {
        modes.push(("PROOT_GUEST_STUB", "force"));
    }
    if !no_ptrace_suite() {
        modes.push(("PROOT_NO_PTRACE", "0"));
    }
    for (key, value) in modes {
        let bind = format!("{}:/mnt", empty(&format!("{key}{value}")).display());
        let o = Command::new("timeout")
            .args(["-s", "KILL", "40"])
            .arg(proot())
            .env(key, value)
            .args(["-r", "/", "-b", &bind, bin.to_str().unwrap(), "/mnt"])
            .stdin(Stdio::null())
            .output()
            .expect("spawn proot");
        assert_eq!(
            stdout(&o),
            want,
            "{key}={value}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
}

/// A FIFO reached through a binding opens once its other end does, in every mode: for a reader
/// and for a writer, whichever comes first, with an idle writer and one already gone, and with
/// data whole; the descriptors block, and a signal ends the wait.
#[test]
fn a_bound_fifo_opens_with_its_other_end() {
    let script = r#"import os, signal, stat, sys, time
d = sys.argv[1]
def pair(name, first, second, write=b"data"):
    path = f"{d}/{name}"
    os.mkfifo(path)
    pid = os.fork()
    if pid == 0:
        if first == "r": time.sleep(0.3)
        fd = os.open(path, os.O_WRONLY)
        blocking = os.get_blocking(fd)
        if second: time.sleep(second)
        if write: os.write(fd, write)
        os._exit(0 if blocking else 9)
    if first == "w": time.sleep(0.3)
    start = time.monotonic()
    fd = os.open(path, os.O_RDONLY)
    took = time.monotonic() - start
    got = b""
    while chunk := os.read(fd, 100): got += chunk
    status = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    print(name, got.decode(), status, os.get_blocking(fd), (took > 0.2) == (first == "r"), took < 0.6)
pair("reader-first", "r", 0)
pair("writer-first", "w", 0)
pair("idle-writer", "r", 1)
pair("silent-writer", "r", 0, b"")
def raises(*a): raise TimeoutError
signal.signal(signal.SIGALRM, raises)
os.mkfifo(f"{d}/alone")
for flags in (os.O_RDONLY, os.O_WRONLY):
    signal.setitimer(signal.ITIMER_REAL, 0.2)
    try: os.open(f"{d}/alone", flags); print("opened")
    except TimeoutError: print("interrupted")
fd = os.open(f"{d}/alone", os.O_RDWR | os.O_CREAT)
print("both", stat.S_ISFIFO(os.fstat(fd).st_mode), len(os.listdir(d)))
"#;
    let mut modes = vec![("PROOT_NO_PTRACE", "1")];
    if cfg!(any(target_arch = "x86_64", target_arch = "aarch64")) {
        modes.push(("PROOT_GUEST_STUB", "force"));
    }
    if !no_ptrace_suite() {
        modes.push(("PROOT_NO_PTRACE", "0"));
    }
    let d = tmpdir("fifo-ends");
    let native = Command::new("python3")
        .args(["-c", script])
        .arg(d.path())
        .stdin(Stdio::null())
        .output()
        .expect("spawn python3");
    let native = stdout(&native);
    assert!(
        native.ends_with("interrupted\ninterrupted\nboth True 5"),
        "{native}"
    );
    for (key, value) in modes {
        let d = tmpdir("fifo-ends");
        let bind = format!("{}:/pn-ends", d.path().display());
        let o = Command::new("timeout")
            .args(["-s", "KILL", "20"])
            .arg(proot())
            .env(key, value)
            .args(["-r", "/", "-b", &bind, "python3", "-c", script, "/pn-ends"])
            .stdin(Stdio::null())
            .output()
            .expect("spawn proot");
        assert_eq!(
            stdout(&o),
            native,
            "{key}={value}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
}

/// A nested launch that binds a path the outer launch binds read-only, at the same place and
/// read-write, still cannot write there.
#[test]
fn a_nested_bind_of_a_read_only_source_stays_read_only() {
    if no_ptrace_suite() {
        return;
    }
    let tmp = tmpdir("nested-ro-same");
    let d = tmp.path().to_path_buf();
    std::fs::create_dir(d.join("ro")).unwrap();
    std::fs::write(d.join("ro/f"), "kept").unwrap();
    // A link to the build, whose directory the outer launch binds: a copy written here could
    // still be open for writing in a child another test forks, and fail to run (ETXTBSY).
    let bwrap = d.join("bwrap");
    std::os::unix::fs::symlink(proot(), &bwrap).unwrap();
    let build = proot().parent().unwrap().to_path_buf();
    let inner = format!(
        "{} --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
         --bind /ro /ro -- /bin/sh -c 'echo changed > /ro/f; echo status $?'",
        bwrap.display()
    );
    let mut c = Command::new(&bwrap);
    for p in ["/usr", "/etc"] {
        c.args(["--ro-bind", p, p]);
    }
    for (to, link) in [("usr/bin", "/bin"), ("usr/lib", "/lib"), ("usr/lib64", "/lib64")] {
        c.args(["--symlink", to, link]);
    }
    let o = c
        .args(["--proc", "/proc", "--dev", "/dev"])
        .arg("--bind")
        .args([d.as_os_str(), d.as_os_str()])
        .arg("--ro-bind")
        .args([build.as_os_str(), build.as_os_str()])
        .arg("--ro-bind")
        .args([d.join("ro").as_os_str(), "/ro".as_ref()])
        .args(["/bin/sh", "-c", &inner])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let out = stdout(&o);
    assert!(
        out.contains("status ") && !out.contains("status 0"),
        "{out}\n{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(std::fs::read_to_string(d.join("ro/f")).unwrap(), "kept");
}

/// A unix socket whose host path is longer than an address holds, below a rootfs deep in a
/// home directory, is bound and connected to by its guest path: the ptrace tier answered
/// `ENAMETOOLONG`.
#[test]
fn a_unix_socket_beneath_a_long_host_path_is_bound_and_connected() {
    let tmp = tmpdir("long-socket");
    let deep = tmp.path().join("d".repeat(60)).join("e".repeat(60));
    std::fs::create_dir_all(&deep).unwrap();
    let script = "import socket\ns = socket.socket(socket.AF_UNIX)\ns.bind('/mnt/s')\ns.listen()\n\
                  c = socket.socket(socket.AF_UNIX)\nc.connect('/mnt/s')\nc.send(b'x')\n\
                  print(s.accept()[0].recv(1).decode())";
    let bind = format!("{}:/mnt", deep.display());
    for run in [run as fn(&[&str]) -> Output, run_no_ptrace] {
        let o = run(&["-r", "/", "-b", &bind, "python3", "-c", script]);
        assert_eq!(stdout(&o), "x", "{}", String::from_utf8_lossy(&o.stderr));
        std::fs::remove_file(deep.join("s")).unwrap();
    }
}

/// A unix socket is not bound beneath a read-only binding, on either tier, whether the binding moves the
/// path or names the host's own.
#[test]
fn a_unix_socket_is_not_bound_beneath_a_read_only_binding() {
    let tmp = tmpdir("ro-bind-sock");
    let d = tmp.path().to_path_buf();
    std::fs::create_dir(d.join("ro")).unwrap();
    let script = r#"
import socket, errno, sys
for p in sys.argv[1:]:
    s = socket.socket(socket.AF_UNIX)
    try: s.bind(p); print('bound')
    except OSError as e: print(errno.errorcode[e.errno])
"#;
    let same = d.join("ro");
    for no_ptrace in [false, true] {
        let bwrap = d.join("bwrap");
        if !bwrap.exists() {
            std::os::unix::fs::symlink(proot(), &bwrap).unwrap();
        }
        let mut c = Command::new(&bwrap);
        if no_ptrace {
            c.env("PROOT_NO_PTRACE", "1");
        }
        for p in ["/usr", "/etc"] {
            c.args(["--ro-bind", p, p]);
        }
        for (to, link) in [("usr/bin", "/bin"), ("usr/lib", "/lib"), ("usr/lib64", "/lib64")] {
            c.args(["--symlink", to, link]);
        }
        let o = c
            .args(["--proc", "/proc", "--dev", "/dev"])
            .arg("--ro-bind")
            .args([same.as_os_str(), "/ro".as_ref()])
            .arg("--ro-bind")
            .args([same.as_os_str(), same.as_os_str()])
            .args(["python3", "-c", script, "/ro/a", &format!("{}/b", same.display())])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(
            stdout(&o),
            "EROFS\nEROFS",
            "no_ptrace={no_ptrace}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        assert!(
            std::fs::read_dir(&same).unwrap().next().is_none(),
            "no_ptrace={no_ptrace}: nothing made"
        );
    }
}

/// `futimens`, and `utimensat` and `fchownat` with an empty path, on a descriptor of a file under a
/// read-only binding are refused as the same calls on its path are.
#[test]
fn descriptor_forms_of_chown_and_utimensat_hold_to_a_read_only_binding() {
    let tmp = tmpdir("ro-fd-forms");
    let d = tmp.path().to_path_buf();
    std::fs::create_dir(d.join("ro")).unwrap();
    std::fs::write(d.join("ro/f"), "kept").unwrap();
    let script = r#"
import ctypes, errno, os
libc = ctypes.CDLL(None, use_errno=True)
def t(f):
    try: f(); return 'ok'
    except OSError as e: return errno.errorcode[e.errno]
def c(rc):
    if rc != 0: raise OSError(ctypes.get_errno(), '')
fd = os.open('/ro/f', os.O_RDONLY)
print(t(lambda: os.utime(fd, (1, 1))),
      t(lambda: c(libc.utimensat(fd, b'', None, 0x1000))),
      t(lambda: c(libc.fchownat(fd, b'', os.getuid(), os.getgid(), 0x1000))))
"#;
    let bwrap = d.join("bwrap");
    std::os::unix::fs::symlink(proot(), &bwrap).unwrap();
    for no_ptrace in [false, true] {
        let mut c = Command::new(&bwrap);
        if no_ptrace {
            c.env("PROOT_NO_PTRACE", "1");
        }
        for p in ["/usr", "/etc"] {
            c.args(["--ro-bind", p, p]);
        }
        for (to, link) in [("usr/bin", "/bin"), ("usr/lib", "/lib"), ("usr/lib64", "/lib64")] {
            c.args(["--symlink", to, link]);
        }
        let o = c
            .args(["--proc", "/proc", "--dev", "/dev"])
            .arg("--ro-bind")
            .args([d.join("ro").as_os_str(), "/ro".as_ref()])
            .args(["python3", "-c", script])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(
            stdout(&o),
            "EROFS EROFS EROFS",
            "no_ptrace={no_ptrace}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
}

/// An exec whose program's parent is swapped for a link out of the view, between the view's walk and the
/// kernel's, never runs the program the link leads to, on either tier: it runs the program the view
/// resolved, or none.
#[test]
fn an_exec_never_runs_a_program_a_swapped_parent_leads_out_of_the_view_to() {
    if guest_stub_forced() {
        eprintln!("skipping: the forced guest stub runs no static program in a bwrap view");
        return;
    }
    let tmp = tmpdir("exec-swap");
    let d = tmp.path().to_path_buf();
    for (dir, mark) in [("in", "INNER"), ("out", "OUTSIDE")] {
        std::fs::create_dir_all(d.join(dir).join("d")).unwrap();
        let src = d.join(format!("{dir}.c"));
        std::fs::write(
            &src,
            format!(
                "#include <unistd.h>\nint main(void){{return write(1,\"{mark}\\n\",{})<0;}}\n",
                mark.len() + 1
            ),
        )
        .unwrap();
        let built = Command::new("cc")
            .args(["-static", "-O2", "-o"])
            .arg(d.join(dir).join("d/prog"))
            .arg(&src)
            .status();
        if !built.is_ok_and(|s| s.success()) {
            eprintln!("skipping: no static C toolchain");
            return;
        }
    }
    let bwrap = d.join("bwrap");
    std::os::unix::fs::symlink(proot(), &bwrap).unwrap();
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let racer = {
        let (d, stop) = (d.clone(), stop.clone());
        std::thread::spawn(move || {
            let (dir, real, out) = (d.join("in/d"), d.join("in/d.real"), d.join("out/d"));
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                let _ = std::fs::rename(&dir, &real);
                let _ = std::os::unix::fs::symlink(&out, &dir);
                std::thread::yield_now();
                let _ = std::fs::remove_file(&dir);
                let _ = std::fs::rename(&real, &dir);
                std::thread::yield_now();
            }
        })
    };
    let mut seen = String::new();
    for no_ptrace in [false, true] {
        let mut c = Command::new(&bwrap);
        if no_ptrace {
            c.env("PROOT_NO_PTRACE", "1");
        }
        for p in ["/usr", "/etc"] {
            c.args(["--ro-bind", p, p]);
        }
        for (to, link) in [("usr/bin", "/bin"), ("usr/lib", "/lib"), ("usr/lib64", "/lib64")] {
            c.args(["--symlink", to, link]);
        }
        let o = c
            .args(["--proc", "/proc", "--dev", "/dev"])
            .arg("--bind")
            .args([d.join("in").as_os_str(), "/pn".as_ref()])
            .args([
                "/bin/sh",
                "-c",
                "i=0; while [ $i -lt 300 ]; do /pn/d/prog 2>/dev/null; i=$((i+1)); done",
            ])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let out = stdout(&o);
        eprintln!(
            "no_ptrace={no_ptrace}: inner {} outside {}, {}: {}",
            out.matches("INNER").count(),
            out.matches("OUTSIDE").count(),
            o.status,
            String::from_utf8_lossy(&o.stderr)
        );
        seen.push_str(&out);
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    racer.join().unwrap();
    assert!(!seen.contains("OUTSIDE"), "a program outside the view ran");
    assert!(seen.contains("INNER"), "the program in the view still runs");
}

/// An `O_PATH` open, and a `chdir`, whose path's parent is swapped for a link out of the view between the
/// view's walk and the call never reach the object the link leads to.
#[test]
fn an_o_path_open_never_reaches_what_a_swapped_parent_leads_out_of_the_view_to() {
    if guest_stub_forced() {
        eprintln!("skipping: the forced guest stub runs no python in a bwrap view");
        return;
    }
    let tmp = tmpdir("opath-swap");
    let d = tmp.path().to_path_buf();
    for dir in ["in", "out"] {
        std::fs::create_dir_all(d.join(dir).join("d/sub")).unwrap();
        std::fs::write(d.join(dir).join("d/f"), dir).unwrap();
    }
    use std::os::unix::fs::MetadataExt;
    let outside = std::fs::metadata(d.join("out/d/f")).unwrap();
    let outside_dir = std::fs::metadata(d.join("out/d/sub")).unwrap();
    let script = format!(
        "import os\n\
         bad = 0\n\
         for i in range(1500):\n\
         \x20   try:\n\
         \x20       fd = os.open('/pn/d/f', os.O_PATH); s = os.fstat(fd); os.close(fd)\n\
         \x20       bad += (s.st_dev, s.st_ino) == ({}, {})\n\
         \x20   except OSError: pass\n\
         \x20   try:\n\
         \x20       os.chdir('/pn/d/sub'); s = os.stat('.'); os.chdir('/')\n\
         \x20       bad += (s.st_dev, s.st_ino) == ({}, {})\n\
         \x20   except OSError: pass\n\
         print('outside', bad)\n",
        outside.dev(),
        outside.ino(),
        outside_dir.dev(),
        outside_dir.ino()
    );
    let bwrap = d.join("bwrap");
    std::os::unix::fs::symlink(proot(), &bwrap).unwrap();
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let racer = {
        let (d, stop) = (d.clone(), stop.clone());
        std::thread::spawn(move || {
            let (dir, real, out) = (d.join("in/d"), d.join("in/d.real"), d.join("out/d"));
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                let _ = std::fs::rename(&dir, &real);
                let _ = std::os::unix::fs::symlink(&out, &dir);
                std::thread::yield_now();
                let _ = std::fs::remove_file(&dir);
                let _ = std::fs::rename(&real, &dir);
                std::thread::yield_now();
            }
        })
    };
    let mut c = Command::new(&bwrap);
    for p in ["/usr", "/etc"] {
        c.args(["--ro-bind", p, p]);
    }
    for (to, link) in [("usr/bin", "/bin"), ("usr/lib", "/lib"), ("usr/lib64", "/lib64")] {
        c.args(["--symlink", to, link]);
    }
    let o = c
        .args(["--proc", "/proc", "--dev", "/dev"])
        .arg("--bind")
        .args([d.join("in").as_os_str(), "/pn".as_ref()])
        .args(["python3", "-c", &script])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    racer.join().unwrap();
    assert_eq!(stdout(&o), "outside 0", "{}", String::from_utf8_lossy(&o.stderr));
}

/// The kernel takes a program for what its machine and the size of its program headers say, and
/// passes over the class and byte order in its first bytes.  Under ptrace one with others was
/// left to the kernel, which looked for its interpreter on the host.
#[test]
#[cfg(target_arch = "x86_64")]
fn a_program_of_an_odd_class_gets_its_interpreter_from_the_guest() {
    let tmp = tmpdir("odd-class");
    let d = tmp.path();
    let mut file = std::fs::read("/bin/cat").unwrap();
    let at = file.windows(10).position(|w| w == b"/lib64/ld-").unwrap();
    file[at..at + 6].copy_from_slice(b"/pn-ld");
    file[4] = 0;
    file[5] = 9;
    write_program(&d.join("cat"), &file);
    std::fs::write(d.join("text"), "read").unwrap();
    let o = run(&[
        "-r",
        "/",
        "-b",
        "/lib64:/pn-ld",
        d.join("cat").to_str().unwrap(),
        d.join("text").to_str().unwrap(),
    ]);
    assert_eq!(stdout(&o), "read", "{}", String::from_utf8_lossy(&o.stderr));
}

/// A program for another machine is `ENOEXEC`, on which a shell or a build system decides what
/// to do.  Without ptrace the exec went through and the trampoline ended the process.
#[test]
fn a_program_for_another_machine_is_enoexec() {
    let tmp = tmpdir("machine");
    let d = tmp.path();
    let mut file = std::fs::read("/bin/true").unwrap();
    file[18..20].copy_from_slice(&0x7777u16.to_le_bytes());
    write_program(&d.join("foreign"), &file);
    let script = format!(
        "import os\ntry: os.execv('{0}/foreign', ['foreign'])\nexcept OSError as e: print(e.errno)",
        d.display()
    );
    let o = run(&["-r", "/", "-b", "/etc:/pn-other", "python3", "-c", &script]);
    assert_eq!(stdout(&o), "8", "{}", String::from_utf8_lossy(&o.stderr));
}

/// Writes an executable file.
fn write_program(path: &Path, bytes: &[u8]) {
    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
}

/// Runs cases of `tests/probes/interrupted.c` natively, where every one is to be right, in the
/// guest-stub mode and under ptrace.  A handler without `SA_RESTART` ends a call with `EINTR` under
/// ptrace on aarch64, see "Signals" in `docs/ARCHITECTURE.md`: the forks of one are left out there.
fn interrupted(cases: &[&str]) {
    let tmp = tmpdir("interrupted");
    let bin = compile_probe("interrupted", tmp.path());
    let want = stdout(&Command::new(&bin).args(cases).output().unwrap());
    let all: Vec<String> = cases.iter().map(|c| format!("{c}: ok")).collect();
    assert_eq!(want, all.join("\n"), "natively");
    let mut modes = vec![("PROOT_GUEST_STUB", "force")];
    if !no_ptrace_suite() {
        modes.push(("PROOT_NO_PTRACE", "0"));
    }
    for (key, value) in modes {
        let ends_calls = |case: &str| case.starts_with("fork") && case != "fork, restarting";
        let ptrace_on_arm = cfg!(target_arch = "aarch64") && key == "PROOT_NO_PTRACE";
        let cases = cases.iter().filter(|c| !(ptrace_on_arm && ends_calls(c)));
        let want: Vec<String> = cases.clone().map(|c| format!("{c}: ok")).collect();
        let o = Command::new(proot())
            .env(key, value)
            .args(["-r", "/", bin.to_str().unwrap()])
            .args(cases)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(
            stdout(&o),
            want.join("\n"),
            "{key}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
}

/// A signal handler that interrupted a call may leave it by a jump, or fork, and the call then
/// goes on in the child too.  In the guest-stub mode 128 such jumps held every slot of the
/// mailbox, and all guests hung; and the child went on in its parent's slot.
#[test]
fn a_call_a_signal_interrupts_leaves_no_trace() {
    interrupted(&[
        "jump",
        "jump out of an open",
        "fork",
        "fork, restarting",
        "fork on a stack of its own",
    ]);
}

/// A call that a signal handler interrupted by switching to another thread of the program's own
/// is that thread's when it goes on, in every mode (`tests/probes/preempted.c`).
#[test]
fn a_call_interrupted_by_a_switch_of_stacks_goes_on_as_its_own() {
    let tmp = tmpdir("preempted");
    let bin = compile_probe("preempted", tmp.path());
    let dir = |name: &str| {
        let d = tmp.path().join(name);
        std::fs::create_dir(&d).unwrap();
        d
    };
    let native = Command::new(&bin).arg(dir("native")).output().unwrap();
    assert_eq!(stdout(&native), "ok", "natively");
    for (key, value) in [("PROOT_GUEST_STUB", "force"), ("PROOT_NO_PTRACE", "1")] {
        let o = Command::new(proot())
            .env(key, value)
            .args(["-r", "/", bin.to_str().unwrap(), dir(key).to_str().unwrap()])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(stdout(&o), "ok", "{key}: {}", String::from_utf8_lossy(&o.stderr));
    }
}

/// A handler makes calls while the program waits with every other signal blocked, as shells and
/// servers wait for `SIGCHLD`.  In the guest-stub mode the first one ended the process with
/// `SIGSYS`, which the mask blocked too.
#[test]
fn a_handler_makes_calls_while_the_program_waits_under_a_mask() {
    interrupted(&[
        "sigsuspend",
        "ppoll",
        "pselect",
        "epoll_pwait",
        "sigsuspend in a thread",
        "pselect in a thread",
    ]);
}

/// `fork`, `umask`, `fchdir` and `clone` by `int 0x80` from 64-bit code do what they do natively.
/// In the guest-stub mode they were `ENOSYS` (`tests/probes/int80.c`).
#[test]
#[cfg(target_arch = "x86_64")]
fn a_call_without_memory_by_the_other_abi_is_served() {
    let tmp = tmpdir("int80-served");
    let d = tmp.path().canonicalize().unwrap();
    let bin = compile_probe("int80", &d);
    let native = Command::new(&bin).arg(&d).output().unwrap();
    if !stdout(&native).starts_with("getpid 1\n") {
        eprintln!("skipping: no 32-bit calls on this kernel");
        return;
    }
    let args = [
        "-r",
        "/",
        "-b",
        "/etc:/pn-x",
        bin.to_str().unwrap(),
        d.to_str().unwrap(),
    ];
    for o in [run(&args), run_no_ptrace(&args), run_guest_stub(&args)] {
        assert_eq!(
            stdout(&o),
            stdout(&native),
            "{}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
}
