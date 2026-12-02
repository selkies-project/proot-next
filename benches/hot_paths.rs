//! What the supervisor does for every path-taking syscall a tracee makes, timed for CodSpeed:
//! the binding table's longest-prefix substitution in both directions, the component-wise walk
//! of a guest path inside the guest namespace (with the directory cache warm, as in a running
//! program, and cold, as after a `mkdir` or `rename` flushed it), through the merged-usr
//! symlinks of a Debian rootfs, through `.` and `..`, into a binding, and to a name that does
//! not exist yet, then the mapping of a 32-bit or aarch64 syscall number onto the handlers'
//! numbering, and the PRoot command line a nested launch is parsed from.
//!
//! The view is a throwaway rootfs and set of bound directories in a temporary directory, laid
//! out as proot-apps runs a Debian image, so no run depends on the host's own files. Every
//! path is checked once before it is timed to resolve to the object it names (a bench that
//! measured an error's early return would read as a speedup). The walk asks the kernel for
//! each component (`openat`, `fstatat`, `readlinkat`); CodSpeed's CPU simulation counts the
//! supervisor's own instructions and leaves the time spent in those system calls out, so the
//! walk benches measure the work around them.
//!
//! `cargo bench --bench hot_paths` runs them under Criterion; CI runs them under CodSpeed's
//! instruction counting (`cargo codspeed`), which keys its history on the names below.

use std::ffi::OsString;
use std::hint::black_box;
use std::path::{Path, PathBuf};

use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use proot_next::abi::{Abi, Variant};
use proot_next::cli::{self, host::Host};
use proot_next::config::{Binding, Config};
use proot_next::fs::Fs;
use proot_next::fs::canon::{canonicalize, resolve};
use tempfile::TempDir;

/// The tracee thread id the walks are made for; only `/proc/self` would read it.
const TID: u32 = 1;

/// Guest directories proot-apps binds from the host, each given its own host directory here.
const BOUND_DIRS: &[&str] = &["/dev", "/sys", "/proc", "/tmp", "/run", "/home/user"];

/// Guest files proot-apps binds from the host, each given its own host file here.
const BOUND_FILES: &[&str] = &[
    "/etc/host.conf",
    "/etc/hosts",
    "/etc/passwd",
    "/etc/group",
    "/etc/nsswitch.conf",
    "/etc/resolv.conf",
    "/etc/localtime",
];

/// A view over a temporary rootfs, with the directory that holds it.
struct Fixture {
    /// The guest filesystem view.
    fs: Fs,
    /// The canonical host path of the guest root.
    root: PathBuf,
    /// The canonical host path bound at `/home/user`.
    home: PathBuf,
    /// The canonical host path bound at `/tmp`.
    tmp: PathBuf,
    /// Keeps the temporary directory until the benches are done.
    _dir: TempDir,
}

/// The bytes of a host path.
///
/// # Arguments
/// * `path` - Any path.
///
/// # Returns
/// The path's bytes.
fn bytes(path: &Path) -> Vec<u8> {
    path.as_os_str().as_encoded_bytes().to_vec()
}

/// A host path below `base`, as bytes.
///
/// # Arguments
/// * `base` - Host directory.
/// * `guest` - Absolute guest-style path appended below it.
///
/// # Returns
/// `base` followed by `guest`.
fn below(base: &Path, guest: &str) -> Vec<u8> {
    let mut out = bytes(base);
    out.extend_from_slice(guest.as_bytes());
    out
}

/// Builds a Debian-like rootfs (merged `/usr`, the loader reached through an absolute
/// symlink) and the host side of every binding in a temporary directory, and the view over
/// them.
///
/// # Returns
/// The fixture; the temporary directory lives as long as it does.
fn fixture() -> Fixture {
    let dir = tempfile::Builder::new()
        .prefix("proot-next-bench")
        .tempdir()
        .expect("a temporary directory");
    let base = std::fs::canonicalize(dir.path()).expect("the temporary directory resolves");
    let root = base.join("rootfs");
    let host = base.join("host");
    let gnu = root.join("usr/lib/x86_64-linux-gnu");
    for d in [
        gnu.clone(),
        root.join("usr/lib64"),
        root.join("usr/bin"),
        root.join("usr/share/fonts"),
        root.join("etc"),
        root.join("home"),
    ] {
        std::fs::create_dir_all(d).expect("a rootfs directory");
    }
    std::fs::write(gnu.join("libc.so.6"), b"\x7fELF").expect("libc");
    std::fs::write(gnu.join("ld-linux-x86-64.so.2"), b"\x7fELF").expect("the loader");
    std::fs::write(root.join("usr/bin/app"), b"\x7fELF").expect("the program");
    std::os::unix::fs::symlink("usr/lib", root.join("lib")).expect("/lib");
    std::os::unix::fs::symlink("usr/lib64", root.join("lib64")).expect("/lib64");
    std::os::unix::fs::symlink("usr/bin", root.join("bin")).expect("/bin");
    std::os::unix::fs::symlink(
        "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
        root.join("usr/lib64/ld-linux-x86-64.so.2"),
    )
    .expect("the loader's link");
    let mut config = Config {
        root: bytes(&root),
        cwd: b"/home/user".to_vec(),
        ..Config::default()
    };
    for guest in BOUND_DIRS {
        let side = host.join(&guest[1..]);
        std::fs::create_dir_all(&side).expect("a bound directory");
        config.bindings.push(Binding {
            host: bytes(&side),
            guest: guest.as_bytes().to_vec(),
            read_only: false,
        });
    }
    for guest in BOUND_FILES {
        let side = host.join(&guest[1..]);
        std::fs::create_dir_all(side.parent().expect("a parent")).expect("a bound file's directory");
        std::fs::write(&side, b"").expect("a bound file");
        config.bindings.push(Binding {
            host: bytes(&side),
            guest: guest.as_bytes().to_vec(),
            read_only: false,
        });
    }
    let home = host.join("home/user");
    std::fs::create_dir_all(home.join(".config/app")).expect("the application's settings directory");
    std::fs::write(home.join(".config/app/settings.json"), b"{}").expect("the application's settings");
    let fs = Fs::new(&config);
    assert!(!fs.identity, "the view translates");
    Fixture {
        fs,
        root,
        tmp: host.join("tmp"),
        home,
        _dir: dir,
    }
}

/// Checks that `guest` resolves, following a final symlink, to `want_guest` at `want_host`,
/// a regular file.
///
/// # Arguments
/// * `fs` - The view.
/// * `guest` - The path as the tracee gives it.
/// * `want_guest` - Its canonical guest path.
/// * `want_host` - The host path of the object.
fn check_file(fs: &Fs, guest: &[u8], want_guest: &[u8], want_host: &[u8]) {
    let r = resolve(fs, TID, guest, true).expect("the path resolves");
    assert_eq!(r.guest, want_guest, "canonical guest path");
    assert_eq!(r.host, want_host, "host path");
    assert!(r.pinned(), "acted on through a pinned directory");
    let mode = r.mode_nofollow().expect("the object exists");
    assert_eq!(mode & libc::S_IFMT, libc::S_IFREG, "a regular file");
}

/// The binding table's lexical substitution, both ways: under the root and under a binding.
fn bindings(c: &mut Criterion) {
    let f = fixture();
    let libc_guest: &[u8] = b"/usr/lib/x86_64-linux-gnu/libc.so.6";
    let settings_guest: &[u8] = b"/home/user/.config/app/settings.json";
    let libc_host = below(&f.root, "/usr/lib/x86_64-linux-gnu/libc.so.6");
    let settings_host = below(&f.home, "/.config/app/settings.json");
    assert_eq!(f.fs.substitute_guest_to_host(libc_guest), libc_host);
    assert_eq!(f.fs.substitute_guest_to_host(settings_guest), settings_host);
    assert_eq!(
        f.fs.substitute_host_to_guest(&libc_host).as_deref(),
        Some(libc_guest)
    );
    assert_eq!(
        f.fs.substitute_host_to_guest(&settings_host).as_deref(),
        Some(settings_guest)
    );
    c.bench_function("binding_guest_to_host", |b| {
        b.iter(|| {
            let fs = black_box(&f.fs);
            (
                fs.substitute_guest_to_host(black_box(libc_guest)),
                fs.substitute_guest_to_host(black_box(settings_guest)),
            )
        });
    });
    c.bench_function("binding_host_to_guest", |b| {
        b.iter(|| {
            let fs = black_box(&f.fs);
            (
                fs.substitute_host_to_guest(black_box(&libc_host)),
                fs.substitute_host_to_guest(black_box(&settings_host)),
            )
        });
    });
}

/// The walk of a guest path, as `openat`, `stat` and the other path-taking handlers make it.
fn walks(c: &mut Criterion) {
    let f = fixture();
    let libc_guest: &[u8] = b"/usr/lib/x86_64-linux-gnu/libc.so.6";
    let libc_host = below(&f.root, "/usr/lib/x86_64-linux-gnu/libc.so.6");
    check_file(&f.fs, libc_guest, libc_guest, &libc_host);
    c.bench_function("resolve_cached_dirs", |b| {
        b.iter(|| resolve(black_box(&f.fs), TID, black_box(libc_guest), true));
    });
    c.bench_function("resolve_uncached_dirs", |b| {
        b.iter_batched(
            || f.fs.flush_cache(),
            |()| resolve(black_box(&f.fs), TID, black_box(libc_guest), true),
            BatchSize::PerIteration,
        );
    });

    let loader: &[u8] = b"/lib64/ld-linux-x86-64.so.2";
    let loader_guest: &[u8] = b"/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2";
    let loader_host = below(&f.root, "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2");
    check_file(&f.fs, loader, loader_guest, &loader_host);
    c.bench_function("resolve_merged_usr_symlinks", |b| {
        b.iter(|| resolve(black_box(&f.fs), TID, black_box(loader), true));
    });

    let dotted: &[u8] = b"/usr/share/fonts/../.././lib//x86_64-linux-gnu/./libc.so.6";
    check_file(&f.fs, dotted, libc_guest, &libc_host);
    c.bench_function("resolve_dot_dot", |b| {
        b.iter(|| resolve(black_box(&f.fs), TID, black_box(dotted), true));
    });

    let settings: &[u8] = b"/home/user/.config/app/settings.json";
    let settings_host = below(&f.home, "/.config/app/settings.json");
    check_file(&f.fs, settings, settings, &settings_host);
    c.bench_function("resolve_into_binding", |b| {
        b.iter(|| resolve(black_box(&f.fs), TID, black_box(settings), true));
    });

    let created: &[u8] = b"/tmp/app-1000/socket";
    std::fs::create_dir(f.tmp.join("app-1000")).expect("the runtime directory");
    let r = resolve(&f.fs, TID, created, true).expect("a missing final name resolves to its parent");
    assert_eq!(r.guest, created);
    assert_eq!(r.host, below(&f.tmp, "/app-1000/socket"));
    assert!(r.pinned() && !r.is_mount_point(), "named in its pinned parent");
    assert_eq!(r.mode_nofollow(), Err(libc::ENOENT), "not created yet");
    c.bench_function("resolve_missing_final", |b| {
        b.iter(|| resolve(black_box(&f.fs), TID, black_box(created), true));
    });

    let program: &[u8] = b"/bin/app";
    let canonical = canonicalize(&f.fs, TID, program, true).expect("the program canonicalizes");
    assert_eq!(canonical, b"/usr/bin/app");
    c.bench_function("canonicalize_program", |b| {
        b.iter(|| canonicalize(black_box(&f.fs), TID, black_box(program), true));
    });
}

/// i386 syscall numbers: `open`, `access`, the `stat` family and `openat`, which the handlers
/// serve, then `read`, `write`, `brk`, `munmap`, `mmap2` and `futex`, which they leave to the
/// kernel.
const I386_NRS: &[i64] = &[5, 33, 106, 107, 195, 196, 295, 300, 3, 4, 45, 91, 192, 240];

/// 32-bit ARM syscall numbers: served and left to the kernel as in [`I386_NRS`].
const ARM_NRS: &[i64] = &[5, 33, 106, 195, 196, 322, 327, 3, 4, 45, 91, 192, 240];

/// aarch64 syscall numbers: `setxattr`, the `get*id` calls, `openat` and `newfstatat`, which
/// the handlers serve, then `read`, `write`, `mmap` and `futex`, which they leave to the kernel.
const AARCH64_NRS: &[i64] = &[5, 175, 176, 177, 56, 79, 63, 64, 222, 98];

/// The first step of every notification: the caller's ABI and syscall number mapped onto the
/// canonical numbering the handlers switch on.
fn abi(c: &mut Criterion) {
    let tables = [
        (Abi::I386, I386_NRS),
        (Abi::Arm, ARM_NRS),
        (Abi::Aarch64, AARCH64_NRS),
    ];
    for (abi, nrs) in tables {
        assert_eq!(Abi::from_audit(abi.audit()), Some(abi));
        assert!(
            nrs.iter().any(|nr| abi.to_canonical(*nr).is_some()),
            "{abi:?} serves some"
        );
        assert!(
            nrs.iter().any(|nr| abi.to_canonical(*nr).is_none()),
            "{abi:?} leaves some"
        );
    }
    assert_eq!(Abi::I386.to_canonical(195).map(|(_, v)| v), Some(Variant::Stat64));
    c.bench_function("abi_to_canonical", |b| {
        b.iter(|| {
            let mut served = 0u32;
            for (abi, nrs) in black_box(&tables) {
                let abi = Abi::from_audit(abi.audit()).unwrap_or(Abi::X86_64);
                for nr in *nrs {
                    served += u32::from(abi.to_canonical(*nr).is_some());
                }
            }
            served
        });
    });
}

/// The process a benchmarked command line is parsed for: fixed answers instead of the
/// supervisor's own filesystem, working directory and environment.
struct Fixed;

impl Host for Fixed {
    fn exists(&self, _path: &[u8]) -> bool {
        true
    }

    fn is_dir(&self, _path: &[u8]) -> bool {
        true
    }

    fn host_path(&self, path: &[u8]) -> Vec<u8> {
        path.to_vec()
    }

    fn cwd(&self) -> Vec<u8> {
        b"/home/user".to_vec()
    }

    fn var(&self, name: &[u8]) -> Option<Vec<u8>> {
        match name {
            b"HOME" => Some(b"/home/user".to_vec()),
            _ => None,
        }
    }

    fn vars(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        vec![(b"HOME".to_vec(), b"/home/user".to_vec())]
    }

    fn read_fd(&self, _fd: i32) -> std::io::Result<Vec<u8>> {
        Err(std::io::Error::from_raw_os_error(libc::EBADF))
    }

    fn fd_path(&self, _fd: i32) -> std::io::Result<Vec<u8>> {
        Err(std::io::Error::from_raw_os_error(libc::EBADF))
    }
}

/// A PRoot command line as proot-apps writes it, parsed the way a nested launch is.
fn command_line(c: &mut Criterion) {
    let args: Vec<OsString> = [
        "-r",
        "/home/user/.local/share/proot-apps/debian",
        "-b",
        "/dev",
        "-b",
        "/proc",
        "-b",
        "/sys",
        "-b",
        "/tmp",
        "-b",
        "/run",
        "-b",
        "/etc/resolv.conf",
        "-b",
        "/home/user",
        "-b",
        "/home/user/.local/share/proot-apps/shared:/opt/shared",
        "-w",
        "/home/user",
        "--kill-on-exit",
        "/usr/bin/app",
        "--no-sandbox",
    ]
    .iter()
    .map(OsString::from)
    .collect();
    let config = cli::parse(args.clone(), &Fixed).expect("the command line parses");
    assert_eq!(config.bindings.len(), 8);
    assert_eq!(config.bindings[7].guest, b"/opt/shared");
    assert_eq!(config.command.len(), 2);
    c.bench_function("parse_proot_command_line", |b| {
        b.iter_batched(
            || args.clone(),
            |args| cli::parse(black_box(args), &Fixed).is_ok(),
            BatchSize::SmallInput,
        );
    });
}

criterion_group!(benches, bindings, walks, abi, command_line);
criterion_main!(benches);
