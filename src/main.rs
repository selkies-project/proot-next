//! The `proot` executable: the command line of either front end, then the
//! launch.  The program itself is the `proot_next` library.

use std::ffi::OsString;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;

use proot_next::{cli, launch};

/// Runs before Rust's runtime, which opens closed standard descriptors and ignores `SIGPIPE`.
#[used]
#[unsafe(link_section = ".init_array")]
static NOTE_START: extern "C" fn() = note_start;

extern "C" fn note_start() {
    launch::note_start();
}

/// Program entry point.
///
/// Dispatches on the basename of `argv[0]`: a name ending in `bwrap` selects
/// the bubblewrap-compatible front end, anything else the PRoot front end.
/// Exits with the traced command's exit status, or 1 on internal error.
fn main() {
    let mut args: Vec<OsString> = std::env::args_os().collect();
    let argv0 = if args.is_empty() {
        OsString::new()
    } else {
        args.remove(0)
    };
    let base = std::path::Path::new(&argv0)
        .file_name()
        .map(|f| f.as_bytes().to_vec())
        .unwrap_or_default();
    let parsed = if base.ends_with(b"bwrap") {
        cli::bwrap::parse(args, &cli::host::Local)
    } else {
        cli::parse(args, &cli::host::Local)
    };
    let config = match parsed {
        Ok(c) => c,
        Err(cli::CliError::Exit { code, text }) => {
            // A reader that closed the pipe has what it wanted.
            let _ = std::io::stdout().write_all(text.as_bytes());
            std::process::exit(code)
        }
        Err(cli::CliError::Usage(msg)) => {
            eprintln!("proot: {msg}");
            std::process::exit(125);
        }
        Err(cli::CliError::Bwrap(text)) => {
            eprintln!("{text}");
            std::process::exit(1);
        }
    };
    let name = if config.bwrap_mode { "bwrap" } else { "proot" };
    match launch::run(config) {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("{name}: {e}");
            std::process::exit(1);
        }
    }
}
