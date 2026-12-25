//! `#!` line parsing with the kernel's rules.

use super::elf::HEAD_LEN;
use crate::sys::Result;

/// The interpreter named by a shebang line, with its optional argument.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shebang {
    /// Interpreter path as written (a guest path).
    pub interp: Vec<u8>,
    /// Everything after the interpreter, trimmed, passed as one argument.
    pub arg: Option<Vec<u8>>,
}

/// Parses the first line of a script, `#!` included.
///
/// Leading blanks are skipped, the interpreter runs until the next blank, and the remainder,
/// trimmed at both ends, becomes a single argument, exactly like `fs/binfmt_script.c`.  A line
/// that does not end within the bytes the kernel looks at loses the last of them, and has an
/// interpreter only where that is seen to end.  A NUL ends the interpreter and the argument.
///
/// # Arguments
/// * `head` - The first bytes of the script, zeros after its end.
///
/// # Returns
/// The parsed [`Shebang`].
///
/// # Errors
/// `ENOEXEC` where the line names no interpreter, `EACCES` where a NUL stands in its place: the
/// kernel opens the empty path, its working directory.
pub fn parse(head: &[u8; HEAD_LEN]) -> Result<Shebang> {
    let is_blank = |b: &u8| *b == b' ' || *b == b'\t';
    let ends = |b: &u8| is_blank(b) || *b == 0;
    let text = &head[2..];
    let line = match text.iter().position(|&b| b == b'\n' || b == 0) {
        Some(end) if text[end] == b'\n' => &text[..end],
        _ => {
            let start = text.iter().position(|b| !is_blank(b)).ok_or(libc::ENOEXEC)?;
            if !text[start..].iter().any(ends) {
                return Err(libc::ENOEXEC);
            }
            &text[..text.len() - 1]
        }
    };
    let line = &line[..line.iter().rposition(|b| !is_blank(b)).map_or(0, |last| last + 1)];
    let start = line.iter().position(|b| !is_blank(b)).ok_or(libc::ENOEXEC)?;
    let rest = &line[start..];
    let (interp, tail) = rest.split_at(rest.iter().position(ends).unwrap_or(rest.len()));
    if interp.is_empty() {
        return Err(libc::EACCES);
    }
    let arg = match tail.first() {
        Some(0) | None => None,
        _ => tail
            .iter()
            .position(|b| !is_blank(b))
            .map(|at| tail[at..].split(|&b| b == 0).next().unwrap_or_default().to_vec()),
    };
    Ok(Shebang {
        interp: interp.to_vec(),
        arg,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Parses a script of these bytes: the interpreter, then the argument.
    fn parsed(script: &[u8]) -> std::result::Result<(String, Option<String>), i32> {
        let mut head = [0; HEAD_LEN];
        let n = script.len().min(HEAD_LEN);
        head[..n].copy_from_slice(&script[..n]);
        let text = |b: Vec<u8>| String::from_utf8(b).unwrap();
        parse(&head).map(|s| (text(s.interp), s.arg.map(text)))
    }

    #[test]
    fn parses_interpreter_and_single_argument() {
        let just = |interp: &str| Ok((interp.to_string(), None));
        let with = |interp: &str, arg: &str| Ok((interp.to_string(), Some(arg.to_string())));
        assert_eq!(parsed(b"#!/bin/sh\n"), just("/bin/sh"));
        assert_eq!(parsed(b"#!/bin/sh"), just("/bin/sh"));
        assert_eq!(
            parsed(b"#!  /usr/bin/env   python3 -u  \n"),
            with("/usr/bin/env", "python3 -u")
        );
        assert_eq!(parsed(b"#!/bin/bash\t-e"), with("/bin/bash", "-e"));
        assert_eq!(parsed(b"#!/bin/sh\r\n"), just("/bin/sh\r"));
        assert_eq!(parsed(b"#!/bin/ec\0ho\n"), just("/bin/ec"));
        assert_eq!(parsed(b"#!/bin/sh a\0b\n"), with("/bin/sh", "a"));
        assert_eq!(parsed(b"#!   \n"), Err(libc::ENOEXEC));
        assert_eq!(parsed(b"#!\n"), Err(libc::ENOEXEC));
        assert_eq!(parsed(b"#!"), Err(libc::EACCES));
        assert_eq!(parsed(b"#!  "), Err(libc::EACCES));
    }

    #[test]
    fn reads_no_further_than_the_kernel() {
        let line = |len: usize| {
            let mut s = b"#!/bin/sh ".to_vec();
            s.resize(len, b'a');
            s.extend_from_slice(b"\nmore");
            parsed(&s).map(|(_, arg)| arg.unwrap().len())
        };
        assert_eq!(line(254), Ok(244));
        assert_eq!(line(255), Ok(245), "the last newline looked at");
        assert_eq!(line(256), Ok(245));
        assert_eq!(line(400), Ok(245));
        let path = |len: usize| {
            let mut s = b"#!".to_vec();
            s.resize(len, b'/');
            s.extend_from_slice(b"\n");
            parsed(&s).map(|(interp, _)| interp.len())
        };
        assert_eq!(path(255), Ok(253));
        assert_eq!(path(256), Err(libc::ENOEXEC), "cut short, perhaps");
        assert_eq!(
            parsed(&[b"#!", [b' '; 300].as_slice()].concat()),
            Err(libc::ENOEXEC)
        );
    }
}
