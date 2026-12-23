//! Shared test harness: runs the real binary, writes tarballs.
#![allow(dead_code, unreachable_pub, clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;
use std::process::Command;

pub const BIN: &str = env!("CARGO_BIN_EXE_ekabuild-builtins");

#[derive(Debug)]
pub struct Run {
    pub code: Option<i32>,
    pub stderr: String,
}

impl Run {
    pub fn ok(&self) -> bool {
        self.code == Some(0)
    }

    /// The error line without the ANSI codes.
    pub fn plain_stderr(&self) -> String {
        strip_ansi(&self.stderr)
    }
}

pub fn strip_ansi(s: &str) -> String {
    let mut out = String::new();
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\x1b' {
            for d in it.by_ref() {
                if d == 'm' {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Run builtin `name` with exactly `env`, in `cwd`.
pub fn run(name: &str, extra_args: &[&str], env: &BTreeMap<String, String>, cwd: &Path) -> Run {
    let out = Command::new(BIN)
        .arg(name)
        .args(extra_args)
        .env_clear()
        .envs(env)
        .current_dir(cwd)
        .output()
        .expect("spawn ekabuild-builtins");
    Run {
        code: out.status.code(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

pub fn env(kv: &[(&str, &str)]) -> BTreeMap<String, String> {
    kv.iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

// --- a tiny tar writer -------------------------------------------------

/// One tar member to write.
#[derive(Debug, Clone)]
pub enum Member<'a> {
    File(&'a str, &'a [u8], u32),
    Dir(&'a str),
    Symlink(&'a str, &'a str),
    Hardlink(&'a str, &'a str),
    /// A GNU `L` long-name record for the next member, then the member.
    GnuLong(Box<Member<'a>>),
    /// A pax `x` header giving the next member's path, then the member
    /// (written with a dummy short name).
    PaxPath(Box<Member<'a>>),
    /// A raw header with an arbitrary name and typeflag.
    Raw(&'a [u8], u8),
}

fn octal(field: &mut [u8], v: u64) {
    let s = format!("{:0width$o}", v, width = field.len() - 1);
    field[..s.len()].copy_from_slice(s.as_bytes());
    field[s.len()] = 0;
}

pub fn header(name: &[u8], typeflag: u8, mode: u32, size: u64, link: &[u8]) -> [u8; 512] {
    let mut h = [0u8; 512];
    assert!(name.len() <= 100, "name too long for header");
    h[..name.len()].copy_from_slice(name);
    octal(&mut h[100..108], u64::from(mode));
    octal(&mut h[108..116], 0);
    octal(&mut h[116..124], 0);
    octal(&mut h[124..136], size);
    octal(&mut h[136..148], 0);
    h[156] = typeflag;
    h[157..157 + link.len()].copy_from_slice(link);
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    h[148..156].copy_from_slice(b"        ");
    let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
    let s = format!("{sum:06o}\0 ");
    h[148..156].copy_from_slice(s.as_bytes());
    h
}

fn data(out: &mut Vec<u8>, d: &[u8]) {
    out.extend_from_slice(d);
    let pad = (512 - d.len() % 512) % 512;
    out.extend(std::iter::repeat_n(0u8, pad));
}

fn member_name<'a>(m: &Member<'a>) -> &'a str {
    match m {
        Member::File(n, ..) | Member::Dir(n) | Member::Symlink(n, _) | Member::Hardlink(n, _) => n,
        _ => panic!("nested wrapper"),
    }
}

fn write_member(out: &mut Vec<u8>, m: &Member<'_>, name_override: Option<&[u8]>) {
    let name = |n: &str| -> Vec<u8> { name_override.map_or(n.as_bytes().to_vec(), <[u8]>::to_vec) };
    match m {
        Member::File(n, d, mode) => {
            out.extend_from_slice(&header(&name(n), b'0', *mode, d.len() as u64, b""));
            data(out, d);
        }
        Member::Dir(n) => out.extend_from_slice(&header(&name(n), b'5', 0o755, 0, b"")),
        Member::Symlink(n, t) => {
            out.extend_from_slice(&header(&name(n), b'2', 0o777, 0, t.as_bytes()))
        }
        Member::Hardlink(n, t) => {
            out.extend_from_slice(&header(&name(n), b'1', 0o644, 0, t.as_bytes()))
        }
        Member::GnuLong(inner) => {
            let mut long = member_name(inner).as_bytes().to_vec();
            long.push(0);
            out.extend_from_slice(&header(
                b"././@LongLink",
                b'L',
                0o644,
                long.len() as u64,
                b"",
            ));
            data(out, &long);
            write_member(out, inner, Some(b"truncated"));
        }
        Member::PaxPath(inner) => {
            let path = member_name(inner);
            // `<len> path=<path>\n` where len counts itself.
            let body = format!(" path={path}\n");
            let mut len = body.len() + 1;
            while format!("{len}").len() + body.len() != len {
                len += 1;
            }
            let rec = format!("{len}{body}");
            out.extend_from_slice(&header(b"PaxHeader", b'x', 0o644, rec.len() as u64, b""));
            data(out, rec.as_bytes());
            write_member(out, inner, Some(b"short"));
        }
        Member::Raw(n, t) => out.extend_from_slice(&header(n, *t, 0o644, 0, b"")),
    }
}

/// An uncompressed tar archive.
pub fn tar(members: &[Member<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    for m in members {
        write_member(&mut out, m, None);
    }
    out.extend(std::iter::repeat_n(0u8, 1024));
    out
}

pub fn gzip(d: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(d).unwrap();
    e.finish().unwrap()
}

pub fn bzip2(d: &[u8]) -> Vec<u8> {
    let mut e = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::default());
    e.write_all(d).unwrap();
    e.finish().unwrap()
}

pub fn xz(d: &[u8]) -> Vec<u8> {
    let mut e =
        lzma_rust2::XzWriter::new(Vec::new(), lzma_rust2::XzOptions::with_preset(1)).unwrap();
    e.write_all(d).unwrap();
    e.finish().unwrap()
}
