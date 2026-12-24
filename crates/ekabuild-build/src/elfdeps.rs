//! The host files a dynamically linked executable needs at run time: its
//! ELF interpreter and the shared libraries it loads, found the way
//! `ld.so` finds them (`DT_RUNPATH`/`DT_RPATH` with `$ORIGIN`, then the
//! interpreter's directory, which is where a Nix-built glibc keeps them).
//!
//! The local executor uses this for builtin derivations in the namespace
//! sandbox: upstream runs builtins in its forked daemon process, ekabuild
//! execs `ekabuild-builtins` *inside* the chroot, so that binary and its
//! libraries are bound in read-only. Only 64-bit little-endian ELF files
//! are understood; anything else yields just the file itself.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;
const DT_STRTAB: u64 = 5;
const DT_RPATH: u64 = 15;
const DT_RUNPATH: u64 = 29;

#[derive(Debug, Default)]
struct Dynamic {
    interp: Option<String>,
    needed: Vec<String>,
    search: Vec<String>,
}

fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

fn u64_at(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?))
}

fn cstr_at(b: &[u8], o: usize) -> Option<String> {
    let rest = b.get(o..)?;
    let end = rest.iter().position(|&c| c == 0)?;
    String::from_utf8(rest[..end].to_vec()).ok()
}

fn as_usize(v: u64) -> Option<usize> {
    usize::try_from(v).ok()
}

/// Parse the dynamic section of a 64-bit little-endian ELF image.
fn parse(b: &[u8]) -> Option<Dynamic> {
    if b.get(..4)? != b"\x7fELF" || *b.get(4)? != 2 || *b.get(5)? != 1 {
        return None;
    }
    let phoff = as_usize(u64_at(b, 0x20)?)?;
    let phentsize = usize::from(u16_at(b, 0x36)?);
    let phnum = usize::from(u16_at(b, 0x38)?);
    // (vaddr, offset, filesz) of every PT_LOAD, to map DT_STRTAB.
    let mut loads = Vec::new();
    let mut dynamic = None;
    let mut out = Dynamic::default();
    for i in 0..phnum {
        let h = phoff.checked_add(i.checked_mul(phentsize)?)?;
        let p_type = u32_at(b, h)?;
        let offset = as_usize(u64_at(b, h + 8)?)?;
        let vaddr = u64_at(b, h + 16)?;
        let filesz = as_usize(u64_at(b, h + 32)?)?;
        match p_type {
            PT_INTERP => out.interp = cstr_at(b, offset),
            PT_DYNAMIC => dynamic = Some((offset, filesz)),
            PT_LOAD => loads.push((vaddr, offset, filesz)),
            _ => {}
        }
    }
    let Some((dyn_off, dyn_size)) = dynamic else {
        return Some(out);
    };
    let mut entries = Vec::new();
    let mut strtab_vaddr = None;
    for i in 0..dyn_size / 16 {
        let o = dyn_off.checked_add(i * 16)?;
        let tag = u64_at(b, o)?;
        let val = u64_at(b, o + 8)?;
        if tag == DT_NULL {
            break;
        }
        if tag == DT_STRTAB {
            strtab_vaddr = Some(val);
        }
        entries.push((tag, val));
    }
    let strtab_vaddr = strtab_vaddr?;
    let strtab = loads.iter().find_map(|&(vaddr, offset, filesz)| {
        let rel = strtab_vaddr.checked_sub(vaddr)?;
        (as_usize(rel)? < filesz).then(|| offset + as_usize(rel).unwrap_or(0))
    })?;
    for (tag, val) in entries {
        let s = || cstr_at(b, strtab.checked_add(as_usize(val)?)?);
        match tag {
            DT_NEEDED => out.needed.extend(s()),
            DT_RUNPATH | DT_RPATH => {
                if let Some(s) = s() {
                    out.search.extend(s.split(':').map(str::to_owned));
                }
            }
            _ => {}
        }
    }
    Some(out)
}

/// `exe` (canonicalised), its interpreter and every library it loads,
/// transitively, as canonical host paths. Unreadable or unparsable files
/// contribute only themselves; libraries that cannot be found are skipped
/// (the exec then fails inside the sandbox with the loader's message).
pub fn runtime_files(exe: &Path) -> BTreeSet<PathBuf> {
    let mut out = BTreeSet::new();
    let mut todo = vec![exe.to_owned()];
    let mut interp_dir: Option<PathBuf> = None;
    while let Some(file) = todo.pop() {
        let Ok(real) = std::fs::canonicalize(&file) else {
            continue;
        };
        if !out.insert(real.clone()) {
            continue;
        }
        // Keep the name the loader opens, too, if it is a symlink.
        if real != file {
            out.insert(file.clone());
        }
        let Ok(bytes) = std::fs::read(&real) else {
            continue;
        };
        let Some(d) = parse(&bytes) else { continue };
        if let Some(i) = &d.interp {
            let i = PathBuf::from(i);
            if interp_dir.is_none() {
                interp_dir = i.parent().map(Path::to_owned);
            }
            todo.push(i);
        }
        let origin = file.parent().map(Path::to_owned).unwrap_or_default();
        let mut dirs: Vec<PathBuf> = d
            .search
            .iter()
            .filter(|s| !s.is_empty())
            .map(|s| {
                PathBuf::from(
                    s.replace("${ORIGIN}", &origin.to_string_lossy())
                        .replace("$ORIGIN", &origin.to_string_lossy()),
                )
            })
            .collect();
        dirs.extend(interp_dir.clone());
        for lib in &d.needed {
            if lib.contains('/') {
                todo.push(PathBuf::from(lib));
                continue;
            }
            if let Some(found) = dirs.iter().map(|d| d.join(lib)).find(|p| p.exists()) {
                todo.push(found);
            }
        }
    }
    out
}

/// What to bind for [`runtime_files`]: the top-level store directory
/// (`<store>/<hash>-<name>`) of each file under one of `store_dirs`, else
/// the file itself.
pub fn bind_roots(files: &BTreeSet<PathBuf>, store_dirs: &[&Path]) -> BTreeSet<PathBuf> {
    files
        .iter()
        .map(|f| {
            store_dirs
                .iter()
                .find_map(|sd| {
                    let rel = f.strip_prefix(sd).ok()?;
                    Some(sd.join(rel.components().next()?))
                })
                .unwrap_or_else(|| f.clone())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_test_binary() {
        let exe = std::env::current_exe().unwrap();
        let files = runtime_files(&exe);
        assert!(files.contains(&std::fs::canonicalize(&exe).unwrap()));
        let bytes = std::fs::read(&exe).unwrap();
        let d = parse(&bytes).unwrap();
        // A dynamically linked test binary has an interpreter and libc.
        if let Some(interp) = d.interp {
            assert!(files.contains(&std::fs::canonicalize(interp).unwrap()));
            assert!(
                files.iter().any(|f| f
                    .file_name()
                    .is_some_and(|n| n.to_string_lossy().starts_with("libc.so"))),
                "{files:?}"
            );
        }
    }

    #[test]
    fn non_elf() {
        assert!(parse(b"#!/bin/sh\n").is_none());
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("script");
        std::fs::write(&f, "#!/bin/sh\n").unwrap();
        assert_eq!(
            runtime_files(&f),
            BTreeSet::from([std::fs::canonicalize(&f).unwrap()])
        );
    }

    #[test]
    fn roots() {
        let files = BTreeSet::from([
            PathBuf::from("/nix/store/aaa-glibc/lib/libc.so.6"),
            PathBuf::from("/opt/x/bin/y"),
        ]);
        assert_eq!(
            bind_roots(&files, &[Path::new("/nix/store")]),
            BTreeSet::from([
                PathBuf::from("/nix/store/aaa-glibc"),
                PathBuf::from("/opt/x/bin/y")
            ])
        );
    }
}
