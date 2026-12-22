//! materialise-bench: what does it cost to turn a compressed block CAS back into real
//! `/nix/store` files on a filesystem without reflinks (ext4)?
//!
//! Subcommands (all paths explicit; nothing outside the given dirs is written):
//!
//!   ingest       --cas DIR --list FILE [--threads N] [--cdc]
//!       Read every file under the listed store paths into a scratch CAS: whole-file BLAKE3
//!       blobs, zstd -3; blobs < 16 KiB raw are appended to pack files, the rest are loose
//!       `blobs/xx/<hex>` files. `--cdc` splits files > 256 KiB into FastCDC chunks
//!       (16/64/256 KiB), each stored as its own blob. The tree (dirs, exec bits, symlinks)
//!       is recorded in `index.bin`.
//!
//!   objects      --cas DIR --objects DIR --list FILE [--threads N] [--fsync MODE]
//!       Decompress each unique (blob, exec bit) of the listed paths once into an
//!       uncompressed object dir `objects/xx/<hex>[x]` (mode 0444/0555, mtime 1).
//!
//!   materialise  --cas DIR --out DIR --list FILE --mode full|link|copy
//!                [--objects DIR] [--threads N] [--fsync none|file|syncfs]
//!       Recreate `<out>/<store-path-name>/...`.
//!         full: decompress from the CAS and write a fresh file every time;
//!         link: hardlink from the object dir (missing objects are created on demand);
//!         copy: copy_file_range from the object dir (missing objects created on demand).
//!
//!   evict        PATH...     syncfs, then POSIX_FADV_DONTNEED every regular file under PATH
//!   evict-list   FILE        same, for every store path listed in FILE
//!   verity-probe DIR         try FS_IOC_ENABLE_VERITY on a scratch file in DIR (no root needed)

use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Mutex;
use std::time::Instant;

type Hash = [u8; 32];
type Res<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

const SMALL: usize = 16 * 1024; // blobs below this (raw) go into pack files
const CDC_MIN_FILE: usize = 256 * 1024; // files above this are chunked with --cdc
const NPACK: usize = 64;
const SHARDS: usize = 256;
const MIB: f64 = 1048576.0;

// ---------------------------------------------------------------- data model

enum Loc {
    Loose,
    Pack { pack: u32, off: u64, clen: u32 },
    Chunked(Vec<Hash>),
}

struct Blob {
    size: u64,
    loc: Loc,
}

enum Kind {
    Dir,
    File { hash: Hash, exec: bool, size: u64 },
    Symlink(Vec<u8>),
}

struct Entry {
    rel: Vec<u8>, // relative to the store path; empty = the store path itself
    kind: Kind,
}

struct StorePath {
    name: Vec<u8>,
    entries: Vec<Entry>,
}

struct Index {
    blobs: HashMap<Hash, Blob>,
    paths: Vec<StorePath>,
}

// ---------------------------------------------------------------- index (de)serialisation

fn put_u64(w: &mut Vec<u8>, v: u64) {
    w.extend_from_slice(&v.to_le_bytes());
}
fn put_bytes(w: &mut Vec<u8>, b: &[u8]) {
    put_u64(w, b.len() as u64);
    w.extend_from_slice(b);
}

struct Rd<'a>(&'a [u8]);
impl Rd<'_> {
    fn take(&mut self, n: usize) -> &[u8] {
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        a
    }
    fn u64(&mut self) -> u64 {
        u64::from_le_bytes(self.take(8).try_into().unwrap())
    }
    fn u8(&mut self) -> u8 {
        self.take(1)[0]
    }
    fn hash(&mut self) -> Hash {
        self.take(32).try_into().unwrap()
    }
    fn bytes(&mut self) -> Vec<u8> {
        let n = self.u64() as usize;
        self.take(n).to_vec()
    }
}

impl Index {
    fn save(&self, path: &Path) -> Res<()> {
        let mut w = Vec::new();
        put_u64(&mut w, self.blobs.len() as u64);
        for (h, b) in &self.blobs {
            w.extend_from_slice(h);
            put_u64(&mut w, b.size);
            match &b.loc {
                Loc::Loose => w.push(0),
                Loc::Pack { pack, off, clen } => {
                    w.push(1);
                    put_u64(&mut w, *pack as u64);
                    put_u64(&mut w, *off);
                    put_u64(&mut w, *clen as u64);
                }
                Loc::Chunked(cs) => {
                    w.push(2);
                    put_u64(&mut w, cs.len() as u64);
                    cs.iter().for_each(|c| w.extend_from_slice(c));
                }
            }
        }
        put_u64(&mut w, self.paths.len() as u64);
        for p in &self.paths {
            put_bytes(&mut w, &p.name);
            put_u64(&mut w, p.entries.len() as u64);
            for e in &p.entries {
                put_bytes(&mut w, &e.rel);
                match &e.kind {
                    Kind::Dir => w.push(0),
                    Kind::File { hash, exec, size } => {
                        w.push(if *exec { 2 } else { 1 });
                        w.extend_from_slice(hash);
                        put_u64(&mut w, *size);
                    }
                    Kind::Symlink(t) => {
                        w.push(3);
                        put_bytes(&mut w, t);
                    }
                }
            }
        }
        fs::write(path, w)?;
        Ok(())
    }

    fn load(path: &Path) -> Res<Index> {
        let data = fs::read(path)?;
        let mut r = Rd(&data);
        let mut blobs = HashMap::new();
        for _ in 0..r.u64() {
            let h = r.hash();
            let size = r.u64();
            let loc = match r.u8() {
                0 => Loc::Loose,
                1 => Loc::Pack { pack: r.u64() as u32, off: r.u64(), clen: r.u64() as u32 },
                _ => Loc::Chunked((0..r.u64()).map(|_| r.hash()).collect()),
            };
            blobs.insert(h, Blob { size, loc });
        }
        let mut paths = Vec::new();
        for _ in 0..r.u64() {
            let name = r.bytes();
            let entries = (0..r.u64())
                .map(|_| {
                    let rel = r.bytes();
                    let kind = match r.u8() {
                        0 => Kind::Dir,
                        t @ (1 | 2) => Kind::File { hash: r.hash(), exec: t == 2, size: r.u64() },
                        _ => Kind::Symlink(r.bytes()),
                    };
                    Entry { rel, kind }
                })
                .collect();
            paths.push(StorePath { name, entries });
        }
        Ok(Index { blobs, paths })
    }
}

// ---------------------------------------------------------------- helpers

fn hex(h: &Hash) -> String {
    h.iter().map(|b| format!("{b:02x}")).collect()
}

fn cpu_secs() -> f64 {
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) };
    let tv = |t: libc::timeval| t.tv_sec as f64 + t.tv_usec as f64 / 1e6;
    tv(ru.ru_utime) + tv(ru.ru_stime)
}

fn read_list(path: &str) -> Res<Vec<PathBuf>> {
    let f = io::BufReader::new(File::open(path)?);
    let mut v = Vec::new();
    for l in f.lines() {
        let l = l?;
        if !l.trim().is_empty() {
            v.push(PathBuf::from(l.trim()));
        }
    }
    Ok(v)
}

fn list_names(path: &str) -> Res<HashSet<Vec<u8>>> {
    Ok(read_list(path)?
        .iter()
        .map(|p| p.file_name().unwrap().as_bytes().to_vec())
        .collect())
}

fn join(base: &Path, rel: &[u8]) -> PathBuf {
    if rel.is_empty() { base.to_path_buf() } else { base.join(OsStr::from_bytes(rel)) }
}

fn check(r: libc::c_int, what: &str) -> io::Result<()> {
    if r < 0 {
        let e = io::Error::last_os_error();
        return Err(io::Error::new(e.kind(), format!("{what}: {e}")));
    }
    Ok(())
}

/// Nix canonical metadata: mode 0444/0555, mtime 1.
fn canonicalise(f: &File, exec: bool) -> io::Result<()> {
    f.set_permissions(fs::Permissions::from_mode(if exec { 0o555 } else { 0o444 }))?;
    let ts = [libc::timespec { tv_sec: 1, tv_nsec: 0 }; 2];
    check(unsafe { libc::futimens(f.as_raw_fd(), ts.as_ptr()) }, "futimens")
}

fn syncfs(p: &Path) -> io::Result<()> {
    let f = File::open(p)?;
    check(unsafe { libc::syncfs(f.as_raw_fd()) }, "syncfs")
}

#[derive(Clone, Copy, PartialEq)]
enum Fsync {
    None,
    File,
    Syncfs,
}

struct Args(Vec<String>);
impl Args {
    fn get(&self, k: &str) -> Option<&str> {
        self.0.iter().position(|a| a == k).and_then(|i| self.0.get(i + 1)).map(|s| s.as_str())
    }
    fn req(&self, k: &str) -> &str {
        self.get(k).unwrap_or_else(|| panic!("missing {k}"))
    }
    fn flag(&self, k: &str) -> bool {
        self.0.iter().any(|a| a == k)
    }
    fn threads(&self) -> usize {
        self.get("--threads").map(|t| t.parse().unwrap()).unwrap_or(1)
    }
    fn fsync(&self) -> Fsync {
        match self.get("--fsync").unwrap_or("none") {
            "file" => Fsync::File,
            "syncfs" => Fsync::Syncfs,
            _ => Fsync::None,
        }
    }
}

// ---------------------------------------------------------------- ingest

struct Cas {
    dir: PathBuf,
    cdc: bool,
    seen: Vec<Mutex<HashSet<Hash>>>,
    blobs: Mutex<Vec<(Hash, Blob)>>,
    packs: Vec<Mutex<(File, u64)>>,
    stored_c: AtomicU64,
    stored_raw: AtomicU64,
    n_loose: AtomicU64,
    n_packed: AtomicU64,
    n_chunked: AtomicU64,
}

impl Cas {
    fn create(dir: &Path, cdc: bool) -> Res<Cas> {
        for i in 0..256 {
            fs::create_dir_all(dir.join(format!("blobs/{i:02x}")))?;
        }
        fs::create_dir_all(dir.join("packs"))?;
        let packs = (0..NPACK)
            .map(|i| Ok(Mutex::new((File::create(dir.join(format!("packs/pack-{i:02}")))?, 0))))
            .collect::<Res<_>>()?;
        Ok(Cas {
            dir: dir.into(),
            cdc,
            seen: (0..SHARDS).map(|_| Mutex::new(HashSet::new())).collect(),
            blobs: Mutex::new(Vec::new()),
            packs,
            stored_c: AtomicU64::new(0),
            stored_raw: AtomicU64::new(0),
            n_loose: AtomicU64::new(0),
            n_packed: AtomicU64::new(0),
            n_chunked: AtomicU64::new(0),
        })
    }

    fn claim(&self, h: &Hash) -> bool {
        self.seen[h[0] as usize].lock().unwrap().insert(*h)
    }

    /// Store a whole file's contents; returns its BLAKE3 hash.
    fn put_file(&self, data: &[u8]) -> Res<Hash> {
        let h = *blake3::hash(data).as_bytes();
        if !self.claim(&h) {
            return Ok(h);
        }
        if self.cdc && data.len() > CDC_MIN_FILE {
            let mut chunks = Vec::new();
            for c in fastcdc::v2020::FastCDC::new(data, 16 * 1024, 64 * 1024, 256 * 1024) {
                let part = &data[c.offset..c.offset + c.length];
                let ch = *blake3::hash(part).as_bytes();
                if self.claim(&ch) {
                    self.put_object(ch, part)?;
                }
                chunks.push(ch);
            }
            self.n_chunked.fetch_add(1, Relaxed);
            self.blobs.lock().unwrap().push((h, Blob { size: data.len() as u64, loc: Loc::Chunked(chunks) }));
        } else {
            self.put_object(h, data)?;
        }
        Ok(h)
    }

    fn put_object(&self, h: Hash, data: &[u8]) -> Res<()> {
        let c = zstd::bulk::compress(data, 3)?;
        let loc = if data.len() < SMALL {
            let pack = h[1] as usize % NPACK;
            let mut g = self.packs[pack].lock().unwrap();
            g.0.write_all(&c)?;
            let off = g.1;
            g.1 += c.len() as u64;
            self.n_packed.fetch_add(1, Relaxed);
            Loc::Pack { pack: pack as u32, off, clen: c.len() as u32 }
        } else {
            fs::write(self.dir.join(format!("blobs/{:02x}/{}", h[0], hex(&h))), &c)?;
            self.n_loose.fetch_add(1, Relaxed);
            Loc::Loose
        };
        self.stored_c.fetch_add(c.len() as u64, Relaxed);
        self.stored_raw.fetch_add(data.len() as u64, Relaxed);
        self.blobs.lock().unwrap().push((h, Blob { size: data.len() as u64, loc }));
        Ok(())
    }
}

fn cmd_ingest(a: &Args) -> Res<()> {
    let cas_dir = PathBuf::from(a.req("--cas"));
    let list = read_list(a.req("--list"))?;
    let cas = Cas::create(&cas_dir, a.flag("--cdc"))?;
    let (t0, c0) = (Instant::now(), cpu_secs());

    // Walk sequentially (cheap), then hash/compress files in parallel.
    let mut paths = Vec::new();
    for sp in &list {
        let mut entries = Vec::new();
        for e in walkdir::WalkDir::new(sp).follow_root_links(false).sort_by_file_name() {
            let e = e?;
            let rel = e.path().strip_prefix(sp)?.as_os_str().as_bytes().to_vec();
            let ft = e.file_type();
            let kind = if ft.is_dir() {
                Kind::Dir
            } else if ft.is_symlink() {
                Kind::Symlink(fs::read_link(e.path())?.as_os_str().as_bytes().to_vec())
            } else {
                let m = e.metadata()?;
                Kind::File { hash: [0; 32], exec: m.permissions().mode() & 0o100 != 0, size: m.len() }
            };
            entries.push(Entry { rel, kind });
        }
        paths.push(StorePath { name: sp.file_name().unwrap().as_bytes().to_vec(), entries });
    }
    let t_walk = t0.elapsed().as_secs_f64();

    let logical = AtomicU64::new(0);
    let pool = rayon::ThreadPoolBuilder::new().num_threads(a.threads()).build()?;
    pool.install(|| -> Res<()> {
        let mut jobs: Vec<(&Path, &mut Entry)> = Vec::new();
        for (sp, p) in list.iter().zip(paths.iter_mut()) {
            for e in p.entries.iter_mut().filter(|e| matches!(e.kind, Kind::File { .. })) {
                jobs.push((sp.as_path(), e));
            }
        }
        jobs.into_par_iter().try_for_each(|(sp, e)| -> Res<()> {
            let data = fs::read(join(sp, &e.rel))?;
            logical.fetch_add(data.len() as u64, Relaxed);
            if let Kind::File { hash, .. } = &mut e.kind {
                *hash = cas.put_file(&data)?;
            }
            Ok(())
        })
    })?;
    for p in &cas.packs {
        p.lock().unwrap().0.flush()?;
    }
    let blobs: HashMap<Hash, Blob> = cas.blobs.into_inner().unwrap().into_iter().collect();
    let index = Index { blobs, paths };
    index.save(&cas_dir.join("index.bin"))?;
    let (wall, cpu) = (t0.elapsed().as_secs_f64(), cpu_secs() - c0);

    let lg = logical.load(Relaxed) as f64;
    let nfiles: usize = index.paths.iter().map(|p| p.entries.iter().filter(|e| matches!(e.kind, Kind::File { .. })).count()).sum();
    println!("ingest threads={} cdc={}", a.threads(), cas.cdc);
    println!("  store paths        {}", index.paths.len());
    println!("  files              {nfiles}");
    println!("  logical            {:.1} MiB", lg / MIB);
    println!("  unique raw stored  {:.1} MiB", cas.stored_raw.load(Relaxed) as f64 / MIB);
    println!("  compressed stored  {:.1} MiB ({:.1}% of logical)", cas.stored_c.load(Relaxed) as f64 / MIB, 100.0 * cas.stored_c.load(Relaxed) as f64 / lg);
    println!("  objects loose={} packed={} chunked-files={}", cas.n_loose.load(Relaxed), cas.n_packed.load(Relaxed), cas.n_chunked.load(Relaxed));
    println!("  wall               {wall:.2} s (walk {t_walk:.2} s)");
    println!("  cpu (user+sys)     {cpu:.2} s");
    println!("  throughput         {:.1} MiB/s logical, {:.1} MiB/s per cpu-second", lg / MIB / wall, lg / MIB / cpu);
    Ok(())
}

// ---------------------------------------------------------------- reading the CAS

struct Reader {
    dir: PathBuf,
    index: Index,
    packs: Vec<File>,
}

impl Reader {
    fn open(dir: &Path) -> Res<Reader> {
        let index = Index::load(&dir.join("index.bin"))?;
        let packs = (0..NPACK).map(|i| File::open(dir.join(format!("packs/pack-{i:02}")))).collect::<io::Result<_>>()?;
        Ok(Reader { dir: dir.into(), index, packs })
    }

    fn read_blob(&self, h: &Hash, out: &mut Vec<u8>) -> Res<()> {
        let b = &self.index.blobs[h];
        match &b.loc {
            Loc::Chunked(cs) => {
                for c in cs {
                    self.read_blob(c, out)?;
                }
            }
            Loc::Loose => {
                let c = fs::read(self.dir.join(format!("blobs/{:02x}/{}", h[0], hex(h))))?;
                out.extend_from_slice(&zstd::bulk::decompress(&c, b.size as usize)?);
            }
            Loc::Pack { pack, off, clen } => {
                let mut c = vec![0; *clen as usize];
                self.packs[*pack as usize].read_exact_at(&mut c, *off)?;
                out.extend_from_slice(&zstd::bulk::decompress(&c, b.size as usize)?);
            }
        }
        Ok(())
    }

    fn selected(&self, list: &str) -> Res<Vec<&StorePath>> {
        let names = list_names(list)?;
        let v: Vec<_> = self.index.paths.iter().filter(|p| names.contains(&p.name)).collect();
        if v.len() != names.len() {
            eprintln!("warning: {} of {} listed paths are in the CAS index", v.len(), names.len());
        }
        Ok(v)
    }
}

// ---------------------------------------------------------------- object dir

struct Objects<'a> {
    dir: PathBuf,
    cas: &'a Reader,
    fsync: bool,
    created: AtomicU64,
    created_bytes: AtomicU64,
}

impl Objects<'_> {
    fn path(&self, h: &Hash, exec: bool) -> PathBuf {
        self.dir.join(format!("{:02x}/{}{}", h[0], hex(h), if exec { "x" } else { "" }))
    }

    fn init(dir: &Path) -> Res<()> {
        for i in 0..256 {
            fs::create_dir_all(dir.join(format!("{i:02x}")))?;
        }
        fs::create_dir_all(dir.join("tmp"))?;
        Ok(())
    }

    /// Return the object path, decompressing it from the CAS first if it is missing.
    fn ensure(&self, h: &Hash, exec: bool, buf: &mut Vec<u8>) -> Res<PathBuf> {
        let p = self.path(h, exec);
        if p.exists() {
            return Ok(p);
        }
        buf.clear();
        self.cas.read_blob(h, buf)?;
        let tmp = self.dir.join(format!("tmp/{}.{:?}", hex(h), std::thread::current().id()));
        let mut f = File::create(&tmp)?;
        f.write_all(buf)?;
        canonicalise(&f, exec)?;
        if self.fsync {
            f.sync_all()?;
        }
        // Publish without replacing: a rename() over an object another thread is
        // hardlinking drops that inode's nlink to 0 and its link() fails with ENOENT.
        let won = match fs::hard_link(&tmp, &p) {
            Ok(()) => true,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => false,
            Err(e) => return Err(e.into()),
        };
        fs::remove_file(&tmp)?;
        if !won {
            return Ok(p);
        }
        self.created.fetch_add(1, Relaxed);
        self.created_bytes.fetch_add(buf.len() as u64, Relaxed);
        Ok(p)
    }
}

fn cmd_objects(a: &Args) -> Res<()> {
    let cas = Reader::open(Path::new(a.req("--cas")))?;
    let odir = PathBuf::from(a.req("--objects"));
    Objects::init(&odir)?;
    let obj = Objects { dir: odir.clone(), cas: &cas, fsync: a.fsync() == Fsync::File, created: AtomicU64::new(0), created_bytes: AtomicU64::new(0) };
    let mut want: HashSet<(Hash, bool)> = HashSet::new();
    for p in cas.selected(a.req("--list"))? {
        for e in &p.entries {
            if let Kind::File { hash, exec, .. } = e.kind {
                want.insert((hash, exec));
            }
        }
    }
    let want: Vec<_> = want.into_iter().collect();
    let (t0, c0) = (Instant::now(), cpu_secs());
    let pool = rayon::ThreadPoolBuilder::new().num_threads(a.threads()).build()?;
    pool.install(|| want.par_iter().try_for_each_init(Vec::new, |buf, (h, x)| obj.ensure(h, *x, buf).map(|_| ())))?;
    let t_main = t0.elapsed().as_secs_f64();
    if a.fsync() == Fsync::Syncfs {
        syncfs(&odir)?;
    }
    let wall = t0.elapsed().as_secs_f64();
    let b = obj.created_bytes.load(Relaxed) as f64;
    println!("objects threads={} fsync={}", a.threads(), a.get("--fsync").unwrap_or("none"));
    println!("  unique (blob,exec) {}  created {}  bytes {:.1} MiB", want.len(), obj.created.load(Relaxed), b / MIB);
    println!("  wall {wall:.2} s (syncfs {:.2} s)  cpu {:.2} s  {:.1} MiB/s", wall - t_main, cpu_secs() - c0, b / MIB / wall);
    Ok(())
}

// ---------------------------------------------------------------- materialise

fn cmd_materialise(a: &Args) -> Res<()> {
    let cas = Reader::open(Path::new(a.req("--cas")))?;
    let out = PathBuf::from(a.req("--out"));
    let mode = a.req("--mode").to_string();
    let fsync = a.fsync();
    let sel = cas.selected(a.req("--list"))?;
    fs::create_dir_all(&out)?;
    let obj = match a.get("--objects") {
        Some(d) => {
            Objects::init(Path::new(d))?;
            Some(Objects { dir: d.into(), cas: &cas, fsync: fsync == Fsync::File, created: AtomicU64::new(0), created_bytes: AtomicU64::new(0) })
        }
        None if mode != "full" => panic!("--mode {mode} needs --objects"),
        None => None,
    };

    // Link-count pressure: how many tree entries share one (blob, exec) object.
    let mut refs: HashMap<(Hash, bool), u64> = HashMap::new();
    for p in &sel {
        for e in &p.entries {
            if let Kind::File { hash, exec, .. } = e.kind {
                *refs.entry((hash, exec)).or_default() += 1;
            }
        }
    }

    let pool = rayon::ThreadPoolBuilder::new().num_threads(a.threads()).build()?;
    let (t0, c0) = (Instant::now(), cpu_secs());

    // Phase 1: directories (parents come first in walk order), parallel per store path.
    pool.install(|| {
        sel.par_iter().try_for_each(|p| -> Res<()> {
            let root = out.join(OsStr::from_bytes(&p.name));
            for e in p.entries.iter().filter(|e| matches!(e.kind, Kind::Dir)) {
                fs::create_dir(join(&root, &e.rel))?;
            }
            Ok(())
        })
    })?;
    let t_dirs = t0.elapsed().as_secs_f64();

    // Phase 2: files and symlinks, flattened for load balance.
    let jobs: Vec<(PathBuf, &Entry)> = sel
        .iter()
        .flat_map(|p| {
            let root = out.join(OsStr::from_bytes(&p.name));
            p.entries.iter().filter(|e| !matches!(e.kind, Kind::Dir)).map(move |e| (join(&root, &e.rel), e))
        })
        .collect();
    let bytes = AtomicU64::new(0);
    pool.install(|| {
        jobs.par_iter().try_for_each_init(Vec::new, |buf, (dest, e)| -> Res<()> {
            match &e.kind {
                Kind::Dir => unreachable!(),
                Kind::Symlink(t) => std::os::unix::fs::symlink(OsStr::from_bytes(t), dest)?,
                Kind::File { hash, exec, size } => {
                    bytes.fetch_add(*size, Relaxed);
                    let new_file = || OpenOptions::new().write(true).create_new(true).mode(0o600).open(dest);
                    match mode.as_str() {
                        "full" => {
                            buf.clear();
                            cas.read_blob(hash, buf)?;
                            let mut f = new_file()?;
                            f.write_all(buf)?;
                            canonicalise(&f, *exec)?;
                            if fsync == Fsync::File {
                                f.sync_all()?;
                            }
                        }
                        "link" => fs::hard_link(obj.as_ref().unwrap().ensure(hash, *exec, buf)?, dest)?,
                        "copy" => {
                            let src = File::open(obj.as_ref().unwrap().ensure(hash, *exec, buf)?)?;
                            let f = new_file()?;
                            let mut left = *size as usize;
                            while left > 0 {
                                let n = unsafe { libc::copy_file_range(src.as_raw_fd(), std::ptr::null_mut(), f.as_raw_fd(), std::ptr::null_mut(), left, 0) };
                                check(n as i32, "copy_file_range")?;
                                if n == 0 {
                                    break;
                                }
                                left -= n as usize;
                            }
                            canonicalise(&f, *exec)?;
                            if fsync == Fsync::File {
                                f.sync_all()?;
                            }
                        }
                        m => panic!("unknown mode {m}"),
                    }
                }
            }
            Ok(())
        })
    })?;
    let t_files = t0.elapsed().as_secs_f64();
    if fsync == Fsync::Syncfs {
        syncfs(&out)?;
    }
    let wall = t0.elapsed().as_secs_f64();
    let cpu = cpu_secs() - c0;

    let b = bytes.load(Relaxed) as f64;
    let nfiles = refs.values().sum::<u64>();
    let nsyms = jobs.len() as u64 - nfiles;
    let ndirs: usize = sel.iter().map(|p| p.entries.iter().filter(|e| matches!(e.kind, Kind::Dir)).count()).sum();
    println!("materialise mode={mode} threads={} fsync={}", a.threads(), a.get("--fsync").unwrap_or("none"));
    println!("  store paths {}  dirs {ndirs}  files {nfiles}  symlinks {nsyms}  logical {:.1} MiB", sel.len(), b / MIB);
    println!("  unique objects {}  max refs to one object {}", refs.len(), refs.values().max().unwrap_or(&0));
    if let Some(o) = &obj {
        println!("  objects created on demand {} ({:.1} MiB)", o.created.load(Relaxed), o.created_bytes.load(Relaxed) as f64 / MIB);
    }
    println!("  wall {wall:.2} s (dirs {t_dirs:.2}, files {:.2}, syncfs {:.2})  cpu {cpu:.2} s", t_files - t_dirs, wall - t_files);
    println!("  throughput {:.1} MiB/s logical, {:.0} files/s", b / MIB / wall, nfiles as f64 / wall);
    Ok(())
}

// ---------------------------------------------------------------- cache eviction (no root)

fn evict(paths: &[PathBuf]) -> Res<()> {
    if let Some(p) = paths.first() {
        syncfs(p)?; // dirty pages cannot be dropped
    }
    let n: u64 = paths
        .par_iter()
        .map(|p| {
            let mut n = 0;
            for e in walkdir::WalkDir::new(p).into_iter().filter_map(|e| e.ok()) {
                if e.file_type().is_file() {
                    if let Ok(f) = File::open(e.path()) {
                        unsafe { libc::posix_fadvise(f.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED) };
                        n += 1;
                    }
                }
            }
            n
        })
        .sum();
    println!("evicted page cache of {n} files");
    Ok(())
}

// ---------------------------------------------------------------- fs-verity probe

#[repr(C)]
struct FsverityEnableArg {
    version: u32,
    hash_algorithm: u32,
    block_size: u32,
    salt_size: u32,
    salt_ptr: u64,
    sig_size: u32,
    reserved1: u32,
    sig_ptr: u64,
    reserved2: [u64; 11],
}
const FS_IOC_ENABLE_VERITY: libc::c_ulong = 0x4080_6685;

fn cmd_verity_probe(dir: &str) -> Res<()> {
    for size in [4096usize, 256 << 20] {
        let p = Path::new(dir).join(format!("verity-probe-{size}"));
        let _ = fs::remove_file(&p);
        let data: Vec<u8> = (0..size).map(|i| (i * 2654435761usize >> 13) as u8).collect();
        fs::write(&p, &data)?;
        let f = File::open(&p)?;
        let arg = FsverityEnableArg { version: 1, hash_algorithm: 1, block_size: 4096, salt_size: 0, salt_ptr: 0, sig_size: 0, reserved1: 0, sig_ptr: 0, reserved2: [0; 11] };
        let t0 = Instant::now();
        let r = unsafe { libc::ioctl(f.as_raw_fd(), FS_IOC_ENABLE_VERITY, &arg) };
        let res = if r == 0 { "ok".to_string() } else { io::Error::last_os_error().to_string() };
        println!("FS_IOC_ENABLE_VERITY on {} MiB file: {res} ({:.3} s)", size as f64 / MIB, t0.elapsed().as_secs_f64());
        if r == 0 {
            let mut s = Vec::new();
            File::open(&p)?.read_to_end(&mut s)?;
            println!("  re-read ok: {}", s == data);
        }
        drop(f);
        fs::remove_file(&p)?;
    }
    Ok(())
}

fn main() -> Res<()> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let cmd = argv.first().cloned().unwrap_or_default();
    let a = Args(argv);
    match cmd.as_str() {
        "ingest" => cmd_ingest(&a),
        "objects" => cmd_objects(&a),
        "materialise" => cmd_materialise(&a),
        "evict" => evict(&a.0[1..].iter().map(PathBuf::from).collect::<Vec<_>>()),
        "evict-list" => evict(&read_list(&a.0[1])?),
        "verity-probe" => cmd_verity_probe(&a.0[1]),
        _ => {
            eprintln!("usage: materialise-bench ingest|objects|materialise|evict|evict-list|verity-probe ... (see src/main.rs)");
            std::process::exit(2)
        }
    }
}
