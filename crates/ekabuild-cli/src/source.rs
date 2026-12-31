//! The store `ekabuild push` reads from (`--store URI`, concern 119), and
//! the installables it accepts.
//!
//! Stores, as upstream's `--store` (`nix:src/libstore/store-reference.cc`,
//! `nix:src/libstore/include/nix/store/local-fs-store.hh`), for the kinds a
//! push can read:
//!
//! - no `--store`: the daemon at `$NIX_DAEMON_SOCKET_PATH` (as before);
//! - `daemon`, `unix://`, `unix://SOCKET`: that daemon socket;
//! - `local`, `local?root=DIR`, `/DIR`, `local:///DIR`: the store's
//!   database, opened **read-only** in this process (ekabuild's
//!   `<state>/ekabuild/db/ekabuild.sqlite` if present, else C++ Nix's
//!   `<state>/db/db.sqlite`). Nothing is written and no socket is used;
//! - `auto`: the daemon if its socket exists, else `local`.
//!
//! `root`, `store`, `state` and `real` mean what they do upstream: contents
//! are read from `realStoreDir` (`<root>/nix/store` with a root), paths are
//! named under `store` (the logical store dir, default `$NIX_STORE_DIR`).
//! Other schemes (`ssh://`, `https://`, `s3://`, `file://`, …) are refused.
//!
//! Installables (`nix:src/libcmd/installables.cc` `parseInstallables`,
//! `nix:src/libcmd/installable-derived-path.cc`): a store path or a symlink
//! chain to one (a `.drv` included: the derivation file itself, as upstream's
//! `nix copy`), or `DRV^OUTPUTS` (`^*`, `^out`, `^out,dev`), resolved to
//! the outputs' paths through the store's output map
//! (`QueryDerivationOutputMap`). Unlike `nix copy`, nothing is built: an
//! output without a valid path is an error. Flake references and
//! attribute paths need an evaluator and are refused.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use ekabuild_config::machines::{StoreReference, StoreVariant};
use ekabuild_core::derivation::{Derivation, ExperimentalFeatures, name_from_path};
use ekabuild_core::path_info::UnkeyedValidPathInfo;
use ekabuild_core::store_path::{StoreDir, StorePath};
use ekabuild_core::{DrvOutput, OutputsSpec};
use ekabuild_db::nixdb::{NixDb, NixDbOptions};
use ekabuild_db::{Db, PathState};

use crate::client::Client;
use crate::error::{Error, Result};

/// The store a push reads from, before it is opened.
#[derive(Debug, Clone)]
pub(crate) struct Spec {
    /// The URI as given (`None`: the default daemon).
    pub(crate) uri: Option<String>,
    /// The logical store dir paths are named under.
    pub(crate) store_dir: StoreDir,
    /// Where path contents are on disk (`realStoreDir`); `None`: at the
    /// logical store dir.
    pub(crate) real_store_dir: Option<PathBuf>,
    kind: Kind,
}

#[derive(Debug, Clone)]
enum Kind {
    Daemon(PathBuf),
    Local {
        /// `<state>/ekabuild/db/ekabuild.sqlite`.
        ekabuild_db: PathBuf,
        /// `<state>/db/db.sqlite`.
        nix_db: PathBuf,
    },
}

/// What the environment says, for [`Spec::parse`].
#[derive(Debug, Clone)]
pub(crate) struct Env {
    /// `$NIX_STORE_DIR`, default `/nix/store`.
    pub(crate) store_dir: String,
    /// `$NIX_STATE_DIR`, default `/nix/var/nix`.
    pub(crate) state_dir: PathBuf,
    /// ekabuild's state of the default store (`$EKABUILD_STATE_DIR`, else
    /// `<state>/ekabuild`).
    pub(crate) ekabuild_state_dir: PathBuf,
    /// The default daemon socket.
    pub(crate) socket: PathBuf,
}

/// `%XX` decoding of a URI path.
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && let Some(h) = s.get(i + 1..i + 3)
            && let Ok(v) = u8::from_str_radix(h, 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn abs_param(params: &BTreeMap<String, String>, k: &str) -> Result<Option<PathBuf>> {
    match params.get(k) {
        Some(v) if !Path::new(v).is_absolute() => Err(Error::new(format!(
            "store setting '{k}' must be an absolute path, not '{v}'"
        ))),
        Some(v) => {
            let t = v.trim_end_matches('/');
            Ok(Some(PathBuf::from(if t.is_empty() { "/" } else { t })))
        }
        None => Ok(None),
    }
}

impl Spec {
    /// The store for `uri` (`--store`), with `store_root` (`--store-root`).
    pub(crate) fn parse(uri: Option<&str>, store_root: Option<&Path>, env: &Env) -> Result<Self> {
        let Some(uri) = uri else {
            return Ok(Self {
                uri: None,
                store_dir: StoreDir::new(env.store_dir.trim_end_matches('/')),
                real_store_dir: store_root.map(|r| r.join("nix/store")),
                kind: Kind::Daemon(env.socket.clone()),
            });
        };
        let r = StoreReference::parse(uri)
            .map_err(|e| Error::new(format!("invalid store '{uri}': {e}")))?;
        let mut params = r.params.clone();
        // `?root=` wins over the path; an empty one is no root
        // (`LocalFSStoreConfig`, `nix:src/libstore/local-fs-store.cc`).
        let root_param = params
            .remove("root")
            .map(|v| Some(v).filter(|v| !v.is_empty()).map(PathBuf::from));
        enum Base {
            Daemon(PathBuf),
            Local(Option<PathBuf>),
        }
        let base = match &r.variant {
            StoreVariant::Auto => {
                if env.socket.exists() {
                    Base::Daemon(env.socket.clone())
                } else {
                    Base::Local(None)
                }
            }
            StoreVariant::Daemon => Base::Daemon(env.socket.clone()),
            StoreVariant::Local => Base::Local(None),
            StoreVariant::Specified { scheme, authority } => match scheme.as_str() {
                "unix" if authority.is_empty() => Base::Daemon(env.socket.clone()),
                "unix" => Base::Daemon(PathBuf::from(percent_decode(authority))),
                "local" => Base::Local(
                    Some(authority)
                        .filter(|a| !a.is_empty())
                        .map(|a| PathBuf::from(percent_decode(a))),
                ),
                _ => {
                    return Err(Error::new(format!(
                        "unsupported store '{uri}': ekabuild push reads from a local store \
                         (`local`, `local?root=DIR`) or a daemon (`daemon`, `unix://SOCKET`)"
                    )));
                }
            },
        };
        let root = match (&base, root_param) {
            (_, Some(r)) => r,
            (Base::Local(r), None) => r.clone(),
            (Base::Daemon(_), None) => None,
        };
        if let Some(r) = &root
            && !r.is_absolute()
        {
            return Err(Error::new(format!(
                "store root '{}' must be an absolute path",
                r.display()
            )));
        }
        let store_dir = match abs_param(&params, "store")? {
            Some(s) => StoreDir::new(
                s.to_str()
                    .ok_or_else(|| Error::new("store setting 'store' is not UTF-8"))?
                    .trim_end_matches('/'),
            ),
            None => StoreDir::new(env.store_dir.trim_end_matches('/')),
        };
        let state = match (abs_param(&params, "state")?, &root) {
            (Some(s), _) => Some(s),
            (None, Some(root)) => Some(root.join("nix/var/nix")),
            (None, None) => None,
        };
        // `realStoreDir`: `<root>/nix/store` whatever `store` says.
        let mut real = match (abs_param(&params, "real")?, &root) {
            (Some(r), _) => Some(r),
            (None, Some(root)) => Some(root.join("nix/store")),
            (None, None) => None,
        };
        if let Some(sr) = store_root {
            if real.is_some() || !matches!(base, Base::Daemon(_)) {
                return Err(Error::new(format!(
                    "--store-root conflicts with --store '{uri}': give the root in the \
                     store URI (e.g. `local?root=DIR`)"
                )));
            }
            real = Some(sr.join("nix/store"));
        }
        for k in params.keys() {
            if !["store", "state", "real"].contains(&k.as_str()) {
                eprintln!("warning: ignoring store setting '{k}' (not used by ekabuild push)");
            }
        }
        let kind = match base {
            Base::Daemon(socket) => Kind::Daemon(socket),
            Base::Local(_) => {
                let (state, ekabuild_state) = match state {
                    Some(s) => {
                        let e = s.join("ekabuild");
                        (s, e)
                    }
                    None => (env.state_dir.clone(), env.ekabuild_state_dir.clone()),
                };
                Kind::Local {
                    ekabuild_db: ekabuild_state.join("db/ekabuild.sqlite"),
                    nix_db: state.join("db/db.sqlite"),
                }
            }
        };
        Ok(Self {
            uri: Some(uri.to_owned()),
            store_dir,
            real_store_dir: real,
            kind,
        })
    }

    /// Opens the store: connects to the daemon, or opens the database
    /// read-only.
    pub(crate) async fn open(&self) -> Result<Source> {
        let backend = match &self.kind {
            Kind::Daemon(socket) => {
                Backend::Daemon(Client::connect(socket, &self.store_dir).await?)
            }
            Kind::Local {
                ekabuild_db,
                nix_db,
            } => {
                let uri = self.uri.as_deref().unwrap_or("local");
                if ekabuild_db.is_file() {
                    Backend::Ekabuild(Db::open_read_only(ekabuild_db, 1).map_err(|e| {
                        Error::new(format!(
                            "cannot open the database of store '{uri}' ('{}'): {e}",
                            ekabuild_db.display()
                        ))
                    })?)
                } else if nix_db.is_file() {
                    let opts = NixDbOptions {
                        store_dir: self.store_dir.clone(),
                        ..NixDbOptions::default()
                    };
                    Backend::Nix(NixDb::open(nix_db, opts).map_err(|e| {
                        Error::new(format!(
                            "cannot open the database of store '{uri}' ('{}'): {e}",
                            nix_db.display()
                        ))
                    })?)
                } else {
                    return Err(Error::new(format!(
                        "store '{uri}' has no database (looked for '{}' and '{}')",
                        ekabuild_db.display(),
                        nix_db.display()
                    )));
                }
            }
        };
        Ok(Source {
            store_dir: self.store_dir.clone(),
            real_store_dir: self.real_store_dir.clone(),
            backend,
        })
    }
}

enum Backend {
    Daemon(Client),
    Ekabuild(Db),
    Nix(NixDb),
}

/// An open store: path infos, output maps, and where contents are.
pub(crate) struct Source {
    store_dir: StoreDir,
    real_store_dir: Option<PathBuf>,
    backend: Backend,
}

impl std::fmt::Debug for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Source")
            .field("store_dir", &self.store_dir)
            .field("real_store_dir", &self.real_store_dir)
            .finish_non_exhaustive()
    }
}

impl Source {
    /// Where `path`'s contents are on disk.
    pub(crate) fn on_disk(&self, path: &StorePath) -> PathBuf {
        on_disk(&self.store_dir, self.real_store_dir.as_deref(), path)
    }

    /// `QueryPathInfo`: `None` if `path` is not valid.
    pub(crate) async fn query_path_info(
        &mut self,
        path: &StorePath,
    ) -> Result<Option<UnkeyedValidPathInfo>> {
        match &mut self.backend {
            Backend::Daemon(c) => c.query_path_info(path).await,
            Backend::Ekabuild(db) => Ok(db
                .path_info(path)
                .map_err(|e| Error::new(e.to_string()))?
                .filter(|r| r.state == PathState::Materialised)
                .map(|r| {
                    let mut info = r.info.info;
                    // Determinate's provenance, if recorded (best effort:
                    // an older DB has no table for it).
                    info.provenance = ekabuild_store::provenance::path_provenance_in(db, path)
                        .ok()
                        .flatten();
                    info
                })),
            Backend::Nix(db) => Ok(db
                .paths_by_name(std::slice::from_ref(path))
                .map_err(|e| Error::new(e.to_string()))?
                .into_iter()
                .next()
                .map(|r| r.info.info)),
        }
    }

    /// Every output of `drv` with its path, if known
    /// (`queryPartialDerivationOutputMap`).
    async fn output_map(&mut self, drv: &StorePath) -> Result<BTreeMap<String, Option<StorePath>>> {
        let full = self.store_dir.display(drv);
        if let Backend::Daemon(c) = &mut self.backend {
            return c.query_derivation_output_map(drv).await;
        }
        if self.query_path_info(drv).await?.is_none() {
            return Err(Error::new(format!("path '{full}' is not valid")));
        }
        // As the daemon does (`LocalStore::queryPartialDerivationOutputMap`):
        // the paths the derivation states, then the store's records.
        let file = self.on_disk(drv);
        let text = std::fs::read(&file)
            .map_err(|e| Error::new(format!("reading '{}': {e}", file.display())))?;
        let name = name_from_path(drv)
            .map_err(|e| Error::new(format!("error parsing derivation '{full}': {e}")))?;
        let parsed =
            Derivation::parse_aterm(&self.store_dir, &text, name, ExperimentalFeatures::ALL)
                .map_err(|e| Error::new(format!("error parsing derivation '{full}': {e}")))?;
        let stated = parsed
            .outputs_and_opt_paths(&self.store_dir)
            .map_err(|e| Error::new(format!("derivation '{full}': {e}")))?;
        let recorded: BTreeMap<String, StorePath> = match &self.backend {
            Backend::Ekabuild(db) => db
                .read(|r| r.derivation_outputs(drv))
                .map_err(|e| Error::new(e.to_string()))?,
            Backend::Nix(db) => db
                .paths_by_name(std::slice::from_ref(drv))
                .map_err(|e| Error::new(e.to_string()))?
                .into_iter()
                .next()
                .map(|r| r.drv_outputs)
                .unwrap_or_default(),
            Backend::Daemon(_) => BTreeMap::new(),
        };
        let mut out = BTreeMap::new();
        for (name, (_, path)) in stated {
            let mut path = path.or_else(|| recorded.get(&name).cloned());
            if path.is_none()
                && let Backend::Ekabuild(db) = &self.backend
            {
                path = db
                    .realisation(&DrvOutput {
                        drv_path: drv.clone(),
                        output_name: name.clone(),
                    })
                    .map_err(|e| Error::new(e.to_string()))?
                    .map(|r| r.realisation.value.out_path);
            }
            out.insert(name, path);
        }
        Ok(out)
    }

    /// Resolves parsed installables to the store paths they name, in order
    /// and without repeats.
    pub(crate) async fn resolve(&mut self, installables: &[Installable]) -> Result<Vec<StorePath>> {
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        for i in installables {
            match i {
                Installable::Opaque(p) => {
                    if seen.insert(p.clone()) {
                        out.push(p.clone());
                    }
                }
                Installable::Built { drv, outputs } => {
                    let full = self.store_dir.display(drv);
                    let map = self.output_map(drv).await?;
                    let wanted: Vec<&String> = match outputs {
                        OutputsSpec::All => map.keys().collect(),
                        OutputsSpec::Names(names) => {
                            for n in names {
                                if !map.contains_key(n) {
                                    return Err(Error::new(format!(
                                        "derivation '{full}' does not have an output named '{n}'"
                                    )));
                                }
                            }
                            names.iter().collect()
                        }
                    };
                    for n in wanted {
                        let p = map.get(n).cloned().flatten().ok_or_else(|| {
                            Error::new(format!(
                                "output '{n}' of derivation '{full}' has no known path \
                                 (ekabuild push does not build: build it first)"
                            ))
                        })?;
                        if seen.insert(p.clone()) {
                            out.push(p);
                        }
                    }
                }
            }
        }
        Ok(out)
    }
}

/// Where `path`'s contents are: under `real_store_dir`, else at its full
/// path.
pub(crate) fn on_disk(
    store_dir: &StoreDir,
    real_store_dir: Option<&Path>,
    path: &StorePath,
) -> PathBuf {
    match real_store_dir {
        Some(real) => real.join(path.base_name()),
        None => PathBuf::from(store_dir.display(path)),
    }
}

/// A parsed installable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Installable {
    /// A store path (a `.drv` is the derivation file itself).
    Opaque(StorePath),
    /// Outputs of a derivation (`DRV^OUTPUTS`).
    Built {
        drv: StorePath,
        outputs: OutputsSpec,
    },
}

/// The store path `arg` names: a path in the store (or below one), or a
/// symlink chain (e.g. `./result`) ending there (`followLinksToStorePath`).
pub(crate) fn follow_links(store_dir: &StoreDir, arg: &str) -> Result<StorePath> {
    let mut cur = PathBuf::from(arg);
    for _ in 0..40 {
        if let Some(rest) = cur
            .to_str()
            .and_then(|s| s.strip_prefix(store_dir.as_str()))
            .and_then(|r| r.strip_prefix('/'))
        {
            let base = rest.split('/').next().unwrap_or_default();
            return Ok(StorePath::from_base_name(base)?);
        }
        match std::fs::read_link(&cur) {
            Ok(t) if t.is_absolute() => cur = t,
            Ok(t) => cur = cur.parent().unwrap_or(Path::new("/")).join(t),
            Err(_) => break,
        }
    }
    Err(Error::new(format!(
        "'{arg}' is not in the Nix store '{}'",
        store_dir.as_str()
    )))
}

/// Whether `arg` reads as a flake reference or attribute path rather than
/// a file: upstream tries those when an argument is not a store path
/// (`parseInstallables`: no `/`, a `#` fragment, or a URL scheme).
fn looks_like_flake(arg: &str) -> bool {
    if arg.contains('#') || !arg.contains('/') {
        return true;
    }
    match arg.split_once(':') {
        Some((scheme, _)) => {
            !scheme.is_empty()
                && !scheme.contains('/')
                && scheme
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
        }
        None => false,
    }
}

/// Parses one installable (`parseInstallables` without an evaluator).
pub(crate) fn parse_installable(store_dir: &StoreDir, arg: &str) -> Result<Installable> {
    // `ExtendedOutputsSpec::parse`: split at the last `^`.
    if let Some((prefix, spec)) = arg.rsplit_once('^')
        && prefix.contains('/')
        && !prefix.contains('#')
    {
        let outputs = OutputsSpec::parse(spec)
            .map_err(|e| Error::new(format!("invalid outputs in '{arg}': {e}")))?;
        if prefix.contains('^') {
            return Err(Error::new(format!(
                "'{arg}': outputs of dynamic derivations are not supported"
            )));
        }
        // With `^`, upstream takes the path exactly as written
        // (`SingleDerivedPath::parse`): no symlinks, no subpaths.
        let drv = store_dir
            .parse_path(prefix)
            .map_err(|e| Error::new(format!("'{arg}': {e}")))?;
        if !drv.is_derivation() {
            return Err(Error::new(format!(
                "'{}' is not a derivation, so '{arg}' names no outputs",
                store_dir.display(&drv)
            )));
        }
        return Ok(Installable::Built { drv, outputs });
    }
    match follow_links(store_dir, arg) {
        Ok(p) => Ok(Installable::Opaque(p)),
        Err(_) if looks_like_flake(arg) => Err(Error::new(format!(
            "'{arg}' is a flake reference or attribute path, but ekabuild push does not \
             evaluate Nix: build it and push the store path (e.g. `nix build {arg} \
             --print-out-paths`) or the ./result symlink"
        ))),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const HASH: &str = "g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q";

    fn sd() -> StoreDir {
        StoreDir::new("/nix/store")
    }

    fn env() -> Env {
        Env {
            store_dir: "/nix/store".into(),
            state_dir: "/nix/var/nix".into(),
            ekabuild_state_dir: "/nix/var/nix/ekabuild".into(),
            socket: "/nonexistent/socket".into(),
        }
    }

    #[test]
    fn installables() {
        let drv = format!("/nix/store/{HASH}-hello.drv");
        let out = format!("/nix/store/{HASH}-hello");
        let p = |s: &str| parse_installable(&sd(), s);
        assert_eq!(
            p(&out).unwrap(),
            Installable::Opaque(StorePath::from_base_name(&format!("{HASH}-hello")).unwrap())
        );
        assert_eq!(
            p(&format!("{out}/bin/hello")).unwrap(),
            Installable::Opaque(StorePath::from_base_name(&format!("{HASH}-hello")).unwrap())
        );
        // A bare .drv is the derivation file, as upstream.
        assert!(matches!(p(&drv).unwrap(), Installable::Opaque(d) if d.is_derivation()));
        assert!(matches!(
            p(&format!("{drv}^*")).unwrap(),
            Installable::Built {
                outputs: OutputsSpec::All,
                ..
            }
        ));
        assert_eq!(
            p(&format!("{drv}^out,dev")).unwrap(),
            Installable::Built {
                drv: StorePath::from_base_name(&format!("{HASH}-hello.drv")).unwrap(),
                outputs: OutputsSpec::names(["dev", "out"]),
            }
        );
        let err = |s: &str| p(s).unwrap_err().to_string();
        assert!(err(&format!("{out}^out")).contains("is not a derivation"));
        assert!(err(&format!("{drv}^out^bin")).contains("dynamic derivations"));
        assert!(err(&format!("{drv}/x^out")).contains(&drv));
        for flake in [
            "nixpkgs#hello",
            ".#hello",
            "github:NixOS/nixpkgs#hello",
            "hello",
            "path:/tmp/x",
            "github:NixOS/nixpkgs",
        ] {
            assert!(err(flake).contains("flake reference"), "{flake}");
        }
        assert!(err("/tmp/not-a-store-path").contains("is not in the Nix store"));
        assert!(err("./not-a-store-path").contains("is not in the Nix store"));
    }

    #[test]
    fn stores() {
        let e = env();
        let s = |u: &str| Spec::parse(Some(u), None, &e);
        let d = Spec::parse(None, None, &e).unwrap();
        assert!(matches!(&d.kind, Kind::Daemon(p) if p == &e.socket));
        assert_eq!(d.real_store_dir, None);

        let r = s("local?root=/r").unwrap();
        assert_eq!(r.real_store_dir.as_deref(), Some(Path::new("/r/nix/store")));
        assert_eq!(r.store_dir.as_str(), "/nix/store");
        assert!(matches!(&r.kind, Kind::Local { ekabuild_db, nix_db }
            if ekabuild_db == Path::new("/r/nix/var/nix/ekabuild/db/ekabuild.sqlite")
            && nix_db == Path::new("/r/nix/var/nix/db/db.sqlite")));
        // A path is `local?root=`; `?root=` wins over it.
        let p = s("/r").unwrap();
        assert_eq!(p.real_store_dir.as_deref(), Some(Path::new("/r/nix/store")));
        let p = s("/p?root=/r").unwrap();
        assert_eq!(p.real_store_dir.as_deref(), Some(Path::new("/r/nix/store")));
        let p = s("local?root=/r&store=/s&real=/q").unwrap();
        assert_eq!(p.store_dir.as_str(), "/s");
        assert_eq!(p.real_store_dir.as_deref(), Some(Path::new("/q")));

        let l = s("local").unwrap();
        assert_eq!(l.real_store_dir, None);
        assert!(matches!(&l.kind, Kind::Local { nix_db, .. }
            if nix_db == Path::new("/nix/var/nix/db/db.sqlite")));
        // `auto` without a daemon socket is the local store.
        assert!(matches!(s("auto").unwrap().kind, Kind::Local { .. }));

        assert!(matches!(&s("daemon").unwrap().kind, Kind::Daemon(p) if p == &e.socket));
        assert!(
            matches!(&s("unix:///run/x.sock").unwrap().kind, Kind::Daemon(p) if p == Path::new("/run/x.sock"))
        );
        let u = s("unix:///run/x.sock?root=/r").unwrap();
        assert_eq!(u.real_store_dir.as_deref(), Some(Path::new("/r/nix/store")));

        // --store-root: daemon stores only.
        let w = Spec::parse(Some("daemon"), Some(Path::new("/r")), &e).unwrap();
        assert_eq!(w.real_store_dir.as_deref(), Some(Path::new("/r/nix/store")));
        assert!(Spec::parse(Some("local?root=/r"), Some(Path::new("/r")), &e).is_err());
        assert!(Spec::parse(Some("unix://?root=/q"), Some(Path::new("/r")), &e).is_err());

        for bad in [
            "ssh://host",
            "https://cache.nixos.org",
            "file:///tmp/c",
            "s3://b",
        ] {
            assert!(
                s(bad)
                    .unwrap_err()
                    .to_string()
                    .contains("unsupported store"),
                "{bad}"
            );
        }
        assert!(s("local?root=rel").is_err());
    }
}
