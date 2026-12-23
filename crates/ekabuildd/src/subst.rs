//! Substitution: the store as an [`ekabuild_subst::NarSink`], the
//! substituters of each client configuration, and the substituting parts
//! of `EnsurePath`, `BuildPaths`, `QueryValidPaths` and `QueryMissing`.
//!
//! Upstream: `StoreObjectSubstitutionGoal`
//! (`nix:src/libstore/build/store-object-substitution-goal.cc`),
//! `Worker::ensurePath`/`buildPaths` (`build/entry-points.cc`),
//! `Store::queryMissing`, `querySubstitutablePathInfos` (`misc.cc`) and
//! `Store::substitutePaths` (`store-api.cc`).
//!
//! The download pipeline (`ekabuild-subst`) checks signatures, the file
//! hash, the NAR hash and `nar`/`flat`/`text` content addresses before it
//! commits. The sink ingests the NAR while it arrives
//! ([`Store::ingest_nar`](ekabuild_store::Store::ingest_nar)) and, on
//! commit, checks the NAR hash again, checks `git:` content addresses
//! (which the pipeline leaves to it), and only then registers and
//! materialises the path. The path is temp-rooted in the session before
//! anything is written.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use ekabuild_config::DaemonSettings;
use ekabuild_core::build_result::BuildOutcome;
use ekabuild_core::derived_path::SingleDerivedPath;
use ekabuild_core::{
    BuildFailureStatus, BuildResult, BuildSuccessStatus, DerivedPath, OutputsSpec, StoreDir,
    StorePath, UnkeyedRealisation, ValidPathInfo,
};
use ekabuild_store::IngestedNar;
use ekabuild_subst::{
    NarIngest, NarSink, SinkError, SubstConfig, SubstError, SubstShared, SubstitutablePathInfo,
    SubstituteOutcome, Substituter, VerifiedNar,
};
use ekabuild_wire::daemon::{MissingInfo, OpError};
use tokio::runtime::Handle;
use tokio::sync::mpsc;

use crate::add::{self, ChanReader, Prepared, Roots};
use crate::drv;
use crate::log::{Captured, capture};
use crate::session::{BUILD_STUB, output_map};
use crate::state::{Daemon, PathGuard, lock};

/// The key of a substituter: everything of a session's settings that
/// changes which caches are used and what they are trusted for.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Key {
    substituters: Vec<String>,
    trusted_public_keys: Vec<String>,
    secret_key_files: Vec<String>,
    require_sigs: bool,
    fallback: bool,
}

/// The daemon's substituters, one per distinct client configuration. All
/// share one HTTP client, one narinfo cache and the daemon-wide
/// `max-substitution-jobs` limit (Decision 22).
#[derive(Debug)]
pub(crate) struct SubstPool {
    store_dir: StoreDir,
    shared: Option<SubstShared>,
    subs: Mutex<HashMap<Key, Substituter>>,
}

impl SubstPool {
    /// From the daemon's own settings.
    pub(crate) fn new(settings: &DaemonSettings, store_dir: StoreDir) -> Self {
        let config = SubstConfig::from_settings(settings, store_dir.clone());
        let shared = match SubstShared::new(&config) {
            Ok(s) => Some(s),
            Err(e) => {
                eprintln!("warning: substitution is disabled: {e}");
                None
            }
        };
        Self {
            store_dir,
            shared,
            subs: Mutex::new(HashMap::new()),
        }
    }

    /// The substituter for a session with `settings`, or `None` if it
    /// does not substitute (`substitute = false`, or no substituters).
    pub(crate) fn get(&self, settings: &DaemonSettings) -> Option<Substituter> {
        if !settings.substitute || settings.substituters.is_empty() {
            return None;
        }
        let shared = self.shared.as_ref()?;
        let key = Key {
            substituters: settings.substituters.clone(),
            trusted_public_keys: settings.trusted_public_keys.clone(),
            secret_key_files: settings.secret_key_files.clone(),
            require_sigs: settings.require_sigs,
            fallback: settings.fallback,
        };
        let mut subs = lock(&self.subs);
        if let Some(s) = subs.get(&key) {
            return Some(s.clone());
        }
        let config = SubstConfig::from_settings(settings, self.store_dir.clone());
        let s = Substituter::new_shared(&config, shared);
        subs.insert(key, s.clone());
        Some(s)
    }
}

fn sink_err(e: OpError) -> SinkError {
    e.msg.into()
}

/// The store, for one session's substitutions: paths are temp-rooted in
/// that session.
struct DaemonSink {
    daemon: Arc<Daemon>,
    roots: Roots,
}

impl NarSink for DaemonSink {
    fn is_valid(&self, path: &StorePath) -> Result<bool, SinkError> {
        self.daemon.is_valid(path).map_err(sink_err)
    }

    fn begin(&self, info: &ValidPathInfo) -> Result<Option<Box<dyn NarIngest>>, SinkError> {
        let guard = match add::prepare_add(&self.daemon, &self.roots, info).map_err(sink_err)? {
            Prepared::Valid => return Ok(None),
            Prepared::Go(g) => g,
        };
        let (tx, rx) = mpsc::channel::<io::Result<Vec<u8>>>(8);
        let d = Arc::clone(&self.daemon);
        let size = info.info.nar_size;
        let ingest = std::thread::Builder::new()
            .name("subst-ingest".into())
            .spawn(move || {
                d.store
                    .ingest_nar(ChanReader::new(rx), Some(size))
                    .map_err(|e| e.to_string())
            })?;
        Ok(Some(Box::new(DaemonIngest {
            daemon: Arc::clone(&self.daemon),
            info: info.clone(),
            tx: Some(tx),
            ingest: Some(ingest),
            _guard: guard,
        })))
    }
}

/// One NAR being substituted: the bytes go to an ingest thread; nothing is
/// registered before [`NarIngest::commit`].
struct DaemonIngest {
    daemon: Arc<Daemon>,
    info: ValidPathInfo,
    tx: Option<mpsc::Sender<io::Result<Vec<u8>>>>,
    ingest: Option<JoinHandle<Result<IngestedNar, String>>>,
    _guard: PathGuard,
}

impl DaemonIngest {
    fn join(&mut self) -> Result<IngestedNar, SinkError> {
        self.tx = None;
        match self.ingest.take() {
            None => Err("internal error: ingest already finished".into()),
            Some(h) => match h.join() {
                Ok(r) => r.map_err(Into::into),
                Err(_) => Err("internal error: the ingest thread panicked".into()),
            },
        }
    }
}

impl NarIngest for DaemonIngest {
    fn write(&mut self, data: &[u8]) -> Result<(), SinkError> {
        let sent = match &self.tx {
            Some(tx) => tx.blocking_send(Ok(data.to_vec())).is_ok(),
            None => false,
        };
        if sent {
            return Ok(());
        }
        // The ingest stopped early: report why.
        match self.join() {
            Err(e) => Err(e),
            Ok(_) => Err("NAR has trailing data".into()),
        }
    }

    fn commit(mut self: Box<Self>, verified: &VerifiedNar) -> Result<(), SinkError> {
        let ing = self.join()?;
        let d = &self.daemon;
        // The pipeline verified the download; the store computed its own
        // hash of what it ingested.
        add::check_ingested(d, &ing, &self.info).map_err(sink_err)?;
        if let Some(ca) = &self.info.info.ca
            && !verified.ca_verified
        {
            // `git:` content addresses are left to the store.
            add::check_ca(d, &ing, &self.info, ca).map_err(sink_err)?;
        }
        add::finish_add(d, &self.info, ing).map_err(sink_err)?;
        Ok(())
    }

    fn abort(mut self: Box<Self>, reason: &SubstError) {
        if let Some(tx) = self.tx.take() {
            let _ = tx.blocking_send(Err(io::Error::other(reason.to_string())));
        }
        let _ = self.join();
    }
}

/// A session's substitution context. Its methods block; they run on
/// blocking threads and drive the substituter with [`Handle::block_on`].
#[derive(Clone)]
pub(crate) struct SubstCx {
    pub(crate) daemon: Arc<Daemon>,
    pub(crate) roots: Roots,
    pub(crate) sub: Option<Substituter>,
    pub(crate) settings: Arc<DaemonSettings>,
    pub(crate) rt: Handle,
    /// Warnings and errors for the client.
    pub(crate) log: Captured,
}

/// Upstream's status and message for a failed substitution.
fn failure(e: &SubstError) -> (BuildFailureStatus, String) {
    let e = e.inner();
    let status = match e {
        SubstError::NoSubstituters(_) => BuildFailureStatus::NoSubstituters,
        SubstError::SubstitutersFailed(_) => BuildFailureStatus::TransientFailure,
        SubstError::DependencyFailed {
            only_lack_of_substituters: true,
            ..
        } => BuildFailureStatus::NoSubstituters,
        SubstError::DependencyFailed { .. } => BuildFailureStatus::DependencyFailed,
        _ => BuildFailureStatus::MiscFailure,
    };
    (status, e.to_string())
}

/// The result of realising one target.
pub(crate) type Realised = Result<BuildSuccessStatus, (BuildFailureStatus, String)>;

impl SubstCx {
    fn sink(&self) -> Arc<dyn NarSink> {
        Arc::new(DaemonSink {
            daemon: Arc::clone(&self.daemon),
            roots: Arc::clone(&self.roots),
        })
    }

    fn no_substituters(&self, p: &StorePath) -> (BuildFailureStatus, String) {
        failure(&SubstError::NoSubstituters(self.daemon.print(p)))
    }

    /// Substitutes `path` (and its missing references). Blocking.
    pub(crate) fn substitute(&self, path: &StorePath) -> Realised {
        self.roots.add(path);
        match self.daemon.is_valid(path) {
            Ok(true) => return Ok(BuildSuccessStatus::AlreadyValid),
            Ok(false) => {}
            Err(e) => return Err((BuildFailureStatus::MiscFailure, e.msg)),
        }
        let Some(sub) = &self.sub else {
            return Err(self.no_substituters(path));
        };
        match capture(&self.log, || {
            self.rt.block_on(sub.substitute(path, self.sink()))
        }) {
            Ok(SubstituteOutcome::AlreadyValid) => Ok(BuildSuccessStatus::AlreadyValid),
            Ok(SubstituteOutcome::Substituted(_)) => Ok(BuildSuccessStatus::Substituted),
            Err(e) => Err(failure(&e)),
        }
    }

    /// Substitutes every path in `paths` concurrently. Blocking.
    pub(crate) fn substitute_all(&self, paths: &[StorePath]) -> Vec<Realised> {
        let tasks: Vec<_> = paths
            .iter()
            .map(|p| {
                let cx = self.clone();
                let p = p.clone();
                self.rt.spawn_blocking(move || cx.substitute(&p))
            })
            .collect();
        tasks
            .into_iter()
            .map(|t| {
                self.rt.block_on(t).unwrap_or_else(|e| {
                    Err((
                        BuildFailureStatus::MiscFailure,
                        format!("internal error: {e}"),
                    ))
                })
            })
            .collect()
    }

    /// `querySubstitutablePathInfos`: what the substituters know about
    /// `paths` (nothing without substitution). Blocking.
    pub(crate) fn infos(
        &self,
        paths: impl IntoIterator<Item = StorePath>,
    ) -> Result<BTreeMap<StorePath, SubstitutablePathInfo>, OpError> {
        let Some(sub) = &self.sub else {
            return Ok(BTreeMap::new());
        };
        capture(&self.log, || self.rt.block_on(sub.query_path_infos(paths)))
            .map_err(|e| OpError::new(e.inner().to_string()))
    }

    /// `querySubstitutablePaths`. Blocking.
    pub(crate) fn substitutable_paths(&self, paths: BTreeSet<StorePath>) -> BTreeSet<StorePath> {
        match &self.sub {
            None => BTreeSet::new(),
            Some(sub) => capture(&self.log, || {
                self.rt.block_on(sub.query_substitutable_paths(paths))
            }),
        }
    }

    /// Whether the derivation `drv` allows its outputs to be substituted
    /// (`allowSubstitutes`, or `always-allow-substitutes`).
    fn substitutes_allowed(&self, drv: &drv::Derivation) -> bool {
        drv.allow_substitutes
            || self
                .settings
                .other
                .get("always-allow-substitutes")
                .is_some_and(|v| v.trim() == "true")
    }

    /// Realises one `BuildPaths` target without building: valid already,
    /// or substituted. Anything that would need a build fails with the M3
    /// stub. Blocking.
    pub(crate) fn realise(
        &self,
        target: &DerivedPath,
    ) -> Result<(Realised, BTreeMap<String, UnkeyedRealisation>), OpError> {
        let d = &self.daemon;
        let stub = || Err((BuildFailureStatus::MiscFailure, BUILD_STUB.to_owned()));
        match target {
            DerivedPath::Opaque(p) => Ok((self.substitute(p), BTreeMap::new())),
            DerivedPath::Built { drv_path, outputs } => {
                let SingleDerivedPath::Opaque(drv_path) = drv_path else {
                    return Ok((stub(), BTreeMap::new()));
                };
                if !d.is_valid(drv_path)? && self.substitute(drv_path).is_err() {
                    return Ok((stub(), BTreeMap::new()));
                }
                let map = output_map(d, drv_path)?;
                let wanted: Vec<&String> = match outputs {
                    OutputsSpec::All => map.keys().collect(),
                    OutputsSpec::Names(names) => {
                        if let Some(bad) = names.iter().find(|n| !map.contains_key(*n)) {
                            return Err(OpError::new(format!(
                                "derivation '{}' does not have wanted outputs '{bad}'",
                                d.print(drv_path)
                            )));
                        }
                        names.iter().collect()
                    }
                };
                let mut built = BTreeMap::new();
                let mut missing = Vec::new();
                for name in wanted {
                    match map.get(name).cloned().flatten() {
                        Some(p) if d.is_valid(&p)? => {
                            built.insert(name.clone(), UnkeyedRealisation::new(p));
                        }
                        Some(p) => missing.push((name.clone(), p)),
                        None => return Ok((stub(), BTreeMap::new())),
                    }
                }
                if missing.is_empty() {
                    return Ok((Ok(BuildSuccessStatus::AlreadyValid), built));
                }
                if self.sub.is_none() || !self.substitutes_allowed(&read_drv(d, drv_path)?) {
                    return Ok((stub(), BTreeMap::new()));
                }
                let paths: Vec<StorePath> = missing.iter().map(|(_, p)| p.clone()).collect();
                let results = self.substitute_all(&paths);
                if results.iter().any(Result::is_err) {
                    // The outputs would have to be built.
                    return Ok((stub(), BTreeMap::new()));
                }
                for (name, p) in missing {
                    built.insert(name, UnkeyedRealisation::new(p));
                }
                Ok((Ok(BuildSuccessStatus::Substituted), built))
            }
        }
    }

    /// `queryMissing`: what must be built, what can be substituted (with
    /// download and NAR sizes), and what is unknown. Blocking.
    pub(crate) fn query_missing(&self, targets: Vec<DerivedPath>) -> Result<MissingInfo, OpError> {
        let d = &self.daemon;
        let mut res = MissingInfo::default();
        let mut todo = targets;
        let mut done: BTreeSet<DerivedPath> = BTreeSet::new();
        while let Some(t) = todo.pop() {
            if !done.insert(t.clone()) {
                continue;
            }
            match &t {
                DerivedPath::Opaque(p) => {
                    if d.is_valid(p)? {
                        continue;
                    }
                    match self.infos([p.clone()])?.remove(p) {
                        None => {
                            res.unknown.insert(p.clone());
                        }
                        Some(info) => {
                            res.will_substitute.insert(p.clone());
                            res.download_size += info.download_size;
                            res.nar_size += info.nar_size;
                            todo.extend(info.references.into_iter().map(DerivedPath::Opaque));
                        }
                    }
                }
                DerivedPath::Built { drv_path, outputs } => {
                    let SingleDerivedPath::Opaque(drv) = drv_path else {
                        // Dynamic derivations: the inner derivation first.
                        if let SingleDerivedPath::Built { drv_path, output } = drv_path {
                            todo.push(DerivedPath::Built {
                                drv_path: (**drv_path).clone(),
                                outputs: OutputsSpec::names([output.clone()]),
                            });
                        }
                        continue;
                    };
                    if !d.is_valid(drv)? {
                        res.unknown.insert(drv.clone());
                        continue;
                    }
                    let mut known = true;
                    let mut invalid = BTreeSet::new();
                    for (name, p) in output_map(d, drv)? {
                        let Some(p) = p else {
                            known = false;
                            break;
                        };
                        if outputs.contains(&name) && !d.is_valid(&p)? {
                            invalid.insert(p);
                        }
                    }
                    if known && invalid.is_empty() {
                        continue;
                    }
                    let parsed = read_drv(d, drv)?;
                    if known && self.sub.is_some() && self.substitutes_allowed(&parsed) {
                        let infos = self.infos(invalid.iter().cloned())?;
                        if invalid.iter().all(|p| infos.contains_key(p)) {
                            todo.extend(invalid.into_iter().map(DerivedPath::Opaque));
                            continue;
                        }
                    }
                    res.will_build.insert(drv.clone());
                    for (idrv, names) in parsed.input_drvs {
                        let outputs = if names.is_empty() {
                            OutputsSpec::All
                        } else {
                            OutputsSpec::Names(names)
                        };
                        todo.push(DerivedPath::built(idrv, outputs));
                    }
                }
            }
        }
        Ok(res)
    }
}

/// Parses a valid derivation from the store dir.
fn read_drv(d: &Daemon, drv: &StorePath) -> Result<drv::Derivation, OpError> {
    let file = d.store_dir_path.join(drv.base_name());
    let text = std::fs::read_to_string(&file)
        .map_err(|e| OpError::new(format!("reading '{}': {e}", file.display())))?;
    drv::parse(d.store_dir(), &text)
        .map_err(|e| OpError::new(format!("error parsing derivation '{}': {e}", d.print(drv))))
}

/// A `BuildResult` from a realisation.
pub(crate) fn build_result(
    r: Realised,
    built: BTreeMap<String, UnkeyedRealisation>,
) -> BuildResult {
    match r {
        Ok(status) => {
            let mut res = BuildResult::success(status);
            if let BuildOutcome::Success(s) = &mut res.outcome {
                s.built_outputs = built;
            }
            res
        }
        Err((status, msg)) => BuildResult::failure(status, msg),
    }
}
