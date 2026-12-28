//! Import trust for remote build outputs (`docs/m5-design.md` §5,
//! Decisions 7 and 33): the daemon's [`ImportSink`].
//!
//! Every output fetched from a build machine goes through
//! [`DaemonImportSink::import`], which first decides, from the path's
//! metadata and the machine's policy ([`ImportGate::check`]), *why* it may
//! be imported, and only then ingests the NAR with the same content checks
//! as `AddToStore` (`nix:src/libstore/local-store.cc`, `addToStore`): the
//! narHash and narSize are recomputed and a content address is re-derived
//! from the content. Nothing becomes valid before both pass, and there is no
//! other way in: no import is unchecked.
//!
//! The rules (§5.1, §5.2):
//!
//! - **Content-addressed** outputs (a fixed-output derivation's declared
//!   hash, a floating CA path) prove themselves, from any class.
//! - **`trusted`** machines: an input-addressed output needs a signature on
//!   its `1;` fingerprint (`nix:src/libstore/path-info.cc`, `fingerprint`)
//!   by one of the machine's `builder-keys`, or, when the machine has none,
//!   by a key in `trusted-public-keys` (strict by default, D2 (a)). The only
//!   escape is an explicit `builder-trust = <machine>=trusted-unsigned`,
//!   warned about on every import.
//! - **`verified`** machines: an input-addressed output is imported only
//!   when a *different* machine claimed the same narHash, narSize and
//!   references for that path ([`ImportGate::claim`]); a different claim
//!   is a non-determinism and refuses the import.
//! - **`untrusted`** machines: content-addressed outputs only.
//!
//! `require-sigs` does not relax any of this (§5.2). The verdicts are
//! counted ([`ImportCounts`]) and written to `<ekabuild state>/remote/imports`
//! after each import, for the benchmark's "zero unchecked imports" gate.

use std::collections::{BTreeMap, BTreeSet};
use std::io::BufReader;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use ekabuild_config::DaemonSettings;
use ekabuild_config::machines::{BuilderPolicy, Machine, MachineTrust};
use ekabuild_core::{
    DrvOutput, Hash, HashFormat, StoreDir, StorePath, UnkeyedRealisation, UnkeyedValidPathInfo,
    ValidPathInfo,
};
use ekabuild_sched::executor::{ExecutorId, FetchError, ImportSink, Lost, LostAt, TrustClass};
use futures::StreamExt;
use futures::future::BoxFuture;
use futures::stream::BoxStream;
use tokio::sync::mpsc;

use crate::add::{self, ChanReader, Prepared, Roots};
use crate::keys::{self, PublicKeys};
use crate::state::{Daemon, lock};

/// Where the counters are written, under the ekabuild state dir.
pub(crate) const IMPORTS_STATS_FILE: &str = "remote/imports";

/// The exact refusal of an unsigned (or wrongly signed) input-addressed
/// output from a strict machine (`docs/m5-design.md` §5.2).
pub(crate) fn unsigned_refusal(drv: &str, uri: &str) -> String {
    format!(
        "output of '{drv}' built on '{uri}' lacks a valid signature by a key trusted for that machine"
    )
}

/// The class a `builder-trust` value gives a machine.
pub(crate) fn class_of(trust: MachineTrust) -> TrustClass {
    match trust {
        MachineTrust::Trusted | MachineTrust::TrustedUnsigned => TrustClass::Trusted,
        MachineTrust::Verified => TrustClass::Verified,
        MachineTrust::Untrusted => TrustClass::Untrusted,
    }
}

/// Why an output was admitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Signed by a key trusted for the machine.
    Signature,
    /// The path is what its content address says (checked again against
    /// the content on ingest).
    ContentAddress,
    /// A second machine produced the same output (`verified` class).
    Agreement,
    /// Unsigned, from a machine explicitly marked `trusted-unsigned`.
    UnsignedOptOut,
}

/// One machine's import policy, from `builder-trust` and `builder-keys`.
#[derive(Debug, Clone)]
pub(crate) struct MachineImport {
    /// For messages: the machine's store URI.
    pub(crate) uri: String,
    pub(crate) trust: MachineTrust,
    /// The machine's `builder-keys`; `None` means the daemon's
    /// `trusted-public-keys` (D2 (a)). `Some` with no valid key verifies
    /// nothing: invalid `builder-keys` never fall back to the daemon keys.
    pub(crate) keys: Option<PublicKeys>,
}

impl MachineImport {
    /// A machine with the daemon's keys.
    pub(crate) fn new(uri: impl Into<String>, trust: MachineTrust) -> Self {
        Self {
            uri: uri.into(),
            trust,
            keys: None,
        }
    }

    /// With per-machine keys (`name:base64`). Returns the errors of keys
    /// that are not 32-byte ed25519 keys (concern 135), which are dropped.
    pub(crate) fn with_keys(mut self, entries: &[impl AsRef<str>]) -> (Self, Vec<String>) {
        if entries.is_empty() {
            self.keys = None;
            return (self, Vec::new());
        }
        let (k, errors) = PublicKeys::parse_strict(entries);
        self.keys = Some(k);
        let uri = &self.uri;
        let errors = errors
            .into_iter()
            .map(|e| format!("builder-keys for '{uri}': {e}"))
            .collect();
        (self, errors)
    }

    /// The policy of `m` under the daemon's `builder-trust`/`builder-keys`,
    /// with warnings for unusable keys.
    pub(crate) fn for_machine(policy: &BuilderPolicy, m: &Machine) -> (Self, Vec<String>) {
        Self::new(m.store_uri.render(false), policy.trust_for(m)).with_keys(&policy.keys_for(m))
    }
}

/// A verified machine's claim about an output (its `BuiltRemote` info).
#[derive(Debug, Clone)]
struct Claim {
    from: ExecutorId,
    nar_hash: Hash,
    nar_size: u64,
    references: BTreeSet<StorePath>,
}

impl Claim {
    fn of(from: &ExecutorId, info: &UnkeyedValidPathInfo) -> Self {
        Self {
            from: from.clone(),
            nar_hash: info.nar_hash.clone(),
            nar_size: info.nar_size,
            references: info.references.clone(),
        }
    }

    fn agrees(&self, other: &Self) -> bool {
        self.nar_hash == other.nar_hash
            && self.nar_size == other.nar_size
            && self.references == other.references
    }
}

/// The verdict counters (`remote/imports`).
#[derive(Debug, Default)]
struct Counters {
    by_signature: AtomicU64,
    by_ca: AtomicU64,
    by_agreement: AtomicU64,
    unsigned: AtomicU64,
    rejected: AtomicU64,
}

/// A snapshot of the import counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ImportCounts {
    pub(crate) by_signature: u64,
    pub(crate) by_ca: u64,
    pub(crate) by_agreement: u64,
    /// Imported without a signature, CA or agreement: only from machines
    /// explicitly marked `trusted-unsigned`. The gate asserts 0.
    pub(crate) unsigned: u64,
    /// Refused by the trust check or the content check.
    pub(crate) rejected: u64,
}

impl ImportCounts {
    /// Imports without a valid signature, CA or agreement.
    pub(crate) fn unchecked(&self) -> u64 {
        self.unsigned
    }

    /// One line, as written to `remote/imports`.
    pub(crate) fn line(&self) -> String {
        format!(
            "imported {} paths by signature, {} by content address, {} by agreement, \
             {} unsigned (trusted-unsigned); rejected {}",
            self.by_signature, self.by_ca, self.by_agreement, self.unsigned, self.rejected
        )
    }
}

/// The daemon-wide import trust check: machine policies, `verified`
/// claims and counters. Pure apart from the stats file.
#[derive(Debug)]
pub(crate) struct ImportGate {
    store_dir: StoreDir,
    /// `trusted-public-keys` (and the public halves of `secret-key-files`).
    default_keys: PublicKeys,
    machines: Mutex<BTreeMap<ExecutorId, MachineImport>>,
    claims: Mutex<BTreeMap<StorePath, Vec<Claim>>>,
    trace_claims: Mutex<BTreeMap<DrvOutput, Vec<(ExecutorId, StorePath)>>>,
    counters: Counters,
    stats_file: Option<PathBuf>,
}

impl ImportGate {
    pub(crate) fn new(store_dir: StoreDir, default_keys: PublicKeys) -> Self {
        Self {
            store_dir,
            default_keys,
            machines: Mutex::new(BTreeMap::new()),
            claims: Mutex::new(BTreeMap::new()),
            trace_claims: Mutex::new(BTreeMap::new()),
            counters: Counters::default(),
            stats_file: None,
        }
    }

    /// With the daemon's keys, writing its counters to the daemon's state.
    pub(crate) fn for_daemon(daemon: &Daemon) -> Self {
        let mut g = Self::new(
            daemon.store_dir().clone(),
            Self::daemon_keys(&daemon.settings),
        );
        g.stats_file = Some(daemon.store.state_dir().join(IMPORTS_STATS_FILE));
        g
    }

    /// The keys machines without `builder-keys` must sign with.
    pub(crate) fn daemon_keys(settings: &DaemonSettings) -> PublicKeys {
        PublicKeys::from_settings(settings)
    }

    /// Set (or replace) a machine's policy.
    pub(crate) fn set_machine(&self, id: ExecutorId, policy: MachineImport) {
        lock(&self.machines).insert(id, policy);
    }

    /// Replace every machine's policy (a reloaded machine set). Unknown
    /// executors are `trusted` with the daemon's keys.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn set_machines(
        &self,
        machines: impl IntoIterator<Item = (ExecutorId, MachineImport)>,
    ) {
        *lock(&self.machines) = machines.into_iter().collect();
    }

    /// The machine's policy and effective class: the stricter of the
    /// executor's class and its configured trust.
    fn policy(&self, from: &ExecutorId, class: TrustClass) -> (MachineImport, TrustClass) {
        let m = lock(&self.machines)
            .get(from)
            .cloned()
            .unwrap_or_else(|| MachineImport::new(from.0.clone(), MachineTrust::Trusted));
        let eff = class.max(class_of(m.trust));
        (m, eff)
    }

    /// Record what a machine of class `class` says it built at `path` (from
    /// its `BuiltRemote` info), for `verified` agreement. Claims of
    /// `untrusted` machines are ignored. A machine's later claim replaces
    /// its earlier one.
    pub(crate) fn claim(
        &self,
        from: &ExecutorId,
        class: TrustClass,
        path: &StorePath,
        info: &UnkeyedValidPathInfo,
    ) {
        if self.policy(from, class).1 == TrustClass::Untrusted {
            return;
        }
        let mut claims = lock(&self.claims);
        let v = claims.entry(path.clone()).or_default();
        v.retain(|c| c.from != *from);
        v.push(Claim::of(from, info));
    }

    /// Record a machine's floating-CA realisation claim (`drvOutput → path`).
    pub(crate) fn claim_trace(
        &self,
        from: &ExecutorId,
        class: TrustClass,
        id: &DrvOutput,
        out_path: &StorePath,
    ) {
        if self.policy(from, class).1 == TrustClass::Untrusted {
            return;
        }
        let mut claims = lock(&self.trace_claims);
        let v = claims.entry(id.clone()).or_default();
        v.retain(|(f, _)| f != from);
        v.push((from.clone(), out_path.clone()));
    }

    /// Drop the claims about `path` (imported, or given up).
    pub(crate) fn forget(&self, path: &StorePath) {
        lock(&self.claims).remove(path);
    }

    /// Whether `info`, built on `from`, may be imported, and why (§5.2).
    /// The content itself is checked on ingest.
    pub(crate) fn check(
        &self,
        from: &ExecutorId,
        class: TrustClass,
        info: &ValidPathInfo,
    ) -> Result<Verdict, String> {
        let (m, eff) = self.policy(from, class);
        let sd = &self.store_dir;
        let p = sd.display(&info.path);
        if keys::is_content_addressed(sd, info) {
            return Ok(Verdict::ContentAddress);
        }
        match eff {
            TrustClass::Untrusted => Err(format!(
                "output '{p}' built on untrusted machine '{}' is not content-addressed",
                m.uri
            )),
            TrustClass::Verified => self.agreement(from, &m.uri, info),
            TrustClass::Trusted => {
                let keys = m.keys.as_ref().unwrap_or(&self.default_keys);
                if keys::signed_by(sd, keys, info) {
                    return Ok(Verdict::Signature);
                }
                if m.trust.allows_unsigned() {
                    return Ok(Verdict::UnsignedOptOut);
                }
                let drv = info.info.deriver.as_ref().map_or(p, |d| sd.display(d));
                Err(unsigned_refusal(&drv, &m.uri))
            }
        }
    }

    /// [`ImportGate::check`] on a remote's `BuiltRemote` info, uncounted:
    /// whether a speculative race's finisher has outputs that would be
    /// imported (`docs/m7-design.md` §6, the winner rule).
    pub(crate) fn vet(
        &self,
        from: &ExecutorId,
        class: TrustClass,
        path: &StorePath,
        info: &UnkeyedValidPathInfo,
    ) -> Result<(), String> {
        let info = ValidPathInfo {
            path: path.clone(),
            info: info.clone(),
        };
        self.check(from, class, &info).map(drop)
    }

    /// `verified`: another machine claimed the same output.
    fn agreement(
        &self,
        from: &ExecutorId,
        uri: &str,
        info: &ValidPathInfo,
    ) -> Result<Verdict, String> {
        let p = self.store_dir.display(&info.path);
        let mine = Claim::of(from, &info.info);
        let claims = lock(&self.claims);
        let others: Vec<&Claim> = claims
            .get(&info.path)
            .into_iter()
            .flatten()
            .filter(|c| c.from != *from)
            .collect();
        if let Some(c) = others.iter().find(|c| !c.agrees(&mine)) {
            let other = self.uri_of(&c.from);
            return Err(format!(
                "output '{p}' differs between '{uri}' (narHash {}, {} bytes) and '{other}' \
                 (narHash {}, {} bytes): the derivation is not deterministic",
                mine.nar_hash.to_string_as(HashFormat::Sri, true),
                mine.nar_size,
                c.nar_hash.to_string_as(HashFormat::Sri, true),
                c.nar_size,
            ));
        }
        if others.is_empty() {
            return Err(format!(
                "output '{p}' built on verified machine '{uri}' has not been confirmed by a second machine"
            ));
        }
        Ok(Verdict::Agreement)
    }

    fn uri_of(&self, id: &ExecutorId) -> String {
        lock(&self.machines)
            .get(id)
            .map_or_else(|| id.0.clone(), |m| m.uri.clone())
    }

    /// Whether a floating-CA realisation from `from` may be registered
    /// (§5.2): from `trusted` machines, or after `verified` agreement.
    /// (The scheduler itself places the confirming run of a `verified`
    /// machine and registers the realisation only on agreement, so the
    /// daemon does not call this yet.)
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn check_trace(
        &self,
        from: &ExecutorId,
        class: TrustClass,
        id: &DrvOutput,
        r: &UnkeyedRealisation,
    ) -> Result<(), String> {
        let (m, eff) = self.policy(from, class);
        let what = format!("realisation '{}!{}'", id.drv_path, id.output_name);
        match eff {
            TrustClass::Trusted => Ok(()),
            TrustClass::Untrusted => Err(format!(
                "{what} from untrusted machine '{}' is not accepted",
                m.uri
            )),
            TrustClass::Verified => {
                let claims = lock(&self.trace_claims);
                let others: Vec<_> = claims
                    .get(id)
                    .into_iter()
                    .flatten()
                    .filter(|(f, _)| f != from)
                    .collect();
                if let Some((f, other)) = others.iter().find(|(_, o)| *o != r.out_path) {
                    return Err(format!(
                        "{what} differs between '{}' ('{}') and '{}' ('{}'): the derivation is not deterministic",
                        m.uri,
                        self.store_dir.display(&r.out_path),
                        self.uri_of(f),
                        self.store_dir.display(other),
                    ));
                }
                if others.is_empty() {
                    return Err(format!(
                        "{what} from verified machine '{}' has not been confirmed by a second machine",
                        m.uri
                    ));
                }
                Ok(())
            }
        }
    }

    /// Count an import.
    fn note(&self, v: Verdict) {
        let c = match v {
            Verdict::Signature => &self.counters.by_signature,
            Verdict::ContentAddress => &self.counters.by_ca,
            Verdict::Agreement => &self.counters.by_agreement,
            Verdict::UnsignedOptOut => &self.counters.unsigned,
        };
        c.fetch_add(1, Ordering::Relaxed);
        self.record();
    }

    /// Count a refusal.
    fn note_rejected(&self) {
        self.counters.rejected.fetch_add(1, Ordering::Relaxed);
        self.record();
    }

    /// The counters.
    pub(crate) fn counts(&self) -> ImportCounts {
        let c = &self.counters;
        ImportCounts {
            by_signature: c.by_signature.load(Ordering::Relaxed),
            by_ca: c.by_ca.load(Ordering::Relaxed),
            by_agreement: c.by_agreement.load(Ordering::Relaxed),
            unsigned: c.unsigned.load(Ordering::Relaxed),
            rejected: c.rejected.load(Ordering::Relaxed),
        }
    }

    /// Write the counters to the stats file (`<unix time> <line>`, as
    /// `cas/substitution`).
    fn record(&self) {
        let Some(path) = &self.stats_file else {
            return;
        };
        let line = self.counts().line();
        tracing::debug!("remote imports: {line}");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let write = || -> std::io::Result<()> {
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir)?;
            }
            let tmp = path.with_extension(format!("tmp{}", std::process::id()));
            std::fs::write(&tmp, format!("{now} {line}\n"))?;
            std::fs::rename(&tmp, path)
        };
        if let Err(e) = write() {
            tracing::debug!("recording remote import counters: {e}");
        }
    }
}

/// The daemon's import path for remote outputs: the trust check, then
/// `addToStore`'s content checks. Paths are temp-rooted in `roots`.
pub(crate) struct DaemonImportSink {
    daemon: Arc<Daemon>,
    roots: Roots,
    gate: Arc<ImportGate>,
    optimise: bool,
}

impl DaemonImportSink {
    pub(crate) fn new(daemon: Arc<Daemon>, roots: Roots, gate: Arc<ImportGate>) -> Self {
        let optimise = crate::optimise::auto_optimise(&daemon.settings);
        Self {
            daemon,
            roots,
            gate,
            optimise,
        }
    }
}

/// Why an ingest failed.
enum Fail {
    /// The machine sent something that is not what it claimed.
    Content(String),
    /// Not the machine's content: the stream broke, or a local error.
    Lost(String),
}

impl ImportSink for DaemonImportSink {
    fn vet(
        &self,
        from: &ExecutorId,
        class: TrustClass,
        path: &StorePath,
        info: &UnkeyedValidPathInfo,
    ) -> Result<(), String> {
        self.gate.vet(from, class, path, info)
    }

    fn import(
        &self,
        from: &ExecutorId,
        class: TrustClass,
        path: &StorePath,
        info: &UnkeyedValidPathInfo,
        nar: BoxStream<'static, std::io::Result<Bytes>>,
    ) -> BoxFuture<'static, Result<(), FetchError>> {
        let info = ValidPathInfo {
            path: path.clone(),
            info: info.clone(),
        };
        let checked = self.gate.check(from, class, &info);
        let gate = Arc::clone(&self.gate);
        let daemon = Arc::clone(&self.daemon);
        let roots = Arc::clone(&self.roots);
        let optimise = self.optimise;
        let uri = gate.uri_of(from);
        Box::pin(async move {
            let verdict = match checked {
                Ok(v) => v,
                Err(msg) => {
                    gate.note_rejected();
                    return Err(FetchError::Rejected(msg));
                }
            };
            let p = daemon.print(&info.path);
            match ingest(daemon, roots, info.clone(), nar, optimise).await {
                Ok(false) => Ok(()),
                Ok(true) => {
                    if verdict == Verdict::UnsignedOptOut {
                        tracing::warn!(
                            "imported unsigned '{p}' from '{uri}' (builder-trust: trusted-unsigned)"
                        );
                    }
                    gate.note(verdict);
                    gate.forget(&info.path);
                    Ok(())
                }
                Err(Fail::Content(msg)) => {
                    gate.note_rejected();
                    Err(FetchError::Rejected(format!(
                        "output '{p}' built on '{uri}': {msg}"
                    )))
                }
                Err(Fail::Lost(msg)) => Err(FetchError::Lost(Lost::new(
                    LostAt::AfterBuild,
                    format!("importing '{p}' from '{uri}': {msg}"),
                ))),
            }
        })
    }
    /// Copy-back by CAS delta, through the same gate ([`adopt_remote`]).
    fn cas(&self) -> Option<Arc<dyn ekabuild_sched::executor::CasImport>> {
        Some(Arc::new(crate::cas_ops::CasImporter {
            daemon: Arc::downgrade(&self.daemon),
            gate: Arc::clone(&self.gate),
        }))
    }
}

/// Pumps `nar` into a blocking ingest of `info`. `Ok(false)`: the path
/// was already valid.
async fn ingest(
    daemon: Arc<Daemon>,
    roots: Roots,
    info: ValidPathInfo,
    mut nar: BoxStream<'static, std::io::Result<Bytes>>,
    optimise: bool,
) -> Result<bool, Fail> {
    let nar_size = info.info.nar_size;
    let (tx, rx) = mpsc::channel::<std::io::Result<Vec<u8>>>(8);
    let job = tokio::task::spawn_blocking(move || {
        ingest_blocking(&daemon, &roots, &info, ChanReader::new(rx), optimise)
    });
    let mut stream_err = None;
    let mut sent = 0u64;
    let mut ended = false;
    loop {
        match nar.next().await {
            Some(Ok(b)) => {
                sent += b.len() as u64;
                if tx.send(Ok(b.to_vec())).await.is_err() {
                    // The ingest stopped (valid already, or an error).
                    break;
                }
            }
            Some(Err(e)) => {
                stream_err = Some(e.to_string());
                let _ = tx.send(Err(e)).await;
                break;
            }
            None => {
                ended = true;
                break;
            }
        }
    }
    drop(tx);
    let r = job
        .await
        .map_err(|e| Fail::Lost(format!("internal error: the import task failed: {e}")))?;
    match (r, stream_err) {
        (Err(_), Some(e)) => Err(Fail::Lost(e)),
        // A stream that ended short of the claimed narSize was cut (a
        // copy-back whose connection dropped ends its pipe cleanly): a
        // lost transfer, not content the machine got wrong.
        (Err(Fail::Content(e)), None) if ended && sent < nar_size => Err(Fail::Lost(format!(
            "the NAR ended after {sent} of {nar_size} bytes: {e}"
        ))),
        (r, _) => r,
    }
}

/// `addToStore(info, nar)` with the failures split by whose fault they are.
fn ingest_blocking(
    daemon: &Daemon,
    roots: &Roots,
    info: &ValidPathInfo,
    reader: ChanReader,
    optimise: bool,
) -> Result<bool, Fail> {
    let Prepared::Go(_guard) =
        add::prepare_add(daemon, roots, info).map_err(|e| Fail::Lost(e.msg))?
    else {
        return Ok(false);
    };
    let ing = daemon
        .store
        .ingest_nar(
            BufReader::with_capacity(256 * 1024, reader),
            Some(info.info.nar_size),
        )
        .map_err(|e| Fail::Content(e.to_string()))?;
    add::check_ingested(daemon, &ing, info).map_err(|e| Fail::Content(e.msg))?;
    add::finish_add(daemon, info, ing, optimise).map_err(|e| Fail::Lost(e.msg))?;
    Ok(true)
}

/// The import check for an ekabuildd-to-ekabuildd CAS copy-back
/// (`docs/m5-design.md` §2.4; concern 144 (g)): the same trust check as
/// [`DaemonImportSink::import`], before the path is adopted from objects
/// already in the CAS ([`crate::cas_ops::adopt`]: temp-rooted in `roots`,
/// locked, the tree re-rendered and its narHash and narSize verified before
/// anything is published, references valid, and a content address checked
/// against the content). A tree that does not render to what the machine
/// claimed is a rejection, as a NAR whose hash does not match. Blocking.
pub(crate) fn adopt_remote(
    daemon: &Arc<Daemon>,
    roots: &Roots,
    gate: &ImportGate,
    from: &ExecutorId,
    class: TrustClass,
    a: &ekabuild_subst::cas::trust::Assessed,
) -> Result<(), FetchError> {
    let info = &a.path.info;
    let p = daemon.print(&info.path);
    let uri = gate.uri_of(from);
    let verdict = match gate.check(from, class, info) {
        Ok(v) => v,
        Err(msg) => {
            gate.note_rejected();
            return Err(FetchError::Rejected(msg));
        }
    };
    match crate::cas_ops::adopt(daemon, roots, a) {
        Ok(false) => Ok(()),
        Ok(true) => {
            if verdict == Verdict::UnsignedOptOut {
                tracing::warn!(
                    "imported unsigned '{p}' from '{uri}' (builder-trust: trusted-unsigned)"
                );
            }
            gate.note(verdict);
            gate.forget(&info.path);
            Ok(())
        }
        Err(crate::cas_ops::AdoptError::Content(e)) => {
            gate.note_rejected();
            Err(FetchError::Rejected(format!(
                "output '{p}' built on '{uri}': {e}"
            )))
        }
        Err(crate::cas_ops::AdoptError::Local(e)) => Err(FetchError::Lost(Lost::new(
            LostAt::AfterBuild,
            format!("importing '{p}' from '{uri}': {e}"),
        ))),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use ekabuild_core::content_address::{ContentAddress, ContentAddressMethod};
    use ekabuild_core::{HashAlgo, Signature};
    use ekabuild_nar::NarWriter;
    use ekabuild_sched::executor::{EventSink, RemoteExecutor};
    use ekabuild_sched::place::{ExecStats, PathInventory, StagingPlan};
    use std::io::Write;

    const STORE: &str = "/nix/store";

    fn key(seed: u8) -> (SigningKey, String) {
        let sk = SigningKey::from_bytes(&[seed; 32]);
        let pk = data_encoding::BASE64.encode(sk.verifying_key().as_bytes());
        (sk, pk)
    }

    fn sp(s: &str) -> StorePath {
        StorePath::from_base_name(s).unwrap()
    }

    fn nar_of(contents: &[u8]) -> Vec<u8> {
        let mut w = NarWriter::new(Vec::new()).unwrap();
        w.file(false, contents.len() as u64).unwrap();
        w.write_all(contents).unwrap();
        w.finish().unwrap()
    }

    /// An input-addressed output with `contents`.
    fn ia(name: &str, contents: &[u8]) -> (ValidPathInfo, Vec<u8>) {
        let nar = nar_of(contents);
        let mut info = UnkeyedValidPathInfo::new(Hash::compute(HashAlgo::Sha256, &nar));
        info.nar_size = nar.len() as u64;
        info.deriver = Some(sp(&format!("{}-{name}.drv", "d".repeat(32))));
        (
            ValidPathInfo {
                path: sp(&format!("{}-{name}", "1".repeat(32))),
                info,
            },
            nar,
        )
    }

    /// A fixed-output (`fixed:r:sha256`) output with `contents`.
    fn ca(name: &str, contents: &[u8]) -> (ValidPathInfo, Vec<u8>) {
        let nar = nar_of(contents);
        let hash = Hash::compute(HashAlgo::Sha256, &nar);
        let path = StoreDir::new(STORE)
            .make_fixed_output_path(
                name,
                ContentAddressMethod::NixArchive,
                &hash,
                &BTreeSet::new(),
                false,
            )
            .unwrap();
        let mut info = UnkeyedValidPathInfo::new(hash.clone());
        info.nar_size = nar.len() as u64;
        info.ca = Some(ContentAddress {
            method: ContentAddressMethod::NixArchive,
            hash,
        });
        (ValidPathInfo { path, info }, nar)
    }

    fn sign(info: &mut ValidPathInfo, name: &str, sk: &SigningKey) {
        let fp = keys::fingerprint(&StoreDir::new(STORE), info);
        info.info.sigs.insert(Signature {
            key_name: name.into(),
            sig: sk.sign(fp.as_bytes()).to_bytes().to_vec(),
        });
    }

    fn id(s: &str) -> ExecutorId {
        ExecutorId(s.into())
    }

    /// A gate with `cache-1` (seed 1) in `trusted-public-keys` and
    /// machines `a`, `b` (trusted, default keys), `k` (own key `k-1`,
    /// seed 2), `u` (trusted-unsigned), `v1`, `v2` (verified) and `x`
    /// (untrusted).
    fn gate() -> ImportGate {
        let (_, pk1) = key(1);
        let (_, pk2) = key(2);
        let g = ImportGate::new(
            StoreDir::new(STORE),
            PublicKeys::parse(&[format!("cache-1:{pk1}")]),
        );
        let m = |uri: &str, t| MachineImport::new(uri, t);
        g.set_machines([
            (id("a"), m("ssh-ng://a", MachineTrust::Trusted)),
            (id("b"), m("ssh-ng://b", MachineTrust::Trusted)),
            (
                id("k"),
                m("ssh-ng://k", MachineTrust::Trusted)
                    .with_keys(&[format!("k-1:{pk2}")])
                    .0,
            ),
            (id("u"), m("ssh://u", MachineTrust::TrustedUnsigned)),
            (id("v1"), m("ssh-ng://v1", MachineTrust::Verified)),
            (id("v2"), m("ssh-ng://v2", MachineTrust::Verified)),
            (id("x"), m("ssh-ng://x", MachineTrust::Untrusted)),
        ]);
        g
    }

    const T: TrustClass = TrustClass::Trusted;

    #[test]
    fn unsigned_from_strict_machine_is_refused_with_exact_message() {
        let g = gate();
        let (info, _) = ia("hello", b"hi");
        let err = g.check(&id("a"), T, &info).unwrap_err();
        assert_eq!(
            err,
            format!(
                "output of '/nix/store/{}-hello.drv' built on 'ssh-ng://a' lacks a valid \
                 signature by a key trusted for that machine",
                "d".repeat(32)
            )
        );
        // Without a deriver the output path is named.
        let mut info = info;
        info.info.deriver = None;
        assert!(
            g.check(&id("a"), T, &info)
                .unwrap_err()
                .starts_with(&format!("output of '/nix/store/{}-hello'", "1".repeat(32)))
        );
    }

    #[test]
    fn signatures_by_machine_keys_or_trusted_public_keys() {
        let g = gate();
        let (sk1, _) = key(1);
        let (sk2, _) = key(2);
        let (sk9, _) = key(9);
        let (mut info, _) = ia("hello", b"hi");
        sign(&mut info, "cache-1", &sk1);
        // No per-machine keys: `trusted-public-keys`.
        assert_eq!(g.check(&id("a"), T, &info), Ok(Verdict::Signature));
        // Unknown executors are strict and trusted.
        assert_eq!(g.check(&id("new"), T, &info), Ok(Verdict::Signature));
        // Per-machine keys replace `trusted-public-keys`.
        assert!(g.check(&id("k"), T, &info).is_err());
        sign(&mut info, "k-1", &sk2);
        assert_eq!(g.check(&id("k"), T, &info), Ok(Verdict::Signature));

        // Wrong key: a valid signature by an untrusted key, and a
        // trusted key name over a forged signature.
        let (mut info, _) = ia("hello", b"hi");
        sign(&mut info, "other-1", &sk9);
        assert!(g.check(&id("a"), T, &info).is_err());
        let (mut info, _) = ia("hello", b"hi");
        sign(&mut info, "cache-1", &sk9);
        assert!(g.check(&id("a"), T, &info).is_err());

        // A signature over other metadata (narHash) does not verify.
        let (mut info, _) = ia("hello", b"hi");
        sign(&mut info, "cache-1", &sk1);
        info.info.nar_hash = Hash::compute(HashAlgo::Sha256, b"other");
        assert!(g.check(&id("a"), T, &info).is_err());
    }

    #[test]
    fn invalid_builder_keys_do_not_fall_back() {
        let (sk1, _) = key(1);
        let g = gate();
        let (m, errors) =
            MachineImport::new("ssh-ng://bad", MachineTrust::Trusted).with_keys(&["bad-1:AAAA"]);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].starts_with("builder-keys for 'ssh-ng://bad': public key 'bad-1:AAAA'"));
        g.set_machine(id("bad"), m);
        let (mut info, _) = ia("hello", b"hi");
        sign(&mut info, "cache-1", &sk1);
        assert!(g.check(&id("bad"), T, &info).is_err());
    }

    #[test]
    fn policy_from_builder_settings() {
        let (sk1, pk1) = key(1);
        let (sk2, pk2) = key(2);
        let mut s = DaemonSettings::default();
        s.set(
            "builder-trust",
            "b1=trusted-unsigned ssh-ng://b2=verified b3=untrusted",
        )
        .unwrap();
        s.set("builder-keys", &format!("b4=b4-1:{pk2}")).unwrap();
        let policy = s.builder_policy();
        let machines = ekabuild_config::machines::parse_config(
            &["x86_64-linux".to_owned()].into(),
            "ssh://b1 x86_64-linux\nssh-ng://b2\nb3\nssh-ng://u@b4",
        )
        .unwrap();
        let g = ImportGate::new(
            StoreDir::new(STORE),
            PublicKeys::parse(&[format!("cache-1:{pk1}")]),
        );
        for (i, m) in machines.iter().enumerate() {
            let (mi, errors) = MachineImport::for_machine(&policy, m);
            assert!(errors.is_empty(), "{errors:?}");
            g.set_machine(id(&format!("m{i}")), mi);
        }
        let (info, _) = ia("hello", b"hi");
        let (mut by_cache, mut by_b4) = (info.clone(), info.clone());
        sign(&mut by_cache, "cache-1", &sk1);
        sign(&mut by_b4, "b4-1", &sk2);
        assert_eq!(g.check(&id("m0"), T, &info), Ok(Verdict::UnsignedOptOut));
        let err = g.check(&id("m1"), T, &by_cache).unwrap_err();
        assert!(err.contains("verified machine 'ssh-ng://b2'"), "{err}");
        assert!(g.check(&id("m2"), T, &by_cache).is_err());
        assert!(g.check(&id("m3"), T, &by_cache).is_err());
        assert_eq!(g.check(&id("m3"), T, &by_b4), Ok(Verdict::Signature));
        let err = g.check(&id("m3"), T, &info).unwrap_err();
        assert!(err.contains("built on 'ssh-ng://u@b4'"), "{err}");
    }

    #[test]
    fn opt_out_is_per_machine_and_explicit() {
        let g = gate();
        let (info, _) = ia("hello", b"hi");
        assert_eq!(g.check(&id("u"), T, &info), Ok(Verdict::UnsignedOptOut));
        assert!(g.check(&id("a"), T, &info).is_err());
        // A signed output from an opted-out machine still counts as signed.
        let (sk1, _) = key(1);
        let mut signed = info.clone();
        sign(&mut signed, "cache-1", &sk1);
        assert_eq!(g.check(&id("u"), T, &signed), Ok(Verdict::Signature));
        // The opt-out does not apply when the executor runs as verified.
        assert!(g.check(&id("u"), TrustClass::Verified, &info).is_err());
    }

    #[test]
    fn content_addressed_outputs_need_no_signature() {
        let g = gate();
        let (info, _) = ca("src.tar", b"tarball");
        for m in ["a", "k", "v1", "x"] {
            assert_eq!(
                g.check(&id(m), T, &info),
                Ok(Verdict::ContentAddress),
                "{m}"
            );
        }
        // A CA that does not name the path is no CA.
        let (mut bad, _) = ca("src.tar", b"tarball");
        bad.info.ca = Some(ContentAddress {
            method: ContentAddressMethod::NixArchive,
            hash: Hash::compute(HashAlgo::Sha256, b"else"),
        });
        assert!(g.check(&id("a"), T, &bad).is_err());
        assert!(g.check(&id("x"), T, &bad).is_err());
    }

    #[test]
    fn untrusted_machines_get_content_addressed_outputs_only() {
        let g = gate();
        let (sk1, _) = key(1);
        let (mut info, _) = ia("hello", b"hi");
        sign(&mut info, "cache-1", &sk1);
        let err = g.check(&id("x"), T, &info).unwrap_err();
        assert!(err.contains("untrusted machine 'ssh-ng://x'"), "{err}");
        // The executor's class is honoured when stricter than the config.
        assert!(g.check(&id("a"), TrustClass::Untrusted, &info).is_err());
    }

    #[test]
    fn verified_needs_a_second_machine() {
        let g = gate();
        let (sk1, _) = key(1);
        let (mut info, _) = ia("hello", b"hi");
        // A signature is not enough for a verified machine.
        sign(&mut info, "cache-1", &sk1);
        let v = TrustClass::Verified;
        let err = g.check(&id("v1"), v, &info).unwrap_err();
        assert!(
            err.contains("not been confirmed by a second machine"),
            "{err}"
        );
        // Its own claim does not count; nor does an untrusted machine's.
        g.claim(&id("v1"), v, &info.path, &info.info);
        g.claim(&id("x"), T, &info.path, &info.info);
        assert!(g.check(&id("v1"), v, &info).is_err());
        // A second (verified) machine agrees.
        g.claim(&id("v2"), v, &info.path, &info.info);
        assert_eq!(g.check(&id("v1"), v, &info), Ok(Verdict::Agreement));
        assert_eq!(g.check(&id("v2"), v, &info), Ok(Verdict::Agreement));
        g.forget(&info.path);
        assert!(g.check(&id("v1"), v, &info).is_err());

        // Disagreement: non-deterministic.
        let (other, _) = ia("hello", b"different");
        g.claim(&id("v2"), v, &other.path, &other.info);
        let err = g.check(&id("v1"), v, &info).unwrap_err();
        assert!(err.contains("not deterministic"), "{err}");
        assert!(err.contains("'ssh-ng://v2'"), "{err}");
        // A trusted machine's claim also confirms (a later claim replaces
        // v2's).
        g.claim(&id("v2"), v, &info.path, &info.info);
        assert_eq!(g.check(&id("v1"), v, &info), Ok(Verdict::Agreement));
        g.forget(&info.path);
        g.claim(&id("a"), T, &info.path, &info.info);
        assert_eq!(g.check(&id("v1"), v, &info), Ok(Verdict::Agreement));
        // The trusted executor class does not weaken a verified config.
        assert!(g.check(&id("v2"), T, &other).is_err());
    }

    #[test]
    fn realisations_from_trusted_or_after_agreement() {
        let g = gate();
        let did = DrvOutput {
            drv_path: sp(&format!("{}-foo.drv", "d".repeat(32))),
            output_name: "out".into(),
        };
        let r = UnkeyedRealisation::new(sp(&format!("{}-foo", "2".repeat(32))));
        let r2 = UnkeyedRealisation::new(sp(&format!("{}-foo", "3".repeat(32))));
        let v = TrustClass::Verified;
        assert!(g.check_trace(&id("a"), T, &did, &r).is_ok());
        assert!(g.check_trace(&id("x"), T, &did, &r).is_err());
        assert!(g.check_trace(&id("v1"), v, &did, &r).is_err());
        g.claim_trace(&id("v2"), v, &did, &r2.out_path);
        let err = g.check_trace(&id("v1"), v, &did, &r).unwrap_err();
        assert!(err.contains("not deterministic"), "{err}");
        g.claim_trace(&id("v2"), v, &did, &r.out_path);
        assert!(g.check_trace(&id("v1"), v, &did, &r).is_ok());
    }

    #[test]
    fn counts_line() {
        let c = ImportCounts {
            by_signature: 3,
            by_ca: 2,
            by_agreement: 1,
            unsigned: 0,
            rejected: 4,
        };
        assert_eq!(c.unchecked(), 0);
        assert_eq!(
            c.line(),
            "imported 3 paths by signature, 2 by content address, 1 by agreement, \
             0 unsigned (trusted-unsigned); rejected 4"
        );
    }

    // -----------------------------------------------------------------
    // Through the daemon's store, from a fake remote.

    /// A daemon over a fresh relocated store in a temp dir.
    struct Fixture {
        daemon: Arc<Daemon>,
        _dir: ekabuild_store::testutil::TestDir,
    }

    fn fixture() -> Fixture {
        let dir = ekabuild_store::testutil::TestDir::new().unwrap();
        let mut paths = ekabuild_config::NixPaths::from_vars(|_| None).unwrap();
        paths.relocate(dir.path(), &BTreeMap::new()).unwrap();
        for d in [
            paths.real_store_dir.clone().unwrap(),
            paths.ekabuild_state_dir.clone(),
            paths.ekabuild_state_dir.join("tmp"),
        ] {
            std::fs::create_dir_all(d).unwrap();
        }
        let store = ekabuild_store::Store::open(
            &paths.ekabuild_state_dir,
            ekabuild_store::StoreConfig::isolated(),
        )
        .unwrap();
        let mut settings = DaemonSettings::default();
        let (_, pk1) = key(1);
        settings.trusted_public_keys = vec![format!("cache-1:{pk1}")];
        settings.substituters = Vec::new();
        settings.require_sigs = false; // must not relax the import check
        let subst = crate::subst::SubstPool::new(&settings, paths.store_dir.clone());
        let tmp = paths.ekabuild_state_dir.join("tmp");
        let daemon = Arc::new(Daemon::new(store, paths, settings, tmp, subst));
        Fixture { daemon, _dir: dir }
    }

    /// A remote that holds outputs and sends what it holds, as claimed.
    struct FakeRemote {
        id: ExecutorId,
        class: TrustClass,
        held: BTreeMap<StorePath, (UnkeyedValidPathInfo, Vec<u8>)>,
        inventory: PathInventory,
    }

    impl FakeRemote {
        fn new(id: &str, class: TrustClass) -> Self {
            Self {
                id: ExecutorId(id.into()),
                class,
                held: BTreeMap::new(),
                inventory: PathInventory::new(),
            }
        }

        fn hold(&mut self, info: &ValidPathInfo, nar: Vec<u8>) {
            self.held
                .insert(info.path.clone(), (info.info.clone(), nar));
        }
    }

    impl RemoteExecutor for FakeRemote {
        fn inventory(&self) -> &PathInventory {
            &self.inventory
        }

        fn probe(
            &self,
            paths: Vec<StorePath>,
        ) -> BoxFuture<'static, Result<BTreeSet<StorePath>, Lost>> {
            let held = paths
                .into_iter()
                .filter(|p| self.held.contains_key(p))
                .collect();
            Box::pin(async move { Ok(held) })
        }

        fn stage(&self, _: StagingPlan, _: EventSink) -> BoxFuture<'static, Result<(), Lost>> {
            Box::pin(async { Ok(()) })
        }

        fn fetch(
            &self,
            paths: Vec<StorePath>,
            sink: Arc<dyn ImportSink>,
        ) -> BoxFuture<'static, Result<(), FetchError>> {
            let items: Vec<_> = paths
                .into_iter()
                .map(|p| {
                    let (info, nar) = self.held.get(&p).cloned().expect("held");
                    (p, info, nar)
                })
                .collect();
            let (id, class) = (self.id.clone(), self.class);
            Box::pin(async move {
                for (p, info, nar) in items {
                    // In two chunks, as a transfer would.
                    let (a, b) = nar.split_at(nar.len() / 2);
                    let chunks = vec![Ok(Bytes::copy_from_slice(a)), Ok(Bytes::copy_from_slice(b))];
                    let stream = futures::stream::iter(chunks).boxed();
                    sink.import(&id, class, &p, &info, stream).await?;
                }
                Ok(())
            })
        }

        fn pin(&self, _: &[StorePath]) {}

        fn stats(&self) -> ExecStats {
            ExecStats::default()
        }
    }

    fn sink(f: &Fixture, gate: &Arc<ImportGate>) -> Arc<dyn ImportSink> {
        let roots = Arc::new(f.daemon.temp_roots.session("test-import"));
        Arc::new(DaemonImportSink::new(
            Arc::clone(&f.daemon),
            roots,
            Arc::clone(gate),
        ))
    }

    fn daemon_gate(f: &Fixture) -> Arc<ImportGate> {
        let g = ImportGate::for_daemon(&f.daemon);
        let m = |uri: &str, t| MachineImport::new(uri, t);
        g.set_machines([
            (id("a"), m("ssh-ng://a", MachineTrust::Trusted)),
            (id("u"), m("ssh://u", MachineTrust::TrustedUnsigned)),
            (id("v1"), m("ssh-ng://v1", MachineTrust::Verified)),
            (id("v2"), m("ssh-ng://v2", MachineTrust::Verified)),
            (id("x"), m("ssh-ng://x", MachineTrust::Untrusted)),
        ]);
        Arc::new(g)
    }

    fn valid(f: &Fixture, p: &StorePath) -> bool {
        f.daemon.is_valid(p).unwrap()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn imports_through_the_daemon_store() {
        let f = fixture();
        let gate = daemon_gate(&f);
        let sink = sink(&f, &gate);
        let (sk1, _) = key(1);
        let (sk9, _) = key(9);

        let mut a = FakeRemote::new("a", T);
        let (mut signed, nar) = ia("signed", b"signed output");
        sign(&mut signed, "cache-1", &sk1);
        a.hold(&signed, nar);
        let (unsigned, nar) = ia("unsigned", b"unsigned output");
        a.hold(&unsigned, nar);
        let (mut wrong_key, nar) = ia("wrongkey", b"wrong key");
        sign(&mut wrong_key, "cache-1", &sk9);
        a.hold(&wrong_key, nar);
        // Signed metadata whose narHash is not that of the NAR sent.
        let (mut lying, _) = ia("lying", b"what was signed");
        sign(&mut lying, "cache-1", &sk1);
        a.hold(&lying, nar_of(b"what was sent!!"));
        let (fod, nar) = ca("fod", b"fixed output");
        a.hold(&fod, nar);
        // A CA output whose content is not what its CA says.
        let (fake_fod, _) = ca("fakefod", b"declared");
        a.hold(&fake_fod, nar_of(b"delivered"));

        a.fetch(vec![signed.path.clone()], Arc::clone(&sink))
            .await
            .unwrap();
        assert!(valid(&f, &signed.path));
        let info = f.daemon.query_path_info(&signed.path).unwrap();
        assert_eq!(info.info.nar_hash, signed.info.nar_hash);
        assert_eq!(info.info.sigs, signed.info.sigs);

        let err = a
            .fetch(vec![unsigned.path.clone()], Arc::clone(&sink))
            .await
            .unwrap_err();
        assert_eq!(
            err,
            FetchError::Rejected(format!(
                "output of '/nix/store/{}-unsigned.drv' built on 'ssh-ng://a' lacks a valid \
                 signature by a key trusted for that machine",
                "d".repeat(32)
            ))
        );
        assert!(!valid(&f, &unsigned.path));

        let err = a
            .fetch(vec![wrong_key.path.clone()], Arc::clone(&sink))
            .await;
        assert!(matches!(err, Err(FetchError::Rejected(_))), "{err:?}");
        assert!(!valid(&f, &wrong_key.path));

        let err = a.fetch(vec![lying.path.clone()], Arc::clone(&sink)).await;
        match err {
            Err(FetchError::Rejected(m)) => assert!(m.contains("hash mismatch"), "{m}"),
            e => panic!("{e:?}"),
        }
        assert!(!valid(&f, &lying.path));

        a.fetch(vec![fod.path.clone()], Arc::clone(&sink))
            .await
            .unwrap();
        assert!(valid(&f, &fod.path));

        let err = a
            .fetch(vec![fake_fod.path.clone()], Arc::clone(&sink))
            .await;
        assert!(matches!(err, Err(FetchError::Rejected(_))), "{err:?}");
        assert!(!valid(&f, &fake_fod.path));

        // An already valid path is not imported again (nor counted).
        a.fetch(vec![signed.path.clone()], Arc::clone(&sink))
            .await
            .unwrap();

        let c = gate.counts();
        assert_eq!(
            c,
            ImportCounts {
                by_signature: 1,
                by_ca: 1,
                by_agreement: 0,
                unsigned: 0,
                rejected: 4,
            }
        );
        assert_eq!(c.unchecked(), 0);
        let stats =
            std::fs::read_to_string(f.daemon.store.state_dir().join(IMPORTS_STATS_FILE)).unwrap();
        assert!(stats.trim_end().ends_with(&c.line()), "{stats}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn untrusted_and_opted_out_machines() {
        let f = fixture();
        let gate = daemon_gate(&f);
        let sink = sink(&f, &gate);
        let (sk1, _) = key(1);

        // Untrusted: the FOD comes in, a signed IA output does not.
        let mut x = FakeRemote::new("x", TrustClass::Untrusted);
        let (fod, nar) = ca("fod", b"fetched");
        x.hold(&fod, nar);
        let (mut ia_out, nar) = ia("ia", b"built");
        sign(&mut ia_out, "cache-1", &sk1);
        x.hold(&ia_out, nar);
        x.fetch(vec![fod.path.clone()], Arc::clone(&sink))
            .await
            .unwrap();
        assert!(valid(&f, &fod.path));
        assert!(
            x.fetch(vec![ia_out.path.clone()], Arc::clone(&sink))
                .await
                .is_err()
        );
        assert!(!valid(&f, &ia_out.path));

        // trusted-unsigned: imported, counted as unchecked; content is
        // still verified.
        let mut u = FakeRemote::new("u", T);
        let (plain, nar) = ia("plain", b"unsigned but allowed");
        u.hold(&plain, nar);
        let (lying, _) = ia("lying", b"claimed");
        u.hold(&lying, nar_of(b"sent"));
        u.fetch(vec![plain.path.clone()], Arc::clone(&sink))
            .await
            .unwrap();
        assert!(valid(&f, &plain.path));
        assert!(
            u.fetch(vec![lying.path.clone()], Arc::clone(&sink))
                .await
                .is_err()
        );
        assert!(!valid(&f, &lying.path));

        let c = gate.counts();
        assert_eq!((c.by_ca, c.unsigned, c.rejected), (1, 1, 2), "{c:?}");
        assert_eq!(c.unchecked(), 1);
    }

    /// M7e: a speculative race's winner is the first finisher whose
    /// outputs pass this gate (`ImportSink::vet`, uncounted); the winner's
    /// copy is then imported through it, and the cancelled loser, which
    /// claimed nothing, is never imported.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hedge_winners_import_through_the_gate() {
        let f = fixture();
        let gate = daemon_gate(&f);
        let sink = sink(&f, &gate);
        let (sk1, _) = key(1);

        // Trusted: an unsigned finisher is no winner; a signed one is.
        let (unsigned, _) = ia("raced", b"raced output");
        let (mut signed, nar) = ia("raced", b"raced output");
        sign(&mut signed, "cache-1", &sk1);
        assert!(
            sink.vet(&id("a"), T, &unsigned.path, &unsigned.info)
                .is_err()
        );
        assert_eq!(sink.vet(&id("a"), T, &signed.path, &signed.info), Ok(()));
        assert_eq!(gate.counts(), ImportCounts::default(), "vet counts nothing");
        let mut a = FakeRemote::new("a", T);
        a.hold(&signed, nar);
        a.fetch(vec![signed.path.clone()], Arc::clone(&sink))
            .await
            .unwrap();
        assert!(valid(&f, &signed.path));
        assert_eq!(gate.counts().by_signature, 1);

        // Verified: a verified finisher passes only once a second machine
        // claimed the same output; a different claim never passes.
        let v = TrustClass::Verified;
        let (out, nar) = ia("vraced", b"verified output");
        assert!(sink.vet(&id("v1"), v, &out.path, &out.info).is_err());
        gate.claim(&id("v1"), v, &out.path, &out.info);
        assert!(sink.vet(&id("v1"), v, &out.path, &out.info).is_err());
        gate.claim(&id("v2"), v, &out.path, &out.info);
        assert_eq!(sink.vet(&id("v1"), v, &out.path, &out.info), Ok(()));
        let mut v1 = FakeRemote::new("v1", v);
        v1.hold(&out, nar);
        v1.fetch(vec![out.path.clone()], Arc::clone(&sink))
            .await
            .unwrap();
        assert!(valid(&f, &out.path));
        assert_eq!(gate.counts().by_agreement, 1);

        let (odd, _) = ia("vodd", b"one way");
        let (other, _) = ia("vodd", b"another way");
        gate.claim(&id("v1"), v, &odd.path, &odd.info);
        gate.claim(&id("v2"), v, &other.path, &other.info);
        let err = sink.vet(&id("v1"), v, &odd.path, &odd.info).unwrap_err();
        assert!(err.contains("not deterministic"), "{err}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn verified_machines_import_after_agreement() {
        let f = fixture();
        let gate = daemon_gate(&f);
        let sink = sink(&f, &gate);
        let v = TrustClass::Verified;

        let (out, nar) = ia("det", b"deterministic");
        let mut v1 = FakeRemote::new("v1", v);
        v1.hold(&out, nar.clone());
        let mut v2 = FakeRemote::new("v2", v);
        v2.hold(&out, nar);

        // v1 built it; nothing confirms it yet.
        gate.claim(&id("v1"), v, &out.path, &out.info);
        assert!(
            v1.fetch(vec![out.path.clone()], Arc::clone(&sink))
                .await
                .is_err()
        );
        assert!(!valid(&f, &out.path));
        // v2's run agrees: imported.
        gate.claim(&id("v2"), v, &out.path, &out.info);
        v1.fetch(vec![out.path.clone()], Arc::clone(&sink))
            .await
            .unwrap();
        assert!(valid(&f, &out.path));

        // A non-deterministic build is refused from either machine.
        let (a, nar_a) = ia("nondet", b"run one");
        let (mut b, _) = ia("nondet", b"run two!");
        b.path = a.path.clone();
        let mut v1 = FakeRemote::new("v1", v);
        v1.hold(&a, nar_a);
        gate.claim(&id("v1"), v, &a.path, &a.info);
        gate.claim(&id("v2"), v, &b.path, &b.info);
        let err = v1.fetch(vec![a.path.clone()], Arc::clone(&sink)).await;
        match err {
            Err(FetchError::Rejected(m)) => assert!(m.contains("not deterministic"), "{m}"),
            e => panic!("{e:?}"),
        }
        assert!(!valid(&f, &a.path));

        let c = gate.counts();
        assert_eq!((c.by_agreement, c.rejected, c.unchecked()), (1, 2, 0));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_broken_stream_is_lost_not_rejected() {
        let f = fixture();
        let gate = daemon_gate(&f);
        let sink = sink(&f, &gate);
        let (sk1, _) = key(1);
        let (mut out, nar) = ia("cut", b"cut off in transfer");
        sign(&mut out, "cache-1", &sk1);
        let stream = futures::stream::iter(vec![
            Ok(Bytes::copy_from_slice(&nar[..nar.len() / 2])),
            Err(std::io::Error::other("connection reset")),
        ])
        .boxed();
        let err = sink
            .import(&id("a"), T, &out.path, &out.info, stream)
            .await
            .unwrap_err();
        match err {
            FetchError::Lost(l) => {
                assert_eq!(l.at, LostAt::AfterBuild);
                assert!(l.reason.contains("connection reset"), "{l}");
            }
            e => panic!("{e:?}"),
        }
        assert!(!valid(&f, &out.path));
        assert_eq!(gate.counts(), ImportCounts::default());
    }

    /// A NAR stream that ends cleanly but short of its narSize (the pipe
    /// of a copy-back whose connection dropped) is lost, not rejected.
    #[tokio::test]
    async fn a_short_stream_is_lost_not_rejected() {
        let f = fixture();
        let gate = daemon_gate(&f);
        let sink = sink(&f, &gate);
        let (sk1, _) = key(1);
        let (mut out, nar) = ia("short", b"cut off without an error");
        sign(&mut out, "cache-1", &sk1);
        let stream =
            futures::stream::iter(vec![Ok(Bytes::copy_from_slice(&nar[..nar.len() / 2]))]).boxed();
        let err = sink
            .import(&id("a"), T, &out.path, &out.info, stream)
            .await
            .unwrap_err();
        match err {
            FetchError::Lost(l) => assert!(l.reason.contains("NAR ended after"), "{l}"),
            e => panic!("{e:?}"),
        }
        assert!(!valid(&f, &out.path));
        assert_eq!(gate.counts(), ImportCounts::default());
    }

    /// The CAS copy-back path checks trust before adopting anything, and
    /// rejects a tree that is not what the machine claimed.
    #[test]
    fn adopt_remote_checks_trust_first() {
        let f = fixture();
        let gate = daemon_gate(&f);
        let roots: Roots = Arc::new(f.daemon.temp_roots.session("test"));
        let node = ekacas::Node::Symlink {
            target: ekacas::SymlinkTarget::new(b"x".to_vec()).unwrap(),
        };
        let assessed = |info: &ValidPathInfo| ekabuild_subst::cas::trust::Assessed {
            path: ekabuild_subst::sink::CasPathInfo {
                info: info.clone(),
                root: node.clone(),
                cas_sigs: BTreeSet::new(),
            },
            level: ekabuild_subst::cas::TrustLevel::Hint,
            ca_verified: false,
        };
        // Unsigned from a strict machine: refused and counted.
        let (out, _) = ia("tree", b"tree");
        let err = adopt_remote(&f.daemon, &roots, &gate, &id("a"), T, &assessed(&out)).unwrap_err();
        assert!(
            matches!(&err, FetchError::Rejected(m) if m.contains("lacks a valid signature")),
            "{err:?}"
        );
        assert_eq!(gate.counts().rejected, 1);
        assert!(!valid(&f, &out.path));
        // Content-addressed (no signature needed), but the tree is not
        // what the machine claimed: rejected, nothing valid.
        let fh = Hash::compute(HashAlgo::Sha256, b"flat");
        let mut flat_info =
            UnkeyedValidPathInfo::new(Hash::compute(HashAlgo::Sha256, &nar_of(b"flat")));
        flat_info.nar_size = nar_of(b"flat").len() as u64;
        flat_info.ca = Some(ContentAddress {
            method: ContentAddressMethod::Flat,
            hash: fh.clone(),
        });
        let flat = ValidPathInfo {
            path: StoreDir::new(STORE)
                .make_fixed_output_path(
                    "flat",
                    ContentAddressMethod::Flat,
                    &fh,
                    &BTreeSet::new(),
                    false,
                )
                .unwrap(),
            info: flat_info,
        };
        let err =
            adopt_remote(&f.daemon, &roots, &gate, &id("x"), T, &assessed(&flat)).unwrap_err();
        assert!(
            matches!(&err, FetchError::Rejected(m) if m.contains("render to")),
            "{err:?}"
        );
        assert_eq!(gate.counts().rejected, 2);
        assert!(!valid(&f, &flat.path));
    }
}
