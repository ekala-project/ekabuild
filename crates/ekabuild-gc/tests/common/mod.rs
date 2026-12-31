//! An in-memory [`GcStore`] for tests.

#![allow(dead_code, unreachable_pub)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use ekabuild_core::{StoreDir, StorePath, nix32};
use ekabuild_gc::{
    BoxError, CppInterop, DeleteError, GcLayout, GcPathInfo, GcSettings, GcSnapshot, GcStore,
    PathValidity, RuntimeRoots, TempRootRegistry,
};
use parking_lot::Mutex;

/// A store path numbered `i` with `name`.
pub fn sp(i: u32, name: &str) -> StorePath {
    let mut h = [0u8; 20];
    h[..4].copy_from_slice(&i.to_be_bytes());
    h[19] = 0x5a;
    StorePath::from_parts(&h, name).expect("valid store path")
}

/// The full `/nix/store/...` string.
pub fn full(p: &StorePath) -> String {
    StoreDir::default().display(p)
}

#[derive(Debug, Clone, Default)]
pub struct Node {
    pub refs: Vec<StorePath>,
    pub deriver: Option<StorePath>,
    pub outputs: Vec<Option<StorePath>>,
    pub size: u64,
    /// Registration time (unix seconds).
    pub reg_time: u64,
}

#[derive(Default)]
pub struct MockState {
    pub valid: BTreeMap<StorePath, Node>,
    /// Store-dir entries that are not valid paths (stray names, invalid
    /// store-path-shaped entries).
    pub extra: BTreeSet<String>,
    pub deleted: Vec<String>,
    pub in_use: BTreeSet<StorePath>,
    /// Valid paths missing from the store dir listing.
    pub hidden: BTreeSet<StorePath>,
    /// Paths a substituter or the cold tier could give back.
    pub restorable: BTreeSet<StorePath>,
}

type Hook = Box<dyn Fn(&StorePath) + Send + Sync>;

pub struct MockStore {
    pub dir: StoreDir,
    pub state: Mutex<MockState>,
    pub on_delete: Mutex<Option<Hook>>,
    /// Answer [`GcStore::graph_snapshot`] (else the GC discovers the graph).
    pub snapshot: AtomicBool,
}

impl MockStore {
    pub fn new() -> Self {
        Self {
            dir: StoreDir::default(),
            state: Mutex::new(MockState::default()),
            on_delete: Mutex::new(None),
            snapshot: AtomicBool::new(false),
        }
    }

    pub fn add(&self, p: &StorePath, refs: &[&StorePath], size: u64) {
        self.state.lock().valid.insert(
            p.clone(),
            Node {
                refs: refs.iter().map(|r| (*r).clone()).collect(),
                size,
                ..Node::default()
            },
        );
    }

    pub fn set_deriver(&self, out: &StorePath, drv: &StorePath) {
        let mut s = self.state.lock();
        if let Some(n) = s.valid.get_mut(out) {
            n.deriver = Some(drv.clone());
        }
        if let Some(n) = s.valid.get_mut(drv) {
            n.outputs.push(Some(out.clone()));
        }
    }

    pub fn is_valid(&self, p: &StorePath) -> bool {
        self.state.lock().valid.contains_key(p)
    }

    pub fn valid_set(&self) -> BTreeSet<StorePath> {
        self.state.lock().valid.keys().cloned().collect()
    }
}

impl PathValidity for MockStore {
    fn is_valid_path(&self, path: &StorePath) -> Result<bool, BoxError> {
        Ok(self.is_valid(path))
    }
}

impl GcStore for MockStore {
    fn store_dir(&self) -> &StoreDir {
        &self.dir
    }

    fn query_path_info(&self, path: &StorePath) -> Result<Option<GcPathInfo>, BoxError> {
        Ok(self.state.lock().valid.get(path).map(|n| GcPathInfo {
            references: n.refs.clone(),
            deriver: n.deriver.clone(),
            nar_size: n.size,
            registration_time: n.reg_time,
        }))
    }

    fn query_referrers(&self, path: &StorePath) -> Result<Vec<StorePath>, BoxError> {
        let s = self.state.lock();
        Ok(s.valid
            .iter()
            .filter(|(_, n)| n.refs.contains(path))
            .map(|(p, _)| p.clone())
            .collect())
    }

    fn query_derivation_outputs(
        &self,
        drv: &StorePath,
    ) -> Result<Vec<Option<StorePath>>, BoxError> {
        Ok(self
            .state
            .lock()
            .valid
            .get(drv)
            .map(|n| n.outputs.clone())
            .unwrap_or_default())
    }

    fn query_valid_derivers(&self, path: &StorePath) -> Result<Vec<StorePath>, BoxError> {
        let s = self.state.lock();
        Ok(s.valid
            .iter()
            .filter(|(p, n)| p.is_derivation() && n.outputs.contains(&Some(path.clone())))
            .map(|(p, _)| p.clone())
            .collect())
    }

    fn list_store_dir(&self) -> Result<Vec<String>, BoxError> {
        let s = self.state.lock();
        let mut v: Vec<String> = s
            .valid
            .keys()
            .filter(|p| !s.hidden.contains(*p))
            .map(|p| p.to_string())
            .collect();
        v.extend(s.extra.iter().cloned());
        v.push(".links".into());
        Ok(v)
    }

    fn delete_path(&self, path: &StorePath) -> Result<u64, DeleteError> {
        if let Some(h) = &*self.on_delete.lock() {
            h(path);
        }
        let mut s = self.state.lock();
        if s.in_use.contains(path) {
            return Err(DeleteError::PathInUse(format!(
                "cannot delete path '{}'",
                full(path)
            )));
        }
        let referrers: Vec<_> = s
            .valid
            .iter()
            .filter(|(p, n)| *p != path && n.refs.contains(path))
            .map(|(p, _)| p.clone())
            .collect();
        if !referrers.is_empty() {
            return Err(DeleteError::PathInUse(format!(
                "cannot delete path '{}' because it is in use by {:?}",
                full(path),
                referrers
            )));
        }
        let size = match s.valid.remove(path) {
            Some(n) => n.size,
            None => {
                s.extra.remove(path.base_name());
                0
            }
        };
        s.deleted.push(path.to_string());
        Ok(size)
    }

    fn graph_snapshot(&self) -> Result<Option<GcSnapshot>, BoxError> {
        if !self.snapshot.load(Ordering::Relaxed) {
            return Ok(None);
        }
        let s = self.state.lock();
        // Rows: valid paths, and invalid ones they reference (cas-only).
        let mut rows: BTreeMap<StorePath, Option<&Node>> =
            s.valid.iter().map(|(p, n)| (p.clone(), Some(n))).collect();
        for n in s.valid.values() {
            for r in &n.refs {
                rows.entry(r.clone()).or_insert(None);
            }
        }
        let pos: BTreeMap<&StorePath, u32> = rows
            .keys()
            .enumerate()
            .map(|(i, p)| (p, u32::try_from(i).expect("small")))
            .collect();
        let mut snap = GcSnapshot::default();
        for (p, n) in &rows {
            snap.paths.push(p.clone());
            snap.valid.push(n.is_some());
            snap.deriver.push(n.and_then(|n| n.deriver.clone()));
            snap.nar_size.push(n.map_or(0, |n| n.size));
            snap.registration_time.push(n.map_or(0, |n| n.reg_time));
            for r in n.map(|n| n.refs.as_slice()).unwrap_or_default() {
                snap.refs.push((pos[p], pos[r]));
            }
        }
        Ok(Some(snap))
    }

    fn restorable(
        &self,
        paths: &[StorePath],
    ) -> Result<std::collections::HashSet<StorePath>, BoxError> {
        let s = self.state.lock();
        Ok(paths
            .iter()
            .filter(|p| s.restorable.contains(*p))
            .cloned()
            .collect())
    }

    fn delete_entry(&self, name: &str) -> Result<Option<u64>, DeleteError> {
        let mut s = self.state.lock();
        s.extra.remove(name);
        s.deleted.push(name.to_owned());
        Ok(Some(1))
    }
}

/// A state dir (temp) and settings with runtime roots disabled.
pub struct Env {
    pub tmp: tempfile::TempDir,
    pub layout: GcLayout,
    pub registry: Arc<TempRootRegistry>,
    pub settings: GcSettings,
}

impl Env {
    pub fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut layout = GcLayout::new(StoreDir::default(), tmp.path().join("state"));
        layout.runtime_roots = RuntimeRoots::Disabled;
        std::fs::create_dir_all(layout.gcroots_dir()).expect("mkdir");
        Self {
            tmp,
            layout,
            registry: TempRootRegistry::new(),
            settings: GcSettings {
                interop: CppInterop::default(),
                ..GcSettings::default()
            },
        }
    }

    pub fn state(&self) -> PathBuf {
        self.layout.state_dir.clone()
    }

    /// Make `p` a direct gcroot `gcroots/<name>`.
    pub fn root(&self, name: &str, p: &StorePath) {
        let link = self.layout.gcroots_dir().join(name);
        std::os::unix::fs::symlink(full(p), link).expect("symlink");
    }
}

/// nix32 of 20 zero bytes (for ad-hoc names).
pub fn zero_hash() -> String {
    nix32::encode(&[0u8; 20])
}
