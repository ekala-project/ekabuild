//! The in-memory whole-store mark (Decision 42 (j); concern 13).
//!
//! The walk in [`crate::collect`] answers every question with a store
//! query and finds liveness per candidate: a BFS over referrers until
//! something alive turns up. For a whole-store run this module replaces
//! both:
//!
//! - [`MemGraph`] is a snapshot of the store's graph taken at the start of
//!   the run, under `gc.lock`: every registered path, its validity,
//!   deriver and references as a CSR (and the reverse CSR for referrers),
//!   numbered in store-path order. It comes from
//!   [`GcStore::graph_snapshot`] (the daemon reads its DB in one pass) or
//!   is discovered from the per-path queries. Derivation outputs and valid
//!   derivers are asked of the store lazily, once per node (the daemon
//!   parses the `.drv`).
//! - [`Run::seed`] computes the live set in **one pass** from the roots,
//!   before the walk, so every live candidate is answered at once and only
//!   dead candidates are walked (their BFS gives the dead set and the
//!   deletion order, which are observable).
//!
//! # Why the answers are identical
//!
//! The walk ([`Run`]) is the same code over both graphs, and the snapshot
//! answers each question as the store would at that moment (validity is
//! updated as paths are deleted; paths registered during the run are
//! temp-rooted first, as for the walk, and a deletion that would break a
//! new referrer is refused by the store's `PathInUse` check). So the only
//! difference is the seed. Write `cl(r)` for `mark_alive`'s closure and
//! `N(c)` for the BFS's edges from a valid `c` (valid referrers; with
//! `keep-derivations` a `.drv`'s valid outputs whose deriver is that `.drv`;
//! with `keep-outputs` valid derivers). The walk keeps `alive` closed under
//! `cl`'s edges, so a BFS that reaches an alive path started from one
//! already alive; it keeps `c` iff `c` was alive or its BFS reaches a root
//! (and then marks `cl(root) ∪ cl(c)`), and marks the visited set dead
//! otherwise. If every edge of `cl` is the reverse of an edge of `N` — the
//! **symmetry conditions** checked while seeding:
//!
//! 1. every valid path is a store-dir entry (so every valid root is a
//!    candidate, and the BFS never reaches a valid path that is not);
//! 2. no live valid path references an invalid one (`mark_alive` marks
//!    references whatever their validity, the BFS never visits them);
//! 3. with `keep-derivations`, a live path's valid deriver is a `.drv`
//!    listing it among its outputs (`mark_alive` follows any deriver, the
//!    BFS only outputs of the `.drv`);
//! 4. with `keep-outputs`, each valid output `o` of a live `.drv` `d` has
//!    `d` among `queryValidDerivers(o)` (which the daemon answers from its
//!    table of static outputs, while the outputs come from the `.drv` and
//!    realisations);
//!
//! then a path reaches a root by `N` iff it is in `cl(roots)`, nothing in
//! `cl(roots)` is ever deleted before it is marked, and the walk's final
//! `alive` is exactly `cl` of the roots that are store-dir entries (every
//! such root is a candidate and is marked; others are never reached). So
//! seeding `alive` with that set before the walk changes no answer:
//! `ReturnLive`, `ReturnDead`, the deleted set, the deletion order and where
//! `maxFreed` stops are the same. Only the intermediate progress counters
//! differ (the live count is complete from the first report).
//!
//! When a condition fails (a corrupt store, floating CA outputs, a deriver
//! that does not list its output) the seed is dropped and the walk runs on
//! the snapshot unseeded: same algorithm, same order, still no queries.
//! `maxFreed = 0` (nothing is done) is never seeded. `SpecificPaths` runs
//! always use the per-path walk.
//!
//! `crates/ekabuild-gc/tests/mark.rs` compares both on random stores.

use std::collections::{HashMap, HashSet};

use ekabuild_core::StorePath;
use tracing::debug;

use crate::collect::{GcSettings, GcSnapshot, GcStore, Graph, NodeInfo, Run};
use crate::error::BoxError;
use crate::paths::maybe_parse_store_path;
use crate::roots::Roots;

/// [`crate::MarkStrategy::Auto`]'s default: store dirs with at least this
/// many entries use the snapshot. Below it, a few queries per entry cost
/// less than reading the whole DB.
pub const DEFAULT_THRESHOLD: usize = 64;

/// A snapshot of the store's graph (see the module docs).
pub(crate) struct MemGraph<'s, S: GcStore + ?Sized> {
    store: &'s S,
    /// Sorted: an index's order is its path's order.
    paths: Vec<StorePath>,
    index: HashMap<StorePath, u32>,
    valid: Vec<bool>,
    deriver: Vec<Option<u32>>,
    refs_off: Vec<u32>,
    refs: Vec<u32>,
    rrefs_off: Vec<u32>,
    rrefs: Vec<u32>,
    /// Lazily asked outputs (known, in the store's order) and valid
    /// derivers of a node, as the store answered them.
    outputs: HashMap<u32, Vec<u32>>,
    derivers: HashMap<u32, Vec<u32>>,
    /// NAR size and registration time (unix seconds) of each node, for the
    /// retention policies (0 when unknown).
    nar_size: Vec<u64>,
    reg_time: Vec<u64>,
}

fn idx(i: usize) -> Result<u32, BoxError> {
    u32::try_from(i).map_err(|_| "the store has more than 2^32 paths".into())
}

/// Nodes found while discovering the graph from per-path queries.
#[derive(Default)]
struct Discovered {
    order: Vec<StorePath>,
    seen: HashSet<StorePath>,
}

impl Discovered {
    fn add(&mut self, p: &StorePath) {
        if self.seen.insert(p.clone()) {
            self.order.push(p.clone());
        }
    }
}

impl<'s, S: GcStore + ?Sized> MemGraph<'s, S> {
    /// Snapshot the store for a whole-store run over the store-dir entries
    /// `names` with roots `roots`.
    pub(crate) fn build(
        store: &'s S,
        names: &[String],
        roots: &Roots,
        settings: &GcSettings,
    ) -> Result<Self, BoxError> {
        let snapshot = match store.graph_snapshot()? {
            Some(s) => s,
            None => Self::discover(store, names, roots, settings)?,
        };
        let GcSnapshot {
            paths,
            valid,
            deriver,
            refs,
            nar_size,
            registration_time,
        } = snapshot;
        if valid.len() != paths.len() || deriver.len() != paths.len() {
            return Err("inconsistent GC snapshot".into());
        }
        // Every path the walk may name: rows, store-dir entries, roots.
        let store_dir = store.store_dir();
        let mut all: Vec<(StorePath, Option<usize>)> = paths
            .into_iter()
            .enumerate()
            .map(|(i, p)| (p, Some(i)))
            .collect();
        let known: HashSet<StorePath> = all.iter().map(|(p, _)| p.clone()).collect();
        let mut extra: HashSet<StorePath> = HashSet::new();
        for name in names {
            let full = format!("{}/{name}", store_dir.as_str());
            if let Some(p) = maybe_parse_store_path(store_dir, &full)
                && !known.contains(&p)
            {
                extra.insert(p);
            }
        }
        extra.extend(roots.keys().filter(|p| !known.contains(*p)).cloned());
        all.extend(extra.into_iter().map(|p| (p, None)));
        all.sort_by(|a, b| a.0.cmp(&b.0));
        let n = all.len();
        // Old snapshot index -> new index.
        let mut renum = vec![0u32; valid.len()];
        let mut index = HashMap::with_capacity(n);
        let mut new_valid = vec![false; n];
        let (mut new_size, mut new_reg) = (vec![0u64; n], vec![0u64; n]);
        for (i, (p, old)) in all.iter().enumerate() {
            let i = idx(i)?;
            index.insert(p.clone(), i);
            if let Some(o) = old {
                renum[*o] = i;
                new_valid[i as usize] = valid[*o];
                new_size[i as usize] = nar_size.get(*o).copied().unwrap_or(0);
                new_reg[i as usize] = registration_time.get(*o).copied().unwrap_or(0);
            }
        }
        let mut new_deriver = vec![None; n];
        for (o, d) in deriver.into_iter().enumerate() {
            new_deriver[renum[o] as usize] = d.and_then(|d| index.get(&d).copied());
        }
        let mut edges: Vec<(u32, u32)> = Vec::with_capacity(refs.len());
        for (a, b) in refs {
            let (Some(&a), Some(&b)) = (renum.get(a as usize), renum.get(b as usize)) else {
                return Err("GC snapshot reference out of range".into());
            };
            edges.push((a, b));
        }
        edges.sort_unstable();
        edges.dedup();
        let (refs_off, refs) = csr(n, edges.iter().copied());
        // Referrers: only valid ones are ever answered; store all.
        let mut back: Vec<(u32, u32)> = edges.iter().map(|&(a, b)| (b, a)).collect();
        back.sort_unstable();
        let (rrefs_off, rrefs) = csr(n, back.into_iter());
        Ok(Self {
            store,
            paths: all.into_iter().map(|(p, _)| p).collect(),
            index,
            valid: new_valid,
            deriver: new_deriver,
            refs_off,
            refs,
            rrefs_off,
            rrefs,
            outputs: HashMap::new(),
            derivers: HashMap::new(),
            nar_size: new_size,
            reg_time: new_reg,
        })
    }

    /// A snapshot from per-path queries, for stores without
    /// [`GcStore::graph_snapshot`]: everything reachable from the
    /// store-dir entries and the roots by references, referrers,
    /// derivers, outputs and (with `keep-outputs`) valid derivers.
    fn discover(
        store: &S,
        names: &[String],
        roots: &Roots,
        settings: &GcSettings,
    ) -> Result<GcSnapshot, BoxError> {
        let store_dir = store.store_dir();
        let mut d = Discovered::default();
        for name in names {
            let full = format!("{}/{name}", store_dir.as_str());
            if let Some(p) = maybe_parse_store_path(store_dir, &full) {
                d.add(&p);
            }
        }
        for p in roots.keys() {
            d.add(p);
        }
        let mut snap = GcSnapshot::default();
        let mut refs: Vec<(usize, StorePath)> = Vec::new();
        let mut i = 0;
        while i < d.order.len() {
            let p = d.order[i].clone();
            let info = store.query_path_info(&p)?;
            let valid = info.is_some() && store.is_valid_path(&p)?;
            snap.paths.push(p.clone());
            snap.valid.push(valid);
            snap.deriver
                .push(info.as_ref().and_then(|i| i.deriver.clone()));
            snap.nar_size.push(info.as_ref().map_or(0, |i| i.nar_size));
            snap.registration_time
                .push(info.as_ref().map_or(0, |i| i.registration_time));
            if let Some(info) = info {
                for r in &info.references {
                    d.add(r);
                    refs.push((i, r.clone()));
                }
                if let Some(dv) = &info.deriver {
                    d.add(dv);
                }
                for r in store.query_referrers(&p)? {
                    d.add(&r);
                }
                if p.is_derivation() {
                    for o in store.query_derivation_outputs(&p)?.into_iter().flatten() {
                        d.add(&o);
                    }
                }
                if settings.keep_outputs {
                    for v in store.query_valid_derivers(&p)? {
                        d.add(&v);
                    }
                }
            }
            i += 1;
        }
        let pos: HashMap<&StorePath, usize> =
            snap.paths.iter().enumerate().map(|(i, p)| (p, i)).collect();
        for (a, b) in &refs {
            if let Some(&b) = pos.get(b) {
                snap.refs.push((idx(*a)?, idx(b)?));
            }
        }
        Ok(snap)
    }

    fn row(&self, id: u32) -> usize {
        id as usize
    }

    fn references_of(&self, id: u32) -> &[u32] {
        let i = self.row(id);
        &self.refs[self.refs_off[i] as usize..self.refs_off[i + 1] as usize]
    }

    fn referrers_of(&self, id: u32) -> &[u32] {
        let i = self.row(id);
        &self.rrefs[self.rrefs_off[i] as usize..self.rrefs_off[i + 1] as usize]
    }

    pub(crate) fn is_valid(&self, id: u32) -> bool {
        self.valid[self.row(id)]
    }

    /// Number of nodes.
    pub(crate) fn len(&self) -> u32 {
        self.paths.len() as u32
    }

    /// The node of `path`.
    pub(crate) fn node(&self, path: &StorePath) -> Option<u32> {
        self.index.get(path).copied()
    }

    pub(crate) fn path_of(&self, id: u32) -> &StorePath {
        &self.paths[self.row(id)]
    }

    pub(crate) fn nar_size(&self, id: u32) -> u64 {
        self.nar_size[self.row(id)]
    }

    pub(crate) fn registration_time(&self, id: u32) -> u64 {
        self.reg_time[self.row(id)]
    }

    /// The nodes `mark_alive(from)` would add to `live` (with
    /// `(keep-outputs, keep-derivations)`), without adding them.
    pub(crate) fn closure_outside(
        &mut self,
        from: u32,
        live: &HashSet<u32>,
        (keep_outputs, keep_derivations): (bool, bool),
    ) -> Result<Vec<u32>, BoxError> {
        let mut seen: HashSet<u32> = HashSet::new();
        let mut out = Vec::new();
        let mut stack = vec![from];
        while let Some(x) = stack.pop() {
            if live.contains(&x) || !seen.insert(x) {
                continue;
            }
            out.push(x);
            if !self.is_valid(x) {
                continue;
            }
            stack.extend(self.references_of(x).iter().copied().filter(|r| *r != x));
            if keep_outputs && self.paths[x as usize].is_derivation() {
                for o in self.raw_outputs(x)? {
                    if self.is_valid(o) {
                        stack.push(o);
                    }
                }
            }
            if keep_derivations
                && let Some(d) = self.deriver[x as usize]
                && self.is_valid(d)
            {
                stack.push(d);
            }
        }
        Ok(out)
    }

    /// Add `mark_alive(from)` to `live`; returns the added nodes.
    pub(crate) fn close(
        &mut self,
        from: u32,
        live: &mut HashSet<u32>,
        flags: (bool, bool),
    ) -> Result<Vec<u32>, BoxError> {
        let added = self.closure_outside(from, live, flags)?;
        live.extend(added.iter().copied());
        Ok(added)
    }

    /// Outputs as the store lists them, cached (unknown paths dropped:
    /// they are not registered, so not valid).
    fn raw_outputs(&mut self, id: u32) -> Result<Vec<u32>, BoxError> {
        if let Some(o) = self.outputs.get(&id) {
            return Ok(o.clone());
        }
        let p = self.paths[self.row(id)].clone();
        let o: Vec<u32> = self
            .store
            .query_derivation_outputs(&p)?
            .into_iter()
            .flatten()
            .filter_map(|o| self.index.get(&o).copied())
            .collect();
        self.outputs.insert(id, o.clone());
        Ok(o)
    }
}

/// CSR offsets and targets of sorted `(from, to)` edges over `n` nodes.
fn csr(n: usize, edges: impl Iterator<Item = (u32, u32)>) -> (Vec<u32>, Vec<u32>) {
    let mut off = vec![0u32; n + 1];
    let mut to = Vec::new();
    for (a, b) in edges {
        off[a as usize + 1] += 1;
        to.push(b);
    }
    for i in 0..n {
        off[i + 1] += off[i];
    }
    (off, to)
}

impl<S: GcStore + ?Sized> Graph for MemGraph<'_, S> {
    type Id = u32;

    fn id(&self, path: &StorePath) -> Option<u32> {
        self.index.get(path).copied()
    }

    fn path<'x>(&'x self, id: &'x u32) -> &'x StorePath {
        &self.paths[self.row(*id)]
    }

    fn valid(&mut self, id: &u32) -> Result<bool, BoxError> {
        Ok(self.is_valid(*id))
    }

    fn info(&mut self, id: &u32) -> Result<Option<NodeInfo<u32>>, BoxError> {
        if !self.is_valid(*id) {
            return Ok(None);
        }
        Ok(Some(NodeInfo {
            references: self.references_of(*id).to_vec(),
            deriver: self.deriver[self.row(*id)],
        }))
    }

    fn referrers(&mut self, id: &u32) -> Result<Vec<u32>, BoxError> {
        Ok(self
            .referrers_of(*id)
            .iter()
            .copied()
            .filter(|r| self.is_valid(*r))
            .collect())
    }

    fn outputs(&mut self, id: &u32) -> Result<Vec<u32>, BoxError> {
        if !self.is_valid(*id) {
            return Ok(Vec::new());
        }
        self.raw_outputs(*id)
    }

    fn valid_derivers(&mut self, id: &u32) -> Result<Vec<u32>, BoxError> {
        let raw = match self.derivers.get(id) {
            Some(d) => d.clone(),
            None => {
                let p = self.paths[self.row(*id)].clone();
                let d: Vec<u32> = self
                    .store
                    .query_valid_derivers(&p)?
                    .into_iter()
                    .filter_map(|d| self.index.get(&d).copied())
                    .collect();
                self.derivers.insert(*id, d.clone());
                d
            }
        };
        Ok(raw.into_iter().filter(|d| self.is_valid(*d)).collect())
    }

    fn deleted(&mut self, id: &u32) {
        let i = self.row(*id);
        self.valid[i] = false;
    }
}

impl<'a, S: GcStore + ?Sized> Run<'_, 'a, S, MemGraph<'a, S>> {
    /// Seed `alive` with `cl` of the roots that are store-dir entries, in
    /// one pass, if the symmetry conditions hold (module docs); else leave
    /// it empty, and the walk finds liveness per candidate.
    pub(crate) fn seed(&mut self, names: &[String]) -> Result<(), BoxError> {
        let g = &self.graph;
        let n = g.paths.len();
        let store_dir = self.store().store_dir().clone();
        let mut listed = vec![false; n];
        for name in names {
            let full = format!("{}/{name}", store_dir.as_str());
            if let Some(p) = maybe_parse_store_path(&store_dir, &full)
                && let Some(i) = g.id(&p)
            {
                listed[i as usize] = true;
            }
        }
        // (1) Every valid path is a store-dir entry.
        if let Some(i) = (0..n).find(|&i| g.valid[i] && !listed[i]) {
            debug!(
                "GC mark: valid '{}' is not in the store dir; walking unseeded",
                g.paths[i]
            );
            return Ok(());
        }
        let (keep_outputs, keep_derivations) = self.keep_flags();
        let mut alive: HashSet<u32> = HashSet::new();
        let mut stack: Vec<u32> = self.root_ids().filter(|r| listed[*r as usize]).collect();
        let hazard = |what: &str, p: &StorePath| {
            debug!("GC mark: {what} '{p}'; walking unseeded");
        };
        while let Some(x) = stack.pop() {
            if !alive.insert(x) {
                continue;
            }
            let g = &mut self.graph;
            if !g.is_valid(x) {
                continue;
            }
            for &r in g.references_of(x) {
                if r == x {
                    continue;
                }
                // (2) A live path referencing an invalid one.
                if !g.is_valid(r) {
                    hazard("a live path references the invalid", &g.paths[r as usize]);
                    return Ok(());
                }
                if !alive.contains(&r) {
                    stack.push(r);
                }
            }
            if keep_outputs && g.paths[x as usize].is_derivation() {
                for o in g.raw_outputs(x)? {
                    if !g.is_valid(o) || alive.contains(&o) {
                        continue;
                    }
                    // (4) The output's valid derivers must list the `.drv`.
                    if !g.valid_derivers(&o)?.contains(&x) {
                        hazard(
                            "queryValidDerivers misses its .drv for",
                            &g.paths[o as usize],
                        );
                        return Ok(());
                    }
                    stack.push(o);
                }
            }
            if keep_derivations
                && let Some(d) = g.deriver[x as usize]
                && g.is_valid(d)
                && !alive.contains(&d)
            {
                // (3) The deriver must list this output.
                if !(g.paths[d as usize].is_derivation() && g.raw_outputs(d)?.contains(&x)) {
                    hazard("its deriver does not list the output", &g.paths[x as usize]);
                    return Ok(());
                }
                stack.push(d);
            }
        }
        self.alive = alive;
        Ok(())
    }
}
