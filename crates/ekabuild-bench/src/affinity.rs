//! `ekabuild-placesim affinity`: the M6c chunk-affinity experiment (E4,
//! `docs/m6-design.md` §1.2, §5, §9.4 "W5 bump") on real data, offline.
//!
//! **Data.** Two generations of the M4 channel fixture (an ekacas cache of
//! `ekabuild push`ed manifests, `conformance/bench/update-delta`): the old
//! closure (e.g. R-7d) and the new one (R0, a glibc mass rebuild: nearly
//! every path has a new hash). Each manifest gives the path's references,
//! NAR size and every object of its tree (directories, blob indexes,
//! chunks) with its stored (compressed) record size from the layout.
//!
//! **Fleet.** Three ekabuildd peers A, B, C (same speed and slots); A holds
//! the whole old closure (CAS and paths), B and C are empty; home holds the
//! new closure and does not build (`max-jobs = 0`). One shared home link
//! (FIFO) carries every staging.
//!
//! **Jobs.** `jobs` short builds (`run` seconds, known estimate), each
//! needing the closure of a random path of the new generation that the old
//! one lacks. Placement uses the real cost function and selection rule
//! (`ekabuild_sched::place::{cost, choose}`), list-scheduled: at every
//! event each waiting job is placed again; it starts when its chosen
//! executor has a free slot. Inventories (paths and CAS) are updated
//! optimistically at placement; `ρ(e)` is learnt when a staging ends.
//!
//! **Policies.**
//! - `path` (M5): `narSize × (1 − ρ(e))` over the missing paths;
//! - `sample` (M6c, what the daemon does): the chunk-sample estimate
//!   (k = 64) for the missing paths, `ρ` below 32 samples, under Decision
//!   35's rule (`choose_guarded`): the chunk-level choice is taken only
//!   when it agrees with the path-level one or ships clearly fewer bytes;
//! - `sample-raw`: the chunk-level costs alone (M6c before that rule);
//! - `exact`: the exact missing CAS bytes (an oracle), under the same rule;
//! - `only-A`: every job on A (the lower bound on bytes, for reference).
//!
//! **Measured:** the bytes actually shipped (stored sizes of the objects
//! the chosen executor lacks at staging), and the makespan.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use clap::Args;
use ekabuild_sched::executor::ExecutorId;
use ekabuild_sched::place::{
    ChunkSample, CostInput, Ewma, ExecStats, PlaceConfig, SAMPLE_K, Scored, choose, choose_guarded,
    cost, estimate_missing,
};
use ekacas::{Node, ObjectKind, PathManifest, SAMPLE_DIVISOR};

/// Arguments of `affinity`.
#[derive(Debug, Args)]
pub(crate) struct AffinityArgs {
    /// The channel fixture cache (with `cas/v1/m/*.ekm`).
    #[arg(long)]
    pub(crate) cache: PathBuf,
    /// Store paths of the old generation (held by A), one per line.
    #[arg(long)]
    pub(crate) old: PathBuf,
    /// Store paths of the new generation (held by home), one per line.
    #[arg(long)]
    pub(crate) new: PathBuf,
    #[arg(long, default_value_t = 50)]
    pub(crate) jobs: usize,
    /// Run time of a job, seconds (`sleep 5`).
    #[arg(long, default_value_t = 5.0)]
    pub(crate) run: f64,
    #[arg(long, default_value_t = 4)]
    pub(crate) slots: u32,
    /// Home link, Mbit/s.
    #[arg(long, default_value_t = 100.0)]
    pub(crate) mbit: f64,
    /// Seeds (job selections) to run.
    #[arg(long, default_value_t = 5)]
    pub(crate) seeds: u64,
}

/// One object of the universe.
struct Obj {
    stored: u64,
    sampled: bool,
    key: [u8; 32],
}

struct PathData {
    nar: u64,
    refs: Vec<usize>,
    objs: Vec<u32>,
}

/// The paths of both generations and their objects.
pub(crate) struct Universe {
    names: Vec<String>,
    paths: Vec<PathData>,
    objs: Vec<Obj>,
}

fn hash_part(p: &str) -> &str {
    let base = p.rsplit('/').next().unwrap_or(p);
    base.split('-').next().unwrap_or(base)
}

impl Universe {
    /// Load the manifests of `lists`' paths from `cache`.
    pub(crate) fn load(cache: &Path, lists: &[Vec<String>]) -> Result<Self, String> {
        let mut u = Universe {
            names: Vec::new(),
            paths: Vec::new(),
            objs: Vec::new(),
        };
        let mut index: HashMap<String, usize> = HashMap::new();
        let mut obj_index: HashMap<(u8, [u8; 32]), u32> = HashMap::new();
        let mut refs: Vec<Vec<String>> = Vec::new();
        for list in lists {
            for p in list {
                if index.contains_key(p) {
                    continue;
                }
                let file = cache.join("cas/v1/m").join(format!("{}.ekm", hash_part(p)));
                let bytes = match std::fs::read(&file) {
                    Ok(b) => b,
                    Err(e) => {
                        eprintln!("affinity: skipping {p}: {}: {e}", file.display());
                        continue;
                    }
                };
                let m = PathManifest::decode(&bytes).map_err(|e| format!("{p}: {e}"))?;
                let mut objs = Vec::new();
                let mut intern = |kind: ObjectKind, d: [u8; 32], raw: u64| {
                    let k = (kind as u8, d);
                    let next = u32::try_from(u.objs.len()).unwrap_or(u32::MAX);
                    let i = *obj_index.entry(k).or_insert_with(|| {
                        let stored = m
                            .layout
                            .get(kind, ekacas::Digest::from_bytes(d))
                            .map_or(raw, |l| u64::from(l.record_len));
                        u.objs.push(Obj {
                            stored,
                            sampled: kind == ObjectKind::Chunk
                                && ekacas::Digest::from_bytes(d).is_sampled(SAMPLE_DIVISOR),
                            key: d,
                        });
                        next
                    });
                    objs.push(i);
                };
                let dirs: HashMap<_, _> = m
                    .tree
                    .directories()
                    .iter()
                    .map(|d| (d.digest(), d))
                    .collect();
                let mut stack = vec![m.statement.root.clone()];
                while let Some(n) = stack.pop() {
                    match n {
                        Node::Symlink { .. } => {}
                        Node::Directory { digest, .. } => {
                            intern(ObjectKind::Directory, *digest.as_bytes(), 0);
                            let d = dirs
                                .get(&digest)
                                .ok_or_else(|| format!("{p}: no directory {digest}"))?;
                            stack.extend(d.iter().map(|(_, n)| n.clone()));
                        }
                        Node::File { digest, size, .. } => {
                            match m.tree.blob_indexes().get(&digest) {
                                None => intern(ObjectKind::Chunk, *digest.as_bytes(), size),
                                Some(b) => {
                                    intern(ObjectKind::BlobIndex, *digest.as_bytes(), 0);
                                    for c in b.chunks() {
                                        intern(
                                            ObjectKind::Chunk,
                                            *c.digest.as_bytes(),
                                            u64::from(c.len),
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
                objs.sort_unstable();
                objs.dedup();
                index.insert(p.clone(), u.paths.len());
                u.names.push(p.clone());
                refs.push(m.statement.references.iter().cloned().collect());
                u.paths.push(PathData {
                    nar: m.statement.nar_size,
                    refs: Vec::new(),
                    objs,
                });
            }
        }
        for (i, r) in refs.into_iter().enumerate() {
            u.paths[i].refs = r.iter().filter_map(|r| index.get(r).copied()).collect();
        }
        Ok(u)
    }

    fn id(&self, p: &str) -> Option<usize> {
        self.names.iter().position(|n| n == p)
    }

    /// The closure of `p` (itself included), sorted.
    fn closure(&self, p: usize) -> Vec<usize> {
        let mut seen = vec![false; self.paths.len()];
        let mut stack = vec![p];
        let mut out = Vec::new();
        while let Some(q) = stack.pop() {
            if std::mem::replace(&mut seen[q], true) {
                continue;
            }
            out.push(q);
            stack.extend(self.paths[q].refs.iter().copied());
        }
        out.sort_unstable();
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Policy {
    Path,
    /// What the daemon does: chunk-level, guarded by path-level
    /// (`choose_guarded`).
    Sample,
    /// M6c before the guard: chunk-level costs alone.
    SampleRaw,
    /// The exact missing CAS bytes (an oracle), guarded as `Sample`.
    Exact,
    /// Every job on A (the old generation's holder), whatever the wait:
    /// the lower bound on bytes, for reference.
    OnlyA,
}

/// What a run produced.
#[derive(Debug, Clone, Default)]
pub(crate) struct Outcome {
    pub(crate) bytes: u64,
    pub(crate) makespan: f64,
    pub(crate) per_exec: [usize; 3],
    /// Decisions that used the sample estimate.
    pub(crate) sampled_decisions: usize,
    /// Decisions where the guard kept the path-level choice against the
    /// chunk-level one.
    pub(crate) overruled: usize,
    /// Mean |estimate − exact| / exact over sample-estimated decisions
    /// with exact > 0.
    pub(crate) est_error: f64,
    /// The error bound (Decision 35): every usable estimate of every
    /// candidate with at least 16 sampled missing chunks (`m`), as
    /// `|estimate − exact| / exact` in units of `σ = √(1.36 / m)`, the
    /// bound of the estimator's property test (`ekabuild-sched`
    /// `estimate_error_is_bounded`, which requires < 6σ).
    pub(crate) bound_checked: usize,
    pub(crate) beyond_3_sigma: usize,
    pub(crate) beyond_6_sigma: usize,
    pub(crate) max_sigmas: f64,
}

struct Machine {
    cas: Vec<bool>,
    paths: Vec<bool>,
    rho: Ewma,
    running: Vec<f64>,
}

/// SplitMix64.
fn mix(x: u64) -> u64 {
    let mut z = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Run `jobs` (input closures) on the fleet with `policy`; A starts with
/// `old` (paths and their objects).
pub(crate) fn simulate(
    u: &Universe,
    old: &[usize],
    jobs: &[Vec<usize>],
    policy: Policy,
    a: &AffinityArgs,
) -> Outcome {
    let cfg = PlaceConfig::default();
    let bw = a.mbit * 1e6 / 8.0;
    let mut ms: Vec<Machine> = (0..3)
        .map(|_| Machine {
            cas: vec![false; u.objs.len()],
            paths: vec![false; u.paths.len()],
            rho: Ewma::new(0.0, 0.2),
            running: Vec::new(),
        })
        .collect();
    for &p in old {
        ms[0].paths[p] = true;
        for &o in &u.paths[p].objs {
            ms[0].cas[o as usize] = true;
        }
    }
    let ids: Vec<ExecutorId> = ["A", "B", "C"]
        .iter()
        .map(|n| ExecutorId((*n).into()))
        .collect();
    let sampled_idx: HashMap<[u8; 32], usize> = u
        .objs
        .iter()
        .enumerate()
        .filter(|(_, o)| o.sampled)
        .map(|(i, o)| (o.key, i))
        .collect();
    let mut out = Outcome::default();
    let mut err_sum = 0.0;
    let mut err_n = 0usize;
    let mut pending: Vec<usize> = (0..jobs.len()).collect();
    let mut rho_updates: Vec<(f64, usize, f64)> = Vec::new();
    let mut t = 0.0f64;
    let mut link_free = 0.0f64;
    let mut seq = 0u64;
    loop {
        let mut ahead = [0.0f64; 3];
        let mut still = Vec::new();
        for &j in &pending {
            seq += 1;
            let closure = &jobs[j];
            let total: usize = out.per_exec.iter().sum();
            let mut scored = Vec::new();
            let mut sampled_here = [false; 3];
            let mut exacts = [0u64; 3];
            let mut ests = [0f64; 3];
            let mut bytes = [None; 3];
            let mut path_scored = Vec::new();
            for (e, m) in ms.iter().enumerate() {
                let missing: Vec<usize> =
                    closure.iter().copied().filter(|&p| !m.paths[p]).collect();
                let nar: u64 = missing.iter().map(|&p| u.paths[p].nar).sum();
                let mut exact = 0u64;
                let mut seen = std::collections::HashSet::new();
                let mut needed: Vec<ChunkSample> = Vec::new();
                for &p in &missing {
                    for &o in &u.paths[p].objs {
                        if seen.insert(o) {
                            let ob = &u.objs[o as usize];
                            if !m.cas[o as usize] {
                                exact += ob.stored;
                            }
                            if ob.sampled {
                                needed.push(ChunkSample {
                                    key: ob.key,
                                    stored_len: ob.stored,
                                });
                            }
                        }
                    }
                }
                exacts[e] = exact;
                // `e`'s chunk sample: the sampled chunks of its CAS.
                let est = estimate_missing(
                    &needed,
                    |k| sampled_idx.get(k).is_some_and(|&o| m.cas[o]),
                    SAMPLE_K,
                );
                if policy == Policy::Sample && est.usable() && est.missing >= 16 && exact > 0 {
                    let rel = (est.missing_bytes - exact as f64).abs() / exact as f64;
                    let z = rel / (1.36 / est.missing as f64).sqrt();
                    out.bound_checked += 1;
                    out.beyond_3_sigma += usize::from(z > 3.0);
                    out.beyond_6_sigma += usize::from(z > 6.0);
                    out.max_sigmas = out.max_sigmas.max(z);
                }
                // The path-level (M5) input, and the chunk-level one the
                // policy sees; `bytes` is the latter's estimate of what is
                // sent.
                let path_level = (nar as f64, None, m.rho.get());
                let (missing_bytes, cas, dedup) = match policy {
                    Policy::Path => path_level,
                    Policy::Sample | Policy::SampleRaw if est.usable() => {
                        sampled_here[e] = true;
                        ests[e] = est.missing_bytes;
                        (0.0, Some(est.missing_bytes), 0.0)
                    }
                    Policy::Sample | Policy::SampleRaw => path_level,
                    Policy::Exact | Policy::OnlyA => (0.0, Some(exact as f64), 0.0),
                };
                bytes[e] = cas;
                let free = (m.running.len() as u32) < a.slots;
                let earliest = m.running.iter().copied().fold(f64::INFINITY, f64::min);
                let input = |(missing_bytes, cas, dedup): (f64, Option<f64>, f64)| CostInput {
                    free_slot: free,
                    earliest_end: if free { 0.0 } else { earliest - t },
                    queued_work: ahead[e],
                    slots: a.slots,
                    missing_paths: missing.len() as f64,
                    missing_bytes,
                    peer_secs: 0.0,
                    subst_bytes: 0.0,
                    load_wait: 0.0,
                    load_stall: 0.0,
                    missing_cas_bytes: cas,
                    stats: ExecStats {
                        dedup,
                        bw_in: bw,
                        ..ExecStats::default()
                    },
                    est: a.run,
                    speed: 1.0,
                    crowding: 1.0,
                    copy_back_bytes: 0.0,
                    p_success: 1.0,
                    share: if total == 0 {
                        0.0
                    } else {
                        out.per_exec[e] as f64 / total as f64
                    },
                    n_eligible: 3,
                };
                let free_slots = a.slots.saturating_sub(m.running.len() as u32);
                path_scored.push(Scored {
                    exec: ids[e].clone(),
                    cost: cost(&input(path_level), &cfg),
                    free_slots,
                });
                scored.push(Scored {
                    exec: ids[e].clone(),
                    cost: cost(&input((missing_bytes, cas, dedup)), &cfg),
                    free_slots,
                });
            }
            let c = match policy {
                Policy::Sample | Policy::Exact => {
                    choose_guarded(&path_scored, &scored, &bytes, &cfg, seq, false).map(
                        |(c, chunk)| {
                            out.overruled += usize::from(!chunk);
                            c
                        },
                    )
                }
                _ => choose(&scored, &cfg, seq),
            };
            let Some(c) = c else {
                still.push(j);
                continue;
            };
            let e = if policy == Policy::OnlyA { 0 } else { c.chosen };
            if (ms[e].running.len() as u32) >= a.slots {
                ahead[e] += a.run;
                still.push(j);
                continue;
            }
            // Start: stage what e lacks, then run.
            let m = &mut ms[e];
            let mut sent = 0u64;
            let mut nar = 0u64;
            for &p in closure {
                if m.paths[p] {
                    continue;
                }
                m.paths[p] = true;
                nar += u.paths[p].nar;
                for &o in &u.paths[p].objs {
                    if !std::mem::replace(&mut m.cas[o as usize], true) {
                        sent += u.objs[o as usize].stored;
                    }
                }
            }
            debug_assert_eq!(sent, exacts[e]);
            if sampled_here[e] {
                out.sampled_decisions += 1;
                if exacts[e] > 0 {
                    err_sum += (ests[e] - exacts[e] as f64).abs() / exacts[e] as f64;
                    err_n += 1;
                }
            }
            out.bytes += sent;
            out.per_exec[e] += 1;
            let start = t.max(link_free);
            link_free = start + sent as f64 / bw;
            let staged = if sent > 0 { link_free } else { t };
            if nar > 0 {
                rho_updates.push((staged, e, 1.0 - (sent as f64 / nar as f64).min(1.0)));
            }
            let end = staged + a.run;
            m.running.push(end);
            out.makespan = out.makespan.max(end);
        }
        pending = still;
        let next_run = ms
            .iter()
            .flat_map(|m| m.running.iter().copied())
            .fold(f64::INFINITY, f64::min);
        let next_rho = rho_updates
            .iter()
            .map(|r| r.0)
            .fold(f64::INFINITY, f64::min);
        let next = next_run.min(next_rho);
        if !next.is_finite() {
            break;
        }
        t = next;
        for m in &mut ms {
            m.running.retain(|&end| end > t);
        }
        rho_updates.retain(|&(at, e, r)| {
            if at <= t {
                ms[e].rho.update(r);
                false
            } else {
                true
            }
        });
        if pending.is_empty() && ms.iter().all(|m| m.running.is_empty()) {
            break;
        }
    }
    out.est_error = if err_n > 0 {
        err_sum / err_n as f64
    } else {
        0.0
    };
    out
}

fn read_list(p: &Path) -> Result<Vec<String>, String> {
    let s = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
    Ok(s.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect())
}

/// The `affinity` subcommand.
pub(crate) fn run(a: &AffinityArgs) -> Result<(), String> {
    let old_l = read_list(&a.old)?;
    let new_l = read_list(&a.new)?;
    let u = Universe::load(&a.cache, &[old_l.clone(), new_l.clone()])?;
    let old: Vec<usize> = old_l.iter().filter_map(|p| u.id(p)).collect();
    let old_set: std::collections::HashSet<usize> = old.iter().copied().collect();
    let fresh: Vec<usize> = new_l
        .iter()
        .filter_map(|p| u.id(p))
        .filter(|p| !old_set.contains(p))
        .collect();
    let stored: u64 = u.objs.iter().map(|o| o.stored).sum();
    let sampled = u.objs.iter().filter(|o| o.sampled).count();
    println!(
        "universe: {} paths ({} old, {} new-only), {} objects ({:.0} MiB stored), {} sampled chunks",
        u.paths.len(),
        old.len(),
        fresh.len(),
        u.objs.len(),
        stored as f64 / (1 << 20) as f64,
        sampled
    );
    if fresh.is_empty() {
        return Err("no new paths".into());
    }
    {
        // How much of the new generation A (the old one) already holds.
        let mut on_a = vec![false; u.objs.len()];
        for &p in &old {
            for &o in &u.paths[p].objs {
                on_a[o as usize] = true;
            }
        }
        let mut seen = vec![false; u.objs.len()];
        let (mut all, mut miss) = (0u64, 0u64);
        for p in new_l.iter().filter_map(|p| u.id(p)) {
            for &o in &u.paths[p].objs {
                if !std::mem::replace(&mut seen[o as usize], true) {
                    all += u.objs[o as usize].stored;
                    if !on_a[o as usize] {
                        miss += u.objs[o as usize].stored;
                    }
                }
            }
        }
        println!(
            "new generation: {:.0} MiB stored, of which A lacks {:.0} MiB ({:.1}%)",
            all as f64 / (1 << 20) as f64,
            miss as f64 / (1 << 20) as f64,
            100.0 * miss as f64 / all.max(1) as f64
        );
    }
    println!(
        "| seed | policy | MiB shipped | makespan s | jobs A/B/C | sample decisions | overruled | mean est err | estimates checked / > 3σ / > 6σ (max) |"
    );
    println!("|---|---|---|---|---|---|---|---|---|");
    // (path bytes, sample bytes, path makespan, sample makespan)
    let mut per_seed: Vec<(u64, u64, f64, f64)> = Vec::new();
    let mut bound = (0usize, 0usize, 0usize, 0f64);
    let mut totals: HashMap<&str, (u64, f64)> = HashMap::new();
    for seed in 0..a.seeds {
        let jobs: Vec<Vec<usize>> = (0..a.jobs as u64)
            .map(|i| {
                let k =
                    usize::try_from(mix(seed * 1_000_003 + i) % fresh.len() as u64).unwrap_or(0);
                u.closure(fresh[k])
            })
            .collect();
        for (name, p) in [
            ("path", Policy::Path),
            ("sample", Policy::Sample),
            ("sample-raw", Policy::SampleRaw),
            ("exact", Policy::Exact),
            ("only-A", Policy::OnlyA),
        ] {
            let o = simulate(&u, &old, &jobs, p, a);
            let t = totals.entry(name).or_default();
            t.0 += o.bytes;
            t.1 += o.makespan;
            match p {
                Policy::Path => per_seed.push((o.bytes, 0, o.makespan, 0.0)),
                Policy::Sample => {
                    if let Some(s) = per_seed.last_mut() {
                        s.1 = o.bytes;
                        s.3 = o.makespan;
                    }
                    bound.0 += o.bound_checked;
                    bound.1 += o.beyond_3_sigma;
                    bound.2 += o.beyond_6_sigma;
                    bound.3 = bound.3.max(o.max_sigmas);
                }
                _ => {}
            }
            let checked = if p == Policy::Sample {
                format!(
                    "{} / {} / {} ({:.1}σ)",
                    o.bound_checked, o.beyond_3_sigma, o.beyond_6_sigma, o.max_sigmas
                )
            } else {
                "-".to_owned()
            };
            println!(
                "| {seed} | {name} | {:.1} | {:.1} | {}/{}/{} | {} | {} | {:.1}% | {checked} |",
                o.bytes as f64 / (1 << 20) as f64,
                o.makespan,
                o.per_exec[0],
                o.per_exec[1],
                o.per_exec[2],
                o.sampled_decisions,
                o.overruled,
                o.est_error * 100.0
            );
        }
    }
    let (pb, pm) = totals.get("path").copied().unwrap_or_default();
    let (sb, sm) = totals.get("sample").copied().unwrap_or_default();
    let n = a.seeds.max(1) as f64;
    println!(
        "E4: path {:.1} MiB / sample {:.1} MiB = {:.2}x fewer bytes (target >= 2x); \
         makespan {:.1} s vs {:.1} s",
        pb as f64 / n / (1 << 20) as f64,
        sb as f64 / n / (1 << 20) as f64,
        pb as f64 / (sb.max(1)) as f64,
        pm / n,
        sm / n
    );
    // Decision 35's E4: chunk-level never ships more than path-level,
    // and the estimator stays within its error bound.
    let more: Vec<f64> = per_seed
        .iter()
        .filter(|(p, s, ..)| s > p)
        .map(|(p, s, ..)| (*s as f64 / (*p).max(1) as f64 - 1.0) * 100.0)
        .collect();
    let slower = per_seed
        .iter()
        .map(|(.., pm, sm)| (sm / pm.max(f64::MIN_POSITIVE) - 1.0) * 100.0)
        .fold(f64::NEG_INFINITY, f64::max);
    println!(
        "E4 (Decision 35): sample ships more bytes than path on {} of {} seeds{}; \
         worst makespan change {:+.1}%; \
         estimator: {} estimates checked, {} beyond 3σ, {} beyond 6σ (max {:.1}σ)",
        more.len(),
        per_seed.len(),
        if more.is_empty() {
            String::new()
        } else {
            format!(
                " (by up to {:.1}%)",
                more.iter().copied().fold(0.0f64, f64::max)
            )
        },
        slower,
        bound.0,
        bound.1,
        bound.2,
        bound.3
    );
    Ok(())
}
