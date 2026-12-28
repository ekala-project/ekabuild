//! Narinfo lookup cache with upstream's TTLs: in memory, plus an optional
//! persistent layer.
//!
//! Upstream keeps lookups in a per-user SQLite file
//! (`nix:src/libstore/nar-info-disk-cache.cc`, `binary-cache-v*.sqlite`)
//! and an in-memory `pathInfoCache`, both expiring negative entries after
//! `narinfo-cache-negative-ttl` (1 h) and positive ones after
//! `narinfo-cache-positive-ttl` (30 d); `nix-cache-info` is kept there for
//! `narinfo-cache-meta-ttl` (7 d). Only HTTP binary caches use the disk
//! cache upstream (`HttpBinaryCacheStore`'s constructor sets `diskCache`,
//! `nix:src/libstore/http-binary-cache-store.cc`); local ones are cheap to
//! ask. [`NarInfoCache`] is the in-memory part, keyed by (cache URI, hash
//! part); [`DiskCache`] is the persistent one, ekabuild's own SQLite file
//! in its state dir, so `--stdio` sessions and a restarted daemon do not
//! ask the cache again (concerns 26, 95).

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use ekabuild_core::StoreDir;
use parking_lot::Mutex;
use rusqlite::{Connection, OptionalExtension, params};
use tracing::debug;

use crate::narinfo::NarInfo;

#[derive(Debug, Clone)]
struct Entry {
    at: Instant,
    value: Option<Arc<NarInfo>>,
}

/// The cache.
#[derive(Debug)]
pub struct NarInfoCache {
    positive_ttl: Duration,
    negative_ttl: Duration,
    max_entries: usize,
    map: Mutex<HashMap<(Arc<str>, String), Entry>>,
    disk: OnceLock<DiskCache>,
}

/// A cache lookup result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    /// Nothing usable is cached.
    Unknown,
    /// The cache recently said it doesn't have the path.
    Absent,
    /// The narinfo it had.
    Present(Arc<NarInfo>),
}

impl NarInfoCache {
    pub fn new(positive_ttl: Duration, negative_ttl: Duration, max_entries: usize) -> Self {
        Self {
            positive_ttl,
            negative_ttl,
            max_entries: max_entries.max(1),
            map: Mutex::new(HashMap::new()),
            disk: OnceLock::new(),
        }
    }

    /// Adds the persistent layer at `path` (created if missing). Once only;
    /// later calls are ignored.
    pub fn attach_disk(&self, path: &Path) -> Result<(), String> {
        if self.disk.get().is_some() {
            return Ok(());
        }
        let d = DiskCache::open(path, self.positive_ttl.max(self.negative_ttl))?;
        let _ = self.disk.set(d);
        Ok(())
    }

    /// The persistent layer, if attached.
    pub fn disk(&self) -> Option<&DiskCache> {
        self.disk.get()
    }

    /// [`Self::get`], then the persistent layer (an entry found there is
    /// kept in memory for the rest of its TTL). `store_dir` and `whence`
    /// parse a stored narinfo.
    pub fn get_persistent(
        &self,
        cache: &Arc<str>,
        hash_part: &str,
        store_dir: &StoreDir,
        whence: &str,
    ) -> Lookup {
        let hit = self.get(cache, hash_part);
        if hit != Lookup::Unknown {
            return hit;
        }
        let Some(disk) = self.disk() else {
            return Lookup::Unknown;
        };
        let Some((age, text)) =
            disk.narinfo(cache, hash_part, self.positive_ttl, self.negative_ttl)
        else {
            return Lookup::Unknown;
        };
        let value = match text {
            None => None,
            Some(t) => match NarInfo::parse(store_dir, &t, whence) {
                Ok(n) => Some(Arc::new(n)),
                Err(e) => {
                    debug!("ignoring the cached narinfo {whence} of '{cache}': {e}");
                    return Lookup::Unknown;
                }
            },
        };
        let e = Entry {
            at: Instant::now().checked_sub(age).unwrap_or_else(Instant::now),
            value: value.clone(),
        };
        self.insert_entry(cache, hash_part, e);
        match value {
            Some(v) => Lookup::Present(v),
            None => Lookup::Absent,
        }
    }

    /// [`Self::insert`], also recording it in the persistent layer (even
    /// with a zero TTL, as upstream's `upsertNarInfo`).
    pub fn insert_persistent(
        &self,
        cache: &Arc<str>,
        hash_part: &str,
        value: Option<Arc<NarInfo>>,
        store_dir: &StoreDir,
    ) {
        if let Some(disk) = self.disk() {
            disk.put_narinfo(
                cache,
                hash_part,
                value.as_deref().map(|n| to_text(n, store_dir)),
            );
        }
        self.insert(cache, hash_part, value);
    }

    fn ttl(&self, e: &Entry) -> Duration {
        if e.value.is_some() {
            self.positive_ttl
        } else {
            self.negative_ttl
        }
    }

    /// Look up `hash_part` for `cache`.
    pub fn get(&self, cache: &Arc<str>, hash_part: &str) -> Lookup {
        let map = self.map.lock();
        match map.get(&(cache.clone(), hash_part.to_owned())) {
            Some(e) if e.at.elapsed() < self.ttl(e) => match &e.value {
                Some(v) => Lookup::Present(v.clone()),
                None => Lookup::Absent,
            },
            _ => Lookup::Unknown,
        }
    }

    /// Record a lookup result. A TTL of zero disables caching that kind.
    pub fn insert(&self, cache: &Arc<str>, hash_part: &str, value: Option<Arc<NarInfo>>) {
        let e = Entry {
            at: Instant::now(),
            value,
        };
        self.insert_entry(cache, hash_part, e);
    }

    fn insert_entry(&self, cache: &Arc<str>, hash_part: &str, e: Entry) {
        if self.ttl(&e).is_zero() {
            return;
        }
        let mut map = self.map.lock();
        if map.len() >= self.max_entries {
            map.retain(|_, e| {
                e.at.elapsed()
                    < if e.value.is_some() {
                        self.positive_ttl
                    } else {
                        self.negative_ttl
                    }
            });
            if map.len() >= self.max_entries {
                // Still full of live entries: forget half of them.
                let mut n = 0;
                let keep = self.max_entries / 2;
                map.retain(|_, _| {
                    n += 1;
                    n <= keep
                });
            }
        }
        map.insert((cache.clone(), hash_part.to_owned()), e);
    }

    /// Forget everything about `cache` (e.g. `--refresh`), on disk too.
    pub fn forget_cache(&self, cache: &str) {
        self.map.lock().retain(|(c, _), _| &**c != cache);
        if let Some(d) = self.disk() {
            d.forget(cache);
        }
    }

    /// Number of entries (live or expired).
    pub fn len(&self) -> usize {
        self.map.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// A narinfo as stored on disk: upstream's serialisation plus the fields
/// it does not serialise (kept by the parser in [`NarInfo::extra`]).
fn to_text(n: &NarInfo, store_dir: &StoreDir) -> String {
    let mut t = n.to_string(store_dir);
    for (k, v) in &n.extra {
        t.push_str(&format!("{k}: {v}\n"));
    }
    t
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// How often expired rows are purged (upstream: daily, `purgeInterval`).
const PURGE_INTERVAL: i64 = 24 * 3600;

/// The persistent layer: `narinfos` (a `NULL` narinfo is a negative
/// entry) and `cache_info` (`nix-cache-info` verbatim), each with its
/// fetch time in Unix seconds. TTLs are applied when reading, with the
/// reader's settings, as upstream's `lookupNarInfo` and
/// `upToDateCacheExists` do (`timestamp > now - ttl`, so a TTL of 0 never
/// hits). Errors are logged and treated as misses: it is only a cache.
/// Several processes (the socket daemon, `--stdio` sessions) share the
/// file (WAL, short busy timeout).
#[derive(Debug)]
pub struct DiskCache {
    conn: Mutex<Connection>,
}

impl DiskCache {
    /// Open (or create) the file at `path`, purging rows older than
    /// `max_ttl` at most once a day.
    pub fn open(path: &Path, max_ttl: Duration) -> Result<Self, String> {
        let err = |e: rusqlite::Error| format!("opening '{}': {e}", path.display());
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)
                .map_err(|e| format!("creating '{}': {e}", dir.display()))?;
        }
        let conn = Connection::open(path).map_err(err)?;
        conn.busy_timeout(Duration::from_secs(1)).map_err(err)?;
        conn.pragma_update(None, "journal_mode", "wal")
            .map_err(err)?;
        conn.pragma_update(None, "synchronous", "normal")
            .map_err(err)?;
        conn.execute_batch(
            "create table if not exists narinfos (
                 uri text not null,
                 hash_part text not null,
                 narinfo text,
                 timestamp integer not null,
                 primary key (uri, hash_part)
             ) without rowid;
             create table if not exists cache_info (
                 uri text primary key not null,
                 info text not null,
                 timestamp integer not null
             );
             create table if not exists meta (
                 key text primary key not null,
                 value integer not null
             );",
        )
        .map_err(err)?;
        let d = Self {
            conn: Mutex::new(conn),
        };
        d.purge(max_ttl);
        Ok(d)
    }

    fn purge(&self, max_ttl: Duration) {
        let now = unix_now();
        let conn = self.conn.lock();
        let r = (|| -> rusqlite::Result<()> {
            let last: Option<i64> = conn
                .query_row("select value from meta where key = 'last_purge'", [], |r| {
                    r.get(0)
                })
                .optional()?;
            if last.is_some_and(|l| now - l < PURGE_INTERVAL) {
                return Ok(());
            }
            let cutoff = now.saturating_sub(max_ttl.as_secs() as i64);
            conn.execute(
                "delete from narinfos where timestamp <= ?1",
                params![cutoff],
            )?;
            conn.execute(
                "insert or replace into meta (key, value) values ('last_purge', ?1)",
                params![now],
            )?;
            Ok(())
        })();
        if let Err(e) = r {
            debug!("purging the narinfo disk cache: {e}");
        }
    }

    /// The narinfo text (`None`: known absent) for `hash_part` in `cache`
    /// and its age, if fresh under the TTLs.
    pub fn narinfo(
        &self,
        cache: &str,
        hash_part: &str,
        positive_ttl: Duration,
        negative_ttl: Duration,
    ) -> Option<(Duration, Option<String>)> {
        let now = unix_now();
        let row: Option<(Option<String>, i64)> = self
            .conn
            .lock()
            .query_row(
                "select narinfo, timestamp from narinfos where uri = ?1 and hash_part = ?2",
                params![cache, hash_part],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .unwrap_or_else(|e| {
                debug!("reading the narinfo disk cache: {e}");
                None
            });
        let (text, ts) = row?;
        let ttl = if text.is_some() {
            positive_ttl
        } else {
            negative_ttl
        };
        (ts > now.saturating_sub(ttl.as_secs() as i64)).then(|| {
            (
                Duration::from_secs(now.saturating_sub(ts).max(0) as u64),
                text,
            )
        })
    }

    /// Record a lookup (`None`: the cache does not have it).
    pub fn put_narinfo(&self, cache: &str, hash_part: &str, text: Option<String>) {
        if let Err(e) = self.conn.lock().execute(
            "insert or replace into narinfos (uri, hash_part, narinfo, timestamp) \
             values (?1, ?2, ?3, ?4)",
            params![cache, hash_part, text, unix_now()],
        ) {
            debug!("writing the narinfo disk cache: {e}");
        }
    }

    /// `cache`'s `nix-cache-info` text and age, if fetched within `ttl`.
    pub fn cache_info(&self, cache: &str, ttl: Duration) -> Option<(Duration, String)> {
        let now = unix_now();
        let (text, ts): (String, i64) = self
            .conn
            .lock()
            .query_row(
                "select info, timestamp from cache_info where uri = ?1",
                params![cache],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .unwrap_or_else(|e| {
                debug!("reading the narinfo disk cache: {e}");
                None
            })?;
        (ts > now.saturating_sub(ttl.as_secs() as i64)).then(|| {
            (
                Duration::from_secs(now.saturating_sub(ts).max(0) as u64),
                text,
            )
        })
    }

    /// Record `cache`'s `nix-cache-info`.
    pub fn put_cache_info(&self, cache: &str, text: &str) {
        if let Err(e) = self.conn.lock().execute(
            "insert or replace into cache_info (uri, info, timestamp) values (?1, ?2, ?3)",
            params![cache, text, unix_now()],
        ) {
            debug!("writing the narinfo disk cache: {e}");
        }
    }

    /// Forget everything about `cache`.
    pub fn forget(&self, cache: &str) {
        let conn = self.conn.lock();
        let r = conn
            .execute("delete from narinfos where uri = ?1", params![cache])
            .and_then(|_| conn.execute("delete from cache_info where uri = ?1", params![cache]));
        if let Err(e) = r {
            debug!("writing the narinfo disk cache: {e}");
        }
    }

    #[cfg(test)]
    fn age_all(&self, secs: i64) {
        let conn = self.conn.lock();
        let _ = conn.execute(
            "update narinfos set timestamp = timestamp - ?1",
            params![secs],
        );
        let _ = conn.execute(
            "update cache_info set timestamp = timestamp - ?1",
            params![secs],
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ni() -> Arc<NarInfo> {
        Arc::new(
            NarInfo::parse(
                &StoreDir::default(),
                "StorePath: /nix/store/n5wkd9frr45pa74if5gpz9j7mifg27fh-foo\nURL: x\n\
                 NarHash: sha256:09ymwqf5i9q7d4dm7x4pjjcqqj0qrcp5lnznbh42gfsci5hcbqqm\nNarSize: 1\n",
                "t",
            )
            .unwrap(),
        )
    }

    #[test]
    fn ttls() {
        let c: Arc<str> = Arc::from("file:///c");
        let cache = NarInfoCache::new(Duration::from_secs(60), Duration::from_millis(30), 10);
        assert_eq!(cache.get(&c, "a"), Lookup::Unknown);
        cache.insert(&c, "a", None);
        cache.insert(&c, "b", Some(ni()));
        assert_eq!(cache.get(&c, "a"), Lookup::Absent);
        assert!(matches!(cache.get(&c, "b"), Lookup::Present(_)));
        assert_eq!(cache.get(&Arc::from("other"), "b"), Lookup::Unknown);
        std::thread::sleep(Duration::from_millis(40));
        assert_eq!(cache.get(&c, "a"), Lookup::Unknown);
        assert!(matches!(cache.get(&c, "b"), Lookup::Present(_)));
        cache.forget_cache("file:///c");
        assert!(cache.is_empty());

        let off = NarInfoCache::new(Duration::ZERO, Duration::ZERO, 10);
        off.insert(&c, "a", None);
        assert!(off.is_empty());
    }

    #[test]
    fn disk_layer() {
        let t = tempfile::tempdir().unwrap();
        let path = t.path().join("state/narinfo-cache-v1.sqlite");
        let sd = StoreDir::default();
        let c: Arc<str> = Arc::from("https://c");
        let hp = "n5wkd9frr45pa74if5gpz9j7mifg27fh";
        let mut n = (*ni()).clone();
        n.extra.push(("CASRoot".into(), "blake3-x".into()));
        let n = Arc::new(n);
        {
            let cache = NarInfoCache::new(Duration::from_secs(60), Duration::from_secs(60), 10);
            cache.attach_disk(&path).unwrap();
            cache.insert_persistent(&c, hp, Some(n.clone()), &sd);
            cache.insert_persistent(&c, "absent", None, &sd);
            cache
                .disk()
                .unwrap()
                .put_cache_info(&c, "StoreDir: /nix/store\n");
        }
        // Another process: memory empty, disk answers.
        let cache = NarInfoCache::new(Duration::from_secs(60), Duration::from_secs(60), 10);
        assert_eq!(cache.get_persistent(&c, hp, &sd, "x"), Lookup::Unknown);
        cache.attach_disk(&path).unwrap();
        assert_eq!(
            cache.get_persistent(&c, hp, &sd, "x"),
            Lookup::Present(n.clone())
        );
        assert_eq!(
            cache.get(&c, hp),
            Lookup::Present(n.clone()),
            "now in memory"
        );
        assert_eq!(cache.get_persistent(&c, "absent", &sd, "x"), Lookup::Absent);
        assert_eq!(cache.get_persistent(&c, "other", &sd, "x"), Lookup::Unknown);
        let disk = cache.disk().unwrap();
        assert_eq!(
            disk.cache_info(&c, Duration::from_secs(60)).map(|(_, t)| t),
            Some("StoreDir: /nix/store\n".to_owned())
        );
        // A TTL of 0 never hits (upstream: `timestamp > now - ttl`).
        assert!(disk.cache_info(&c, Duration::ZERO).is_none());
        assert!(
            disk.narinfo(&c, hp, Duration::ZERO, Duration::ZERO)
                .is_none()
        );
        // Expiry by TTL, per kind.
        disk.age_all(120);
        let fresh = NarInfoCache::new(Duration::from_secs(3600), Duration::from_secs(60), 10);
        fresh.attach_disk(&path).unwrap();
        assert!(matches!(
            fresh.get_persistent(&c, hp, &sd, "x"),
            Lookup::Present(_)
        ));
        assert_eq!(
            fresh.get_persistent(&c, "absent", &sd, "x"),
            Lookup::Unknown
        );
        // Forgetting a cache clears its rows.
        fresh.forget_cache(&c);
        assert!(
            fresh
                .disk()
                .unwrap()
                .narinfo(&c, hp, Duration::MAX, Duration::MAX)
                .is_none()
        );
        assert!(
            fresh
                .disk()
                .unwrap()
                .cache_info(&c, Duration::MAX)
                .is_none()
        );
    }

    #[test]
    fn bounded() {
        let c: Arc<str> = Arc::from("c");
        let cache = NarInfoCache::new(Duration::from_secs(60), Duration::from_secs(60), 4);
        for i in 0..100 {
            cache.insert(&c, &i.to_string(), None);
            assert!(cache.len() <= 4);
        }
    }
}
