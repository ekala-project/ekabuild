//! In-memory narinfo lookup cache with upstream's TTLs.
//!
//! Upstream keeps lookups in a per-user SQLite file
//! (`nix:src/libstore/nar-info-disk-cache.cc`) and an in-memory
//! `pathInfoCache`, both expiring negative entries after
//! `narinfo-cache-negative-ttl` (1 h) and positive ones after
//! `narinfo-cache-positive-ttl` (30 d). This cache is the in-memory part,
//! keyed by (cache URI, hash part). A daemon is long-lived, so the disk
//! layer is optional and not implemented yet.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;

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
        }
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

    /// Forget everything about `cache` (e.g. `--refresh`).
    pub fn forget_cache(&self, cache: &str) {
        self.map.lock().retain(|(c, _), _| &**c != cache);
    }

    /// Number of entries (live or expired).
    pub fn len(&self) -> usize {
        self.map.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ekabuild_core::StoreDir;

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
    fn bounded() {
        let c: Arc<str> = Arc::from("c");
        let cache = NarInfoCache::new(Duration::from_secs(60), Duration::from_secs(60), 4);
        for i in 0..100 {
            cache.insert(&c, &i.to_string(), None);
            assert!(cache.len() <= 4);
        }
    }
}
