//! Substitution from stores (`ssh-ng://`, `daemon`, …) through a
//! [`StoreConnector`], with an in-memory store standing in for the remote
//! (concern 248).

#![allow(clippy::unwrap_used)]

mod common;

use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use common::*;
use ekabuild_core::{StoreDir, StorePath, UnkeyedValidPathInfo, ValidPathInfo};
use ekabuild_subst::signing::sign;
use ekabuild_subst::{
    StoreConnector, StoreSource, StoreSourceError, SubstShared, SubstituteOutcome, Substituter,
};
use futures::future::BoxFuture;
use parking_lot::Mutex;
use tokio::sync::mpsc;

/// A store in memory.
#[derive(Debug, Default)]
struct MemStore {
    paths: HashMap<StorePath, (UnkeyedValidPathInfo, Vec<u8>)>,
    nars: AtomicUsize,
    /// Fail every operation as unreachable.
    down: bool,
}

impl MemStore {
    fn add(&mut self, info: ValidPathInfo, nar: Vec<u8>) {
        self.paths.insert(info.path, (info.info, nar));
    }
}

impl StoreSource for MemStore {
    fn query_path_info<'a>(
        &'a self,
        path: &'a StorePath,
    ) -> BoxFuture<'a, Result<Option<UnkeyedValidPathInfo>, StoreSourceError>> {
        Box::pin(async move {
            if self.down {
                return Err(StoreSourceError::connect("cannot open connection"));
            }
            Ok(self.paths.get(path).map(|(i, _)| i.clone()))
        })
    }

    fn nar_from_path<'a>(
        &'a self,
        path: &'a StorePath,
        tx: &'a mpsc::Sender<io::Result<Bytes>>,
    ) -> BoxFuture<'a, Result<u64, StoreSourceError>> {
        Box::pin(async move {
            self.nars.fetch_add(1, Ordering::Relaxed);
            let (_, nar) = self
                .paths
                .get(path)
                .ok_or_else(|| StoreSourceError::op("path is not valid"))?;
            for c in nar.chunks(7) {
                tx.send(Ok(Bytes::copy_from_slice(c)))
                    .await
                    .map_err(|_| StoreSourceError::op("cancelled"))?;
            }
            Ok(nar.len() as u64)
        })
    }
}

/// Opens the stores in its map; records what it was asked for.
#[derive(Debug, Default)]
struct Connector {
    stores: HashMap<String, Arc<MemStore>>,
    opened: Mutex<Vec<(String, String)>>,
}

impl StoreConnector for Connector {
    fn open(&self, uri: &str, store_dir: &StoreDir) -> Result<Arc<dyn StoreSource>, String> {
        self.opened
            .lock()
            .push((uri.to_owned(), store_dir.as_str().to_owned()));
        self.stores
            .get(uri)
            .cloned()
            .map(|s| s as Arc<dyn StoreSource>)
            .ok_or_else(|| format!("no store '{uri}'"))
    }
}

fn substituter(uris: &[&str], conn: Arc<Connector>) -> Substituter {
    let c = config(uris.iter().map(|u| (*u).to_owned()).collect());
    let mut shared = SubstShared::new(&c).unwrap();
    shared.set_store_connector(conn);
    Substituter::new_shared(&c, &shared)
}

/// `dep` and `top` (referring to `dep` and itself), signed or not.
fn closure(signed: bool) -> (MemStore, StorePath, StorePath) {
    let (dep, top) = (path(1, "dep"), path(2, "top"));
    let nar_dep = nar_file(b"dependency");
    let nar_top = nar_dir(&[("bin", b"binary"), ("x", b"x")]);
    let mut i_dep = info_for(&dep, &nar_dep, &[]);
    let mut i_top = info_for(&top, &nar_top, &[&dep, &top]);
    if signed {
        sign(&dir(), &mut i_dep, &key()).unwrap();
        sign(&dir(), &mut i_top, &key()).unwrap();
    }
    let mut s = MemStore::default();
    s.add(i_dep, nar_dep);
    s.add(i_top, nar_top);
    (s, dep, top)
}

#[tokio::test(flavor = "multi_thread")]
async fn signed_closure_from_a_store() {
    let (store, dep, top) = closure(true);
    let store = Arc::new(store);
    let conn = Arc::new(Connector {
        stores: HashMap::from([(
            "ssh-ng://host?remote-store=/r".to_owned(),
            Arc::clone(&store),
        )]),
        ..Connector::default()
    });
    let sub = substituter(
        &["ssh-ng://host?priority=5&remote-store=/r"],
        Arc::clone(&conn),
    );
    assert_eq!(sub.caches()[0].uri(), "ssh-ng://host");
    assert!(sub.caches()[0].is_store());
    let sink = MemSink::default();
    let out = sub.substitute(&top, sink.arc()).await.unwrap();
    let SubstituteOutcome::Substituted(s) = out else {
        panic!("not substituted");
    };
    assert_eq!(s.cache, "ssh-ng://host");
    assert!(sink.has(&dep) && sink.has(&top));
    assert_eq!(store.nars.load(Ordering::Relaxed), 2);
    // Opened once, with the store's parameters only and our store dir.
    assert_eq!(
        *conn.opened.lock(),
        vec![(
            "ssh-ng://host?remote-store=/r".to_owned(),
            dir().as_str().to_owned()
        )]
    );
    // Priority and want-mass-query: the URI's, else `StoreConfig`'s.
    assert_eq!(sub.active_caches().await[0].priority(), 5);
    assert!(!sub.caches()[0].want_mass_query());
    // Queries see the path info.
    let infos = sub.query_path_infos([top.clone()]).await.unwrap();
    assert_eq!(infos[&top].references.len(), 2);
    assert_eq!(infos[&top].download_size, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn unsigned_paths_need_a_trusted_store() {
    let (store, dep, top) = closure(false);
    let store = Arc::new(store);
    let conn = Arc::new(Connector {
        stores: HashMap::from([("daemon".to_owned(), Arc::clone(&store))]),
        ..Connector::default()
    });
    let sub = substituter(&["daemon"], Arc::clone(&conn));
    let sink = MemSink::default();
    let e = sub.substitute(&top, sink.arc()).await.unwrap_err();
    assert!(e.is_no_substituters(), "{e}");
    assert_eq!(store.nars.load(Ordering::Relaxed), 0);

    let sub = substituter(&["daemon?trusted=1"], conn);
    sub.substitute(&top, sink.arc()).await.unwrap();
    assert!(sink.has(&dep) && sink.has(&top));
}

#[tokio::test(flavor = "multi_thread")]
async fn without_a_connector_stores_are_skipped() {
    let tmp = tempfile::tempdir().unwrap();
    let sub = Substituter::new(&config(vec![
        "ssh-ng://host".to_owned(),
        "/other/root".to_owned(),
        file_uri(tmp.path()),
    ]))
    .unwrap();
    assert_eq!(sub.caches().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn unreachable_store_fails_the_substitution() {
    let (mut store, _, top) = closure(true);
    store.down = true;
    let conn = Arc::new(Connector {
        stores: HashMap::from([("unix:///s".to_owned(), Arc::new(store))]),
        ..Connector::default()
    });
    let sub = substituter(&["unix:///s"], conn);
    let e = sub
        .substitute(&top, MemSink::default().arc())
        .await
        .unwrap_err();
    assert!(e.to_string().contains("cannot open connection"), "{e}");
}
