//! Determinate Nix's negotiated worker-protocol features (Decision 42 (i);
//! `research/upstream/determinate-nix.md` §2.1): `provenance`,
//! `versionedAddToStoreMultiple`, `open-telemetry`, `named-activities` and
//! `stringly-results`, served by `serve_connection` to a raw client.
//!
//! The client's bytes and the expected replies are written out by hand from
//! the research notes' description of each feature (the field order and
//! where each extra string goes), with only the primitive encodings (`u64`,
//! padded string, frames) as helpers, so the codecs are checked against the
//! description rather than against themselves.

#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use ekabuild_core::{Hash, HashAlgo, HashFormat, StorePath, UnkeyedValidPathInfo, ValidPathInfo};
use ekabuild_wire::aio::ReadLimits;
use ekabuild_wire::daemon::{
    AddMultipleToStoreReader, AddMultipleToStoreRequest, AddToStoreNarRequest, AddToStoreRequest,
    Field, OpContext, OpHandler, OpResult, Payload, ServerConfig, ServerConnection, Verbosity,
    serve_connection,
};
use ekabuild_wire::trace::TraceParent;
use ekabuild_wire::version::{
    FEATURE_NAMED_ACTIVITIES, FEATURE_OPEN_TELEMETRY, FEATURE_PROVENANCE, FEATURE_STRINGLY_RESULTS,
    FEATURE_VERSIONED_ADD_TO_STORE_MULTIPLE, WorkerVersion,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::task::JoinHandle;

const STORE: &str = "g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q";
const PROV: &str = r#"{"next":null,"type":"copied","from":"https://cache.example.org"}"#;
const TP1: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
const TP2: &str = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-00";

const LAST: u64 = 0x616c_7473;
const START_ACTIVITY_STRINGLY: u64 = 0x5354_524e;
const STOP_ACTIVITY: u64 = 0x5354_4f50;
const RESULT_STRINGLY: u64 = 0x5253_4c4e;

const DET_FEATURES: [&str; 5] = [
    FEATURE_PROVENANCE,
    FEATURE_VERSIONED_ADD_TO_STORE_MULTIPLE,
    FEATURE_OPEN_TELEMETRY,
    FEATURE_NAMED_ACTIVITIES,
    FEATURE_STRINGLY_RESULTS,
];

fn sp(name: &str) -> StorePath {
    StorePath::from_base_name(&format!("{STORE}-{name}")).unwrap()
}

fn full(name: &str) -> String {
    format!("/nix/store/{STORE}-{name}")
}

fn nar_hash() -> Hash {
    Hash::compute(HashAlgo::Sha256, b"nar")
}

// Primitive encodings.
fn num(out: &mut Vec<u8>, n: u64) {
    out.extend_from_slice(&n.to_le_bytes());
}

fn st(out: &mut Vec<u8>, s: &str) {
    num(out, s.len() as u64);
    out.extend_from_slice(s.as_bytes());
    out.resize(out.len() + (8 - s.len() % 8) % 8, 0);
}

fn framed(out: &mut Vec<u8>, data: &[u8]) {
    if !data.is_empty() {
        num(out, data.len() as u64);
        out.extend_from_slice(data);
    }
    num(out, 0);
}

/// What the handler saw.
#[derive(Debug, Default)]
struct Seen {
    traces: Vec<Option<TraceParent>>,
    infos: Vec<ValidPathInfo>,
    add_provenance: Vec<Option<String>>,
    payloads: Vec<Vec<u8>>,
}

#[derive(Clone, Default)]
struct Mock {
    seen: Arc<Mutex<Seen>>,
}

/// The info every query answers: provenance always set, so a session
/// without the feature shows it is never sent.
fn answer() -> UnkeyedValidPathInfo {
    let mut i = UnkeyedValidPathInfo::new(nar_hash());
    i.registration_time = 1_700_000_000;
    i.nar_size = 3;
    i.provenance = Some(PROV.to_owned());
    i
}

impl OpHandler for Mock {
    async fn is_valid_path(&mut self, cx: &OpContext, _: StorePath) -> OpResult<bool> {
        self.seen.lock().unwrap().traces.push(cx.trace_parent);
        let act = cx
            .logger
            .start_named_activity(
                Verbosity::Info,
                "nix.test",
                "testing",
                vec![
                    ("nix.store.path".into(), Field::String(full("x"))),
                    ("n".into(), Field::Int(7)),
                    ("j".into(), Field::Json(r#"{"a":1}"#.into())),
                ],
                0,
            )
            .await;
        if let Some(act) = act {
            cx.logger
                .named_result(
                    act,
                    vec![
                        ("nix.gc.freed_bytes".into(), Field::Int(5)),
                        ("nix.build.result".into(), Field::Json("[]".into())),
                    ],
                )
                .await;
            cx.logger.stop_activity(act).await;
        }
        Ok(true)
    }

    async fn query_path_info(
        &mut self,
        _: &OpContext,
        _: StorePath,
    ) -> OpResult<Option<UnkeyedValidPathInfo>> {
        Ok(Some(answer()))
    }

    async fn add_to_store(
        &mut self,
        _: &OpContext,
        req: AddToStoreRequest,
        payload: &mut Payload<'_>,
    ) -> OpResult<ValidPathInfo> {
        let data = payload.read_to_end_bounded(1 << 20).await?;
        let mut seen = self.seen.lock().unwrap();
        seen.payloads.push(data);
        seen.add_provenance.push(req.provenance.clone());
        Ok(ValidPathInfo {
            path: sp(&req.name),
            info: answer(),
        })
    }

    async fn add_to_store_nar(
        &mut self,
        _: &OpContext,
        req: AddToStoreNarRequest,
        payload: &mut Payload<'_>,
    ) -> OpResult<()> {
        let data = payload.read_to_end_bounded(1 << 20).await?;
        let mut seen = self.seen.lock().unwrap();
        seen.payloads.push(data);
        seen.infos.push(req.info);
        Ok(())
    }

    async fn add_multiple_to_store(
        &mut self,
        cx: &OpContext,
        _: AddMultipleToStoreRequest,
        payload: &mut Payload<'_>,
    ) -> OpResult<()> {
        let mut reader = AddMultipleToStoreReader::for_version(
            payload,
            cx.store_dir().clone(),
            ReadLimits::default(),
            &cx.version,
        );
        while let Some(info) = reader.next().await? {
            let mut nar = Vec::new();
            reader.nar().read_to_end(&mut nar).await?;
            let mut seen = self.seen.lock().unwrap();
            seen.payloads.push(nar);
            seen.infos.push(info);
        }
        Ok(())
    }
}

struct Raw {
    s: DuplexStream,
    server: JoinHandle<()>,
    seen: Arc<Mutex<Seen>>,
    negotiated: BTreeSet<String>,
}

impl Raw {
    async fn send(&mut self, bytes: &[u8]) {
        self.s.write_all(bytes).await.unwrap();
        self.s.flush().await.unwrap();
    }

    async fn read_exact(&mut self, n: usize) -> Vec<u8> {
        let mut buf = vec![0; n];
        self.s.read_exact(&mut buf).await.unwrap();
        buf
    }

    async fn u64(&mut self) -> u64 {
        u64::from_le_bytes(self.read_exact(8).await.try_into().unwrap())
    }

    async fn expect(&mut self, want: &[u8]) {
        let got = self.read_exact(want.len()).await;
        assert_eq!(got, want);
    }

    /// Ends the session and checks that nothing else was sent.
    async fn close(mut self) {
        self.s.shutdown().await.unwrap();
        let mut rest = Vec::new();
        self.s.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty(), "unexpected trailing bytes: {rest:?}");
        self.server.await.unwrap();
    }

    fn has(&self, f: &str) -> bool {
        self.negotiated.contains(f)
    }

    /// The opcode, and with `open-telemetry` the operation's traceparent.
    fn op(&self, out: &mut Vec<u8>, op: u64, trace: &str) {
        num(out, op);
        if self.has(FEATURE_OPEN_TELEMETRY) {
            st(out, trace);
        }
    }
}

/// A server advertising every Determinate feature, and a raw 1.38 client
/// offering `offered` (plus upstream's features); `session_trace` is sent
/// after the handshake when `open-telemetry` is negotiated.
async fn connect(offered: &[&str], session_trace: &str) -> Raw {
    let (client, server) = tokio::io::duplex(1 << 20);
    let mock = Mock::default();
    let seen = Arc::clone(&mock.seen);
    let mut cfg = ServerConfig::new(true);
    cfg.version = WorkerVersion::latest().with_features(DET_FEATURES);
    // As ekabuildd: advertised only to a client that offers them (concern
    // 450).
    cfg.on_request = DET_FEATURES.iter().map(|f| (*f).to_owned()).collect();
    let server = tokio::spawn(async move {
        let (r, w) = tokio::io::split(server);
        let conn = ServerConnection::handshake(r, w, cfg).await.unwrap();
        let mut m = mock;
        serve_connection(conn, &mut m).await.unwrap();
    });
    let mut raw = Raw {
        s: client,
        server,
        seen,
        negotiated: BTreeSet::new(),
    };
    let mut out = Vec::new();
    num(&mut out, 0x6e69_7863); // WORKER_MAGIC_1
    num(&mut out, 0x126); // 1.38
    raw.send(&out).await;
    assert_eq!(raw.u64().await, 0x6478_696f); // WORKER_MAGIC_2
    assert_eq!(raw.u64().await, 0x126);
    let mut client_features: BTreeSet<&str> = ["realisation-with-path-not-hash", "addTempRoots"]
        .into_iter()
        .collect();
    client_features.extend(offered);
    // The daemon's set: upstream's three, plus the Determinate features the
    // client offered.
    let advertised: BTreeSet<String> = WorkerVersion::latest()
        .features
        .into_iter()
        .chain(offered.iter().map(|f| (*f).to_owned()))
        .collect();
    let mut out = Vec::new();
    num(&mut out, client_features.len() as u64);
    for f in &client_features {
        st(&mut out, f);
    }
    raw.send(&out).await;
    // The server's set, sorted.
    let mut want = Vec::new();
    num(&mut want, advertised.len() as u64);
    for f in &advertised {
        st(&mut want, f);
    }
    raw.expect(&want).await;
    raw.negotiated = advertised
        .iter()
        .filter(|f| client_features.contains(f.as_str()))
        .cloned()
        .collect();
    let mut out = Vec::new();
    if raw.has(FEATURE_OPEN_TELEMETRY) {
        // After the feature exchange, before the post-handshake fields.
        st(&mut out, session_trace);
    }
    num(&mut out, 0); // CPU affinity
    num(&mut out, 0); // reserveSpace
    raw.send(&out).await;
    let mut want = Vec::new();
    st(&mut want, "2.37.0");
    num(&mut want, 1); // trusted
    num(&mut want, LAST); // startup
    raw.expect(&want).await;
    raw
}

/// `UnkeyedValidPathInfo` of [`answer`] at 1.38, with the provenance
/// string at its end when `provenance` is negotiated.
fn answer_bytes(prov: bool) -> Vec<u8> {
    let mut v = Vec::new();
    st(&mut v, ""); // deriver
    st(&mut v, &nar_hash().to_string_as(HashFormat::Base16, false));
    num(&mut v, 0); // references
    num(&mut v, 1_700_000_000);
    num(&mut v, 3);
    num(&mut v, 0); // ultimate
    num(&mut v, 0); // sigs
    st(&mut v, ""); // ca
    if prov {
        st(&mut v, PROV);
    }
    v
}

async fn query_path_info(raw: &mut Raw, prov: bool) {
    let mut out = Vec::new();
    raw.op(&mut out, 26, "");
    st(&mut out, &full("p"));
    raw.send(&out).await;
    let mut want = Vec::new();
    num(&mut want, LAST);
    num(&mut want, 1);
    want.extend(answer_bytes(prov));
    raw.expect(&want).await;
}

#[tokio::test]
async fn a_stock_client_sees_no_change() {
    let mut raw = connect(&[], "").await;
    assert!(
        raw.negotiated
            .iter()
            .all(|f| !DET_FEATURES.contains(&f.as_str()))
    );
    // No provenance string, though the handler has one.
    query_path_info(&mut raw, false).await;
    // No named activity or result, though the handler sends them; no
    // traceparent is read after the opcode.
    let mut out = Vec::new();
    raw.op(&mut out, 1, TP1);
    st(&mut out, &full("p"));
    raw.send(&out).await;
    let mut want = Vec::new();
    num(&mut want, LAST);
    num(&mut want, 1);
    raw.expect(&want).await;
    assert_eq!(raw.seen.lock().unwrap().traces, vec![None]);
    raw.close().await;
}

#[tokio::test]
async fn open_telemetry_reads_the_trace_contexts() {
    let mut raw = connect(&[FEATURE_OPEN_TELEMETRY], TP1).await;
    assert!(raw.has(FEATURE_OPEN_TELEMETRY));
    for trace in [TP2, "", "garbage"] {
        let mut out = Vec::new();
        raw.op(&mut out, 1, trace);
        st(&mut out, &full("p"));
        raw.send(&out).await;
        let mut want = Vec::new();
        num(&mut want, LAST);
        num(&mut want, 1);
        raw.expect(&want).await;
    }
    let seen = raw.seen.lock().unwrap().traces.clone();
    let (t1, t2) = (TraceParent::parse(TP1), TraceParent::parse(TP2));
    // The operation's own context, else the session's.
    assert_eq!(seen, vec![t2, t1, t1]);
    assert_eq!(t2.unwrap().to_string(), TP2);
    raw.close().await;
}

#[tokio::test]
async fn provenance_on_path_infos_and_adds() {
    let mut raw = connect(&[FEATURE_PROVENANCE], "").await;
    assert!(raw.has(FEATURE_PROVENANCE));
    query_path_info(&mut raw, true).await;

    // `AddToStoreNar`: the provenance follows `ca`, before `repair` and
    // `dontCheckSigs`; then the framed NAR.
    let mut out = Vec::new();
    raw.op(&mut out, 39, "");
    st(&mut out, &full("n"));
    st(&mut out, "");
    st(
        &mut out,
        &nar_hash().to_string_as(HashFormat::Base16, false),
    );
    num(&mut out, 0);
    num(&mut out, 0);
    num(&mut out, 3);
    num(&mut out, 0);
    num(&mut out, 0);
    st(&mut out, "");
    st(&mut out, PROV);
    num(&mut out, 0); // repair
    num(&mut out, 0); // dontCheckSigs
    framed(&mut out, b"nar");
    raw.send(&out).await;
    let mut want = Vec::new();
    num(&mut want, LAST);
    raw.expect(&want).await;

    // `AddToStore` (≥ 1.25): the provenance follows `repair`, before the
    // framed dump; the reply's path info carries one too.
    let mut out = Vec::new();
    raw.op(&mut out, 7, "");
    st(&mut out, "added");
    st(&mut out, "fixed:r:sha256");
    num(&mut out, 0);
    num(&mut out, 0);
    st(&mut out, PROV);
    framed(&mut out, b"dump");
    raw.send(&out).await;
    let mut want = Vec::new();
    num(&mut want, LAST);
    st(&mut want, &full("added"));
    want.extend(answer_bytes(true));
    raw.expect(&want).await;

    // An empty provenance is none.
    let mut out = Vec::new();
    raw.op(&mut out, 7, "");
    st(&mut out, "added");
    st(&mut out, "fixed:r:sha256");
    num(&mut out, 0);
    num(&mut out, 0);
    st(&mut out, "");
    framed(&mut out, b"dump");
    raw.send(&out).await;
    let mut want = Vec::new();
    num(&mut want, LAST);
    st(&mut want, &full("added"));
    want.extend(answer_bytes(true));
    raw.expect(&want).await;

    {
        let seen = raw.seen.lock().unwrap();
        assert_eq!(seen.infos[0].info.provenance.as_deref(), Some(PROV));
        assert_eq!(seen.infos[0].path, sp("n"));
        assert_eq!(seen.add_provenance, vec![Some(PROV.to_owned()), None]);
        assert_eq!(
            seen.payloads,
            vec![b"nar".to_vec(), b"dump".to_vec(), b"dump".to_vec()]
        );
    }
    raw.close().await;
}

/// The framed body of `AddMultipleToStore` with one path: the info at
/// 1.16, plus the provenance string when `versioned` (at a negotiated
/// version with `provenance`).
fn add_multiple(raw: &Raw, versioned_with_prov: bool) -> Vec<u8> {
    let mut body = Vec::new();
    num(&mut body, 1);
    st(&mut body, &full("m"));
    st(&mut body, "");
    st(
        &mut body,
        &nar_hash().to_string_as(HashFormat::Base16, false),
    );
    num(&mut body, 0);
    num(&mut body, 0);
    num(&mut body, 3);
    num(&mut body, 0);
    num(&mut body, 0);
    st(&mut body, "");
    if versioned_with_prov {
        st(&mut body, PROV);
    }
    body.extend_from_slice(b"nar");
    let mut out = Vec::new();
    raw.op(&mut out, 44, "");
    num(&mut out, 0); // repair
    num(&mut out, 0); // dontCheckSigs
    framed(&mut out, &body);
    out
}

#[tokio::test]
async fn versioned_add_to_store_multiple() {
    // With both features, the inner infos carry the provenance.
    let mut raw = connect(
        &[FEATURE_VERSIONED_ADD_TO_STORE_MULTIPLE, FEATURE_PROVENANCE],
        "",
    )
    .await;
    let body = add_multiple(&raw, true);
    raw.send(&body).await;
    let mut want = Vec::new();
    num(&mut want, LAST);
    raw.expect(&want).await;
    {
        let seen = raw.seen.lock().unwrap();
        assert_eq!(seen.infos[0].path, sp("m"));
        assert_eq!(seen.infos[0].info.provenance.as_deref(), Some(PROV));
        assert_eq!(seen.payloads, vec![b"nar".to_vec()]);
    }
    raw.close().await;

    // `provenance` alone: the inner infos stay at 1.16, without it.
    let mut raw = connect(&[FEATURE_PROVENANCE], "").await;
    let body = add_multiple(&raw, false);
    raw.send(&body).await;
    let mut want = Vec::new();
    num(&mut want, LAST);
    raw.expect(&want).await;
    assert_eq!(raw.seen.lock().unwrap().infos[0].info.provenance, None);
    raw.close().await;

    // `versionedAddToStoreMultiple` alone: the negotiated version has no
    // provenance either, so the bytes are as at 1.16.
    let mut raw = connect(&[FEATURE_VERSIONED_ADD_TO_STORE_MULTIPLE], "").await;
    let body = add_multiple(&raw, false);
    raw.send(&body).await;
    let mut want = Vec::new();
    num(&mut want, LAST);
    raw.expect(&want).await;
    assert_eq!(raw.seen.lock().unwrap().infos[0].path, sp("m"));
    raw.close().await;
}

/// `STDERR_START_ACTIVITY_STRINGLY` of the mock's activity after its id:
/// `lvl, name, text, metadata[(key, field)], parent`; a JSON field has tag
/// 2 with `stringly-results` and tag 1 without.
fn named_activity_rest(json_tag: u64) -> Vec<u8> {
    let mut v = Vec::new();
    num(&mut v, 3); // lvlInfo
    st(&mut v, "nix.test");
    st(&mut v, "testing");
    num(&mut v, 3);
    st(&mut v, "nix.store.path");
    num(&mut v, 1);
    st(&mut v, &full("x"));
    st(&mut v, "n");
    num(&mut v, 0);
    num(&mut v, 7);
    st(&mut v, "j");
    num(&mut v, json_tag);
    st(&mut v, r#"{"a":1}"#);
    num(&mut v, 0); // parent
    v
}

#[tokio::test]
async fn named_activities_and_stringly_results() {
    let mut raw = connect(&[FEATURE_NAMED_ACTIVITIES, FEATURE_STRINGLY_RESULTS], "").await;
    let mut out = Vec::new();
    raw.op(&mut out, 1, "");
    st(&mut out, &full("p"));
    raw.send(&out).await;
    assert_eq!(raw.u64().await, START_ACTIVITY_STRINGLY);
    let id = raw.u64().await;
    raw.expect(&named_activity_rest(2)).await;
    // `STDERR_RESULT_STRINGLY`: `act, metadata[(key, field)]`.
    let mut want = Vec::new();
    num(&mut want, RESULT_STRINGLY);
    num(&mut want, id);
    num(&mut want, 2);
    st(&mut want, "nix.gc.freed_bytes");
    num(&mut want, 0);
    num(&mut want, 5);
    st(&mut want, "nix.build.result");
    num(&mut want, 2);
    st(&mut want, "[]");
    num(&mut want, STOP_ACTIVITY);
    num(&mut want, id);
    num(&mut want, LAST);
    num(&mut want, 1);
    raw.expect(&want).await;
    raw.close().await;

    // `named-activities` alone: the activity, with its JSON field as a
    // string, and no result.
    let mut raw = connect(&[FEATURE_NAMED_ACTIVITIES], "").await;
    let mut out = Vec::new();
    raw.op(&mut out, 1, "");
    st(&mut out, &full("p"));
    raw.send(&out).await;
    assert_eq!(raw.u64().await, START_ACTIVITY_STRINGLY);
    let id = raw.u64().await;
    raw.expect(&named_activity_rest(1)).await;
    let mut want = Vec::new();
    num(&mut want, STOP_ACTIVITY);
    num(&mut want, id);
    num(&mut want, LAST);
    num(&mut want, 1);
    raw.expect(&want).await;
    raw.close().await;
}

#[tokio::test]
async fn every_feature_at_once() {
    let mut raw = connect(&DET_FEATURES, TP1).await;
    assert_eq!(raw.negotiated.len(), DET_FEATURES.len() + 2);
    query_path_info(&mut raw, true).await;
    let body = add_multiple(&raw, true);
    raw.send(&body).await;
    let mut want = Vec::new();
    num(&mut want, LAST);
    raw.expect(&want).await;
    assert_eq!(
        raw.seen.lock().unwrap().infos[0].info.provenance.as_deref(),
        Some(PROV)
    );
    raw.close().await;
}

#[test]
fn path_info_codec_with_provenance() {
    use ekabuild_wire::{WireContext, WireDecode, WireEncode};
    let plain = WireContext::worker(WorkerVersion::latest());
    let prov = WireContext::worker(WorkerVersion::latest().with_features([FEATURE_PROVENANCE]));
    let info = ValidPathInfo {
        path: sp("p"),
        info: answer(),
    };
    let mut a = Vec::new();
    info.encode(&plain, &mut a).unwrap();
    let mut b = Vec::new();
    info.encode(&prov, &mut b).unwrap();
    // The same fields, plus the provenance string at the end.
    let mut want = Vec::new();
    st(&mut want, &full("p"));
    want.extend(answer_bytes(false));
    assert_eq!(a, want);
    st(&mut want, PROV);
    assert_eq!(b, want);
    assert_eq!(
        ValidPathInfo::decode(&prov, &mut b.as_slice()).unwrap(),
        info
    );
    // Without the feature it is not carried.
    let mut stock = info.clone();
    stock.info.provenance = None;
    assert_eq!(
        ValidPathInfo::decode(&plain, &mut a.as_slice()).unwrap(),
        stock
    );
    // `""` is none; a string that is not JSON is refused.
    let mut none = Vec::new();
    stock.encode(&prov, &mut none).unwrap();
    assert!(none.ends_with(&[0u8; 8]));
    assert_eq!(
        ValidPathInfo::decode(&prov, &mut none.as_slice()).unwrap(),
        stock
    );
    let mut bad = a.clone();
    st(&mut bad, "{not json");
    assert!(ValidPathInfo::decode(&prov, &mut bad.as_slice()).is_err());
}
