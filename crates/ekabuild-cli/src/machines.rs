//! `ekabuild machines`: the daemon's build machines, their health and what
//! placement knows about them (`docs/m5-design.md` §7).
//!
//! ekabuildd rewrites `<ekabuild state>/remote/machines.json` whenever the
//! status changes (`ekabuildd/src/remote.rs`); this prints it. The file is
//! used rather than `QueryActiveBuilds` (op 48) because Determinate's
//! client rejects op-48 elements that are not builds; op 48 lists running
//! remote builds with their `machine`.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde_json::Value;

/// The status file under the ekabuild state dir.
pub(crate) const STATUS_FILE: &str = "remote/machines.json";

/// The ekabuild state dir as ekabuildd finds it: `EKABUILD_STATE_DIR`, else
/// `$NIX_STATE_DIR/ekabuild`.
pub(crate) fn default_state_dir() -> PathBuf {
    let var = |n: &str| std::env::var_os(n).filter(|v| !v.is_empty());
    var("EKABUILD_STATE_DIR").map_or_else(
        || {
            PathBuf::from(var("NIX_STATE_DIR").unwrap_or_else(|| "/nix/var/nix".into()))
                .join("ekabuild")
        },
        PathBuf::from,
    )
}

/// Print the status in `state_dir`: the JSON as written, or a table.
pub(crate) fn run(state_dir: &Path, json: bool) -> Result<String, String> {
    let file = state_dir.join(STATUS_FILE);
    let text = std::fs::read_to_string(&file).map_err(|e| {
        format!(
            "reading '{}': {e} (is ekabuildd running with this state directory?)",
            file.display()
        )
    })?;
    if json {
        return Ok(text);
    }
    let v: Value =
        serde_json::from_str(&text).map_err(|e| format!("parsing '{}': {e}", file.display()))?;
    let mut out = render(&v);
    let age = std::fs::metadata(&file)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| SystemTime::now().duration_since(t).ok());
    if let Some(age) = age
        && age > Duration::from_secs(60)
        && v["machines"].as_array().is_some_and(|m| !m.is_empty())
    {
        out.push_str(&format!(
            "note: the status last changed {}s ago (ekabuildd rewrites it on every change)\n",
            age.as_secs()
        ));
    }
    Ok(out)
}

/// `1.5 GiB`.
fn size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = bytes as f64;
    let mut u = 0;
    while v >= 1024.0 && u + 1 < UNITS.len() {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

fn strings(v: &Value) -> String {
    let s: Vec<&str> = v
        .as_array()
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    if s.is_empty() {
        "-".to_owned()
    } else {
        s.join(",")
    }
}

fn health(h: &Value) -> String {
    if h.is_null() {
        return "?".to_owned();
    }
    if let Some(q) = h["quarantinedFor"].as_f64() {
        return format!("quarantined {q:.0}s");
    }
    let n = h["consecutiveFailures"].as_u64().unwrap_or(0);
    match h["disabledFor"].as_f64() {
        Some(d) => format!("backoff {d:.0}s ({n} failures)"),
        None if n > 0 => format!("ok ({n} failures)"),
        None => "ok".to_owned(),
    }
}

/// The table.
pub(crate) fn render(v: &Value) -> String {
    let mut out = String::new();
    if let Some(e) = v["error"].as_str() {
        out.push_str(&format!("error: the daemon's 'builders' is invalid: {e}\n"));
    }
    let l = &v["local"];
    out.push_str(&format!(
        "local: {}/{} slots in use, {} waiting\n",
        l["slots"]["used"].as_u64().unwrap_or(0),
        l["slots"]["total"].as_u64().unwrap_or(0),
        l["slots"]["waiting"].as_u64().unwrap_or(0),
    ));
    let rows: Vec<[String; 9]> = v["machines"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .map(|m| {
            let t = &m["transfer"];
            [
                m["uri"].as_str().unwrap_or("?").to_owned(),
                m["source"].as_str().unwrap_or("?").to_owned(),
                m["trust"].as_str().unwrap_or("?").to_owned(),
                strings(&m["systems"]),
                format!(
                    "{}/{}",
                    m["slots"]["used"].as_u64().unwrap_or(0),
                    m["slots"]["total"].as_u64().unwrap_or(0)
                ),
                health(&m["health"]),
                m["inventory"]
                    .as_u64()
                    .map_or_else(|| "-".to_owned(), |n| n.to_string()),
                size(t["stagedBytes"].as_u64().unwrap_or(0)),
                size(t["fetchedBytes"].as_u64().unwrap_or(0)),
            ]
        })
        .collect();
    if rows.is_empty() {
        out.push_str("no remote machines\n");
    } else {
        let head = [
            "MACHINE", "SOURCE", "TRUST", "SYSTEMS", "SLOTS", "HEALTH", "PATHS", "STAGED",
            "FETCHED",
        ];
        let mut w: Vec<usize> = head.iter().map(|h| h.len()).collect();
        for r in &rows {
            for (i, c) in r.iter().enumerate() {
                w[i] = w[i].max(c.chars().count());
            }
        }
        let line = |cells: &[&str]| -> String {
            let mut s = cells
                .iter()
                .enumerate()
                .map(|(i, c)| format!("{c:<w$}", w = w[i]))
                .collect::<Vec<_>>()
                .join("  ");
            s.truncate(s.trim_end().len());
            s.push('\n');
            s
        };
        out.push_str(&line(&head));
        for r in &rows {
            out.push_str(&line(&r.iter().map(String::as_str).collect::<Vec<_>>()));
        }
        for m in v["machines"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default()
        {
            for b in m["running"]
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_default()
            {
                out.push_str(&format!(
                    "  {} building {}\n",
                    m["uri"].as_str().unwrap_or("?"),
                    b["derivation"].as_str().unwrap_or("?")
                ));
            }
        }
    }
    let i = &v["imports"];
    out.push_str(&format!(
        "imports: {} by signature, {} by content address, {} by agreement, {} unsigned; {} rejected\n",
        i["bySignature"].as_u64().unwrap_or(0),
        i["byContentAddress"].as_u64().unwrap_or(0),
        i["byAgreement"].as_u64().unwrap_or(0),
        i["unsigned"].as_u64().unwrap_or(0),
        i["rejected"].as_u64().unwrap_or(0),
    ));
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn renders_the_status() {
        let v: Value = serde_json::from_str(
            r#"{"version":1,"error":null,
            "local":{"slots":{"total":4,"used":1,"waiting":0},"cpus":{"total":8,"used":2}},
            "machines":[{"id":"ssh-ng://b1","uri":"ssh-ng://b1","protocol":"worker",
              "source":"daemon","systems":["x86_64-linux","i686-linux"],"maxJobs":2,
              "speedFactor":1.0,"supportedFeatures":[],"mandatoryFeatures":[],
              "trust":"trusted","slots":{"total":2,"used":1,"waiting":0},
              "health":{"consecutiveFailures":2,"disabledFor":14.0,"quarantinedFor":null,
                "pSuccess":0.6,"speed":1.0},
              "inventory":120,"stats":null,
              "transfer":{"stagedPaths":3,"stagedBytes":3221225472,"fetchedPaths":1,
                "fetchedBytes":1024,"connections":3},
              "running":[{"derivation":"/nix/store/abc-x.drv","startTime":1}]}],
            "imports":{"bySignature":1,"byContentAddress":2,"byAgreement":0,"unsigned":0,
              "unchecked":0,"rejected":1}}"#,
        )
        .unwrap();
        let s = render(&v);
        assert!(s.starts_with("local: 1/4 slots in use, 0 waiting\n"), "{s}");
        assert!(s.contains("MACHINE      SOURCE  TRUST    SYSTEMS"), "{s}");
        assert!(
            s.contains("ssh-ng://b1  daemon  trusted  x86_64-linux,i686-linux  1/2    backoff 14s (2 failures)  120    3.0 GiB  1.0 KiB"),
            "{s}"
        );
        assert!(
            s.contains("  ssh-ng://b1 building /nix/store/abc-x.drv\n"),
            "{s}"
        );
        assert!(s.ends_with(
            "imports: 1 by signature, 2 by content address, 0 by agreement, 0 unsigned; 1 rejected\n"
        ));
        let empty: Value =
            serde_json::from_str(r#"{"local":{},"machines":[],"imports":{}}"#).unwrap();
        assert!(render(&empty).contains("no remote machines\n"));
    }

    #[test]
    fn health_text() {
        let h = |s: &str| health(&serde_json::from_str(s).unwrap());
        assert_eq!(h(r#"{"consecutiveFailures":0}"#), "ok");
        assert_eq!(h(r#"{"consecutiveFailures":1}"#), "ok (1 failures)");
        assert_eq!(
            h(r#"{"consecutiveFailures":0,"quarantinedFor":3600}"#),
            "quarantined 3600s"
        );
    }
}
