//! OS strings in the JSON [`SandboxSpec`](crate::SandboxSpec) (concern 34).
//!
//! Derivation strings are bytes: a builder path, argument or environment
//! value need not be UTF-8, and upstream passes them to `execve` unchanged.
//! The encoding stays backwards compatible: an OS string that is valid
//! UTF-8 is a JSON string, as before; any other is `{"bytes": [..]}`. The
//! environment is a JSON object when every name is UTF-8 (values in either
//! form), and otherwise a list of `[name, value]` pairs.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::PathBuf;

use serde::de::Deserializer;
use serde::ser::{SerializeMap, SerializeSeq, Serializer};
use serde::{Deserialize, Serialize};

/// One OS string, serialized.
#[derive(Debug, Clone, Copy)]
pub struct Os<'a>(pub &'a OsStr);

#[derive(Serialize)]
struct BytesRef<'a> {
    bytes: &'a [u8],
}

impl Serialize for Os<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self.0.to_str() {
            Some(t) => s.serialize_str(t),
            None => BytesRef {
                bytes: self.0.as_bytes(),
            }
            .serialize(s),
        }
    }
}

/// One OS string, deserialized from either form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsOwned(pub OsString);

#[derive(Deserialize)]
#[serde(untagged)]
enum Repr {
    Str(String),
    Bytes { bytes: Vec<u8> },
}

impl<'de> Deserialize<'de> for OsOwned {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(Self(match Repr::deserialize(d)? {
            Repr::Str(s) => OsString::from(s),
            Repr::Bytes { bytes } => OsString::from_vec(bytes),
        }))
    }
}

/// `#[serde(with = "os::path")]` for a [`PathBuf`].
pub mod path {
    use super::*;

    pub fn serialize<S: Serializer>(p: &std::path::Path, s: S) -> Result<S::Ok, S::Error> {
        Os(p.as_os_str()).serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<PathBuf, D::Error> {
        OsOwned::deserialize(d).map(|o| PathBuf::from(o.0))
    }
}

/// `#[serde(with = "os::list")]` for a `Vec<OsString>`.
pub mod list {
    use super::*;

    pub fn serialize<S: Serializer>(v: &[OsString], s: S) -> Result<S::Ok, S::Error> {
        let mut seq = s.serialize_seq(Some(v.len()))?;
        for x in v {
            seq.serialize_element(&Os(x))?;
        }
        seq.end()
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<OsString>, D::Error> {
        Ok(Vec::<OsOwned>::deserialize(d)?
            .into_iter()
            .map(|o| o.0)
            .collect())
    }
}

/// `#[serde(with = "os::map")]` for a `BTreeMap<OsString, OsString>`.
pub mod map {
    use super::*;

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Env {
        Object(BTreeMap<String, OsOwned>),
        Pairs(Vec<(OsOwned, OsOwned)>),
    }

    pub fn serialize<S: Serializer>(
        m: &BTreeMap<OsString, OsString>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        if m.keys().all(|k| k.to_str().is_some()) {
            let mut map = s.serialize_map(Some(m.len()))?;
            for (k, v) in m {
                map.serialize_entry(&Os(k), &Os(v))?;
            }
            map.end()
        } else {
            let mut seq = s.serialize_seq(Some(m.len()))?;
            for (k, v) in m {
                seq.serialize_element(&(Os(k), Os(v)))?;
            }
            seq.end()
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<BTreeMap<OsString, OsString>, D::Error> {
        Ok(match Env::deserialize(d)? {
            Env::Object(m) => m.into_iter().map(|(k, v)| (k.into(), v.0)).collect(),
            Env::Pairs(p) => p.into_iter().map(|(k, v)| (k.0, v.0)).collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct T {
        #[serde(with = "path")]
        p: PathBuf,
        #[serde(with = "list")]
        l: Vec<OsString>,
        #[serde(with = "map")]
        m: BTreeMap<OsString, OsString>,
    }

    fn os(b: &[u8]) -> OsString {
        OsString::from_vec(b.to_vec())
    }

    #[test]
    fn utf8_is_unchanged() {
        let t = T {
            p: "/bin/sh".into(),
            l: vec!["-c".into(), "é".into()],
            m: BTreeMap::from([("A".into(), "b".into())]),
        };
        let json = serde_json::to_string(&t).unwrap();
        assert_eq!(json, r#"{"p":"/bin/sh","l":["-c","é"],"m":{"A":"b"}}"#);
        assert_eq!(serde_json::from_str::<T>(&json).unwrap(), t);
    }

    #[test]
    fn non_utf8_round_trips() {
        let t = T {
            p: PathBuf::from(os(b"/x\xff")),
            l: vec![os(b"\xfe\x00z"), "ok".into()],
            m: BTreeMap::from([("A".into(), os(b"\x80"))]),
        };
        let json = serde_json::to_string(&t).unwrap();
        assert_eq!(
            json,
            r#"{"p":{"bytes":[47,120,255]},"l":[{"bytes":[254,0,122]},"ok"],"m":{"A":{"bytes":[128]}}}"#
        );
        assert_eq!(serde_json::from_str::<T>(&json).unwrap(), t);
        // A name that is not UTF-8 makes the environment a list of pairs.
        let t = T {
            m: BTreeMap::from([(os(b"N\xff"), "v".into()), ("A".into(), "b".into())]),
            ..t
        };
        let json = serde_json::to_string(&t).unwrap();
        assert!(
            json.contains(r#""m":[["A","b"],[{"bytes":[78,255]},"v"]]"#),
            "{json}"
        );
        assert_eq!(serde_json::from_str::<T>(&json).unwrap(), t);
    }
}
