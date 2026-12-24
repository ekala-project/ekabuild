//! Just enough of the derivation ATerm format to answer store queries:
//! output names and paths, input derivations and input sources.
//!
//! Upstream: `nix:src/libstore/derivations.cc` (`parseDerivation`), which
//! accepts `Derive(...)` and `DrvWithVersion("<version>", ...)`. Building
//! (M3) will need the full model in `ekabuild-core`; this reader only
//! extracts what the store ops use (and `allowSubstitutes`).

use std::collections::{BTreeMap, BTreeSet};

use ekabuild_core::{ContentAddress, ContentAddressMethod, Hash, StoreDir, StorePath};

/// One output: its path if statically known (input-addressed or
/// fixed-output).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DrvOutputInfo {
    pub(crate) path: Option<StorePath>,
    /// The content address of a fixed output (hash algorithm and hash
    /// both given, the hash not `impure`); `None` if it does not decode.
    pub(crate) ca: Option<ContentAddress>,
}

/// A fixed output's content address from its ATerm fields
/// (`ATermSerializer<Output>::parse`), leniently.
fn fixed_ca(hash_algo: &str, hash: &str) -> Option<ContentAddress> {
    if hash_algo.is_empty() || hash.is_empty() || hash == "impure" {
        return None;
    }
    let (method, algo) = ContentAddressMethod::parse_legacy_prefix(hash_algo);
    Some(ContentAddress {
        method,
        hash: Hash::parse_non_sri_unprefixed(hash, algo.parse().ok()?).ok()?,
    })
}

impl Derivation {
    /// `getDerivationCA` (`nix:src/libstore/misc.cc:79-87`): the content
    /// address of a fixed-output derivation's `out`.
    pub(crate) fn ca(&self) -> Option<&ContentAddress> {
        self.outputs.get("out")?.ca.as_ref()
    }
}

/// The parts of a derivation M2a needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Derivation {
    pub(crate) outputs: BTreeMap<String, DrvOutputInfo>,
    /// Input derivations with the output names used from each (for
    /// dynamic derivations, only the top-level names).
    pub(crate) input_drvs: BTreeMap<StorePath, BTreeSet<String>>,
    pub(crate) input_srcs: BTreeSet<StorePath>,
    /// `allowSubstitutes` (default true), from the environment or from
    /// `__json` with structured attributes (upstream `substitutesAllowed`).
    pub(crate) allow_substitutes: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Term {
    Str(String),
    List(Vec<Term>),
    Tuple(Vec<Term>),
    App(String, Vec<Term>),
}

struct Parser<'a> {
    s: &'a [u8],
    pos: usize,
    depth: usize,
}

const MAX_DEPTH: usize = 64;

impl Parser<'_> {
    fn err(&self, what: &str) -> String {
        format!("{what} at offset {}", self.pos)
    }

    fn peek(&self) -> Option<u8> {
        self.s.get(self.pos).copied()
    }

    fn expect(&mut self, c: u8) -> Result<(), String> {
        if self.peek() == Some(c) {
            self.pos += 1;
            Ok(())
        } else {
            Err(self.err(&format!("expected '{}'", c as char)))
        }
    }

    fn string(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = Vec::new();
        loop {
            let c = self.peek().ok_or_else(|| self.err("unterminated string"))?;
            self.pos += 1;
            match c {
                b'"' => break,
                b'\\' => {
                    let e = self.peek().ok_or_else(|| self.err("unterminated escape"))?;
                    self.pos += 1;
                    out.push(match e {
                        b'n' => b'\n',
                        b'r' => b'\r',
                        b't' => b'\t',
                        other => other,
                    });
                }
                other => out.push(other),
            }
        }
        String::from_utf8(out).map_err(|_| self.err("string is not UTF-8"))
    }

    fn seq(&mut self, close: u8) -> Result<Vec<Term>, String> {
        let mut items = Vec::new();
        if self.peek() == Some(close) {
            self.pos += 1;
            return Ok(items);
        }
        loop {
            items.push(self.term()?);
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(c) if c == close => {
                    self.pos += 1;
                    return Ok(items);
                }
                _ => return Err(self.err("expected ',' or end of sequence")),
            }
        }
    }

    fn term(&mut self) -> Result<Term, String> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(self.err("nesting too deep"));
        }
        let t = match self.peek() {
            Some(b'"') => Term::Str(self.string()?),
            Some(b'[') => {
                self.pos += 1;
                Term::List(self.seq(b']')?)
            }
            Some(b'(') => {
                self.pos += 1;
                Term::Tuple(self.seq(b')')?)
            }
            Some(c) if c.is_ascii_alphabetic() => {
                let start = self.pos;
                while self.peek().is_some_and(|c| c.is_ascii_alphanumeric()) {
                    self.pos += 1;
                }
                let name = String::from_utf8_lossy(&self.s[start..self.pos]).into_owned();
                self.expect(b'(')?;
                Term::App(name, self.seq(b')')?)
            }
            _ => return Err(self.err("unexpected character")),
        };
        self.depth -= 1;
        Ok(t)
    }
}

fn as_str(t: &Term) -> Result<&str, String> {
    match t {
        Term::Str(s) => Ok(s),
        _ => Err("expected a string".into()),
    }
}

fn as_list(t: &Term) -> Result<&[Term], String> {
    match t {
        Term::List(v) => Ok(v),
        _ => Err("expected a list".into()),
    }
}

fn as_tuple(t: &Term, n: usize) -> Result<&[Term], String> {
    match t {
        Term::Tuple(v) if v.len() == n => Ok(v),
        _ => Err(format!("expected a {n}-tuple")),
    }
}

/// Parses a derivation's ATerm text.
pub(crate) fn parse(store_dir: &StoreDir, text: &str) -> Result<Derivation, String> {
    let mut p = Parser {
        s: text.as_bytes(),
        pos: 0,
        depth: 0,
    };
    let top = p.term()?;
    if p.pos != text.len() {
        return Err(p.err("trailing data"));
    }
    let args = match &top {
        Term::App(name, args) if name == "Derive" => &args[..],
        Term::App(name, args) if name == "DrvWithVersion" && !args.is_empty() => &args[1..],
        _ => return Err("not a derivation (expected 'Derive(' or 'DrvWithVersion(')".into()),
    };
    if args.len() < 3 {
        return Err("derivation has too few fields".into());
    }
    let path = |s: &str| {
        store_dir
            .parse_path(s)
            .map_err(|e| format!("bad store path '{s}': {e}"))
    };
    let mut drv = Derivation {
        outputs: BTreeMap::new(),
        input_drvs: BTreeMap::new(),
        input_srcs: BTreeSet::new(),
        allow_substitutes: true,
    };
    for o in as_list(&args[0])? {
        let o = as_tuple(o, 4)?;
        let name = as_str(&o[0])?.to_owned();
        let p = as_str(&o[1])?;
        let p = if p.is_empty() { None } else { Some(path(p)?) };
        let ca = fixed_ca(as_str(&o[2])?, as_str(&o[3])?);
        drv.outputs.insert(name, DrvOutputInfo { path: p, ca });
    }
    for i in as_list(&args[1])? {
        let i = as_tuple(i, 2)?;
        let drv_path = path(as_str(&i[0])?)?;
        let names = match &i[1] {
            Term::List(names) => names
                .iter()
                .map(|n| as_str(n).map(str::to_owned))
                .collect::<Result<_, _>>()?,
            // Dynamic derivations: `([outputs], [(output, (...)), ...])`.
            Term::Tuple(parts) if !parts.is_empty() => as_list(&parts[0])?
                .iter()
                .map(|n| as_str(n).map(str::to_owned))
                .collect::<Result<_, _>>()?,
            _ => return Err("bad input derivation".into()),
        };
        drv.input_drvs.insert(drv_path, names);
    }
    for s in as_list(&args[2])? {
        drv.input_srcs.insert(path(as_str(s)?)?);
    }
    // Then platform, builder, args and the environment.
    if let Some(env) = args.get(6) {
        for kv in as_list(env)? {
            let kv = as_tuple(kv, 2)?;
            match as_str(&kv[0])? {
                "allowSubstitutes" => drv.allow_substitutes = as_str(&kv[1])? == "1",
                "__json" => {
                    let json: serde_json::Value = serde_json::from_str(as_str(&kv[1])?)
                        .map_err(|e| format!("bad structured attributes: {e}"))?;
                    if let Some(b) = json.get("allowSubstitutes").and_then(|v| v.as_bool()) {
                        drv.allow_substitutes = b;
                    }
                }
                _ => {}
            }
        }
    }
    Ok(drv)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn parses_derive() {
        let dir = StoreDir::new("/nix/store");
        let text = r#"Derive([("dev","/nix/store/00000000000000000000000000000000-x-dev","",""),("out","","r:sha256","")],[("/nix/store/11111111111111111111111111111111-y.drv",["out"])],["/nix/store/22222222222222222222222222222222-src"],"x86_64-linux","/bin/sh",["-c","echo \"hi\"\n"],[("out","")])"#;
        let d = parse(&dir, text).unwrap();
        assert_eq!(d.outputs.len(), 2);
        assert!(d.outputs["out"].path.is_none());
        assert_eq!(d.outputs["dev"].path.as_ref().unwrap().name(), "x-dev");
        assert_eq!(d.input_drvs.len(), 1);
        assert_eq!(d.input_srcs.len(), 1);
        assert!(d.allow_substitutes);
    }

    #[test]
    fn reads_allow_substitutes() {
        let dir = StoreDir::new("/nix/store");
        let drv = |env: &str| {
            parse(
                &dir,
                &format!(r#"Derive([("out","","r:sha256","")],[],[],"x","b",[],[{env}])"#),
            )
            .unwrap()
            .allow_substitutes
        };
        assert!(!drv(r#"("allowSubstitutes","")"#));
        assert!(drv(r#"("allowSubstitutes","1")"#));
        assert!(!drv(r#"("__json","{\"allowSubstitutes\":false}")"#));
        assert!(drv(r#"("__json","{}")"#));
    }

    #[test]
    fn parses_dyn_drv() {
        let dir = StoreDir::new("/nix/store");
        let text = r#"DrvWithVersion("xp-dyn-drv",[("out","","r:sha256","")],[("/nix/store/11111111111111111111111111111111-y.drv",(["out"],[("out",(["a"],[]))]))],[],"x","b",[],[])"#;
        let d = parse(&dir, text).unwrap();
        assert_eq!(d.input_drvs.values().next().unwrap().len(), 1);
    }

    #[test]
    fn rejects_garbage() {
        let dir = StoreDir::new("/nix/store");
        assert!(parse(&dir, "Derive(").is_err());
        assert!(parse(&dir, "hello").is_err());
    }
}
