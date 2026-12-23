//! The ATerm `.drv` format.
//!
//! Mirrors `nix:src/libstore/derivation/aterm.cc` byte for byte, including
//! its strictness: every escapable character must be escaped, map keys and
//! sets must be strictly ascending, store paths must be canonical, and
//! fields with restricted alphabets (store paths, output names, platform)
//! take no escapes at all. The dynamic-derivation form
//! (`DrvWithVersion("xp-dyn-drv",…)`) and the Windows store directory
//! variant are supported.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use crate::derived_path::MAX_NESTING;
use crate::store_path::{StoreDir, StorePath};

use super::bytes::ByteString;
use super::inputs::{DerivationInputs, InputNode, MaskedInputs, require_derivation};
use super::output::{DerivationOutput, parse_store_path_canonical};
use super::structured_attrs::StructuredAttrs;
use super::xp::{ExperimentalFeature, ExperimentalFeatures};
use super::{Derivation, DerivationError};

fn format_err<T>(msg: impl Into<String>) -> Result<T, DerivationError> {
    Err(DerivationError::Format(msg.into()))
}

/// The character an escape stands for (`escapes`).
fn unescape(c: u8) -> Option<u8> {
    match c {
        b'n' => Some(b'\n'),
        b'r' => Some(b'\r'),
        b't' => Some(b'\t'),
        b'\\' => Some(b'\\'),
        b'"' => Some(b'"'),
        _ => None,
    }
}

/// The escape letter a character must be written with (`unescapes`).
fn escape(c: u8) -> Option<u8> {
    match c {
        b'\n' => Some(b'n'),
        b'\r' => Some(b'r'),
        b'\t' => Some(b't'),
        b'\\' => Some(b'\\'),
        b'"' => Some(b'"'),
        _ => None,
    }
}

struct Stream<'a> {
    rem: &'a [u8],
}

impl<'a> Stream<'a> {
    fn peek(&self) -> Option<u8> {
        self.rem.first().copied()
    }

    fn expect_str(&mut self, s: &str) -> Result<(), DerivationError> {
        match self.rem.strip_prefix(s.as_bytes()) {
            Some(r) => {
                self.rem = r;
                Ok(())
            }
            None => format_err(format!("expected string '{s}'")),
        }
    }

    fn expect(&mut self, c: u8) -> Result<(), DerivationError> {
        match self.rem.split_first() {
            Some((&f, r)) if f == c => {
                self.rem = r;
                Ok(())
            }
            _ => format_err(format!("expected '{}' character", char::from(c))),
        }
    }

    /// `parseString`: a quoted string with escapes.
    fn string(&mut self) -> Result<Vec<u8>, DerivationError> {
        self.expect(b'"')?;
        let mut res = Vec::new();
        loop {
            let Some((&c, r)) = self.rem.split_first() else {
                return format_err("unterminated string in derivation");
            };
            self.rem = r;
            if c == b'"' {
                return Ok(res);
            } else if c == b'\\' {
                let Some((&e, r)) = self.rem.split_first() else {
                    return format_err("unterminated string in derivation");
                };
                self.rem = r;
                match unescape(e) {
                    Some(u) => res.push(u),
                    None => {
                        return format_err(format!(
                            "unknown escape '\\{}'",
                            String::from_utf8_lossy(&[e])
                        ));
                    }
                }
            } else if escape(c).is_some() {
                return format_err("invalid character in string");
            } else {
                res.push(c);
            }
        }
    }

    /// `parseUnquotedString`: verbatim, no escapes allowed.
    fn unquoted(&mut self) -> Result<&'a [u8], DerivationError> {
        self.expect(b'"')?;
        let Some(end) = self.rem.iter().position(|&c| c == b'"') else {
            return format_err("unterminated string in derivation");
        };
        let content = &self.rem[..end];
        self.rem = &self.rem[end + 1..];
        if content.contains(&b'\\') {
            return format_err("unexpected escape sequence in unquoted string");
        }
        Ok(content)
    }

    fn unquoted_utf8(&mut self, what: &str) -> Result<String, DerivationError> {
        let b = self.unquoted()?;
        String::from_utf8(b.to_vec()).or_else(|_| format_err(format!("{what} is not valid UTF-8")))
    }

    /// `parseStorePathString`.
    fn store_path_string(&mut self, windows: bool) -> Result<Cow<'a, [u8]>, DerivationError> {
        if windows {
            Ok(Cow::Owned(self.string()?))
        } else {
            Ok(Cow::Borrowed(self.unquoted()?))
        }
    }

    fn store_path(
        &mut self,
        store_dir: &StoreDir,
        windows: bool,
    ) -> Result<StorePath, DerivationError> {
        let s = self.store_path_string(windows)?;
        parse_store_path_canonical(store_dir, &String::from_utf8_lossy(&s))
    }

    /// `parseList`.
    fn list(
        &mut self,
        mut item: impl FnMut(&mut Self) -> Result<(), DerivationError>,
    ) -> Result<(), DerivationError> {
        self.expect(b'[')?;
        if self.peek() == Some(b']') {
            self.rem = &self.rem[1..];
            return Ok(());
        }
        loop {
            item(self)?;
            match self.rem.split_first() {
                Some((&b']', r)) => {
                    self.rem = r;
                    return Ok(());
                }
                Some((&b',', r)) => self.rem = r,
                Some((_, r)) => {
                    self.rem = r;
                    return format_err("invalid list");
                }
                None => return format_err("invalid list"),
            }
        }
    }

    /// `parseMap`: `[(k,v),…]` with strictly ascending keys.
    fn map<K: Ord, V>(
        &mut self,
        map: &mut BTreeMap<K, V>,
        mut key: impl FnMut(&mut Self) -> Result<K, DerivationError>,
        mut value: impl FnMut(&mut Self, &K) -> Result<V, DerivationError>,
        describe: impl Fn(&K) -> String,
    ) -> Result<(), DerivationError> {
        self.list(|s| {
            s.expect(b'(')?;
            let k = key(s)?;
            s.expect(b',')?;
            let v = value(s, &k)?;
            check_monotonic(map.keys().next_back(), &k, || describe(&k))?;
            map.insert(k, v);
            s.expect(b')')
        })
    }

    /// `parseStrings`: a strictly ascending set of unquoted strings.
    fn strings(&mut self) -> Result<BTreeSet<String>, DerivationError> {
        let mut res = BTreeSet::new();
        self.list(|s| {
            let item = s.unquoted_utf8("output name")?;
            check_monotonic(res.last(), &item, || format!("set item '{item}'"))?;
            res.insert(item);
            Ok(())
        })?;
        Ok(res)
    }
}

/// `checkMonotonic`.
fn check_monotonic<K: Ord>(
    last: Option<&K>,
    key: &K,
    describe: impl FnOnce() -> String,
) -> Result<(), DerivationError> {
    match last {
        Some(l) if l == key => format_err(format!("duplicate {}", describe())),
        Some(l) if l > key => {
            format_err(format!("{} does not appear in a sorted order", describe()))
        }
        _ => Ok(()),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Version {
    Traditional,
    DynamicDerivations,
}

fn parse_node(
    s: &mut Stream<'_>,
    version: Version,
    depth: usize,
) -> Result<InputNode, DerivationError> {
    if depth > MAX_NESTING {
        return format_err(format!(
            "inputDrvs entry is nested more than {MAX_NESTING} levels deep"
        ));
    }
    let mut node = InputNode::default();
    match (version, s.peek()) {
        (Version::Traditional, _) | (Version::DynamicDerivations, Some(b'[')) => {
            node.outputs = s.strings()?;
        }
        (Version::DynamicDerivations, Some(b'(')) => {
            s.expect(b'(')?;
            node.outputs = s.strings()?;
            s.expect(b',')?;
            s.map(
                &mut node.dynamic_outputs,
                |s| {
                    String::from_utf8(s.string()?)
                        .or_else(|_| format_err("output name is not valid UTF-8"))
                },
                |s, _| parse_node(s, version, depth + 1),
                |o| format!("output name '{o}'"),
            )?;
            s.expect(b')')?;
        }
        _ => return format_err("invalid inputDrvs entry in derivation"),
    }
    Ok(node)
}

/// Parse a `.drv` file (`derivation::parse`). `name` is the derivation
/// name (the store path name without `.drv`). `support_windows_store_dir`
/// is upstream's `defaultSupportWindowsStoreDir`: `false` on Unix.
pub fn parse(
    store_dir: &StoreDir,
    s: &[u8],
    name: &str,
    xp: ExperimentalFeatures,
    support_windows_store_dir: bool,
) -> Result<Derivation, DerivationError> {
    let win = support_windows_store_dir;
    let mut s = Stream { rem: s };
    s.expect(b'D')?;
    let version = match s.peek() {
        Some(b'e') => {
            s.expect_str("erive(")?;
            Version::Traditional
        }
        Some(b'r') => {
            s.expect_str("rvWithVersion(")?;
            let v = s.string()?;
            if v != b"xp-dyn-drv" {
                return format_err(format!(
                    "unknown derivation ATerm format version '{}'",
                    String::from_utf8_lossy(&v)
                ));
            }
            xp.require(
                ExperimentalFeature::DynamicDerivations,
                Some(&format!(
                    "derivation '{name}', ATerm format version 'xp-dyn-drv'"
                )),
            )?;
            s.expect(b',')?;
            Version::DynamicDerivations
        }
        _ => {
            return Err(DerivationError::Invalid(
                "derivation does not start with 'Derive' or 'DrvWithVersion'".to_owned(),
            ));
        }
    };

    let mut outputs = BTreeMap::new();
    s.map(
        &mut outputs,
        |s| s.unquoted_utf8("output name"),
        |s, output_name| {
            let path = s.store_path_string(win)?;
            s.expect(b',')?;
            let hash_algo = s.string()?;
            s.expect(b',')?;
            let hash = s.string()?;
            DerivationOutput::from_raw(
                store_dir,
                name,
                output_name,
                &String::from_utf8_lossy(&path),
                &String::from_utf8_lossy(&hash_algo),
                &String::from_utf8_lossy(&hash),
                xp,
            )
        },
        |o| format!("output name '{o}'"),
    )?;

    s.expect(b',')?;
    let mut inputs = DerivationInputs::default();
    s.map(
        &mut inputs.drvs,
        |s| {
            let p = s.store_path(store_dir, win)?;
            require_derivation(&p)?;
            Ok(p)
        },
        |s, key| {
            let node = parse_node(s, version, 0)?;
            if node.is_empty() {
                return format_err(format!(
                    "inputDrvs entry for '{}' specifies no outputs",
                    store_dir.display(key)
                ));
            }
            Ok(node)
        },
        |k| format!("input derivation '{}'", store_dir.display(k)),
    )?;

    s.expect(b',')?;
    s.list(|s| {
        let p = s.store_path(store_dir, win)?;
        check_monotonic(inputs.srcs.last(), &p, || {
            format!("store path '{}'", store_dir.display(&p))
        })?;
        inputs.srcs.insert(p);
        Ok(())
    })?;
    s.expect(b',')?;
    let platform = ByteString::from(s.unquoted()?);
    s.expect(b',')?;
    let builder = ByteString::from(s.string()?);

    s.expect(b',')?;
    let mut args = Vec::new();
    s.list(|s| {
        args.push(ByteString::from(s.string()?));
        Ok(())
    })?;

    s.expect(b',')?;
    let mut env = BTreeMap::new();
    s.map(
        &mut env,
        |s| Ok(ByteString::from(s.string()?)),
        |s, _| Ok(ByteString::from(s.string()?)),
        |k| format!("environment variable '{k}'"),
    )?;
    let structured_attrs = StructuredAttrs::try_extract(&mut env)?;

    s.expect(b')')?;
    if !s.rem.is_empty() {
        return format_err(format!(
            "expected end of file, found '{}'",
            String::from_utf8_lossy(s.rem)
        ));
    }
    Ok(Derivation {
        name: name.to_owned(),
        outputs,
        inputs,
        platform,
        builder,
        args,
        env,
        structured_attrs,
    })
}

/// `printString`.
pub(crate) fn print_string(out: &mut Vec<u8>, s: &[u8]) {
    out.push(b'"');
    for &c in s {
        match escape(c) {
            Some(e) => out.extend_from_slice(&[b'\\', e]),
            None => out.push(c),
        }
    }
    out.push(b'"');
}

fn print_unquoted(out: &mut Vec<u8>, s: &[u8]) {
    out.push(b'"');
    out.extend_from_slice(s);
    out.push(b'"');
}

fn print_store_path_string(out: &mut Vec<u8>, s: &str, windows: bool) {
    if windows {
        print_string(out, s.as_bytes());
    } else {
        print_unquoted(out, s.as_bytes());
    }
}

fn print_list<T>(
    out: &mut Vec<u8>,
    items: impl IntoIterator<Item = T>,
    mut f: impl FnMut(&mut Vec<u8>, T),
) {
    out.push(b'[');
    for (i, item) in items.into_iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        f(out, item);
    }
    out.push(b']');
}

fn print_unquoted_strings<'a>(out: &mut Vec<u8>, items: impl IntoIterator<Item = &'a String>) {
    print_list(out, items, |out, s| print_unquoted(out, s.as_bytes()));
}

fn print_node(out: &mut Vec<u8>, node: &InputNode) {
    if node.dynamic_outputs.is_empty() {
        print_unquoted_strings(out, &node.outputs);
    } else {
        out.push(b'(');
        print_unquoted_strings(out, &node.outputs);
        out.push(b',');
        print_list(out, &node.dynamic_outputs, |out, (name, child)| {
            out.push(b'(');
            print_unquoted(out, name.as_bytes());
            out.push(b',');
            print_node(out, child);
            out.push(b')');
        });
        out.push(b')');
    }
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for super::DerivationInputs {}
    impl Sealed for super::MaskedInputs {}
}

/// Inputs that have an ATerm rendering: full derivations and the masked
/// intermediate forms.
pub trait AtermInputs: sealed::Sealed {
    #[doc(hidden)]
    fn is_dynamic(&self) -> bool;
    #[doc(hidden)]
    fn print_drvs(&self, out: &mut Vec<u8>, store_dir: &StoreDir, windows: bool);
    #[doc(hidden)]
    fn srcs(&self) -> &BTreeSet<StorePath>;
}

impl AtermInputs for DerivationInputs {
    fn is_dynamic(&self) -> bool {
        self.has_dynamic_drv_dep()
    }
    fn print_drvs(&self, out: &mut Vec<u8>, store_dir: &StoreDir, windows: bool) {
        print_list(out, &self.drvs, |out, (p, node)| {
            out.push(b'(');
            print_store_path_string(out, &store_dir.display(p), windows);
            out.push(b',');
            print_node(out, node);
            out.push(b')');
        });
    }
    fn srcs(&self) -> &BTreeSet<StorePath> {
        &self.srcs
    }
}

impl AtermInputs for MaskedInputs {
    fn is_dynamic(&self) -> bool {
        false
    }
    fn print_drvs(&self, out: &mut Vec<u8>, _: &StoreDir, windows: bool) {
        print_list(out, &self.drvs, |out, (h, outputs)| {
            out.push(b'(');
            print_store_path_string(
                out,
                &h.to_string_as(crate::hash::HashFormat::Base16, false),
                windows,
            );
            out.push(b',');
            print_unquoted_strings(out, outputs);
            out.push(b')');
        });
    }
    fn srcs(&self) -> &BTreeSet<StorePath> {
        &self.srcs
    }
}

/// Print a derivation (`derivation::unparse`).
pub fn unparse<I: AtermInputs>(
    drv: &Derivation<I>,
    store_dir: &StoreDir,
    support_windows_store_dir: bool,
) -> Result<Vec<u8>, DerivationError> {
    let win = support_windows_store_dir;
    let mut out = Vec::with_capacity(4096);
    if drv.inputs.is_dynamic() {
        out.extend_from_slice(b"DrvWithVersion(");
        print_unquoted(&mut out, b"xp-dyn-drv");
        out.push(b',');
    } else {
        out.extend_from_slice(b"Derive(");
    }

    let mut raws = Vec::with_capacity(drv.outputs.len());
    for (name, output) in &drv.outputs {
        raws.push((name, output.to_raw(store_dir, &drv.name, name)?));
    }
    print_list(&mut out, &raws, |out, (name, raw)| {
        out.push(b'(');
        print_unquoted(out, name.as_bytes());
        out.push(b',');
        print_store_path_string(out, &raw.path, win);
        out.push(b',');
        print_unquoted(out, raw.hash_algo.as_bytes());
        out.push(b',');
        print_unquoted(out, raw.hash.as_bytes());
        out.push(b')');
    });

    out.push(b',');
    drv.inputs.print_drvs(&mut out, store_dir, win);
    out.push(b',');
    print_list(&mut out, drv.inputs.srcs(), |out, p| {
        print_store_path_string(out, &store_dir.display(p), win);
    });
    out.push(b',');
    print_unquoted(&mut out, &drv.platform);
    out.push(b',');
    print_string(&mut out, &drv.builder);
    out.push(b',');
    print_list(&mut out, &drv.args, |out, a| print_string(out, a));
    out.push(b',');

    StructuredAttrs::check_key_not_in_use(&drv.env)?;
    let print_env = |out: &mut Vec<u8>, env: &BTreeMap<ByteString, ByteString>| {
        print_list(out, env, |out, (k, v)| {
            out.push(b'(');
            print_string(out, k);
            out.push(b',');
            print_string(out, v);
            out.push(b')');
        });
    };
    match &drv.structured_attrs {
        Some(sa) => {
            let mut scratch = drv.env.clone();
            scratch.insert(StructuredAttrs::ENV_VAR_NAME.into(), sa.unparse().into());
            print_env(&mut out, &scratch);
        }
        None => print_env(&mut out, &drv.env),
    }
    out.push(b')');
    Ok(out)
}
