//! The `nix.conf` line format (`nix:src/libutil/configuration.cc`,
//! `parseConfigFiles`).

use std::path::{Path, PathBuf};

use crate::paths::canon_path;

/// Errors from parsing a configuration file.
///
/// Upstream treats all of these as fatal (`UsageError`/`Error` escape
/// `loadConfFile`), so they are errors here too. A file that exists but
/// cannot be read is *not* an error: upstream swallows the `SystemError`.
#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    /// Upstream: "syntax error in configuration line '%s' in %s".
    #[error("syntax error in configuration line '{line}' in '{path}'")]
    Syntax { line: String, path: PathBuf },
    /// Upstream: "file %s included from %s not found" (`include` only).
    #[error("file '{file}' included from '{from}' not found")]
    MissingInclude { file: PathBuf, from: PathBuf },
    /// A relative include from a source without a directory (`NIX_CONFIG`).
    /// Upstream fails in `canonPath` with "not an absolute path".
    #[error("not an absolute path: '{file}' (included from '{from}')")]
    RelativeInclude { file: PathBuf, from: PathBuf },
    /// A file includes itself, directly or indirectly. Upstream recurses
    /// until the stack overflows; we refuse instead.
    #[error("include cycle: '{file}' is already being included ({chain})")]
    IncludeCycle { file: PathBuf, chain: String },
}

/// One `name = value` assignment, in file order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigEntry {
    /// The setting name as written (may be an alias or `extra-…`).
    pub name: String,
    /// The value tokens joined by single spaces.
    pub value: String,
    /// The file (or `NIX_CONFIG`) the line came from.
    pub origin: PathBuf,
}

/// Parse `contents` read from `origin`, following `include`/`!include`
/// relative to `origin`'s directory.
///
/// Exactly upstream's format: lines split on `\n`; everything from the first
/// `#` is a comment (there is no quoting); tokens are separated by space,
/// tab or CR; the second token must be exactly `=` (so `a=b` is a syntax
/// error); `include` and `!include` take exactly one path and `!include`
/// tolerates a missing file.
pub fn parse_config(contents: &str, origin: &Path) -> Result<Vec<ConfigEntry>, ParseError> {
    let mut out = Vec::new();
    let mut stack = vec![identity(origin)];
    parse_into(contents, origin, &mut stack, &mut out)?;
    Ok(out)
}

fn identity(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

fn tokenize(s: &str) -> Vec<&str> {
    s.split([' ', '\t', '\n', '\r'])
        .filter(|t| !t.is_empty())
        .collect()
}

fn parse_into(
    contents: &str,
    path: &Path,
    stack: &mut Vec<PathBuf>,
    out: &mut Vec<ConfigEntry>,
) -> Result<(), ParseError> {
    for raw in contents.split('\n') {
        let line = raw.find('#').map_or(raw, |i| &raw[..i]);
        let tokens = tokenize(line);
        if tokens.is_empty() {
            continue;
        }
        let syntax = || ParseError::Syntax {
            line: line.to_owned(),
            path: path.to_path_buf(),
        };
        if tokens.len() < 2 {
            return Err(syntax());
        }
        let ignore_missing = match tokens[0] {
            "include" => Some(false),
            "!include" => Some(true),
            _ => None,
        };
        if let Some(ignore_missing) = ignore_missing {
            if tokens.len() != 2 {
                return Err(syntax());
            }
            let target = Path::new(tokens[1]);
            let joined = match path.parent() {
                _ if target.is_absolute() => target.to_path_buf(),
                Some(parent) => parent.join(target),
                None => target.to_path_buf(),
            };
            let file = canon_path(&joined).ok_or_else(|| ParseError::RelativeInclude {
                file: target.to_path_buf(),
                from: path.to_path_buf(),
            })?;
            // Upstream `pathExists` is an lstat.
            if std::fs::symlink_metadata(&file).is_ok() {
                let id = identity(&file);
                if stack.contains(&id) {
                    let chain = stack
                        .iter()
                        .map(|p| p.display().to_string())
                        .collect::<Vec<_>>()
                        .join(" -> ");
                    return Err(ParseError::IncludeCycle { file, chain });
                }
                // Upstream ignores read errors (`catch (SystemError &)`).
                if let Ok(bytes) = std::fs::read(&file) {
                    stack.push(id);
                    parse_into(&String::from_utf8_lossy(&bytes), &file, stack, out)?;
                    stack.pop();
                }
            } else if !ignore_missing {
                return Err(ParseError::MissingInclude {
                    file,
                    from: path.to_path_buf(),
                });
            }
            continue;
        }
        if tokens[1] != "=" {
            return Err(syntax());
        }
        out.push(ConfigEntry {
            name: tokens[0].to_owned(),
            value: tokens[2..].join(" "),
            origin: path.to_path_buf(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(entries: &[ConfigEntry]) -> Vec<(&str, &str)> {
        entries
            .iter()
            .map(|e| (e.name.as_str(), e.value.as_str()))
            .collect()
    }

    fn parse(s: &str) -> Result<Vec<ConfigEntry>, ParseError> {
        parse_config(s, Path::new("/nonexistent/nix.conf"))
    }

    // Mirrors nix:src/libutil-tests/config.cc applyConfigEmpty,
    // applyConfigEmptyWithComment, applyConfigAssignment,
    // applyConfigWithReassignedSetting.
    #[test]
    fn upstream_basic() {
        assert!(parse("").unwrap().is_empty());
        assert!(parse("# just a comment").unwrap().is_empty());
        let e = parse(
            "name-of-the-setting = value-from-file #useful comment\n# name-of-the-setting = foo\n",
        )
        .unwrap();
        assert_eq!(pairs(&e), [("name-of-the-setting", "value-from-file")]);
        let e = parse("name-of-the-setting = first-value\nname-of-the-setting = second-value\n")
            .unwrap();
        assert_eq!(e.len(), 2);
        assert_eq!(e[1].value, "second-value");
    }

    // Mirrors applyConfigInvalidThrows and applyConfigIncludeWithTwoPathsThrows.
    #[test]
    fn upstream_invalid() {
        assert!(matches!(
            parse("value == key"),
            Err(ParseError::Syntax { .. })
        ));
        assert!(matches!(parse("value "), Err(ParseError::Syntax { .. })));
        assert!(matches!(
            parse("include a b"),
            Err(ParseError::Syntax { .. })
        ));
    }

    #[test]
    fn tokenisation() {
        let e = parse("a =\tx   y\r\n  b = \nc = d#e f\n\n").unwrap();
        assert_eq!(pairs(&e), [("a", "x y"), ("b", ""), ("c", "d")]);
        // No whitespace around `=`: one token, so a syntax error.
        assert!(matches!(parse("a=b"), Err(ParseError::Syntax { .. })));
        assert!(matches!(parse("a b c"), Err(ParseError::Syntax { .. })));
        // `#` starts a comment even inside a value; there is no quoting.
        let e = parse("k = \"a#b\"").unwrap();
        assert_eq!(e[0].value, "\"a");
    }

    // Mirrors applyConfigFailsOnMissingIncludes.
    #[test]
    fn missing_includes() {
        let e = parse("!include /nonexistent/x.conf\na = b").unwrap();
        assert_eq!(pairs(&e), [("a", "b")]);
        assert!(matches!(
            parse("include /nonexistent/x.conf"),
            Err(ParseError::MissingInclude { .. })
        ));
    }

    #[test]
    fn includes_relative_and_ordered() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(sub.join("inner.conf"), "x = inner\ny = inner\n").unwrap();
        std::fs::write(sub.join("mid.conf"), "include inner.conf\ny = mid\n").unwrap();
        let main = dir.path().join("nix.conf");
        let text = "x = top\ninclude sub/mid.conf\n!include missing.conf\nz = top\n";
        std::fs::write(&main, text).unwrap();
        let e = parse_config(text, &main).unwrap();
        assert_eq!(
            pairs(&e),
            [
                ("x", "top"),
                ("x", "inner"),
                ("y", "inner"),
                ("y", "mid"),
                ("z", "top")
            ]
        );
        assert_eq!(e[1].origin, sub.join("inner.conf"));
    }

    #[test]
    fn include_cycles_error() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a.conf");
        let b = dir.path().join("b.conf");
        std::fs::write(&a, "include b.conf\n").unwrap();
        std::fs::write(&b, "!include ./a.conf\n").unwrap();
        let err = parse_config("include b.conf\n", &a).unwrap_err();
        assert!(matches!(err, ParseError::IncludeCycle { .. }), "{err}");
        // Self-include.
        std::fs::write(&a, "k = v\ninclude a.conf\n").unwrap();
        assert!(matches!(
            parse_config("k = v\ninclude a.conf\n", &a),
            Err(ParseError::IncludeCycle { .. })
        ));
        // Including the same file twice (not nested) is fine.
        std::fs::write(&b, "k = v\n").unwrap();
        let e = parse_config("include b.conf\ninclude b.conf\n", &a).unwrap();
        assert_eq!(e.len(), 2);
    }

    #[test]
    fn unreadable_include_is_ignored() {
        let dir = tempfile::tempdir().unwrap();
        // A directory exists but cannot be read as a file.
        let e = parse_config("include .\na = b\n", &dir.path().join("nix.conf")).unwrap();
        assert_eq!(pairs(&e), [("a", "b")]);
    }

    #[test]
    fn relative_include_from_nix_config_errors() {
        assert!(matches!(
            parse_config("include foo.conf", Path::new("NIX_CONFIG")),
            Err(ParseError::RelativeInclude { .. })
        ));
        assert!(parse_config("!include /nonexistent/foo.conf", Path::new("NIX_CONFIG")).is_ok());
    }
}
