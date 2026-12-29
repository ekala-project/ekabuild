//! A `.netrc` parser with curl's lookup (`CURLOPT_NETRC = CURL_NETRC_OPTIONAL`):
//! the first `machine` entry whose name equals the host, else `default`.
//! Tokens are separated by whitespace and may be double-quoted (curl ≥
//! 7.84); `macdef` bodies run to the next blank line.
//!
//! Used by substituters (`netrc-file`, as upstream's
//! `CURLOPT_NETRC_FILE`/`CURL_NETRC_OPTIONAL` in
//! `nix:src/libstore/filetransfer.cc`) and by `builtin:fetchurl`.

/// Credentials for one host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credentials {
    pub login: String,
    pub password: String,
}

#[derive(Debug, Default)]
struct Entry {
    machine: Option<String>,
    login: Option<String>,
    password: Option<String>,
}

fn tokens(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut lines = s.lines();
    while let Some(line) = lines.next() {
        let mut macdef = false;
        let mut chars = line.chars().peekable();
        loop {
            while chars.peek().is_some_and(|c| c.is_whitespace()) {
                chars.next();
            }
            let Some(&c) = chars.peek() else { break };
            if c == '#' && out.last().is_none_or(|t: &String| t != "password") {
                break;
            }
            let mut tok = String::new();
            if c == '"' {
                chars.next();
                while let Some(c) = chars.next() {
                    match c {
                        '"' => break,
                        '\\' => {
                            if let Some(e) = chars.next() {
                                tok.push(match e {
                                    'n' => '\n',
                                    'r' => '\r',
                                    't' => '\t',
                                    o => o,
                                });
                            }
                        }
                        o => tok.push(o),
                    }
                }
            } else {
                while let Some(&c) = chars.peek() {
                    if c.is_whitespace() {
                        break;
                    }
                    tok.push(c);
                    chars.next();
                }
            }
            macdef |= tok == "macdef";
            out.push(tok);
        }
        if macdef {
            // Skip the macro body: up to and including the next empty line.
            for l in lines.by_ref() {
                if l.trim().is_empty() {
                    break;
                }
            }
        }
    }
    out
}

/// The credentials `netrc` holds for `host`, if any.
pub fn lookup(netrc: &str, host: &str) -> Option<Credentials> {
    let toks = tokens(netrc);
    let mut entries: Vec<Entry> = Vec::new();
    let mut it = toks.into_iter();
    while let Some(t) = it.next() {
        match t.as_str() {
            "machine" => entries.push(Entry {
                machine: Some(it.next().unwrap_or_default()),
                ..Entry::default()
            }),
            "default" => entries.push(Entry::default()),
            "login" | "password" | "account" => {
                let v = it.next().unwrap_or_default();
                if let Some(e) = entries.last_mut() {
                    match t.as_str() {
                        "login" => e.login = Some(v),
                        "password" => e.password = Some(v),
                        _ => {}
                    }
                }
            }
            "macdef" => {
                it.next();
            }
            _ => {}
        }
    }
    let found = entries
        .iter()
        .find(|e| {
            e.machine
                .as_deref()
                .is_some_and(|m| m.eq_ignore_ascii_case(host))
        })
        .or_else(|| entries.iter().find(|e| e.machine.is_none()))?;
    Some(Credentials {
        login: found.login.clone().unwrap_or_default(),
        password: found.password.clone().unwrap_or_default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_machine_and_default() {
        let n = "# comment\nmachine a.example login u1 password p1\n\
                 machine b.example\n  login \"u 2\"\n  password p#2\n\
                 macdef init\ncd /\n\ndefault login anon password x\n";
        assert_eq!(
            lookup(n, "a.example"),
            Some(Credentials {
                login: "u1".into(),
                password: "p1".into()
            })
        );
        assert_eq!(
            lookup(n, "B.example"),
            Some(Credentials {
                login: "u 2".into(),
                password: "p#2".into()
            })
        );
        assert_eq!(
            lookup(n, "c.example"),
            Some(Credentials {
                login: "anon".into(),
                password: "x".into()
            })
        );
        assert_eq!(lookup("machine a login u password p", "z"), None);
    }
}
