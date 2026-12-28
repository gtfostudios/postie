//! `.netrc` credential lookup supporting `machine`, `default`, `login`, `password`, and `macdef`.

use std::env;
use std::fs;
use std::path::PathBuf;

use crate::error::PostieError;

/// Single credential pair resolved from a `.netrc` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetrcEntry {
    pub machine: Option<String>,
    pub login: String,
    pub password: String,
}

/// Resolves the default `.netrc` file path (`$NETRC`, `$HOME/.netrc`, or Windows `%USERPROFILE%`).
#[must_use]
pub fn default_netrc_path() -> Option<PathBuf> {
    if let Some(p) = env::var_os("NETRC").filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(p));
    }
    if let Some(home) = env::var_os("HOME").filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(home).join(".netrc"));
    }
    #[cfg(windows)]
    if let Some(profile) = env::var_os("USERPROFILE").filter(|s| !s.is_empty()) {
        let base = PathBuf::from(profile);
        let under = base.join("_netrc");
        if under.is_file() {
            return Some(under);
        }
        return Some(base.join(".netrc"));
    }
    None
}

/// Looks up `host` in an explicit `--netrc-file` or the default `.netrc` location.
///
/// Missing default files return `Ok(None)`; an explicit unreadable file returns `ReadFileError`.
///
/// # Errors
/// Returns [`PostieError::ReadFileError`] if an explicitly requested file cannot be read.
pub fn lookup_credentials(
    host: &str,
    explicit_path: Option<&str>,
) -> Result<Option<(String, String)>, PostieError> {
    let path = match explicit_path {
        Some(p) => PathBuf::from(p),
        None => match default_netrc_path() {
            Some(p) => p,
            None => return Ok(None),
        },
    };
    let content = match fs::read_to_string(&path) {
        Ok(c) => c,
        Err(e) if explicit_path.is_none() && e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(None);
        }
        Err(e) => {
            return Err(PostieError::ReadFileError(format!(
                "cannot read netrc file {}: {e}",
                path.display()
            )));
        }
    };
    Ok(find_in_str(&content, host))
}

/// Parses `.netrc` contents and returns `(login, password)` for `host`.
/// Exact `machine` matches take precedence over `default`.
#[must_use]
pub fn find_in_str(content: &str, host: &str) -> Option<(String, String)> {
    let target = host.to_ascii_lowercase();
    let mut default_entry: Option<(String, String)> = None;
    let mut current: Option<(Option<String>, Option<String>, Option<String>)> = None;

    let mut lines = content.lines();
    let mut tokens: Vec<String> = Vec::new();
    while let Some(line) = lines.next() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        // Strip inline tokens, handling `macdef` by skipping until the next blank line.
        let mut iter = split_netrc_tokens(trimmed).into_iter();
        while let Some(tok) = iter.next() {
            if tok == "macdef" {
                // Consume macro name and all subsequent lines until empty line.
                let _ = iter.next();
                for mac_line in lines.by_ref() {
                    if mac_line.trim().is_empty() {
                        break;
                    }
                }
                break;
            }
            tokens.push(tok);
        }
    }

    let mut idx = 0;
    let commit = |slot: Option<(Option<String>, Option<String>, Option<String>)>,
                  default_out: &mut Option<(String, String)>|
     -> Option<(String, String)> {
        let (mach, login, pass) = slot?;
        let user = login?;
        let pw = pass.unwrap_or_default();
        match mach {
            Some(m) if m.to_ascii_lowercase() == target => Some((user, pw)),
            None => {
                if default_out.is_none() {
                    *default_out = Some((user, pw));
                }
                None
            }
            _ => None,
        }
    };

    while idx < tokens.len() {
        match tokens[idx].as_str() {
            "machine" => {
                if let Some(hit) = commit(current.take(), &mut default_entry) {
                    return Some(hit);
                }
                let name = tokens.get(idx + 1).cloned();
                current = Some((name, None, None));
                idx += 2;
            }
            "default" => {
                if let Some(hit) = commit(current.take(), &mut default_entry) {
                    return Some(hit);
                }
                current = Some((None, None, None));
                idx += 1;
            }
            "login" => {
                if let (Some(slot), Some(val)) = (current.as_mut(), tokens.get(idx + 1)) {
                    slot.1 = Some(val.clone());
                }
                idx += 2;
            }
            "password" => {
                if let (Some(slot), Some(val)) = (current.as_mut(), tokens.get(idx + 1)) {
                    slot.2 = Some(val.clone());
                }
                idx += 2;
            }
            "account" => {
                idx += 2;
            }
            _ => {
                idx += 1;
            }
        }
    }

    if let Some(hit) = commit(current.take(), &mut default_entry) {
        return Some(hit);
    }
    default_entry
}

fn split_netrc_tokens(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = line.chars().peekable();
    while let Some(&ch) = chars.peek() {
        if ch.is_ascii_whitespace() {
            chars.next();
            continue;
        }
        if ch == '#' {
            break;
        }
        if ch == '"' {
            chars.next();
            let mut tok = String::new();
            while let Some(c) = chars.next() {
                if c == '\\' {
                    if let Some(esc) = chars.next() {
                        tok.push(esc);
                    }
                } else if c == '"' {
                    break;
                } else {
                    tok.push(c);
                }
            }
            out.push(tok);
        } else {
            let mut tok = String::new();
            while let Some(&c) = chars.peek() {
                if c.is_ascii_whitespace() || c == '#' {
                    break;
                }
                tok.push(c);
                chars.next();
            }
            out.push(tok);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::find_in_str;

    #[test]
    fn matches_machine_case_insensitive_and_default_fallback() {
        let content = "\
# comment
machine api.example.com login alice password \"s3cr3t!\"
macdef init
  echo ignore machine fake.example.com login bad password bad

default login fallback password anon
";
        assert_eq!(
            find_in_str(content, "API.EXAMPLE.COM"),
            Some(("alice".into(), "s3cr3t!".into()))
        );
        assert_eq!(
            find_in_str(content, "other.example.com"),
            Some(("fallback".into(), "anon".into()))
        );
        assert_eq!(
            find_in_str(content, "fake.example.com"),
            Some(("fallback".into(), "anon".into()))
        );
    }
}
