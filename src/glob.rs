//! Deterministic, slash-separated glob matching used by every policy rule.
//!
//! * `*` matches any run of characters except `/`, `?` one character except `/`,
//!   `[abc]` / `[a-z]` / `[!a]` a character class.
//! * `**` as a whole segment matches zero or more segments.
//! * A pattern without `/` matches any single path component
//!   (`*.pem` matches `a/b/key.pem`, `fixtures` matches `tests/fixtures/x`).
//! * A pattern with `/` is anchored at the package root; a leading `/` or `./`
//!   is ignored and a trailing `/` means "everything below".
//!
//! Matching is case-sensitive on every platform so results are reproducible.

pub fn glob_match(pattern: &str, path: &str) -> bool {
    let mut p = pattern.trim();
    while let Some(rest) = p.strip_prefix("./") {
        p = rest;
    }
    if p.is_empty() {
        return false;
    }
    let comps: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if !p.contains('/') {
        return comps
            .iter()
            .any(|c| segment_match(p.as_bytes(), c.as_bytes()));
    }
    let p = p.trim_start_matches('/');
    let owned;
    let p = if let Some(dir) = p.strip_suffix('/') {
        owned = format!("{dir}/**");
        owned.as_str()
    } else {
        p
    };
    let parts: Vec<&str> = p.split('/').filter(|s| !s.is_empty()).collect();
    match_parts(&parts, &comps)
}

pub fn any_match(patterns: &[String], path: &str) -> bool {
    patterns.iter().any(|p| glob_match(p, path))
}

fn match_parts(p: &[&str], s: &[&str]) -> bool {
    match p.first() {
        None => s.is_empty(),
        Some(&"**") => (0..=s.len()).any(|i| match_parts(&p[1..], &s[i..])),
        Some(seg) => {
            !s.is_empty()
                && segment_match(seg.as_bytes(), s[0].as_bytes())
                && match_parts(&p[1..], &s[1..])
        }
    }
}

fn segment_match(p: &[u8], s: &[u8]) -> bool {
    let (mut pi, mut si) = (0usize, 0usize);
    let (mut star, mut mark) = (None::<usize>, 0usize);
    while si < s.len() {
        if pi < p.len() {
            match p[pi] {
                b'*' => {
                    star = Some(pi);
                    mark = si;
                    pi += 1;
                    continue;
                }
                b'?' => {
                    pi += 1;
                    si += 1;
                    continue;
                }
                b'[' => {
                    if let Some((matched, next)) = class_match(&p[pi..], s[si]) {
                        if matched {
                            pi += next;
                            si += 1;
                            continue;
                        }
                    } else if s[si] == b'[' {
                        pi += 1;
                        si += 1;
                        continue;
                    }
                }
                c if c == s[si] => {
                    pi += 1;
                    si += 1;
                    continue;
                }
                _ => {}
            }
        }
        match star {
            Some(st) => {
                pi = st + 1;
                mark += 1;
                si = mark;
            }
            None => return false,
        }
    }
    p[pi..].iter().all(|&c| c == b'*')
}

/// Returns (matched, pattern bytes consumed) or None for an unterminated class.
fn class_match(p: &[u8], c: u8) -> Option<(bool, usize)> {
    let mut i = 1;
    let negate = matches!(p.get(1), Some(b'!') | Some(b'^'));
    if negate {
        i += 1;
    }
    let mut matched = false;
    let mut first = true;
    while i < p.len() {
        if p[i] == b']' && !first {
            return Some((matched != negate, i + 1));
        }
        first = false;
        if i + 2 < p.len() && p[i + 1] == b'-' && p[i + 2] != b']' {
            if p[i] <= c && c <= p[i + 2] {
                matched = true;
            }
            i += 3;
        } else {
            if p[i] == c {
                matched = true;
            }
            i += 1;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::glob_match as m;

    #[test]
    fn basics() {
        assert!(m("*.pem", "a/b/key.pem"));
        assert!(m("fixtures", "tests/fixtures/x.json"));
        assert!(!m("*.pem", "a/pem"));
        assert!(m("src/*.rs", "src/lib.rs"));
        assert!(!m("src/*.rs", "src/a/lib.rs"));
        assert!(m("src/**/*.rs", "src/lib.rs"));
        assert!(m("src/**/*.rs", "src/a/b/lib.rs"));
        assert!(m("/tests/data/", "tests/data/big.bin"));
        assert!(m("./README*", "README.md"));
        assert!(!m("README*", "docs/readme.md"));
        assert!(m("**", "anything/at/all"));
        assert!(m("file?.txt", "file1.txt"));
        assert!(m("[a-c]x", "bx"));
        assert!(!m("[!a-c]x", "bx"));
        assert!(m("[]x", "[]x"));
        assert!(m("a[", "a["));
        assert!(!m("", "x"));
        assert!(m("**/target/**", "target/debug/x"));
        assert!(m("*a*b", "xxaxxb"));
        assert!(!m("*a*b", "xxaxxbc"));
    }
}
