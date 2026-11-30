//! Stable diagnostic IDs. IDs are never reused or renumbered.

use crate::policy::Severity;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rule {
    pub id: &'static str,
    pub name: &'static str,
    pub default: Severity,
    pub help: &'static str,
}

macro_rules! rules {
    ($($c:ident = $id:literal, $name:literal, $sev:ident, $help:literal;)*) => {
        $(pub const $c: Rule = Rule { id: $id, name: $name, default: Severity::$sev, help: $help };)*
        pub const ALL: &[Rule] = &[$($c),*];
    };
}

rules! {
    DENIED = "PSA001", "denied-path", Error, "File matches a `deny` pattern.";
    SENSITIVE = "PSA002", "sensitive-name", Error, "Filename looks like a credential or secret.";
    ARTIFACT = "PSA003", "build-artifact", Warning, "File looks like a generated build/test artifact.";
    FILE_TOO_LARGE = "PSA004", "file-too-large", Error, "File exceeds `max_file_size`.";
    PACKAGE_TOO_LARGE = "PSA005", "package-too-large", Error, "Total uncompressed size exceeds `max_total_size`.";
    MISSING_REQUIRED = "PSA006", "missing-required", Error, "No published file matches a `required` pattern.";
    NOT_ALLOWED = "PSA007", "not-allowlisted", Error, "File is not matched by any `allow` pattern.";
    BASELINE_ADDED = "PSA008", "baseline-added", Warning, "File is published but not in the baseline.";
    BASELINE_REMOVED = "PSA009", "baseline-removed", Warning, "File is in the baseline but no longer published.";
    CONTENT_MATCH = "PSA010", "content-match", Error, "An opt-in content rule matched (contents are never printed).";
    PATH_ESCAPE = "PSA011", "path-escape", Error, "Path or symlink target escapes the package root.";
    CARGO_ERROR = "PSA012", "cargo-error", Error, "Cargo could not list the package; the file set is unknown.";
    BASELINE_MISSING = "PSA013", "baseline-missing", Note, "Configured baseline file does not exist yet.";
    SYMLINK = "PSA014", "symlink", Note, "Published file is a symlink; Cargo packages the target's contents.";
    UNREADABLE = "PSA015", "unreadable", Warning, "File metadata or contents could not be read.";
}

pub fn by_id(id: &str) -> Option<Rule> {
    ALL.iter().copied().find(|r| r.id == id)
}
