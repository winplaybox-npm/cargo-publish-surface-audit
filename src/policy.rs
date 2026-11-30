//! Versioned policy schema (`.cargo/publish-surface.toml`).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

pub const POLICY_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Note,
    Warning,
    Error,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Severity::Note => "note",
            Severity::Warning => "warning",
            Severity::Error => "error",
        })
    }
}

/// Severity override for a rule; `off` disables it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Off,
    Note,
    Warning,
    Error,
}

impl Level {
    pub fn severity(self) -> Option<Severity> {
        match self {
            Level::Off => None,
            Level::Note => Some(Severity::Note),
            Level::Warning => Some(Severity::Warning),
            Level::Error => Some(Severity::Error),
        }
    }
}

/// Byte size: an integer, or a string such as `"512KiB"`, `"10MB"`, `"1.5MiB"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "SizeRepr", into = "u64")]
pub struct Size(pub u64);

impl From<Size> for u64 {
    fn from(s: Size) -> u64 {
        s.0
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum SizeRepr {
    Int(u64),
    Str(String),
}

impl TryFrom<SizeRepr> for Size {
    type Error = String;
    fn try_from(r: SizeRepr) -> Result<Self, String> {
        match r {
            SizeRepr::Int(n) => Ok(Size(n)),
            SizeRepr::Str(s) => parse_size(&s).map(Size),
        }
    }
}

pub fn parse_size(s: &str) -> Result<u64, String> {
    let t = s.trim();
    let split = t
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(t.len());
    let (num, unit) = t.split_at(split);
    let n: f64 = num.parse().map_err(|_| format!("invalid size {s:?}"))?;
    let mult: u64 = match unit.trim().to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "k" | "kb" => 1000,
        "kib" => 1 << 10,
        "m" | "mb" => 1_000_000,
        "mib" => 1 << 20,
        "g" | "gb" => 1_000_000_000,
        "gib" => 1 << 30,
        _ => return Err(format!("invalid size unit in {s:?}")),
    };
    if !n.is_finite() || n < 0.0 {
        return Err(format!("invalid size {s:?}"));
    }
    Ok((n * mult as f64).round() as u64)
}

/// Opt-in check that reads file contents. Never reports the matched text.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ContentRule {
    pub id: String,
    #[serde(default = "all_paths")]
    pub paths: Vec<String>,
    pub contains: Vec<String>,
    #[serde(default)]
    pub severity: Option<Severity>,
    #[serde(default)]
    pub message: Option<String>,
}

fn all_paths() -> Vec<String> {
    vec!["**".into()]
}

fn yes() -> bool {
    true
}

fn version_one() -> u32 {
    POLICY_VERSION
}

fn default_content_limit() -> Size {
    Size(1 << 20)
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default = "version_one")]
    pub version: u32,
    /// Files that must never be published.
    #[serde(default)]
    pub deny: Vec<String>,
    /// If non-empty, every published file must match one of these.
    #[serde(default)]
    pub allow: Vec<String>,
    /// Each pattern must match at least one published file.
    #[serde(default)]
    pub required: Vec<String>,
    #[serde(default)]
    pub max_file_size: Option<Size>,
    #[serde(default)]
    pub max_total_size: Option<Size>,
    /// Built-in sensitive filename list (keys, `.env`, credentials ...).
    #[serde(default = "yes")]
    pub sensitive_names: bool,
    #[serde(default)]
    pub extra_sensitive: Vec<String>,
    /// Paths exempt from sensitive-name findings.
    #[serde(default)]
    pub ignore_sensitive: Vec<String>,
    /// Built-in build/test artifact list (`target/`, `*.o`, `.DS_Store` ...).
    #[serde(default = "yes")]
    pub artifacts: bool,
    #[serde(default)]
    pub extra_artifacts: Vec<String>,
    /// Baseline file, relative to the policy file's directory's parent
    /// (i.e. the directory containing `.cargo/`) unless absolute.
    #[serde(default)]
    pub baseline: Option<PathBuf>,
    /// Per-rule overrides keyed by rule ID (`PSA004 = "warning"`, `PSA003 = "off"`).
    #[serde(default)]
    pub severity: BTreeMap<String, Level>,
    #[serde(default)]
    pub content_rules: Vec<ContentRule>,
    /// Maximum bytes read per file for content rules.
    #[serde(default = "default_content_limit")]
    pub max_content_bytes: Size,
}

impl Default for Policy {
    fn default() -> Self {
        toml::from_str("").expect("empty policy parses")
    }
}

#[derive(Debug)]
pub struct PolicyError(pub String);

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PolicyError {}

impl Policy {
    pub fn parse(text: &str) -> Result<Policy, PolicyError> {
        let p: Policy = toml::from_str(text).map_err(|e| PolicyError(format!("policy: {e}")))?;
        p.validate()?;
        Ok(p)
    }

    pub fn load(path: &Path) -> Result<Policy, PolicyError> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| PolicyError(format!("policy {}: {e}", path.display())))?;
        let mut p = Policy::parse(&text)
            .map_err(|e| PolicyError(format!("{}: {}", path.display(), e.0)))?;
        if let Some(b) = &p.baseline {
            if b.is_relative() {
                let dir = path.parent().unwrap_or(Path::new("."));
                let base = if dir.file_name().is_some_and(|n| n == ".cargo") {
                    dir.parent().unwrap_or(dir)
                } else {
                    dir
                };
                p.baseline = Some(base.join(b));
            }
        }
        Ok(p)
    }

    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.version != POLICY_VERSION {
            return Err(PolicyError(format!(
                "unsupported policy version {} (expected {POLICY_VERSION})",
                self.version
            )));
        }
        for id in self.severity.keys() {
            if !crate::rules::ALL.iter().any(|r| r.id == id) {
                return Err(PolicyError(format!("unknown rule id {id:?} in [severity]")));
            }
        }
        let mut seen = std::collections::BTreeSet::new();
        for r in &self.content_rules {
            if r.id.trim().is_empty()
                || r.contains.is_empty()
                || r.contains.iter().any(String::is_empty)
            {
                return Err(PolicyError(
                    "content rule needs a non-empty id and non-empty `contains` strings".into(),
                ));
            }
            if !seen.insert(&r.id) {
                return Err(PolicyError(format!("duplicate content rule id {:?}", r.id)));
            }
        }
        Ok(())
    }
}

pub const BUILTIN_SENSITIVE: &[&str] = &[
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.keystore",
    "*.kdbx",
    "*.tfstate",
    "*.tfvars",
    "id_rsa*",
    "id_dsa*",
    "id_ecdsa*",
    "id_ed25519*",
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".git-credentials",
    "credentials",
    "credentials.json",
    "secrets.*",
    "*.secret",
    "service-account*.json",
];

pub const SENSITIVE_EXCEPTIONS: &[&str] =
    &[".env.example", ".env.sample", ".env.template", ".env.dist"];

pub const BUILTIN_ARTIFACTS: &[&str] = &[
    "**/target/**",
    "**/node_modules/**",
    "**/__pycache__/**",
    "**/coverage/**",
    "*.o",
    "*.obj",
    "*.a",
    "*.lib",
    "*.so",
    "*.dylib",
    "*.dll",
    "*.exe",
    "*.pdb",
    "*.rlib",
    "*.rmeta",
    "*.profraw",
    "*.profdata",
    "*.pyc",
    "*.log",
    "*.tmp",
    "*.swp",
    "*.bak",
    ".DS_Store",
    "Thumbs.db",
    "*.crate",
];
