use crate::cargo::{Cargo, Member, Workspace};
use crate::glob::{any_match, glob_match};
use crate::policy::{Policy, Severity, BUILTIN_ARTIFACTS, BUILTIN_SENSITIVE, SENSITIVE_EXCEPTIONS};
use crate::rules::{self, Rule};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

/// Files Cargo writes into the `.crate` itself rather than copying from disk.
pub const GENERATED: &[&str] = &[
    "Cargo.toml",
    "Cargo.toml.orig",
    "Cargo.lock",
    ".cargo_vcs_info.json",
];

#[derive(Debug, Clone, Default)]
pub struct Config {
    pub policy: Policy,
    /// Package names to audit. Empty: the package at `manifest_path`, or every
    /// publishable member when it is a virtual workspace manifest.
    pub packages: Vec<String>,
    /// Audit every publishable workspace member.
    pub workspace: bool,
    pub cargo: Cargo,
    /// Overrides `policy.baseline`.
    pub baseline: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PackagedFile {
    pub path: String,
    pub size: u64,
    #[serde(skip_serializing_if = "std::ops::Not::not", default)]
    pub generated: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not", default)]
    pub symlink: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PackageReport {
    pub name: String,
    pub version: String,
    pub manifest_path: String,
    pub file_count: usize,
    pub total_size: u64,
    pub files: Vec<PackagedFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Diagnostic {
    pub package: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub path: Option<String>,
    pub rule_id: String,
    pub rule: String,
    pub severity: Severity,
    pub message: String,
    pub manifest_path: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub size: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditReport {
    pub tool: String,
    pub version: String,
    pub policy_version: u32,
    pub packages: Vec<PackageReport>,
    pub diagnostics: Vec<Diagnostic>,
}

impl AuditReport {
    pub fn count(&self, sev: Severity) -> usize {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == sev)
            .count()
    }

    pub fn max_severity(&self) -> Option<Severity> {
        self.diagnostics.iter().map(|d| d.severity).max()
    }

    pub fn baseline(&self) -> Baseline {
        Baseline {
            version: 1,
            packages: self
                .packages
                .iter()
                .map(|p| {
                    (
                        p.name.clone(),
                        p.files.iter().map(|f| f.path.clone()).collect(),
                    )
                })
                .collect(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Baseline {
    pub version: u32,
    pub packages: BTreeMap<String, Vec<String>>,
}

impl Baseline {
    pub fn load(path: &Path) -> Result<Option<Baseline>, String> {
        match std::fs::read_to_string(path) {
            Ok(t) => serde_json::from_str(&t)
                .map(Some)
                .map_err(|e| format!("baseline {}: {e}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("baseline {}: {e}", path.display())),
        }
    }

    pub fn write(&self, path: &Path) -> Result<(), String> {
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        let mut s = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        s.push('\n');
        std::fs::write(path, s).map_err(|e| format!("{}: {e}", path.display()))
    }
}

#[derive(Debug)]
pub struct AuditError(pub String);

impl std::fmt::Display for AuditError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for AuditError {}

/// Resolve which workspace members to audit.
pub fn select_members(
    ws: &Workspace,
    manifest: &Path,
    cfg: &Config,
) -> Result<Vec<Member>, AuditError> {
    if !cfg.packages.is_empty() {
        let mut out = Vec::new();
        for name in &cfg.packages {
            match ws.members.iter().find(|m| &m.name == name) {
                Some(m) => out.push(m.clone()),
                None => {
                    return Err(AuditError(format!(
                        "package {name:?} is not a member of this workspace"
                    )))
                }
            }
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out.dedup_by(|a, b| a.name == b.name);
        return Ok(out);
    }
    let manifest = canonical(manifest);
    if !cfg.workspace {
        if let Some(m) = ws
            .members
            .iter()
            .find(|m| canonical(&m.manifest_path) == manifest)
        {
            return Ok(vec![m.clone()]);
        }
    }
    Ok(ws
        .members
        .iter()
        .filter(|m| m.publishable)
        .cloned()
        .collect())
}

fn canonical(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

/// Audit the publish file set of the selected package(s). Read-only: Cargo is
/// only asked to list files; nothing is built, published or modified.
pub fn audit_package(manifest_path: &Path, cfg: &Config) -> Result<AuditReport, AuditError> {
    cfg.policy.validate().map_err(|e| AuditError(e.0))?;
    let ws = cfg.cargo.workspace(manifest_path).map_err(AuditError)?;
    let members = select_members(&ws, manifest_path, cfg)?;
    if members.is_empty() {
        return Err(AuditError("no publishable packages selected".into()));
    }
    let baseline_path = cfg.baseline.clone().or_else(|| cfg.policy.baseline.clone());
    let baseline = match &baseline_path {
        Some(p) => Baseline::load(p).map_err(AuditError)?,
        None => None,
    };
    let mut report = AuditReport {
        tool: env!("CARGO_PKG_NAME").into(),
        version: env!("CARGO_PKG_VERSION").into(),
        policy_version: cfg.policy.version,
        packages: Vec::new(),
        diagnostics: Vec::new(),
    };
    let mut ctx = Ctx {
        policy: &cfg.policy,
        diags: Vec::new(),
    };
    for m in &members {
        let manifest_rel = rel_display(&ws.root, &m.manifest_path);
        match cfg.cargo.package_list(m) {
            Ok(list) => {
                let pkg = ctx.check_member(
                    m,
                    &ws,
                    &manifest_rel,
                    &list,
                    baseline.as_ref(),
                    baseline_path.as_deref(),
                );
                report.packages.push(pkg);
            }
            Err(e) => ctx.push(
                rules::CARGO_ERROR,
                &m.name,
                &manifest_rel,
                None,
                None,
                format!("cargo package --list failed: {e}"),
            ),
        }
    }
    ctx.diags.sort();
    ctx.diags.dedup();
    report.diagnostics = ctx.diags;
    Ok(report)
}

fn rel_display(base: &Path, p: &Path) -> String {
    p.strip_prefix(base)
        .unwrap_or(p)
        .to_string_lossy()
        .replace('\\', "/")
}

struct Ctx<'a> {
    policy: &'a Policy,
    diags: Vec<Diagnostic>,
}

impl Ctx<'_> {
    fn push(
        &mut self,
        rule: Rule,
        pkg: &str,
        manifest: &str,
        path: Option<&str>,
        size: Option<u64>,
        message: String,
    ) {
        let sev = match self.policy.severity.get(rule.id) {
            Some(level) => match level.severity() {
                Some(s) => s,
                None => return,
            },
            None => rule.default,
        };
        self.diags.push(Diagnostic {
            package: pkg.into(),
            path: path.map(str::to_string),
            rule_id: rule.id.into(),
            rule: rule.name.into(),
            severity: sev,
            message,
            manifest_path: manifest.into(),
            size,
        });
    }

    fn check_member(
        &mut self,
        m: &Member,
        ws: &Workspace,
        manifest: &str,
        list: &[String],
        baseline: Option<&Baseline>,
        baseline_path: Option<&Path>,
    ) -> PackageReport {
        let p = self.policy;
        let root = canonical(&m.root);
        let sensitive: Vec<String> = if p.sensitive_names {
            BUILTIN_SENSITIVE.iter().map(|s| s.to_string()).collect()
        } else {
            Vec::new()
        }
        .into_iter()
        .chain(p.extra_sensitive.iter().cloned())
        .collect();
        let artifacts: Vec<String> = if p.artifacts {
            BUILTIN_ARTIFACTS.iter().map(|s| s.to_string()).collect()
        } else {
            Vec::new()
        }
        .into_iter()
        .chain(p.extra_artifacts.iter().cloned())
        .collect();
        let exceptions: Vec<String> = SENSITIVE_EXCEPTIONS.iter().map(|s| s.to_string()).collect();

        let mut files = Vec::with_capacity(list.len());
        for rel in list {
            let generated = GENERATED.contains(&rel.as_str());
            let mut entry = PackagedFile {
                path: rel.clone(),
                size: 0,
                generated,
                symlink: false,
            };
            if escapes(rel) {
                self.push(
                    rules::PATH_ESCAPE,
                    &m.name,
                    manifest,
                    Some(rel),
                    None,
                    "path is absolute or contains `..`".into(),
                );
                files.push(entry);
                continue;
            }
            let disk = match rel.as_str() {
                "Cargo.toml.orig" | "Cargo.toml" => m.manifest_path.clone(),
                "Cargo.lock" if !m.root.join("Cargo.lock").exists() => ws.root.join("Cargo.lock"),
                _ => m.root.join(rel),
            };
            match std::fs::symlink_metadata(&disk) {
                Ok(md) if md.file_type().is_symlink() => {
                    entry.symlink = true;
                    match std::fs::canonicalize(&disk) {
                        Ok(target) if target.starts_with(&root) => {
                            self.push(
                                rules::SYMLINK,
                                &m.name,
                                manifest,
                                Some(rel),
                                None,
                                format!("symlink to {}", rel_display(&root, &target)),
                            );
                        }
                        Ok(_) => {
                            self.push(
                                rules::PATH_ESCAPE,
                                &m.name,
                                manifest,
                                Some(rel),
                                None,
                                "symlink target is outside the package root".into(),
                            );
                        }
                        Err(e) => {
                            self.push(
                                rules::UNREADABLE,
                                &m.name,
                                manifest,
                                Some(rel),
                                None,
                                format!("cannot resolve symlink: {}", e.kind()),
                            );
                        }
                    }
                    entry.size = std::fs::metadata(&disk).map(|m| m.len()).unwrap_or(0);
                }
                Ok(md) => entry.size = md.len(),
                Err(_) if generated => {}
                Err(e) => {
                    self.push(
                        rules::UNREADABLE,
                        &m.name,
                        manifest,
                        Some(rel),
                        None,
                        format!("cannot stat file: {}", e.kind()),
                    );
                }
            }
            let size = Some(entry.size);
            if !generated {
                if any_match(&p.deny, rel) {
                    self.push(
                        rules::DENIED,
                        &m.name,
                        manifest,
                        Some(rel),
                        size,
                        "matches a deny pattern".into(),
                    );
                }
                if any_match(&sensitive, rel)
                    && !any_match(&exceptions, rel)
                    && !any_match(&p.ignore_sensitive, rel)
                {
                    self.push(
                        rules::SENSITIVE,
                        &m.name,
                        manifest,
                        Some(rel),
                        size,
                        "filename looks like a credential or secret".into(),
                    );
                }
                if any_match(&artifacts, rel) {
                    self.push(
                        rules::ARTIFACT,
                        &m.name,
                        manifest,
                        Some(rel),
                        size,
                        "looks like a build or test artifact".into(),
                    );
                }
                if !p.allow.is_empty() && !any_match(&p.allow, rel) {
                    self.push(
                        rules::NOT_ALLOWED,
                        &m.name,
                        manifest,
                        Some(rel),
                        size,
                        "not matched by any allow pattern".into(),
                    );
                }
                if !p.content_rules.is_empty() && !entry.symlink {
                    self.check_content(m, manifest, rel, &disk);
                }
            }
            if let Some(max) = p.max_file_size {
                if entry.size > max.0 {
                    self.push(
                        rules::FILE_TOO_LARGE,
                        &m.name,
                        manifest,
                        Some(rel),
                        size,
                        format!(
                            "{} exceeds max_file_size {}",
                            human(entry.size),
                            human(max.0)
                        ),
                    );
                }
            }
            files.push(entry);
        }
        let total: u64 = files.iter().map(|f| f.size).sum();
        if let Some(max) = p.max_total_size {
            if total > max.0 {
                self.push(
                    rules::PACKAGE_TOO_LARGE,
                    &m.name,
                    manifest,
                    None,
                    Some(total),
                    format!(
                        "{} uncompressed exceeds max_total_size {}",
                        human(total),
                        human(max.0)
                    ),
                );
            }
        }
        for req in &p.required {
            if !files.iter().any(|f| glob_match(req, &f.path)) {
                self.push(
                    rules::MISSING_REQUIRED,
                    &m.name,
                    manifest,
                    None,
                    None,
                    format!("no published file matches required pattern {req:?}"),
                );
            }
        }
        match (baseline, baseline_path) {
            (Some(b), _) => match b.packages.get(&m.name) {
                Some(prev) => {
                    let prev: BTreeSet<&str> = prev.iter().map(String::as_str).collect();
                    let now: BTreeSet<&str> = files.iter().map(|f| f.path.as_str()).collect();
                    for added in now.difference(&prev) {
                        let size = files.iter().find(|f| f.path == *added).map(|f| f.size);
                        self.push(
                            rules::BASELINE_ADDED,
                            &m.name,
                            manifest,
                            Some(added),
                            size,
                            "new file in the publish set".into(),
                        );
                    }
                    for removed in prev.difference(&now) {
                        self.push(
                            rules::BASELINE_REMOVED,
                            &m.name,
                            manifest,
                            Some(removed),
                            None,
                            "file is no longer published".into(),
                        );
                    }
                }
                None => self.push(
                    rules::BASELINE_MISSING,
                    &m.name,
                    manifest,
                    None,
                    None,
                    "package has no entry in the baseline; run with --write-baseline".into(),
                ),
            },
            (None, Some(path)) => self.push(
                rules::BASELINE_MISSING,
                &m.name,
                manifest,
                None,
                None,
                format!(
                    "baseline {} not found; run with --write-baseline",
                    path.display()
                ),
            ),
            (None, None) => {}
        }
        PackageReport {
            name: m.name.clone(),
            version: m.version.clone(),
            manifest_path: manifest.into(),
            file_count: files.len(),
            total_size: total,
            files,
        }
    }

    fn check_content(&mut self, m: &Member, manifest: &str, rel: &str, disk: &Path) {
        let rules_here: Vec<_> = self
            .policy
            .content_rules
            .iter()
            .filter(|r| any_match(&r.paths, rel))
            .cloned()
            .collect();
        if rules_here.is_empty() {
            return;
        }
        let mut buf = Vec::new();
        let read = std::fs::File::open(disk).and_then(|f| {
            f.take(self.policy.max_content_bytes.0)
                .read_to_end(&mut buf)
        });
        if let Err(e) = read {
            self.push(
                rules::UNREADABLE,
                &m.name,
                manifest,
                Some(rel),
                None,
                format!("cannot read file for content rules: {}", e.kind()),
            );
            return;
        }
        for r in rules_here {
            if r.contains
                .iter()
                .any(|needle| contains(&buf, needle.as_bytes()))
            {
                let msg = r
                    .message
                    .clone()
                    .unwrap_or_else(|| format!("content rule {:?} matched", r.id));
                let before = self.diags.len();
                self.push(
                    rules::CONTENT_MATCH,
                    &m.name,
                    manifest,
                    Some(rel),
                    None,
                    msg,
                );
                if let (Some(sev), Some(d)) = (r.severity, self.diags.get_mut(before)) {
                    d.severity = sev;
                }
            }
        }
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

fn escapes(rel: &str) -> bool {
    let p = Path::new(rel);
    rel.starts_with('/')
        || p.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
}

pub fn human(n: u64) -> String {
    const U: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", U[i])
    }
}
