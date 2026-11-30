//! Thin wrappers around `cargo metadata` and `cargo package --list`.
//! Cargo is always invoked with an argument vector (never a shell), and
//! `--offline` unless network access is explicitly allowed.

use serde::Deserialize;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub name: String,
    pub version: String,
    pub manifest_path: PathBuf,
    pub root: PathBuf,
    pub publishable: bool,
}

#[derive(Debug, Clone)]
pub struct Workspace {
    pub root: PathBuf,
    pub members: Vec<Member>,
}

#[derive(Deserialize)]
struct Metadata {
    packages: Vec<MetaPackage>,
    workspace_members: Vec<String>,
    workspace_root: PathBuf,
}

#[derive(Deserialize)]
struct MetaPackage {
    id: String,
    name: String,
    version: String,
    manifest_path: PathBuf,
    publish: Option<Vec<String>>,
}

#[derive(Debug, Clone)]
pub struct Cargo {
    pub program: PathBuf,
    pub offline: bool,
}

impl Default for Cargo {
    fn default() -> Self {
        Cargo {
            program: std::env::var_os("CARGO")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("cargo")),
            offline: true,
        }
    }
}

impl Cargo {
    fn command(&self, manifest: &Path) -> Command {
        let mut c = Command::new(&self.program);
        c.env("CARGO_TERM_COLOR", "never")
            .env_remove("RUSTC_WRAPPER")
            .arg("--quiet");
        if self.offline {
            c.arg("--offline");
        }
        if let Some(dir) = manifest.parent().filter(|d| !d.as_os_str().is_empty()) {
            c.current_dir(dir);
        }
        c
    }

    fn run(&self, mut c: Command) -> Result<String, String> {
        // Keep Cargo's scratch output out of the audited project.
        let scratch = scratch_dir();
        c.env("CARGO_TARGET_DIR", &scratch);
        let out = c.output();
        let _ = std::fs::remove_dir_all(&scratch);
        let out = out.map_err(|e| format!("failed to run {}: {e}", self.program.display()))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            let msg: Vec<&str> = err
                .lines()
                .filter(|l| !l.trim().is_empty())
                .take(8)
                .collect();
            return Err(if msg.is_empty() {
                format!("cargo exited with {}", out.status)
            } else {
                msg.join("\n")
            });
        }
        String::from_utf8(out.stdout).map_err(|_| "cargo printed non-UTF-8 output".into())
    }

    pub fn workspace(&self, manifest: &Path) -> Result<Workspace, String> {
        let manifest = absolute(manifest)?;
        let mut c = self.command(&manifest);
        c.args([
            "metadata",
            "--no-deps",
            "--format-version",
            "1",
            "--manifest-path",
        ])
        .arg(&manifest);
        let meta: Metadata = serde_json::from_str(&self.run(c)?)
            .map_err(|e| format!("cannot parse cargo metadata: {e}"))?;
        let mut members: Vec<Member> = meta
            .packages
            .into_iter()
            .filter(|p| meta.workspace_members.contains(&p.id))
            .map(|p| Member {
                root: p
                    .manifest_path
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_default(),
                publishable: p.publish.as_ref().is_none_or(|r| !r.is_empty()),
                name: p.name,
                version: p.version,
                manifest_path: p.manifest_path,
            })
            .collect();
        members.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(Workspace {
            root: meta.workspace_root,
            members,
        })
    }

    /// Cargo's authoritative list of files that `cargo publish` would upload,
    /// relative to the package root and `/`-separated.
    pub fn package_list(&self, member: &Member) -> Result<Vec<String>, String> {
        let mut c = self.command(&member.manifest_path);
        c.args(["package", "--list", "--allow-dirty", "--manifest-path"])
            .arg(&member.manifest_path);
        let mut files: Vec<String> = self
            .run(c)?
            .lines()
            .map(|l| l.trim().replace('\\', "/"))
            .filter(|l| !l.is_empty())
            .collect();
        files.sort();
        files.dedup();
        Ok(files)
    }
}

fn scratch_dir() -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!(
        "publish-surface-audit-{}-{nanos}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ))
}

fn absolute(p: &Path) -> Result<PathBuf, String> {
    std::path::absolute(p).map_err(|e| format!("{}: {e}", p.display()))
}
