//! Policy audit of the exact file set Cargo will publish to crates.io.
//!
//! The file list always comes from `cargo package --list`; this crate adds a
//! versioned policy (deny/allow globs, sensitive names, build artifacts, size
//! limits, required files, reviewed baselines, opt-in content rules) and
//! text/JSON/SARIF reporting. It never builds, publishes or modifies anything.
//!
//! ```no_run
//! use cargo_publish_surface_audit::{audit_package, Config, Policy};
//! let cfg = Config { policy: Policy::load(".cargo/publish-surface.toml".as_ref())?, ..Config::default() };
//! let report = audit_package("Cargo.toml".as_ref(), &cfg)?;
//! for d in &report.diagnostics {
//!     println!("{} {} {:?}", d.rule_id, d.message, d.path);
//! }
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

pub mod audit;
pub mod cargo;
pub mod glob;
pub mod policy;
pub mod report;
pub mod rules;

pub use audit::{
    audit_package, AuditError, AuditReport, Baseline, Config, Diagnostic, PackageReport,
    PackagedFile,
};
pub use cargo::Cargo;
pub use policy::{Policy, PolicyError, Severity, POLICY_VERSION};
