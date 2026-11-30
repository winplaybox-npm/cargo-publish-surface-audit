use cargo_publish_surface_audit::{audit_package, report, Cargo, Config, Policy, Severity};
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "\
Audit the files Cargo will publish to crates.io against a policy.

USAGE:
    cargo publish-surface-audit [OPTIONS]

OPTIONS:
        --manifest-path <PATH>  Cargo.toml to audit [default: Cargo.toml]
        --policy <PATH>         Policy file [default: .cargo/publish-surface.toml next to the manifest, if present]
    -p, --package <NAME>        Workspace member to audit (repeatable)
        --workspace             Audit every publishable workspace member
        --format <FMT>          text | json | sarif [default: text]
    -o, --output <PATH>         Write the report to a file instead of stdout
        --fail-on <LEVEL>       error | warning | note | never [default: error]
        --report-only           Same as --fail-on never (onboarding mode)
        --baseline <PATH>       Baseline file (overrides the policy)
        --write-baseline        Write the current file set to the baseline and exit
        --allow-network         Do not pass --offline to Cargo
        --cargo <PATH>          Cargo binary [default: $CARGO or cargo]
    -h, --help                  Print help
    -V, --version               Print version

EXIT CODES: 0 ok, 1 policy findings at or above --fail-on, 2 usage or Cargo error.";

struct Args {
    manifest: PathBuf,
    policy: Option<PathBuf>,
    packages: Vec<String>,
    workspace: bool,
    format: String,
    output: Option<PathBuf>,
    fail_on: Option<Severity>,
    baseline: Option<PathBuf>,
    write_baseline: bool,
    allow_network: bool,
    cargo: Option<PathBuf>,
}

enum Parsed {
    Run(Box<Args>),
    Help,
    Version,
}

fn parse(mut it: impl Iterator<Item = String>) -> Result<Parsed, String> {
    let mut a = Args {
        manifest: PathBuf::from("Cargo.toml"),
        policy: None,
        packages: Vec::new(),
        workspace: false,
        format: "text".into(),
        output: None,
        fail_on: Some(Severity::Error),
        baseline: None,
        write_baseline: false,
        allow_network: false,
        cargo: None,
    };
    while let Some(arg) = it.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f.to_string(), Some(v.to_string())),
            _ => (arg.clone(), None),
        };
        let mut value = |name: &str| -> Result<String, String> {
            inline
                .clone()
                .or_else(|| it.next())
                .ok_or_else(|| format!("{name} requires a value"))
        };
        match flag.as_str() {
            "-h" | "--help" => return Ok(Parsed::Help),
            "-V" | "--version" => return Ok(Parsed::Version),
            "check" => {}
            "--manifest-path" => a.manifest = value(&flag)?.into(),
            "--policy" => a.policy = Some(value(&flag)?.into()),
            "-p" | "--package" => a.packages.push(value(&flag)?),
            "--workspace" | "--all" => a.workspace = true,
            "--format" => a.format = value(&flag)?,
            "-o" | "--output" => a.output = Some(value(&flag)?.into()),
            "--fail-on" => {
                a.fail_on = match value(&flag)?.as_str() {
                    "error" => Some(Severity::Error),
                    "warning" => Some(Severity::Warning),
                    "note" => Some(Severity::Note),
                    "never" | "none" => None,
                    v => return Err(format!("invalid --fail-on {v:?}")),
                }
            }
            "--report-only" => a.fail_on = None,
            "--baseline" => a.baseline = Some(value(&flag)?.into()),
            "--write-baseline" => a.write_baseline = true,
            "--allow-network" => a.allow_network = true,
            "--cargo" => a.cargo = Some(value(&flag)?.into()),
            other => return Err(format!("unexpected argument {other:?}")),
        }
    }
    if !matches!(a.format.as_str(), "text" | "json" | "sarif") {
        return Err(format!(
            "invalid --format {:?} (text, json, sarif)",
            a.format
        ));
    }
    Ok(Parsed::Run(Box::new(a)))
}

fn run(a: Args) -> Result<ExitCode, String> {
    let policy_path = a.policy.clone().or_else(|| {
        let dir = a
            .manifest
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .map(PathBuf::from)
            .unwrap_or_default();
        let p = dir.join(".cargo").join("publish-surface.toml");
        p.is_file().then_some(p)
    });
    let policy = match &policy_path {
        Some(p) => Policy::load(p).map_err(|e| e.to_string())?,
        None => Policy::default(),
    };
    let mut cargo = Cargo {
        offline: !a.allow_network,
        ..Cargo::default()
    };
    if let Some(c) = a.cargo {
        cargo.program = c;
    }
    let cfg = Config {
        policy,
        packages: a.packages,
        workspace: a.workspace,
        cargo,
        baseline: a.baseline,
    };
    let report = audit_package(&a.manifest, &cfg).map_err(|e| e.to_string())?;

    if a.write_baseline {
        let path = cfg
            .baseline
            .clone()
            .or_else(|| cfg.policy.baseline.clone())
            .unwrap_or_else(|| PathBuf::from(".cargo/publish-surface.baseline.json"));
        report.baseline().write(&path)?;
        eprintln!(
            "wrote baseline for {} package(s) to {}",
            report.packages.len(),
            path.display()
        );
        return Ok(ExitCode::SUCCESS);
    }

    let mut buf = Vec::new();
    match a.format.as_str() {
        "json" => report::write_json(&mut buf, &report),
        "sarif" => report::write_sarif(&mut buf, &report),
        _ => report::write_text(&mut buf, &report),
    }
    .map_err(|e| e.to_string())?;
    match &a.output {
        Some(p) => std::fs::write(p, &buf).map_err(|e| format!("{}: {e}", p.display()))?,
        None => std::io::stdout()
            .write_all(&buf)
            .map_err(|e| e.to_string())?,
    }
    let cargo_failed = report.diagnostics.iter().any(|d| d.rule_id == "PSA012");
    let failed = matches!((a.fail_on, report.max_severity()), (Some(t), Some(m)) if m >= t);
    Ok(if cargo_failed {
        ExitCode::from(2)
    } else if failed {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1).peekable();
    if args.peek().map(String::as_str) == Some("publish-surface-audit") {
        args.next();
    }
    match parse(args) {
        Ok(Parsed::Help) => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Ok(Parsed::Version) => {
            println!("cargo-publish-surface-audit {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Ok(Parsed::Run(a)) => match run(*a) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(2)
            }
        },
        Err(e) => {
            eprintln!("error: {e}\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}
