use cargo_publish_surface_audit::{
    audit_package, report, AuditReport, Baseline, Cargo, Config, Policy, Severity,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn write(root: &Path, rel: &str, body: &str) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, body).unwrap();
}

fn krate(root: &Path, name: &str, extra: &str) {
    write(
        root,
        "Cargo.toml",
        &format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\nlicense = \"MIT\"\ndescription = \"x\"\n{extra}\n"),
    );
    write(root, "src/lib.rs", "pub fn f() {}\n");
}

fn cfg(policy: &str) -> Config {
    Config {
        policy: Policy::parse(policy).unwrap(),
        ..Config::default()
    }
}

fn run(root: &Path, c: &Config) -> AuditReport {
    audit_package(&root.join("Cargo.toml"), c).unwrap()
}

fn ids(r: &AuditReport) -> Vec<(String, Option<String>)> {
    r.diagnostics
        .iter()
        .map(|d| (d.rule_id.clone(), d.path.clone()))
        .collect()
}

fn has(r: &AuditReport, id: &str, path: &str) -> bool {
    r.diagnostics
        .iter()
        .any(|d| d.rule_id == id && d.path.as_deref() == Some(path))
}

fn cargo_list(manifest: &Path) -> Vec<String> {
    let out = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
        .args([
            "package",
            "--list",
            "--allow-dirty",
            "--offline",
            "--manifest-path",
        ])
        .arg(manifest)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut v: Vec<String> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| l.replace('\\', "/"))
        .collect();
    v.sort();
    v
}

#[test]
fn file_set_matches_cargo_and_respects_include_exclude() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    krate(r, "demo", "exclude = [\"tests/private/**\"]");
    write(r, "README.md", "# demo\n");
    write(r, "tests/private/fixture.json", "{}");
    write(r, "tests/public.rs", "");
    write(r, ".hidden", "x");
    let report = run(r, &cfg(""));
    let ours: Vec<String> = report.packages[0]
        .files
        .iter()
        .map(|f| f.path.clone())
        .collect();
    assert_eq!(ours, cargo_list(&r.join("Cargo.toml")));
    assert!(ours.contains(&"Cargo.toml.orig".to_string()));
    assert!(!ours.iter().any(|p| p.starts_with("tests/private")));
    let p = &report.packages[0];
    assert_eq!(p.file_count, p.files.len());
    assert_eq!(p.total_size, p.files.iter().map(|f| f.size).sum::<u64>());
    assert!(
        p.files
            .iter()
            .find(|f| f.path == "Cargo.toml")
            .unwrap()
            .generated
    );
    assert!(report.diagnostics.is_empty(), "{:?}", ids(&report));
}

#[test]
fn gitignored_files_are_excluded_like_cargo() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    krate(r, "gi", "");
    if Command::new("git")
        .arg("init")
        .arg("-q")
        .current_dir(r)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
    {
        write(r, ".gitignore", "secret.env\n");
        write(r, "secret.env", "TOKEN=1");
        let report = run(r, &cfg(""));
        let ours: Vec<String> = report.packages[0]
            .files
            .iter()
            .map(|f| f.path.clone())
            .collect();
        assert_eq!(ours, cargo_list(&r.join("Cargo.toml")));
    }
}

#[test]
fn policy_rules_detect_violations() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    krate(r, "bad", "include = [\"src/**\", \"keys/**\", \".env\", \".env.example\", \"assets/**\", \"notes.log\", \"data/**\"]");
    write(r, "keys/server.pem", "-----BEGIN-----");
    write(r, ".env", "A=1");
    write(r, ".env.example", "A=");
    write(r, "assets/big.bin", &"x".repeat(5000));
    write(r, "notes.log", "log");
    write(r, "data/private/a.json", "{}");
    let report = run(
        r,
        &cfg(r#"
deny = ["data/private/"]
required = ["README*", "LICENSE*", "src/lib.rs"]
max_file_size = "4KiB"
max_total_size = 5200
"#),
    );
    assert!(has(&report, "PSA001", "data/private/a.json"));
    assert!(has(&report, "PSA002", "keys/server.pem"));
    assert!(has(&report, "PSA002", ".env"));
    assert!(!has(&report, "PSA002", ".env.example"));
    assert!(has(&report, "PSA003", "notes.log"));
    assert!(has(&report, "PSA004", "assets/big.bin"));
    let big = report
        .diagnostics
        .iter()
        .find(|d| d.rule_id == "PSA004")
        .unwrap();
    assert_eq!(big.size, Some(5000));
    assert_eq!(big.manifest_path, "Cargo.toml");
    assert!(report
        .diagnostics
        .iter()
        .any(|d| d.rule_id == "PSA005" && d.path.is_none()));
    let missing: Vec<_> = report
        .diagnostics
        .iter()
        .filter(|d| d.rule_id == "PSA006")
        .map(|d| d.message.clone())
        .collect();
    assert_eq!(missing.len(), 2, "{missing:?}");
    assert_eq!(report.max_severity(), Some(Severity::Error));
    assert!(report.diagnostics.windows(2).all(|w| w[0] <= w[1]));
}

#[test]
fn allowlist_severity_overrides_and_ignores() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    krate(r, "allow", "");
    write(r, "README.md", "x");
    write(r, "examples/a.rs", "fn main(){}");
    write(r, "id_rsa.pub", "ssh");
    let report = run(
        r,
        &cfg(r#"
allow = ["src/**", "README.md"]
ignore_sensitive = ["id_rsa.pub"]
[severity]
PSA007 = "warning"
"#),
    );
    assert!(has(&report, "PSA007", "examples/a.rs"));
    assert!(
        !has(&report, "PSA007", "Cargo.toml"),
        "generated files are exempt"
    );
    assert!(!has(&report, "PSA002", "id_rsa.pub"));
    assert_eq!(report.max_severity(), Some(Severity::Warning));
    let off = run(r, &cfg("allow = [\"src/**\"]\nignore_sensitive = [\"id_rsa.pub\"]\n[severity]\nPSA007 = \"off\"\n"));
    assert!(off.diagnostics.is_empty());
    let builtin_off = run(r, &cfg("sensitive_names = false\n"));
    assert!(builtin_off.diagnostics.is_empty());
}

#[test]
fn baseline_round_trip_and_drift() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    krate(r, "base", "");
    write(r, "README.md", "x");
    write(
        r,
        ".cargo/publish-surface.toml",
        "baseline = \".cargo/publish-surface.baseline.json\"\n",
    );
    let mut c = Config {
        policy: Policy::load(&r.join(".cargo/publish-surface.toml")).unwrap(),
        ..Config::default()
    };
    let bpath = r.join(".cargo/publish-surface.baseline.json");
    assert_eq!(c.policy.baseline.as_deref(), Some(bpath.as_path()));
    let first = run(r, &c);
    assert!(first.diagnostics.iter().any(|d| d.rule_id == "PSA013"));
    first.baseline().write(&bpath).unwrap();
    let clean = run(r, &c);
    assert!(clean.diagnostics.is_empty(), "{:?}", ids(&clean));
    fs::remove_file(r.join("README.md")).unwrap();
    write(r, "src/extra.rs", "");
    let drift = run(r, &c);
    assert!(has(&drift, "PSA008", "src/extra.rs"));
    assert!(has(&drift, "PSA009", "README.md"));
    let mut b = Baseline::load(&bpath).unwrap().unwrap();
    b.packages.clear();
    b.write(&bpath).unwrap();
    assert!(run(r, &c).diagnostics.iter().any(|d| d.rule_id == "PSA013"));
    c.baseline = Some(r.join("other.json"));
    assert!(run(r, &c)
        .diagnostics
        .iter()
        .any(|d| d.rule_id == "PSA013" && d.message.contains("other.json")));
}

#[test]
fn content_rules_are_opt_in_and_never_print_content() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    krate(r, "content", "");
    write(
        r,
        "src/config.rs",
        "const K: &str = \"AKIAIOSFODNN7EXAMPLE\";",
    );
    assert!(run(r, &cfg("")).diagnostics.is_empty());
    let report = run(
        r,
        &cfg(r#"
[[content_rules]]
id = "aws-key"
paths = ["src/**"]
contains = ["AKIA"]
severity = "warning"
"#),
    );
    let d = report
        .diagnostics
        .iter()
        .find(|d| d.rule_id == "PSA010")
        .unwrap();
    assert_eq!(d.path.as_deref(), Some("src/config.rs"));
    assert_eq!(d.severity, Severity::Warning);
    let mut out = Vec::new();
    report::write_json(&mut out, &report).unwrap();
    report::write_sarif(&mut out, &report).unwrap();
    report::write_text(&mut out, &report).unwrap();
    assert!(!String::from_utf8(out)
        .unwrap()
        .contains("AKIAIOSFODNN7EXAMPLE"));
    let limited = run(
        r,
        &cfg("max_content_bytes = 4\n[[content_rules]]\nid = \"k\"\ncontains = [\"AKIA\"]\n"),
    );
    assert!(limited.diagnostics.is_empty());
}

fn workspace(r: &Path) {
    write(
        r,
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/*\"]\nresolver = \"2\"\n",
    );
    krate(&r.join("crates/alpha"), "alpha", "");
    krate(&r.join("crates/beta"), "beta", "");
    krate(&r.join("crates/internal"), "internal", "publish = false");
    write(r, "crates/beta/secrets.toml", "x");
}

#[test]
fn workspace_member_selection() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    workspace(r);
    let all = run(r, &cfg(""));
    let names: Vec<_> = all.packages.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["alpha", "beta"]);
    let d = all
        .diagnostics
        .iter()
        .find(|d| d.rule_id == "PSA002")
        .unwrap();
    assert_eq!(
        (d.package.as_str(), d.manifest_path.as_str()),
        ("beta", "crates/beta/Cargo.toml")
    );
    for p in &all.packages {
        let manifest = r.join(&p.manifest_path);
        let ours: Vec<String> = p.files.iter().map(|f| f.path.clone()).collect();
        assert_eq!(ours, cargo_list(&manifest));
    }
    let one = run(
        r,
        &Config {
            packages: vec!["alpha".into()],
            ..cfg("")
        },
    );
    assert_eq!(one.packages.len(), 1);
    let member = audit_package(&r.join("crates/beta/Cargo.toml"), &cfg("")).unwrap();
    assert_eq!(member.packages[0].name, "beta");
    let ws = audit_package(
        &r.join("crates/beta/Cargo.toml"),
        &Config {
            workspace: true,
            ..cfg("")
        },
    )
    .unwrap();
    assert_eq!(ws.packages.len(), 2);
    let err = audit_package(
        &r.join("Cargo.toml"),
        &Config {
            packages: vec!["nope".into()],
            ..cfg("")
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("not a member"));
}

#[test]
fn cargo_errors_are_reported() {
    let t = tempfile::tempdir().unwrap();
    assert!(audit_package(&t.path().join("Cargo.toml"), &cfg("")).is_err());
    let missing = Config {
        cargo: Cargo {
            program: PathBuf::from("definitely-not-cargo-xyz"),
            offline: true,
        },
        ..cfg("")
    };
    krate(t.path(), "x", "");
    assert!(audit_package(&t.path().join("Cargo.toml"), &missing)
        .unwrap_err()
        .to_string()
        .contains("failed to run"));
}

#[cfg(unix)]
#[test]
fn symlinks_inside_and_outside_root() {
    let t = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let r = t.path();
    krate(r, "links", "");
    write(r, "docs/real.md", "x");
    write(outside.path(), "leak.txt", "secret");
    std::os::unix::fs::symlink(r.join("docs/real.md"), r.join("alias.md")).unwrap();
    std::os::unix::fs::symlink(outside.path().join("leak.txt"), r.join("leak.txt")).unwrap();
    let report = run(r, &cfg(""));
    assert!(has(&report, "PSA014", "alias.md"));
    assert!(has(&report, "PSA011", "leak.txt"));
    let f = report.packages[0]
        .files
        .iter()
        .find(|f| f.path == "leak.txt")
        .unwrap();
    assert!(f.symlink && f.size == 6);
}

#[test]
fn audit_does_not_modify_or_build() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    krate(r, "ro", "build = \"build.rs\"");
    write(
        r,
        "build.rs",
        "fn main() { std::fs::write(\"BUILD_RAN\", \"\").unwrap(); }",
    );
    let before = snapshot(r);
    run(r, &cfg(""));
    assert!(!r.join("BUILD_RAN").exists());
    assert!(!r.join("target").exists());
    assert_eq!(before, snapshot(r));
}

fn snapshot(r: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    let mut stack = vec![r.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else if p.file_name().unwrap() != "Cargo.lock" {
                out.push((p.clone(), fs::read(&p).unwrap()));
            }
        }
    }
    out.sort();
    out
}

#[test]
fn json_and_sarif_shapes() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    krate(r, "fmt", "");
    write(r, "a.key", "x");
    let report = run(r, &cfg(""));
    let mut buf = Vec::new();
    report::write_json(&mut buf, &report).unwrap();
    let v: serde_json::Value = serde_json::from_slice(&buf).unwrap();
    let d = &v["diagnostics"][0];
    assert_eq!(
        (
            d["rule_id"].as_str(),
            d["path"].as_str(),
            d["package"].as_str()
        ),
        (Some("PSA002"), Some("a.key"), Some("fmt"))
    );
    assert_eq!(d["size"], 1);
    let back: AuditReport = serde_json::from_slice(&buf).unwrap();
    assert_eq!(back, report);
    let s = report::sarif(&report);
    assert_eq!(s["version"], "2.1.0");
    let res = &s["runs"][0]["results"][0];
    assert_eq!(res["ruleId"], "PSA002");
    assert_eq!(
        res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "a.key"
    );
    assert_eq!(res["properties"]["size"], 1);
    assert_eq!(
        s["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .unwrap()
            .len(),
        15
    );
}

#[test]
fn policy_parsing() {
    assert!(Policy::parse("version = 2").is_err());
    assert!(Policy::parse("unknown = 1").is_err());
    assert!(Policy::parse("[severity]\nPSA999 = \"error\"").is_err());
    assert!(Policy::parse("max_file_size = \"10 parsecs\"").is_err());
    assert!(Policy::parse("[[content_rules]]\nid = \"a\"\ncontains = []").is_err());
    assert!(Policy::parse("[[content_rules]]\nid = \"a\"\ncontains = [\"x\"]\n[[content_rules]]\nid = \"a\"\ncontains = [\"y\"]").is_err());
    let p = Policy::parse("max_file_size = \"1.5MiB\"\nmax_total_size = \"10MB\"").unwrap();
    assert_eq!(p.max_file_size.unwrap().0, 1_572_864);
    assert_eq!(p.max_total_size.unwrap().0, 10_000_000);
    let d = Policy::default();
    assert!(d.sensitive_names && d.artifacts && d.version == 1);
}
