use std::fs;
use std::path::Path;
use std::process::Command;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_cargo-publish-surface-audit"))
}

fn krate(root: &Path) {
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"clidemo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(root.join("src/lib.rs"), "").unwrap();
}

#[test]
fn exit_codes_formats_and_baseline() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    krate(r);
    let m = r.join("Cargo.toml");
    let ok = bin()
        .arg("publish-surface-audit")
        .arg("--manifest-path")
        .arg(&m)
        .output()
        .unwrap();
    assert_eq!(
        ok.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert!(String::from_utf8_lossy(&ok.stdout).contains("0 error(s), 0 warning(s), 0 note(s)"));

    fs::write(r.join("prod.pem"), "x").unwrap();
    fs::write(r.join("debug.log"), "x").unwrap();
    let fail = bin().arg("--manifest-path").arg(&m).output().unwrap();
    assert_eq!(fail.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&fail.stdout).contains("error[PSA002] clidemo: prod.pem [1 B]"));
    let report_only = bin()
        .arg("--manifest-path")
        .arg(&m)
        .arg("--report-only")
        .output()
        .unwrap();
    assert_eq!(report_only.status.code(), Some(0));

    fs::remove_file(r.join("prod.pem")).unwrap();
    let warn = bin()
        .args(["--fail-on", "warning", "--format=json", "--manifest-path"])
        .arg(&m)
        .output()
        .unwrap();
    assert_eq!(warn.status.code(), Some(1));
    let v: serde_json::Value = serde_json::from_slice(&warn.stdout).unwrap();
    assert_eq!(v["diagnostics"][0]["rule_id"], "PSA003");

    fs::create_dir_all(r.join(".cargo")).unwrap();
    fs::write(
        r.join(".cargo/publish-surface.toml"),
        "baseline = \".cargo/publish-surface.baseline.json\"\nartifacts = false\n",
    )
    .unwrap();
    let wb = bin()
        .arg("--manifest-path")
        .arg(&m)
        .arg("--write-baseline")
        .output()
        .unwrap();
    assert_eq!(
        wb.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&wb.stderr)
    );
    assert!(r.join(".cargo/publish-surface.baseline.json").is_file());
    let sarif_path = r.join("out.sarif");
    let s = bin()
        .args(["--format", "sarif", "--fail-on", "note", "-o"])
        .arg(&sarif_path)
        .arg("--manifest-path")
        .arg(&m)
        .output()
        .unwrap();
    assert_eq!(
        s.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&s.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&fs::read(&sarif_path).unwrap()).unwrap();
    assert_eq!(v["runs"][0]["results"].as_array().unwrap().len(), 0);
}

#[test]
fn usage_errors() {
    for args in [
        vec!["--format", "xml"],
        vec!["--bogus"],
        vec!["--fail-on", "x"],
        vec!["--policy"],
    ] {
        assert_eq!(
            bin().args(&args).output().unwrap().status.code(),
            Some(2),
            "{args:?}"
        );
    }
    let t = tempfile::tempdir().unwrap();
    let out = bin()
        .arg("--manifest-path")
        .arg(t.path().join("Cargo.toml"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let v = bin().arg("-V").output().unwrap();
    assert!(String::from_utf8_lossy(&v.stdout).starts_with("cargo-publish-surface-audit 0.1.0"));
    assert!(
        String::from_utf8_lossy(&bin().arg("--help").output().unwrap().stdout).contains("USAGE")
    );
}
