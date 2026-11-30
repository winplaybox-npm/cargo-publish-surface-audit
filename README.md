# cargo-publish-surface-audit

[![CI](https://github.com/winplaybox-npm/cargo-publish-surface-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/winplaybox-npm/cargo-publish-surface-audit/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/cargo-publish-surface-audit)](https://crates.io/crates/cargo-publish-surface-audit)

Policy audit of the **exact files Cargo will upload to crates.io**. It catches private fixtures, credentials, oversized assets and stray build artifacts before a release, and makes changes to the published file set reviewable in pull requests.

The file list always comes from `cargo package --list`. Nothing is reimplemented: this tool adds an organization policy, baselines and CI reporting on top of Cargo's own answer.

## Install

```sh
cargo install cargo-publish-surface-audit
```

## Quick start

```sh
cargo publish-surface-audit                       # audit the crate in the current dir
cargo publish-surface-audit --workspace           # every publishable member
cargo publish-surface-audit -p core -p cli        # selected members
cargo publish-surface-audit --report-only         # onboarding: report, never fail
cargo publish-surface-audit --format sarif -o surface.sarif
cargo publish-surface-audit --write-baseline      # record the reviewed file set
```

```text
demo 0.3.0 (Cargo.toml): 14 files, 2.4 MiB uncompressed
error[PSA002] demo: tests/fixtures/prod.pem [1.7 KiB]: filename looks like a credential or secret
error[PSA004] demo: assets/demo.mp4 [2.1 MiB]: 2.1 MiB exceeds max_file_size 1.0 MiB
warning[PSA008] demo: benches/data.json [12.0 KiB]: new file in the publish set
2 error(s), 1 warning(s), 0 note(s)
```

Exit codes: `0` ok, `1` findings at or above `--fail-on` (default `error`), `2` usage or Cargo error.

## Policy (`.cargo/publish-surface.toml`)

Loaded automatically from next to the manifest, or pass `--policy`. Every field is optional.

```toml
version = 1

deny = ["tests/fixtures/private/", "*.sqlite"]
allow = []                              # if set, every published file must match one
required = ["README*", "LICENSE*"]
max_file_size = "1MiB"                  # integer bytes or KB/KiB/MB/MiB/GB/GiB
max_total_size = "8MiB"                 # uncompressed

sensitive_names = true                  # built-in list: .env, *.pem, *.key, id_rsa*, .npmrc, credentials.json ...
extra_sensitive = ["*.token"]
ignore_sensitive = ["tests/fixtures/dummy.pem"]
artifacts = true                        # built-in list: target/, *.o, *.so, *.dll, *.exe, *.rlib, .DS_Store, *.log ...
extra_artifacts = ["*.wasm"]

baseline = ".cargo/publish-surface.baseline.json"   # relative to the dir containing .cargo/

[severity]                              # error | warning | note | off
PSA003 = "error"
PSA008 = "error"

[[content_rules]]                       # opt-in; reads at most max_content_bytes per file
id = "aws-access-key"
paths = ["src/**", "tests/**"]
contains = ["AKIA"]
severity = "error"
message = "possible AWS access key"
```

**Globs** are case-sensitive and `/`-separated. `*` and `?` never cross `/`, `**` matches any number of directories, and `[a-z]` / `[!a]` are classes. A pattern **without** `/` matches any path component, so `*.pem` matches `a/b/key.pem` and `fixtures` matches `tests/fixtures/x`. A pattern **with** `/` is anchored at the package root, and a trailing `/` means everything below.

Cargo's generated files (`Cargo.toml`, `Cargo.toml.orig`, `Cargo.lock`, `.cargo_vcs_info.json`) are exempt from deny, allow, sensitive, artifact and content rules. Size and baseline rules still apply to them.

## Rules

| ID | Name | Default |
| --- | --- | --- |
| PSA001 | denied-path | error |
| PSA002 | sensitive-name | error |
| PSA003 | build-artifact | warning |
| PSA004 | file-too-large | error |
| PSA005 | package-too-large | error |
| PSA006 | missing-required | error |
| PSA007 | not-allowlisted | error |
| PSA008 | baseline-added | warning |
| PSA009 | baseline-removed | warning |
| PSA010 | content-match | error |
| PSA011 | path-escape (incl. symlink outside the package) | error |
| PSA012 | cargo-error | error |
| PSA013 | baseline-missing | note |
| PSA014 | symlink | note |
| PSA015 | unreadable | warning |

IDs are stable and never reused. JSON and SARIF findings include package, manifest path, file path, rule ID, severity and size.

## Baseline review

Commit `.cargo/publish-surface.baseline.json` (written by `--write-baseline`). Each later run reports files that were added (PSA008) or removed (PSA009). Raise these rules to `error` to force every change in the publish set through review, then re-run `--write-baseline` in the same PR.

## GitHub Actions

```yaml
- uses: dtolnay/rust-toolchain@stable
- run: cargo install cargo-publish-surface-audit --locked
- run: cargo publish-surface-audit --workspace --format sarif -o surface.sarif
- uses: github/codeql-action/upload-sarif@v4
  if: always()
  with:
    sarif_file: surface.sarif
```

## Library

```rust
use cargo_publish_surface_audit::{audit_package, Config, Policy};

let cfg = Config { policy: Policy::load(".cargo/publish-surface.toml".as_ref())?, ..Config::default() };
let report = audit_package("Cargo.toml".as_ref(), &cfg)?;
```

## Safety

- Read-only. Only `cargo metadata --no-deps` and `cargo package --list` run, with argument vectors (no shell), `--offline` (unless `--allow-network`), and a throwaway `CARGO_TARGET_DIR`. Nothing is built, no build scripts run, and nothing is published.
- File contents are read only for configured content rules, and matched text is never printed.
- Paths escaping the package root and symlinks pointing outside it are reported (PSA011). Symlinks inside are reported as notes (PSA014).
- No network access and no telemetry.

## Limitations

- Sizes are uncompressed. crates.io limits the compressed `.crate` (10 MB by default), so run `cargo package` for the final size.
- Cargo may create or update `Cargo.lock` while listing files, just as `cargo package` does.
- This tool does not replace `cargo package --verify`, `cargo-deny`, `cargo-audit` or license review.

## License

MIT
