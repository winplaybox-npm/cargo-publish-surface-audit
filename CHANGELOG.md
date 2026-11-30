# Changelog

## 0.1.0

- Initial release: `cargo publish-surface-audit` subcommand and `audit_package` library API.
- File set from `cargo package --list` (offline, no build scripts); workspace member selection.
- Policy v1: deny/allow/required globs, built-in sensitive-name and build-artifact lists, `max_file_size`, `max_total_size`, reviewed baselines, opt-in content rules, per-rule severity overrides.
- Stable rule IDs PSA001-PSA015; text, JSON and SARIF 2.1.0 output; report-only mode.
