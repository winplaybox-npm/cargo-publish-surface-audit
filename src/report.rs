//! Text, JSON and SARIF 2.1.0 renderers.

use crate::audit::{human, AuditReport};
use crate::policy::Severity;
use crate::rules;
use serde_json::{json, Value};
use std::io::{self, Write};

pub fn write_json(w: &mut dyn Write, r: &AuditReport) -> io::Result<()> {
    serde_json::to_writer_pretty(&mut *w, r)?;
    writeln!(w)
}

pub fn write_text(w: &mut dyn Write, r: &AuditReport) -> io::Result<()> {
    for p in &r.packages {
        writeln!(
            w,
            "{} {} ({}): {} files, {} uncompressed",
            p.name,
            p.version,
            p.manifest_path,
            p.file_count,
            human(p.total_size)
        )?;
    }
    for d in &r.diagnostics {
        let loc = match &d.path {
            Some(path) => format!("{}: {path}", d.package),
            None => d.package.clone(),
        };
        let size = d
            .size
            .map(|s| format!(" [{}]", human(s)))
            .unwrap_or_default();
        writeln!(
            w,
            "{}[{}] {loc}{size}: {}",
            d.severity, d.rule_id, d.message
        )?;
    }
    writeln!(
        w,
        "{} error(s), {} warning(s), {} note(s)",
        r.count(Severity::Error),
        r.count(Severity::Warning),
        r.count(Severity::Note)
    )
}

fn level(s: Severity) -> &'static str {
    match s {
        Severity::Error => "error",
        Severity::Warning => "warning",
        Severity::Note => "note",
    }
}

pub fn sarif(r: &AuditReport) -> Value {
    let rules: Vec<Value> = rules::ALL
        .iter()
        .map(|rule| {
            json!({
                "id": rule.id,
                "name": rule.name,
                "shortDescription": {"text": rule.help},
                "defaultConfiguration": {"level": level(rule.default)},
                "helpUri": format!("https://github.com/winplaybox-npm/cargo-publish-surface-audit#{}", rule.id.to_lowercase()),
            })
        })
        .collect();
    let results: Vec<Value> = r
        .diagnostics
        .iter()
        .map(|d| {
            let manifest_dir = d.manifest_path.rsplit_once('/').map(|(dir, _)| format!("{dir}/")).unwrap_or_default();
            let uri = match &d.path {
                Some(p) => format!("{manifest_dir}{p}"),
                None => d.manifest_path.clone(),
            };
            let mut props = json!({"package": d.package, "rule": d.rule});
            if let Some(s) = d.size {
                props["size"] = json!(s);
            }
            json!({
                "ruleId": d.rule_id,
                "ruleIndex": rules::ALL.iter().position(|x| x.id == d.rule_id).unwrap_or(0),
                "level": level(d.severity),
                "message": {"text": format!("{}: {}", d.package, d.message)},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri, "uriBaseId": "%SRCROOT%"}}}],
                "properties": props,
            })
        })
        .collect();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": r.tool,
                "version": r.version,
                "informationUri": "https://github.com/winplaybox-npm/cargo-publish-surface-audit",
                "rules": rules,
            }},
            "results": results,
        }],
    })
}

pub fn write_sarif(w: &mut dyn Write, r: &AuditReport) -> io::Result<()> {
    serde_json::to_writer_pretty(&mut *w, &sarif(r))?;
    writeln!(w)
}
