//! SARIF 2.1.0 report for GitHub code scanning and other SARIF consumers.

use configguard_analysis::rules;
use configguard_domain::Finding;
use serde_json::{Value, json};

use crate::logging::SharedRedactor;
use crate::scan::ScanReport;

pub const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
pub const INFORMATION_URI: &str = "https://github.com/dennislee928/ConfigGuard";

fn rule_descriptor(r: &rules::RuleMeta) -> Value {
    json!({
        "id": r.id,
        "name": r.name,
        "shortDescription": { "text": r.title },
        "fullDescription": { "text": r.description },
        "help": {
            "text": format!("{}\n\nRemediation: {}", r.description, r.recommendation),
            "markdown": format!("{}\n\n**Remediation:** {}", r.description, r.recommendation),
        },
        "helpUri": format!("{INFORMATION_URI}/blob/main/docs/rules/{}.md", r.id),
        "defaultConfiguration": { "level": r.default_severity.sarif_level() },
        "properties": {
            "tags": r.tags,
            "security-severity": r.default_severity.security_score(),
            "precision": "high",
            "problem.severity": r.default_severity.sarif_level(),
        }
    })
}

fn result(f: &Finding, rule_index: usize) -> Value {
    let region = json!({
        "startLine": f.span.line,
        "startColumn": f.span.column,
        "endLine": f.span.end_line,
        "endColumn": f.span.end_column.max(f.span.column),
    });
    json!({
        "ruleId": f.rule_id.as_str(),
        "ruleIndex": rule_index,
        "level": f.severity.sarif_level(),
        "message": { "text": format!("{} {}", f.message, f.recommendation) },
        "locations": [{
            "physicalLocation": {
                "artifactLocation": { "uri": f.span.file, "uriBaseId": "%SRCROOT%" },
                "region": region,
            }
        }],
        "partialFingerprints": { "configguard/v1": f.id.0 },
        "properties": {
            "severity": f.severity.as_str(),
            "security-severity": f.severity.security_score(),
            "confidence": f.confidence.as_str(),
            "confirmed": f.is_confirmed(),
            "subject": f.subject,
            "affectedServices": f.affected_services,
            "remediation": f.remediation,
        }
    })
}

pub fn render(report: &ScanReport, redactor: &SharedRedactor) -> String {
    let catalog = rules::ALL;
    let results: Vec<Value> = report
        .findings
        .iter()
        .map(|f| {
            let idx = catalog
                .iter()
                .position(|r| r.id == f.rule_id.as_str())
                .unwrap_or(0);
            result(f, idx)
        })
        .collect();
    let sarif = json!({
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "ConfigGuard",
                    "semanticVersion": report.version,
                    "informationUri": INFORMATION_URI,
                    "rules": catalog.iter().map(rule_descriptor).collect::<Vec<_>>(),
                }
            },
            "originalUriBaseIds": { "%SRCROOT%": { "uri": "file:///" } },
            "results": results,
            "properties": { "filesScanned": report.files_scanned },
        }]
    });
    redactor.redact_report(&serde_json::to_string_pretty(&sarif).unwrap_or_default()) + "\n"
}
