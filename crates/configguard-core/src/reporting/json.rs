//! JSON report (schemas/finding.schema.json).

use crate::logging::SharedRedactor;
use crate::scan::ScanReport;

pub const SCHEMA_VERSION: &str = "1.0";

pub fn render(report: &ScanReport, redactor: &SharedRedactor) -> String {
    let mut value = serde_json::to_value(report).unwrap_or_default();
    if let Some(obj) = value.as_object_mut() {
        obj.insert("schema_version".into(), SCHEMA_VERSION.into());
    }
    let text = serde_json::to_string_pretty(&value).unwrap_or_default();
    redactor.redact_report(&text) + "\n"
}
