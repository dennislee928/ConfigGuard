use configguard_core::{EvidenceStatus, RemediationEligibility, Severity};
use owo_colors::{OwoColorize, Style};

#[derive(Debug, Clone, Copy)]
pub struct Palette {
    pub color: bool,
}

impl Palette {
    pub fn paint(&self, text: &str, style: Style) -> String {
        if self.color {
            text.style(style).to_string()
        } else {
            text.to_string()
        }
    }

    pub fn severity(&self, s: Severity) -> String {
        let label = format!(" {:<8} ", s.as_str().to_uppercase());
        let style = match s {
            Severity::Critical => Style::new().white().on_red().bold(),
            Severity::High => Style::new().red().bold(),
            Severity::Medium => Style::new().yellow().bold(),
            Severity::Low => Style::new().blue(),
            Severity::Info => Style::new().dimmed(),
        };
        self.paint(&label, style)
    }

    pub fn dim(&self, t: &str) -> String {
        self.paint(t, Style::new().dimmed())
    }

    pub fn bold(&self, t: &str) -> String {
        self.paint(t, Style::new().bold())
    }

    pub fn path(&self, t: &str) -> String {
        self.paint(t, Style::new().cyan())
    }

    pub fn ok(&self, t: &str) -> String {
        self.paint(t, Style::new().green().bold())
    }
}

pub fn confidence_label(c: EvidenceStatus) -> &'static str {
    if c.is_confirmed() {
        "confirmed"
    } else {
        "unverified"
    }
}

pub fn remediation_label(r: RemediationEligibility) -> &'static str {
    match r {
        RemediationEligibility::AutoFix => "auto-fix available",
        RemediationEligibility::Assisted => "assisted fix",
        RemediationEligibility::ManualReview => "manual review",
        RemediationEligibility::NotApplicable => "no action",
    }
}
