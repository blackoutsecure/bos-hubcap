//! Transport-, provider-, and OS-independent automation policy values.
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Pass,
    Warn,
    Fail,
    Skip,
    NotApplicable,
    Disabled,
}

impl Severity {
    pub const ALL: [Self; 6] = [
        Self::Pass,
        Self::Warn,
        Self::Fail,
        Self::Skip,
        Self::NotApplicable,
        Self::Disabled,
    ];
    pub fn key(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Warn => "warn",
            Self::Fail => "fail",
            Self::Skip => "skip",
            Self::NotApplicable => "not_applicable",
            Self::Disabled => "disabled",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Pass => "✅ Pass",
            Self::Warn => "⚠️ Warning",
            Self::Fail => "🔴 High",
            Self::Skip => "⚪ Not Assessed",
            Self::NotApplicable => "➖ Not Applicable",
            Self::Disabled => "➖ Disabled",
        }
    }
    pub fn meaning(self) -> &'static str {
        match self {
            Self::Pass => "Control satisfied.",
            Self::Warn => "Advisory drift; review recommended.",
            Self::Fail => "Required control failed and must be corrected.",
            Self::Skip => "Not evaluated on this run; coverage cannot be inferred.",
            Self::NotApplicable => {
                "The repository or event does not provide the inputs required by this control."
            }
            Self::Disabled => "Explicitly disabled by repository or organization policy.",
        }
    }
}

// Deliberately no Debug: evidence may contain scanner-discovered credentials.
#[derive(Clone, Deserialize, Serialize)]
pub struct Finding {
    pub id: String,
    pub severity: Severity,
    pub control: String,
    pub evidence: String,
    pub remediation: String,
    pub group: String,
}

#[derive(Default, Deserialize, Serialize)]
pub struct Counts {
    pub pass: usize,
    pub warn: usize,
    pub fail: usize,
    pub skip: usize,
    pub not_applicable: usize,
    pub disabled: usize,
}

impl Counts {
    pub fn from_findings(findings: &[Finding]) -> Self {
        let mut counts = Self::default();
        for finding in findings {
            match finding.severity {
                Severity::Pass => counts.pass += 1,
                Severity::Warn => counts.warn += 1,
                Severity::Fail => counts.fail += 1,
                Severity::Skip => counts.skip += 1,
                Severity::NotApplicable => counts.not_applicable += 1,
                Severity::Disabled => counts.disabled += 1,
            }
        }
        counts
    }
    pub fn get(&self, severity: Severity) -> usize {
        match severity {
            Severity::Pass => self.pass,
            Severity::Warn => self.warn,
            Severity::Fail => self.fail,
            Severity::Skip => self.skip,
            Severity::NotApplicable => self.not_applicable,
            Severity::Disabled => self.disabled,
        }
    }
    pub fn outcome(&self) -> (&'static str, &'static str, &'static str) {
        if self.fail > 0 {
            (
                "failure",
                "Action required",
                "One or more required controls failed.",
            )
        } else if self.warn > 0 {
            (
                "warn",
                "Advisory review recommended",
                "No blocking failures were detected, but review is recommended.",
            )
        } else if self.skip > 0 {
            (
                "warn",
                "Coverage incomplete",
                "No failing controls were detected, but some checks were not assessed.",
            )
        } else {
            (
                "success",
                "Controls passed",
                "No failing or warning-level findings were detected.",
            )
        }
    }
    pub fn exceeds(&self, fail_on: &str) -> bool {
        (fail_on == "fail" && self.fail > 0)
            || (fail_on == "warn" && (self.fail > 0 || self.warn > 0))
    }
}

#[derive(thiserror::Error)]
#[error("{0}")]
pub struct PolicyError(pub String);
impl std::fmt::Debug for PolicyError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("PolicyError(<diagnostic redacted>)")
    }
}
