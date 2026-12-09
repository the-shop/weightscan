use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

pub const REPORT_SCHEMA_VERSION: &str = "1.0.0";
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    pub fn sarif_level(&self) -> &'static str {
        match self {
            Severity::Info => "note",
            Severity::Low => "note",
            Severity::Medium => "warning",
            Severity::High | Severity::Critical => "error",
        }
    }

    pub fn sarif_security_severity(&self) -> &'static str {
        match self {
            Severity::Info => "0.0",
            Severity::Low => "2.5",
            Severity::Medium => "5.0",
            Severity::High => "7.5",
            Severity::Critical => "9.5",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Severity {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "info" => Ok(Severity::Info),
            "low" => Ok(Severity::Low),
            "medium" | "med" => Ok(Severity::Medium),
            "high" => Ok(Severity::High),
            "critical" | "crit" => Ok(Severity::Critical),
            other => Err(format!("unknown severity: {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    TrailingPayload,
    InterTensorGap,
    ContainerPolyglot,
    PickleRce,
    TemplateSsti,
    TemplateHijack,
    TemplateDrift,
    SystemPromptInjection,
    RemoteCodeExecution,
    SupplyChainDrift,
    PromptInjection,
    IntegrityMismatch,
    PolicyViolation,
    ParseWarning,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Location {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub artifact: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub byte_range: Option<(u64, u64)>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub category: Category,
    pub title: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "is_empty_location")]
    pub location: Location,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

fn is_empty_location(loc: &Location) -> bool {
    loc.artifact.is_none() && loc.byte_range.is_none() && loc.line.is_none() && loc.key.is_none()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Clean,
    Advisory,
    Suspicious,
    Malicious,
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Verdict::Clean => f.write_str("CLEAN"),
            Verdict::Advisory => f.write_str("ADVISORY"),
            Verdict::Suspicious => f.write_str("SUSPICIOUS"),
            Verdict::Malicious => f.write_str("MALICIOUS"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Provider {
    Local,
    HuggingFace,
    Ollama,
}

impl fmt::Display for Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Provider::Local => f.write_str("local"),
            Provider::HuggingFace => f.write_str("huggingface"),
            Provider::Ollama => f.write_str("ollama"),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ArtifactSummary {
    pub path: String,
    pub format: String,
    pub size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    pub bytes_transferred: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_eof: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub template_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub canonical_template_match: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanPolicy {
    pub fail_on: Severity,
    pub allow_remote_code: bool,
    pub max_header_bytes: u64,
}

impl Default for ScanPolicy {
    fn default() -> Self {
        Self {
            fail_on: Severity::High,
            allow_remote_code: false,
            max_header_bytes: 32 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub schema_version: String,
    pub tool_version: String,
    pub target: String,
    pub provider: Provider,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    pub scanned_at: DateTime<Utc>,
    pub duration_ms: u64,
    pub total_bytes_transferred: u64,
    pub risk_score: u8,
    pub verdict: Verdict,
    #[serde(default)]
    pub artifacts: Vec<ArtifactSummary>,
    #[serde(default)]
    pub findings: Vec<Finding>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, serde_json::Value>,
}

impl ScanReport {
    pub fn new(target: impl Into<String>, provider: Provider) -> Self {
        Self {
            schema_version: REPORT_SCHEMA_VERSION.to_string(),
            tool_version: TOOL_VERSION.to_string(),
            target: target.into(),
            provider,
            revision: None,
            scanned_at: Utc::now(),
            duration_ms: 0,
            total_bytes_transferred: 0,
            risk_score: 0,
            verdict: Verdict::Clean,
            artifacts: Vec::new(),
            findings: Vec::new(),
            metadata: BTreeMap::new(),
        }
    }

    pub fn finalize(&mut self, duration_ms: u64) {
        self.duration_ms = duration_ms;
        self.findings.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| a.id.cmp(&b.id))
                .then_with(|| a.title.cmp(&b.title))
                .then_with(|| a.location.artifact.cmp(&b.location.artifact))
                .then_with(|| a.location.line.cmp(&b.location.line))
                .then_with(|| a.location.key.cmp(&b.location.key))
                .then_with(|| a.location.byte_range.cmp(&b.location.byte_range))
                .then_with(|| a.description.cmp(&b.description))
        });
        let (score, verdict) = compute_risk_score(&self.findings);
        self.risk_score = score;
        self.verdict = verdict;
    }

    pub fn max_severity(&self) -> Option<Severity> {
        self.findings.iter().map(|f| f.severity).max()
    }

    pub fn exceeds_policy(&self, policy: &ScanPolicy) -> bool {
        self.findings.iter().any(|f| f.severity >= policy.fail_on)
    }
}

pub fn compute_risk_score(findings: &[Finding]) -> (u8, Verdict) {
    if findings.is_empty() {
        return (0, Verdict::Clean);
    }

    let mut raw: u32 = 0;
    let mut has_critical = false;
    let mut has_high = false;
    let mut has_medium = false;
    let mut has_low = false;

    for f in findings {
        match f.severity {
            Severity::Critical => {
                has_critical = true;
                raw = raw.saturating_add(55);
            }
            Severity::High => {
                has_high = true;
                raw = raw.saturating_add(35);
            }
            Severity::Medium => {
                has_medium = true;
                raw = raw.saturating_add(16);
            }
            Severity::Low => {
                has_low = true;
                raw = raw.saturating_add(6);
            }
            Severity::Info => {}
        }
    }

    // Prevent lower-severity findings alone from crossing higher verdict/score tiers.
    if has_critical {
        raw = raw.max(85);
    } else if has_high {
        raw = raw.max(60);
    } else if has_medium {
        raw = raw.min(59);
    } else if has_low {
        raw = raw.min(24);
    }

    let score = raw.min(100) as u8;
    let verdict = if has_critical || (has_high && score >= 75) {
        Verdict::Malicious
    } else if has_high || has_medium {
        Verdict::Suspicious
    } else if has_low {
        Verdict::Advisory
    } else {
        Verdict::Clean
    };

    (score, verdict)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_finding(sev: Severity) -> Finding {
        Finding {
            id: "WS-TEST-001".into(),
            severity: sev,
            confidence: Confidence::High,
            category: Category::TrailingPayload,
            title: "test".into(),
            description: "desc".into(),
            location: Location::default(),
            evidence: vec![],
            remediation: None,
        }
    }

    #[test]
    fn risk_scoring_matches_severity_tiers() {
        assert_eq!(compute_risk_score(&[]), (0, Verdict::Clean));
        assert_eq!(
            compute_risk_score(&[mk_finding(Severity::Info)]),
            (0, Verdict::Clean)
        );
        assert_eq!(
            compute_risk_score(&[mk_finding(Severity::Low)]),
            (6, Verdict::Advisory)
        );
        assert_eq!(
            compute_risk_score(&[mk_finding(Severity::Medium)]),
            (16, Verdict::Suspicious)
        );
        assert_eq!(
            compute_risk_score(&[mk_finding(Severity::High)]),
            (60, Verdict::Suspicious)
        );
        assert_eq!(
            compute_risk_score(&[mk_finding(Severity::Critical)]),
            (85, Verdict::Malicious)
        );
    }

    #[test]
    fn many_low_or_medium_findings_cannot_escalate_to_malicious() {
        let many_low: Vec<Finding> = (0..20).map(|_| mk_finding(Severity::Low)).collect();
        let (low_score, low_verdict) = compute_risk_score(&many_low);
        assert_eq!(low_verdict, Verdict::Advisory);
        assert_eq!(low_score, 24);

        let many_med: Vec<Finding> = (0..10).map(|_| mk_finding(Severity::Medium)).collect();
        let (med_score, med_verdict) = compute_risk_score(&many_med);
        assert_eq!(med_verdict, Verdict::Suspicious);
        assert_eq!(med_score, 59);

        // Multiple High findings CAN escalate to Malicious
        let two_high_one_med = vec![
            mk_finding(Severity::High),
            mk_finding(Severity::High),
            mk_finding(Severity::Medium),
        ];
        let (hi_score, hi_verdict) = compute_risk_score(&two_high_one_med);
        assert_eq!(hi_verdict, Verdict::Malicious);
        assert_eq!(hi_score, 86);
    }

    #[test]
    fn policy_check_respects_fail_on() {
        let mut r = ScanReport::new("test.gguf", Provider::Local);
        r.findings.push(mk_finding(Severity::Medium));
        r.finalize(10);
        assert!(!r.exceeds_policy(&ScanPolicy::default()));
        let strict = ScanPolicy {
            fail_on: Severity::Medium,
            ..Default::default()
        };
        assert!(r.exceeds_policy(&strict));

        let info_policy = ScanPolicy {
            fail_on: Severity::Info,
            ..Default::default()
        };
        let mut info_rep = ScanReport::new("info.gguf", Provider::Local);
        info_rep.findings.push(mk_finding(Severity::Info));
        info_rep.finalize(1);
        assert!(info_rep.exceeds_policy(&info_policy));
        assert!(!info_rep.exceeds_policy(&ScanPolicy {
            fail_on: Severity::Low,
            ..Default::default()
        }));

        assert_eq!("  CRITICAL ".parse::<Severity>().unwrap(), Severity::Critical);
        assert_eq!("med".parse::<Severity>().unwrap(), Severity::Medium);
    }
}
