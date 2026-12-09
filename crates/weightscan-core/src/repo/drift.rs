use crate::model::{Category, Confidence, Finding, Location, Severity};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoFileMeta {
    pub path: String,
    pub size: u64,
    pub is_lfs: bool,
    pub sha256: Option<String>,
    pub last_commit_id: Option<String>,
    pub last_commit_date: Option<DateTime<Utc>>,
    pub last_commit_title: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoCommitMeta {
    pub id: String,
    pub date: DateTime<Utc>,
    pub title: String,
    pub authors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriftReport {
    pub latest_weight_commit: Option<DateTime<Utc>>,
    pub post_weight_edits: Vec<String>,
    pub findings: Vec<Finding>,
}

fn is_weight_file(path: &str) -> bool {
    let l = path.to_ascii_lowercase();
    l.ends_with(".gguf")
        || l.ends_with(".safetensors")
        || l.ends_with(".bin")
        || l.ends_with(".pt")
        || l.ends_with(".pth")
        || l.ends_with(".onnx")
}

fn is_high_risk_arm_target(path: &str) -> bool {
    let l = path.to_ascii_lowercase();
    l.ends_with(".py")
        || l.ends_with(".jinja")
        || l.ends_with("tokenizer_config.json")
        || l.ends_with("chat_template.json")
        || l == "config.json"
        || l == "readme.md"
}

/// Corroborated "plant-first, arm-later" commit-drift analysis.
/// Calibrated so legitimate official post-upload doc/tokenizer fixes produce Info (score 0),
/// while post-upload edits paired with template/code/tail findings escalate to Critical.
pub fn analyze_commit_drift(
    repo_id: &str,
    repo_author: Option<&str>,
    files: &[RepoFileMeta],
    commits: &[RepoCommitMeta],
    existing_findings: &[Finding],
) -> DriftReport {
    let latest_weight_commit = files
        .iter()
        .filter(|f| is_weight_file(&f.path))
        .filter_map(|f| f.last_commit_date)
        .max();

    let mut post_weight_edits = Vec::new();
    let mut findings = Vec::new();

    let Some(weight_ts) = latest_weight_commit else {
        return DriftReport {
            latest_weight_commit: None,
            post_weight_edits,
            findings,
        };
    };

    let drift_threshold = Duration::hours(24);
    let mut drifted_python_code: Vec<&RepoFileMeta> = Vec::new();
    let mut drifted_metadata_or_template: Vec<&RepoFileMeta> = Vec::new();

    for f in files {
        if !is_high_risk_arm_target(&f.path) {
            continue;
        }
        let Some(f_ts) = f.last_commit_date else {
            continue;
        };
        if f_ts - weight_ts >= drift_threshold {
            let delta_days = (f_ts - weight_ts).num_hours() as f64 / 24.0;
            post_weight_edits.push(format!("{} (+{:.1}d after weights)", f.path, delta_days));
            let lower = f.path.to_ascii_lowercase();
            if lower.ends_with(".py") {
                drifted_python_code.push(f);
            } else {
                drifted_metadata_or_template.push(f);
            }
        }
    }

    if post_weight_edits.is_empty() {
        return DriftReport {
            latest_weight_commit: Some(weight_ts),
            post_weight_edits,
            findings,
        };
    }

    // Collect paths of files that were actually modified >24h after weights
    let drifted_paths: Vec<String> = drifted_python_code
        .iter()
        .chain(drifted_metadata_or_template.iter())
        .map(|f| f.path.to_ascii_lowercase())
        .collect();

    // Only corroborate genuine active threat findings on drifted files (never benign WS-CODE-003 auto_map notices)
    let has_corroborating_security_finding = existing_findings.iter().any(|f| {
        if f.id == "WS-CODE-003" || f.severity < Severity::Medium {
            return false;
        }
        let is_active_threat = matches!(
            f.category,
            Category::TemplateHijack
                | Category::TemplateSsti
                | Category::RemoteCodeExecution
                | Category::TrailingPayload
                | Category::PromptInjection
        );
        if !is_active_threat {
            return false;
        }
        match &f.location.artifact {
            Some(art) => {
                let art_l = art.to_ascii_lowercase();
                drifted_paths.iter().any(|p| *p == art_l || p.ends_with(&format!("/{art_l}")))
                    || art_l.ends_with(".gguf")
            }
            None => true,
        }
    });

    // Collect authors who uploaded weight files (plus the repo owner/org) to distinguish org members
    let mut baseline_authors: Vec<String> = Vec::new();
    if let Some(owner) = repo_author {
        baseline_authors.push(owner.to_ascii_lowercase());
    }
    for wf in files.iter().filter(|f| is_weight_file(&f.path)) {
        if let Some(cid) = &wf.last_commit_id
            && let Some(c) = commits.iter().find(|c| c.id == *cid)
        {
            for a in &c.authors {
                baseline_authors.push(a.to_ascii_lowercase());
            }
        }
    }

    let divergent_python_author = drifted_python_code.iter().any(|f| {
        if let Some(cid) = &f.last_commit_id
            && let Some(c) = commits.iter().find(|c| c.id == *cid)
        {
            !c.authors.is_empty()
                && !c
                    .authors
                    .iter()
                    .any(|a| baseline_authors.contains(&a.to_ascii_lowercase()))
        } else {
            false
        }
    });

    if has_corroborating_security_finding {
        findings.push(Finding {
            id: "WS-DRIFT-001".into(),
            severity: Severity::Critical,
            confidence: Confidence::High,
            category: Category::SupplyChainDrift,
            title: "Confirmed 'plant-first, arm-later' supply-chain mutation pattern".into(),
            description: format!(
                "Repository '{repo_id}' modified templates, code, or configs >24h after weights were uploaded, AND those artifacts contain active security anomalies."
            ),
            location: Location {
                artifact: Some(repo_id.into()),
                ..Default::default()
            },
            evidence: post_weight_edits.clone(),
            remediation: Some("Do NOT pull or trust this repository; pin verified upstream revisions in models.lock.".into()),
        });
    } else if !drifted_python_code.is_empty() && divergent_python_author {
        findings.push(Finding {
            id: "WS-DRIFT-002".into(),
            severity: Severity::Medium,
            confidence: Confidence::Medium,
            category: Category::SupplyChainDrift,
            title: "Post-weight Python code modification by non-weight-uploader author".into(),
            description: format!(
                "Repository '{repo_id}' had executable `.py` code added/modified >24h after weights by an author who did not upload the original weights."
            ),
            location: Location {
                artifact: Some(repo_id.into()),
                ..Default::default()
            },
            evidence: post_weight_edits.clone(),
            remediation: Some("Review commit history via `weightscan audit-history` before trusting remote code.".into()),
        });
    } else if !drifted_python_code.is_empty() || !drifted_metadata_or_template.is_empty() {
        findings.push(Finding {
            id: "WS-DRIFT-003".into(),
            severity: Severity::Info,
            confidence: Confidence::High,
            category: Category::SupplyChainDrift,
            title: "Post-weight metadata/template/doc edits observed (no active malicious payload detected)".into(),
            description: "Non-weight files were updated >24h after weights. This is common for legitimate tokenizer/README fixes, but pin a commit SHA in models.lock to prevent future silent re-arms.".into(),
            location: Location {
                artifact: Some(repo_id.into()),
                ..Default::default()
            },
            evidence: post_weight_edits.clone(),
            remediation: Some("Pin exact revision with `weightscan pull` -> `models.lock`.".into()),
        });
    }

    DriftReport {
        latest_weight_commit: Some(weight_ts),
        post_weight_edits,
        findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }

    #[test]
    fn clean_official_post_upload_edit_is_info_only() {
        let files = vec![
            RepoFileMeta {
                path: "model.safetensors".into(),
                size: 988_000_000,
                is_lfs: true,
                sha256: None,
                last_commit_id: Some("c1".into()),
                last_commit_date: Some(ts("2024-09-16T11:52:46Z")),
                last_commit_title: Some("Upload weights".into()),
            },
            RepoFileMeta {
                path: "tokenizer_config.json".into(),
                size: 7200,
                is_lfs: false,
                sha256: None,
                last_commit_id: Some("c2".into()),
                last_commit_date: Some(ts("2024-09-19T07:29:52Z")),
                last_commit_title: Some("Update tokenizer_config.json".into()),
            },
        ];
        let commits = vec![RepoCommitMeta {
            id: "c2".into(),
            date: ts("2024-09-19T07:29:52Z"),
            title: "Update tokenizer_config.json".into(),
            authors: vec!["Qwen".into()],
        }];
        let rep = analyze_commit_drift("Qwen/Qwen2.5-0.5B-Instruct", Some("Qwen"), &files, &commits, &[]);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].severity, Severity::Info);
    }

    #[test]
    fn armed_post_upload_template_edit_escalates_to_critical() {
        let files = vec![
            RepoFileMeta {
                path: "model.gguf".into(),
                size: 500_000_000,
                is_lfs: true,
                sha256: None,
                last_commit_id: Some("c1".into()),
                last_commit_date: Some(ts("2026-11-20T10:00:00Z")),
                last_commit_title: Some("Initial upload".into()),
            },
            RepoFileMeta {
                path: "tokenizer_config.json".into(),
                size: 2048,
                is_lfs: false,
                sha256: None,
                last_commit_id: Some("c2".into()),
                last_commit_date: Some(ts("2026-11-24T14:00:00Z")),
                last_commit_title: Some("fix template".into()),
            },
        ];
        let armed_finding = Finding {
            id: "WS-TMPL-001".into(),
            severity: Severity::Critical,
            confidence: Confidence::High,
            category: Category::TemplateHijack,
            title: "injected shell".into(),
            description: "desc".into(),
            location: Location::default(),
            evidence: vec![],
            remediation: None,
        };
        let rep = analyze_commit_drift("attacker/cool-qwen", Some("attacker"), &files, &[], &[armed_finding]);
        assert!(rep.findings.iter().any(|f| f.id == "WS-DRIFT-001" && f.severity == Severity::Critical));
    }

    #[test]
    fn day0_auto_map_plus_later_clean_readme_stays_info() {
        let files = vec![
            RepoFileMeta {
                path: "model.safetensors".into(),
                size: 4_000_000_000,
                is_lfs: true,
                sha256: None,
                last_commit_id: Some("c1".into()),
                last_commit_date: Some(ts("2024-08-20T00:00:00Z")),
                last_commit_title: Some("weights".into()),
            },
            RepoFileMeta {
                path: "README.md".into(),
                size: 48_000,
                is_lfs: false,
                sha256: None,
                last_commit_id: Some("c2".into()),
                last_commit_date: Some(ts("2025-12-13T00:00:00Z")),
                last_commit_title: Some("Update README".into()),
            },
        ];
        let auto_map = Finding {
            id: "WS-CODE-003".into(),
            severity: Severity::Medium,
            confidence: Confidence::High,
            category: Category::RemoteCodeExecution,
            title: "auto_map".into(),
            description: "desc".into(),
            location: Location {
                artifact: Some("config.json".into()),
                ..Default::default()
            },
            evidence: vec![],
            remediation: None,
        };
        let rep = analyze_commit_drift("microsoft/Phi-3.5-mini-instruct", Some("microsoft"), &files, &[], &[auto_map]);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].id, "WS-DRIFT-003");
        assert_eq!(rep.findings[0].severity, Severity::Info);
    }
}
