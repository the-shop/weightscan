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

fn normalize_repo_path(path: &str) -> String {
    path.trim()
        .replace('\\', "/")
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .collect::<Vec<_>>()
        .join("/")
        .to_ascii_lowercase()
}

fn is_weight_file(path: &str) -> bool {
    let norm = normalize_repo_path(path);
    norm.ends_with(".gguf")
        || norm.ends_with(".safetensors")
        || norm.ends_with(".bin")
        || norm.ends_with(".pt")
        || norm.ends_with(".pth")
        || norm.ends_with(".onnx")
}

fn is_high_risk_arm_target(path: &str) -> bool {
    let norm = normalize_repo_path(path);
    let fname = norm.rsplit('/').next().unwrap_or(&norm);
    norm.ends_with(".py")
        || norm.ends_with(".jinja")
        || fname == "tokenizer_config.json"
        || fname == "chat_template.json"
        || fname == "config.json"
        || fname == "readme.md"
}

fn artifact_matches_drifted_path(artifact: &str, drifted_norm_paths: &[String]) -> bool {
    let art_norm = normalize_repo_path(artifact);
    if art_norm.is_empty() {
        return false;
    }
    let is_bare_filename = !art_norm.contains('/');
    drifted_norm_paths
        .iter()
        .any(|p| *p == art_norm || (is_bare_filename && p.ends_with(&format!("/{art_norm}"))))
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
    let mut drifted_python_code: Vec<(&RepoFileMeta, f64, String)> = Vec::new();
    let mut drifted_metadata_or_template: Vec<(&RepoFileMeta, f64, String)> = Vec::new();

    for f in files {
        if !is_high_risk_arm_target(&f.path) {
            continue;
        }
        let Some(f_ts) = f.last_commit_date else {
            continue;
        };
        if f_ts - weight_ts >= drift_threshold {
            let delta_days = (f_ts - weight_ts).num_seconds() as f64 / 86_400.0;
            let edit_desc = format!("{} (+{:.1}d after weights)", f.path, delta_days);
            post_weight_edits.push(edit_desc.clone());
            let norm = normalize_repo_path(&f.path);
            if norm.ends_with(".py") {
                drifted_python_code.push((f, delta_days, norm));
            } else {
                drifted_metadata_or_template.push((f, delta_days, norm));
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

    // Collect normalized paths of files that were actually modified >=24h after weights
    let drifted_paths: Vec<String> = drifted_python_code
        .iter()
        .chain(drifted_metadata_or_template.iter())
        .map(|(_, _, norm)| norm.clone())
        .collect();

    // Only corroborate genuine active threat findings on drifted files (never benign WS-CODE-003 auto_map notices)
    let mut corroborated_drifted_norms: Vec<String> = Vec::new();
    let mut has_corroborating_security_finding = false;
    for f in existing_findings {
        if f.id == "WS-CODE-003" || f.severity < Severity::Medium {
            continue;
        }
        let is_active_threat = matches!(
            f.category,
            Category::TemplateHijack
                | Category::TemplateSsti
                | Category::SystemPromptInjection
                | Category::RemoteCodeExecution
                | Category::PickleRce
                | Category::TrailingPayload
                | Category::InterTensorGap
                | Category::ContainerPolyglot
                | Category::PromptInjection
        );
        if !is_active_threat {
            continue;
        }
        match &f.location.artifact {
            Some(art) => {
                if artifact_matches_drifted_path(art, &drifted_paths) {
                    has_corroborating_security_finding = true;
                    let art_norm = normalize_repo_path(art);
                    let is_bare = !art_norm.contains('/');
                    for p in &drifted_paths {
                        if (*p == art_norm || (is_bare && p.ends_with(&format!("/{art_norm}"))))
                            && !corroborated_drifted_norms.contains(p)
                        {
                            corroborated_drifted_norms.push(p.clone());
                        }
                    }
                }
            }
            None => {
                has_corroborating_security_finding = true;
            }
        }
    }

    // Collect authors who uploaded weight files (plus the repo owner/org) to distinguish org members
    let mut baseline_authors: Vec<String> = Vec::new();
    if let Some(owner) = repo_author.map(str::trim).filter(|s| !s.is_empty()) {
        baseline_authors.push(owner.to_ascii_lowercase());
    }
    for wf in files.iter().filter(|f| is_weight_file(&f.path)) {
        if let Some(cid) = &wf.last_commit_id
            && let Some(c) = commits.iter().find(|c| c.id == *cid)
        {
            for a in &c.authors {
                let trimmed = a.trim();
                if !trimmed.is_empty() {
                    let lower = trimmed.to_ascii_lowercase();
                    if !baseline_authors.contains(&lower) {
                        baseline_authors.push(lower);
                    }
                }
            }
        }
    }

    let mut divergent_py_evidence: Vec<String> = Vec::new();
    let mut other_py_evidence: Vec<String> = Vec::new();
    for (f, delta_days, _) in &drifted_python_code {
        let mut is_divergent = false;
        let mut commit_authors_clean: Vec<String> = Vec::new();
        if !baseline_authors.is_empty()
            && let Some(cid) = &f.last_commit_id
            && let Some(c) = commits.iter().find(|c| c.id == *cid)
        {
            commit_authors_clean = c
                .authors
                .iter()
                .map(|a| a.trim())
                .filter(|a| !a.is_empty())
                .map(|a| a.to_string())
                .collect();
            if !commit_authors_clean.is_empty()
                && !commit_authors_clean
                    .iter()
                    .any(|a| baseline_authors.contains(&a.to_ascii_lowercase()))
            {
                is_divergent = true;
            }
        }

        if is_divergent {
            divergent_py_evidence.push(format!(
                "{} (+{:.1}d after weights, author: {})",
                f.path,
                delta_days,
                commit_authors_clean.join(", ")
            ));
        } else {
            other_py_evidence.push(format!("{} (+{:.1}d after weights)", f.path, delta_days));
        }
    }

    if has_corroborating_security_finding {
        // Prioritize corroborated drifted files first, then remaining drifted files
        let mut drift1_evidence = Vec::new();
        let all_drifted: Vec<(&RepoFileMeta, f64, &String)> = drifted_python_code
            .iter()
            .chain(drifted_metadata_or_template.iter())
            .map(|(f, d, n)| (*f, *d, n))
            .collect();
        for (f, delta_days, norm) in &all_drifted {
            if corroborated_drifted_norms.contains(norm) {
                drift1_evidence.push(format!("{} (+{:.1}d after weights)", f.path, delta_days));
            }
        }
        for (f, delta_days, norm) in &all_drifted {
            if !corroborated_drifted_norms.contains(norm) {
                drift1_evidence.push(format!("{} (+{:.1}d after weights)", f.path, delta_days));
            }
        }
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
            evidence: drift1_evidence,
            remediation: Some("Do NOT pull or trust this repository; pin verified upstream revisions in models.lock.".into()),
        });
    } else if !divergent_py_evidence.is_empty() {
        // Prioritize divergent-author `.py` files first (with author name), then other `.py`, then metadata/docs
        let mut drift2_evidence = divergent_py_evidence;
        drift2_evidence.extend(other_py_evidence);
        for (f, delta_days, _) in &drifted_metadata_or_template {
            drift2_evidence.push(format!("{} (+{:.1}d after weights)", f.path, delta_days));
        }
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
            evidence: drift2_evidence,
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

    #[test]
    fn drift_002_prioritizes_divergent_python_files_and_includes_author_name() {
        let files = vec![
            RepoFileMeta {
                path: "README.md".into(),
                size: 8_000,
                is_lfs: false,
                sha256: None,
                last_commit_id: Some("c_readme".into()),
                last_commit_date: Some(ts("2026-05-01T00:00:00Z")),
                last_commit_title: Some("Update README".into()),
            },
            RepoFileMeta {
                path: "config.json".into(),
                size: 2_000,
                is_lfs: false,
                sha256: None,
                last_commit_id: Some("c_cfg".into()),
                last_commit_date: Some(ts("2026-05-02T00:00:00Z")),
                last_commit_title: Some("Update config".into()),
            },
            RepoFileMeta {
                path: "encoding_k3.py".into(),
                size: 12_000,
                is_lfs: false,
                sha256: None,
                last_commit_id: Some("c_py".into()),
                last_commit_date: Some(ts("2026-05-10T00:00:00Z")),
                last_commit_title: Some("Patch encoder".into()),
            },
            RepoFileMeta {
                path: "model.safetensors".into(),
                size: 5_000_000_000,
                is_lfs: true,
                sha256: None,
                last_commit_id: Some("c_weights".into()),
                last_commit_date: Some(ts("2026-01-01T00:00:00Z")),
                last_commit_title: Some("Upload weights".into()),
            },
        ];
        let commits = vec![
            RepoCommitMeta {
                id: "c_weights".into(),
                date: ts("2026-01-01T00:00:00Z"),
                title: "Upload weights".into(),
                authors: vec!["alice".into()],
            },
            RepoCommitMeta {
                id: "c_py".into(),
                date: ts("2026-05-10T00:00:00Z"),
                title: "Patch encoder".into(),
                authors: vec!["mallory".into()],
            },
        ];
        let rep = analyze_commit_drift("org/model", Some("org"), &files, &commits, &[]);
        assert_eq!(rep.findings.len(), 1);
        let f = &rep.findings[0];
        assert_eq!(f.id, "WS-DRIFT-002");
        assert_eq!(f.severity, Severity::Medium);
        assert!(
            f.evidence[0].starts_with("encoding_k3.py") && f.evidence[0].contains("author: mallory"),
            "WS-DRIFT-002 must prioritize drifted .py file with divergent author first, got {:?}",
            f.evidence
        );
    }

    #[test]
    fn drift_001_normalizes_paths_subdirectories_and_avoids_false_subdir_match() {
        let files = vec![
            RepoFileMeta {
                path: "model.safetensors".into(),
                size: 1_000_000,
                is_lfs: true,
                sha256: None,
                last_commit_id: Some("c1".into()),
                last_commit_date: Some(ts("2026-01-01T00:00:00Z")),
                last_commit_title: Some("weights".into()),
            },
            RepoFileMeta {
                path: "./sub/Modeling_Custom.PY".into(),
                size: 4096,
                is_lfs: false,
                sha256: None,
                last_commit_id: Some("c2".into()),
                last_commit_date: Some(ts("2026-01-05T00:00:00Z")),
                last_commit_title: Some("update py".into()),
            },
        ];
        let finding = Finding {
            id: "WS-CODE-001".into(),
            severity: Severity::Critical,
            confidence: Confidence::High,
            category: Category::RemoteCodeExecution,
            title: "rce".into(),
            description: "desc".into(),
            location: Location {
                artifact: Some("sub\\modeling_custom.py".into()),
                ..Default::default()
            },
            evidence: vec![],
            remediation: None,
        };
        let rep = analyze_commit_drift("org/repo", Some("org"), &files, &[], &[finding]);
        assert!(
            rep.findings.iter().any(|f| f.id == "WS-DRIFT-001" && f.severity == Severity::Critical),
            "normalized path with ./ and backslash/case diff must corroborate WS-DRIFT-001: {:?}",
            rep.findings
        );

        // Finding on a non-drifted `sub/config.json` must NOT falsely match drifted root `config.json`
        let files2 = vec![
            RepoFileMeta {
                path: "model.safetensors".into(),
                size: 1_000_000,
                is_lfs: true,
                sha256: None,
                last_commit_id: Some("c1".into()),
                last_commit_date: Some(ts("2026-01-01T00:00:00Z")),
                last_commit_title: Some("weights".into()),
            },
            RepoFileMeta {
                path: "config.json".into(),
                size: 512,
                is_lfs: false,
                sha256: None,
                last_commit_id: Some("c2".into()),
                last_commit_date: Some(ts("2026-01-05T00:00:00Z")),
                last_commit_title: Some("update root config".into()),
            },
        ];
        let subdir_finding = Finding {
            id: "WS-TMPL-001".into(),
            severity: Severity::Critical,
            confidence: Confidence::High,
            category: Category::TemplateHijack,
            title: "hijack".into(),
            description: "desc".into(),
            location: Location {
                artifact: Some("sub/config.json".into()),
                ..Default::default()
            },
            evidence: vec![],
            remediation: None,
        };
        let rep2 = analyze_commit_drift("org/repo", Some("org"), &files2, &[], &[subdir_finding]);
        assert!(
            !rep2.findings.iter().any(|f| f.id == "WS-DRIFT-001"),
            "non-drifted sub/config.json must not falsely corroborate root config.json drift: {:?}",
            rep2.findings
        );
    }

    #[test]
    fn drift_edge_cases_empty_baseline_multi_weights_and_24h_boundary() {
        // 1. No weight files -> no findings
        let empty_rep = analyze_commit_drift("org/empty", None, &[], &[], &[]);
        assert!(empty_rep.latest_weight_commit.is_none());
        assert!(empty_rep.findings.is_empty());

        // 2. Unknown baseline author (repo_author=None, no weight commit in history) -> Info, not fabricated WS-DRIFT-002
        let files = vec![
            RepoFileMeta {
                path: "model.safetensors".into(),
                size: 1_000_000,
                is_lfs: true,
                sha256: None,
                last_commit_id: Some("c_missing".into()),
                last_commit_date: Some(ts("2026-01-01T00:00:00Z")),
                last_commit_title: None,
            },
            RepoFileMeta {
                path: "modeling.py".into(),
                size: 1_000,
                is_lfs: false,
                sha256: None,
                last_commit_id: Some("c_py".into()),
                last_commit_date: Some(ts("2026-01-03T00:00:00Z")),
                last_commit_title: None,
            },
        ];
        let commits = vec![RepoCommitMeta {
            id: "c_py".into(),
            date: ts("2026-01-03T00:00:00Z"),
            title: "edit".into(),
            authors: vec!["someone".into()],
        }];
        let rep_unknown = analyze_commit_drift("org/repo", None, &files, &commits, &[]);
        assert_eq!(rep_unknown.findings.len(), 1);
        assert_eq!(rep_unknown.findings[0].id, "WS-DRIFT-003");

        // 3. Multiple weight files: anchor to latest weight commit; edit <24h after latest weight stays clean
        let multi_weights = vec![
            RepoFileMeta {
                path: "model-00001.safetensors".into(),
                size: 1_000_000,
                is_lfs: true,
                sha256: None,
                last_commit_id: Some("w1".into()),
                last_commit_date: Some(ts("2026-01-01T00:00:00Z")),
                last_commit_title: None,
            },
            RepoFileMeta {
                path: "model-00002.safetensors".into(),
                size: 1_000_000,
                is_lfs: true,
                sha256: None,
                last_commit_id: Some("w2".into()),
                last_commit_date: Some(ts("2026-01-10T00:00:00Z")),
                last_commit_title: None,
            },
            RepoFileMeta {
                path: "modeling.py".into(),
                size: 1_000,
                is_lfs: false,
                sha256: None,
                last_commit_id: Some("p1".into()),
                last_commit_date: Some(ts("2026-01-10T23:59:59Z")),
                last_commit_title: None,
            },
        ];
        let rep_multi = analyze_commit_drift("org/repo", Some("org"), &multi_weights, &[], &[]);
        assert!(
            rep_multi.findings.is_empty(),
            "edit <24h after latest weight commit must not flag drift: {:?}",
            rep_multi.findings
        );
    }

    #[test]
    fn day0_gguf_finding_plus_later_clean_readme_does_not_falsely_fire_drift_001() {
        let files = vec![
            RepoFileMeta {
                path: "model.gguf".into(),
                size: 500_000_000,
                is_lfs: true,
                sha256: None,
                last_commit_id: Some("c1".into()),
                last_commit_date: Some(ts("2026-01-01T00:00:00Z")),
                last_commit_title: Some("Upload GGUF".into()),
            },
            RepoFileMeta {
                path: "README.md".into(),
                size: 2_000,
                is_lfs: false,
                sha256: None,
                last_commit_id: Some("c2".into()),
                last_commit_date: Some(ts("2026-01-05T00:00:00Z")),
                last_commit_title: Some("Fix typo".into()),
            },
        ];
        let gguf_finding = Finding {
            id: "WS-TMPL-001".into(),
            severity: Severity::Critical,
            confidence: Confidence::High,
            category: Category::TemplateHijack,
            title: "injected shell".into(),
            description: "desc".into(),
            location: Location {
                artifact: Some("model.gguf".into()),
                ..Default::default()
            },
            evidence: vec![],
            remediation: None,
        };
        let rep = analyze_commit_drift("org/gguf-repo", Some("org"), &files, &[], &[gguf_finding]);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(
            rep.findings[0].id, "WS-DRIFT-003",
            "Day-0 GGUF finding must not blame unrelated Day-5 README edit for WS-DRIFT-001"
        );
    }
}
