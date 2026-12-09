use crate::error::{Error, Result};
use crate::formats::{gguf, safetensors, zip_pickle};
use crate::io::{ByteSource, HttpRangeByteSource, build_http_client};
use crate::model::{
    ArtifactSummary, Category, Confidence, Finding, Location, Provider, ScanPolicy, ScanReport,
    Severity,
};
use crate::repo::drift::{DriftReport, RepoCommitMeta, RepoFileMeta, analyze_commit_drift};
use crate::repo::{markdown, python_audit};
use crate::template::{self, TemplateAuditReport};
use chrono::{DateTime, Utc};
use reqwest::Client;
use reqwest::header::AUTHORIZATION;
use serde::Deserialize;
use serde_json::Value;
use std::time::Instant;
use url::Url;

pub const DEFAULT_HF_BASE: &str = "https://huggingface.co";
const MAX_SMALL_TEXT_BYTES: u64 = 512 * 1024;
const DEFAULT_MAX_REMOTE_WEIGHTS: usize = 3;

#[derive(Debug, Clone)]
pub struct HfTarget {
    pub repo_id: String,
    pub revision: String,
    pub file_filter: Option<String>,
}

pub fn parse_hf_target(raw: &str, default_rev: &str, file_opt: Option<&str>) -> Result<HfTarget> {
    let stripped = raw
        .strip_prefix("hf://")
        .or_else(|| raw.strip_prefix("https://huggingface.co/"))
        .or_else(|| raw.strip_prefix("http://huggingface.co/"))
        .ok_or_else(|| Error::InvalidTarget {
            target: raw.into(),
            reason: "expected hf://<org>/<repo>".into(),
        })?
        .trim_matches('/');

    // Optional @revision suffix
    let (before_rev, rev) = match stripped.rsplit_once('@') {
        Some((l, r)) if !r.is_empty() => (l, r.to_string()),
        _ => (stripped, default_rev.to_string()),
    };

    // Optional :file suffix
    let (repo_part, inline_file) = match before_rev.split_once(':') {
        Some((l, r)) if !r.is_empty() => (l, Some(r.to_string())),
        _ => (before_rev, None),
    };

    let parts: Vec<&str> = repo_part.split('/').filter(|p| !p.is_empty()).collect();
    if parts.len() < 2 {
        return Err(Error::InvalidTarget {
            target: raw.into(),
            reason: "Hugging Face repo must be <owner>/<repo>".into(),
        });
    }
    let repo_id = format!("{}/{}", parts[0], parts[1]);
    let file_filter = file_opt
        .map(|s| s.to_string())
        .or(inline_file)
        .or_else(|| {
            if parts.len() > 2 && parts[2] != "tree" && parts[2] != "blob" {
                Some(parts[2..].join("/"))
            } else {
                None
            }
        });

    Ok(HfTarget {
        repo_id,
        revision: rev,
        file_filter,
    })
}

#[derive(Debug, Deserialize)]
struct HfModelInfo {
    #[serde(default)]
    author: Option<String>,
    #[serde(default)]
    sha: Option<String>,
    #[serde(default)]
    downloads: Option<u64>,
    #[serde(default)]
    likes: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct HfTreeItem {
    #[serde(rename = "type")]
    item_type: String,
    path: String,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    lfs: Option<HfLfsInfo>,
    #[serde(default, rename = "lastCommit")]
    last_commit: Option<HfLastCommit>,
}

#[derive(Debug, Deserialize)]
struct HfLfsInfo {
    #[serde(default)]
    oid: Option<String>,
    #[serde(default)]
    size: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct HfLastCommit {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    date: Option<DateTime<Utc>>,
}

#[derive(Debug, Deserialize)]
struct HfCommitItem {
    id: String,
    #[serde(default)]
    title: String,
    date: DateTime<Utc>,
    #[serde(default)]
    authors: Vec<HfCommitAuthor>,
}

#[derive(Debug, Deserialize)]
struct HfCommitAuthor {
    #[serde(default)]
    user: Option<String>,
}

pub struct HfClient {
    client: Client,
    base_url: String,
    token: Option<String>,
}

/// Resolves a Hugging Face token using standard HF precedence:
/// `HF_TOKEN` env -> `HUGGING_FACE_HUB_TOKEN` env -> `$HF_HOME/token` or `~/.cache/huggingface/token`.
/// Never logs or prints the token.
pub fn resolve_hf_token() -> Option<String> {
    for key in ["HF_TOKEN", "HUGGING_FACE_HUB_TOKEN"] {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    let token_path = std::env::var("HF_HOME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|h| std::path::PathBuf::from(h).join("token"))
        .or_else(|| {
            std::env::var("HOME")
                .ok()
                .map(|h| std::path::PathBuf::from(h).join(".cache/huggingface/token"))
        })?;
    let raw = std::fs::read_to_string(token_path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

impl HfClient {
    pub fn new(base_url: impl Into<String>, token: Option<String>) -> Result<Self> {
        Ok(Self {
            client: build_http_client()?,
            base_url: base_url.into().trim_end_matches('/').to_string(),
            token,
        })
    }

    pub fn from_env() -> Result<Self> {
        Self::new(DEFAULT_HF_BASE, resolve_hf_token())
    }

    async fn get_json<T: for<'de> Deserialize<'de>>(&self, url: &str) -> Result<(T, u64)> {
        let mut req = self.client.get(url);
        if let Some(tok) = &self.token {
            req = req.header(AUTHORIZATION, format!("Bearer {tok}"));
        }
        let resp = req.send().await?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(Error::HttpStatus {
                status: status.as_u16(),
                url: url.into(),
                body: body.chars().take(240).collect(),
            });
        }
        let bytes = resp.bytes().await?;
        let n = bytes.len() as u64;
        let parsed: T = serde_json::from_slice(&bytes)?;
        Ok((parsed, n))
    }

    async fn fetch_text_file(&self, repo_id: &str, rev: &str, path: &str) -> Result<(String, u64)> {
        let url_str = format!("{}/{repo_id}/resolve/{rev}/{path}", self.base_url);
        let url = Url::parse(&url_str).map_err(|e| Error::Parse {
            format: "url".into(),
            message: e.to_string(),
        })?;
        let src = HttpRangeByteSource::new(self.client.clone(), path, url, self.token.clone());
        let len = src.len().await?;
        let to_read = (len.min(MAX_SMALL_TEXT_BYTES)) as usize;
        let bytes = src.read_range(0, to_read).await?;
        Ok((String::from_utf8_lossy(&bytes).into_owned(), src.bytes_read()))
    }

    pub async fn fetch_repo_state(
        &self,
        target: &HfTarget,
    ) -> Result<(Option<String>, Option<String>, Vec<RepoFileMeta>, Vec<RepoCommitMeta>, u64)> {
        let mut transferred = 0u64;

        let info_url = format!("{}/api/models/{}", self.base_url, target.repo_id);
        let (info, n_info): (HfModelInfo, u64) = self.get_json(&info_url).await?;
        transferred += n_info;

        let tree_url = format!(
            "{}/api/models/{}/tree/{}?recursive=true&expand=true",
            self.base_url, target.repo_id, target.revision
        );
        let (tree, n_tree): (Vec<HfTreeItem>, u64) = self.get_json(&tree_url).await?;
        transferred += n_tree;

        let commits_url = format!(
            "{}/api/models/{}/commits/{}",
            self.base_url, target.repo_id, target.revision
        );
        let (commits, n_commits): (Vec<HfCommitItem>, u64) =
            self.get_json(&commits_url).await.unwrap_or_default();
        transferred += n_commits;

        let files: Vec<RepoFileMeta> = tree
            .into_iter()
            .filter(|t| t.item_type == "file")
            .map(|t| {
                let is_lfs = t.lfs.is_some();
                let sha256 = t.lfs.as_ref().and_then(|l| l.oid.clone());
                let size = t.lfs.as_ref().and_then(|l| l.size).unwrap_or(t.size);
                RepoFileMeta {
                    path: t.path,
                    size,
                    is_lfs,
                    sha256,
                    last_commit_id: t.last_commit.as_ref().and_then(|c| c.id.clone()),
                    last_commit_date: t.last_commit.as_ref().and_then(|c| c.date),
                    last_commit_title: t.last_commit.as_ref().and_then(|c| c.title.clone()),
                }
            })
            .collect();

        let commit_metas: Vec<RepoCommitMeta> = commits
            .into_iter()
            .map(|c| RepoCommitMeta {
                id: c.id,
                date: c.date,
                title: c.title,
                authors: c.authors.into_iter().filter_map(|a| a.user).collect(),
            })
            .collect();

        let _ = (info.downloads, info.likes);
        Ok((info.sha, info.author, files, commit_metas, transferred))
    }

    pub async fn audit_history_only(&self, target: &HfTarget) -> Result<(Option<String>, DriftReport, Vec<RepoCommitMeta>)> {
        let (sha, author, files, commits, _) = self.fetch_repo_state(target).await?;
        let drift = analyze_commit_drift(&target.repo_id, author.as_deref(), &files, &commits, &[]);
        Ok((sha, drift, commits))
    }

    pub async fn resolve_file_url(&self, repo_id: &str, rev: &str, path: &str) -> Result<Url> {
        let url_str = format!("{}/{repo_id}/resolve/{rev}/{path}", self.base_url);
        Url::parse(&url_str).map_err(|e| Error::Parse {
            format: "url".into(),
            message: e.to_string(),
        })
    }

    pub async fn scan_repo(
        &self,
        target: &HfTarget,
        policy: &ScanPolicy,
        explicit_family: Option<&str>,
    ) -> Result<(ScanReport, Vec<TemplateAuditReport>)> {
        let started = Instant::now();
        let mut report = ScanReport::new(
            format!("hf://{}", target.repo_id),
            Provider::HuggingFace,
        );
        let mut template_reports = Vec::new();

        let (sha, author, files, commits, mut total_bytes) = self.fetch_repo_state(target).await?;
        report.revision = sha.clone();
        if let Some(a) = &author {
            report
                .metadata
                .insert("author".into(), Value::String(a.clone()));
        }
        report
            .metadata
            .insert("repo_file_count".into(), Value::from(files.len() as u64));

        // 1. Inspect config.json (detect architecture + auto_map / trust_remote_code)
        let mut arch_hint: Option<String> = None;
        if let Some(cfg_file) = files.iter().find(|f| f.path == "config.json")
            && let Ok((txt, n)) = self
                .fetch_text_file(&target.repo_id, &target.revision, &cfg_file.path)
                .await
            {
                total_bytes += n;
                if let Ok(v) = serde_json::from_str::<Value>(&txt) {
                    if let Some(mt) = v.get("model_type").and_then(|x| x.as_str()) {
                        arch_hint = Some(mt.to_string());
                    }
                    if v.get("auto_map").is_some() && !policy.allow_remote_code {
                        report.findings.push(Finding {
                            id: "WS-CODE-003".into(),
                            severity: Severity::Medium,
                            confidence: Confidence::High,
                            category: Category::RemoteCodeExecution,
                            title: "Repository declares config.json auto_map (requires trust_remote_code)".into(),
                            description: "This model relies on custom Python classes executed via `trust_remote_code=True`. Review all bundled `.py` files carefully.".into(),
                            location: Location {
                                artifact: Some("config.json".into()),
                                key: Some("auto_map".into()),
                                ..Default::default()
                            },
                            evidence: vec![format!("auto_map={}", v.get("auto_map").unwrap())],
                            remediation: Some("Audit bundled Python files or prefer models without trust_remote_code.".into()),
                        });
                    }
                }
            }

        // 2. Inspect Python files (*.py) for trust_remote_code RCE
        for py in files.iter().filter(|f| f.path.to_ascii_lowercase().ends_with(".py")) {
            if py.size <= MAX_SMALL_TEXT_BYTES
                && let Ok((src, n)) = self
                    .fetch_text_file(&target.repo_id, &target.revision, &py.path)
                    .await
                {
                    total_bytes += n;
                    let py_findings = python_audit::audit_python_source(&src, &py.path);
                    report.findings.extend(py_findings);
                    report.artifacts.push(ArtifactSummary {
                        path: py.path.clone(),
                        format: "python".into(),
                        size: py.size,
                        sha256: py.sha256.clone(),
                        bytes_transferred: n,
                        ..Default::default()
                    });
                }
        }

        // 3. Inspect README.md model card for indirect prompt injection
        if let Some(readme) = files
            .iter()
            .find(|f| f.path.eq_ignore_ascii_case("README.md"))
            && let Ok((md, n)) = self
                .fetch_text_file(&target.repo_id, &target.revision, &readme.path)
                .await
            {
                total_bytes += n;
                report
                    .findings
                    .extend(markdown::audit_markdown_card(&md, &readme.path));
                report.artifacts.push(ArtifactSummary {
                    path: readme.path.clone(),
                    format: "markdown".into(),
                    size: readme.size,
                    sha256: readme.sha256.clone(),
                    bytes_transferred: n,
                    ..Default::default()
                });
            }

        // 4. Inspect standalone chat templates (tokenizer_config.json & *.jinja)
        if let Some(tok_cfg) = files.iter().find(|f| f.path == "tokenizer_config.json")
            && let Ok((txt, n)) = self
                .fetch_text_file(&target.repo_id, &target.revision, &tok_cfg.path)
                .await
            {
                total_bytes += n;
                if let Ok(v) = serde_json::from_str::<Value>(&txt)
                    && let Some(ct) = v.get("chat_template").and_then(|x| x.as_str()) {
                        let trep = template::audit_jinja_template(
                            ct,
                            &tok_cfg.path,
                            "chat_template",
                            explicit_family,
                            arch_hint.as_deref(),
                        );
                        let fam = trep.canonical_diff.as_ref().map(|d| d.family.clone());
                        report.findings.extend(trep.findings.clone());
                        report.artifacts.push(ArtifactSummary {
                            path: tok_cfg.path.clone(),
                            format: "tokenizer_config".into(),
                            size: tok_cfg.size,
                            sha256: tok_cfg.sha256.clone(),
                            bytes_transferred: n,
                            template_sha256: Some(trep.template_sha256.clone()),
                            architecture: arch_hint.clone(),
                            canonical_template_match: fam,
                            ..Default::default()
                        });
                        template_reports.push(trep);
                    }
            }

        for jf in files
            .iter()
            .filter(|f| f.path.to_ascii_lowercase().ends_with(".jinja"))
        {
            if let Ok((src, n)) = self
                .fetch_text_file(&target.repo_id, &target.revision, &jf.path)
                .await
            {
                total_bytes += n;
                let trep = template::audit_jinja_template(
                    &src,
                    &jf.path,
                    "chat_template.jinja",
                    explicit_family,
                    arch_hint.as_deref(),
                );
                let fam = trep.canonical_diff.as_ref().map(|d| d.family.clone());
                report.findings.extend(trep.findings.clone());
                report.artifacts.push(ArtifactSummary {
                    path: jf.path.clone(),
                    format: "jinja".into(),
                    size: jf.size,
                    sha256: jf.sha256.clone(),
                    bytes_transferred: n,
                    template_sha256: Some(trep.template_sha256.clone()),
                    architecture: arch_hint.clone(),
                    canonical_template_match: fam,
                    ..Default::default()
                });
                template_reports.push(trep);
            }
        }

        // 5. Zero-download HTTP Range inspection of binary weight files
        let mut weight_candidates: Vec<&RepoFileMeta> = files
            .iter()
            .filter(|f| {
                let l = f.path.to_ascii_lowercase();
                let is_bin_model = l.ends_with(".gguf")
                    || l.ends_with(".safetensors")
                    || l.ends_with(".pt")
                    || l.ends_with(".pth")
                    || l.ends_with(".bin")
                    || l.ends_with(".pkl");
                if !is_bin_model {
                    return false;
                }
                if let Some(ref filt) = target.file_filter {
                    f.path == *filt || f.path.ends_with(filt)
                } else {
                    true
                }
            })
            .collect();

        let total_weight_files = weight_candidates.len();
        if target.file_filter.is_none() && weight_candidates.len() > DEFAULT_MAX_REMOTE_WEIGHTS {
            weight_candidates.truncate(DEFAULT_MAX_REMOTE_WEIGHTS);
        }
        report.metadata.insert(
            "weight_files_total".into(),
            Value::from(total_weight_files as u64),
        );
        report.metadata.insert(
            "weight_files_scanned".into(),
            Value::from(weight_candidates.len() as u64),
        );

        for wf in weight_candidates {
            let url = self
                .resolve_file_url(&target.repo_id, &target.revision, &wf.path)
                .await?;
            let mut src = HttpRangeByteSource::new(
                self.client.clone(),
                wf.path.clone(),
                url,
                self.token.clone(),
            );
            if wf.size > 0 {
                src = src.with_known_len(wf.size);
            }
            if let Some(ref sha) = wf.sha256 {
                src = src.with_sha256_hint(sha.clone());
            }

            let lower = wf.path.to_ascii_lowercase();
            if lower.ends_with(".gguf") {
                match gguf::inspect_gguf(&src, policy.max_header_bytes).await {
                    Ok(g) => {
                        let xfer = src.bytes_read();
                        total_bytes += xfer;
                        report.findings.extend(g.findings);
                        let mut tmpl_sha = None;
                        let mut fam = None;
                        let arch = g.architecture.clone().or_else(|| arch_hint.clone());
                        for (k, tmpl) in &g.chat_templates {
                            let trep = template::audit_jinja_template(
                                tmpl,
                                &wf.path,
                                k,
                                explicit_family,
                                arch.as_deref(),
                            );
                            if tmpl_sha.is_none() {
                                tmpl_sha = Some(trep.template_sha256.clone());
                                fam = trep.canonical_diff.as_ref().map(|d| d.family.clone());
                            }
                            report.findings.extend(trep.findings.clone());
                            template_reports.push(trep);
                        }
                        report.artifacts.push(ArtifactSummary {
                            path: wf.path.clone(),
                            format: "gguf".into(),
                            size: g.file_size,
                            sha256: wf.sha256.clone().or_else(|| src.sha256_hint()),
                            bytes_transferred: xfer,
                            expected_eof: g.expected_eof,
                            template_sha256: tmpl_sha,
                            architecture: arch,
                            canonical_template_match: fam,
                        });
                    }
                    Err(Error::HttpStatus { status: 401 | 403, .. }) => {
                        total_bytes += src.bytes_read();
                        report.findings.push(Finding {
                            id: "WS-AUTH-001".into(),
                            severity: Severity::Info,
                            confidence: Confidence::High,
                            category: Category::ParseWarning,
                            title: format!("Gated/restricted GGUF '{}' requires HF_TOKEN to inspect", wf.path),
                            description: "Hugging Face returned HTTP 401/403; export HF_TOKEN with access to scan this gated artifact.".into(),
                            location: Location {
                                artifact: Some(wf.path.clone()),
                                ..Default::default()
                            },
                            evidence: vec![],
                            remediation: Some("Set HF_TOKEN and re-run scan.".into()),
                        });
                    }
                    Err(e) => {
                        total_bytes += src.bytes_read();
                        report.findings.push(Finding {
                            id: "WS-GGUF-ERR".into(),
                            severity: Severity::Medium,
                            confidence: Confidence::High,
                            category: Category::ParseWarning,
                            title: format!("Failed to parse GGUF '{}'", wf.path),
                            description: e.to_string(),
                            location: Location {
                                artifact: Some(wf.path.clone()),
                                ..Default::default()
                            },
                            evidence: vec![],
                            remediation: None,
                        });
                    }
                }
            } else if lower.ends_with(".safetensors") {
                match safetensors::inspect_safetensors(&src, policy.max_header_bytes).await {
                    Ok(st) => {
                        let xfer = src.bytes_read();
                        total_bytes += xfer;
                        report.findings.extend(st.findings);
                        report.artifacts.push(ArtifactSummary {
                            path: wf.path.clone(),
                            format: "safetensors".into(),
                            size: st.file_size,
                            sha256: wf.sha256.clone().or_else(|| src.sha256_hint()),
                            bytes_transferred: xfer,
                            expected_eof: Some(st.expected_eof),
                            ..Default::default()
                        });
                    }
                    Err(Error::HttpStatus { status: 401 | 403, .. }) => {
                        total_bytes += src.bytes_read();
                        report.findings.push(Finding {
                            id: "WS-AUTH-001".into(),
                            severity: Severity::Info,
                            confidence: Confidence::High,
                            category: Category::ParseWarning,
                            title: format!("Gated/restricted SafeTensors '{}' requires HF_TOKEN to inspect", wf.path),
                            description: "Hugging Face returned HTTP 401/403; export HF_TOKEN with access to scan this gated artifact.".into(),
                            location: Location {
                                artifact: Some(wf.path.clone()),
                                ..Default::default()
                            },
                            evidence: vec![],
                            remediation: Some("Set HF_TOKEN and re-run scan.".into()),
                        });
                    }
                    Err(e) => {
                        total_bytes += src.bytes_read();
                        report.findings.push(Finding {
                            id: "WS-ST-ERR".into(),
                            severity: Severity::Medium,
                            confidence: Confidence::High,
                            category: Category::ParseWarning,
                            title: format!("Failed to parse SafeTensors '{}'", wf.path),
                            description: e.to_string(),
                            location: Location {
                                artifact: Some(wf.path.clone()),
                                ..Default::default()
                            },
                            evidence: vec![],
                            remediation: None,
                        });
                    }
                }
            } else {
                match zip_pickle::inspect_zip_or_pickle(&src, policy.max_header_bytes).await {
                    Ok(zp) => {
                        let xfer = src.bytes_read();
                        total_bytes += xfer;
                        report.findings.extend(zp.findings);
                        report.artifacts.push(ArtifactSummary {
                            path: wf.path.clone(),
                            format: if zp.is_7z {
                                "7z-polyglot".into()
                            } else if zp.is_zip {
                                "pytorch-zip".into()
                            } else {
                                "pickle".into()
                            },
                            size: zp.file_size,
                            sha256: wf.sha256.clone().or_else(|| src.sha256_hint()),
                            bytes_transferred: xfer,
                            ..Default::default()
                        });
                    }
                    Err(e) => {
                        total_bytes += src.bytes_read();
                        report.findings.push(Finding {
                            id: "WS-ZIP-ERR".into(),
                            severity: Severity::Info,
                            confidence: Confidence::Low,
                            category: Category::ParseWarning,
                            title: format!("Skipped unrecognized binary checkpoint '{}'", wf.path),
                            description: e.to_string(),
                            location: Location {
                                artifact: Some(wf.path.clone()),
                                ..Default::default()
                            },
                            evidence: vec![],
                            remediation: None,
                        });
                    }
                }
            }
        }

        // 6. Corroborated commit-drift audit ("plant-first, arm-later")
        let drift = analyze_commit_drift(
            &target.repo_id,
            author.as_deref(),
            &files,
            &commits,
            &report.findings,
        );
        report.findings.extend(drift.findings);

        report.total_bytes_transferred = total_bytes;
        report.finalize(started.elapsed().as_millis() as u64);
        Ok((report, template_reports))
    }
}
