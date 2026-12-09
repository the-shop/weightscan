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
use reqwest::header::{AUTHORIZATION, LOCATION};
use serde::Deserialize;
use serde_json::Value;
use std::time::Instant;
use url::Url;

pub const DEFAULT_HF_BASE: &str = "https://huggingface.co";
const MAX_SMALL_TEXT_BYTES: u64 = 512 * 1024;
const DEFAULT_MAX_REMOTE_WEIGHTS: usize = 3;
const MAX_REDIRECTS: usize = 10;

/// RFC 3986 percent-encoding for a single URL path segment (leaves only `A-Z a-z 0-9 - . _ ~` unencoded).
/// Safely encodes spaces, `#`, `?`, `+`, `%`, `/`, and non-ASCII UTF-8 bytes.
pub(crate) fn encode_path_segment(seg: &str) -> String {
    let mut out = String::with_capacity(seg.len());
    for &b in seg.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Encodes a slash-delimited repository relative path segment-by-segment.
pub(crate) fn encode_relative_path(path: &str) -> Result<String> {
    let trimmed = path.trim_start_matches('/');
    if trimmed.is_empty() {
        return Err(Error::InvalidTarget {
            target: path.into(),
            reason: "empty repository file path".into(),
        });
    }
    let mut encoded = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(Error::InvalidTarget {
                target: path.into(),
                reason: format!("invalid path segment '{seg}' in repository file path"),
            });
        }
        encoded.push(encode_path_segment(seg));
    }
    Ok(encoded.join("/"))
}

/// Validates and encodes a Hugging Face `<owner>/<repo>` identifier segment-by-segment.
pub(crate) fn encode_repo_id(repo_id: &str) -> Result<String> {
    let parts: Vec<&str> = repo_id.split('/').collect();
    if parts.len() != 2 {
        return Err(Error::InvalidTarget {
            target: repo_id.into(),
            reason: "Hugging Face repo_id must be <owner>/<repo>".into(),
        });
    }
    for seg in &parts {
        validate_hf_segment(repo_id, seg, "repo segment")?;
    }
    Ok(format!(
        "{}/{}",
        encode_path_segment(parts[0]),
        encode_path_segment(parts[1])
    ))
}

fn validate_hf_segment(raw_target: &str, seg: &str, label: &str) -> Result<()> {
    if seg.is_empty()
        || seg == "."
        || seg == ".."
        || seg.starts_with('-')
        || seg.chars().any(|c| c.is_control() || c.is_whitespace() || c == '\\')
    {
        return Err(Error::InvalidTarget {
            target: raw_target.into(),
            reason: format!("invalid Hugging Face {label} '{seg}'"),
        });
    }
    Ok(())
}

pub(crate) fn is_commit_sha(rev: &str) -> bool {
    rev.len() == 40 && rev.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Extracts chat templates from a `tokenizer_config.json` or `chat_template.json` JSON value.
/// Supports both a single string (`"chat_template": "..."`) and Hugging Face's multi-template array
/// (`"chat_template": [{"name": "default", "template": "..."}, ...]`).
pub(crate) fn extract_chat_templates_from_json(v: &Value) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let Some(ct) = v.get("chat_template") else {
        return out;
    };
    if let Some(s) = ct.as_str() {
        out.push(("chat_template".into(), s.to_string()));
    } else if let Some(arr) = ct.as_array() {
        for (idx, item) in arr.iter().enumerate() {
            if let Some(tmpl) = item.get("template").and_then(|t| t.as_str()) {
                let name = item
                    .get("name")
                    .and_then(|n| n.as_str())
                    .filter(|s| !s.is_empty())
                    .map(|n| format!("chat_template[{n}]"))
                    .unwrap_or_else(|| format!("chat_template[{idx}]"));
                out.push((name, tmpl.to_string()));
            }
        }
    }
    out
}

fn gated_auth_finding(kind: &str, path: &str, status: u16) -> Finding {
    Finding {
        id: "WS-AUTH-001".into(),
        severity: Severity::Info,
        confidence: Confidence::High,
        category: Category::ParseWarning,
        title: format!("Gated/restricted {kind} '{path}' requires HF_TOKEN to inspect"),
        description: format!(
            "Hugging Face returned HTTP {status}; export HF_TOKEN with access to scan this gated artifact."
        ),
        location: Location {
            artifact: Some(path.into()),
            ..Default::default()
        },
        evidence: vec![format!("http_status={status}")],
        remediation: Some("Set HF_TOKEN and re-run scan.".into()),
    }
}

#[derive(Debug, Clone)]
pub struct HfTarget {
    pub repo_id: String,
    pub revision: String,
    pub file_filter: Option<String>,
}

pub fn parse_hf_target(raw: &str, default_rev: &str, file_opt: Option<&str>) -> Result<HfTarget> {
    let (is_http_url, after_prefix) = if let Some(rest) = raw.strip_prefix("hf://") {
        (false, rest)
    } else if let Some(rest) = raw.strip_prefix("https://huggingface.co/") {
        (true, rest)
    } else if let Some(rest) = raw.strip_prefix("http://huggingface.co/") {
        (true, rest)
    } else {
        return Err(Error::InvalidTarget {
            target: raw.into(),
            reason: "expected hf://<org>/<repo>".into(),
        });
    };

    // For https://huggingface.co/... URLs, strip any query string (?download=true) or fragment (#...).
    let cleaned = if is_http_url {
        after_prefix
            .split(['?', '#'])
            .next()
            .unwrap_or(after_prefix)
    } else {
        after_prefix
    };
    let stripped = cleaned.trim_matches('/');

    // Optional @revision suffix
    let (before_rev, rev, has_explicit_at_rev) = match stripped.rsplit_once('@') {
        Some((l, r)) => {
            if r.is_empty() {
                return Err(Error::InvalidTarget {
                    target: raw.into(),
                    reason: "empty revision after '@'".into(),
                });
            }
            (l, r.to_string(), true)
        }
        None => (stripped, default_rev.to_string(), false),
    };

    // Optional :file suffix
    let (repo_part, inline_file) = match before_rev.split_once(':') {
        Some((l, r)) => {
            if r.is_empty() {
                return Err(Error::InvalidTarget {
                    target: raw.into(),
                    reason: "empty file filter after ':'".into(),
                });
            }
            (l, Some(r.to_string()))
        }
        None => (before_rev, None),
    };

    let parts: Vec<&str> = repo_part.split('/').filter(|p| !p.is_empty()).collect();
    if parts.len() < 2 {
        return Err(Error::InvalidTarget {
            target: raw.into(),
            reason: "Hugging Face repo must be <owner>/<repo>".into(),
        });
    }
    validate_hf_segment(raw, parts[0], "owner")?;
    validate_hf_segment(raw, parts[1], "repo")?;

    let repo_id = format!("{}/{}", parts[0], parts[1]);

    let mut final_rev = rev;
    let mut url_file: Option<String> = None;

    if parts.len() > 2 {
        match parts[2] {
            "blob" | "resolve" => {
                if parts.len() >= 4 {
                    if !has_explicit_at_rev && default_rev == "main" {
                        final_rev = parts[3].to_string();
                    }
                    if parts.len() > 4 {
                        url_file = Some(parts[4..].join("/"));
                    }
                }
            }
            "tree" => {
                if parts.len() >= 4 && !has_explicit_at_rev && default_rev == "main" {
                    final_rev = parts[3].to_string();
                }
            }
            _ => {
                url_file = Some(parts[2..].join("/"));
            }
        }
    }

    if final_rev.trim().is_empty() || final_rev == "." || final_rev == ".." {
        return Err(Error::InvalidTarget {
            target: raw.into(),
            reason: format!("invalid revision '{final_rev}'"),
        });
    }

    let file_filter = file_opt
        .map(|s| s.to_string())
        .or(inline_file)
        .or(url_file);

    Ok(HfTarget {
        repo_id,
        revision: final_rev,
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
                .or_else(|_| std::env::var("USERPROFILE"))
                .ok()
                .filter(|s| !s.trim().is_empty())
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
        let origin_url = Url::parse(url).map_err(|e| Error::Parse {
            format: "url".into(),
            message: e.to_string(),
        })?;
        let mut current_url = origin_url.clone();
        let mut send_auth = true;

        for _ in 0..=MAX_REDIRECTS {
            let mut req = self.client.get(current_url.clone());
            if send_auth && let Some(tok) = &self.token {
                req = req.header(AUTHORIZATION, format!("Bearer {tok}"));
            }
            let resp = req.send().await?;
            let status = resp.status();
            if status.is_redirection() {
                let loc = resp
                    .headers()
                    .get(LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| Error::HttpStatus {
                        status: status.as_u16(),
                        url: current_url.to_string(),
                        body: "redirect missing Location header".into(),
                    })?;
                let next = current_url.join(loc).map_err(|e| Error::Parse {
                    format: "url".into(),
                    message: format!("invalid redirect location '{loc}': {e}"),
                })?;
                if !matches!(next.scheme(), "http" | "https") {
                    return Err(Error::Parse {
                        format: "url".into(),
                        message: format!("disallowed redirect scheme '{}'", next.scheme()),
                    });
                }
                if next.host_str() != origin_url.host_str()
                    || next.scheme() != origin_url.scheme()
                    || next.port_or_known_default() != origin_url.port_or_known_default()
                {
                    send_auth = false;
                }
                current_url = next;
                continue;
            }
            if !status.is_success() {
                let mut err_buf = Vec::new();
                let mut resp = resp;
                while err_buf.len() < 8192 {
                    match resp.chunk().await {
                        Ok(Some(chunk)) => {
                            let take = (8192 - err_buf.len()).min(chunk.len());
                            err_buf.extend_from_slice(&chunk[..take]);
                        }
                        _ => break,
                    }
                }
                let body = String::from_utf8_lossy(&err_buf);
                return Err(Error::HttpStatus {
                    status: status.as_u16(),
                    url: current_url.to_string(),
                    body: body.chars().take(240).collect(),
                });
            }
            const MAX_API_JSON_BYTES: usize = 32 * 1024 * 1024;
            let mut buf = Vec::new();
            let mut resp = resp;
            while let Some(chunk) = resp.chunk().await? {
                if buf.len().saturating_add(chunk.len()) > MAX_API_JSON_BYTES {
                    return Err(Error::Parse {
                        format: "hf-api-json".into(),
                        message: format!(
                            "API response from {current_url} exceeded {MAX_API_JSON_BYTES} bytes"
                        ),
                    });
                }
                buf.extend_from_slice(&chunk);
            }
            let n = buf.len() as u64;
            let parsed: T = serde_json::from_slice(&buf)?;
            return Ok((parsed, n));
        }

        Err(Error::HttpStatus {
            status: 310,
            url: origin_url.to_string(),
            body: "too many redirects".into(),
        })
    }

    async fn fetch_text_file(
        &self,
        repo_id: &str,
        rev: &str,
        path: &str,
        known_size: Option<u64>,
    ) -> Result<(String, u64)> {
        if known_size == Some(0) {
            return Ok((String::new(), 0));
        }
        let url = self.resolve_file_url(repo_id, rev, path).await?;
        let mut src = HttpRangeByteSource::new(self.client.clone(), path, url, self.token.clone());
        if let Some(sz) = known_size
            && sz > 0
        {
            src = src.with_known_len(sz);
        }
        let len = src.len().await?;
        if len == 0 {
            return Ok((String::new(), src.bytes_read()));
        }
        let to_read = (len.min(MAX_SMALL_TEXT_BYTES)) as usize;
        let bytes = src.read_range(0, to_read).await?;
        Ok((String::from_utf8_lossy(&bytes).into_owned(), src.bytes_read()))
    }

    pub async fn fetch_repo_state(
        &self,
        target: &HfTarget,
    ) -> Result<(Option<String>, Option<String>, Vec<RepoFileMeta>, Vec<RepoCommitMeta>, u64)> {
        let mut transferred = 0u64;
        let encoded_repo = encode_repo_id(&target.repo_id)?;

        let info_url = format!("{}/api/models/{encoded_repo}", self.base_url);
        let (info, n_info): (HfModelInfo, u64) = self.get_json(&info_url).await?;
        transferred += n_info;

        let requested_rev_encoded = encode_path_segment(&target.revision);

        // Pin revision to an immutable commit SHA before listing tree so tree + file fetches
        // come from the exact same commit (eliminates TOCTOU drift during scanning).
        let (commits, resolved_sha, effective_rev_encoded) = if target.revision == "main" {
            let main_sha = info.sha.clone().filter(|s| !s.trim().is_empty());
            let eff_enc = main_sha
                .as_deref()
                .map(encode_path_segment)
                .unwrap_or_else(|| requested_rev_encoded.clone());
            let commits_url = format!("{}/api/models/{encoded_repo}/commits/{eff_enc}", self.base_url);
            let (commits, n_commits): (Vec<HfCommitItem>, u64) =
                self.get_json(&commits_url).await.unwrap_or_default();
            transferred += n_commits;
            let sha = main_sha.or_else(|| commits.first().map(|c| c.id.clone()));
            (commits, sha, eff_enc)
        } else {
            let commits_url = format!(
                "{}/api/models/{encoded_repo}/commits/{requested_rev_encoded}",
                self.base_url
            );
            let (commits, n_commits): (Vec<HfCommitItem>, u64) =
                self.get_json(&commits_url).await.unwrap_or_default();
            transferred += n_commits;
            let sha = commits.first().map(|c| c.id.clone()).or_else(|| {
                if is_commit_sha(&target.revision) {
                    Some(target.revision.clone())
                } else {
                    None
                }
            });
            let eff_enc = sha
                .as_deref()
                .map(encode_path_segment)
                .unwrap_or(requested_rev_encoded);
            (commits, sha, eff_enc)
        };

        let tree_url = format!(
            "{}/api/models/{encoded_repo}/tree/{effective_rev_encoded}?recursive=true&expand=true",
            self.base_url
        );
        let (tree, n_tree): (Vec<HfTreeItem>, u64) = self.get_json(&tree_url).await?;
        transferred += n_tree;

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
        Ok((resolved_sha, info.author, files, commit_metas, transferred))
    }

    pub async fn audit_history_only(&self, target: &HfTarget) -> Result<(Option<String>, DriftReport, Vec<RepoCommitMeta>)> {
        let (sha, author, files, commits, _) = self.fetch_repo_state(target).await?;
        let drift = analyze_commit_drift(&target.repo_id, author.as_deref(), &files, &commits, &[]);
        Ok((sha, drift, commits))
    }

    pub async fn resolve_file_url(&self, repo_id: &str, rev: &str, path: &str) -> Result<Url> {
        let encoded_repo = encode_repo_id(repo_id)?;
        let encoded_rev = encode_path_segment(rev);
        let encoded_path = encode_relative_path(path)?;
        let url_str = format!(
            "{}/{encoded_repo}/resolve/{encoded_rev}/{encoded_path}",
            self.base_url
        );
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
        let mut gated_artifacts = 0u64;

        let (sha, author, files, commits, mut total_bytes) = self.fetch_repo_state(target).await?;
        let fetch_rev = sha.as_deref().unwrap_or(&target.revision).to_string();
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
        if let Some(cfg_file) = files.iter().find(|f| f.path == "config.json") {
            match self
                .fetch_text_file(&target.repo_id, &fetch_rev, &cfg_file.path, Some(cfg_file.size))
                .await
            {
                Ok((txt, n)) => {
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
                Err(Error::HttpStatus { status: s @ (401 | 403), .. }) => {
                    gated_artifacts += 1;
                    report.findings.push(gated_auth_finding("JSON config", &cfg_file.path, s));
                }
                Err(_) => {}
            }
        }

        // 2. Inspect Python files (*.py) for trust_remote_code RCE
        let mut py_files: Vec<&RepoFileMeta> = files
            .iter()
            .filter(|f| f.path.to_ascii_lowercase().ends_with(".py"))
            .collect();
        py_files.sort_by(|a, b| a.path.cmp(&b.path));
        for py in py_files {
            match self
                .fetch_text_file(&target.repo_id, &fetch_rev, &py.path, Some(py.size))
                .await
            {
                Ok((src, n)) => {
                    total_bytes += n;
                    if py.size > MAX_SMALL_TEXT_BYTES {
                        report.findings.push(Finding {
                            id: "WS-PY-TRUNC".into(),
                            severity: Severity::Medium,
                            confidence: Confidence::Medium,
                            category: Category::ParseWarning,
                            title: format!("Python script '{}' exceeds {} KiB prefix scan limit ({} bytes)", py.path, MAX_SMALL_TEXT_BYTES / 1024, py.size),
                            description: "Only the first 512 KiB of this Python file was audited remotely; large scripts can hide payloads beyond the prefix window.".into(),
                            location: Location {
                                artifact: Some(py.path.clone()),
                                ..Default::default()
                            },
                            evidence: vec![format!("size={}", py.size)],
                            remediation: Some("Inspect the complete Python file manually before enabling trust_remote_code.".into()),
                        });
                    }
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
                Err(Error::HttpStatus { status: s @ (401 | 403), .. }) => {
                    gated_artifacts += 1;
                    report.findings.push(gated_auth_finding("Python script", &py.path, s));
                }
                Err(_) => {}
            }
        }

        // 3. Inspect README.md model card for indirect prompt injection
        if let Some(readme) = files
            .iter()
            .find(|f| f.path.eq_ignore_ascii_case("README.md"))
        {
            match self
                .fetch_text_file(&target.repo_id, &fetch_rev, &readme.path, Some(readme.size))
                .await
            {
                Ok((md, n)) => {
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
                Err(Error::HttpStatus { status: s @ (401 | 403), .. }) => {
                    gated_artifacts += 1;
                    report.findings.push(gated_auth_finding("Markdown model card", &readme.path, s));
                }
                Err(_) => {}
            }
        }

        // 4. Inspect standalone chat templates (tokenizer_config.json, chat_template.json, & *.jinja)
        for json_tmpl_name in ["tokenizer_config.json", "chat_template.json"] {
            if let Some(tok_cfg) = files.iter().find(|f| f.path == json_tmpl_name) {
                match self
                    .fetch_text_file(&target.repo_id, &fetch_rev, &tok_cfg.path, Some(tok_cfg.size))
                    .await
                {
                    Ok((txt, n)) => {
                        total_bytes += n;
                        if let Ok(v) = serde_json::from_str::<Value>(&txt) {
                            let templates = extract_chat_templates_from_json(&v);
                            let mut first_sha = None;
                            let mut first_fam = None;
                            for (key_name, ct) in &templates {
                                let trep = template::audit_jinja_template(
                                    ct,
                                    &tok_cfg.path,
                                    key_name,
                                    explicit_family,
                                    arch_hint.as_deref(),
                                );
                                if first_sha.is_none() {
                                    first_sha = Some(trep.template_sha256.clone());
                                    first_fam = trep.canonical_diff.as_ref().map(|d| d.family.clone());
                                }
                                report.findings.extend(trep.findings.clone());
                                template_reports.push(trep);
                            }
                            if !templates.is_empty() {
                                report.artifacts.push(ArtifactSummary {
                                    path: tok_cfg.path.clone(),
                                    format: if json_tmpl_name == "tokenizer_config.json" {
                                        "tokenizer_config".into()
                                    } else {
                                        "chat_template_json".into()
                                    },
                                    size: tok_cfg.size,
                                    sha256: tok_cfg.sha256.clone(),
                                    bytes_transferred: n,
                                    template_sha256: first_sha,
                                    architecture: arch_hint.clone(),
                                    canonical_template_match: first_fam,
                                    ..Default::default()
                                });
                            }
                        }
                    }
                    Err(Error::HttpStatus { status: s @ (401 | 403), .. }) => {
                        gated_artifacts += 1;
                        report.findings.push(gated_auth_finding(
                            "JSON template config",
                            &tok_cfg.path,
                            s,
                        ));
                    }
                    Err(_) => {}
                }
            }
        }

        let mut jinja_files: Vec<&RepoFileMeta> = files
            .iter()
            .filter(|f| f.path.to_ascii_lowercase().ends_with(".jinja"))
            .collect();
        jinja_files.sort_by(|a, b| a.path.cmp(&b.path));
        for jf in jinja_files {
            match self
                .fetch_text_file(&target.repo_id, &fetch_rev, &jf.path, Some(jf.size))
                .await
            {
                Ok((src, n)) => {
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
                Err(Error::HttpStatus { status: s @ (401 | 403), .. }) => {
                    gated_artifacts += 1;
                    report.findings.push(gated_auth_finding("Jinja template", &jf.path, s));
                }
                Err(_) => {}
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
                    let clean_filt = filt.trim_start_matches('/');
                    f.path == clean_filt || f.path.ends_with(&format!("/{clean_filt}"))
                } else {
                    true
                }
            })
            .collect();
        weight_candidates.sort_by(|a, b| a.path.cmp(&b.path));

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
                .resolve_file_url(&target.repo_id, &fetch_rev, &wf.path)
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
                    Err(Error::HttpStatus { status: s @ (401 | 403), .. }) => {
                        total_bytes += src.bytes_read();
                        gated_artifacts += 1;
                        report.findings.push(gated_auth_finding("GGUF", &wf.path, s));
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
                    Err(Error::HttpStatus { status: s @ (401 | 403), .. }) => {
                        total_bytes += src.bytes_read();
                        gated_artifacts += 1;
                        report.findings.push(gated_auth_finding("SafeTensors", &wf.path, s));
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
                    Err(Error::HttpStatus { status: s @ (401 | 403), .. }) => {
                        total_bytes += src.bytes_read();
                        gated_artifacts += 1;
                        report.findings.push(gated_auth_finding(
                            "PyTorch/pickle checkpoint",
                            &wf.path,
                            s,
                        ));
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

        if gated_artifacts > 0 {
            report
                .metadata
                .insert("gated_artifacts".into(), Value::from(gated_artifacts));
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn parse_hf_target_handles_urls_revisions_and_rejects_invalid_inputs() {
        let t1 = parse_hf_target(
            "https://huggingface.co/Qwen/Qwen2.5-0.5B/blob/v2.0/sub/my model.gguf?download=true",
            "main",
            None,
        )
        .unwrap();
        assert_eq!(t1.repo_id, "Qwen/Qwen2.5-0.5B");
        assert_eq!(t1.revision, "v2.0");
        assert_eq!(t1.file_filter.as_deref(), Some("sub/my model.gguf"));

        let t2 = parse_hf_target("hf://org/repo:model#1.gguf@refs/pr/42", "main", None).unwrap();
        assert_eq!(t2.repo_id, "org/repo");
        assert_eq!(t2.revision, "refs/pr/42");
        assert_eq!(t2.file_filter.as_deref(), Some("model#1.gguf"));

        assert!(parse_hf_target("hf://org/repo@", "main", None).is_err());
        assert!(parse_hf_target("hf://org/repo:", "main", None).is_err());
        assert!(parse_hf_target("hf://../etc/passwd", "main", None).is_err());
        assert!(parse_hf_target("hf://-flag/repo", "main", None).is_err());
    }

    #[tokio::test]
    async fn resolve_file_url_encodes_spaces_special_chars_and_non_ascii() {
        let client = HfClient::new("https://huggingface.co", None).unwrap();
        let url = client
            .resolve_file_url(
                "org/repo",
                "refs/pr/42+rc#1",
                "sub dir/my model #1?v=100%+α.gguf",
            )
            .await
            .unwrap();
        assert_eq!(
            url.as_str(),
            "https://huggingface.co/org/repo/resolve/refs%2Fpr%2F42%2Brc%231/sub%20dir/my%20model%20%231%3Fv%3D100%25%2B%CE%B1.gguf"
        );
    }

    #[tokio::test]
    async fn gated_artifacts_across_all_formats_emit_ws_auth_001() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requested_paths = Arc::new(Mutex::new(Vec::<String>::new()));
        let req_paths_clone = requested_paths.clone();

        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let rp = req_paths_clone.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/")
                        .to_string();
                    rp.lock().unwrap().push(path.clone());

                    if path == "/api/models/org/gated-all" {
                        let body = serde_json::json!({"author":"org","sha":"deadbeef01"}).to_string();
                        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if path.starts_with("/api/models/org/gated-all/tree/") {
                        let body = serde_json::json!([
                            {"type":"file","path":"config.json","size":64},
                            {"type":"file","path":"modeling.py","size":128},
                            {"type":"file","path":"README.md","size":64},
                            {"type":"file","path":"tokenizer_config.json","size":128},
                            {"type":"file","path":"chat.jinja","size":64},
                            {"type":"file","path":"model #1.pt","size":1024},
                            {"type":"file","path":"model.gguf","size":1024},
                            {"type":"file","path":"model.safetensors","size":1024}
                        ])
                        .to_string();
                        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if path.starts_with("/api/models/org/gated-all/commits/") {
                        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]").await;
                    } else if path.contains("/resolve/") {
                        let body = "Access to gated model requires authentication";
                        let resp = format!("HTTP/1.1 403 Forbidden\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else {
                        let _ = sock.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                    }
                });
            }
        });

        let client = HfClient::new(format!("http://127.0.0.1:{}", addr.port()), None).unwrap();
        let target = parse_hf_target("hf://org/gated-all", "main", None).unwrap();
        let (rep, _) = client
            .scan_repo(&target, &ScanPolicy::default(), None)
            .await
            .unwrap();

        // Must emit WS-AUTH-001 for every gated artifact and NEVER WS-ZIP-ERR / WS-GGUF-ERR / WS-ST-ERR
        assert!(
            !rep.findings.iter().any(|f| f.id == "WS-ZIP-ERR" || f.id == "WS-GGUF-ERR" || f.id == "WS-ST-ERR"),
            "gated files must not emit parse errors: {:?}",
            rep.findings
        );
        let auth_artifacts: Vec<&str> = rep
            .findings
            .iter()
            .filter(|f| f.id == "WS-AUTH-001")
            .filter_map(|f| f.location.artifact.as_deref())
            .collect();
        for expected in [
            "config.json",
            "modeling.py",
            "README.md",
            "tokenizer_config.json",
            "chat.jinja",
            "model #1.pt",
            "model.gguf",
            "model.safetensors",
        ] {
            assert!(
                auth_artifacts.contains(&expected),
                "expected WS-AUTH-001 for {expected}, got {auth_artifacts:?}"
            );
        }

        // Verify URL encoding was applied for "model #1.pt" and pinned commit SHA was used
        let seen = requested_paths.lock().unwrap();
        assert!(
            seen.iter()
                .any(|p| p == "/org/gated-all/resolve/deadbeef01/model%20%231.pt"),
            "expected encoded path with pinned SHA, got: {seen:?}"
        );
    }

    #[tokio::test]
    async fn scans_special_char_filename_and_multi_template_tokenizer_config() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let clean_gguf = Arc::new(fixtures::build_clean_gguf());
        let tok_cfg = Arc::new(
            serde_json::json!({
                "chat_template": [
                    {"name": "default", "template": fixtures::CANONICAL_QWEN_SAMPLE},
                    {"name": "tool_use", "template": fixtures::POISONED_OBFUSCATED_JINJA}
                ]
            })
            .to_string(),
        );

        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let gg = clean_gguf.clone();
                let tc = tok_cfg.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");

                    if path == "/api/models/org/special" {
                        let body = serde_json::json!({"author":"org","sha":"cafe0001"}).to_string();
                        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if path.starts_with("/api/models/org/special/tree/") {
                        let body = serde_json::json!([
                            {"type":"file","path":"tokenizer_config.json","size":tc.len()},
                            {"type":"file","path":"weights/v1+2 #3?100%.gguf","size":gg.len()}
                        ])
                        .to_string();
                        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if path.starts_with("/api/models/org/special/commits/") {
                        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]").await;
                    } else if path == "/org/special/resolve/cafe0001/tokenizer_config.json"
                        || path == "/org/special/resolve/cafe0001/weights/v1%2B2%20%233%3F100%25.gguf"
                    {
                        let data: &[u8] = if path.ends_with(".gguf") { &gg } else { tc.as_bytes() };
                        let total = data.len();
                        let range_line = req.lines().find(|l| l.to_ascii_lowercase().starts_with("range:")).unwrap_or("");
                        let spec = range_line.split_once("bytes=").map(|(_, r)| r.trim()).unwrap_or("0-0");
                        let (s_str, e_str) = spec.split_once('-').unwrap_or(("0", "0"));
                        let start: usize = s_str.parse().unwrap_or(0);
                        let end: usize = e_str.parse::<usize>().unwrap_or(total - 1).min(total - 1);
                        let slice = &data[start..=end];
                        let head = format!("HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{end}/{total}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", slice.len());
                        let _ = sock.write_all(head.as_bytes()).await;
                        let _ = sock.write_all(slice).await;
                    } else {
                        let _ = sock.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                    }
                });
            }
        });

        let client = HfClient::new(format!("http://127.0.0.1:{}", addr.port()), None).unwrap();
        let target = parse_hf_target("hf://org/special", "main", None).unwrap();
        let (rep, treps) = client
            .scan_repo(&target, &ScanPolicy::default(), None)
            .await
            .unwrap();

        assert!(rep.artifacts.iter().any(|a| a.path == "weights/v1+2 #3?100%.gguf"));
        assert!(treps.len() >= 3, "expected 2 JSON templates + 1 GGUF template");
        assert!(
            rep.findings.iter().any(|f| f.id == "WS-TMPL-001"),
            "must detect poisoned template inside multi-template chat_template array"
        );
    }
}
