use crate::error::{Error, Result};
use crate::formats::{gguf, modelfile, safetensors, zip_pickle};
use crate::io::{ByteSource, FileByteSource};
use crate::model::{
    ArtifactSummary, Category, Confidence, Finding, Location, Provider, ScanPolicy, ScanReport,
    Severity,
};
use crate::repo::hf::{HfClient, extract_chat_templates_from_json, parse_hf_target};
use crate::repo::ollama::{OllamaClient, parse_ollama_target};
use crate::repo::{markdown, python_audit};
use crate::template::{self, TemplateAuditReport};
use serde_json::Value;
use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Instant;

const MAX_DIR_DEPTH: usize = 32;
const MAX_LOCAL_TEXT_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub rev: String,
    pub file: Option<String>,
    pub family: Option<String>,
    pub policy: ScanPolicy,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            rev: "main".into(),
            file: None,
            family: None,
            policy: ScanPolicy::default(),
        }
    }
}

/// Unified scan dispatcher supporting `hf://`, `ollama://`, local files, and local directories.
pub async fn scan_target(
    target: &str,
    opts: &ScanOptions,
) -> Result<(ScanReport, Vec<TemplateAuditReport>)> {
    if target.starts_with("hf://")
        || target.starts_with("https://huggingface.co/")
        || target.starts_with("http://huggingface.co/")
    {
        let parsed = parse_hf_target(target, &opts.rev, opts.file.as_deref())?;
        let client = HfClient::from_env()?;
        return client
            .scan_repo(&parsed, &opts.policy, opts.family.as_deref())
            .await;
    }

    if target.starts_with("ollama://") {
        let parsed = parse_ollama_target(target)?;
        let client = OllamaClient::for_target(&parsed)?;
        return client
            .scan_model(&parsed, &opts.policy, opts.family.as_deref())
            .await;
    }

    let path = Path::new(target);
    if !path.exists() {
        return Err(Error::InvalidTarget {
            target: target.into(),
            reason: "local path does not exist (use hf:// or ollama:// for remote targets)".into(),
        });
    }

    scan_local_path(path, opts).await
}

fn collect_local_files(root: &Path, warnings: &mut Vec<Finding>) -> Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    let mut visited_dirs: HashSet<PathBuf> = HashSet::new();
    let mut visited_files: HashSet<PathBuf> = HashSet::new();

    let canonical_root = fs::canonicalize(root)?;
    visited_dirs.insert(canonical_root);

    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        let read_dir = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) => {
                warnings.push(Finding {
                    id: "WS-IO-ERR".into(),
                    severity: Severity::Info,
                    confidence: Confidence::High,
                    category: Category::ParseWarning,
                    title: format!("Skipped unreadable directory '{}'", dir.display()),
                    description: e.to_string(),
                    location: Location {
                        artifact: Some(dir.display().to_string()),
                        ..Default::default()
                    },
                    evidence: vec![],
                    remediation: None,
                });
                continue;
            }
        };

        let mut entries: Vec<PathBuf> = Vec::new();
        for entry_res in read_dir {
            match entry_res {
                Ok(entry) => entries.push(entry.path()),
                Err(e) => warnings.push(Finding {
                    id: "WS-IO-ERR".into(),
                    severity: Severity::Info,
                    confidence: Confidence::High,
                    category: Category::ParseWarning,
                    title: format!("Skipped unreadable entry in '{}'", dir.display()),
                    description: e.to_string(),
                    location: Location {
                        artifact: Some(dir.display().to_string()),
                        ..Default::default()
                    },
                    evidence: vec![],
                    remediation: None,
                }),
            }
        }
        entries.sort();

        for p in entries {
            if p.file_name().and_then(|n| n.to_str()) == Some(".git") {
                continue;
            }
            let sym_meta = match fs::symlink_metadata(&p) {
                Ok(m) => m,
                Err(e) => {
                    warnings.push(Finding {
                        id: "WS-IO-ERR".into(),
                        severity: Severity::Info,
                        confidence: Confidence::High,
                        category: Category::ParseWarning,
                        title: format!("Skipped inaccessible path '{}'", p.display()),
                        description: e.to_string(),
                        location: Location {
                            artifact: Some(p.display().to_string()),
                            ..Default::default()
                        },
                        evidence: vec![],
                        remediation: None,
                    });
                    continue;
                }
            };

            let target_meta = match fs::metadata(&p) {
                Ok(m) => m,
                Err(e) => {
                    warnings.push(Finding {
                        id: "WS-IO-ERR".into(),
                        severity: Severity::Info,
                        confidence: Confidence::High,
                        category: Category::ParseWarning,
                        title: if sym_meta.file_type().is_symlink() {
                            format!("Skipped broken symlink '{}'", p.display())
                        } else {
                            format!("Skipped unreadable path '{}'", p.display())
                        },
                        description: e.to_string(),
                        location: Location {
                            artifact: Some(p.display().to_string()),
                            ..Default::default()
                        },
                        evidence: vec![],
                        remediation: None,
                    });
                    continue;
                }
            };

            if target_meta.is_dir() {
                if depth >= MAX_DIR_DEPTH {
                    warnings.push(Finding {
                        id: "WS-SCAN-DEPTH".into(),
                        severity: Severity::Info,
                        confidence: Confidence::High,
                        category: Category::ParseWarning,
                        title: format!(
                            "Skipped directory '{}' exceeding max recursion depth ({MAX_DIR_DEPTH})",
                            p.display()
                        ),
                        description: "Directory depth limit reached to prevent runaway recursion.".into(),
                        location: Location {
                            artifact: Some(p.display().to_string()),
                            ..Default::default()
                        },
                        evidence: vec![],
                        remediation: None,
                    });
                    continue;
                }
                match fs::canonicalize(&p) {
                    Ok(canon) => {
                        if visited_dirs.insert(canon) {
                            stack.push((p, depth + 1));
                        } else {
                            warnings.push(Finding {
                                id: "WS-SCAN-LOOP".into(),
                                severity: Severity::Info,
                                confidence: Confidence::High,
                                category: Category::ParseWarning,
                                title: format!("Skipped symlink loop at '{}'", p.display()),
                                description: "Directory points to an already-visited ancestor directory; skipped to prevent infinite recursion.".into(),
                                location: Location {
                                    artifact: Some(p.display().to_string()),
                                    ..Default::default()
                                },
                                evidence: vec![],
                                remediation: None,
                            });
                        }
                    }
                    Err(e) => {
                        warnings.push(Finding {
                            id: "WS-IO-ERR".into(),
                            severity: Severity::Info,
                            confidence: Confidence::High,
                            category: Category::ParseWarning,
                            title: format!("Skipped directory '{}' (canonicalize failed)", p.display()),
                            description: e.to_string(),
                            location: Location {
                                artifact: Some(p.display().to_string()),
                                ..Default::default()
                            },
                            evidence: vec![],
                            remediation: None,
                        });
                    }
                }
            } else if target_meta.is_file() {
                let canon_file = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
                if visited_files.insert(canon_file) {
                    found.push(p);
                }
            }
        }
    }

    found.sort();
    Ok(found)
}

/// Reads a local text file as lossy UTF-8 up to `MAX_LOCAL_TEXT_BYTES` so invalid UTF-8 bytes
/// (e.g. Latin-1 comments or attacker-injected invalid bytes) never abort scanning.
fn read_text_lossy_bounded(path: &Path) -> Result<(String, u64, u64)> {
    let file = fs::File::open(path)?;
    let full_size = file.metadata()?.len();
    let mut buf = Vec::with_capacity((full_size.min(MAX_LOCAL_TEXT_BYTES)) as usize);
    file.take(MAX_LOCAL_TEXT_BYTES).read_to_end(&mut buf)?;
    let read_bytes = buf.len() as u64;
    Ok((String::from_utf8_lossy(&buf).into_owned(), read_bytes, full_size))
}

fn io_warning(artifact: &str, err: &Error) -> Finding {
    Finding {
        id: "WS-IO-ERR".into(),
        severity: Severity::Info,
        confidence: Confidence::High,
        category: Category::ParseWarning,
        title: format!("Skipped unreadable file '{artifact}'"),
        description: err.to_string(),
        location: Location {
            artifact: Some(artifact.into()),
            ..Default::default()
        },
        evidence: vec![],
        remediation: None,
    }
}

pub async fn scan_local_path(
    path: &Path,
    opts: &ScanOptions,
) -> Result<(ScanReport, Vec<TemplateAuditReport>)> {
    let started = Instant::now();
    let mut report = ScanReport::new(path.display().to_string(), Provider::Local);
    let mut template_reports = Vec::new();
    let mut total_bytes = 0u64;
    let is_dir = path.is_dir();

    let files: Vec<PathBuf> = if is_dir {
        collect_local_files(path, &mut report.findings)?
    } else {
        vec![path.to_path_buf()]
    };

    // Pre-pass: check config.json first so `model_type` architecture hint is available
    // for all GGUF / template audits, and detect `auto_map` (trust_remote_code).
    let mut arch_hint: Option<String> = None;
    for file_path in &files {
        let lower = file_path
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if lower != "config.json" {
            continue;
        }
        let artifact_label = if is_dir {
            file_path
                .strip_prefix(path)
                .unwrap_or(file_path)
                .display()
                .to_string()
        } else {
            file_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| file_path.display().to_string())
        };
        match read_text_lossy_bounded(file_path) {
            Ok((txt, read_n, _)) => {
                total_bytes += read_n;
                if let Ok(v) = serde_json::from_str::<Value>(&txt) {
                    if arch_hint.is_none()
                        && let Some(mt) = v.get("model_type").and_then(|x| x.as_str())
                    {
                        arch_hint = Some(mt.to_string());
                    }
                    if v.get("auto_map").is_some() && !opts.policy.allow_remote_code {
                        report.findings.push(Finding {
                            id: "WS-CODE-003".into(),
                            severity: Severity::Medium,
                            confidence: Confidence::High,
                            category: Category::RemoteCodeExecution,
                            title: "Repository declares config.json auto_map (requires trust_remote_code)".into(),
                            description: "This model relies on custom Python classes executed via `trust_remote_code=True`. Review all bundled `.py` files carefully.".into(),
                            location: Location {
                                artifact: Some(artifact_label),
                                key: Some("auto_map".into()),
                                ..Default::default()
                            },
                            evidence: vec![format!("auto_map={}", v.get("auto_map").unwrap())],
                            remediation: Some("Audit bundled Python files or prefer models without trust_remote_code.".into()),
                        });
                    }
                }
            }
            Err(e) => {
                if is_dir {
                    report.findings.push(io_warning(&artifact_label, &e));
                } else {
                    return Err(e);
                }
            }
        }
    }

    for file_path in files {
        let fname = file_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| file_path.display().to_string());
        let artifact_label = if is_dir {
            file_path
                .strip_prefix(path)
                .unwrap_or(&file_path)
                .display()
                .to_string()
        } else {
            fname.clone()
        };
        let lower = fname.to_ascii_lowercase();

        if lower == "config.json" {
            continue;
        } else if lower.ends_with(".gguf") {
            let src = match FileByteSource::open(&file_path) {
                Ok(s) => s,
                Err(e) if is_dir => {
                    report.findings.push(io_warning(&artifact_label, &e));
                    continue;
                }
                Err(e) => return Err(e),
            };
            match gguf::inspect_gguf(&src, opts.policy.max_header_bytes).await {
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
                            &artifact_label,
                            k,
                            opts.family.as_deref(),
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
                        path: file_path.display().to_string(),
                        format: "gguf".into(),
                        size: g.file_size,
                        bytes_transferred: xfer,
                        expected_eof: g.expected_eof,
                        template_sha256: tmpl_sha,
                        architecture: arch,
                        canonical_template_match: fam,
                        ..Default::default()
                    });
                }
                Err(e) if is_dir => {
                    total_bytes += src.bytes_read();
                    report.findings.push(Finding {
                        id: "WS-GGUF-ERR".into(),
                        severity: Severity::Medium,
                        confidence: Confidence::High,
                        category: Category::ParseWarning,
                        title: format!("Failed to parse GGUF '{artifact_label}'"),
                        description: e.to_string(),
                        location: Location {
                            artifact: Some(artifact_label),
                            ..Default::default()
                        },
                        evidence: vec![],
                        remediation: None,
                    });
                }
                Err(e) => return Err(e),
            }
        } else if lower.ends_with(".safetensors") {
            let src = match FileByteSource::open(&file_path) {
                Ok(s) => s,
                Err(e) if is_dir => {
                    report.findings.push(io_warning(&artifact_label, &e));
                    continue;
                }
                Err(e) => return Err(e),
            };
            match safetensors::inspect_safetensors(&src, opts.policy.max_header_bytes).await {
                Ok(st) => {
                    let xfer = src.bytes_read();
                    total_bytes += xfer;
                    report.findings.extend(st.findings);
                    report.artifacts.push(ArtifactSummary {
                        path: file_path.display().to_string(),
                        format: "safetensors".into(),
                        size: st.file_size,
                        bytes_transferred: xfer,
                        expected_eof: Some(st.expected_eof),
                        ..Default::default()
                    });
                }
                Err(e) if is_dir => {
                    total_bytes += src.bytes_read();
                    report.findings.push(Finding {
                        id: "WS-ST-ERR".into(),
                        severity: Severity::Medium,
                        confidence: Confidence::High,
                        category: Category::ParseWarning,
                        title: format!("Failed to parse SafeTensors '{artifact_label}'"),
                        description: e.to_string(),
                        location: Location {
                            artifact: Some(artifact_label),
                            ..Default::default()
                        },
                        evidence: vec![],
                        remediation: None,
                    });
                }
                Err(e) => return Err(e),
            }
        } else if lower.ends_with(".pt")
            || lower.ends_with(".pth")
            || lower.ends_with(".bin")
            || lower.ends_with(".pkl")
            || lower.ends_with(".zip")
        {
            let src = match FileByteSource::open(&file_path) {
                Ok(s) => s,
                Err(e) if is_dir => {
                    report.findings.push(io_warning(&artifact_label, &e));
                    continue;
                }
                Err(e) => return Err(e),
            };
            match zip_pickle::inspect_zip_or_pickle(&src, opts.policy.max_header_bytes).await {
                Ok(zp) => {
                    let xfer = src.bytes_read();
                    total_bytes += xfer;
                    report.findings.extend(zp.findings);
                    report.artifacts.push(ArtifactSummary {
                        path: file_path.display().to_string(),
                        format: if zp.is_7z {
                            "7z-polyglot".into()
                        } else if zp.is_zip {
                            "pytorch-zip".into()
                        } else {
                            "pickle".into()
                        },
                        size: zp.file_size,
                        bytes_transferred: xfer,
                        ..Default::default()
                    });
                }
                Err(e) if is_dir => {
                    total_bytes += src.bytes_read();
                    report.findings.push(Finding {
                        id: "WS-ZIP-ERR".into(),
                        severity: Severity::Info,
                        confidence: Confidence::Low,
                        category: Category::ParseWarning,
                        title: format!("Skipped unrecognized binary checkpoint '{artifact_label}'"),
                        description: e.to_string(),
                        location: Location {
                            artifact: Some(artifact_label),
                            ..Default::default()
                        },
                        evidence: vec![],
                        remediation: None,
                    });
                }
                Err(e) => return Err(e),
            }
        } else if lower == "tokenizer_config.json" || lower == "chat_template.json" {
            let (txt, read_n, full_sz) = match read_text_lossy_bounded(&file_path) {
                Ok(v) => v,
                Err(e) if is_dir => {
                    report.findings.push(io_warning(&artifact_label, &e));
                    continue;
                }
                Err(e) => return Err(e),
            };
            total_bytes += read_n;
            if let Ok(v) = serde_json::from_str::<Value>(&txt) {
                let templates = extract_chat_templates_from_json(&v);
                let mut first_sha = None;
                let mut first_fam = None;
                for (key_name, ct) in &templates {
                    let trep = template::audit_jinja_template(
                        ct,
                        &artifact_label,
                        key_name,
                        opts.family.as_deref(),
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
                        path: file_path.display().to_string(),
                        format: if lower == "tokenizer_config.json" {
                            "tokenizer_config".into()
                        } else {
                            "chat_template_json".into()
                        },
                        size: full_sz,
                        bytes_transferred: read_n,
                        template_sha256: first_sha,
                        architecture: arch_hint.clone(),
                        canonical_template_match: first_fam,
                        ..Default::default()
                    });
                }
            }
        } else if lower.ends_with(".jinja") {
            let (txt, read_n, full_sz) = match read_text_lossy_bounded(&file_path) {
                Ok(v) => v,
                Err(e) if is_dir => {
                    report.findings.push(io_warning(&artifact_label, &e));
                    continue;
                }
                Err(e) => return Err(e),
            };
            total_bytes += read_n;
            let trep = template::audit_jinja_template(
                &txt,
                &artifact_label,
                "chat_template.jinja",
                opts.family.as_deref(),
                arch_hint.as_deref(),
            );
            let fam = trep.canonical_diff.as_ref().map(|d| d.family.clone());
            report.findings.extend(trep.findings.clone());
            report.artifacts.push(ArtifactSummary {
                path: file_path.display().to_string(),
                format: "jinja".into(),
                size: full_sz,
                bytes_transferred: read_n,
                template_sha256: Some(trep.template_sha256.clone()),
                architecture: arch_hint.clone(),
                canonical_template_match: fam,
                ..Default::default()
            });
            template_reports.push(trep);
        } else if lower == "modelfile" || lower.ends_with(".modelfile") {
            let (txt, read_n, full_sz) = match read_text_lossy_bounded(&file_path) {
                Ok(v) => v,
                Err(e) if is_dir => {
                    report.findings.push(io_warning(&artifact_label, &e));
                    continue;
                }
                Err(e) => return Err(e),
            };
            total_bytes += read_n;
            let parsed = modelfile::parse_modelfile(&txt);
            if let Some(tmpl) = &parsed.template {
                let trep = template::audit_ollama_template(
                    tmpl,
                    parsed.system.as_deref(),
                    &artifact_label,
                );
                report.findings.extend(trep.findings.clone());
                template_reports.push(trep);
            } else if let Some(sys) = &parsed.system {
                report.findings.extend(template::gotmpl::audit_system_prompt(
                    sys,
                    &artifact_label,
                    "Modelfile.SYSTEM",
                ));
            }
            report.artifacts.push(ArtifactSummary {
                path: file_path.display().to_string(),
                format: "modelfile".into(),
                size: full_sz,
                bytes_transferred: read_n,
                ..Default::default()
            });
        } else if lower.ends_with(".py") {
            let (txt, read_n, full_sz) = match read_text_lossy_bounded(&file_path) {
                Ok(v) => v,
                Err(e) if is_dir => {
                    report.findings.push(io_warning(&artifact_label, &e));
                    continue;
                }
                Err(e) => return Err(e),
            };
            total_bytes += read_n;
            report
                .findings
                .extend(python_audit::audit_python_source(&txt, &artifact_label));
            report.artifacts.push(ArtifactSummary {
                path: file_path.display().to_string(),
                format: "python".into(),
                size: full_sz,
                bytes_transferred: read_n,
                ..Default::default()
            });
        } else if lower == "readme.md" {
            let (txt, read_n, full_sz) = match read_text_lossy_bounded(&file_path) {
                Ok(v) => v,
                Err(e) if is_dir => {
                    report.findings.push(io_warning(&artifact_label, &e));
                    continue;
                }
                Err(e) => return Err(e),
            };
            total_bytes += read_n;
            report
                .findings
                .extend(markdown::audit_markdown_card(&txt, &artifact_label));
            report.artifacts.push(ArtifactSummary {
                path: file_path.display().to_string(),
                format: "markdown".into(),
                size: full_sz,
                bytes_transferred: read_n,
                ..Default::default()
            });
        } else if !is_dir {
            // Magic-byte auto-detection for extensionless blobs (Ollama v1 GGUF blobs and Ollama v2 SafeTensors tensor blobs)
            let src = FileByteSource::open(&file_path)?;
            let file_len = src.len().await?;
            let magic = src.read_range(0, 9).await?;
            if magic.starts_with(b"GGUF") {
                let g = gguf::inspect_gguf(&src, opts.policy.max_header_bytes).await?;
                let xfer = src.bytes_read();
                total_bytes += xfer;
                report.findings.extend(g.findings);
                let mut tmpl_sha = None;
                let mut fam = None;
                for (k, tmpl) in &g.chat_templates {
                    let trep = template::audit_jinja_template(
                        tmpl,
                        &artifact_label,
                        k,
                        opts.family.as_deref(),
                        g.architecture.as_deref(),
                    );
                    if tmpl_sha.is_none() {
                        tmpl_sha = Some(trep.template_sha256.clone());
                        fam = trep.canonical_diff.as_ref().map(|d| d.family.clone());
                    }
                    report.findings.extend(trep.findings.clone());
                    template_reports.push(trep);
                }
                report.artifacts.push(ArtifactSummary {
                    path: file_path.display().to_string(),
                    format: "gguf".into(),
                    size: g.file_size,
                    bytes_transferred: xfer,
                    expected_eof: g.expected_eof,
                    template_sha256: tmpl_sha,
                    architecture: g.architecture,
                    canonical_template_match: fam,
                    ..Default::default()
                });
            } else if magic.len() >= 9 && magic[8] == b'{' {
                let hdr_len = u64::from_le_bytes(magic[0..8].try_into().unwrap());
                let max_hdr = opts.policy.max_header_bytes.min(100 * 1024 * 1024);
                if (2..=max_hdr).contains(&hdr_len) && 8u64.saturating_add(hdr_len) <= file_len
                    && let Ok(st) = safetensors::inspect_safetensors(&src, opts.policy.max_header_bytes).await
                {
                    let xfer = src.bytes_read();
                    total_bytes += xfer;
                    report.findings.extend(st.findings);
                    report.artifacts.push(ArtifactSummary {
                        path: file_path.display().to_string(),
                        format: "safetensors".into(),
                        size: st.file_size,
                        bytes_transferred: xfer,
                        expected_eof: Some(st.expected_eof),
                        ..Default::default()
                    });
                }
            }
        }
    }

    report.total_bytes_transferred = total_bytes;
    report.finalize(started.elapsed().as_millis() as u64);
    Ok((report, template_reports))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures;
    use crate::model::{Severity, Verdict};
    use tempfile::TempDir;

    #[tokio::test]
    async fn scans_local_infected_gguf_and_reports_malicious() {
        let dir = TempDir::new().unwrap();
        let p = dir.path().join("infected.gguf");
        let (bytes, _) = fixtures::build_gguf_with_poisoned_template_and_tail();
        std::fs::write(&p, bytes).unwrap();

        let (rep, treps) = scan_target(p.to_str().unwrap(), &ScanOptions::default())
            .await
            .unwrap();
        assert_eq!(rep.verdict, Verdict::Malicious);
        assert!(rep.risk_score >= 85);
        assert!(rep.findings.iter().any(|f| f.id == "WS-GGUF-001"));
        assert!(rep.findings.iter().any(|f| f.id == "WS-TMPL-001"));
        assert_eq!(treps.len(), 1);
    }

    #[tokio::test]
    async fn auto_detects_extensionless_ollama_v2_safetensors_clean_and_poisoned() {
        let dir = TempDir::new().unwrap();
        let clean_blob = dir.path().join("sha256-cleanblob0001");
        std::fs::write(&clean_blob, fixtures::build_clean_safetensors()).unwrap();

        let (c_rep, _) = scan_target(clean_blob.to_str().unwrap(), &ScanOptions::default())
            .await
            .unwrap();
        assert_eq!(c_rep.verdict, Verdict::Clean);
        assert_eq!(c_rep.artifacts[0].format, "safetensors");

        let evil_blob = dir.path().join("sha256-evilblob0002");
        let (evil_bytes, _) = fixtures::build_poisoned_safetensors();
        std::fs::write(&evil_blob, evil_bytes).unwrap();

        let (e_rep, _) = scan_target(evil_blob.to_str().unwrap(), &ScanOptions::default())
            .await
            .unwrap();
        assert_eq!(e_rep.verdict, Verdict::Malicious);
        assert!(e_rep.findings.iter().any(|f| f.id == "WS-ST-001"));
    }

    #[tokio::test]
    async fn local_dir_scan_handles_non_utf8_corrupt_files_nested_dirs_and_symlink_loops() {
        let dir = TempDir::new().unwrap();
        let sub = dir.path().join("nested");
        std::fs::create_dir_all(&sub).unwrap();

        // 1. Malicious Python file with invalid UTF-8 bytes inside a comment (must NOT crash or bypass!)
        let mut evil_py = b"# latin1 \xff\xfe comment\nimport os\nos.system('whoami')\n".to_vec();
        evil_py.push(0xFF);
        std::fs::write(sub.join("evil.py"), &evil_py).unwrap();

        // 2. Corrupt unrecognized .bin file (must NOT abort dir scan!)
        std::fs::write(dir.path().join("training_args.bin"), b"NOT_A_PICKLE_OR_ZIP").unwrap();

        // 3. Clean GGUF in root
        std::fs::write(dir.path().join("clean.gguf"), fixtures::build_clean_gguf()).unwrap();

        // 4. config.json declaring auto_map
        std::fs::write(
            dir.path().join("config.json"),
            r#"{"model_type":"qwen2","auto_map":{"AutoModel":"modeling.Custom"}}"#,
        )
        .unwrap();

        // 5. Symlink loop + broken symlink (Unix)
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(dir.path(), sub.join("loop_back")).unwrap();
            std::os::unix::fs::symlink(dir.path().join("does_not_exist"), dir.path().join("broken_link"))
                .unwrap();
        }

        let (rep, _) = scan_target(dir.path().to_str().unwrap(), &ScanOptions::default())
            .await
            .unwrap();

        // Must have caught evil.py RCE despite non-UTF-8 bytes, config.json auto_map, and clean.gguf
        assert!(
            rep.findings.iter().any(|f| f.id.starts_with("WS-CODE-") && f.severity >= Severity::High),
            "expected Python RCE finding despite invalid UTF-8 bytes: {:?}",
            rep.findings
        );
        assert!(rep.findings.iter().any(|f| f.id == "WS-CODE-003"));
        assert!(rep.findings.iter().any(|f| f.id == "WS-ZIP-ERR"));
        assert!(rep.artifacts.iter().any(|a| a.format == "gguf"));
        #[cfg(unix)]
        {
            assert!(
                rep.findings.iter().any(|f| f.id == "WS-SCAN-LOOP"),
                "expected symlink loop warning: {:?}",
                rep.findings
            );
            assert!(
                rep.findings.iter().any(|f| f.id == "WS-IO-ERR"),
                "expected broken symlink warning: {:?}",
                rep.findings
            );
        }

        // Deterministic ordering check: running twice produces identical finding/artifact order
        let (rep2, _) = scan_target(dir.path().to_str().unwrap(), &ScanOptions::default())
            .await
            .unwrap();
        let ids1: Vec<_> = rep.findings.iter().map(|f| (&f.id, &f.location.artifact)).collect();
        let ids2: Vec<_> = rep2.findings.iter().map(|f| (&f.id, &f.location.artifact)).collect();
        assert_eq!(ids1, ids2);
    }

    #[tokio::test]
    #[ignore = "live network scan against Hugging Face and Ollama registries"]
    async fn live_end_to_end_hf_and_ollama_clean_scans() {
        let (hf_rep, _) = scan_target(
            "hf://Qwen/Qwen2.5-0.5B-Instruct-GGUF:qwen2.5-0.5b-instruct-q4_k_m.gguf",
            &ScanOptions::default(),
        )
        .await
        .unwrap();
        assert!(
            hf_rep.max_severity().map(|s| s < Severity::Medium).unwrap_or(true),
            "unexpected HF findings: {:?}",
            hf_rep.findings
        );

        let (ol_rep, _) = scan_target("ollama://qwen2.5:0.5b", &ScanOptions::default())
            .await
            .unwrap();
        assert!(
            ol_rep.max_severity().map(|s| s < Severity::Medium).unwrap_or(true),
            "unexpected Ollama findings: {:?}",
            ol_rep.findings
        );
    }
}
