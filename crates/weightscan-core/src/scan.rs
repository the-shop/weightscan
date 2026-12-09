use crate::error::{Error, Result};
use crate::formats::{gguf, modelfile, safetensors, zip_pickle};
use crate::io::{ByteSource, FileByteSource};
use crate::model::{ArtifactSummary, Provider, ScanPolicy, ScanReport};
use crate::repo::hf::{HfClient, parse_hf_target};
use crate::repo::ollama::{OllamaClient, parse_ollama_target};
use crate::repo::{markdown, python_audit};
use crate::template::{self, TemplateAuditReport};
use serde_json::Value;
use std::path::Path;
use std::time::Instant;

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
        let client = OllamaClient::default_registry()?;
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

pub async fn scan_local_path(
    path: &Path,
    opts: &ScanOptions,
) -> Result<(ScanReport, Vec<TemplateAuditReport>)> {
    let started = Instant::now();
    let mut report = ScanReport::new(path.display().to_string(), Provider::Local);
    let mut template_reports = Vec::new();
    let mut total_bytes = 0u64;

    let files: Vec<std::path::PathBuf> = if path.is_dir() {
        let mut found = Vec::new();
        for entry in std::fs::read_dir(path)? {
            let p = entry?.path();
            if p.is_file() {
                found.push(p);
            }
        }
        found.sort();
        found
    } else {
        vec![path.to_path_buf()]
    };

    for file_path in files {
        let fname = file_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| file_path.display().to_string());
        let lower = fname.to_ascii_lowercase();

        if lower.ends_with(".gguf") {
            let src = FileByteSource::open(&file_path)?;
            let g = gguf::inspect_gguf(&src, opts.policy.max_header_bytes).await?;
            let xfer = src.bytes_read();
            total_bytes += xfer;
            report.findings.extend(g.findings);

            let mut tmpl_sha = None;
            let mut fam = None;
            for (k, tmpl) in &g.chat_templates {
                let trep = template::audit_jinja_template(
                    tmpl,
                    &fname,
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
        } else if lower.ends_with(".safetensors") {
            let src = FileByteSource::open(&file_path)?;
            let st = safetensors::inspect_safetensors(&src, opts.policy.max_header_bytes).await?;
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
        } else if lower.ends_with(".pt")
            || lower.ends_with(".pth")
            || lower.ends_with(".bin")
            || lower.ends_with(".pkl")
            || lower.ends_with(".zip")
        {
            let src = FileByteSource::open(&file_path)?;
            let zp = zip_pickle::inspect_zip_or_pickle(&src, opts.policy.max_header_bytes).await?;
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
        } else if lower == "tokenizer_config.json" {
            let txt = std::fs::read_to_string(&file_path)?;
            total_bytes += txt.len() as u64;
            if let Ok(v) = serde_json::from_str::<Value>(&txt)
                && let Some(ct) = v.get("chat_template").and_then(|x| x.as_str()) {
                    let trep = template::audit_jinja_template(
                        ct,
                        &fname,
                        "chat_template",
                        opts.family.as_deref(),
                        None,
                    );
                    let fam = trep.canonical_diff.as_ref().map(|d| d.family.clone());
                    report.findings.extend(trep.findings.clone());
                    report.artifacts.push(ArtifactSummary {
                        path: file_path.display().to_string(),
                        format: "tokenizer_config".into(),
                        size: txt.len() as u64,
                        bytes_transferred: txt.len() as u64,
                        template_sha256: Some(trep.template_sha256.clone()),
                        canonical_template_match: fam,
                        ..Default::default()
                    });
                    template_reports.push(trep);
                }
        } else if lower.ends_with(".jinja") {
            let txt = std::fs::read_to_string(&file_path)?;
            total_bytes += txt.len() as u64;
            let trep = template::audit_jinja_template(
                &txt,
                &fname,
                "chat_template.jinja",
                opts.family.as_deref(),
                None,
            );
            let fam = trep.canonical_diff.as_ref().map(|d| d.family.clone());
            report.findings.extend(trep.findings.clone());
            report.artifacts.push(ArtifactSummary {
                path: file_path.display().to_string(),
                format: "jinja".into(),
                size: txt.len() as u64,
                bytes_transferred: txt.len() as u64,
                template_sha256: Some(trep.template_sha256.clone()),
                canonical_template_match: fam,
                ..Default::default()
            });
            template_reports.push(trep);
        } else if lower == "modelfile" || lower.ends_with(".modelfile") {
            let txt = std::fs::read_to_string(&file_path)?;
            total_bytes += txt.len() as u64;
            let parsed = modelfile::parse_modelfile(&txt);
            if let Some(tmpl) = &parsed.template {
                let trep =
                    template::audit_ollama_template(tmpl, parsed.system.as_deref(), &fname);
                report.findings.extend(trep.findings.clone());
                template_reports.push(trep);
            } else if let Some(sys) = &parsed.system {
                report.findings.extend(template::gotmpl::audit_system_prompt(
                    sys,
                    &fname,
                    "Modelfile.SYSTEM",
                ));
            }
            report.artifacts.push(ArtifactSummary {
                path: file_path.display().to_string(),
                format: "modelfile".into(),
                size: txt.len() as u64,
                bytes_transferred: txt.len() as u64,
                ..Default::default()
            });
        } else if lower.ends_with(".py") {
            let txt = std::fs::read_to_string(&file_path)?;
            total_bytes += txt.len() as u64;
            report
                .findings
                .extend(python_audit::audit_python_source(&txt, &fname));
            report.artifacts.push(ArtifactSummary {
                path: file_path.display().to_string(),
                format: "python".into(),
                size: txt.len() as u64,
                bytes_transferred: txt.len() as u64,
                ..Default::default()
            });
        } else if lower == "readme.md" {
            let txt = std::fs::read_to_string(&file_path)?;
            total_bytes += txt.len() as u64;
            report
                .findings
                .extend(markdown::audit_markdown_card(&txt, &fname));
            report.artifacts.push(ArtifactSummary {
                path: file_path.display().to_string(),
                format: "markdown".into(),
                size: txt.len() as u64,
                bytes_transferred: txt.len() as u64,
                ..Default::default()
            });
        } else if !path.is_dir() {
            // Magic-byte auto-detection for extensionless blobs (Ollama v1 GGUF blobs and Ollama v2 SafeTensors tensor blobs)
            let src = FileByteSource::open(&file_path)?;
            let file_len = src.len().await?;
            let magic = src.read_range(0, 9).await?;
            if magic.starts_with(b"GGUF") {
                let g = gguf::inspect_gguf(&src, opts.policy.max_header_bytes).await?;
                let xfer = src.bytes_read();
                total_bytes += xfer;
                report.findings.extend(g.findings);
                for (k, tmpl) in &g.chat_templates {
                    let trep = template::audit_jinja_template(
                        tmpl,
                        &fname,
                        k,
                        opts.family.as_deref(),
                        g.architecture.as_deref(),
                    );
                    report.findings.extend(trep.findings.clone());
                    template_reports.push(trep);
                }
                report.artifacts.push(ArtifactSummary {
                    path: file_path.display().to_string(),
                    format: "gguf".into(),
                    size: g.file_size,
                    bytes_transferred: xfer,
                    expected_eof: g.expected_eof,
                    architecture: g.architecture,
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
