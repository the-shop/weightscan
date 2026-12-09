use crate::error::{Error, Result};
use crate::formats::gguf;
use crate::io::{FileByteSource, build_http_client};
use crate::lockfile::{AiBomReceipt, LockedArtifact, LockedModel, ModelsLock};
use crate::model::{Category, Provider, ScanPolicy, ScanReport};
use crate::remediate::sanitize_file;
use crate::repo::hf::{
    DEFAULT_HF_BASE, HfClient, is_commit_sha, parse_hf_target, resolve_hf_token,
};
use crate::repo::ollama::{OllamaClient, parse_ollama_target};
use crate::template::sha256_hex;
use chrono::Utc;
use futures_util::StreamExt;
use reqwest::header::{AUTHORIZATION, LOCATION};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use tempfile::NamedTempFile;
use url::Url;

const MAX_REDIRECTS: usize = 10;

#[derive(Debug, Clone)]
pub struct PullOptions {
    pub rev: String,
    pub file: Option<String>,
    pub out_dir: PathBuf,
    pub lockfile: PathBuf,
    pub policy: ScanPolicy,
    pub auto_sanitize: bool,
    pub reset_template: bool,
    pub family: Option<String>,
    pub use_hf_cli: bool,
    pub write_receipt: bool,
    pub hf_base_override: Option<String>,
    pub ollama_base_override: Option<String>,
    pub ollama_bin: String,
}

impl Default for PullOptions {
    fn default() -> Self {
        Self {
            rev: "main".into(),
            file: None,
            out_dir: PathBuf::from("."),
            lockfile: PathBuf::from("models.lock"),
            policy: ScanPolicy::default(),
            auto_sanitize: false,
            reset_template: false,
            family: None,
            use_hf_cli: false,
            write_receipt: true,
            hf_base_override: None,
            ollama_base_override: None,
            ollama_bin: "ollama".into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PullResult {
    pub blocked: bool,
    pub reason: Option<String>,
    pub report: ScanReport,
    pub locked_model: Option<LockedModel>,
    pub receipt_path: Option<PathBuf>,
}

/// Strictly validates a remote repository relative file path and resolves it inside `out_dir`,
/// blocking `../`, absolute paths, Windows `\` separators, drive prefixes, NUL bytes, and
/// symlink escapes out of `out_dir`.
pub fn safe_join_under(out_dir: &Path, remote_rel_path: &str) -> Result<PathBuf> {
    if remote_rel_path.is_empty()
        || remote_rel_path.contains('\0')
        || remote_rel_path.contains('\\')
        || remote_rel_path.starts_with('/')
        || remote_rel_path.chars().any(|c| c.is_control())
    {
        return Err(Error::Policy(format!(
            "refusing unsafe remote artifact path '{remote_rel_path}' (path traversal / invalid characters)"
        )));
    }

    let mut clean_rel = PathBuf::new();
    for seg in remote_rel_path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.contains(':') {
            return Err(Error::Policy(format!(
                "refusing unsafe remote artifact path '{remote_rel_path}' (disallowed segment '{seg}')"
            )));
        }
        clean_rel.push(seg);
    }

    // Secondary verification via std::path::Path::components()
    if clean_rel.as_os_str().is_empty()
        || !clean_rel
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
    {
        return Err(Error::Policy(format!(
            "refusing unsafe remote artifact path '{remote_rel_path}'"
        )));
    }

    fs::create_dir_all(out_dir)?;
    let canon_root = fs::canonicalize(out_dir)?;
    let dest = out_dir.join(&clean_rel);

    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
        let canon_parent = fs::canonicalize(parent)?;
        if !canon_parent.starts_with(&canon_root) {
            return Err(Error::Policy(format!(
                "refusing symlink escape for remote artifact '{remote_rel_path}'"
            )));
        }
    }

    if let Ok(meta) = fs::symlink_metadata(&dest)
        && meta.file_type().is_symlink()
    {
        return Err(Error::Policy(format!(
            "refusing to overwrite symlink at destination '{}'",
            dest.display()
        )));
    }

    Ok(dest)
}

/// Checks if every policy-violating finding is strictly remediable via requested flags
/// (never bypasses pickle RCE, inter-tensor gaps, or trust_remote_code RCE).
fn all_violations_remediable(report: &ScanReport, opts: &PullOptions) -> bool {
    if !opts.auto_sanitize && !opts.reset_template {
        return false;
    }
    report
        .findings
        .iter()
        .filter(|f| f.severity >= opts.policy.fail_on)
        .all(|f| match f.category {
            Category::TrailingPayload => {
                opts.auto_sanitize && (f.id == "WS-GGUF-001" || f.id == "WS-ST-001")
            }
            Category::TemplateHijack | Category::TemplateSsti | Category::TemplateDrift => {
                opts.reset_template
            }
            _ => false,
        })
}

pub async fn pull_target(target: &str, opts: &PullOptions) -> Result<PullResult> {
    if target.starts_with("hf://")
        || target.starts_with("https://huggingface.co/")
        || target.starts_with("http://huggingface.co/")
    {
        pull_huggingface(target, opts).await
    } else if target.starts_with("ollama://") {
        pull_ollama(target, opts).await
    } else {
        Err(Error::InvalidTarget {
            target: target.into(),
            reason: "pull requires an hf:// or ollama:// target".into(),
        })
    }
}

async fn pull_huggingface(target: &str, opts: &PullOptions) -> Result<PullResult> {
    let parsed = parse_hf_target(target, &opts.rev, opts.file.as_deref())?;
    let token = resolve_hf_token();
    let base = opts
        .hf_base_override
        .as_deref()
        .unwrap_or(DEFAULT_HF_BASE);
    let client = HfClient::new(base, token.clone())?;

    let (report, _) = client
        .scan_repo(&parsed, &opts.policy, opts.family.as_deref())
        .await?;

    if report.exceeds_policy(&opts.policy) && !all_violations_remediable(&report, opts) {
        return Ok(PullResult {
            blocked: true,
            reason: Some(format!(
                "blocked by policy (verdict={}, risk_score={}, fail_on={})",
                report.verdict, report.risk_score, opts.policy.fail_on
            )),
            report,
            locked_model: None,
            receipt_path: None,
        });
    }

    // Strictly pin the exact scanned commit SHA to eliminate TOCTOU arm-later race!
    // Never fall back to a floating branch ref like "main" when server omitted a commit SHA.
    let pinned_rev = match report.revision.clone().filter(|r| !r.trim().is_empty()) {
        Some(sha) => sha,
        None if is_commit_sha(&parsed.revision) => parsed.revision.clone(),
        None => {
            return Err(Error::Policy(format!(
                "cannot pin Hugging Face revision for '{}': server did not return a commit SHA (refusing floating ref '{}')",
                parsed.repo_id, parsed.revision
            )));
        }
    };

    let weight_artifacts: Vec<_> = report
        .artifacts
        .iter()
        .filter(|a| matches!(a.format.as_str(), "gguf" | "safetensors" | "pytorch-zip" | "pickle"))
        .collect();

    if weight_artifacts.is_empty() {
        return Err(Error::InvalidTarget {
            target: target.into(),
            reason: "no downloadable weight artifacts matched in repository (specify --file)".into(),
        });
    }

    fs::create_dir_all(&opts.out_dir)?;
    let mut locked_artifacts = Vec::new();

    for art in weight_artifacts {
        let local_dest = safe_join_under(&opts.out_dir, &art.path)?;

        let (mut final_sha, mut final_size) = if opts.use_hf_cli {
            if art.path.starts_with('-') || pinned_rev.starts_with('-') {
                return Err(Error::Policy(format!(
                    "refusing CLI argument starting with '-' for hf download: '{}' @ '{}'",
                    art.path, pinned_rev
                )));
            }
            let status = Command::new("hf")
                .args([
                    "download",
                    &parsed.repo_id,
                    &art.path,
                    "--revision",
                    &pinned_rev,
                    "--local-dir",
                ])
                .arg(&opts.out_dir)
                .status()
                .map_err(|e| Error::ExternalCommand {
                    cmd: "hf".into(),
                    message: e.to_string(),
                })?;
            if !status.success() {
                return Err(Error::ExternalCommand {
                    cmd: "hf".into(),
                    message: format!("exited with status {status}"),
                });
            }
            if !local_dest.exists() {
                return Err(Error::ExternalCommand {
                    cmd: "hf".into(),
                    message: format!(
                        "expected downloaded artifact at '{}', but file was not found",
                        local_dest.display()
                    ),
                });
            }
            let sha = crate::remediate::sha256_file(&local_dest)?;
            if let Some(exp) = art.sha256.as_deref()
                && !exp.is_empty()
                && !sha.eq_ignore_ascii_case(exp)
            {
                let _ = fs::remove_file(&local_dest);
                return Err(Error::Policy(format!(
                    "hf download SHA-256 mismatch for {}: expected {exp}, got {sha}",
                    local_dest.display()
                )));
            }
            let sz = fs::metadata(&local_dest)?.len();
            (sha, sz)
        } else {
            let url = client
                .resolve_file_url(&parsed.repo_id, &pinned_rev, &art.path)
                .await?;
            stream_download_verified(&url, &local_dest, token.as_deref(), art.sha256.as_deref())
                .await?
        };

        let mut sanitized = false;
        let mut final_template_sha256 = art.template_sha256.clone();
        let should_remediate = (opts.auto_sanitize
            && matches!(art.format.as_str(), "gguf" | "safetensors"))
            || (opts.reset_template && art.format == "gguf");

        if should_remediate {
            let rem = sanitize_file(
                &local_dest,
                None,
                true,
                opts.reset_template && art.format == "gguf",
                opts.family.as_deref(),
                opts.policy.max_header_bytes,
            )
            .await?;
            // Clean up .bak created for fresh pull
            let bak = PathBuf::from(format!("{}.bak", local_dest.display()));
            let _ = fs::remove_file(bak);
            final_sha = rem.output_sha256;
            final_size = fs::metadata(&local_dest)?.len();
            sanitized = rem.bytes_removed > 0 || rem.template_replaced;

            if rem.template_replaced
                && art.format == "gguf"
                && let Ok(local_src) = FileByteSource::open(&local_dest)
                && let Ok(g_after) =
                    gguf::inspect_gguf(&local_src, opts.policy.max_header_bytes).await
                && let Some(tmpl) = g_after.chat_templates.values().next()
            {
                final_template_sha256 = Some(sha256_hex(tmpl.as_bytes()));
            }
        }

        locked_artifacts.push(LockedArtifact {
            path: art.path.clone(),
            local_path: Some(local_dest.display().to_string()),
            size: final_size,
            sha256: final_sha,
            template_sha256: final_template_sha256,
            sanitized,
        });
    }

    let locked_model = LockedModel {
        target: report.target.clone(),
        provider: Provider::HuggingFace,
        revision: pinned_rev,
        pinned_at: Utc::now(),
        verdict: report.verdict,
        risk_score: report.risk_score,
        trust_remote_code: opts.policy.allow_remote_code,
        artifacts: locked_artifacts,
    };

    let mut lock = ModelsLock::load(&opts.lockfile)?;
    lock.upsert(locked_model.clone());
    lock.save(&opts.lockfile)?;

    let receipt_path = write_receipt_if_requested(opts, &locked_model, &report)?;

    Ok(PullResult {
        blocked: false,
        reason: None,
        report,
        locked_model: Some(locked_model),
        receipt_path,
    })
}

async fn pull_ollama(target: &str, opts: &PullOptions) -> Result<PullResult> {
    let parsed = parse_ollama_target(target)?;
    let client = match opts.ollama_base_override.as_deref() {
        Some(base) => OllamaClient::new(base)?,
        None => OllamaClient::for_target(&parsed)?,
    };
    let (report, _) = client
        .scan_model(&parsed, &opts.policy, opts.family.as_deref())
        .await?;

    if report.exceeds_policy(&opts.policy) {
        return Ok(PullResult {
            blocked: true,
            reason: Some(format!(
                "blocked Ollama pull by policy (verdict={}, risk_score={}, fail_on={})",
                report.verdict, report.risk_score, opts.policy.fail_on
            )),
            report,
            locked_model: None,
            receipt_path: None,
        });
    }

    let scanned_digest = report.revision.clone().ok_or_else(|| {
        Error::Policy(format!(
            "cannot pin Ollama manifest digest for '{}'",
            parsed.canonical_ref()
        ))
    })?;

    let status = Command::new(&opts.ollama_bin)
        .args(["pull", &parsed.cli_pull_arg()])
        .status()
        .map_err(|e| Error::ExternalCommand {
            cmd: opts.ollama_bin.clone(),
            message: e.to_string(),
        })?;
    if !status.success() {
        return Err(Error::ExternalCommand {
            cmd: opts.ollama_bin.clone(),
            message: format!("exited with status {status}"),
        });
    }

    // Re-check manifest digest after `ollama pull` to detect TOCTOU tag mutation during pull.
    let post_pull_digest = client.fetch_manifest_digest(&parsed).await?;
    if post_pull_digest != scanned_digest {
        return Err(Error::Policy(format!(
            "TOCTOU detected: Ollama manifest digest for '{}' changed during pull (scanned {scanned_digest}, post-pull {post_pull_digest})",
            parsed.canonical_ref()
        )));
    }

    let locked_artifacts: Vec<LockedArtifact> = report
        .artifacts
        .iter()
        .map(|a| LockedArtifact {
            path: a.path.clone(),
            local_path: None,
            size: a.size,
            sha256: a.sha256.clone().unwrap_or_default(),
            template_sha256: a.template_sha256.clone(),
            sanitized: false,
        })
        .collect();

    let locked_model = LockedModel {
        target: parsed.canonical_ref(),
        provider: Provider::Ollama,
        revision: scanned_digest,
        pinned_at: Utc::now(),
        verdict: report.verdict,
        risk_score: report.risk_score,
        trust_remote_code: false,
        artifacts: locked_artifacts,
    };

    let mut lock = ModelsLock::load(&opts.lockfile)?;
    lock.upsert(locked_model.clone());
    lock.save(&opts.lockfile)?;

    let receipt_path = write_receipt_if_requested(opts, &locked_model, &report)?;

    Ok(PullResult {
        blocked: false,
        reason: None,
        report,
        locked_model: Some(locked_model),
        receipt_path,
    })
}

fn write_receipt_if_requested(
    opts: &PullOptions,
    locked_model: &LockedModel,
    report: &ScanReport,
) -> Result<Option<PathBuf>> {
    if !opts.write_receipt {
        return Ok(None);
    }
    let slug: String = locked_model
        .target
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    let receipt_path = opts.out_dir.join(format!("{slug}.aibom.json"));
    let receipt = AiBomReceipt {
        schema: "weightscan.aibom/v1".into(),
        tool_version: crate::model::TOOL_VERSION.into(),
        generated_at: Utc::now(),
        locked_model: locked_model.clone(),
        scan_summary: report.clone(),
    };
    fs::create_dir_all(&opts.out_dir)?;
    let rendered = serde_json::to_vec_pretty(&receipt)?;
    let mut tmp = NamedTempFile::new_in(&opts.out_dir)?;
    tmp.write_all(&rendered)?;
    tmp.flush()?;
    let _ = tmp.as_file().sync_all();
    tmp.persist(&receipt_path).map_err(|e| Error::Io(e.error))?;
    Ok(Some(receipt_path))
}

/// Streams a remote file to disk atomically while verifying SHA-256, bounding redirects,
/// and stripping auth on cross-origin redirects.
async fn stream_download_verified(
    origin_url: &Url,
    dest: &Path,
    bearer_token: Option<&str>,
    expected_sha256: Option<&str>,
) -> Result<(String, u64)> {
    let client = build_http_client()?;
    let mut current_url = origin_url.clone();
    let mut send_auth = true;

    let resp = 'redirects: {
        for _ in 0..=MAX_REDIRECTS {
            let mut req = client.get(current_url.clone());
            if send_auth && let Some(tok) = bearer_token {
                req = req.header(AUTHORIZATION, format!("Bearer {tok}"));
            }
            let r = req.send().await?;
            let status = r.status();
            if status.is_redirection() {
                let loc = r
                    .headers()
                    .get(LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| Error::HttpStatus {
                        status: status.as_u16(),
                        url: current_url.to_string(),
                        body: "redirect missing Location".into(),
                    })?;
                let next = current_url.join(loc).map_err(|e| Error::Parse {
                    format: "url".into(),
                    message: e.to_string(),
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
                let body = r.text().await.unwrap_or_default();
                return Err(Error::HttpStatus {
                    status: status.as_u16(),
                    url: current_url.to_string(),
                    body: body.chars().take(240).collect(),
                });
            }
            break 'redirects r;
        }
        return Err(Error::HttpStatus {
            status: 310,
            url: origin_url.to_string(),
            body: "too many redirects".into(),
        });
    };

    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    // NamedTempFile uses a unique random sibling name and auto-deletes on ANY error/early return!
    let mut temp = NamedTempFile::new_in(parent)?;
    let mut hasher = Sha256::new();
    let mut total_written = 0u64;
    let mut stream = resp.bytes_stream();

    while let Some(chunk) = stream.next().await {
        let bytes = chunk?;
        temp.write_all(&bytes)?;
        hasher.update(&bytes);
        total_written += bytes.len() as u64;
    }
    temp.flush()?;
    let _ = temp.as_file().sync_all();

    let actual_sha = hex::encode(hasher.finalize());
    if let Some(exp) = expected_sha256
        && !exp.is_empty()
        && !actual_sha.eq_ignore_ascii_case(exp)
    {
        return Err(Error::Policy(format!(
            "downloaded SHA-256 mismatch for {}: expected {exp}, got {actual_sha}",
            dest.display()
        )));
    }

    temp.persist(dest).map_err(|e| Error::Io(e.error))?;
    Ok((actual_sha, total_written))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures;
    use crate::lockfile::verify_lockfile;
    use crate::template::sha256_hex;
    use std::sync::{Arc, Mutex};
    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_mock_hf_hub(
        gguf_bytes: Vec<u8>,
        head_sha: Arc<Mutex<String>>,
    ) -> (String, Arc<Mutex<usize>>, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let full_downloads = Arc::new(Mutex::new(0usize));
        let full_downloads_clone = full_downloads.clone();
        let download_paths = Arc::new(Mutex::new(Vec::<String>::new()));
        let download_paths_clone = download_paths.clone();
        let file_sha = sha256_hex(&gguf_bytes);
        let file_len = gguf_bytes.len();
        let bytes_arc = Arc::new(gguf_bytes);

        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let bytes = bytes_arc.clone();
                let sha_ref = head_sha.clone();
                let dl_count = full_downloads_clone.clone();
                let dl_paths = download_paths_clone.clone();
                let fsha = file_sha.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    let path = first_line.split_whitespace().nth(1).unwrap_or("/");
                    let current_sha = sha_ref.lock().unwrap().clone();

                    if path == "/api/models/org/demo" {
                        let body = serde_json::json!({
                            "id": "org/demo",
                            "author": "org",
                            "sha": current_sha,
                            "downloads": 100
                        })
                        .to_string();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if path.starts_with("/api/models/org/demo/tree/") {
                        let body = serde_json::json!([{
                            "type": "file",
                            "path": "demo.gguf",
                            "size": file_len,
                            "lfs": { "oid": fsha, "size": file_len },
                            "lastCommit": { "id": current_sha, "title": "upload", "date": "2026-11-20T10:00:00Z" }
                        }])
                        .to_string();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if path.starts_with("/api/models/org/demo/commits/") {
                        let body = "[]";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if path.contains("/resolve/") && path.ends_with("/demo.gguf") {
                        let range_line = req
                            .lines()
                            .find(|l| l.to_ascii_lowercase().starts_with("range:"));
                        if let Some(rl) = range_line {
                            let spec = rl.split_once("bytes=").map(|(_, r)| r.trim()).unwrap_or("0-0");
                            let (s_str, e_str) = spec.split_once('-').unwrap_or(("0", "0"));
                            let start: usize = s_str.parse().unwrap_or(0);
                            let end: usize = e_str
                                .parse::<usize>()
                                .unwrap_or(bytes.len() - 1)
                                .min(bytes.len() - 1);
                            let slice = &bytes[start..=end];
                            let head = format!(
                                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{end}/{file_len}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                slice.len()
                            );
                            let _ = sock.write_all(head.as_bytes()).await;
                            let _ = sock.write_all(slice).await;
                        } else {
                            *dl_count.lock().unwrap() += 1;
                            dl_paths.lock().unwrap().push(path.to_string());
                            let head = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {file_len}\r\nConnection: close\r\n\r\n"
                            );
                            let _ = sock.write_all(head.as_bytes()).await;
                            let _ = sock.write_all(&bytes).await;
                        }
                    } else {
                        let _ = sock
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                });
            }
        });

        (
            format!("http://127.0.0.1:{}", addr.port()),
            full_downloads,
            download_paths,
        )
    }

    #[test]
    fn safe_join_under_blocks_path_traversal_and_symlink_escape() {
        let dir = TempDir::new().unwrap();
        let out = dir.path().join("models");
        fs::create_dir_all(&out).unwrap();

        for evil in [
            "",
            "../evil.gguf",
            "sub/../../evil.gguf",
            "/etc/passwd",
            r"..\..\evil.gguf",
            r"sub\evil.gguf",
            "C:/evil.gguf",
            "a//b.gguf",
            "./evil.gguf",
            "evil\0.gguf",
        ] {
            assert!(
                safe_join_under(&out, evil).is_err(),
                "must reject traversal path '{evil}'"
            );
        }

        // Legitimate nested path is allowed and stays inside out_dir
        let ok = safe_join_under(&out, "quant/q4/model.gguf").unwrap();
        assert_eq!(ok, out.join("quant/q4/model.gguf"));

        // Symlink inside out_dir pointing outside must be rejected
        #[cfg(unix)]
        {
            let outside = dir.path().join("outside");
            fs::create_dir_all(&outside).unwrap();
            std::os::unix::fs::symlink(&outside, out.join("escape_dir")).unwrap();
            assert!(
                safe_join_under(&out, "escape_dir/pwn.gguf").is_err(),
                "must reject symlink escape"
            );
        }
    }

    #[tokio::test]
    async fn pull_blocks_poisoned_remote_gguf_with_zero_full_downloads() {
        let (infected, _) = fixtures::build_gguf_with_poisoned_template_and_tail();
        let sha = Arc::new(Mutex::new("deadbeef01".to_string()));
        let (base, dl_count, _) = spawn_mock_hf_hub(infected, sha).await;

        let dir = TempDir::new().unwrap();
        let opts = PullOptions {
            out_dir: dir.path().join("models"),
            lockfile: dir.path().join("models.lock"),
            hf_base_override: Some(base),
            ..Default::default()
        };

        let res = pull_target("hf://org/demo", &opts).await.unwrap();
        assert!(res.blocked, "poisoned model should have been blocked");
        assert_eq!(*dl_count.lock().unwrap(), 0, "must download 0 full files when blocked");
        assert!(!opts.lockfile.exists());
    }

    #[tokio::test]
    async fn pull_downloads_clean_model_pinned_to_commit_sha_and_verify_catches_drift_and_tamper() {
        let clean = fixtures::build_clean_gguf();
        let sha = Arc::new(Mutex::new("1111111111".to_string()));
        let (base, dl_count, dl_paths) = spawn_mock_hf_hub(clean, sha.clone()).await;

        let dir = TempDir::new().unwrap();
        let opts = PullOptions {
            out_dir: dir.path().join("models"),
            lockfile: dir.path().join("models.lock"),
            hf_base_override: Some(base.clone()),
            ..Default::default()
        };

        let res = pull_target("hf://org/demo", &opts).await.unwrap();
        assert!(!res.blocked, "clean model unexpectedly blocked: {:?}", res.reason);
        assert_eq!(*dl_count.lock().unwrap(), 1);
        // Must have downloaded from exact pinned commit SHA, NEVER floating /resolve/main/!
        assert_eq!(
            dl_paths.lock().unwrap().as_slice(),
            &["/org/demo/resolve/1111111111/demo.gguf".to_string()]
        );
        assert!(opts.lockfile.exists());
        assert!(res.receipt_path.unwrap().exists());

        // Verify passes cleanly while local file & upstream HEAD match
        let v_ok = verify_lockfile(&opts.lockfile, true, Some(&base), None)
            .await
            .unwrap();
        assert!(v_ok.is_ok(), "unexpected verify issues: {:?}", v_ok.issues);

        // Simulate silent upstream re-arm commit
        *sha.lock().unwrap() = "2222222222".to_string();
        let v_drift = verify_lockfile(&opts.lockfile, true, Some(&base), None)
            .await
            .unwrap();
        assert!(v_drift
            .issues
            .iter()
            .any(|i| i.kind == "upstream_revision_drift"));

        // Simulate local file tampering
        let local_file = dir.path().join("models/demo.gguf");
        let mut tampered = fs::read(&local_file).unwrap();
        tampered[0] ^= 0xFF;
        fs::write(&local_file, tampered).unwrap();
        let v_tamper = verify_lockfile(&opts.lockfile, false, None, None)
            .await
            .unwrap();
        assert!(v_tamper.issues.iter().any(|i| i.kind == "sha256_mismatch"));
    }

    #[tokio::test]
    async fn stream_download_rejects_sha256_mismatch_and_redirect_loops_cleanly() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    if path == "/loop" {
                        let resp = "HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else {
                        let body = b"tampered payload bytes";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.write_all(body).await;
                    }
                });
            }
        });

        let dir = TempDir::new().unwrap();
        let dest = dir.path().join("model.gguf");

        // 1. SHA-256 mismatch must fail and leave zero artifacts or temp files behind
        let bad_url = Url::parse(&format!("http://127.0.0.1:{}/tampered", addr.port())).unwrap();
        let err = stream_download_verified(&bad_url, &dest, None, Some(&"0".repeat(64)))
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Policy(_)));
        assert!(!dest.exists());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);

        // 2. Infinite redirect loop must terminate with HTTP 310
        let loop_url = Url::parse(&format!("http://127.0.0.1:{}/loop", addr.port())).unwrap();
        let err2 = stream_download_verified(&loop_url, &dest, None, None)
            .await
            .unwrap_err();
        assert!(matches!(err2, Error::HttpStatus { status: 310, .. }));
    }

    #[tokio::test]
    async fn pull_auto_sanitize_and_reset_template_updates_locked_template_sha256() {
        let (infected, _) = fixtures::build_gguf_with_poisoned_template_and_tail();
        let sha = Arc::new(Mutex::new("abcdef0123".to_string()));
        let (base, dl_count, _) = spawn_mock_hf_hub(infected, sha).await;

        let dir = TempDir::new().unwrap();
        let opts = PullOptions {
            out_dir: dir.path().join("models"),
            lockfile: dir.path().join("models.lock"),
            auto_sanitize: true,
            reset_template: true,
            family: Some("qwen2.5".into()),
            hf_base_override: Some(base),
            ..Default::default()
        };

        let res = pull_target("hf://org/demo", &opts).await.unwrap();
        assert!(!res.blocked, "remediable infected GGUF should succeed with --auto-sanitize --reset-template");
        assert_eq!(*dl_count.lock().unwrap(), 1);
        let lm = res.locked_model.unwrap();
        assert!(lm.artifacts[0].sanitized);
        // Template sha256 in lockfile must NOT equal the old poisoned template's sha256
        let poisoned_tmpl_sha = sha256_hex(fixtures::POISONED_OBFUSCATED_JINJA.as_bytes());
        assert_ne!(
            lm.artifacts[0].template_sha256.as_deref(),
            Some(poisoned_tmpl_sha.as_str()),
            "lockfile must record post-reset template SHA-256"
        );

        // Local lockfile verification passes cleanly
        let v = verify_lockfile(&opts.lockfile, false, None, None)
            .await
            .unwrap();
        assert!(v.is_ok(), "unexpected verify issues: {:?}", v.issues);
    }

    #[tokio::test]
    async fn pull_refuses_floating_branch_without_commit_sha() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let clean = Arc::new(fixtures::build_clean_gguf());

        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let gg = clean.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    if path == "/api/models/org/nosha" {
                        // Intentionally omit `sha`!
                        let body = r#"{"id":"org/nosha","author":"org"}"#;
                        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if path.starts_with("/api/models/org/nosha/tree/") {
                        let body = serde_json::json!([{"type":"file","path":"m.gguf","size":gg.len()}]).to_string();
                        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if path.starts_with("/api/models/org/nosha/commits/") {
                        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]").await;
                    } else if path.contains("/resolve/") {
                        let total = gg.len();
                        let range_line = req.lines().find(|l| l.to_ascii_lowercase().starts_with("range:")).unwrap_or("");
                        let spec = range_line.split_once("bytes=").map(|(_, r)| r.trim()).unwrap_or("0-0");
                        let (s_str, e_str) = spec.split_once('-').unwrap_or(("0", "0"));
                        let start: usize = s_str.parse().unwrap_or(0);
                        let end: usize = e_str.parse::<usize>().unwrap_or(total - 1).min(total - 1);
                        let slice = &gg[start..=end];
                        let head = format!("HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{end}/{total}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", slice.len());
                        let _ = sock.write_all(head.as_bytes()).await;
                        let _ = sock.write_all(slice).await;
                    }
                });
            }
        });

        let dir = TempDir::new().unwrap();
        let opts = PullOptions {
            out_dir: dir.path().join("models"),
            lockfile: dir.path().join("models.lock"),
            hf_base_override: Some(format!("http://127.0.0.1:{}", addr.port())),
            ..Default::default()
        };
        let err = pull_target("hf://org/nosha", &opts).await.unwrap_err();
        assert!(
            matches!(err, Error::Policy(_)),
            "must refuse unpinned floating pull, got {err:?}"
        );
    }
}
