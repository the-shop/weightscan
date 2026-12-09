pub mod guard;
pub mod pull;

use crate::error::{Error, Result};
use crate::model::{Provider, ScanReport, Verdict};
use crate::remediate::sha256_file;
use crate::repo::hf::{DEFAULT_HF_BASE, HfClient, parse_hf_target, resolve_hf_token};
use crate::repo::ollama::{OllamaClient, parse_ollama_target};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::Path;
use tempfile::NamedTempFile;

pub const LOCKFILE_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelsLock {
    pub version: u32,
    #[serde(default)]
    pub models: Vec<LockedModel>,
}

impl Default for ModelsLock {
    fn default() -> Self {
        Self {
            version: LOCKFILE_VERSION,
            models: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockedModel {
    pub target: String,
    pub provider: Provider,
    pub revision: String,
    pub pinned_at: DateTime<Utc>,
    pub verdict: Verdict,
    pub risk_score: u8,
    pub trust_remote_code: bool,
    #[serde(default)]
    pub artifacts: Vec<LockedArtifact>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockedArtifact {
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_path: Option<String>,
    pub size: u64,
    pub sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub template_sha256: Option<String>,
    pub sanitized: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiBomReceipt {
    pub schema: String,
    pub tool_version: String,
    pub generated_at: DateTime<Utc>,
    pub locked_model: LockedModel,
    pub scan_summary: ScanReport,
}

impl ModelsLock {
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)?;
        let parsed: Self = toml::from_str(&raw)?;
        if parsed.version != LOCKFILE_VERSION {
            return Err(Error::Parse {
                format: "models.lock".into(),
                message: format!(
                    "unsupported lockfile version {} (expected {})",
                    parsed.version, LOCKFILE_VERSION
                ),
            });
        }
        Ok(parsed)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let mut sorted = self.clone();
        sorted.models.sort_by(|a, b| a.target.cmp(&b.target));
        let rendered = toml::to_string_pretty(&sorted)?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let mut tmp = NamedTempFile::new_in(parent)?;
        tmp.write_all(rendered.as_bytes())?;
        tmp.flush()?;
        let _ = tmp.as_file().sync_all();
        tmp.persist(path).map_err(|e| Error::Io(e.error))?;
        Ok(())
    }

    pub fn upsert(&mut self, entry: LockedModel) {
        if let Some(existing) = self.models.iter_mut().find(|m| m.target == entry.target) {
            *existing = entry;
        } else {
            self.models.push(entry);
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyIssue {
    pub target: String,
    pub artifact: Option<String>,
    pub kind: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyReport {
    pub lockfile: String,
    pub models_checked: usize,
    pub artifacts_checked: usize,
    pub upstream_checked: bool,
    pub issues: Vec<VerifyIssue>,
}

impl VerifyReport {
    pub fn is_ok(&self) -> bool {
        self.issues.is_empty()
    }
}

pub async fn verify_lockfile(
    lockfile_path: &Path,
    check_upstream: bool,
    hf_base_override: Option<&str>,
    ollama_base_override: Option<&str>,
) -> Result<VerifyReport> {
    if !lockfile_path.exists() {
        return Err(Error::InvalidTarget {
            target: lockfile_path.display().to_string(),
            reason: "lockfile does not exist".into(),
        });
    }

    let lock = ModelsLock::load(lockfile_path)?;
    let mut issues = Vec::new();
    let mut artifacts_checked = 0usize;

    let hf_client = if check_upstream {
        let token = resolve_hf_token();
        Some(HfClient::new(
            hf_base_override.unwrap_or(DEFAULT_HF_BASE),
            token,
        )?)
    } else {
        None
    };

    for model in &lock.models {
        // 1. Verify local downloaded artifact integrity
        for art in &model.artifacts {
            artifacts_checked += 1;
            if let Some(ref lp) = art.local_path {
                let p = Path::new(lp);
                if !p.exists() {
                    issues.push(VerifyIssue {
                        target: model.target.clone(),
                        artifact: Some(lp.clone()),
                        kind: "missing_local_file".into(),
                        detail: format!("locked local artifact '{lp}' does not exist"),
                    });
                    continue;
                }
                let meta = match fs::metadata(p) {
                    Ok(m) => m,
                    Err(e) => {
                        issues.push(VerifyIssue {
                            target: model.target.clone(),
                            artifact: Some(lp.clone()),
                            kind: "io_error".into(),
                            detail: format!("failed to stat '{lp}': {e}"),
                        });
                        continue;
                    }
                };
                if !meta.is_file() {
                    issues.push(VerifyIssue {
                        target: model.target.clone(),
                        artifact: Some(lp.clone()),
                        kind: "not_a_file".into(),
                        detail: format!("locked local artifact '{lp}' is not a regular file"),
                    });
                    continue;
                }
                let actual_size = meta.len();
                if actual_size != art.size {
                    issues.push(VerifyIssue {
                        target: model.target.clone(),
                        artifact: Some(lp.clone()),
                        kind: "size_mismatch".into(),
                        detail: format!(
                            "expected {} bytes, found {} bytes on disk",
                            art.size, actual_size
                        ),
                    });
                    continue;
                }
                if art.sha256.trim().is_empty() {
                    issues.push(VerifyIssue {
                        target: model.target.clone(),
                        artifact: Some(lp.clone()),
                        kind: "missing_sha256".into(),
                        detail: format!(
                            "locked local artifact '{lp}' is missing a pinned SHA-256 digest"
                        ),
                    });
                    continue;
                }
                match sha256_file(p) {
                    Ok(actual_sha) => {
                        if !actual_sha.eq_ignore_ascii_case(&art.sha256) {
                            issues.push(VerifyIssue {
                                target: model.target.clone(),
                                artifact: Some(lp.clone()),
                                kind: "sha256_mismatch".into(),
                                detail: format!(
                                    "expected sha256 {}, got {}",
                                    art.sha256, actual_sha
                                ),
                            });
                        }
                    }
                    Err(e) => {
                        issues.push(VerifyIssue {
                            target: model.target.clone(),
                            artifact: Some(lp.clone()),
                            kind: "io_error".into(),
                            detail: format!("failed to hash '{lp}': {e}"),
                        });
                    }
                }
            }
        }

        // 2. Optionally check upstream registry for silent revision/digest drift
        if check_upstream {
            match model.provider {
                Provider::HuggingFace => {
                    if let Some(ref client) = hf_client {
                        match parse_hf_target(&model.target, "main", None) {
                            Ok(t) => match client.fetch_repo_state(&t).await {
                                Ok((Some(live_sha), _, _, _, _)) => {
                                    if live_sha != model.revision {
                                        issues.push(VerifyIssue {
                                            target: model.target.clone(),
                                            artifact: None,
                                            kind: "upstream_revision_drift".into(),
                                            detail: format!(
                                                "pinned revision {} differs from live HEAD {}",
                                                model.revision, live_sha
                                            ),
                                        });
                                    }
                                }
                                Ok((None, _, _, _, _)) => {
                                    issues.push(VerifyIssue {
                                        target: model.target.clone(),
                                        artifact: None,
                                        kind: "upstream_check_error".into(),
                                        detail: "upstream Hugging Face response did not include a commit SHA".into(),
                                    });
                                }
                                Err(e) => issues.push(VerifyIssue {
                                    target: model.target.clone(),
                                    artifact: None,
                                    kind: "upstream_check_error".into(),
                                    detail: e.to_string(),
                                }),
                            },
                            Err(e) => issues.push(VerifyIssue {
                                target: model.target.clone(),
                                artifact: None,
                                kind: "invalid_target".into(),
                                detail: e.to_string(),
                            }),
                        }
                    }
                }
                Provider::Ollama => match parse_ollama_target(&model.target) {
                    Ok(t) => {
                        let client_res = match ollama_base_override {
                            Some(base) => OllamaClient::new(base),
                            None => OllamaClient::for_target(&t),
                        };
                        match client_res {
                            Ok(client) => match client.fetch_manifest_digest(&t).await {
                                Ok(live_digest) => {
                                    if live_digest != model.revision {
                                        issues.push(VerifyIssue {
                                            target: model.target.clone(),
                                            artifact: None,
                                            kind: "upstream_manifest_drift".into(),
                                            detail: format!(
                                                "pinned digest {} differs from live digest {}",
                                                model.revision, live_digest
                                            ),
                                        });
                                    }
                                }
                                Err(e) => issues.push(VerifyIssue {
                                    target: model.target.clone(),
                                    artifact: None,
                                    kind: "upstream_check_error".into(),
                                    detail: e.to_string(),
                                }),
                            },
                            Err(e) => issues.push(VerifyIssue {
                                target: model.target.clone(),
                                artifact: None,
                                kind: "upstream_check_error".into(),
                                detail: e.to_string(),
                            }),
                        }
                    }
                    Err(e) => issues.push(VerifyIssue {
                        target: model.target.clone(),
                        artifact: None,
                        kind: "invalid_target".into(),
                        detail: e.to_string(),
                    }),
                },
                Provider::Local => {}
            }
        }
    }

    Ok(VerifyReport {
        lockfile: lockfile_path.display().to_string(),
        models_checked: lock.models.len(),
        artifacts_checked,
        upstream_checked: check_upstream,
        issues,
    })
}
