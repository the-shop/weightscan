use crate::error::{Error, Result};
use crate::formats::{gguf, safetensors};
use crate::io::{ByteSource, HttpRangeByteSource, build_http_client};
use crate::model::{
    ArtifactSummary, Category, Confidence, Finding, Location, Provider, ScanPolicy, ScanReport,
    Severity,
};
use crate::repo::hf::{encode_path_segment, extract_chat_templates_from_json};
use crate::template::{self, TemplateAuditReport, sha256_hex};
use reqwest::Client;
use reqwest::header::{ACCEPT, LOCATION};
use serde::Deserialize;
use serde_json::Value;
use std::time::Instant;
use url::Url;

pub const DEFAULT_OLLAMA_REGISTRY: &str = "https://registry.ollama.ai";
const MAX_OLLAMA_V2_TENSOR_BLOBS: usize = 5;
const MAX_SMALL_BLOB_BYTES: u64 = 512 * 1024;
const MAX_REDIRECTS: usize = 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OllamaTarget {
    pub registry: Option<String>,
    pub namespace: String,
    pub model: String,
    pub tag: String,
}

impl OllamaTarget {
    pub fn registry_base_url(&self) -> String {
        match &self.registry {
            None => DEFAULT_OLLAMA_REGISTRY.to_string(),
            Some(host) => {
                let lower = host.to_ascii_lowercase();
                let is_local = lower == "localhost"
                    || lower.starts_with("localhost:")
                    || lower == "127.0.0.1"
                    || lower.starts_with("127.0.0.1:")
                    || lower == "[::1]"
                    || lower.starts_with("[::1]:");
                if is_local {
                    format!("http://{host}")
                } else {
                    format!("https://{host}")
                }
            }
        }
    }

    pub fn canonical_ref(&self) -> String {
        if let Some(ref host) = self.registry {
            format!("ollama://{host}/{}/{}:{}", self.namespace, self.model, self.tag)
        } else if self.namespace == "library" {
            format!("ollama://{}:{}", self.model, self.tag)
        } else {
            format!("ollama://{}/{}:{}", self.namespace, self.model, self.tag)
        }
    }

    pub fn cli_pull_arg(&self) -> String {
        if let Some(ref host) = self.registry {
            format!("{host}/{}/{}:{}", self.namespace, self.model, self.tag)
        } else if self.namespace == "library" {
            format!("{}:{}", self.model, self.tag)
        } else {
            format!("{}/{}:{}", self.namespace, self.model, self.tag)
        }
    }
}

fn is_registry_host(seg: &str) -> bool {
    seg.eq_ignore_ascii_case("localhost") || seg.contains('.') || seg.contains(':')
}

fn validate_registry_host(raw: &str, host: &str) -> Result<()> {
    if host.is_empty()
        || host == "."
        || host == ".."
        || host.starts_with('-')
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || host.contains('@')
        || host.contains('/')
        || host.contains('\\')
        || host.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(Error::InvalidTarget {
            target: raw.into(),
            reason: format!("invalid Ollama registry host '{host}'"),
        });
    }
    let parsed = Url::parse(&format!("http://{host}")).map_err(|e| Error::InvalidTarget {
        target: raw.into(),
        reason: format!("invalid Ollama registry host '{host}': {e}"),
    })?;
    let Some(h) = parsed.host_str() else {
        return Err(Error::InvalidTarget {
            target: raw.into(),
            reason: format!("invalid Ollama registry host '{host}'"),
        });
    };
    if h.is_empty()
        || h.starts_with('.')
        || h.ends_with('.')
        || h.contains("..")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.path() != "/"
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(Error::InvalidTarget {
            target: raw.into(),
            reason: format!("invalid Ollama registry host '{host}'"),
        });
    }
    Ok(())
}

fn validate_oci_component(raw: &str, value: &str, label: &str) -> Result<()> {
    if value.is_empty()
        || value == "."
        || value == ".."
        || value.starts_with('-')
        || value.starts_with('.')
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(Error::InvalidTarget {
            target: raw.into(),
            reason: format!("invalid Ollama {label} '{value}'"),
        });
    }
    Ok(())
}

/// Validates an OCI content digest (`sha256:<64 hex>` or `sha512:<128 hex>`).
/// Prevents SSRF / path traversal via crafted manifest digests like `../../admin`.
pub fn validate_oci_digest(digest: &str) -> Result<()> {
    let Some((algo, hex_part)) = digest.split_once(':') else {
        return Err(Error::Parse {
            format: "oci-manifest".into(),
            message: format!("malformed OCI digest '{digest}': missing algorithm prefix"),
        });
    };
    let expected_len = match algo {
        "sha256" => 64,
        "sha512" => 128,
        other => {
            return Err(Error::Parse {
                format: "oci-manifest".into(),
                message: format!("unsupported OCI digest algorithm '{other}' in '{digest}'"),
            });
        }
    };
    if hex_part.len() != expected_len || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::Parse {
            format: "oci-manifest".into(),
            message: format!(
                "invalid OCI {algo} digest '{digest}' (expected {expected_len} hex characters)"
            ),
        });
    }
    Ok(())
}

pub fn parse_ollama_target(raw: &str) -> Result<OllamaTarget> {
    let after_scheme = raw
        .strip_prefix("ollama://")
        .ok_or_else(|| Error::InvalidTarget {
            target: raw.into(),
            reason: "expected ollama://[host[:port]/][namespace/]model[:tag]".into(),
        })?;

    if after_scheme.contains(['?', '#', '\\', '@'])
        || after_scheme
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(Error::InvalidTarget {
            target: raw.into(),
            reason: "invalid characters in Ollama target".into(),
        });
    }

    let stripped = after_scheme.trim_matches('/');
    if stripped.is_empty() {
        return Err(Error::InvalidTarget {
            target: raw.into(),
            reason: "missing model name".into(),
        });
    }

    let raw_parts: Vec<&str> = stripped.split('/').collect();
    if raw_parts.iter().any(|p| p.is_empty()) || raw_parts.len() > 3 {
        return Err(Error::InvalidTarget {
            target: raw.into(),
            reason: "expected ollama://[host[:port]/][namespace/]model[:tag]".into(),
        });
    }

    // Split `:tag` ONLY on the final path component so `localhost:5000/org/model` is never misparsed!
    let last_seg = *raw_parts.last().unwrap();
    let (model_str, tag_str) = match last_seg.rsplit_once(':') {
        Some((m, t)) => {
            if m.is_empty() || t.is_empty() {
                return Err(Error::InvalidTarget {
                    target: raw.into(),
                    reason: "invalid model:tag syntax".into(),
                });
            }
            (m, t)
        }
        None => (last_seg, "latest"),
    };

    let (registry, namespace, model) = match raw_parts.len() {
        1 => (None, "library".to_string(), model_str.to_string()),
        2 => {
            let first = raw_parts[0];
            if is_registry_host(first) {
                validate_registry_host(raw, first)?;
                let reg = if first.eq_ignore_ascii_case("registry.ollama.ai") {
                    None
                } else {
                    Some(first.to_string())
                };
                (reg, "library".to_string(), model_str.to_string())
            } else {
                (None, first.to_string(), model_str.to_string())
            }
        }
        3 => {
            let host = raw_parts[0];
            validate_registry_host(raw, host)?;
            let reg = if host.eq_ignore_ascii_case("registry.ollama.ai") {
                None
            } else {
                Some(host.to_string())
            };
            (reg, raw_parts[1].to_string(), model_str.to_string())
        }
        _ => unreachable!(),
    };

    validate_oci_component(raw, &namespace, "namespace")?;
    validate_oci_component(raw, &model, "model name")?;
    validate_oci_component(raw, tag_str, "tag")?;

    Ok(OllamaTarget {
        registry,
        namespace,
        model,
        tag: tag_str.to_string(),
    })
}

#[derive(Debug, Deserialize)]
struct OciManifest {
    #[serde(default, rename = "schemaVersion")]
    schema_version: Option<u32>,
    #[serde(default, rename = "mediaType")]
    media_type: Option<String>,
    #[serde(default)]
    layers: Vec<OciLayer>,
    #[serde(default, rename = "fsLayers")]
    fs_layers: Vec<Value>,
    #[serde(default)]
    manifests: Vec<Value>,
}

#[derive(Debug, Deserialize)]
struct OciLayer {
    #[serde(rename = "mediaType")]
    media_type: String,
    digest: String,
    size: u64,
}

fn validate_parsed_manifest(manifest: &OciManifest) -> Result<()> {
    if manifest.schema_version == Some(1) || !manifest.fs_layers.is_empty() {
        return Err(Error::Parse {
            format: "oci-manifest".into(),
            message: "unsupported Docker manifest schema v1 (expected schema v2 / OCI manifest v1)"
                .into(),
        });
    }
    if !manifest.manifests.is_empty() && manifest.layers.is_empty() {
        return Err(Error::Parse {
            format: "oci-manifest".into(),
            message: "manifest is a multi-arch manifest list/index rather than a single image manifest"
                .into(),
        });
    }
    if let Some(ref mt) = manifest.media_type
        && (mt.contains("manifest.list") || mt.contains("image.index"))
        && manifest.layers.is_empty()
    {
        return Err(Error::Parse {
            format: "oci-manifest".into(),
            message: format!("unsupported OCI index mediaType '{mt}' without image layers"),
        });
    }
    if manifest.layers.is_empty() {
        return Err(Error::Parse {
            format: "oci-manifest".into(),
            message: "OCI manifest contains no layers".into(),
        });
    }
    for layer in &manifest.layers {
        validate_oci_digest(&layer.digest)?;
    }
    Ok(())
}

pub struct OllamaClient {
    client: Client,
    registry_base: String,
}

impl OllamaClient {
    pub fn new(registry_base: impl Into<String>) -> Result<Self> {
        Ok(Self {
            client: build_http_client()?,
            registry_base: registry_base.into().trim_end_matches('/').to_string(),
        })
    }

    pub fn default_registry() -> Result<Self> {
        Self::new(DEFAULT_OLLAMA_REGISTRY)
    }

    pub fn for_target(target: &OllamaTarget) -> Result<Self> {
        Self::new(target.registry_base_url())
    }

    fn build_blob_url(&self, target: &OllamaTarget, digest: &str) -> Result<Url> {
        validate_oci_digest(digest)?;
        let ns = encode_path_segment(&target.namespace);
        let model = encode_path_segment(&target.model);
        let url_str = format!("{}/v2/{ns}/{model}/blobs/{digest}", self.registry_base);
        Url::parse(&url_str).map_err(|e| Error::Parse {
            format: "url".into(),
            message: e.to_string(),
        })
    }

    pub async fn fetch_manifest_digest(&self, target: &OllamaTarget) -> Result<String> {
        let (_, digest, _) = self.fetch_manifest_raw(target).await?;
        Ok(digest)
    }

    async fn fetch_manifest_raw(&self, target: &OllamaTarget) -> Result<(OciManifest, String, u64)> {
        let ns = encode_path_segment(&target.namespace);
        let model = encode_path_segment(&target.model);
        let tag = encode_path_segment(&target.tag);
        let origin_url = Url::parse(&format!(
            "{}/v2/{ns}/{model}/manifests/{tag}",
            self.registry_base
        ))
        .map_err(|e| Error::Parse {
            format: "url".into(),
            message: e.to_string(),
        })?;

        let mut current_url = origin_url.clone();
        let resp = 'redirects: {
            for _ in 0..=MAX_REDIRECTS {
                let r = self
                    .client
                    .get(current_url.clone())
                    .header(
                        ACCEPT,
                        "application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.manifest.v1+json",
                    )
                    .send()
                    .await?;
                let status = r.status();
                if status.is_redirection() {
                    let loc = r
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

        let bytes = resp.bytes().await?;
        let digest = format!("sha256:{}", sha256_hex(&bytes));
        let manifest: OciManifest = serde_json::from_slice(&bytes)?;
        validate_parsed_manifest(&manifest)?;
        Ok((manifest, digest, bytes.len() as u64))
    }

    async fn fetch_small_blob(
        &self,
        target: &OllamaTarget,
        digest: &str,
        known_size: u64,
    ) -> Result<(String, u64)> {
        if known_size == 0 {
            return Ok((String::new(), 0));
        }
        let url = self.build_blob_url(target, digest)?;
        let mut src = HttpRangeByteSource::new(self.client.clone(), digest, url, None);
        if known_size > 0 {
            src = src.with_known_len(known_size);
        }
        let len = src.len().await?;
        if len == 0 {
            return Ok((String::new(), src.bytes_read()));
        }
        let bytes = src
            .read_range(0, (len.min(MAX_SMALL_BLOB_BYTES)) as usize)
            .await?;
        Ok((String::from_utf8_lossy(&bytes).into_owned(), src.bytes_read()))
    }

    pub async fn scan_model(
        &self,
        target: &OllamaTarget,
        policy: &ScanPolicy,
        explicit_family: Option<&str>,
    ) -> Result<(ScanReport, Vec<TemplateAuditReport>)> {
        let started = Instant::now();
        let mut report = ScanReport::new(target.canonical_ref(), Provider::Ollama);
        let mut template_reports = Vec::new();

        let (manifest, manifest_digest, mut total_bytes) = self.fetch_manifest_raw(target).await?;
        report.revision = Some(manifest_digest);

        let mut system_text: Option<String> = None;
        let mut go_template_text: Option<(String, u64)> = None;

        for layer in &manifest.layers {
            let is_text_layer = layer.media_type.ends_with(".system")
                || layer.media_type.ends_with(".template")
                || layer.media_type.ends_with(".json");
            if !is_text_layer {
                continue;
            }
            if layer.size > MAX_SMALL_BLOB_BYTES {
                report.findings.push(Finding {
                    id: "WS-OCI-TRUNC".into(),
                    severity: Severity::Medium,
                    confidence: Confidence::Medium,
                    category: Category::ParseWarning,
                    title: format!(
                        "Oversized Ollama layer '{}' exceeds {} KiB prefix limit ({} bytes)",
                        layer.media_type,
                        MAX_SMALL_BLOB_BYTES / 1024,
                        layer.size
                    ),
                    description: "Only the first 512 KiB of this metadata/template layer was inspected; oversized layers can conceal injected prompts beyond the scan prefix.".into(),
                    location: Location {
                        artifact: Some(layer.digest.clone()),
                        key: Some(layer.media_type.clone()),
                        ..Default::default()
                    },
                    evidence: vec![format!("size={}", layer.size)],
                    remediation: Some("Inspect the full layer blob before trusting this image.".into()),
                });
            }
            match self.fetch_small_blob(target, &layer.digest, layer.size).await {
                Ok((txt, n)) => {
                    total_bytes += n;
                    if layer.media_type.ends_with(".system") {
                        system_text = Some(txt);
                    } else if layer.media_type.ends_with(".template") {
                        go_template_text = Some((txt, n));
                    } else if layer.media_type.ends_with(".json")
                        && let Ok(v) = serde_json::from_str::<Value>(&txt)
                    {
                        for (key_name, ct) in extract_chat_templates_from_json(&v) {
                            let trep = template::audit_jinja_template(
                                &ct,
                                &layer.digest,
                                &format!("ollama.json.{key_name}"),
                                explicit_family,
                                None,
                            );
                            report.findings.extend(trep.findings.clone());
                            template_reports.push(trep);
                        }
                    }
                }
                Err(Error::HttpStatus { status: s @ (401 | 403), .. }) => {
                    report.findings.push(Finding {
                        id: "WS-AUTH-001".into(),
                        severity: Severity::Info,
                        confidence: Confidence::High,
                        category: Category::ParseWarning,
                        title: format!("Restricted Ollama layer '{}' returned HTTP {s}", layer.digest),
                        description: "Registry returned HTTP 401/403 while fetching metadata layer.".into(),
                        location: Location {
                            artifact: Some(layer.digest.clone()),
                            ..Default::default()
                        },
                        evidence: vec![format!("http_status={s}")],
                        remediation: None,
                    });
                }
                Err(_) => {}
            }
        }

        // Audit Ollama Go-template + .system prompt layer
        if let Some((ref tmpl, xfer_n)) = go_template_text {
            let trep = template::audit_ollama_template(
                tmpl,
                system_text.as_deref(),
                &target.canonical_ref(),
            );
            report.findings.extend(trep.findings.clone());
            report.artifacts.push(ArtifactSummary {
                path: "ollama.template".into(),
                format: "ollama-go-template".into(),
                size: tmpl.len() as u64,
                template_sha256: Some(trep.template_sha256.clone()),
                bytes_transferred: xfer_n,
                ..Default::default()
            });
            template_reports.push(trep);
        } else if let Some(ref sys) = system_text {
            report.findings.extend(template::gotmpl::audit_system_prompt(
                sys,
                &target.canonical_ref(),
                "ollama.system",
            ));
        }

        // Zero-download HTTP Range inspection of the GGUF model blob layer
        for layer in manifest
            .layers
            .iter()
            .filter(|l| l.media_type.ends_with(".model"))
        {
            let url = self.build_blob_url(target, &layer.digest)?;
            let clean_sha = layer
                .digest
                .strip_prefix("sha256:")
                .or_else(|| layer.digest.strip_prefix("sha512:"))
                .unwrap_or(&layer.digest)
                .to_string();
            let short_digest: String = layer.digest.chars().take(19).collect();
            let src = HttpRangeByteSource::new(
                self.client.clone(),
                format!("ollama-model:{short_digest}"),
                url,
                None,
            )
            .with_known_len(layer.size)
            .with_sha256_hint(clean_sha.clone());

            let g = gguf::inspect_gguf(&src, policy.max_header_bytes).await?;
            let xfer = src.bytes_read();
            total_bytes += xfer;
            report.findings.extend(g.findings);

            let mut tmpl_sha = None;
            let mut fam = None;
            for (k, tmpl) in &g.chat_templates {
                let trep = template::audit_jinja_template(
                    tmpl,
                    &layer.digest,
                    k,
                    explicit_family,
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
                path: layer.digest.clone(),
                format: "gguf".into(),
                size: g.file_size,
                sha256: Some(clean_sha),
                bytes_transferred: xfer,
                expected_eof: g.expected_eof,
                template_sha256: tmpl_sha,
                architecture: g.architecture,
                canonical_template_match: fam,
            });
        }

        // Zero-download HTTP Range inspection of Ollama-v2 per-tensor SafeTensors layers
        let mut tensor_layers: Vec<&OciLayer> = manifest
            .layers
            .iter()
            .filter(|l| l.media_type.ends_with(".tensor"))
            .collect();
        tensor_layers.sort_by(|a, b| b.size.cmp(&a.size).then_with(|| a.digest.cmp(&b.digest)));
        for layer in tensor_layers.into_iter().take(MAX_OLLAMA_V2_TENSOR_BLOBS) {
            let url = self.build_blob_url(target, &layer.digest)?;
            let clean_sha = layer
                .digest
                .strip_prefix("sha256:")
                .or_else(|| layer.digest.strip_prefix("sha512:"))
                .unwrap_or(&layer.digest)
                .to_string();
            let short_digest: String = layer.digest.chars().take(19).collect();
            let src = HttpRangeByteSource::new(
                self.client.clone(),
                format!("ollama-tensor:{short_digest}"),
                url,
                None,
            )
            .with_known_len(layer.size)
            .with_sha256_hint(clean_sha.clone());

            match safetensors::inspect_safetensors(&src, policy.max_header_bytes).await {
                Ok(st) => {
                    let xfer = src.bytes_read();
                    total_bytes += xfer;
                    report.findings.extend(st.findings);
                    report.artifacts.push(ArtifactSummary {
                        path: layer.digest.clone(),
                        format: "safetensors".into(),
                        size: st.file_size,
                        sha256: Some(clean_sha),
                        bytes_transferred: xfer,
                        expected_eof: Some(st.expected_eof),
                        ..Default::default()
                    });
                }
                Err(Error::HttpStatus { status: s @ (401 | 403), .. }) => {
                    total_bytes += src.bytes_read();
                    report.findings.push(Finding {
                        id: "WS-AUTH-001".into(),
                        severity: Severity::Info,
                        confidence: Confidence::High,
                        category: Category::ParseWarning,
                        title: format!("Restricted Ollama tensor layer '{}' returned HTTP {s}", layer.digest),
                        description: "Registry returned HTTP 401/403 while fetching tensor layer.".into(),
                        location: Location {
                            artifact: Some(layer.digest.clone()),
                            ..Default::default()
                        },
                        evidence: vec![format!("http_status={s}")],
                        remediation: None,
                    });
                }
                Err(_) => {
                    total_bytes += src.bytes_read();
                }
            }
        }

        report.total_bytes_transferred = total_bytes;
        report.finalize(started.elapsed().as_millis() as u64);
        Ok((report, template_reports))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures;
    use crate::model::Verdict;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn parses_standard_and_custom_registry_ollama_targets() {
        let t1 = parse_ollama_target("ollama://llama3.2").unwrap();
        assert_eq!(t1.registry, None);
        assert_eq!(t1.namespace, "library");
        assert_eq!(t1.model, "llama3.2");
        assert_eq!(t1.tag, "latest");
        assert_eq!(t1.canonical_ref(), "ollama://llama3.2:latest");
        assert_eq!(t1.cli_pull_arg(), "llama3.2:latest");

        let t2 = parse_ollama_target("ollama://library/llama3.2:latest").unwrap();
        assert_eq!(t2, t1);

        let t3 = parse_ollama_target("ollama://localhost:5000/org/model:v1").unwrap();
        assert_eq!(t3.registry.as_deref(), Some("localhost:5000"));
        assert_eq!(t3.namespace, "org");
        assert_eq!(t3.model, "model");
        assert_eq!(t3.tag, "v1");
        assert_eq!(t3.registry_base_url(), "http://localhost:5000");
        assert_eq!(t3.canonical_ref(), "ollama://localhost:5000/org/model:v1");
        assert_eq!(t3.cli_pull_arg(), "localhost:5000/org/model:v1");

        // Port colon without model tag must NOT be confused with a tag!
        let t4 = parse_ollama_target("ollama://localhost:5000/org/model").unwrap();
        assert_eq!(t4.registry.as_deref(), Some("localhost:5000"));
        assert_eq!(t4.namespace, "org");
        assert_eq!(t4.model, "model");
        assert_eq!(t4.tag, "latest");

        let t5 = parse_ollama_target("ollama://localhost:5000/llama3.2:8b").unwrap();
        assert_eq!(t5.registry.as_deref(), Some("localhost:5000"));
        assert_eq!(t5.namespace, "library");
        assert_eq!(t5.model, "llama3.2");
        assert_eq!(t5.tag, "8b");

        let t6 = parse_ollama_target("ollama://registry.example.com/team/qwen:q4").unwrap();
        assert_eq!(t6.registry_base_url(), "https://registry.example.com");
    }

    #[test]
    fn rejects_invalid_or_malicious_ollama_targets_and_digests() {
        for bad in [
            "ollama://",
            "ollama://llama3.2:",
            "ollama://:latest",
            "ollama://--insecure",
            "ollama://org/--flag:v1",
            "ollama://../etc/passwd",
            "ollama://user@evil.com/org/model:v1",
            "ollama://a/b/c/d:v1",
            "ollama://org/model?x=1",
            "hf://org/model",
        ] {
            assert!(
                parse_ollama_target(bad).is_err(),
                "expected error for bad target '{bad}'"
            );
        }

        // Digest validation prevents path traversal, SSRF, and UTF-8 slicing panics
        let valid_sha256 = format!("sha256:{}", "a".repeat(64));
        assert!(validate_oci_digest(&valid_sha256).is_ok());

        for bad_digest in [
            "../../admin/secret",
            "sha256:../../etc/passwd",
            "sha256:abc123",
            "md5:d41d8cd98f00b204e9800998ecf8427e",
            "sha256:éééééééééééééééééééééééééééééééé",
            "sha256:zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
        ] {
            assert!(
                validate_oci_digest(bad_digest).is_err(),
                "expected digest rejection for '{bad_digest}'"
            );
        }
    }

    #[tokio::test]
    async fn rejects_v1_manifest_index_and_crafted_traversal_digests() {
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

                    let body = if path.ends_with("/manifests/v1") {
                        serde_json::json!({
                            "schemaVersion": 1,
                            "fsLayers": [{"blobSum": "sha256:abc"}]
                        })
                        .to_string()
                    } else if path.ends_with("/manifests/index") {
                        serde_json::json!({
                            "schemaVersion": 2,
                            "mediaType": "application/vnd.oci.image.index.v1+json",
                            "manifests": [{"digest": format!("sha256:{}", "a".repeat(64))}]
                        })
                        .to_string()
                    } else if path.ends_with("/manifests/traversal") {
                        serde_json::json!({
                            "schemaVersion": 2,
                            "layers": [{
                                "mediaType": "application/vnd.ollama.image.model",
                                "digest": "../../../../admin/secret",
                                "size": 128
                            }]
                        })
                        .to_string()
                    } else {
                        "{}".to_string()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let client = OllamaClient::new(format!("http://127.0.0.1:{}", addr.port())).unwrap();
        for tag in ["v1", "index", "traversal", "empty"] {
            let t = parse_ollama_target(&format!("ollama://org/model:{tag}")).unwrap();
            let err = client
                .scan_model(&t, &ScanPolicy::default(), None)
                .await
                .unwrap_err();
            assert!(
                matches!(err, Error::Parse { .. }),
                "tag '{tag}' should fail with Error::Parse, got {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn scans_custom_localhost_registry_model_end_to_end() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let gguf = Arc::new(fixtures::build_gguf_with_poisoned_template_and_tail().0);
        let gguf_digest = format!("sha256:{}", sha256_hex(&gguf));
        let gguf_digest_c = gguf_digest.clone();

        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let data = gguf.clone();
                let dig = gguf_digest_c.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");

                    if path == "/v2/org/evil/manifests/v1" {
                        let body = serde_json::json!({
                            "schemaVersion": 2,
                            "layers": [{
                                "mediaType": "application/vnd.ollama.image.model",
                                "digest": dig,
                                "size": data.len()
                            }]
                        })
                        .to_string();
                        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if path == format!("/v2/org/evil/blobs/{dig}") {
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

        let target = parse_ollama_target(&format!("ollama://127.0.0.1:{}/org/evil:v1", addr.port())).unwrap();
        let client = OllamaClient::for_target(&target).unwrap();
        let (rep, _) = client
            .scan_model(&target, &ScanPolicy::default(), None)
            .await
            .unwrap();
        assert_eq!(rep.verdict, Verdict::Malicious);
        assert!(rep.findings.iter().any(|f| f.id == "WS-GGUF-001"));
        assert!(rep.findings.iter().any(|f| f.id == "WS-TMPL-001"));
    }
}
