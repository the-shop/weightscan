use crate::error::{Error, Result};
use crate::formats::{gguf, safetensors};
use crate::io::{ByteSource, HttpRangeByteSource, build_http_client};
use crate::model::{
    ArtifactSummary, Provider, ScanPolicy, ScanReport,
};
use crate::template::{self, TemplateAuditReport, sha256_hex};
use reqwest::Client;
use reqwest::header::ACCEPT;
use serde::Deserialize;
use serde_json::Value;
use std::time::Instant;
use url::Url;

pub const DEFAULT_OLLAMA_REGISTRY: &str = "https://registry.ollama.ai";
const MAX_OLLAMA_V2_TENSOR_BLOBS: usize = 5;

#[derive(Debug, Clone)]
pub struct OllamaTarget {
    pub namespace: String,
    pub model: String,
    pub tag: String,
}

impl OllamaTarget {
    pub fn canonical_ref(&self) -> String {
        if self.namespace == "library" {
            format!("ollama://{}:{}", self.model, self.tag)
        } else {
            format!("ollama://{}/{}:{}", self.namespace, self.model, self.tag)
        }
    }

    pub fn cli_pull_arg(&self) -> String {
        if self.namespace == "library" {
            format!("{}:{}", self.model, self.tag)
        } else {
            format!("{}/{}:{}", self.namespace, self.model, self.tag)
        }
    }
}

pub fn parse_ollama_target(raw: &str) -> Result<OllamaTarget> {
    let stripped = raw
        .strip_prefix("ollama://")
        .ok_or_else(|| Error::InvalidTarget {
            target: raw.into(),
            reason: "expected ollama://[namespace/]model[:tag]".into(),
        })?
        .trim_matches('/');

    let (name_part, tag) = match stripped.rsplit_once(':') {
        Some((n, t)) if !t.is_empty() => (n, t.to_string()),
        _ => (stripped, "latest".to_string()),
    };

    let (namespace, model) = match name_part.split_once('/') {
        Some((ns, m)) if !ns.is_empty() && !m.is_empty() => (ns.to_string(), m.to_string()),
        _ if !name_part.is_empty() => ("library".to_string(), name_part.to_string()),
        _ => {
            return Err(Error::InvalidTarget {
                target: raw.into(),
                reason: "missing model name".into(),
            });
        }
    };

    Ok(OllamaTarget {
        namespace,
        model,
        tag,
    })
}

#[derive(Debug, Deserialize)]
struct OciManifest {
    #[serde(default)]
    layers: Vec<OciLayer>,
}

#[derive(Debug, Deserialize)]
struct OciLayer {
    #[serde(rename = "mediaType")]
    media_type: String,
    digest: String,
    size: u64,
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

    pub async fn fetch_manifest_digest(&self, target: &OllamaTarget) -> Result<String> {
        let (_, digest, _) = self.fetch_manifest_raw(target).await?;
        Ok(digest)
    }

    async fn fetch_manifest_raw(&self, target: &OllamaTarget) -> Result<(OciManifest, String, u64)> {
        let url = format!(
            "{}/v2/{}/{}/manifests/{}",
            self.registry_base, target.namespace, target.model, target.tag
        );
        let resp = self
            .client
            .get(&url)
            .header(
                ACCEPT,
                "application/vnd.docker.distribution.manifest.v2+json",
            )
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(Error::HttpStatus {
                status: status.as_u16(),
                url,
                body: body.chars().take(240).collect(),
            });
        }
        let bytes = resp.bytes().await?;
        let digest = format!("sha256:{}", sha256_hex(&bytes));
        let manifest: OciManifest = serde_json::from_slice(&bytes)?;
        Ok((manifest, digest, bytes.len() as u64))
    }

    async fn fetch_small_blob(&self, target: &OllamaTarget, digest: &str) -> Result<(String, u64)> {
        let url_str = format!(
            "{}/v2/{}/{}/blobs/{}",
            self.registry_base, target.namespace, target.model, digest
        );
        let url = Url::parse(&url_str).map_err(|e| Error::Parse {
            format: "url".into(),
            message: e.to_string(),
        })?;
        let src = HttpRangeByteSource::new(self.client.clone(), digest, url, None);
        let len = src.len().await?;
        let bytes = src.read_range(0, (len.min(512 * 1024)) as usize).await?;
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
        let mut go_template_text: Option<String> = None;

        for layer in &manifest.layers {
            if layer.media_type.ends_with(".system") && layer.size <= 512 * 1024 {
                if let Ok((txt, n)) = self.fetch_small_blob(target, &layer.digest).await {
                    total_bytes += n;
                    system_text = Some(txt);
                }
            } else if layer.media_type.ends_with(".template") && layer.size <= 512 * 1024
                && let Ok((txt, n)) = self.fetch_small_blob(target, &layer.digest).await {
                    total_bytes += n;
                    go_template_text = Some(txt);
                } else if layer.media_type.ends_with(".json")
                && layer.size <= 512 * 1024
                && let Ok((txt, n)) = self.fetch_small_blob(target, &layer.digest).await
            {
                total_bytes += n;
                if let Ok(v) = serde_json::from_str::<Value>(&txt)
                    && let Some(ct) = v.get("chat_template").and_then(|x| x.as_str())
                {
                    let trep = template::audit_jinja_template(
                        ct,
                        &layer.digest,
                        "ollama.json.chat_template",
                        explicit_family,
                        None,
                    );
                    report.findings.extend(trep.findings.clone());
                    template_reports.push(trep);
                }
            }
        }

        // Audit Ollama Go-template + .system prompt layer
        if let Some(ref tmpl) = go_template_text {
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
                bytes_transferred: tmpl.len() as u64,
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
            let url_str = format!(
                "{}/v2/{}/{}/blobs/{}",
                self.registry_base, target.namespace, target.model, layer.digest
            );
            let url = Url::parse(&url_str).map_err(|e| Error::Parse {
                format: "url".into(),
                message: e.to_string(),
            })?;
            let clean_sha = layer
                .digest
                .strip_prefix("sha256:")
                .unwrap_or(&layer.digest)
                .to_string();
            let src = HttpRangeByteSource::new(
                self.client.clone(),
                format!("ollama-model:{}", &layer.digest[..layer.digest.len().min(19)]),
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
        tensor_layers.sort_by_key(|l| std::cmp::Reverse(l.size));
        for layer in tensor_layers.into_iter().take(MAX_OLLAMA_V2_TENSOR_BLOBS) {
            let url_str = format!(
                "{}/v2/{}/{}/blobs/{}",
                self.registry_base, target.namespace, target.model, layer.digest
            );
            let url = Url::parse(&url_str).map_err(|e| Error::Parse {
                format: "url".into(),
                message: e.to_string(),
            })?;
            let clean_sha = layer
                .digest
                .strip_prefix("sha256:")
                .unwrap_or(&layer.digest)
                .to_string();
            let src = HttpRangeByteSource::new(
                self.client.clone(),
                format!("ollama-tensor:{}", &layer.digest[..layer.digest.len().min(19)]),
                url,
                None,
            )
            .with_known_len(layer.size)
            .with_sha256_hint(clean_sha.clone());

            if let Ok(st) = safetensors::inspect_safetensors(&src, policy.max_header_bytes).await {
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
        }

        report.total_bytes_transferred = total_bytes;
        report.finalize(started.elapsed().as_millis() as u64);
        Ok((report, template_reports))
    }
}
