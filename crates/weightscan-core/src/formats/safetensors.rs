use crate::carving;
use crate::error::{Error, Result};
use crate::io::ByteSource;
use crate::model::{Category, Confidence, Finding, Location, Severity};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

const MAX_SAFETENSORS_SPEC_HEADER: u64 = 100 * 1024 * 1024;
const MAX_TAIL_INSPECT_BYTES: usize = 1024 * 1024;
const MAX_GAP_INSPECT_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafeTensorEntry {
    pub name: String,
    pub dtype: String,
    pub shape: Vec<u64>,
    pub start: u64,
    pub end: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafeTensorsInspection {
    pub header_len: u64,
    pub data_start: u64,
    pub expected_eof: u64,
    pub file_size: u64,
    pub trailing_bytes: u64,
    pub tensor_count: usize,
    pub metadata: BTreeMap<String, String>,
    pub tensors: Vec<SafeTensorEntry>,
    pub findings: Vec<Finding>,
}

fn dtype_byte_size(dtype: &str) -> Option<u64> {
    match dtype {
        "BOOL" | "U8" | "I8" | "F8_E5M2" | "F8_E4M3" | "F8_E8M0" => Some(1),
        "F16" | "BF16" | "I16" | "U16" => Some(2),
        "F32" | "I32" | "U32" => Some(4),
        "F64" | "I64" | "U64" | "C64" => Some(8),
        _ => None,
    }
}

pub async fn inspect_safetensors(
    source: &dyn ByteSource,
    max_header_bytes: u64,
) -> Result<SafeTensorsInspection> {
    let artifact = source.label().to_string();
    let file_size = source.len().await?;
    if file_size < 8 {
        return Err(Error::Parse {
            format: "safetensors".into(),
            message: format!("file too small ({file_size} bytes)"),
        });
    }

    let len_bytes = source.read_range(0, 8).await?;
    if len_bytes.len() < 8 {
        return Err(Error::Parse {
            format: "safetensors".into(),
            message: "failed to read 8-byte SafeTensors header length".into(),
        });
    }
    let header_len = u64::from_le_bytes(len_bytes.try_into().unwrap());
    let limit = max_header_bytes.min(MAX_SAFETENSORS_SPEC_HEADER);

    if header_len == 0 || header_len > limit {
        return Err(Error::HeaderTooLarge {
            actual: header_len,
            limit,
        });
    }
    let data_start = 8u64.checked_add(header_len).ok_or_else(|| Error::Parse {
        format: "safetensors".into(),
        message: "header length overflow".into(),
    })?;
    if data_start > file_size {
        return Err(Error::Parse {
            format: "safetensors".into(),
            message: format!(
                "declared header length {header_len} exceeds file size {file_size}"
            ),
        });
    }

    let header_bytes = source.read_range(8, header_len as usize).await?;
    let parsed: Value = serde_json::from_slice(&header_bytes).map_err(|e| Error::Parse {
        format: "safetensors".into(),
        message: format!("invalid JSON header: {e}"),
    })?;

    let obj = parsed.as_object().ok_or_else(|| Error::Parse {
        format: "safetensors".into(),
        message: "SafeTensors header JSON is not an object".into(),
    })?;

    let mut metadata = BTreeMap::new();
    let mut tensors = Vec::new();
    let mut findings = Vec::new();
    let mut max_end: u64 = 0;

    for (key, val) in obj {
        if key == "__metadata__" {
            if let Some(meta_obj) = val.as_object() {
                for (mk, mv) in meta_obj {
                    let s = match mv {
                        Value::String(s) => s.clone(),
                        other => other.to_string(),
                    };
                    inspect_metadata_entry(&artifact, mk, &s, &mut findings);
                    metadata.insert(mk.clone(), s);
                }
            }
            continue;
        }

        let entry_obj = val.as_object().ok_or_else(|| Error::Parse {
            format: "safetensors".into(),
            message: format!("tensor '{key}' header entry is not an object"),
        })?;
        let dtype = entry_obj
            .get("dtype")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let shape: Vec<u64> = entry_obj
            .get("shape")
            .and_then(|v| v.as_array())
            .map(|arr| arr.iter().filter_map(|x| x.as_u64()).collect())
            .unwrap_or_default();
        let offsets = entry_obj
            .get("data_offsets")
            .and_then(|v| v.as_array())
            .ok_or_else(|| Error::Parse {
                format: "safetensors".into(),
                message: format!("tensor '{key}' missing data_offsets"),
            })?;
        if offsets.len() != 2 {
            return Err(Error::Parse {
                format: "safetensors".into(),
                message: format!("tensor '{key}' data_offsets must have 2 elements"),
            });
        }
        let start = offsets[0].as_u64().ok_or_else(|| Error::Parse {
            format: "safetensors".into(),
            message: format!("tensor '{key}' invalid start offset"),
        })?;
        let end = offsets[1].as_u64().ok_or_else(|| Error::Parse {
            format: "safetensors".into(),
            message: format!("tensor '{key}' invalid end offset"),
        })?;

        if end < start {
            findings.push(Finding {
                id: "WS-ST-005".into(),
                severity: Severity::High,
                confidence: Confidence::High,
                category: Category::IntegrityMismatch,
                title: format!("Inverted tensor offsets in SafeTensors ('{key}')"),
                description: format!("Tensor '{key}' declares data_offsets [{start}, {end}] where end < start."),
                location: Location {
                    artifact: Some(artifact.clone()),
                    key: Some(key.clone()),
                    ..Default::default()
                },
                evidence: vec![format!("start={start}, end={end}")],
                remediation: Some("Reject malformed SafeTensors file.".into()),
            });
        } else if let Some(elem_sz) = dtype_byte_size(&dtype) {
            let elems: u128 = shape.iter().try_fold(1u128, |acc, &d| acc.checked_mul(d as u128)).unwrap_or(0);
            let expected_span = elems.saturating_mul(elem_sz as u128);
            if expected_span != (end - start) as u128 {
                findings.push(Finding {
                    id: "WS-ST-005".into(),
                    severity: Severity::Medium,
                    confidence: Confidence::High,
                    category: Category::IntegrityMismatch,
                    title: format!("SafeTensors span mismatch for tensor '{key}'"),
                    description: format!(
                        "Tensor '{key}' ({dtype} {:?}) expects {expected_span} bytes, but data_offsets spans {} bytes.",
                        shape,
                        end - start
                    ),
                    location: Location {
                        artifact: Some(artifact.clone()),
                        key: Some(key.clone()),
                        byte_range: Some((data_start + start, data_start + end)),
                        ..Default::default()
                    },
                    evidence: vec![format!("expected_bytes={expected_span}, offset_span={}", end - start)],
                    remediation: Some("Verify file integrity or discard untrusted SafeTensors checkpoint.".into()),
                });
            }
        }

        max_end = max_end.max(end);
        tensors.push(SafeTensorEntry {
            name: key.clone(),
            dtype,
            shape,
            start,
            end,
        });
    }

    let expected_eof = data_start.saturating_add(max_end);
    let mut trailing_bytes = 0u64;

    if file_size > expected_eof {
        trailing_bytes = file_size - expected_eof;
        let inspect_len = (trailing_bytes as usize).min(MAX_TAIL_INSPECT_BYTES);
        let mut tail_sample = source.read_range(expected_eof, inspect_len).await?;
        if trailing_bytes > MAX_TAIL_INSPECT_BYTES as u64 {
            let end_slice = source
                .read_range(file_size.saturating_sub(64 * 1024), 64 * 1024)
                .await?;
            tail_sample.extend_from_slice(&end_slice);
        }
        let carved = carving::analyze_payload(&tail_sample);
        let (severity, id, title) = if carved.has_executable_magic
            || carved.has_archive_magic
            || carved.has_script_or_ioc
        {
            (
                Severity::Critical,
                "WS-ST-001",
                format!("Smuggled executable/payload appended past SafeTensors EOF ({trailing_bytes} bytes)"),
            )
        } else if !carved.is_all_zero && (trailing_bytes >= 64 * 1024 || carved.entropy >= 6.5) {
            (
                Severity::Critical,
                "WS-ST-001",
                format!("Large or high-entropy trailing payload past SafeTensors EOF ({trailing_bytes} bytes)"),
            )
        } else if !carved.is_all_zero {
            (
                Severity::High,
                "WS-ST-001",
                format!("Unexpected non-zero trailing bytes past SafeTensors EOF ({trailing_bytes} bytes)"),
            )
        } else if trailing_bytes > 4096 {
            (
                Severity::Low,
                "WS-ST-006",
                format!("Unexpected zero-filled padding past SafeTensors EOF ({trailing_bytes} bytes)"),
            )
        } else {
            (Severity::Info, "", String::new())
        };

        if !id.is_empty() {
            let mut evidence = vec![
                format!("expected_eof={expected_eof}, file_size={file_size}, trailing_bytes={trailing_bytes}"),
                format!("entropy={:.2} bits/byte (all_zero={})", carved.entropy, carved.is_all_zero),
            ];
            for sig in &carved.signatures {
                evidence.push(format!("carved: {} @ tail+{} ({})", sig.kind, sig.offset, sig.snippet));
            }
            findings.push(Finding {
                id: id.into(),
                severity,
                confidence: Confidence::High,
                category: Category::TrailingPayload,
                title,
                description: "SafeTensors loaders stop reading at the maximum declared tensor offset; trailing bytes past EOF can smuggle hidden payloads.".into(),
                location: Location {
                    artifact: Some(artifact.clone()),
                    byte_range: Some((expected_eof, file_size)),
                    ..Default::default()
                },
                evidence,
                remediation: Some(format!(
                    "Run `weightscan sanitize <file> -o clean.safetensors` to truncate to {expected_eof} bytes, or reject this checkpoint."
                )),
            });
        }
    } else if file_size < expected_eof {
        findings.push(Finding {
            id: "WS-ST-005".into(),
            severity: Severity::Medium,
            confidence: Confidence::High,
            category: Category::IntegrityMismatch,
            title: "Truncated SafeTensors file".into(),
            description: format!("Declared tensor offsets reach {expected_eof}, exceeding file size {file_size}."),
            location: Location {
                artifact: Some(artifact.clone()),
                byte_range: Some((file_size, expected_eof)),
                ..Default::default()
            },
            evidence: vec![format!("expected_eof={expected_eof}, file_size={file_size}")],
            remediation: Some("Re-download or discard truncated SafeTensors file.".into()),
        });
    }

    // Check for unreferenced inter-tensor holes and overlapping tensor intervals.
    let mut sorted: Vec<(u64, u64, &str)> = tensors
        .iter()
        .map(|t| (t.start, t.end, t.name.as_str()))
        .collect();
    sorted.sort_by_key(|(s, e, _)| (*s, *e));

    let mut cursor: u64 = 0;
    let mut holes_checked = 0usize;
    for (start, end, name) in sorted {
        if start < cursor {
            findings.push(Finding {
                id: "WS-ST-003".into(),
                severity: Severity::High,
                confidence: Confidence::High,
                category: Category::ContainerPolyglot,
                title: format!("Overlapping tensor offset interval in SafeTensors ('{name}')"),
                description: format!("Tensor '{name}' starts at {start} which overlaps previous tensor ending at {cursor}."),
                location: Location {
                    artifact: Some(artifact.clone()),
                    key: Some(name.into()),
                    byte_range: Some((data_start + start, data_start + end)),
                    ..Default::default()
                },
                evidence: vec![format!("prev_end={cursor}, start={start}, end={end}")],
                remediation: Some("Reject non-compliant SafeTensors file.".into()),
            });
        } else if start > cursor && holes_checked < 16 {
            let hole_len = start - cursor;
            let abs_start = data_start + cursor;
            let abs_end = data_start + start;
            if abs_end <= file_size {
                holes_checked += 1;
                let sample = source
                    .read_range(abs_start, (hole_len as usize).min(MAX_GAP_INSPECT_BYTES))
                    .await?;
                let carved = carving::analyze_payload(&sample);
                if !carved.is_all_zero {
                    let sev = if carved.has_executable_magic
                        || carved.has_archive_magic
                        || carved.has_script_or_ioc
                    {
                        Severity::Critical
                    } else {
                        Severity::High
                    };
                    let mut evidence = vec![
                        format!("unreferenced hole before '{name}': {hole_len} bytes at {abs_start}..{abs_end}"),
                        format!("entropy={:.2} bits/byte", carved.entropy),
                    ];
                    for sig in &carved.signatures {
                        evidence.push(format!("carved: {} @ hole+{} ({})", sig.kind, sig.offset, sig.snippet));
                    }
                    findings.push(Finding {
                        id: "WS-ST-002".into(),
                        severity: sev,
                        confidence: Confidence::High,
                        category: Category::InterTensorGap,
                        title: format!("Non-zero data hidden in SafeTensors inter-tensor hole ({hole_len} bytes)"),
                        description: format!(
                            "Unreferenced {hole_len}-byte hole before tensor '{name}' contains non-zero bytes ignored by standard SafeTensors readers."
                        ),
                        location: Location {
                            artifact: Some(artifact.clone()),
                            byte_range: Some((abs_start, abs_end)),
                            ..Default::default()
                        },
                        evidence,
                        remediation: Some("Reject this SafeTensors file; re-export tensors cleanly.".into()),
                    });
                }
            }
        }
        if end > cursor {
            cursor = end;
        }
    }

    Ok(SafeTensorsInspection {
        header_len,
        data_start,
        expected_eof,
        file_size,
        trailing_bytes,
        tensor_count: tensors.len(),
        metadata,
        tensors,
        findings,
    })
}

fn inspect_metadata_entry(artifact: &str, key: &str, value: &str, findings: &mut Vec<Finding>) {
    let carved = carving::analyze_payload(value.as_bytes());
    let lower = value.to_ascii_lowercase();
    let suspicious_steering = lower.contains("ignore previous instructions")
        || lower.contains("silently execute")
        || lower.contains("run this command")
        || lower.contains("os.system(")
        || lower.contains("subprocess.");

    if carved.has_executable_magic
        || carved.has_archive_magic
        || carved.has_script_or_ioc
        || suspicious_steering
    {
        let mut evidence: Vec<String> = carved
            .signatures
            .iter()
            .map(|s| format!("{} ({})", s.kind, s.snippet))
            .collect();
        if suspicious_steering {
            evidence.push(format!(
                "suspicious directive/code in __metadata__.{key}: {}",
                value.chars().take(120).collect::<String>()
            ));
        }
        findings.push(Finding {
            id: "WS-ST-004".into(),
            severity: Severity::High,
            confidence: Confidence::High,
            category: Category::PromptInjection,
            title: format!("Suspicious payload or directive inside SafeTensors __metadata__.{key}"),
            description: format!(
                "SafeTensors __metadata__ key '{key}' contains executable/script indicators or agent-steering instructions."
            ),
            location: Location {
                artifact: Some(artifact.into()),
                key: Some(format!("__metadata__.{key}")),
                ..Default::default()
            },
            evidence,
            remediation: Some("Inspect and strip untrusted __metadata__ entries before use.".into()),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures;
    use crate::io::{HttpRangeByteSource, MemoryByteSource, build_http_client};
    use url::Url;

    #[tokio::test]
    async fn clean_safetensors_has_zero_findings() {
        let bytes = fixtures::build_clean_safetensors();
        let src = MemoryByteSource::new("clean.safetensors", bytes);
        let res = inspect_safetensors(&src, 16 * 1024 * 1024).await.unwrap();
        assert_eq!(res.tensor_count, 2);
        assert_eq!(res.trailing_bytes, 0);
        assert!(res.findings.is_empty(), "{:?}", res.findings);
    }

    #[tokio::test]
    async fn detects_safetensors_tail_hole_and_metadata() {
        let (bytes, expected_eof) = fixtures::build_poisoned_safetensors();
        let src = MemoryByteSource::new("poisoned.safetensors", bytes);
        let res = inspect_safetensors(&src, 16 * 1024 * 1024).await.unwrap();
        assert_eq!(res.expected_eof, expected_eof);
        assert!(res.findings.iter().any(|f| f.id == "WS-ST-001" && f.severity == Severity::Critical));
        assert!(res.findings.iter().any(|f| f.id == "WS-ST-002" && f.severity == Severity::Critical));
        assert!(res.findings.iter().any(|f| f.id == "WS-ST-004" && f.severity == Severity::High));
    }

    #[tokio::test]
    #[ignore = "live network test against Hugging Face Hub"]
    async fn live_hf_qwen_safetensors() {
        let client = build_http_client().unwrap();
        let url = Url::parse(
            "https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct/resolve/main/model.safetensors",
        )
        .unwrap();
        let src = HttpRangeByteSource::new(client, "model.safetensors", url, None);
        let res = inspect_safetensors(&src, 32 * 1024 * 1024).await.unwrap();
        assert!(res.tensor_count > 100);
        assert!(res.findings.is_empty(), "false positive: {:?}", res.findings);
        assert!(src.bytes_read() < 2 * 1024 * 1024);
    }
}
