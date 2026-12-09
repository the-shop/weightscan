use crate::carving;
use crate::error::{Error, Result};
use crate::io::{BufferedReader, ByteSource};
use crate::model::{Category, Confidence, Finding, Location, Severity};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const GGUF_MAGIC: &[u8; 4] = b"GGUF";
pub const DEFAULT_ALIGNMENT: u64 = 32;
const MAX_TAIL_INSPECT_BYTES: usize = 1024 * 1024; // 1 MiB slice from start + end of tail
const MAX_GAP_INSPECT_BYTES: usize = 64 * 1024;
const MAX_STRING_CAPTURE_BYTES: u64 = 1024 * 1024; // 1 MiB for metadata strings (templates, etc.)

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GgufTensorInfo {
    pub name: String,
    pub dims: Vec<u64>,
    pub ggml_type: u32,
    pub offset: u64,
    pub byte_size: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GgufInspection {
    pub version: u32,
    pub tensor_count: u64,
    pub metadata_kv_count: u64,
    pub alignment: u64,
    pub header_end_offset: u64,
    pub tensor_data_start: u64,
    pub expected_eof: Option<u64>,
    pub file_size: u64,
    pub trailing_bytes: u64,
    pub architecture: Option<String>,
    pub model_name: Option<String>,
    pub chat_templates: BTreeMap<String, String>,
    pub unknown_ggml_types: Vec<u32>,
    pub tensors: Vec<GgufTensorInfo>,
    pub findings: Vec<Finding>,
}

/// Returns (block_size, type_size_bytes) for GGML quantization types.
pub fn ggml_type_layout(ggml_type: u32) -> Option<(u64, u64)> {
    match ggml_type {
        0 => Some((1, 4)),     // F32
        1 => Some((1, 2)),     // F16
        2 => Some((32, 18)),   // Q4_0
        3 => Some((32, 20)),   // Q4_1
        6 => Some((32, 22)),   // Q5_0
        7 => Some((32, 24)),   // Q5_1
        8 => Some((32, 34)),   // Q8_0
        9 => Some((32, 36)),   // Q8_1
        10 => Some((256, 84)), // Q2_K
        11 => Some((256, 110)), // Q3_K
        12 => Some((256, 144)), // Q4_K
        13 => Some((256, 176)), // Q5_K
        14 => Some((256, 210)), // Q6_K
        15 => Some((256, 292)), // Q8_K
        16 => Some((256, 66)),  // IQ2_XXS
        17 => Some((256, 74)),  // IQ2_XS
        18 => Some((256, 98)),  // IQ3_XXS
        19 => Some((256, 50)),  // IQ1_S
        20 => Some((32, 18)),   // IQ4_NL
        21 => Some((256, 110)), // IQ3_S
        22 => Some((256, 82)),  // IQ2_S
        23 => Some((256, 136)), // IQ4_XS
        24 => Some((1, 1)),     // I8
        25 => Some((1, 2)),     // I16
        26 => Some((1, 4)),     // I32
        27 => Some((1, 8)),     // I64
        28 => Some((1, 8)),     // F64
        29 => Some((256, 56)),  // IQ1_M
        30 => Some((1, 2)),     // BF16
        34 => Some((256, 54)),  // TQ1_0
        35 => Some((256, 66)),  // TQ2_0
        39 => Some((32, 17)),   // MXFP4
        _ => None,
    }
}

pub fn tensor_byte_size(dims: &[u64], ggml_type: u32) -> Option<u64> {
    let (blck_size, type_size) = ggml_type_layout(ggml_type)?;
    if dims.is_empty() {
        return Some(0);
    }
    let mut elements: u128 = 1;
    for &d in dims {
        elements = elements.checked_mul(d as u128)?;
    }
    let blocks = elements.div_ceil(blck_size as u128);
    let bytes = blocks.checked_mul(type_size as u128)?;
    u64::try_from(bytes).ok()
}

pub fn align_up(offset: u64, alignment: u64) -> u64 {
    let a = alignment.max(1);
    offset.div_ceil(a) * a
}

fn scalar_value_size(val_type: u32) -> Option<u64> {
    match val_type {
        0 | 1 | 7 => Some(1),  // UINT8, INT8, BOOL
        2 | 3 => Some(2),      // UINT16, INT16
        4..=6 => Some(4),  // UINT32, INT32, FLOAT32
        10..=12 => Some(8), // UINT64, INT64, FLOAT64
        _ => None,
    }
}

async fn read_gguf_string(reader: &mut BufferedReader<'_>, capture: bool) -> Result<Option<String>> {
    let len = reader.read_u64_le().await?;
    if !capture || len > MAX_STRING_CAPTURE_BYTES {
        reader.skip(len)?;
        return Ok(None);
    }
    let bytes = reader.read_exact(len as usize).await?;
    Ok(Some(String::from_utf8_lossy(&bytes).into_owned()))
}

async fn skip_gguf_value(reader: &mut BufferedReader<'_>, val_type: u32, depth: usize) -> Result<()> {
    if depth > 8 {
        return Err(Error::Parse {
            format: "gguf".into(),
            message: "metadata array nesting exceeded depth limit".into(),
        });
    }
    if let Some(sz) = scalar_value_size(val_type) {
        reader.skip(sz)?;
        return Ok(());
    }
    match val_type {
        8 => {
            let len = reader.read_u64_le().await?;
            reader.skip(len)?;
            Ok(())
        }
        9 => {
            let elem_type = reader.read_u32_le().await?;
            let count = reader.read_u64_le().await?;
            if let Some(elem_sz) = scalar_value_size(elem_type) {
                let total = count.checked_mul(elem_sz).ok_or_else(|| Error::Parse {
                    format: "gguf".into(),
                    message: "metadata array size overflow".into(),
                })?;
                reader.skip(total)?;
                return Ok(());
            }
            for _ in 0..count {
                Box::pin(skip_gguf_value(reader, elem_type, depth + 1)).await?;
            }
            Ok(())
        }
        other => Err(Error::Parse {
            format: "gguf".into(),
            message: format!("unknown GGUF metadata value type {other}"),
        }),
    }
}

/// Inspects a GGUF v2/v3 file over any ByteSource (local or HTTP Range).
pub async fn inspect_gguf(source: &dyn ByteSource, max_header_bytes: u64) -> Result<GgufInspection> {
    let artifact = source.label().to_string();
    let mut reader = BufferedReader::new(source, max_header_bytes).await?;
    let file_size = reader.total_len();

    let magic = reader.read_exact(4).await?;
    if magic.as_slice() != GGUF_MAGIC {
        return Err(Error::Parse {
            format: "gguf".into(),
            message: format!("invalid GGUF magic bytes: {:02x?}", magic),
        });
    }

    let version = reader.read_u32_le().await?;
    if version != 2 && version != 3 {
        return Err(Error::Parse {
            format: "gguf".into(),
            message: format!("unsupported GGUF version {version} (expected 2 or 3)"),
        });
    }

    let tensor_count = reader.read_u64_le().await?;
    let metadata_kv_count = reader.read_u64_le().await?;

    if tensor_count > 1_000_000 || metadata_kv_count > 1_000_000 {
        return Err(Error::Parse {
            format: "gguf".into(),
            message: format!(
                "implausible GGUF counts (tensors={tensor_count}, kv={metadata_kv_count})"
            ),
        });
    }

    let mut alignment = DEFAULT_ALIGNMENT;
    let mut architecture: Option<String> = None;
    let mut model_name: Option<String> = None;
    let mut chat_templates: BTreeMap<String, String> = BTreeMap::new();
    let mut findings = Vec::new();

    for _ in 0..metadata_kv_count {
        let key = read_gguf_string(&mut reader, true)
            .await?
            .unwrap_or_default();
        let val_type = reader.read_u32_le().await?;

        if key == "general.alignment" {
            match val_type {
                4 => {
                    let v = reader.read_u32_le().await? as u64;
                    if v > 0 {
                        alignment = v;
                    }
                }
                10 => {
                    let v = reader.read_u64_le().await?;
                    if v > 0 {
                        alignment = v;
                    }
                }
                _ => skip_gguf_value(&mut reader, val_type, 0).await?,
            }
        } else if key == "general.architecture" && val_type == 8 {
            architecture = read_gguf_string(&mut reader, true).await?;
        } else if key == "general.name" && val_type == 8 {
            model_name = read_gguf_string(&mut reader, true).await?;
        } else if (key == "tokenizer.chat_template" || key.starts_with("tokenizer.chat_template."))
            && val_type == 8
        {
            if let Some(tmpl) = read_gguf_string(&mut reader, true).await? {
                chat_templates.insert(key, tmpl);
            }
        } else if val_type == 8 {
            // Check for abnormally large opaque strings in non-tokenizer metadata keys
            let str_len = reader.read_u64_le().await?;
            let is_expected_large = key.starts_with("tokenizer.");
            if !is_expected_large && str_len >= 16 * 1024 {
                let sample_len = (str_len as usize).min(64 * 1024);
                let sample = reader.read_exact(sample_len).await?;
                if str_len > sample_len as u64 {
                    reader.skip(str_len - sample_len as u64)?;
                }
                let carved = carving::analyze_payload(&sample);
                if carved.has_executable_magic || carved.has_archive_magic || carved.has_script_or_ioc {
                    findings.push(Finding {
                        id: "WS-GGUF-005".into(),
                        severity: Severity::Critical,
                        confidence: Confidence::High,
                        category: Category::TrailingPayload,
                        title: format!("Embedded payload signature inside GGUF metadata key '{key}'"),
                        description: format!(
                            "Metadata string key '{key}' ({str_len} bytes) contains embedded executable, archive, or script signatures."
                        ),
                        location: Location {
                            artifact: Some(artifact.clone()),
                            key: Some(key),
                            ..Default::default()
                        },
                        evidence: carved
                            .signatures
                            .iter()
                            .map(|s| format!("{} @ +{} ({})", s.kind, s.offset, s.snippet))
                            .collect(),
                        remediation: Some("Do not load this GGUF; inspect or strip the untrusted metadata key.".into()),
                    });
                }
            } else {
                reader.skip(str_len)?;
            }
        } else {
            skip_gguf_value(&mut reader, val_type, 0).await?;
        }
    }

    let mut tensors = Vec::with_capacity(tensor_count.min(65536) as usize);
    let mut unknown_ggml_types = Vec::new();
    let mut max_tensor_end: u64 = 0;

    for _ in 0..tensor_count {
        let name = read_gguf_string(&mut reader, true)
            .await?
            .unwrap_or_default();
        let n_dims = reader.read_u32_le().await?;
        if n_dims > 16 {
            return Err(Error::Parse {
                format: "gguf".into(),
                message: format!("invalid tensor dimension count {n_dims} for '{name}'"),
            });
        }
        let mut dims = Vec::with_capacity(n_dims as usize);
        for _ in 0..n_dims {
            dims.push(reader.read_u64_le().await?);
        }
        let ggml_type = reader.read_u32_le().await?;
        let offset = reader.read_u64_le().await?;
        let byte_size = tensor_byte_size(&dims, ggml_type);
        if byte_size.is_none() && !unknown_ggml_types.contains(&ggml_type) {
            unknown_ggml_types.push(ggml_type);
        }
        if let Some(sz) = byte_size
            && let Some(end) = offset.checked_add(sz) {
                max_tensor_end = max_tensor_end.max(end);
            }
        tensors.push(GgufTensorInfo {
            name,
            dims,
            ggml_type,
            offset,
            byte_size,
        });
    }

    let header_end_offset = reader.pos();
    let tensor_data_start = align_up(header_end_offset, alignment);

    let expected_eof = if unknown_ggml_types.is_empty() {
        tensor_data_start.checked_add(max_tensor_end)
    } else {
        findings.push(Finding {
            id: "WS-GGUF-004".into(),
            severity: Severity::Info,
            confidence: Confidence::High,
            category: Category::ParseWarning,
            title: "Unknown GGML tensor quantization type IDs encountered".into(),
            description: format!(
                "GGUF contains unrecognized ggml_type IDs {:?}; exact EOF trailing-byte calculation skipped to avoid false positives.",
                unknown_ggml_types
            ),
            location: Location {
                artifact: Some(artifact.clone()),
                ..Default::default()
            },
            evidence: vec![format!("unknown_ggml_types={:?}", unknown_ggml_types)],
            remediation: Some("Update weightscan to support newer GGML quantization types.".into()),
        });
        None
    };

    let mut trailing_bytes = 0u64;

    if let Some(exp_eof) = expected_eof {
        if file_size > exp_eof {
            trailing_bytes = file_size - exp_eof;
            let inspect_len = (trailing_bytes as usize).min(MAX_TAIL_INSPECT_BYTES);
            let mut tail_sample = source.read_range(exp_eof, inspect_len).await?;
            // If tail is larger than 1 MiB, also inspect the final 64 KiB for appended footers/scripts
            if trailing_bytes > MAX_TAIL_INSPECT_BYTES as u64 {
                let end_slice = source
                    .read_range(file_size.saturating_sub(64 * 1024), 64 * 1024)
                    .await?;
                tail_sample.extend_from_slice(&end_slice);
            }
            let carved = carving::analyze_payload(&tail_sample);

            let aligned_eof = align_up(exp_eof, alignment);
            let is_benign_alignment_padding =
                file_size <= aligned_eof && carved.is_all_zero;

            if !is_benign_alignment_padding {
                let (severity, id, title) = if carved.has_executable_magic
                    || carved.has_archive_magic
                    || carved.has_script_or_ioc
                {
                    (
                        Severity::Critical,
                        "WS-GGUF-001",
                        format!("Smuggled executable/payload appended past GGUF EOF ({trailing_bytes} bytes)"),
                    )
                } else if !carved.is_all_zero && (trailing_bytes >= 64 * 1024 || carved.entropy >= 6.5) {
                    (
                        Severity::Critical,
                        "WS-GGUF-001",
                        format!("Large or high-entropy non-zero payload appended past GGUF EOF ({trailing_bytes} bytes)"),
                    )
                } else if !carved.is_all_zero {
                    (
                        Severity::High,
                        "WS-GGUF-001",
                        format!("Unexpected non-zero trailing bytes past GGUF EOF ({trailing_bytes} bytes)"),
                    )
                } else if trailing_bytes > alignment.max(4096) {
                    (
                        Severity::Low,
                        "WS-GGUF-002",
                        format!("Excessive zero-filled padding past GGUF EOF ({trailing_bytes} bytes)"),
                    )
                } else {
                    (Severity::Info, "", String::new())
                };

                if !id.is_empty() {
                    let mut evidence = vec![
                        format!("expected_eof={exp_eof}, actual_file_size={file_size}, trailing_bytes={trailing_bytes}"),
                        format!("sample_entropy={:.2} bits/byte (all_zero={})", carved.entropy, carved.is_all_zero),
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
                        description: "Bytes appended past the end of the final GGUF tensor are silently ignored by llama.cpp, Ollama, and LM Studio, and are a known malware smuggling vector (e.g. Malspark Nov 2026 campaign).".into(),
                        location: Location {
                            artifact: Some(artifact.clone()),
                            byte_range: Some((exp_eof, file_size)),
                            ..Default::default()
                        },
                        evidence,
                        remediation: Some(format!(
                            "Run `weightscan sanitize <file> -o clean.gguf` to truncate trailing bytes to offset {exp_eof}, or reject this model."
                        )),
                    });
                }
            }
        } else if file_size < exp_eof {
            findings.push(Finding {
                id: "WS-GGUF-006".into(),
                severity: Severity::Medium,
                confidence: Confidence::High,
                category: Category::IntegrityMismatch,
                title: "Truncated GGUF file (smaller than declared tensor layout)".into(),
                description: format!(
                    "Declared tensors require at least {exp_eof} bytes, but file size is only {file_size} bytes."
                ),
                location: Location {
                    artifact: Some(artifact.clone()),
                    byte_range: Some((file_size, exp_eof)),
                    ..Default::default()
                },
                evidence: vec![format!("expected_eof={exp_eof}, file_size={file_size}")],
                remediation: Some("Re-download or discard corrupted/truncated GGUF file.".into()),
            });
        }

        // Check for unreferenced inter-tensor gaps (payload smuggling between tensors)
        let mut sorted: Vec<(u64, u64, &str)> = tensors
            .iter()
            .filter_map(|t| t.byte_size.map(|sz| (t.offset, t.offset.saturating_add(sz), t.name.as_str())))
            .collect();
        sorted.sort_by_key(|(start, _, _)| *start);

        let mut cursor: u64 = 0;
        let mut gaps_checked = 0usize;
        for (start, end, name) in sorted {
            let expected_start = align_up(cursor, alignment);
            if start > expected_start && gaps_checked < 16 {
                let gap_len = start - expected_start;
                let abs_start = tensor_data_start + expected_start;
                let abs_end = tensor_data_start + start;
                if abs_end <= file_size {
                    gaps_checked += 1;
                    let sample = source
                        .read_range(abs_start, (gap_len as usize).min(MAX_GAP_INSPECT_BYTES))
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
                            format!("gap before tensor '{name}': {gap_len} bytes at {abs_start}..{abs_end}"),
                            format!("entropy={:.2} bits/byte", carved.entropy),
                        ];
                        for sig in &carved.signatures {
                            evidence.push(format!("carved: {} @ gap+{} ({})", sig.kind, sig.offset, sig.snippet));
                        }
                        findings.push(Finding {
                            id: "WS-GGUF-003".into(),
                            severity: sev,
                            confidence: Confidence::High,
                            category: Category::InterTensorGap,
                            title: format!("Non-zero data hidden in inter-tensor gap ({gap_len} bytes)"),
                            description: format!(
                                "Unreferenced {gap_len}-byte region between tensor alignment boundary and tensor '{name}' contains non-zero data that runtimes skip."
                            ),
                            location: Location {
                                artifact: Some(artifact.clone()),
                                byte_range: Some((abs_start, abs_end)),
                                ..Default::default()
                            },
                            evidence,
                            remediation: Some("Do not trust this GGUF file; re-quantize from a verified base model.".into()),
                        });
                    }
                }
            }
            if end > cursor {
                cursor = end;
            }
        }
    }

    Ok(GgufInspection {
        version,
        tensor_count,
        metadata_kv_count,
        alignment,
        header_end_offset,
        tensor_data_start,
        expected_eof,
        file_size,
        trailing_bytes,
        architecture,
        model_name,
        chat_templates,
        unknown_ggml_types,
        tensors,
        findings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures;
    use crate::io::{HttpRangeByteSource, MemoryByteSource, build_http_client};
    use url::Url;

    #[tokio::test]
    async fn clean_gguf_has_zero_findings() {
        let bytes = fixtures::build_clean_gguf();
        let src = MemoryByteSource::new("clean.gguf", bytes);
        let res = inspect_gguf(&src, 16 * 1024 * 1024).await.unwrap();
        assert_eq!(res.version, 3);
        assert_eq!(res.architecture.as_deref(), Some("qwen2"));
        assert!(res.chat_templates.contains_key("tokenizer.chat_template"));
        assert_eq!(res.trailing_bytes, 0);
        assert!(res.findings.is_empty(), "unexpected findings: {:?}", res.findings);
    }

    #[tokio::test]
    async fn detects_trailing_pe_payload_at_exact_offset() {
        let (bytes, expected_eof) = fixtures::build_gguf_with_trailing_pe();
        let src = MemoryByteSource::new("infected-tail.gguf", bytes);
        let res = inspect_gguf(&src, 16 * 1024 * 1024).await.unwrap();
        assert_eq!(res.expected_eof, Some(expected_eof));
        assert!(res.trailing_bytes > 0);
        assert!(res
            .findings
            .iter()
            .any(|f| f.id == "WS-GGUF-001" && f.severity == Severity::Critical));
    }

    #[tokio::test]
    async fn detects_inter_tensor_gap_payload() {
        let (bytes, gap_start, gap_end) = fixtures::build_gguf_with_inter_tensor_gap();
        let src = MemoryByteSource::new("infected-gap.gguf", bytes);
        let res = inspect_gguf(&src, 16 * 1024 * 1024).await.unwrap();
        let f = res
            .findings
            .iter()
            .find(|f| f.id == "WS-GGUF-003")
            .expect("expected WS-GGUF-003 inter-tensor gap finding");
        assert_eq!(f.severity, Severity::Critical);
        assert_eq!(f.location.byte_range, Some((gap_start, gap_end)));
    }

    #[tokio::test]
    #[ignore = "live network test against Hugging Face Hub"]
    async fn live_hf_qwen_gguf() {
        let client = build_http_client().unwrap();
        let url = Url::parse(
            "https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF/resolve/main/qwen2.5-0.5b-instruct-q4_k_m.gguf",
        )
        .unwrap();
        let src = HttpRangeByteSource::new(client, "qwen2.5-0.5b-instruct-q4_k_m.gguf", url, None);
        let res = inspect_gguf(&src, 32 * 1024 * 1024).await.unwrap();
        assert_eq!(res.architecture.as_deref(), Some("qwen2"));
        assert!(res.chat_templates.contains_key("tokenizer.chat_template"));
        assert!(res.findings.is_empty(), "false positive findings: {:?}", res.findings);
        assert!(
            src.bytes_read() < 16 * 1024 * 1024,
            "transferred too much: {} bytes",
            src.bytes_read()
        );
    }
}
